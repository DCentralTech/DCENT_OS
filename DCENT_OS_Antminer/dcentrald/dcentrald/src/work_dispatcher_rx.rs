//! Production data-only FPGA RX correlation and share construction.
//!
//! No hardware/transport, async publication, admission object, measured lease,
//! diagnostics or telemetry lives here. WorkDispatcher::run calls these exact
//! stages at its original sequencing points; opt-in tests include this same
//! Source, rather than manufacture a dispatcher admission.

use std::sync::Arc;

use dcentrald_asic::drivers::NonceResult;
use dcentrald_common::SerialMiningEngineBookkeeping;
use dcentrald_stratum::share_pipeline::MiningWork;
use dcentrald_stratum::types::ValidShare;

use crate::work_ledger::{ChainWorkLedger, LedgerLookup, LedgerRecord};

/// Work tracking entry for matching nonces back to jobs.
#[derive(Clone)]
pub(crate) struct WorkEntry {
    /// Exact V1 subscription/job generation that allocated this work.
    pub(crate) work_generation: dcentrald_stratum::WorkGeneration,
    /// Raw pool target for this exact job, independent of achieved difficulty
    /// and effective hash-target clamping.
    pub(crate) pool_target_difficulty: f64,
    /// Job ID from the pool (for share submission).
    pub(crate) job_id: String,
    /// Extranonce2 used for this work unit (hex string).
    pub(crate) extranonce2: String,
    /// ntime used for this work unit.
    pub(crate) ntime: u32,
    /// Base block version (before any rolling). Used to compute full rolled version
    /// for SV2 share submission.
    pub(crate) version: u32,
    /// Share target from the pool (big-endian, 32 bytes).
    pub(crate) share_target: [u8; 32],
    /// Per-midstate version bits for version rolling (hex string).
    /// Index 0 = original version, 1-3 = rolled versions.
    pub(crate) version_bits_per_midstate: Vec<Option<String>>,
    /// Pool-advertised version-rolling mask for this work item.
    /// Used to fail safe on chip families whose FPGA nonce path cannot
    /// reconstruct the rolled header version during share submission.
    pub(crate) pool_version_mask: u32,
    /// SHA-256 midstates — one per version-rolled variant.
    /// The FPGA cycles through these; nonce response includes solution_id
    /// indicating which midstate was used. Must validate against the CORRECT one.
    pub(crate) midstates: Vec<[u8; 32]>,
    /// Full merkle root for dispatcher-side full-header validation on BM1398.
    pub(crate) merkle_root: [u8; 32],
    /// Previous block hash in header byte order.
    pub(crate) prev_block_hash: [u8; 32],
    /// Last 12 bytes of block header before nonce: merkle4(4) + ntime(4) + nbits(4).
    pub(crate) header_tail: [u8; 12],
}

pub(crate) fn supports_host_version_bits(chip_id: u16) -> bool {
    matches!(chip_id, 0x1387 | 0x1397 | 0x1398)
}

pub(crate) fn uses_8bit_fpga_work_id(chip_id: u16) -> bool {
    matches!(chip_id, 0x1387 | 0x1397 | 0x1398)
}

pub(crate) fn normalize_fpga_work_id(
    chip_id: u16,
    hw_work_id: u16,
    fpga_midstate_cnt: u8,
) -> Option<(u16, u8)> {
    if chip_id == 0x1398 {
        let mode = match fpga_midstate_cnt {
            2 => dcentrald_api_types::bm1398_protocol::Bm1398FpgaMidstateMode::Four,
            3 => dcentrald_api_types::bm1398_protocol::Bm1398FpgaMidstateMode::Eight,
            _ => return None,
        };
        return dcentrald_api_types::bm1398_protocol::BM1398_FPGA_FIFO_SPEC
            .decode_work_id(mode, hw_work_id);
    }
    let ms_shift = fpga_midstate_cnt.min(3) as u16;
    let ms_mask = (1u16 << ms_shift) - 1;
    let decoded_work_id = hw_work_id >> ms_shift;
    let work_id = if uses_8bit_fpga_work_id(chip_id) {
        decoded_work_id & 0x00FF
    } else {
        decoded_work_id
    };

    Some((work_id, (hw_work_id & ms_mask) as u8))
}

pub(crate) fn version_bits_per_midstate(
    chip_id: u16,
    base_version: u32,
    version_mask: u32,
    midstate_count: usize,
) -> Vec<Option<String>> {
    if supports_host_version_bits(chip_id) && version_mask != 0 {
        let mut rolled = base_version;
        let mut version_bits = Vec::with_capacity(midstate_count);
        for _ in 0..midstate_count {
            version_bits.push(dcentrald_stratum::work::bip310_version_bits(
                rolled,
                version_mask,
            ));
            rolled = dcentrald_stratum::work::increment_bitmask_pub(rolled, version_mask);
        }
        version_bits
    } else {
        vec![None; midstate_count]
    }
}

pub(crate) fn rolled_version_from_bits(
    base_version: u32,
    version_mask: u32,
    version_bits: Option<&str>,
) -> u32 {
    match version_bits {
        Some(vb) => {
            (base_version & !version_mask)
                | (u32::from_str_radix(vb, 16).unwrap_or(base_version) & version_mask)
        }
        None => base_version,
    }
}

pub(crate) fn nonce_to_hex(nonce: u32) -> String {
    // Stratum V1: nonce as VALUE hex. Python verification proved:
    // ckpool(flip32+flip80) == our_standard_path for all header bytes.
    // The nonce format doesn't matter for matching — what matters is
    // that the ASIC finds VALID nonces (which it currently doesn't).
    format!("{:08x}", nonce)
}

pub(crate) fn ntime_to_hex(ntime: u32) -> String {
    // Stratum V1: ntime is VALUE hex (same format pool sends in mining.notify).
    // LE bytes causes "Ntime out of range" rejection from ckpool.
    format!("{:08x}", ntime)
}

pub(crate) fn dispatcher_build_header(entry: &WorkEntry, rolled_version: u32, nonce: u32) -> [u8; 80] {
    let nbits = u32::from_le_bytes(
        entry.header_tail[8..12]
            .try_into()
            .expect("header_tail nbits is 4 bytes"),
    );
    dcentrald_stratum::v1::job::build_block_header(
        rolled_version,
        &entry.prev_block_hash,
        &entry.merkle_root,
        entry.ntime,
        nbits,
        nonce,
    )
}

pub(crate) fn full_header_hash_be(header: &[u8; 80]) -> [u8; 32] {
    let hash = dcentrald_stratum::work::double_sha256(header);
    let mut hash_be = [0u8; 32];
    for i in 0..32 {
        hash_be[i] = hash[31 - i];
    }
    hash_be
}

pub(crate) fn achieved_difficulty_from_header(header: &[u8; 80]) -> Option<f64> {
    let hash_be = full_header_hash_be(header);
    let difficulty = dcentrald_stratum::v1::difficulty::hash_to_difficulty(&hash_be);
    if difficulty.is_finite() && difficulty > 0.0 {
        Some(difficulty)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RxLookupReject {
    MissingChain,
    Empty,
    OutOfRange { work_id: u16, capacity: usize },
    Stale { age: u64, threshold: u64 },
}

/// This is retained data, not execution or share-validity authority.
pub(crate) struct SelectedShareFields {
    pub(crate) midstate_index: usize,
    pub(crate) version_bits: Option<String>,
    pub(crate) version: u32,
}

pub(crate) fn entry_from_work(work: &MiningWork, version_bits: Vec<Option<String>>) -> WorkEntry {
    let mut header_tail = [0u8; 12];
    header_tail[0..4].copy_from_slice(&work.merkle4);
    header_tail[4..8].copy_from_slice(&work.ntime.to_le_bytes());
    header_tail[8..12].copy_from_slice(&work.nbits.to_le_bytes());
    WorkEntry {
        work_generation: work.work_generation,
        pool_target_difficulty: work.pool_target_difficulty,
        job_id: work.job_id.clone(),
        extranonce2: work.extranonce2.clone(),
        ntime: work.ntime,
        version: work.version,
        share_target: work.share_target,
        version_bits_per_midstate: version_bits,
        pool_version_mask: work.version_mask,
        midstates: work.midstates.clone(),
        merkle_root: work.merkle_root,
        prev_block_hash: work.prev_block_hash,
        header_tail,
    }
}

pub(crate) fn lookup_fresh_record(
    ledgers: &[ChainWorkLedger<Arc<WorkEntry>>],
    chain_idx: usize,
    work_id: u16,
    current_dispatch_serial: u64,
    work_id_space: usize,
    stale_age_divisor: u32,
) -> Result<LedgerRecord<Arc<WorkEntry>>, RxLookupReject> {
    let ledger = ledgers.get(chain_idx).ok_or(RxLookupReject::MissingChain)?;
    let record = match ledger.lookup(work_id) {
        LedgerLookup::Found(record) => record,
        LedgerLookup::Empty => return Err(RxLookupReject::Empty),
        LedgerLookup::OutOfRange { work_id, capacity } => {
            return Err(RxLookupReject::OutOfRange { work_id, capacity });
        }
    };
    let age = current_dispatch_serial.saturating_sub(record.dispatch_serial);
    let threshold = (work_id_space as u64)
        .saturating_div(stale_age_divisor.max(1) as u64)
        .max(1);
    if age >= threshold {
        return Err(RxLookupReject::Stale { age, threshold });
    }
    Ok(record)
}

/// Called before empty-midstate/hash/version checks, preserving existing seen
/// effects even for candidates later discarded. Dispatch serial is distinct
/// from the V1 session/job generation stored in the payload.
pub(crate) fn admit_unique_nonce(
    bookkeeping: &mut SerialMiningEngineBookkeeping,
    record: &LedgerRecord<Arc<WorkEntry>>,
    nonce: &NonceResult,
) -> bool {
    let work = &record.payload;
    // A physical slot is not a distinct share when version rolling wraps or
    // the encoder pads slots with the same header. Use the first slot with the
    // version that select_share_fields will actually submit. All other header
    // fields are fixed by this immutable ledger record; nonce is a separate key.
    let slot = match select_share_fields(work, nonce.midstate_idx) {
        Some(selected) => (0..selected.midstate_index)
            .find(|&index| {
                let bits = work.version_bits_per_midstate
                    .get(index)
                    .and_then(|value| value.as_deref());
                rolled_version_from_bits(work.version, work.pool_version_mask, bits)
                    == selected.version
            })
            .unwrap_or(selected.midstate_index) as u8,
        // Preserve the existing seen effect before the empty-midstate discard.
        None => 0,
    };
    bookkeeping.admit_share(record.dispatch_serial, nonce.nonce, slot)
}

pub(crate) fn select_share_fields(
    entry: &WorkEntry,
    reported_midstate: u8,
) -> Option<SelectedShareFields> {
    // Preserve the existing oversize-slot clamp and empty-vector discard;
    // this refactor does not change either policy.
    let index = (reported_midstate as usize).min(entry.midstates.len().saturating_sub(1));
    if entry.midstates.is_empty() {
        return None;
    }
    let version_bits = entry.version_bits_per_midstate.get(index).cloned().flatten();
    let version = rolled_version_from_bits(
        entry.version,
        entry.pool_version_mask,
        version_bits.as_deref(),
    );
    Some(SelectedShareFields {
        midstate_index: index,
        version_bits,
        version,
    })
}

/// Field assembly only. The caller retains the hash and family-support gates
/// and channel send/closed-channel behavior; this function grants no authority.
pub(crate) fn build_valid_share(
    entry: &WorkEntry,
    worker_name: &str,
    nonce: u32,
    selected: SelectedShareFields,
    achieved_difficulty: Option<f64>,
) -> ValidShare {
    ValidShare {
        work_generation: entry.work_generation,
        pool_target_difficulty: entry.pool_target_difficulty,
        worker_name: worker_name.to_string(),
        job_id: entry.job_id.clone(),
        extranonce2: entry.extranonce2.clone(),
        ntime: ntime_to_hex(entry.ntime),
        nonce: nonce_to_hex(nonce),
        version_bits: selected.version_bits,
        version: selected.version,
        achieved_difficulty,
    }
}

#[cfg(test)]
#[path = "dedup_regression_cases.rs"]
mod submitted_header_dedup_regressions;
