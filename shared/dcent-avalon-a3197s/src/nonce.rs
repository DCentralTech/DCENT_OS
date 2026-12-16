// SPDX-License-Identifier: GPL-3.0-or-later
//
// A3197S nonce-report decode (PLAN-B §4 "Nonce report").
//
// Nonces are batched over the message channel and encode WHICH rolled work
// (version + time) found them, gated on an on-chip difficulty threshold. The
// batch frame layout and the rolled-ntime/version field packing are WITHHELD
// (§4) — captured as the `B-NB` gate. The KEY correctness fix is reconstructing
// the rolled ntime + version BEFORE share verification; get the packing wrong
// and every share fails the pool target even though the nonce is real.
//
// `decode_batch` therefore fails closed until the layout is recovered. The
// decode MACHINERY (walk records, rebuild rolled fields, emit `AsicResult`) is
// pure and testable against a captured or clearly-synthetic layout.
//
// Version-roll reconstruction uses the SHARED slot-table model from
// `dcentaxe_asic::common` (one table hypothesis for the whole tree, bench
// falsification target), and base fields resolve PER ECHOED JOB via
// `RollBases` — never against a single chain-wide base, which would
// mis-reconstruct any nonce reported after the next dispatch.

use crate::bench_confirm::{BenchConfirm, BenchPending, NONCE_BATCH};
use dcentaxe_asic::common::{now_us, reconstruct_rolled_version, AsicResult, RollBases};

/// Structural description of one nonce-batch record. Every field offset/width is
/// withheld; this is the shape the decoder walks once a capture pins the numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceBatchLayout {
    /// Bytes per nonce record.
    pub record_len: usize,
    /// Offset of the chip index within a record.
    pub chip_off: usize,
    /// Offset of the 32-bit nonce (little-endian) within a record.
    pub nonce_off: usize,
    /// Offset of the packed job-id byte.
    pub job_off: usize,
    /// Offset of the rolled-ntime delta byte.
    pub ntime_roll_off: usize,
    /// Offset of the rolled-version slot byte (into the shared version-roll
    /// slot table).
    pub version_idx_off: usize,
}

/// Nonce-report batch layout — WITHHELD (§4). Fails closed until captured.
pub const NONCE_BATCH_LAYOUT: BenchConfirm<NonceBatchLayout> = BenchConfirm::unset(NONCE_BATCH);

/// Reconstruct a rolled version from the base version, the BIP320 version mask,
/// and the on-chip version-roll SLOT INDEX (shared table model). Returns `None`
/// when the slot is outside the configured table — the record must be dropped,
/// never guessed.
pub fn rebuild_rolled_version(base_version: u32, version_mask: u32, roll_index: u8) -> Option<u32> {
    reconstruct_rolled_version(base_version, version_mask, roll_index)
}

/// Reconstruct the rolled ntime from the base ntime and the on-chip delta.
pub fn rebuild_rolled_ntime(base_ntime: u32, ntime_delta: u8) -> u32 {
    base_ntime.wrapping_add(ntime_delta as u32)
}

/// Decode a nonce batch into `AsicResult`s. Production path: fails closed on the
/// withheld batch layout (`B-NB`). See `decode_batch_with` for the machinery.
pub fn decode_batch(
    bytes: &[u8],
    version_mask: u32,
    bases: &RollBases,
) -> Result<Vec<AsicResult>, BenchPending> {
    let layout = NONCE_BATCH_LAYOUT.get()?;
    Ok(decode_batch_with(&layout, bytes, version_mask, bases))
}

/// TEST / CAPTURE-REPLAY ONLY — decode with an explicit (captured or synthetic)
/// layout. Walks whole records; ignores a trailing partial record. Records whose
/// echoed job has no resolvable base, or whose version-roll slot is outside the
/// shared table, are SKIPPED (fail closed) rather than reconstructed on a guess.
pub fn decode_batch_with(
    layout: &NonceBatchLayout,
    bytes: &[u8],
    version_mask: u32,
    bases: &RollBases,
) -> Vec<AsicResult> {
    let mut out = Vec::new();
    if layout.record_len == 0 {
        return out;
    }
    let mut pos = 0;
    while pos + layout.record_len <= bytes.len() {
        let rec = &bytes[pos..pos + layout.record_len];
        let asic_nr = rec[layout.chip_off];
        let nonce = u32::from_le_bytes([
            rec[layout.nonce_off],
            rec[layout.nonce_off + 1],
            rec[layout.nonce_off + 2],
            rec[layout.nonce_off + 3],
        ]);
        let job_id = rec[layout.job_off];
        let slot = rec[layout.version_idx_off];
        // Base fields resolve per the job the record echoes; an id that left
        // the window falls back to the latest dispatch.
        let Some((base_version, base_ntime)) = bases.get(job_id) else {
            pos += layout.record_len;
            continue;
        };
        let Some(rolled_version) = rebuild_rolled_version(base_version, version_mask, slot) else {
            pos += layout.record_len;
            continue;
        };
        // The chip rolls ntime on-die; the share header must be built from the
        // ROLLED value or every share fails the pool target even though the
        // nonce is real.
        let rolled_ntime = rebuild_rolled_ntime(base_ntime, rec[layout.ntime_roll_off]);
        out.push(AsicResult::Nonce {
            job_id,
            nonce,
            rolled_version,
            rolled_ntime,
            asic_nr,
            timestamp_us: now_us(),
        });
        pos += layout.record_len;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASK: u32 = 0x1FFF_E000;

    fn bases_with(job: u8, version: u32, ntime: u32) -> RollBases {
        let mut bases = RollBases::default();
        bases.record(job, version, ntime);
        bases
    }

    #[test]
    fn decode_batch_fails_closed_on_withheld_layout() {
        let bases = bases_with(0x40, 0x2000_0000, 0x6651_0000);
        let err = decode_batch(&[0u8; 32], MASK, &bases).expect_err("layout withheld");
        assert_eq!(err.id(), "B-NB");
    }

    #[test]
    fn rebuild_rolled_version_selects_from_the_shared_slot_table() {
        // Stock construction: slot 0 = no roll, slot 1 = full mask,
        // slot 2 = bit 15 (bits 13/14 never receive their own slot).
        assert_eq!(
            rebuild_rolled_version(0x2000_0000, MASK, 1),
            Some(0x3FFF_E000)
        );
        // Slot 0 clears the masked base bits (never merges them).
        assert_eq!(
            rebuild_rolled_version(0x2000_2000, MASK, 0),
            Some(0x2000_0000)
        );
        assert_eq!(
            rebuild_rolled_version(0x2000_0000, MASK, 2),
            Some(0x2000_0000 | (1 << 15))
        );
        // Out-of-table slot (table is 8 entries) fails closed.
        assert_eq!(rebuild_rolled_version(0x2000_0000, MASK, 9), None);
    }

    #[test]
    fn decode_batch_with_synthetic_layout_walks_records() {
        // Clearly-synthetic 8-byte record layout (capture-replay seam).
        let layout = NonceBatchLayout {
            record_len: 8,
            chip_off: 0,
            nonce_off: 1,
            job_off: 5,
            ntime_roll_off: 6,
            version_idx_off: 7,
        };
        let bases = bases_with(0x40, 0x2000_0000, 0x6651_0000);
        // Two records: chip 5 nonce 0xDEADBEEF job 0x40 ntimeΔ 2 slot 1;
        //              chip 9 nonce 0x01020304 job 0x40 ntimeΔ 0 slot 0.
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x05, 0xEF, 0xBE, 0xAD, 0xDE, 0x40, 0x02, 0x01]);
        buf.extend_from_slice(&[0x09, 0x04, 0x03, 0x02, 0x01, 0x40, 0x00, 0x00]);
        let results = decode_batch_with(&layout, &buf, MASK, &bases);
        assert_eq!(results.len(), 2);
        match results[0] {
            AsicResult::Nonce {
                job_id,
                nonce,
                rolled_version,
                rolled_ntime,
                asic_nr,
                ..
            } => {
                assert_eq!(asic_nr, 5);
                assert_eq!(nonce, 0xDEAD_BEEF);
                assert_eq!(job_id, 0x40);
                assert_eq!(rolled_version, 0x3FFF_E000); // slot 1 = full mask
                assert_eq!(rolled_ntime, 0x6651_0002);
            }
            _ => panic!("expected a nonce"),
        }
    }

    #[test]
    fn decode_batch_resolves_bases_per_echoed_job_not_the_latest() {
        // Two dispatched jobs with different bases; a record echoing the OLD
        // job must reconstruct against the OLD base, not the latest dispatch.
        let layout = NonceBatchLayout {
            record_len: 8,
            chip_off: 0,
            nonce_off: 1,
            job_off: 5,
            ntime_roll_off: 6,
            version_idx_off: 7,
        };
        let mut bases = RollBases::default();
        bases.record(0x10, 0x2000_0000, 100);
        bases.record(0x20, 0x2800_0000, 200);
        // Record echoes job 0x10, slot 0 (no roll), ntimeΔ 1.
        let buf = [0x01, 0, 0, 0, 0, 0x10, 0x01, 0x00];
        let results = decode_batch_with(&layout, &buf, MASK, &bases);
        match results[0] {
            AsicResult::Nonce {
                rolled_version,
                rolled_ntime,
                ..
            } => {
                assert_eq!(rolled_version, 0x2000_0000);
                assert_eq!(rolled_ntime, 101);
            }
            _ => panic!("expected a nonce"),
        }
    }

    #[test]
    fn decode_batch_skips_unresolvable_and_out_of_table_records() {
        let layout = NonceBatchLayout {
            record_len: 8,
            chip_off: 0,
            nonce_off: 1,
            job_off: 5,
            ntime_roll_off: 6,
            version_idx_off: 7,
        };
        // Nothing dispatched at all: every record is unreconstructable.
        let buf = [0u8; 8];
        assert!(decode_batch_with(&layout, &buf, MASK, &RollBases::default()).is_empty());

        // Dispatched job 0x40, but the record's slot is out of table.
        let bases = bases_with(0x40, 0x2000_0000, 50);
        let mut buf = [0u8; 8]; // one record only
        buf[5] = 0x40;
        buf[7] = 0x0F; // slot 15, table has 8 entries
        assert!(decode_batch_with(&layout, &buf, MASK, &bases).is_empty());
    }

    #[test]
    fn decode_batch_with_ignores_trailing_partial_record() {
        let layout = NonceBatchLayout {
            record_len: 8,
            chip_off: 0,
            nonce_off: 1,
            job_off: 5,
            ntime_roll_off: 6,
            version_idx_off: 7,
        };
        let bases = bases_with(0x00, 0, 0);
        let buf = [0u8; 12]; // one full record + 4 trailing bytes
        assert_eq!(decode_batch_with(&layout, &buf, 0, &bases).len(), 1);
    }
}
