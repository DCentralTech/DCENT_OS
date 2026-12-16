// SPDX-License-Identifier: GPL-3.0-only
//! Qualify BHB42801 four- or eight-version work from an offline register capture.

#![forbid(unsafe_code)]

use dcentrald_hal::{
    s19_88_bhb42801_work::{
        decode_candidate, decode_history_row, CandidateError, StockRegisterTable,
    },
    s19_xp_hydro_work::{decode_job, WorkError},
};
use dcentrald_stratum::{
    types::JobTemplate,
    v1::job::{build_block_header, build_coinbase, compute_merkle_root, sha256d},
    work::reverse_endianness_per_word_pub,
    work_domain::WorkGeneration,
};

use crate::s19_88_bhb42801_work_association::{CaptureBinding, QualifiedHeader};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RegisterValue(pub(crate) usize, pub(crate) u32);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RolledWorkError {
    JobFormat(WorkError),
    UnboundJob,
    EnvelopeMismatch,
    RollingCount,
    InsufficientMaskBits,
    OutsidePoolMask,
    MissingPlugTable,
    RegisterSequence,
    RunningControl,
    StaleGeneration,
    CandidateFormat(CandidateError),
    HistoryBindingMismatch,
    HistoryJobMismatch,
    HistoryVersionUnprogrammed,
    HistoryNonce2Mismatch,
}

enum VersionCount {
    Four,
    Eight,
}

impl VersionCount {
    fn count(self) -> usize {
        match self {
            Self::Four => 4,
            Self::Eight => 8,
        }
    }
}

pub(crate) struct BoundRolledWork<'job> {
    job: &'job JobTemplate,
    binding: CaptureBinding,
    numeric_job_id: u32,
    register_versions: Vec<u32>,
    nonce2: [u8; 8],
}

pub(crate) struct ProgrammedRolledWork<'job>(BoundRolledWork<'job>);

impl<'job> BoundRolledWork<'job> {
    pub(crate) fn bind(
        job: &'job JobTemplate,
        packet: &[u8],
        binding: CaptureBinding,
        assigned_nonce2: &[u8],
    ) -> Result<Self, RolledWorkError> {
        if binding.generation != job.work_generation
            || job.work_generation == WorkGeneration::UNTRACKED
            || job.job_id.is_empty()
            || job.is_flush_only()
            || job.merkle_root != [0; 32]
            || binding.chain_selector > 0x0f
            || binding.history_index > 0x7fff
        {
            return Err(RolledWorkError::UnboundJob);
        }
        let envelope = decode_job(packet).map_err(RolledWorkError::JobFormat)?;
        let Some(rolling) = envelope.fields.rolling else {
            return Err(RolledWorkError::RollingCount);
        };
        let count = match rolling.count {
            4 => VersionCount::Four,
            8 => VersionCount::Eight,
            _ => return Err(RolledWorkError::RollingCount),
        };
        let coinbase = envelope.coinbase();
        let first_end = job.coinbase1.len();
        let offset = usize::from(envelope.nonce2_offset());
        let width = usize::from(envelope.nonce2_width());
        if envelope.fields.version != job.version
            || envelope.fields.pool_previous_hash != job.prev_block_hash
            || envelope.fields.ntime != job.ntime
            || envelope.fields.nbits != job.nbits
            || width != job.extranonce2_size
            || width != assigned_nonce2.len()
            || coinbase.get(..first_end) != Some(job.coinbase1.as_slice())
            || coinbase.get(first_end..offset) != Some(job.extranonce1.as_slice())
            || coinbase.get(offset + width..) != Some(job.coinbase2.as_slice())
            || !envelope
                .merkle_branch_bytes()
                .iter()
                .eq(job.merkle_branches.iter().flatten())
        {
            return Err(RolledWorkError::EnvelopeMismatch);
        }

        let mut mask = rolling.mask;
        let mut take_bit = || {
            if mask == 0 {
                return Err(RolledWorkError::InsufficientMaskBits);
            }
            let bit = 1u32 << mask.trailing_zeros();
            mask &= !bit;
            Ok(bit)
        };
        let a = take_bit()?;
        let b = take_bit()?;
        let c = match count {
            VersionCount::Four => 0,
            VersionCount::Eight => take_bit()?,
        };
        if (a | b | c).swap_bytes() & !job.version_mask != 0 {
            return Err(RolledWorkError::OutsidePoolMask);
        }
        // The stock ARM caller loads the envelope's base as a little-endian
        // register word. The mask already names bits in that word.
        let base = envelope.fields.version.swap_bytes();
        let register_versions = match count {
            VersionCount::Four => vec![base, base | a, base | b, base | a | b],
            VersionCount::Eight => vec![
                base,
                base | a,
                base | b,
                base | c,
                base | a | b,
                base | a | c,
                base | b | c,
                base | a | b | c,
            ],
        };
        debug_assert_eq!(register_versions.len(), count.count());
        let mut nonce2 = [0; 8];
        nonce2[..width].copy_from_slice(assigned_nonce2);
        Ok(Self {
            job,
            binding,
            numeric_job_id: envelope.fields.job_id,
            register_versions,
            nonce2,
        })
    }

    pub(crate) fn confirm_programming(
        self,
        captured_plug: u32,
        writes: &[RegisterValue],
        control: RegisterValue,
    ) -> Result<ProgrammedRolledWork<'job>, RolledWorkError> {
        let table = StockRegisterTable::from_captured_plug_word(captured_plug)
            .ok_or(RolledWorkError::MissingPlugTable)?;
        // Logical register 46 is followed by registers 58 through 64.
        let (offsets, work_control) = match table {
            StockRegisterTable::ZeroBranch => (
                [0x130, 0x164, 0x168, 0x16c, 0x470, 0x474, 0x478, 0x47c],
                0x100,
            ),
            StockRegisterTable::NonzeroBranch => (
                [0x188, 0x1b8, 0x1bc, 0x1c0, 0x1c4, 0x1c8, 0x1cc, 0x1d0],
                0x118,
            ),
        };
        let expected = offsets
            .into_iter()
            .zip(self.register_versions.iter().copied())
            .map(|(offset, value)| RegisterValue(offset, value));
        if !writes.iter().copied().eq(expected) {
            return Err(RolledWorkError::RegisterSequence);
        }
        let count = self.register_versions.len() as u32;
        let RegisterValue(offset, value) = control;
        if offset != work_control || value & 0x4f40 != (count << 8 | 0x40) {
            return Err(RolledWorkError::RunningControl);
        }
        Ok(ProgrammedRolledWork(self))
    }
}

impl ProgrammedRolledWork<'_> {
    pub(crate) fn qualify(
        &self,
        record: &[u8],
        history: &[u8; 64],
        capture: CaptureBinding,
        current_generation: WorkGeneration,
    ) -> Result<QualifiedHeader, RolledWorkError> {
        let work = &self.0;
        if current_generation != work.binding.generation
            || capture.generation != work.binding.generation
        {
            return Err(RolledWorkError::StaleGeneration);
        }
        let candidate = decode_candidate(record).map_err(RolledWorkError::CandidateFormat)?;
        if capture != work.binding
            || candidate.chain_selector != work.binding.chain_selector
            || candidate.history_index != work.binding.history_index
        {
            return Err(RolledWorkError::HistoryBindingMismatch);
        }
        let row = decode_history_row(history);
        if row.numeric_job_id != work.numeric_job_id {
            return Err(RolledWorkError::HistoryJobMismatch);
        }
        if !work.register_versions.contains(&row.version.swap_bytes()) {
            return Err(RolledWorkError::HistoryVersionUnprogrammed);
        }
        let job = work.job;
        let width = job.extranonce2_size;
        if row.nonce2_word[..width] != work.nonce2[..width] {
            return Err(RolledWorkError::HistoryNonce2Mismatch);
        }
        let mut previous = job.prev_block_hash;
        reverse_endianness_per_word_pub(&mut previous);
        let coinbase = build_coinbase(
            &job.coinbase1,
            &job.extranonce1,
            &work.nonce2[..width],
            &job.coinbase2,
        );
        let merkle_root = compute_merkle_root(&sha256d(&coinbase), &job.merkle_branches);
        let bytes = build_block_header(
            row.version,
            &previous,
            &merkle_root,
            job.ntime,
            job.nbits,
            candidate.nonce,
        );
        let mut hash_be = sha256d(&bytes);
        hash_be.reverse();
        Ok(QualifiedHeader {
            bytes,
            hash_be,
            meets_pool_target: hash_be <= job.share_target,
        })
    }
}
