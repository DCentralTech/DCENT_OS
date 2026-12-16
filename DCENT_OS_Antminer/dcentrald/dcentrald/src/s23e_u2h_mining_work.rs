// SPDX-License-Identifier: GPL-3.0-only
//! Pure S23e U2H pool-payload and captured-return header qualification.
//!
//! The authenticated FR-1.8 cminer d334bd6c... receive path 0x505e8
//! resolves a 15-bit FIFO history slot to a saved job and nonce2. Its header
//! helper 0x7c1f8 ORs the returned u16 into version bits 13..28, reverses
//! the raw nonce word, and hashes all 80 bytes. Helper 0x7bc98 copies the
//! first job-width bytes of the saved native little-endian u64 nonce2.
//!
//! This module opens no device and allocates no nonce namespace. The caller
//! supplies an already captured history binding and the current generation;
//! matching those values is a CPU consistency check, not proof of hardware
//! publication, ownership, history retirement or permission to submit a share.
//! No live S23e dispatcher or pool submission route invokes this module.

#![forbid(unsafe_code)]

use dcentrald_hal::s23e_u2h_work::{
    decode_fifo_reply, plan_job_payload, FifoKind, FifoReplyError, JobPayload, PayloadError,
};
use dcentrald_stratum::{
    types::{is_valid_v1_extranonce2_size, JobTemplate},
    v1::job::{build_block_header, compute_merkle_root, generate_extranonce2, sha256d},
    work_domain::{WorkBuildError, WorkGeneration},
};

/// Stock 0x7c22e shifts the FIFO field by thirteen; this is not a timestamp.
const RETURNED_VERSION_SHIFT: u32 = 13;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum QualificationError {
    ChainSelectorOutOfRange,
    HistoryIndexOutOfRange,
    MissingJobIdentity,
    CoinbaseJobRequired,
    InvalidExtranonce2Width,
    Payload(PayloadError),
    Fifo(FifoReplyError),
    NotNonce,
    SupersededGeneration,
    HistoryBindingMismatch,
    ReturnedVersionOutsideMask,
    Extranonce2(WorkBuildError),
    StagedPayloadMismatch,
}

/// Metadata captured alongside a history slot, not inferred from FIFO words.
#[derive(Debug, Clone)]
pub(crate) struct CapturedHistory {
    pub(crate) generation: WorkGeneration,
    pub(crate) job_id: String,
    pub(crate) chain_selector: u8,
    pub(crate) history_index: u16,
    pub(crate) nonce2: u64,
}

#[derive(Debug)]
pub(crate) struct PreparedJob {
    generation: WorkGeneration,
    job_id: String,
    chain_selector: u8,
    history_index: u16,
    payload: JobPayload,
    coinbase_length: usize,
    extranonce2_size: usize,
    previous_header_hash: [u8; 32],
    version: u32,
    version_mask: u32,
    ntime: u32,
    nbits: u32,
    share_target: [u8; 32],
    pool_target_difficulty: f64,
}

/// A complete CPU reconstruction. Even a target match grants no I/O authority.
#[derive(Debug)]
pub(crate) struct QualifiedHeader {
    pub(crate) header: [u8; 80],
    pub(crate) hash_be: [u8; 32],
    pub(crate) extranonce2: Vec<u8>,
    pub(crate) canonical_nonce: u32,
    pub(crate) full_version: u32,
    pub(crate) meets_pool_target: bool,
}

impl PreparedJob {
    pub(crate) fn from_pool_job(
        job: &JobTemplate,
        chain_selector: u8,
        history_index: u16,
    ) -> Result<Self, QualificationError> {
        if chain_selector > 15 {
            return Err(QualificationError::ChainSelectorOutOfRange);
        }
        if history_index > 0x7fff {
            return Err(QualificationError::HistoryIndexOutOfRange);
        }
        if job.job_id.is_empty() || job.work_generation == WorkGeneration::UNTRACKED {
            return Err(QualificationError::MissingJobIdentity);
        }
        // The current FPGA payload carries coinbase fragments, not an SV2
        // Standard channel's precomputed root or a flush-only control message.
        if job.is_flush_only() || job.merkle_root != [0; 32] {
            return Err(QualificationError::CoinbaseJobRequired);
        }
        if !is_valid_v1_extranonce2_size(job.extranonce2_size) {
            return Err(QualificationError::InvalidExtranonce2Width);
        }
        let payload = plan_job_payload(
            &job.coinbase1,
            &job.extranonce1,
            job.extranonce2_size as u8,
            &job.coinbase2,
            &job.merkle_branches,
        )
        .map_err(QualificationError::Payload)?;
        // The successful planner has already bounded these component sums.
        let coinbase_length = job.coinbase1.len()
            + job.extranonce1.len()
            + job.extranonce2_size
            + job.coinbase2.len();
        let mut previous_header_hash = job.prev_block_hash;
        for word in previous_header_hash.chunks_exact_mut(4) {
            word.reverse();
        }
        Ok(Self {
            generation: job.work_generation,
            job_id: job.job_id.clone(),
            chain_selector,
            history_index,
            payload,
            coinbase_length,
            extranonce2_size: job.extranonce2_size,
            previous_header_hash,
            version: job.version,
            version_mask: job.version_mask,
            ntime: job.ntime,
            nbits: job.nbits,
            share_target: job.share_target,
            pool_target_difficulty: job.pool_difficulty,
        })
    }

    pub(crate) fn payload(&self) -> &JobPayload {
        &self.payload
    }

    pub(crate) fn qualify_capture(
        &self,
        raw_words: [u32; 4],
        history: &CapturedHistory,
        current_generation: WorkGeneration,
    ) -> Result<QualifiedHeader, QualificationError> {
        let reply = decode_fifo_reply(raw_words).map_err(QualificationError::Fifo)?;
        let FifoKind::Nonce {
            nonce_word,
            work_history_index,
        } = reply.kind
        else {
            return Err(QualificationError::NotNonce);
        };
        if current_generation != self.generation {
            return Err(QualificationError::SupersededGeneration);
        }
        if history.generation != self.generation
            || history.job_id != self.job_id
            || history.chain_selector != self.chain_selector
            || reply.chain_selector != self.chain_selector
            || history.history_index != self.history_index
            || work_history_index != self.history_index
        {
            return Err(QualificationError::HistoryBindingMismatch);
        }
        let version_field = (raw_words[2] >> 8) & 0xffff;
        let full_version = self.version | (version_field << RETURNED_VERSION_SHIFT);
        // Stock OR semantics may repeat an already-set base-version bit. Only
        // actual changes must lie inside the original job's negotiated mask.
        if (full_version ^ self.version) & !self.version_mask != 0 {
            return Err(QualificationError::ReturnedVersionOutsideMask);
        }
        // Use the existing exact-width helper: high bits never silently alias
        // another nonce2 when the negotiated field is shorter than eight bytes.
        let extranonce2 = generate_extranonce2(history.nonce2, self.extranonce2_size)
            .map_err(QualificationError::Extranonce2)?;
        let offset = (self.payload.coinbase_layout() >> 16) as usize;
        let padded_length = (self.payload.coinbase_layout() & 0xff) as usize * 64;
        let mut coinbase = self
            .payload
            .bytes()
            .get(..self.coinbase_length)
            .ok_or(QualificationError::StagedPayloadMismatch)?
            .to_vec();
        coinbase
            .get_mut(offset..offset + extranonce2.len())
            .ok_or(QualificationError::StagedPayloadMismatch)?
            .copy_from_slice(&extranonce2);
        // Fold the bytes that were actually staged, not a mutable later job's
        // coinbase parts or Merkle branch list.
        let branch_bytes = self
            .payload
            .bytes()
            .get(padded_length..)
            .ok_or(QualificationError::StagedPayloadMismatch)?;
        let branches = branch_bytes.chunks_exact(32);
        if !branches.remainder().is_empty()
            || branches.len() != usize::from(self.payload.merkle_count())
        {
            return Err(QualificationError::StagedPayloadMismatch);
        }
        let mut merkle_root = sha256d(&coinbase);
        for branch in branches {
            let mut branch_hash = [0; 32];
            branch_hash.copy_from_slice(branch);
            merkle_root = compute_merkle_root(&merkle_root, &[branch_hash]);
        }
        let canonical_nonce = nonce_word.swap_bytes();
        let header = build_block_header(
            full_version,
            &self.previous_header_hash,
            &merkle_root,
            self.ntime,
            self.nbits,
            canonical_nonce,
        );
        let mut hash_be = sha256d(&header);
        hash_be.reverse();
        Ok(QualifiedHeader {
            header,
            hash_be,
            extranonce2,
            canonical_nonce,
            full_version,
            meets_pool_target: hash_be <= self.share_target,
        })
    }
}

#[cfg(test)]
#[path = "s23e_u2h_mining_work_tests.rs"]
mod tests;
