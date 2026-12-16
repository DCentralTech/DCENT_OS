// SPDX-License-Identifier: GPL-3.0-only
//! Test-only journal replay for the S23e U2H captured-history boundary.
//!
//! Exact cminer d334bd6c6307fa83121571c02c64c99eff29590e6c8de1945a5d77470c7beff1:
//! 0x53378 supplies offsets 0/8/12, 0x52c1c/0x52c4c read index*64,
//! and 0x505e8 extracts a fifteen-bit index. Word +4 has no assigned S23e
//! meaning here; the returned version remains in the separate FIFO record.
//!
//! Completion below means a supplied journal observation matched staged
//! bytes. It proves no physical write, barrier, RUN state, drain or retirement.
//! Each explicit isolated-capture constructor creates a separate replay owner;
//! changing a pool generation or acknowledging a return never frees a slot.
//! There is deliberately no retirement constructor from time or empty queues.

#![forbid(unsafe_code)]

use super::{CapturedHistory, PreparedJob, QualificationError, QualifiedHeader, WorkGeneration};
use dcentrald_hal::s23e_u2h_work::{decode_fifo_reply, FifoKind, FifoReplyError};
use dcentrald_stratum::{
    types::ValidShare, v1::difficulty::hash_to_difficulty, work::bip310_version_bits,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const HISTORY_ENTRY_BYTES: usize = 64;
const HISTORY_SLOTS: usize = 1 << 15;
const HISTORY_BYTES: usize = HISTORY_SLOTS * HISTORY_ENTRY_BYTES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ReplayError {
    WrongEntryLength,
    SlotOutOfRange,
    EntryOutsideBacking,
    InvalidLimits,
    EmptyPublication,
    ContextMismatch,
    DuplicateChain,
    MetadataTooLarge,
    SlotAlreadyUsed,
    PublicationCapacity,
    PayloadCapacity,
    ReturnCapacity,
    ForeignReceipt,
    UnknownReceipt,
    WrongPublicationState,
    CompletionMismatch,
    Fifo(FifoReplyError),
    NotNonce,
    SlotMismatch,
    UnknownPublication,
    IncompletePublication,
    FailedPublication,
    JobWordMismatch,
    ChainNotPublished,
    Header(QualificationError),
    BelowPoolTarget,
    DuplicatePoolHeader,
    AlreadyAcknowledged,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HistoryEntry {
    pub(super) raw: [u8; HISTORY_ENTRY_BYTES],
    pub(super) job_word: u32,
    pub(super) nonce2: u64,
}

pub(super) fn decode_history_entry(raw: &[u8]) -> Result<HistoryEntry, ReplayError> {
    let raw: [u8; HISTORY_ENTRY_BYTES] =
        raw.try_into().map_err(|_| ReplayError::WrongEntryLength)?;
    Ok(HistoryEntry {
        job_word: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        nonce2: u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]),
        raw,
    })
}

pub(super) fn select_history_entry(backing: &[u8], slot: u16) -> Result<HistoryEntry, ReplayError> {
    // A larger DDR capture must not turn a job-buffer address into a table slot.
    if usize::from(slot) >= HISTORY_SLOTS {
        return Err(ReplayError::SlotOutOfRange);
    }
    let offset = usize::from(slot) * HISTORY_ENTRY_BYTES;
    let raw = backing
        .get(offset..offset + HISTORY_ENTRY_BYTES)
        .ok_or(ReplayError::EntryOutsideBacking)?;
    decode_history_entry(raw)
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ReplayLimits {
    pub(super) publications: usize,
    pub(super) returns: usize,
    pub(super) retained_payload_bytes: usize,
}

#[derive(Debug, Clone)]
pub(super) struct PublicationReceipt {
    owner: Arc<()>,
    sequence: u64,
}

#[derive(Debug, Clone)]
pub(super) struct ReturnReceipt {
    owner: Arc<()>,
    sequence: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PublicationState {
    Pending,
    Complete,
    Failed,
}

#[derive(Debug)]
struct Publication {
    job_word: u32,
    prepared: BTreeMap<u8, PreparedJob>,
    state: PublicationState,
}

#[derive(Debug)]
pub(super) struct QualifiedObservation {
    pub(super) publication_sequence: u64,
    pub(super) header: QualifiedHeader,
    pub(super) duplicate: bool,
    chain_selector: u8,
}

#[derive(Debug)]
pub(super) struct RetainedReturn {
    pub(super) raw_fifo: [u32; 4],
    pub(super) captured_slot: u16,
    pub(super) history: HistoryEntry,
    pub(super) resolution: Result<QualifiedObservation, ReplayError>,
    pub(super) acknowledged: bool,
}

type SeenKey = (u64, u8, u64, u32, u16);

pub(super) struct OfflinePublicationLedger {
    owner: Arc<()>,
    limits: ReplayLimits,
    retained_payload_bytes: usize,
    publications: Vec<Publication>,
    // Global FPGA history slots, shared by all chains in a publication.
    slots: BTreeMap<u16, u64>,
    returns: Vec<RetainedReturn>,
    seen: BTreeSet<SeenKey>,
    delivered_headers: BTreeSet<(u64, u64, [u8; 80])>,
}

fn same_context(left: &PreparedJob, right: &PreparedJob) -> bool {
    left.generation == right.generation
        && left.job_id == right.job_id
        && left.history_index == right.history_index
        && left.payload == right.payload
        && left.coinbase_length == right.coinbase_length
        && left.extranonce2_size == right.extranonce2_size
        && left.previous_header_hash == right.previous_header_hash
        && left.version == right.version
        && left.version_mask == right.version_mask
        && left.ntime == right.ntime
        && left.nbits == right.nbits
        && left.share_target == right.share_target
        && left.pool_target_difficulty.to_bits() == right.pool_target_difficulty.to_bits()
}

impl OfflinePublicationLedger {
    /// Select an explicitly isolated input journal, never infer a device reset
    /// from a new numeric pool generation. Receipts cannot cross replay owners.
    pub(super) fn new_isolated_capture(limits: ReplayLimits) -> Result<Self, ReplayError> {
        if limits.publications == 0
            || limits.publications > HISTORY_SLOTS
            || limits.returns == 0
            || limits.returns > 65_536
            || limits.retained_payload_bytes == 0
            || limits.retained_payload_bytes > 64 * 1024 * 1024
        {
            return Err(ReplayError::InvalidLimits);
        }
        Ok(Self {
            owner: Arc::new(()),
            limits,
            retained_payload_bytes: 0,
            publications: Vec::new(),
            slots: BTreeMap::new(),
            returns: Vec::new(),
            seen: BTreeSet::new(),
            delivered_headers: BTreeSet::new(),
        })
    }

    /// Retain immutable metadata before a completion observation. A broadcast
    /// may bind several chains to one global slot, with identical job context.
    pub(super) fn stage(
        &mut self,
        job_word: u32,
        prepared: Vec<PreparedJob>,
    ) -> Result<PublicationReceipt, ReplayError> {
        let first = prepared.first().ok_or(ReplayError::EmptyPublication)?;
        let slot = first.history_index;
        if usize::from(slot) >= HISTORY_SLOTS {
            return Err(ReplayError::SlotOutOfRange);
        }
        if self.slots.contains_key(&slot) {
            return Err(ReplayError::SlotAlreadyUsed);
        }
        if self.publications.len() == self.limits.publications {
            return Err(ReplayError::PublicationCapacity);
        }
        let mut chains = BTreeSet::new();
        let mut charge = 0usize;
        for job in &prepared {
            if !same_context(first, job) {
                return Err(ReplayError::ContextMismatch);
            }
            if !chains.insert(job.chain_selector) {
                return Err(ReplayError::DuplicateChain);
            }
            if job.job_id.len() > 1024 {
                return Err(ReplayError::MetadataTooLarge);
            }
            charge = charge
                .checked_add(job.payload.bytes().len())
                .and_then(|n| n.checked_add(job.job_id.len()))
                .ok_or(ReplayError::PayloadCapacity)?;
        }
        let total = self
            .retained_payload_bytes
            .checked_add(charge)
            .ok_or(ReplayError::PayloadCapacity)?;
        if total > self.limits.retained_payload_bytes {
            return Err(ReplayError::PayloadCapacity);
        }
        let sequence = self.publications.len() as u64 + 1;
        self.publications.push(Publication {
            job_word,
            prepared: prepared
                .into_iter()
                .map(|job| (job.chain_selector, job))
                .collect(),
            state: PublicationState::Pending,
        });
        self.slots.insert(slot, sequence);
        self.retained_payload_bytes = total;
        Ok(PublicationReceipt {
            owner: self.owner.clone(),
            sequence,
        })
    }

    fn publication(&self, receipt: &PublicationReceipt) -> Result<&Publication, ReplayError> {
        if !Arc::ptr_eq(&self.owner, &receipt.owner) {
            return Err(ReplayError::ForeignReceipt);
        }
        let index = usize::try_from(receipt.sequence)
            .ok()
            .and_then(|sequence| sequence.checked_sub(1))
            .ok_or(ReplayError::UnknownReceipt)?;
        self.publications
            .get(index)
            .ok_or(ReplayError::UnknownReceipt)
    }

    /// A journal-only completion check. No hardware operation or retirement
    /// authority is manufactured by matching these supplied bytes and fields.
    pub(super) fn complete_for_replay(
        &mut self,
        receipt: &PublicationReceipt,
        observed_job_word: u32,
        observed_chains: &[u8],
        observed_payload: &[u8],
    ) -> Result<(), ReplayError> {
        let publication = self.publication(receipt)?;
        if publication.state != PublicationState::Pending {
            return Err(ReplayError::WrongPublicationState);
        }
        let chains: BTreeSet<_> = observed_chains.iter().copied().collect();
        if observed_job_word != publication.job_word
            || chains.len() != observed_chains.len()
            || chains != publication.prepared.keys().copied().collect()
            || publication
                .prepared
                .values()
                .any(|job| job.payload.bytes() != observed_payload)
        {
            return Err(ReplayError::CompletionMismatch);
        }
        self.publications[receipt.sequence as usize - 1].state = PublicationState::Complete;
        Ok(())
    }

    pub(super) fn fail_for_replay(
        &mut self,
        receipt: &PublicationReceipt,
    ) -> Result<(), ReplayError> {
        let publication = self.publication(receipt)?;
        if publication.state != PublicationState::Pending {
            return Err(ReplayError::WrongPublicationState);
        }
        self.publications[receipt.sequence as usize - 1].state = PublicationState::Failed;
        Ok(())
    }

    fn resolve(
        &self,
        raw_fifo: [u32; 4],
        slot: u16,
        history: &HistoryEntry,
        current_generation: WorkGeneration,
    ) -> Result<(u64, QualifiedHeader, SeenKey), ReplayError> {
        if usize::from(slot) >= HISTORY_SLOTS {
            return Err(ReplayError::SlotOutOfRange);
        }
        let reply = decode_fifo_reply(raw_fifo).map_err(ReplayError::Fifo)?;
        let FifoKind::Nonce {
            nonce_word,
            work_history_index,
        } = reply.kind
        else {
            return Err(ReplayError::NotNonce);
        };
        if work_history_index != slot {
            return Err(ReplayError::SlotMismatch);
        }
        let sequence = *self
            .slots
            .get(&slot)
            .ok_or(ReplayError::UnknownPublication)?;
        let publication = &self.publications[sequence as usize - 1];
        match publication.state {
            PublicationState::Pending => return Err(ReplayError::IncompletePublication),
            PublicationState::Failed => return Err(ReplayError::FailedPublication),
            PublicationState::Complete => {}
        }
        if history.job_word != publication.job_word {
            return Err(ReplayError::JobWordMismatch);
        }
        let prepared = publication
            .prepared
            .get(&reply.chain_selector)
            .ok_or(ReplayError::ChainNotPublished)?;
        let binding = CapturedHistory {
            generation: prepared.generation,
            job_id: prepared.job_id.clone(),
            chain_selector: reply.chain_selector,
            history_index: slot,
            nonce2: history.nonce2,
        };
        let header = prepared
            .qualify_capture(raw_fifo, &binding, current_generation)
            .map_err(ReplayError::Header)?;
        let key = (
            sequence,
            reply.chain_selector,
            history.nonce2,
            nonce_word,
            ((raw_fifo[2] >> 8) & 0xffff) as u16,
        );
        Ok((sequence, header, key))
    }

    /// Retain all raw bytes even when binding or CPU qualification rejects the
    /// observation. A capacity error consumes nothing and returns no receipt.
    pub(super) fn observe_return(
        &mut self,
        raw_fifo: [u32; 4],
        captured_slot: u16,
        raw_history: &[u8; HISTORY_ENTRY_BYTES],
        current_generation: WorkGeneration,
    ) -> Result<ReturnReceipt, ReplayError> {
        if self.returns.len() == self.limits.returns {
            return Err(ReplayError::ReturnCapacity);
        }
        let history = decode_history_entry(raw_history)?;
        let resolution = self
            .resolve(raw_fifo, captured_slot, &history, current_generation)
            .map(|(publication_sequence, header, key)| QualifiedObservation {
                publication_sequence,
                header,
                duplicate: !self.seen.insert(key),
                chain_selector: key.1,
            });
        let sequence = self.returns.len();
        self.returns.push(RetainedReturn {
            raw_fifo,
            captured_slot,
            history,
            resolution,
            acknowledged: false,
        });
        Ok(ReturnReceipt {
            owner: self.owner.clone(),
            sequence,
        })
    }

    pub(super) fn observation(
        &self,
        receipt: &ReturnReceipt,
    ) -> Result<&RetainedReturn, ReplayError> {
        if !Arc::ptr_eq(&self.owner, &receipt.owner) {
            return Err(ReplayError::ForeignReceipt);
        }
        self.returns
            .get(receipt.sequence)
            .ok_or(ReplayError::UnknownReceipt)
    }

    pub(super) fn acknowledge(&mut self, receipt: &ReturnReceipt) -> Result<(), ReplayError> {
        if self.observation(receipt)?.acknowledged {
            return Err(ReplayError::AlreadyAcknowledged);
        }
        self.returns[receipt.sequence].acknowledged = true;
        // Keep both raw custody and slot history. Ack is not retirement.
        Ok(())
    }

    /// Hand off a qualified return once to the test's local Stratum dispatcher.
    /// Deduplicate complete headers across chain and history-slot identities.
    pub(super) fn take_pool_share(
        &mut self,
        receipt: &ReturnReceipt,
        current_generation: WorkGeneration,
        worker_name: &str,
    ) -> Result<ValidShare, ReplayError> {
        let qualified = self
            .observation(receipt)?
            .resolution
            .as_ref()
            .map_err(Clone::clone)?;
        let prepared = &self.publications[qualified.publication_sequence as usize - 1].prepared
            [&qualified.chain_selector];
        if prepared.generation != current_generation {
            return Err(ReplayError::Header(
                QualificationError::SupersededGeneration,
            ));
        }
        if !qualified.header.meets_pool_target {
            return Err(ReplayError::BelowPoolTarget);
        }
        if qualified.duplicate {
            return Err(ReplayError::DuplicatePoolHeader);
        }
        let header = &qualified.header;
        let key = (
            current_generation.session,
            current_generation.job,
            header.header,
        );
        let difficulty = hash_to_difficulty(&header.hash_be);
        let share = ValidShare {
            work_generation: current_generation,
            pool_target_difficulty: prepared.pool_target_difficulty,
            worker_name: worker_name.to_owned(),
            job_id: prepared.job_id.clone(),
            extranonce2: hex::encode(&header.extranonce2),
            ntime: format!("{:08x}", prepared.ntime),
            nonce: format!("{:08x}", header.canonical_nonce),
            version_bits: bip310_version_bits(header.full_version, prepared.version_mask),
            version: header.full_version,
            achieved_difficulty: (difficulty.is_finite() && difficulty > 0.0).then_some(difficulty),
        };
        if !self.delivered_headers.insert(key) {
            return Err(ReplayError::DuplicatePoolHeader);
        }
        Ok(share)
    }
}

#[cfg(test)]
#[path = "s23e_u2h_publication_tests.rs"]
mod tests;
