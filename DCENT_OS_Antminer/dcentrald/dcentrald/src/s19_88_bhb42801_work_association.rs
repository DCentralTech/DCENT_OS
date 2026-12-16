// SPDX-License-Identifier: GPL-3.0-only
//! Associate an unrolled BHB42801 job envelope with a captured candidate.
//!
//! The capture owner supplies current generation, chain and history metadata.
//! A successful reconstruction is CPU evidence for that input.

#![forbid(unsafe_code)]

use std::{collections::btree_map::Entry, collections::BTreeMap, sync::Arc};

use dcentrald_hal::{
    s19_88_bhb42801_work::{
        decode_candidate, decode_history_row, Candidate, CandidateError, HistoryRow,
        ReturnFifoCount,
    },
    s19_xp_hydro_work::{decode_job, WorkError},
};
use dcentrald_stratum::{
    types::JobTemplate,
    v1::job::{build_block_header, build_coinbase, compute_merkle_root, sha256d},
    work::reverse_endianness_per_word_pub,
    work_domain::WorkGeneration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CaptureBinding {
    pub(crate) generation: WorkGeneration,
    pub(crate) chain_selector: u8,
    pub(crate) history_index: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AssociationError {
    JobFormat(WorkError),
    UnboundJob,
    UnsupportedVersionRolling,
    EnvelopeMismatch,
    CandidateFormat(CandidateError),
    StaleGeneration,
    HistoryBindingMismatch,
    HistoryJobMismatch,
    HistoryVersionMismatch,
    DispatchNonce2Width,
    DispatchNonce2Mismatch,
    HistorySlotOccupied,
    HistorySlotUnowned,
    ForeignDispatch,
    HistoryRetiring,
    DrainNotStarted,
    ProducerUnfenced,
    ReturnFifoUnavailable,
    ReturnFifoPending,
    HostWorkPending,
}

pub(crate) struct WorkAssociation<'a> {
    job: &'a JobTemplate,
    numeric_job_id: u32,
    binding: CaptureBinding,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct QualifiedHeader {
    pub(crate) bytes: [u8; 80],
    pub(crate) hash_be: [u8; 32],
    pub(crate) meets_pool_target: bool,
}

impl<'a> WorkAssociation<'a> {
    pub(crate) fn bind(
        job: &'a JobTemplate,
        packet: &[u8],
        chain_selector: u8,
        history_index: u16,
    ) -> Result<Self, AssociationError> {
        if job.work_generation == WorkGeneration::UNTRACKED
            || job.job_id.is_empty()
            || job.is_flush_only()
            || job.merkle_root != [0; 32]
            || chain_selector > 0x0f
            || history_index > 0x7fff
        {
            return Err(AssociationError::UnboundJob);
        }
        // BHB42801 uses the same validated 0x60 envelope layout and CRC
        // tables. Its return supplies its own semantics, including version.
        let envelope = decode_job(packet).map_err(AssociationError::JobFormat)?;
        if job.version_mask != 0 || envelope.fields.rolling.is_some() {
            return Err(AssociationError::UnsupportedVersionRolling);
        }
        let coinbase = envelope.coinbase();
        let first_end = job.coinbase1.len();
        let nonce2_offset = usize::from(envelope.nonce2_offset());
        let nonce2_width = usize::from(envelope.nonce2_width());
        if envelope.fields.version != job.version
            || envelope.fields.pool_previous_hash != job.prev_block_hash
            || envelope.fields.ntime != job.ntime
            || envelope.fields.nbits != job.nbits
            || nonce2_width != job.extranonce2_size
            || coinbase.get(..first_end) != Some(job.coinbase1.as_slice())
            || coinbase.get(first_end..nonce2_offset) != Some(job.extranonce1.as_slice())
            || coinbase.get(nonce2_offset + nonce2_width..) != Some(job.coinbase2.as_slice())
            || !envelope
                .merkle_branch_bytes()
                .iter()
                .eq(job.merkle_branches.iter().flatten())
        {
            return Err(AssociationError::EnvelopeMismatch);
        }
        Ok(Self {
            job,
            numeric_job_id: envelope.fields.job_id,
            binding: CaptureBinding {
                generation: job.work_generation,
                chain_selector,
                history_index,
            },
        })
    }

    pub(crate) fn qualify(
        &self,
        record: &[u8],
        history: &[u8; 64],
        capture: CaptureBinding,
        current_generation: WorkGeneration,
    ) -> Result<QualifiedHeader, AssociationError> {
        self.check_generation(capture.generation)?;
        self.check_generation(current_generation)?;
        let candidate = decode_candidate(record).map_err(AssociationError::CandidateFormat)?;
        if capture != self.binding {
            return Err(AssociationError::HistoryBindingMismatch);
        }
        let history = decode_history_row(history);
        self.check_capture(candidate, history)?;
        Ok(self.reconstruct(candidate, history))
    }

    fn check_generation(&self, generation: WorkGeneration) -> Result<(), AssociationError> {
        if generation != self.binding.generation {
            return Err(AssociationError::StaleGeneration);
        }
        Ok(())
    }

    fn check_capture(
        &self,
        candidate: Candidate,
        history: HistoryRow,
    ) -> Result<(), AssociationError> {
        if candidate.chain_selector != self.binding.chain_selector
            || candidate.history_index != self.binding.history_index
        {
            return Err(AssociationError::HistoryBindingMismatch);
        }
        if history.numeric_job_id != self.numeric_job_id {
            return Err(AssociationError::HistoryJobMismatch);
        }
        if history.version != self.job.version {
            return Err(AssociationError::HistoryVersionMismatch);
        }
        Ok(())
    }

    fn reconstruct(&self, candidate: Candidate, history: HistoryRow) -> QualifiedHeader {
        let mut previous_header_hash = self.job.prev_block_hash;
        reverse_endianness_per_word_pub(&mut previous_header_hash);
        let coinbase = build_coinbase(
            &self.job.coinbase1,
            &self.job.extranonce1,
            &history.nonce2_word[..self.job.extranonce2_size],
            &self.job.coinbase2,
        );
        let merkle_root = compute_merkle_root(&sha256d(&coinbase), &self.job.merkle_branches);
        let bytes = build_block_header(
            history.version,
            &previous_header_hash,
            &merkle_root,
            self.job.ntime,
            self.job.nbits,
            candidate.nonce,
        );
        let mut hash_be = sha256d(&bytes);
        hash_be.reverse();
        QualifiedHeader {
            bytes,
            hash_be,
            meets_pool_target: hash_be <= self.job.share_target,
        }
    }
}

struct PublishedDispatch<'job> {
    association: WorkAssociation<'job>,
    assigned_nonce2: [u8; 8],
    identity: Arc<()>,
}

/// An immutable candidate and history snapshot for one observed dispatch.
pub(crate) struct PinnedCandidate {
    candidate: Candidate,
    history: HistoryRow,
    identity: Arc<()>,
}

#[derive(Default, PartialEq, Eq)]
enum Retirement {
    #[default]
    Active,
    AwaitingProducer,
    AwaitingFifo,
    AwaitingFifoAfterEmpty,
    AwaitingConsumer,
}

/// Offline model of one continuous history lifetime. The rooted stock CPU
/// readers use one base for the 15-bit slot, independently of the chain.
/// Keep that slot occupied for this lifetime. A new hardware lifetime needs
/// independent evidence that the old work and replies have drained.
#[derive(Default)]
pub(crate) struct DispatchHistory<'job> {
    slots: BTreeMap<u16, PublishedDispatch<'job>>,
    retirement: Retirement,
}

impl<'job> DispatchHistory<'job> {
    /// Register an already observed fixed-nonce2 dispatch. The assigned bytes
    /// are supplied by the publisher independently of the history readback.
    pub(crate) fn publish(
        &mut self,
        association: WorkAssociation<'job>,
        assigned_nonce2: &[u8],
    ) -> Result<(), AssociationError> {
        self.check_active()?;
        if assigned_nonce2.len() != association.job.extranonce2_size {
            return Err(AssociationError::DispatchNonce2Width);
        }
        let Entry::Vacant(entry) = self.slots.entry(association.binding.history_index) else {
            return Err(AssociationError::HistorySlotOccupied);
        };
        let mut nonce2 = [0; 8];
        nonce2[..assigned_nonce2.len()].copy_from_slice(assigned_nonce2);
        entry.insert(PublishedDispatch {
            association,
            assigned_nonce2: nonce2,
            identity: Arc::new(()),
        });
        Ok(())
    }

    /// Pin the validated return and owned history bytes in a single snapshot.
    pub(crate) fn capture(
        &self,
        record: &[u8],
        history: &[u8; 64],
        generation: WorkGeneration,
    ) -> Result<PinnedCandidate, AssociationError> {
        self.check_active()?;
        let candidate = decode_candidate(record).map_err(AssociationError::CandidateFormat)?;
        let publication = self.publication(candidate.history_index)?;
        let row = decode_history_row(history);
        publication.association.check_generation(generation)?;
        publication.association.check_capture(candidate, row)?;
        let width = publication.association.job.extranonce2_size;
        if row.nonce2_word[..width] != publication.assigned_nonce2[..width] {
            return Err(AssociationError::DispatchNonce2Mismatch);
        }
        Ok(PinnedCandidate {
            candidate,
            history: row,
            identity: Arc::clone(&publication.identity),
        })
    }

    pub(crate) fn qualify(
        &self,
        capture: PinnedCandidate,
        generation: WorkGeneration,
    ) -> Result<QualifiedHeader, AssociationError> {
        let publication = self.publication(capture.candidate.history_index)?;
        if !Arc::ptr_eq(&capture.identity, &publication.identity) {
            return Err(AssociationError::ForeignDispatch);
        }
        publication.association.check_generation(generation)?;
        Ok(publication
            .association
            .reconstruct(capture.candidate, capture.history))
    }

    /// Stop modeled dispatch publication and capture. Existing pinned work can finish.
    pub(crate) fn begin_retirement(&mut self) -> Result<(), AssociationError> {
        self.check_active()?;
        self.retirement = Retirement::AwaitingProducer;
        Ok(())
    }

    /// Record the offline producer's independent assurance that old work can
    /// emit no future replies. The stock count field cannot supply this event.
    pub(crate) fn observe_modeled_producer_quiescence(&mut self) -> Result<(), AssociationError> {
        if self.retirement == Retirement::Active {
            return Err(AssociationError::DrainNotStarted);
        }
        self.retirement = Retirement::AwaitingFifo;
        Ok(())
    }

    /// Observe a fresh stock count after the producer has quiesced. A read
    /// failure invalidates the sample. New arrivals after an empty count
    /// also invalidate the producer fence.
    pub(crate) fn observe_return_fifo_count(
        &mut self,
        raw: Option<u32>,
    ) -> Result<ReturnFifoCount, AssociationError> {
        match self.retirement {
            Retirement::Active => return Err(AssociationError::DrainNotStarted),
            Retirement::AwaitingProducer => return Err(AssociationError::ProducerUnfenced),
            Retirement::AwaitingFifo
            | Retirement::AwaitingFifoAfterEmpty
            | Retirement::AwaitingConsumer => {}
        }
        let saw_empty = matches!(
            self.retirement,
            Retirement::AwaitingFifoAfterEmpty | Retirement::AwaitingConsumer
        );
        let Some(raw) = raw else {
            self.retirement = if saw_empty {
                Retirement::AwaitingFifoAfterEmpty
            } else {
                Retirement::AwaitingFifo
            };
            return Err(AssociationError::ReturnFifoUnavailable);
        };
        let count = ReturnFifoCount::from_register(raw);
        self.retirement = if count.is_empty() {
            Retirement::AwaitingConsumer
        } else if saw_empty {
            Retirement::AwaitingProducer
        } else {
            Retirement::AwaitingFifo
        };
        Ok(count)
    }

    /// Retire only after the modeled consumer accounts for all queued and
    /// in-flight work, including work already removed from its queue.
    pub(crate) fn finish_retirement(
        &mut self,
        host_outstanding: usize,
    ) -> Result<(), AssociationError> {
        match self.retirement {
            Retirement::Active => return Err(AssociationError::DrainNotStarted),
            Retirement::AwaitingProducer => return Err(AssociationError::ProducerUnfenced),
            Retirement::AwaitingFifo | Retirement::AwaitingFifoAfterEmpty => {
                return Err(AssociationError::ReturnFifoPending);
            }
            Retirement::AwaitingConsumer => {}
        }
        if host_outstanding != 0 {
            return Err(AssociationError::HostWorkPending);
        }
        self.slots.clear();
        self.retirement = Retirement::Active;
        Ok(())
    }

    fn check_active(&self) -> Result<(), AssociationError> {
        if self.retirement != Retirement::Active {
            return Err(AssociationError::HistoryRetiring);
        }
        Ok(())
    }

    fn publication(&self, slot: u16) -> Result<&PublishedDispatch<'job>, AssociationError> {
        self.slots
            .get(&slot)
            .ok_or(AssociationError::HistorySlotUnowned)
    }
}
