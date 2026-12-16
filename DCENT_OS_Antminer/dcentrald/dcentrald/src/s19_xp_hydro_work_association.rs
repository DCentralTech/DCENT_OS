// SPDX-License-Identifier: GPL-3.0-only
//! CPU association of an HHB56XXX job envelope, DMA history row and FIFO return.
//!
//! Rooted 20240923 bmminer c62d0dda… reads numeric job ID, base version and
//! nonce2 at +0, +4 and +8 of a 64-byte row. The consumer at 0x3c274
//! uses the FIFO's 15-bit index. At 0x38f74 only the negotiated prefix of
//! the saved nonce2 word is placed in the coinbase.
//!
//! The caller supplies capture identity. A matching row cannot attest to
//! when the FPGA populated it or establish a safe hardware slot-reuse fence.

#![forbid(unsafe_code)]

use crate::s23e_u2h_mining_work::{
    CapturedHistory, PreparedJob, QualificationError, QualifiedHeader,
};
use dcentrald_hal::{
    s19_xp_hydro_capture::{CaptureError, HistoryView, JobBankDump},
    s19_xp_hydro_work as stock,
    s23e_u2h_work::FifoKind,
};
use dcentrald_stratum::{types::JobTemplate, work_domain::WorkGeneration};

const STOCK_HISTORY_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AssociationError {
    WorkFormat(stock::WorkError),
    HeaderQualification(QualificationError),
    JobEnvelopeMismatch,
    StaleGeneration,
    HistoryRowLength,
    HistorySlotMismatch,
    HistoryJobMismatch,
    HistoryVersionMismatch,
    NotNonce,
}

/// Generation, chain and row index supplied by the capture owner, separately
/// from the bytes obtained at that index in its DMA history view.
pub(crate) struct HistoryCapture<'a> {
    pub(crate) generation: WorkGeneration,
    pub(crate) chain_selector: u8,
    pub(crate) history_index: u16,
    pub(crate) bytes: &'a [u8],
}

/// One admitted template snapshot and its companion stock envelope identity.
#[derive(Debug)]
pub(crate) struct WorkAssociation {
    prepared: PreparedJob,
    generation: WorkGeneration,
    pool_job_id: String,
    numeric_job_id: u32,
    base_version: u32,
    chain_selector: u8,
    history_index: u16,
    nonce2_width: usize,
}

impl WorkAssociation {
    pub(crate) fn bind_job(
        job: &JobTemplate,
        envelope: &[u8],
        chain_selector: u8,
        history_index: u16,
    ) -> Result<Self, AssociationError> {
        let stock_job = stock::decode_job(envelope).map_err(AssociationError::WorkFormat)?;
        Self::bind_envelope(job, &stock_job, chain_selector, history_index)
    }

    fn bind_envelope(
        job: &JobTemplate,
        stock_job: &stock::JobEnvelope<'_>,
        chain_selector: u8,
        history_index: u16,
    ) -> Result<Self, AssociationError> {
        let prepared = PreparedJob::from_pool_job(job, chain_selector, history_index)
            .map_err(AssociationError::HeaderQualification)?;
        let fields = stock_job.fields;
        let offset = job.coinbase1.len() + job.extranonce1.len();
        let end = offset + job.extranonce2_size;
        let coinbase = stock_job.coinbase();
        let branches = job.merkle_branches.iter().flatten().copied();
        if fields.version != job.version
            || fields.pool_previous_hash != job.prev_block_hash
            || fields.ntime != job.ntime
            || fields.nbits != job.nbits
            || fields.rolling.map_or(0, |rolling| rolling.mask) != job.version_mask
            || usize::from(stock_job.nonce2_width()) != job.extranonce2_size
            || usize::from(stock_job.nonce2_offset()) != offset
            || coinbase.get(..job.coinbase1.len()) != Some(job.coinbase1.as_slice())
            || coinbase.get(job.coinbase1.len()..offset) != Some(job.extranonce1.as_slice())
            || coinbase.get(end..) != Some(job.coinbase2.as_slice())
            || !stock_job.merkle_branch_bytes().iter().copied().eq(branches)
        {
            return Err(AssociationError::JobEnvelopeMismatch);
        }
        Ok(Self {
            prepared,
            generation: job.work_generation,
            pool_job_id: job.job_id.clone(),
            numeric_job_id: fields.job_id,
            base_version: fields.version,
            chain_selector,
            history_index,
            nonce2_width: job.extranonce2_size,
        })
    }

    pub(crate) fn qualify_return(
        &self,
        record: &[u8],
        capture: HistoryCapture<'_>,
        current_generation: WorkGeneration,
    ) -> Result<QualifiedHeader, AssociationError> {
        if capture.generation != self.generation || current_generation != self.generation {
            return Err(AssociationError::StaleGeneration);
        }
        let fifo = stock::decode_return(record).map_err(AssociationError::WorkFormat)?;
        let FifoKind::Nonce {
            work_history_index, ..
        } = fifo.kind
        else {
            return Err(AssociationError::NotNonce);
        };
        if capture.history_index != self.history_index
            || work_history_index != self.history_index
            || capture.chain_selector != self.chain_selector
            || fifo.chain_selector != self.chain_selector
        {
            return Err(AssociationError::HistorySlotMismatch);
        }

        let row: &[u8; STOCK_HISTORY_BYTES] = capture
            .bytes
            .try_into()
            .map_err(|_| AssociationError::HistoryRowLength)?;
        if u32::from_le_bytes(row[0..4].try_into().unwrap()) != self.numeric_job_id {
            return Err(AssociationError::HistoryJobMismatch);
        }
        // Stock folds the return's shifted version into this network-order word.
        if u32::from_be_bytes(row[4..8].try_into().unwrap()) != self.base_version {
            return Err(AssociationError::HistoryVersionMismatch);
        }

        // The high bytes in the raw word do not form part of a short nonce2.
        // Normalize only those unused bytes before using the shared width check.
        let mut nonce2 = [0; 8];
        nonce2[..self.nonce2_width].copy_from_slice(&row[8..8 + self.nonce2_width]);
        let history = CapturedHistory {
            generation: self.generation,
            job_id: self.pool_job_id.clone(),
            chain_selector: self.chain_selector,
            history_index: self.history_index,
            nonce2: u64::from_le_bytes(nonce2),
        };
        self.prepared
            .qualify_capture(fifo.raw_words, &history, current_generation)
            .map_err(AssociationError::HeaderQualification)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PublicationError {
    Capture(CaptureError),
    Association(AssociationError),
}

pub(crate) struct FifoCapture<'a> {
    pub(crate) boot_id: [u8; 16],
    pub(crate) generation: WorkGeneration,
    pub(crate) bytes: &'a [u8],
}

/// Immutable capture-only publication. The reconciled dump cannot be swapped
/// after binding, and the return path selects its own bounded history row.
#[derive(Debug)]
pub(crate) struct CapturedPublication<'a> {
    association: WorkAssociation,
    history: HistoryView<'a>,
}

impl<'a> CapturedPublication<'a> {
    pub(crate) fn bind(
        job: &JobTemplate,
        envelope: &[u8],
        chain_selector: u8,
        history_index: u16,
        history: HistoryView<'a>,
        active_bank: JobBankDump<'_>,
    ) -> Result<Self, PublicationError> {
        let envelope = stock::decode_job(envelope)
            .map_err(AssociationError::WorkFormat)
            .map_err(PublicationError::Association)?;
        let association =
            WorkAssociation::bind_envelope(job, &envelope, chain_selector, history_index)
                .map_err(PublicationError::Association)?;
        history
            .verify_active_job(active_bank, &envelope)
            .map_err(PublicationError::Capture)?;
        Ok(Self {
            association,
            history,
        })
    }

    pub(crate) fn qualify(
        &self,
        fifo: FifoCapture<'_>,
        current_boot_id: [u8; 16],
        current_generation: WorkGeneration,
    ) -> Result<QualifiedHeader, PublicationError> {
        if fifo.boot_id != self.history.boot_id() || current_boot_id != self.history.boot_id() {
            return Err(PublicationError::Capture(CaptureError::WrongBoot));
        }
        let history_index = self.association.history_index;
        let row = self
            .history
            .row(history_index)
            .ok_or(PublicationError::Association(
                AssociationError::HistorySlotMismatch,
            ))?;
        let capture = HistoryCapture {
            generation: fifo.generation,
            chain_selector: self.association.chain_selector,
            history_index,
            bytes: row,
        };
        self.association
            .qualify_return(fifo.bytes, capture, current_generation)
            .map_err(PublicationError::Association)
    }
}
