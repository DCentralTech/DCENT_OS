// SPDX-License-Identifier: GPL-3.0-only
//! Pure work formats from the signed December 2022 BHB42801 stock image.
//!
//! The offsets in these functions describe held stock bytes and already
//! captured FIFO values. This module has no device or register I/O.

#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StockRegisterTable {
    ZeroBranch,
    NonzeroBranch,
}

impl StockRegisterTable {
    /// At 0x49d48 the stock reader obtains logical word 2. It selects
    /// the nonzero table when bit 31 is set; a zero word supplies no table.
    pub fn from_captured_plug_word(plug_word: u32) -> Option<Self> {
        match plug_word {
            0 => None,
            0x8000_0000.. => Some(Self::NonzeroBranch),
            _ => Some(Self::ZeroBranch),
        }
    }

    /// File-backed lookup at 0x4a8dc and logical 4/5/4/5 reads at 0x53b5c.
    /// The capture must supply the table identity.
    pub fn return_offsets(self) -> [usize; 4] {
        let second = match self {
            Self::ZeroBranch => 0x14,
            Self::NonzeroBranch => 0x18,
        };
        [0x10, second, 0x10, second]
    }

    /// The count helper at 0x53ad4 reads logical register 6.
    pub fn return_count_offset(self) -> usize {
        match self {
            Self::ZeroBranch => 0x18,
            Self::NonzeroBranch => 0x1c,
        }
    }
}

/// Count field read by the primary stock receiver. It is a momentary sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReturnFifoCount(u16);

impl ReturnFifoCount {
    /// The accessor at 0x53af4 retains bits 0 through 14.
    pub fn from_register(raw: u32) -> Self {
        Self((raw & 0x7fff) as u16)
    }

    /// The loop at 0x2d760 schedules one four-word record per two count units.
    pub fn complete_records(self) -> u16 {
        self.0 / 2
    }

    pub fn has_residual_unit(self) -> bool {
        self.0 & 1 != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub chain_selector: u8,
    pub history_index: u16,
    pub nonce: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateError {
    ReturnLength,
    MissingCandidateTag,
    MissingCandidateIndicator,
    RejectedStatusFlag,
}

/// Decode the candidate branch of the exact BHB42801 16-byte return.
pub fn decode_candidate(record: &[u8]) -> Result<Candidate, CandidateError> {
    let record: &[u8; 16] = record
        .try_into()
        .map_err(|_| CandidateError::ReturnLength)?;
    // The caller at 0x2d78c tests byte 3 before entering the nonce consumer.
    let tag = u16::from_le_bytes([record[2], record[3]]);
    if tag & 0x8000 == 0 {
        return Err(CandidateError::MissingCandidateTag);
    }
    // The consumer at 0x344b4 and 0x344dc checks these in this order.
    if record[0] & 0x80 == 0 {
        return Err(CandidateError::MissingCandidateIndicator);
    }
    if record[0] & 0x40 != 0 {
        return Err(CandidateError::RejectedStatusFlag);
    }
    Ok(Candidate {
        chain_selector: record[0] & 0x0f,
        history_index: tag & 0x7fff,
        // The queued ARM word is reversed at 0x14fb0/0x39808 before hashing.
        nonce: u32::from_be_bytes(record[4..8].try_into().unwrap()),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryRow {
    pub numeric_job_id: u32,
    pub version: u32,
    /// The pool's negotiated width determines how many initial bytes to use.
    pub nonce2_word: [u8; 8],
}

/// Parse the fields read by the 64-byte history helpers at 0x5313c,
/// 0x53180 and 0x530a4. The main loop saves the version from this row,
/// reverses it at 0x14b18–0x14b50 and hands it to the header builder.
pub fn decode_history_row(bytes: &[u8; 64]) -> HistoryRow {
    HistoryRow {
        numeric_job_id: u32::from_le_bytes(bytes[..4].try_into().unwrap()),
        version: u32::from_be_bytes(bytes[4..8].try_into().unwrap()),
        nonce2_word: bytes[8..16].try_into().unwrap(),
    }
}
