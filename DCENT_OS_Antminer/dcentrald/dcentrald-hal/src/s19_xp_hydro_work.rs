// SPDX-License-Identifier: GPL-3.0-only
//! Pure HHB56XXX work formats from rooted 20240923 Zynq bmminer c62d0dda….
//!
//! The CPU-side job envelope at 0x44088/0x44320, the downstream DMA bytes at
//! 0x5c3a8, and the four-word return at 0x5d384 are distinct interfaces.
//! The captured plug word selects one of the static lookup tables at 0x54104.
//! These functions interpret or construct ordinary bytes only.

#![forbid(unsafe_code)]

use crate::s23e_u2h_work::{decode_fifo_reply, FifoReply, FifoReplyError};
use dcentrald_common::{bm1391_stock_work::bm1391_stock_job_crc16, sha256_pad_message};

const JOB_HEADER: u8 = 0x52;
const JOB_PREFIX_BYTES: usize = 0x60;
const CRC_BYTES: usize = 2;
const BRANCH_BYTES: usize = 32;
const MAX_CHECKSUM_PREFIX: usize = u16::MAX as usize;
const MAX_COINBASE: usize = u8::MAX as usize * 64 - 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionRolling {
    pub count: u32,
    pub mask: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobFields {
    pub sequence: u8,
    /// Stock bit 0 records a change in the producer's numeric job ID.
    pub job_id_changed: bool,
    pub ticket_setting: Option<u8>,
    pub job_id: u32,
    pub version: u32,
    pub pool_previous_hash: [u8; 32],
    pub ntime: u32,
    pub nbits: u32,
    pub rolling: Option<VersionRolling>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkError {
    Length,
    WrongHeader(u8),
    Checksum,
    CoinbaseSize,
    Nonce2Span,
    Nonce2SeedTail,
    ReturnLength,
    Fifo(FifoReplyError),
}

#[derive(Debug, PartialEq, Eq)]
pub struct JobEnvelope<'a> {
    pub fields: JobFields,
    coinbase: &'a [u8],
    merkle_branch_bytes: &'a [u8],
    nonce2_offset: u16,
    nonce2_width: u8,
    nonce2_seed_word: [u8; 8],
}

impl<'a> JobEnvelope<'a> {
    pub fn coinbase(&self) -> &'a [u8] {
        self.coinbase
    }

    pub fn merkle_branch_bytes(&self) -> &'a [u8] {
        self.merkle_branch_bytes
    }

    pub fn nonce2_width(&self) -> u8 {
        self.nonce2_width
    }

    pub fn nonce2_offset(&self) -> u16 {
        self.nonce2_offset
    }

    pub fn nonce2_seed_word(&self) -> [u8; 8] {
        self.nonce2_seed_word
    }

    /// Stock 0x5c3a8 pads the original coinbase before appending its Merkle
    /// branches. The nonce2 seed travels separately from those bytes.
    pub fn dma_payload(&self) -> DmaPayload {
        let mut bytes = sha256_pad_message(self.coinbase).expect("checked bounded coinbase");
        let blocks = (bytes.len() / 64) as u32;
        let coinbase_layout =
            (u32::from(self.nonce2_offset) << 16) | (u32::from(self.nonce2_width) << 8) | blocks;
        bytes.extend_from_slice(self.merkle_branch_bytes);
        DmaPayload {
            bytes,
            coinbase_layout,
            merkle_branch_count: (self.merkle_branch_bytes.len() / BRANCH_BYTES) as u16,
            nonce2_seed_word: self.nonce2_seed_word,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct DmaPayload {
    pub bytes: Vec<u8>,
    pub coinbase_layout: u32,
    pub merkle_branch_count: u16,
    pub nonce2_seed_word: [u8; 8],
}

/// Encode the stock CPU job envelope. The stock builder overlays the allocated
/// nonce2 bytes on an eight-byte word copied from the original coinbase at
/// the supplied offset. Padding outside the known header fields is zeroed.
pub fn encode_job(
    fields: JobFields,
    coinbase: &[u8],
    nonce2_offset: u16,
    nonce2_seed: &[u8],
    merkle_branches: &[[u8; BRANCH_BYTES]],
) -> Result<Vec<u8>, WorkError> {
    let branch_len = merkle_branches
        .len()
        .checked_mul(BRANCH_BYTES)
        .ok_or(WorkError::Length)?;
    let prefix_len = checked_layout(coinbase.len(), branch_len)?;
    let mut seed_word = coinbase_seed_word(coinbase, nonce2_offset, nonce2_seed.len())?;
    seed_word[..nonce2_seed.len()].copy_from_slice(nonce2_seed);

    let mut packet = Vec::with_capacity(prefix_len + CRC_BYTES);
    packet.resize(JOB_PREFIX_BYTES, 0);
    packet[0] = JOB_HEADER;
    packet[4..8].copy_from_slice(&((prefix_len + CRC_BYTES - 8) as u32).to_le_bytes());
    packet[8] = fields.sequence;
    packet[9] = u8::from(fields.job_id_changed) | (u8::from(fields.ticket_setting.is_some()) << 1);
    packet[0x0a] = fields.ticket_setting.unwrap_or(0);
    packet[0x0c..0x10].copy_from_slice(&fields.job_id.to_le_bytes());
    packet[0x10..0x14].copy_from_slice(&fields.version.to_be_bytes());
    packet[0x14..0x34].copy_from_slice(&fields.pool_previous_hash);
    packet[0x34..0x38].copy_from_slice(&fields.ntime.to_be_bytes());
    packet[0x38..0x3c].copy_from_slice(&fields.nbits.to_be_bytes());
    packet[0x3c..0x3e].copy_from_slice(&(coinbase.len() as u16).to_le_bytes());
    packet[0x3e..0x40].copy_from_slice(&nonce2_offset.to_le_bytes());
    packet[0x40..0x42].copy_from_slice(&(nonce2_seed.len() as u16).to_le_bytes());
    packet[0x42..0x44].copy_from_slice(&(merkle_branches.len() as u16).to_le_bytes());
    packet[0x48..0x50].copy_from_slice(&seed_word);
    if let Some(rolling) = fields.rolling {
        packet[0x50] = 1;
        packet[0x54..0x58].copy_from_slice(&rolling.count.to_le_bytes());
        packet[0x58..0x5c].copy_from_slice(&rolling.mask.to_le_bytes());
    }
    packet.extend_from_slice(coinbase);
    for branch in merkle_branches {
        packet.extend_from_slice(branch);
    }
    // All 256 pairs of the HHB56 tables at 0x9652c/0x9662c match the
    // established Modbus polynomial, initial state, and little-endian store.
    packet.extend_from_slice(&bm1391_stock_job_crc16(&packet).to_le_bytes());
    Ok(packet)
}

pub fn decode_job(packet: &[u8]) -> Result<JobEnvelope<'_>, WorkError> {
    if packet.len() < JOB_PREFIX_BYTES + CRC_BYTES || packet.len() > MAX_CHECKSUM_PREFIX + CRC_BYTES
    {
        return Err(WorkError::Length);
    }
    if packet[0] != JOB_HEADER {
        return Err(WorkError::WrongHeader(packet[0]));
    }
    let read16 = |at| u16::from_le_bytes(packet[at..at + 2].try_into().unwrap());
    let read32 = |at| u32::from_le_bytes(packet[at..at + 4].try_into().unwrap());
    let network32 = |at| u32::from_be_bytes(packet[at..at + 4].try_into().unwrap());
    let coinbase_len = usize::from(read16(0x3c));
    let merkle_len = usize::from(read16(0x42)) * BRANCH_BYTES;
    let prefix_len = checked_layout(coinbase_len, merkle_len)?;
    if packet.len() != prefix_len + CRC_BYTES || read32(4) as usize != packet.len() - 8 {
        return Err(WorkError::Length);
    }
    if bm1391_stock_job_crc16(&packet[..prefix_len]) != read16(prefix_len) {
        return Err(WorkError::Checksum);
    }
    let coinbase_end = JOB_PREFIX_BYTES + coinbase_len;
    let coinbase = &packet[JOB_PREFIX_BYTES..coinbase_end];
    let nonce2_offset = read16(0x3e);
    let nonce2_width = usize::from(read16(0x40));
    let mut expected_word = coinbase_seed_word(coinbase, nonce2_offset, nonce2_width)?;
    let nonce2_seed_word: [u8; 8] = packet[0x48..0x50].try_into().unwrap();
    expected_word[..nonce2_width].copy_from_slice(&nonce2_seed_word[..nonce2_width]);
    if expected_word != nonce2_seed_word {
        return Err(WorkError::Nonce2SeedTail);
    }
    Ok(JobEnvelope {
        fields: JobFields {
            sequence: packet[8],
            job_id_changed: packet[9] & 1 != 0,
            ticket_setting: (packet[9] & 2 != 0).then_some(packet[0x0a]),
            job_id: read32(0x0c),
            version: network32(0x10),
            pool_previous_hash: packet[0x14..0x34].try_into().unwrap(),
            ntime: network32(0x34),
            nbits: network32(0x38),
            rolling: (packet[0x50] != 0).then(|| VersionRolling {
                count: read32(0x54),
                mask: read32(0x58),
            }),
        },
        coinbase,
        merkle_branch_bytes: &packet[coinbase_end..prefix_len],
        nonce2_offset,
        nonce2_width: nonce2_width as u8,
        nonce2_seed_word,
    })
}

fn checked_layout(coinbase_len: usize, merkle_len: usize) -> Result<usize, WorkError> {
    if coinbase_len > MAX_COINBASE {
        return Err(WorkError::CoinbaseSize);
    }
    // The 96-byte job prefix is longer than the maximum SHA-256 pad, so
    // bounding the checksum prefix also bounds the padded DMA payload.
    (JOB_PREFIX_BYTES + coinbase_len)
        .checked_add(merkle_len)
        .filter(|prefix| *prefix <= MAX_CHECKSUM_PREFIX)
        .ok_or(WorkError::Length)
}

fn coinbase_seed_word(coinbase: &[u8], offset: u16, width: usize) -> Result<[u8; 8], WorkError> {
    if !(1..=8).contains(&width) {
        return Err(WorkError::Nonce2Span);
    }
    let start = usize::from(offset);
    coinbase
        .get(start..start + 8)
        .ok_or(WorkError::Nonce2Span)
        .map(|span| span.try_into().unwrap())
}

/// Interpret a complete captured 16-byte return with the established
/// four-word classifier. A sibling two-word response cannot enter this path.
pub fn decode_return(record: &[u8]) -> Result<FifoReply, WorkError> {
    let bytes: &[u8; 16] = record.try_into().map_err(|_| WorkError::ReturnLength)?;
    let words =
        std::array::from_fn(|i| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap()));
    decode_fifo_reply(words).map_err(WorkError::Fifo)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StockTable {
    V9,
    T9,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FifoLayout {
    pub table: StockTable,
    pub return_offsets: [u32; 4],
    pub count_offset: u32,
    pub control_offset: u32,
}

/// Project the stock 0x53570 selector and 0x54104 lookup from an already
/// captured plug word. This describes the file-backed offsets and does not
/// infer which connector is present or obtain any current-boot proof.
pub fn captured_fifo_layout(plug_word: u32) -> Option<FifoLayout> {
    match plug_word {
        0 => None,
        0x8000_0000.. => Some(FifoLayout {
            table: StockTable::T9,
            return_offsets: [0x10, 0x18, 0x10, 0x18],
            count_offset: 0x1c,
            control_offset: 0x20,
        }),
        _ => Some(FifoLayout {
            table: StockTable::V9,
            return_offsets: [0x10, 0x14, 0x10, 0x14],
            count_offset: 0x18,
            control_offset: 0x1c,
        }),
    }
}
