// SPDX-License-Identifier: GPL-3.0-only
//! Offline S23e U2H FR-1.8 work payload and captured FIFO reply format.
//!
//! Source observations: cminer d334bd6c6307fa83121571c02c64c99eff29590e6c8de1945a5d77470c7beff1,
//! work assembler 0x52ea4, layout fields 0x27c500, FIFO read order 0x52308,
//! and receive classification 0x505e8. These routines neither acquire FIFO
//! words nor issue register writes, physical addresses or run commands.

#![forbid(unsafe_code)]

use dcentrald_common::sha256_pad_message;

const MAX_COINBASE_BYTES: usize = u8::MAX as usize * 64 - 9;
const MAX_PAYLOAD_BYTES: usize = u16::MAX as usize;
const MERKLE_BRANCH_BYTES: usize = 32;

/// Bits owned by the three named stock coinbase layout fields.
pub const COINBASE_LAYOUT_FIELD_MASK: u32 = 0xffff_0fff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadError {
    Nonce2RequiresMoreThanEightBytes,
    CoinbaseExceedsBlockCount,
    PayloadExceedsJobLength,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobPayload {
    bytes: Vec<u8>,
    coinbase_blocks: u8,
    nonce2_len: u8,
    nonce2_offset: u16,
    merkle_count: u16,
}

impl JobPayload {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn length(&self) -> u16 {
        self.bytes.len() as u16
    }

    pub const fn coinbase_layout(&self) -> u32 {
        (self.nonce2_offset as u32) << 16
            | (self.nonce2_len as u32) << 8
            | self.coinbase_blocks as u32
    }

    pub const fn merkle_count(&self) -> u16 {
        self.merkle_count
    }
}

/// Assemble coinbase1, extranonce1, a zeroed nonce2 field and coinbase2.
/// Apply the shared SHA-256 message padding to that coinbase and append
/// the ordered Merkle branch bytes verbatim.
pub fn plan_job_payload(
    coinbase1: &[u8],
    extranonce1: &[u8],
    nonce2_len: u8,
    coinbase2: &[u8],
    merkle_branches: &[[u8; MERKLE_BRANCH_BYTES]],
) -> Result<JobPayload, PayloadError> {
    if nonce2_len > 8 {
        return Err(PayloadError::Nonce2RequiresMoreThanEightBytes);
    }
    let offset = coinbase1
        .len()
        .checked_add(extranonce1.len())
        .ok_or(PayloadError::CoinbaseExceedsBlockCount)?;
    let length = offset
        .checked_add(usize::from(nonce2_len))
        .and_then(|end| end.checked_add(coinbase2.len()))
        .filter(|length| *length <= MAX_COINBASE_BYTES)
        .ok_or(PayloadError::CoinbaseExceedsBlockCount)?;

    let mut coinbase = Vec::with_capacity(length);
    coinbase.extend_from_slice(coinbase1);
    coinbase.extend_from_slice(extranonce1);
    coinbase.resize(offset + usize::from(nonce2_len), 0);
    coinbase.extend_from_slice(coinbase2);
    let mut bytes = sha256_pad_message(&coinbase).ok_or(PayloadError::CoinbaseExceedsBlockCount)?;
    let coinbase_blocks = (bytes.len() / 64) as u8;
    if merkle_branches.len() > (MAX_PAYLOAD_BYTES - bytes.len()) / MERKLE_BRANCH_BYTES {
        return Err(PayloadError::PayloadExceedsJobLength);
    }
    for branch in merkle_branches {
        bytes.extend_from_slice(branch);
    }
    Ok(JobPayload {
        bytes,
        coinbase_blocks,
        nonce2_len,
        nonce2_offset: offset as u16,
        merkle_count: merkle_branches.len() as u16,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FifoKind {
    Register {
        value: u32,
    },
    Nonce {
        nonce_word: u32,
        work_history_index: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FifoReply {
    pub raw_words: [u32; 4],
    pub chain_selector: u8,
    pub kind: FifoKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FifoReplyError {
    MissingNonceIndicator,
    CrcIndicator,
    UnexpectedRegisterTag,
}

/// Classify four already captured words, in the observed LOW/HI/LOW/HI
/// order. Uninterpreted fields remain available in `raw_words`.
pub fn decode_fifo_reply(raw_words: [u32; 4]) -> Result<FifoReply, FifoReplyError> {
    let [flags, _, tag_lo, tag_hi] = raw_words[0].to_le_bytes();
    let tag = u16::from_le_bytes([tag_lo, tag_hi]);
    let nonce = tag & 0x8000 != 0;
    if nonce && flags & 0x80 == 0 {
        return Err(FifoReplyError::MissingNonceIndicator);
    }
    if flags & 0x40 != 0 {
        return Err(FifoReplyError::CrcIndicator);
    }
    let data = raw_words[1];
    let kind = if nonce {
        FifoKind::Nonce {
            nonce_word: data,
            work_history_index: tag & 0x7fff,
        }
    } else if tag & 0x6000 != 0 {
        return Err(FifoReplyError::UnexpectedRegisterTag);
    } else {
        FifoKind::Register { value: data }
    };
    Ok(FifoReply {
        raw_words,
        chain_selector: flags & 0x0f,
        kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_payload_matches_fragment_order_padding_and_merkle_bytes() {
        let mut first = [0x5au8; 32];
        first[31] = 0x11;
        let second = [0x32u8; 32];
        let result = plan_job_payload(b"one", &[0x12, 0x34], 2, b"two", &[first, second]).unwrap();
        let bytes = result.bytes();
        assert_eq!(&bytes[..11], b"one\x12\x34\0\0two\x80");
        assert_eq!(&bytes[11..56], &[0; 45]);
        assert_eq!(&bytes[56..64], &[0, 0, 0, 0, 0, 0, 0, 80]);
        assert_eq!(&bytes[64..96], &first);
        assert_eq!(&bytes[96..128], &second);
        assert_eq!(result.coinbase_layout(), 0x0005_0201);
        assert_eq!(result.coinbase_layout() & !COINBASE_LAYOUT_FIELD_MASK, 0);
        assert_eq!(result.merkle_count(), 2);
        assert_eq!(result.length(), 128);
    }

    #[test]
    fn coinbase_padding_crosses_the_55_byte_boundary() {
        for (raw_length, expected_blocks) in [(55, 1), (56, 2)] {
            let coinbase = vec![0x55; raw_length];
            let result = plan_job_payload(&coinbase, &[], 0, &[], &[]).unwrap();
            assert_eq!(result.coinbase_layout() & 0xff, expected_blocks);
            assert_eq!(
                &result.bytes()[result.bytes().len() - 8..],
                &((raw_length as u64) * 8).to_be_bytes()
            );
        }
    }

    #[test]
    fn field_limits_reject_truncation() {
        let max_coinbase = vec![0; MAX_COINBASE_BYTES];
        let valid = plan_job_payload(&max_coinbase, &[], 0, &[], &[]).unwrap();
        assert_eq!(valid.coinbase_layout() & 0xff, 255);
        assert_eq!(
            plan_job_payload(&max_coinbase, &[], 0, &[1], &[]),
            Err(PayloadError::CoinbaseExceedsBlockCount)
        );
        let branches = vec![[0x21; 32]; (MAX_PAYLOAD_BYTES - 64) / 32 + 1];
        assert_eq!(
            plan_job_payload(b"x", &[], 8, &[], &branches[..branches.len() - 1])
                .unwrap()
                .length(),
            65504
        );
        assert_eq!(
            plan_job_payload(b"x", &[], 8, &[], &branches),
            Err(PayloadError::PayloadExceedsJobLength)
        );
        assert_eq!(
            plan_job_payload(b"x", &[], 9, &[], &[]),
            Err(PayloadError::Nonce2RequiresMoreThanEightBytes)
        );
    }

    #[test]
    fn fifo_reply_retains_words_and_distinguishes_register_and_nonce() {
        let reg = [0x0123_140d, 0xd2c3_b4a5, 0x1234_5678, 0x8765_4321];
        let result = decode_fifo_reply(reg).unwrap();
        assert_eq!(result.raw_words, reg);
        assert_eq!(result.chain_selector, 13);
        assert_eq!(result.kind, FifoKind::Register { value: 0xd2c3_b4a5 });
        let nonce = [0xfabc_1492, 0xabcd_1234, 0x1234_5678, 0x8765_4321];
        let result = decode_fifo_reply(nonce).unwrap();
        assert_eq!(result.raw_words, nonce);
        assert_eq!(result.chain_selector, 2);
        assert_eq!(
            result.kind,
            FifoKind::Nonce {
                nonce_word: 0xabcd_1234,
                work_history_index: 0x7abc
            }
        );
    }

    #[test]
    fn fifo_reply_preserves_stock_classification_order_on_bad_records() {
        for (word, expected) in [
            (0x8000_0040, FifoReplyError::MissingNonceIndicator),
            (0x8000_00c0, FifoReplyError::CrcIndicator),
            (0x6000_0040, FifoReplyError::CrcIndicator),
            (0x6000_0000, FifoReplyError::UnexpectedRegisterTag),
        ] {
            assert_eq!(decode_fifo_reply([word, 0, 0, 0]), Err(expected));
        }
    }
}
