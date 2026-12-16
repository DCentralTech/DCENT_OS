// SPDX-License-Identifier: GPL-3.0-or-later
//
// A3197S work-frame construction (PLAN-B §4 "Work frame" + "Per-chip Merkle").
//
// The A3197S work frame is NOT a raw block header: the chip re-lays-out the
// header words in a chip-specific byte/word order, byte-swaps to canonical
// SHA-256 internally, routes by a chip-identity word whose byte-order sets how
// engines slice the nonce space, and gates "real work" with a partition mask.
//
// THREE values decide correctness and are ALL withheld:
//   * B1 — chip-identity word byte-order (-> engine nonce-slicing). CRITICAL.
//   * B2 — header word byte-order (chip byte-swaps to canonical SHA-256). CRITICAL.
//   * B6 — partition-mask "real work" constant. HIGH.
//
// So `build_work_frame` fails closed until all three are bench-recovered. The
// WORD-ORDER TRANSFORMS themselves are pure and testable; only which transform
// is correct is withheld.

use crate::bench_confirm::{BenchConfirm, BenchPending, B1, B2, B6};
use crate::frame::{Address, FrameCodec, FrameError, Mode};
use dcentaxe_asic::common::MiningJob;

/// A 32-bit-word byte/word ordering. The A3197S applies SOME member of this set
/// to the header words (B2) and to the chip-identity word (B1); which one is
/// withheld. The transforms are pure so they can be unit-tested independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordByteOrder {
    /// Bytes as-is (little-endian on the wire).
    LittleEndian,
    /// Byte-swapped within each 32-bit word (big-endian on the wire).
    BigEndian,
    /// 32-bit word order reversed across the field (W0<->W7) — the BM1366+ form.
    WordReversed,
    /// Word order reversed AND bytes swapped within each word.
    WordReversedByteSwapped,
}

impl WordByteOrder {
    /// Apply this ordering to a byte field that is a multiple of 4 bytes long.
    /// (Non-multiples are returned unchanged for the trailing remainder.)
    pub fn apply(self, src: &[u8]) -> Vec<u8> {
        let n_words = src.len() / 4;
        let mut out = vec![0u8; src.len()];
        for i in 0..n_words {
            let word = &src[i * 4..i * 4 + 4];
            let dst_index = match self {
                WordByteOrder::LittleEndian | WordByteOrder::BigEndian => i,
                WordByteOrder::WordReversed | WordByteOrder::WordReversedByteSwapped => {
                    n_words - 1 - i
                }
            };
            let dst = &mut out[dst_index * 4..dst_index * 4 + 4];
            match self {
                WordByteOrder::LittleEndian | WordByteOrder::WordReversed => {
                    dst.copy_from_slice(word);
                }
                WordByteOrder::BigEndian | WordByteOrder::WordReversedByteSwapped => {
                    dst[0] = word[3];
                    dst[1] = word[2];
                    dst[2] = word[1];
                    dst[3] = word[0];
                }
            }
        }
        // copy any trailing < 4-byte remainder unchanged
        let rem = n_words * 4;
        out[rem..].copy_from_slice(&src[rem..]);
        out
    }

    /// Apply to a single 32-bit word, returning the re-ordered word.
    pub fn apply_u32(self, w: u32) -> u32 {
        match self {
            WordByteOrder::LittleEndian | WordByteOrder::WordReversed => w,
            WordByteOrder::BigEndian | WordByteOrder::WordReversedByteSwapped => w.swap_bytes(),
        }
    }
}

/// Header word byte-order — WITHHELD (B2), CRITICAL.
pub const HEADER_WORD_ORDER: BenchConfirm<WordByteOrder> = BenchConfirm::unset(B2);
/// Chip-identity word byte-order (-> engine nonce-slicing) — WITHHELD (B1), CRITICAL.
pub const CHIP_ID_WORD_ORDER: BenchConfirm<WordByteOrder> = BenchConfirm::unset(B1);
/// Partition-mask "real work" constant — WITHHELD (B6), HIGH.
pub const PARTITION_MASK_REAL_WORK: BenchConfirm<u32> = BenchConfirm::unset(B6);

/// The resolved (bench-confirmed OR captured/synthetic) values a work frame needs.
#[derive(Debug, Clone, Copy)]
pub struct WorkParams {
    pub header_order: WordByteOrder,
    pub chip_id_order: WordByteOrder,
    pub partition_mask: u32,
    /// Register number the SET_JOB write targets (from the withheld B4 map).
    pub set_job_register: u16,
}

impl WorkParams {
    /// Resolve the real values. Fails closed on the FIRST withheld one (B1/B2/B6).
    /// `set_job_register` must be supplied from the resolved `RegMap` (B4).
    pub fn production(set_job_register: u16) -> Result<Self, BenchPending> {
        Ok(Self {
            header_order: HEADER_WORD_ORDER.get()?,
            chip_id_order: CHIP_ID_WORD_ORDER.get()?,
            partition_mask: PARTITION_MASK_REAL_WORK.get()?,
            set_job_register,
        })
    }

    /// TEST / CAPTURE-REPLAY ONLY.
    pub const fn synthetic(
        header_order: WordByteOrder,
        chip_id_order: WordByteOrder,
        partition_mask: u32,
        set_job_register: u16,
    ) -> Self {
        Self {
            header_order,
            chip_id_order,
            partition_mask,
            set_job_register,
        }
    }
}

/// Build the chip-specific A3197S work frame for `chip_id` from a `MiningJob`.
///
/// Production callers reach this via the driver, which resolves `WorkParams`
/// from the withheld constants and therefore fails closed today. The layout:
/// version | prev-hash | merkle-root | ntime | nbits words, each re-ordered by
/// `header_order`; a chip-identity word re-ordered by `chip_id_order`; and the
/// partition mask OR'd into the routing word.
pub fn build_work_frame(
    codec: &FrameCodec,
    params: &WorkParams,
    job: &MiningJob,
    chip_id: u16,
) -> Result<Vec<u8>, FrameError> {
    let mut words: Vec<u32> = Vec::with_capacity(1 + 1 + 8 + 8 + 1 + 1 + 1);

    // Routing / real-work word: chip-identity (re-ordered per B1) | partition mask.
    let id_word = params.chip_id_order.apply_u32(chip_id as u32);
    words.push(id_word | params.partition_mask);

    // Version.
    words.push(params.header_order.apply_u32(job.version));

    // prev_block_hash + merkle_root as 8 words each, re-ordered per B2.
    for chunk in reorder_field(&job.prev_block_hash, params.header_order).chunks_exact(4) {
        words.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    for chunk in reorder_field(&job.merkle_root, params.header_order).chunks_exact(4) {
        words.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }

    words.push(params.header_order.apply_u32(job.ntime));
    words.push(params.header_order.apply_u32(job.nbits));

    codec.encode(
        Address::Chip(chip_id),
        params.set_job_register,
        Mode::Write,
        &words,
    )
}

fn reorder_field(field: &[u8; 32], order: WordByteOrder) -> Vec<u8> {
    order.apply(field)
}

// ── Per-chip job construction (adjudicated architecture §D2) ────────────────
//
// The confirmed architecture is a per-chip addressed submit loop: each chip
// receives its own extranonce2 (spliced into the coinbase at the pool's
// nonce2 offset) and therefore mines a DIFFERENT Merkle root. The pure
// pieces existed (per_chip_extranonce2 / per_chip_merkle); this builder
// composes them into the frame the driver's dispatch loop emits. Machinery
// only: byte orders / partition mask / register stay B1/B2/B6-gated, and
// the hash is injected so the crate keeps no hash dependency.

/// Splice a per-chip extranonce2 into a copy of the job's coinbase at the
/// pool-negotiated offset. Returns `None` when the geometry cannot hold
/// (offset + size past the coinbase end) — never a truncated splice.
pub fn per_chip_coinbase(coinbase: &[u8], offset: usize, en2: &[u8]) -> Option<Vec<u8>> {
    let end = offset.checked_add(en2.len())?;
    if end > coinbase.len() {
        return None;
    }
    let mut out = coinbase.to_vec();
    out[offset..end].copy_from_slice(en2);
    Some(out)
}

/// Build the chip-specific work frame for `chip_id` with a PER-CHIP Merkle
/// root: chip index → extranonce2 → coinbase splice → branch fold (injected
/// double-SHA) → root → frame. Jobs without coinbase parts fall back to the
/// shared-root frame (header-complete jobs) — recorded, not silent.
pub fn build_per_chip_work_frame<H>(
    codec: &FrameCodec,
    params: &WorkParams,
    job: &MiningJob,
    chip_id: u16,
    double_sha: H,
) -> Result<Vec<u8>, FrameError>
where
    H: Fn(&[u8]) -> [u8; 32],
{
    if !job.has_coinbase_parts() {
        // Header-complete job: no splicing possible; identical to the
        // shared-root frame. The caller should log this once per job.
        return build_work_frame(codec, params, job, chip_id);
    }
    let en2 = per_chip_extranonce2(chip_id, job.nonce2_size as usize);
    let spliced = per_chip_coinbase(&job.coinbase, job.nonce2_offset as usize, &en2).ok_or(
        FrameError::TooShort {
            need: job.nonce2_offset as usize + en2.len(),
            got: job.coinbase.len(),
        },
    )?;
    let root = per_chip_merkle(&spliced, &job.merkle_branches, double_sha);
    let per_chip_job = MiningJob::new_full(
        job.job_id,
        job.version,
        job.prev_block_hash,
        root,
        job.ntime,
        job.nbits,
        job.starting_nonce,
    );
    build_work_frame(codec, params, &per_chip_job, chip_id)
}

// ── Per-chip Merkle root ────────────────────────────────────────────────────

/// Fold a coinbase + extranonce2 through the Merkle branches to a root, using an
/// injected double-SHA-256 (the driver / daemon supplies the real hasher from
/// the shared `dcentaxe-mining` stack — kept out of this clean-room crate to
/// avoid a hash dependency). Standard, testable Merkle math.
pub fn per_chip_merkle<H>(coinbase: &[u8], branches: &[[u8; 32]], double_sha: H) -> [u8; 32]
where
    H: Fn(&[u8]) -> [u8; 32],
{
    let mut acc = double_sha(coinbase);
    for branch in branches {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&acc);
        buf[32..].copy_from_slice(branch);
        acc = double_sha(&buf);
    }
    acc
}

/// Assign a distinct extranonce2 to a chip so each chip mines a different Merkle
/// root. The EXACT assignment scheme across 12 / 160 chips is bench-pending
/// (part of the B1 per-chip-routing family); this reversible default writes the
/// chip index into the low bytes and must be validated against a stock capture.
pub fn per_chip_extranonce2(chip_id: u16, en2_size: usize) -> Vec<u8> {
    let mut en2 = vec![0u8; en2_size];
    if let Some(last) = en2.last_mut() {
        *last = chip_id as u8;
    }
    en2
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic stand-in double-SHA for tests: NOT a hash — it mixes
    /// the length and every input byte so distinct inputs give distinct
    /// outputs (the property the per-chip root split needs).
    fn toy_double_sha(data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
        for (index, byte) in data.iter().enumerate() {
            out[index % 32] ^= byte.wrapping_add(index as u8);
        }
        out
    }

    #[test]
    fn per_chip_coinbase_splices_only_the_en2_window() {
        let coinbase = vec![0xAA; 20];
        let spliced = per_chip_coinbase(&coinbase, 12, &[0x01, 0x02, 0x03, 0x04]).expect("fits");
        assert_eq!(&spliced[..12], &[0xAA; 12]);
        assert_eq!(&spliced[12..16], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(&spliced[16..], &[0xAA; 4]);
        // Out-of-window geometry refuses instead of truncating.
        assert!(per_chip_coinbase(&coinbase, 18, &[0u8; 4]).is_none());
        assert!(per_chip_coinbase(&coinbase, usize::MAX, &[0u8; 4]).is_none());
    }

    /// The adjudicated D2 architecture: distinct chips get DISTINCT Merkle
    /// roots and therefore distinct frames; the non-root header words stay
    /// identical; and the routing word still names the chip.
    #[test]
    fn per_chip_frames_have_distinct_roots_and_identical_headers() {
        use crate::frame::Crc8Params;
        let codec = FrameCodec::synthetic([0xA5, 0x3C, 0x96, 0x69, 0x5A], Crc8Params::SMBUS);
        let params = WorkParams::synthetic(
            WordByteOrder::LittleEndian,
            WordByteOrder::LittleEndian,
            0x0000_0000,
            0x20,
        );
        let job = MiningJob::new_full(
            7,
            0x2000_0000,
            [0x11; 32],
            [0x00; 32], // shared root — unused on the per-chip path
            0x6651_0000,
            0x1703_2E1D,
            0,
        )
        .with_coinbase_parts(
            vec![0xCB; 64],
            vec![[0x33; 32], [0x44; 32]],
            0,
            32,
            4,
            Some([0xFF; 32]),
        );
        let frame_a = build_per_chip_work_frame(&codec, &params, &job, 3, toy_double_sha)
            .expect("chip 3 frame");
        let frame_b = build_per_chip_work_frame(&codec, &params, &job, 9, toy_double_sha)
            .expect("chip 9 frame");
        assert_ne!(frame_a, frame_b, "distinct en2 must yield distinct frames");

        // Decode both frames and compare word-by-word: only the merkle-root
        // words differ; routing words carry the chip ids.
        let decode = |frame: &[u8]| codec.decode(frame).expect("synthetic round-trip");
        let a = decode(&frame_a);
        let b = decode(&frame_b);
        assert_eq!(a.chip, 3);
        assert_eq!(b.chip, 9);
        // words: [routing, version, prev x8, merkle x8, ntime, nbits]
        let words_diff = a
            .words
            .iter()
            .zip(b.words.iter())
            .enumerate()
            .filter(|(_, (x, y))| x != y)
            .map(|(i, _)| i)
            .collect::<Vec<_>>();
        // The differing words are exactly the 8 merkle-root words (10..18);
        // routing (0) differs only via the chip id bits, which the toy
        // LittleEndian order keeps in the low word — covered by chip assert.
        // Word 0 (routing) differs because it carries the chip id by
        // design; every OTHER difference must be a merkle-root word, and at
        // least one merkle word must differ (the whole point of per-chip
        // en2).
        assert!(
            words_diff.iter().all(|i| *i == 0 || (10..18).contains(i)),
            "only routing/merkle words may differ, got {words_diff:?}"
        );
        assert!(
            words_diff.iter().any(|i| (10..18).contains(i)),
            "distinct en2 must change the merkle root"
        );
    }

    /// Header-complete jobs (no coinbase parts) fall back to the exact
    /// shared-root frame — the recorded, non-silent path.
    #[test]
    fn header_complete_jobs_fall_back_to_the_shared_root_frame() {
        use crate::frame::Crc8Params;
        let codec = FrameCodec::synthetic([0x5A; 5], Crc8Params::SMBUS);
        let params = WorkParams::synthetic(
            WordByteOrder::LittleEndian,
            WordByteOrder::LittleEndian,
            0,
            0x20,
        );
        let job = MiningJob::new_full(1, 0x2000_0000, [7; 32], [9; 32], 1, 1, 0);
        let per_chip = build_per_chip_work_frame(&codec, &params, &job, 5, toy_double_sha)
            .expect("falls back");
        let shared = build_work_frame(&codec, &params, &job, 5).expect("shared frame");
        assert_eq!(per_chip, shared);
    }

    #[test]
    fn little_endian_is_identity() {
        let src: Vec<u8> = (0u8..32).collect();
        assert_eq!(WordByteOrder::LittleEndian.apply(&src), src);
    }

    #[test]
    fn word_reversed_moves_w0_to_w7_bytes_intact() {
        let mut src = [0u8; 32];
        src[0..4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let out = WordByteOrder::WordReversed.apply(&src);
        assert_eq!(&out[28..32], &[0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn big_endian_swaps_bytes_within_word() {
        assert_eq!(WordByteOrder::BigEndian.apply_u32(0x0102_0304), 0x0403_0201);
    }

    #[test]
    fn word_reversed_byte_swapped_composes_both() {
        let mut src = [0u8; 8];
        src[0..4].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        src[4..8].copy_from_slice(&[0x05, 0x06, 0x07, 0x08]);
        let out = WordByteOrder::WordReversedByteSwapped.apply(&src);
        // word order reversed: [W1][W0]; bytes swapped within each.
        assert_eq!(out, [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
    }

    #[test]
    fn all_orders_are_reversible_roundtrip() {
        // apply twice returns to start for the involutive orders; a sanity check
        // that no transform loses bytes.
        let src: Vec<u8> = (0u8..32).collect();
        for order in [
            WordByteOrder::LittleEndian,
            WordByteOrder::BigEndian,
            WordByteOrder::WordReversed,
            WordByteOrder::WordReversedByteSwapped,
        ] {
            let once = order.apply(&src);
            let twice = order.apply(&once);
            assert_eq!(twice, src, "{order:?} must be its own inverse");
        }
    }

    #[test]
    fn build_work_frame_fails_closed_in_production() {
        // WorkParams::production resolves B1/B2/B6 and fails on the first.
        let err = WorkParams::production(0x33).expect_err("withheld");
        assert!(matches!(err.id(), "B2" | "B1" | "B6"));
    }

    #[test]
    fn per_chip_merkle_is_standard_fold() {
        // A deterministic mixing "hash" over the WHOLE buffer that spreads across
        // all 32 output bytes (so branch bytes + order actually influence the
        // result, like a real double-SHA — and without u8-space collisions).
        let mix = |b: &[u8]| {
            let mut state: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a offset
            for &x in b {
                state = (state ^ x as u64).wrapping_mul(0x0000_0100_0000_01b3);
            }
            let mut out = [0u8; 32];
            for (i, o) in out.iter_mut().enumerate() {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(i as u64 + 1);
                *o = (state >> 33) as u8;
            }
            out
        };
        let coinbase = [0xABu8; 40];
        let branches = [[0x11u8; 32], [0x22u8; 32]];
        let root = per_chip_merkle(&coinbase, &branches, mix);
        // With no branches the root is just double_sha(coinbase).
        let root0 = per_chip_merkle(&coinbase, &[], mix);
        assert_ne!(root, root0, "branches must change the root");
        // Folding is order-sensitive: swapping the branch order changes the root.
        let swapped = [[0x22u8; 32], [0x11u8; 32]];
        assert_ne!(
            root,
            per_chip_merkle(&coinbase, &swapped, mix),
            "branch order must matter"
        );
    }

    #[test]
    fn per_chip_extranonce2_is_distinct_per_chip() {
        assert_ne!(per_chip_extranonce2(0, 8), per_chip_extranonce2(1, 8));
    }
}
