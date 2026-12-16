// SPDX-License-Identifier: GPL-3.0-or-later
//
// Golden-trace harness for the A3197S frame codec (PLAN-B P3 verification:
// "encode/decode against captures byte-for-byte; CRC-8 self-check; work-frame
// round-trips a known header").
//
// It asserts the parts that DO NOT depend on withheld values — the framing
// MACHINERY (5-byte preamble delimiting, CRC-8 per header + per 32-bit word,
// header field packing, word round-trip) — using a clearly-SYNTHETIC codec. The
// `GoldenFrame` table + `synthetic_golden_codec()` are the exact drop-in point
// for REAL logic-analyzer captures: when B3 (poly) and B5 (preamble) are
// recovered, replace the two synthetic lines with the captured values and the
// SAME assertions validate against the real trace.
//
// The assertions that genuinely need the withheld real values are present as
// `#[ignore]`d tests labeled BENCH_CONFIRM — skipped, not faked green.

use dcent_avalon_a3197s::frame::{Address, Crc8Params, FrameCodec, FrameError, Mode, PREAMBLE_LEN};
use dcent_avalon_a3197s::params::A3197sParams;
use dcent_avalon_a3197s::work::{build_work_frame, WordByteOrder, WorkParams};
use dcentaxe_asic::common::MiningJob;

/// A golden frame: the decoded fields a wire frame must produce. Real captures
/// drop straight into this table (add the captured `raw` bytes + expected fields).
struct GoldenFrame {
    name: &'static str,
    chip: u16,
    register: u16,
    mode: Mode,
    words: &'static [u32],
}

const GOLDEN: &[GoldenFrame] = &[
    GoldenFrame {
        name: "empty-read",
        chip: 0x00,
        register: 0x010,
        mode: Mode::Read,
        words: &[],
    },
    GoldenFrame {
        name: "single-word-write",
        chip: 0x07,
        register: 0x030,
        mode: Mode::Write,
        words: &[0x0102_0304],
    },
    GoldenFrame {
        name: "set-job-multiword",
        chip: 0x0B,
        register: 0x030,
        mode: Mode::Write,
        words: &[0x2000_0000, 0xDEAD_BEEF, 0xCAFE_F00D, 0x0000_0001],
    },
];

/// Clearly-synthetic framing params — NOT the withheld B3/B5 values. Swap these
/// two lines for captured values to validate against a real golden trace.
fn synthetic_golden_codec() -> FrameCodec {
    FrameCodec::synthetic([0xA5, 0x3C, 0x96, 0x69, 0x5A], Crc8Params::SMBUS)
}

#[test]
fn crc8_routine_matches_the_smbus_known_answer() {
    // The CRC-8 machinery is correct for a KNOWN model (independent of the
    // withheld A3197S poly): CRC-8/SMBUS check("123456789") == 0xF4.
    assert_eq!(
        dcent_avalon_a3197s::frame::crc8(&Crc8Params::SMBUS, b"123456789"),
        0xF4
    );
}

#[test]
fn every_golden_frame_round_trips_and_reencodes_stably() {
    let codec = synthetic_golden_codec();
    for g in GOLDEN {
        let bytes = codec
            .encode(Address::Chip(g.chip), g.register, g.mode, g.words)
            .unwrap_or_else(|e| panic!("[{}] encode failed: {e}", g.name));

        // Preamble delimits every frame.
        assert_eq!(
            &bytes[..PREAMBLE_LEN],
            &codec.preamble(),
            "[{}] preamble prefix",
            g.name
        );

        // Decode recovers every field exactly.
        let decoded = codec
            .decode(&bytes)
            .unwrap_or_else(|e| panic!("[{}] decode failed: {e}", g.name));
        assert_eq!(decoded.chip, g.chip, "[{}] chip", g.name);
        assert_eq!(decoded.register, g.register, "[{}] register", g.name);
        assert_eq!(decoded.mode, g.mode, "[{}] mode", g.name);
        assert_eq!(decoded.words, g.words, "[{}] words", g.name);

        // Re-encoding the decoded fields reproduces the exact bytes (stable).
        let reencoded = codec
            .encode(
                Address::Chip(decoded.chip),
                decoded.register,
                decoded.mode,
                &decoded.words,
            )
            .unwrap();
        assert_eq!(reencoded, bytes, "[{}] re-encode is byte-stable", g.name);
    }
}

#[test]
fn empty_read_frame_is_a_byte_exact_golden_vector() {
    // A true golden vector: hardcoded wire bytes -> decoded fields. This tests
    // DECODE independent of ENCODE. Command word for (chip 0, reg 0x010, Read,
    // 0 words): b0=0x00, b1=reg[5:2]<<4=0x40, b2=0x00, b3=0x00; CRC-8/SMBUS of
    // [0x00,0x40,0x00,0x00] = 0x86 (hand-computed).
    let codec = synthetic_golden_codec();
    let raw = [
        0xA5, 0x3C, 0x96, 0x69, 0x5A, // synthetic preamble
        0x00, 0x40, 0x00, 0x00, // command: chip 0, reg 0x010, Read, 0 words
        0x86, // command CRC-8/SMBUS
    ];
    let decoded = codec
        .decode(&raw)
        .expect("golden empty-read frame must decode (verifies the hand CRC)");
    assert_eq!(decoded.chip, 0x00);
    assert_eq!(decoded.register, 0x010);
    assert_eq!(decoded.mode, Mode::Read);
    assert!(decoded.words.is_empty());
}

#[test]
fn corruption_anywhere_is_caught_by_crc() {
    let codec = synthetic_golden_codec();
    let bytes = codec
        .encode(Address::Chip(0x07), 0x030, Mode::Write, &[0xDEAD_BEEF])
        .unwrap();
    // Flip each non-preamble byte in turn; every flip must be rejected.
    for i in PREAMBLE_LEN..bytes.len() {
        let mut c = bytes.clone();
        c[i] ^= 0x01;
        assert!(
            codec.decode(&c).is_err(),
            "corruption at byte {i} must be caught"
        );
    }
}

#[test]
fn work_frame_round_trips_a_known_header_via_synthetic_params() {
    // PLAN-B P3: "work-frame round-trips a known header." Uses synthetic work
    // params (byte-orders B1/B2 + mask B6 are synthetic here) so the machinery
    // is exercised; production `WorkParams::production()` still fails closed.
    let params = A3197sParams::synthetic();
    let job = MiningJob::new_full(
        0x40,
        0x2000_0000,
        [0x11u8; 32],
        [0x22u8; 32],
        0x6651_1234,
        0x1703_2E1D,
        0,
    );
    let frame = build_work_frame(&params.codec, &params.work, &job, 0x07).unwrap();
    // Frame decodes structurally (preamble + all CRCs valid); the first payload
    // word carries the chip-id | partition-mask routing word.
    let decoded = params.codec.decode(&frame).unwrap();
    assert_eq!(decoded.register, params.work.set_job_register);
    assert_eq!(decoded.mode, Mode::Write);
    assert!(!decoded.words.is_empty());
    // routing word = (chip-id under CHIP_ID order) | partition mask.
    let expected_routing = WordByteOrder::LittleEndian.apply_u32(0x07) | params.work.partition_mask;
    assert_eq!(decoded.words[0], expected_routing);
}

// ── Fail-closed: the withheld values are NOT usable in production ─────────────

#[test]
fn production_codec_is_fail_closed_today() {
    // No real preamble/poly is baked in — building the production codec fails
    // loudly with a BENCH_CONFIRM id.
    let err = FrameCodec::production().expect_err("must fail closed");
    let msg = err.to_string();
    assert!(msg.contains("BENCH_CONFIRM PENDING"), "{msg}");
    assert!(
        matches!(err.id(), "B5" | "B3"),
        "framing gate: {}",
        err.id()
    );
}

#[test]
fn production_work_params_are_fail_closed_today() {
    let err = WorkParams::production(0x330).expect_err("must fail closed");
    assert!(matches!(err.id(), "B1" | "B2" | "B6"), "gate: {}", err.id());
}

// ── BENCH_CONFIRM-gated golden assertions: skipped until captures land ────────

#[test]
#[ignore = "BENCH_CONFIRM B3+B5: real A3197S CRC-8 poly + 5-byte preamble are WITHHELD — \
            enable when recovered from a logic-analyzer capture"]
fn production_codec_decodes_real_captured_frames() {
    // Drop-in: once B3/B5 are confirmed, FrameCodec::production() succeeds and
    // this replays a real captured `a3197s_capture/*.bin` trace byte-for-byte.
    let codec = FrameCodec::production().expect("B3/B5 must be confirmed to run this");
    let _ = codec; // real captured bytes + expected fields go here.
}

#[test]
#[ignore = "BENCH_CONFIRM B1+B2+B6: chip-identity byte-order, header byte-order, and partition \
            mask are WITHHELD — enable when recovered; validate by engine-spread + pool accepts"]
fn production_work_frame_matches_stock_set_job() {
    // Drop-in: compare our build_work_frame output against a captured stock
    // SET_JOB for a known block header, per chip.
    let err = FrameError::TooShort { need: 0, got: 0 };
    let _ = err; // placeholder to keep the module's FrameError import live.
}
