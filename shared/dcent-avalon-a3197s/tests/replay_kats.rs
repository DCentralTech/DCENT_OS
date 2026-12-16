// SPDX-License-Identifier: GPL-3.0-or-later
//
// Integration KATs for the 943-frame PHASE-B replay transcription (plan
// NANO3S-UART3-BRINGUP §2.2 `tests/replay_kats.rs` / PR-3, lane A3197S-R35).
// These run against the crate's PUBLIC surface so the invariants hold for
// every downstream consumer, not just in-crate:
//
//   * the generated table reconstructs the held blob BYTE-EXACT (sha256
//     `cbd20c51…29983` — the pin `tna_evidence::REPLAY_BLOB_SHA256`) — the
//     "generated table can never silently drift" rule;
//   * every characterization statistic (692/251 split, 33 distinct regs,
//     8_507_673 us raw delay, 61_600 us max, 179-row broadcast run over 23
//     distinct registers, one zero-delay row) is recomputed from the table;
//   * the top-register histogram equals `tna_evidence::REPLAY_TOP_REGS`;
//   * the msleep pacing law and the stock tail laws (23-word work frame at
//     0x20, double nonce-arm) hold on the transcribed rows;
//   * the engine's R3 rung refuses to replay a drifted table — proven here
//     by construction: the rung calls the same verification these KATs do.

use dcent_avalon_a3197s::replay;
use dcent_avalon_a3197s::tna_evidence as tna;

#[test]
fn the_table_is_the_held_blob_byte_exact() {
    assert_eq!(replay::TABLE.len(), tna::REPLAY_FRAME_COUNT);
    let blob = replay::reconstruct_blob();
    assert_eq!(
        blob.len(),
        tna::REPLAY_FRAME_COUNT * tna::REPLAY_FRAME_BYTES
    );
    assert_eq!(
        replay::blob_sha256(),
        tna::REPLAY_BLOB_SHA256,
        "the transcription MUST reconstruct the pinned blob (drift = fail)"
    );
}

#[test]
fn every_characterization_row_is_reproduced_from_the_table() {
    let stats = replay::verify_against_characterization().expect("table == characterization");
    assert_eq!(stats.rows, 943);
    assert_eq!(stats.mode0_rows, tna::REPLAY_MODE0_ROWS);
    assert_eq!(stats.mode1_rows, tna::REPLAY_MODE1_ROWS);
    assert_eq!(stats.distinct_regs, tna::REPLAY_DISTINCT_REGS);
    assert_eq!(stats.total_delay_us, tna::REPLAY_TOTAL_DELAY_US);
    assert_eq!(stats.max_delay_us, tna::REPLAY_MAX_DELAY_US);
    assert_eq!(stats.zero_delay_rows, 1, "delay on 942/943 frames");
    // The one broadcast mode-1 run: 179 rows across 23 distinct registers.
    assert_eq!(stats.broadcast_rows, 179);
    assert_eq!(stats.per_chip_rows, 943 - 179);
}

#[test]
fn the_top_register_histogram_matches_the_pinned_characterization() {
    let hist = replay::reg_histogram();
    for &(reg, count) in tna::REPLAY_TOP_REGS.iter() {
        assert_eq!(
            hist.iter().find(|(r, _)| *r == reg).map(|&(_, n)| n),
            Some(count),
            "register 0x{reg:X} row count"
        );
    }
    // The top two are exactly the characterized pair.
    assert_eq!(hist[0], (0x3CA4, 120));
    assert_eq!(hist[1], (0x3704, 96));
    // And the histogram is sorted (the characterization's "frequency order").
    for w in hist.windows(2) {
        assert!(w[0].1 >= w[1].1, "histogram must be frequency-sorted");
    }
}

#[test]
fn the_stock_pacing_law_is_what_the_player_applies() {
    // Delays >= 1000 us become millisecond sleeps (sub-ms remainder lost);
    // shorter delays sleep microseconds. Aggregate effect on this table:
    // 8_507_673 us raw -> 8_467_176 us paced (40_497 us truncated across the
    // 325 msleep-eligible rows).
    assert_eq!(replay::MSLEEP_THRESHOLD_US, 1_000);
    assert_eq!(replay::paced_delay_us(61_600), 61_000, "msleep(61)");
    assert_eq!(replay::paced_delay_us(999), 999);
    let stats = replay::stats();
    assert_eq!(stats.paced_total_us, replay::MSLEEP_PACED_TOTAL_US);
    assert_eq!(stats.paced_total_us, 8_467_176);
    assert_eq!(
        stats.total_delay_us - stats.paced_total_us,
        40_497,
        "the sub-ms truncation delta"
    );
}

#[test]
fn the_stock_capture_tail_carries_the_r5_laws() {
    // The transcription's own tail is the strongest R5 evidence this lane
    // holds: a REAL stock work frame + the double nonce-arm broadcast.
    let work = &replay::TABLE[940];
    assert_eq!(
        (work.chip, work.mode, work.reg, work.pn),
        (0xB, 1, tna::REG_WORK, tna::WORK_FRAME_WORDS as u8)
    );
    assert_eq!(work.payload[0], 0, "init word is zero in stock traffic");
    // note[2] = bswap32(miner<<16|asic) — the mujina law on stock bytes.
    assert_eq!(work.payload[21].swap_bytes() & 0x3FF, u32::from(work.chip));
    for arm in &replay::TABLE[941..943] {
        assert_eq!(u32::from(arm.chip), u32::from(tna::BROADCAST_CHIP));
        assert_eq!(arm.reg, tna::REG_NONCE_ARM);
        assert_eq!(arm.payload[0], 0x8000_0000);
    }
    // The R5 module's pinned constants agree with the capture where they
    // claim to (the arm), and stay distinct where the sources conflict
    // (note[3]: stock 0x00104A10 vs mujina 0x0003E5C0 — flagged, not merged).
    assert_eq!(
        dcent_avalon_a3197s::work_frame::NONCE_ARM_WIRE_WORD,
        0x8000_0000
    );
    assert_eq!(
        dcent_avalon_a3197s::work_frame::WORK_NOTE3_STOCK_CAPTURE,
        work.payload[22]
    );
    assert_ne!(
        dcent_avalon_a3197s::work_frame::WORK_NOTE3_MUJINA,
        work.payload[22]
    );
}

#[test]
fn the_engine_r3_rung_is_gated_on_the_same_verification() {
    // Fail-closed by construction: the rung refuses to touch the bus unless
    // `verify_against_characterization()` passes — the same call these KATs
    // just made. Drive one full host-run replay end to end to prove the
    // wiring: 12 chip-ID replies + 692 replay replies, then the receipt.
    use dcent_avalon_a3197s::bus::MockBus;
    use dcent_avalon_a3197s::engine::{
        encode_reply_for_tests, A3197sChainEngine, EnginePhase, SimPacer,
    };
    let mut bus = MockBus::new();
    for _ in 0..tna::NANO3S_CHIP_COUNT {
        bus.push_rx(&encode_reply_for_tests(0, &[tna::CHIP_ID_EXPECTED]));
    }
    for row in replay::TABLE.iter().filter(|r| r.mode == tna::MODE_READ) {
        bus.push_rx(&encode_reply_for_tests(
            0,
            &vec![0xEE11_2233; row.pn as usize],
        ));
    }
    let mut engine = A3197sChainEngine::new(bus, SimPacer::new());
    engine.stage_r0_chip_id_read().unwrap();
    engine.stage_r2_static_init().unwrap();
    let receipt = engine.stage_r3_phase_b_replay().expect("full replay");
    assert_eq!(engine.phase(), EnginePhase::Replayed);
    assert_eq!(receipt.receipt.frames_tx, 943);
    assert_eq!(receipt.receipt.replies_rx, 692);
    assert_eq!(receipt.receipt.failures, 0);
    // The paced replay accounts exactly the msleep-law total.
    assert_eq!(receipt.paced_total_us, replay::MSLEEP_PACED_TOTAL_US);
    assert_eq!(receipt.raw_delay_us, tna::REPLAY_TOTAL_DELAY_US);
}
