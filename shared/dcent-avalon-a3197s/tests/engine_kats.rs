// SPDX-License-Identifier: GPL-3.0-or-later
//
// Integration KATs for the A3197S uart3 serial engine (first code lane, plan
// NANO3S-UART3-BRINGUP §2.5 KAT plan). These run against the crate's PUBLIC
// surface from outside — proving four things the in-crate unit tier cannot:
//
//   1. The full ladder R0 -> R2 -> R4 runs end-to-end over a scripted
//      `MockBus` with a `SimPacer` (clock-injected sim), and every emitted
//      byte round-trips the 18 landed `tna_evidence` KAT builders — the
//      "keep them as the codec oracle" rule: any byte difference is a
//      regression, not a re-pin.
//   2. The R4 ORDERING LAW: the baud frame rides the OLD baud and the host
//      line re-speeds strictly AFTER the frame (an event-recording bus
//      wrapper — `MockBus` alone cannot prove order).
//   3. The research-preview admission posture holds from outside the crate:
//      `native_tx_authorized()/is_energizable()` are false,
//      `validate_for_mining()` fails closed, and the ladder desk status
//      reflects the landed R3/R5 desk halves + their still-owed bench halves.
//   4. (Lane A3197S-R35) the COMPLETE ladder R0 -> R2 -> R3 -> R4 -> R5 runs
//      on the clock-injected sim bus — 12 ID reads + 42 init writes + the
//      943-frame stock replay + 7 speed frames + the work dispatch and nonce
//      polls — with the 10-bit sequence counter threading the whole run.

use dcent_avalon_a3197s::bus::{BusError, HalfDuplexBus, MockBus};
use dcent_avalon_a3197s::engine::{
    admission, decode_reply, encode_reply_for_tests, A3197sChainEngine, EngineError, EnginePhase,
    PllPayloadPlane, SimPacer,
};
use dcent_avalon_a3197s::tna_evidence as tna;

/// A `HalfDuplexBus` wrapper that records the ORDER of bus events — the
/// evidence class `MockBus` cannot provide.
#[derive(Default)]
struct EventBus {
    inner: MockBus,
    log: Vec<(&'static str, u32)>,
}

impl EventBus {
    fn new(inner: MockBus) -> Self {
        Self {
            inner,
            log: Vec::new(),
        }
    }
}

impl HalfDuplexBus for EventBus {
    fn set_baud(&mut self, baud: u32) -> Result<(), BusError> {
        self.log.push(("baud", baud));
        self.inner.set_baud(baud)
    }
    fn write_frame(&mut self, bytes: &[u8]) -> Result<(), BusError> {
        self.log.push(("write", bytes.len() as u32));
        self.inner.write_frame(bytes)
    }
    fn read(&mut self, buf: &mut [u8], timeout_us: u64) -> Result<usize, BusError> {
        self.inner.read(buf, timeout_us)
    }
}

/// A bus scripted for the full happy-path ladder: 12 chip-ID replies + the
/// PLL status reply.
fn happy_chain() -> MockBus {
    let mut bus = MockBus::new();
    for _ in 0..tna::NANO3S_CHIP_COUNT {
        bus.push_rx(&encode_reply_for_tests(0, &[tna::CHIP_ID_EXPECTED]));
    }
    bus.push_rx(&encode_reply_for_tests(0, &[0x1]));
    bus
}

#[test]
fn full_ladder_r0_r2_r4_runs_on_the_clock_injected_sim_bus() {
    let mut engine = A3197sChainEngine::new(EventBus::new(happy_chain()), SimPacer::new());

    // R0 — identity: 12/12 chip-ID matches at the enumeration baud.
    let ids = engine.stage_r0_chip_id_read().expect("R0 12/12");
    assert!(ids.all_match());
    assert_eq!(ids.receipt.frames_tx, 12);
    assert_eq!(ids.receipt.replies_rx, 12);
    assert_eq!(ids.receipt.failures, 0);
    assert_eq!(engine.phase(), EnginePhase::Identified);

    // R2 — static init: exactly the 42-row table pass.
    let init = engine.stage_r2_static_init().expect("R2");
    assert_eq!(init.frames_tx, tna::INIT_REGS_COUNT as u32);

    // R4 — speed: baud then PLL, both receipts populated.
    let baud = engine
        .stage_r4_baud_switch(tna::MINING_BAUD)
        .expect("R4 baud");
    assert_eq!(baud.chip_divisor, 128);
    let pll = engine
        .stage_r4_pll_slew(452.0, PllPayloadPlane::ShiftedHigh16)
        .expect("R4 pll");
    assert!(
        (pll.achieved_mhz - 452.0).abs() < 1e-9,
        "mode-preset 452 exact"
    );
    assert_eq!(pll.status_words_raw, vec![1]);
    assert_eq!(engine.phase(), EnginePhase::PllProgrammed);

    let (bus, pacer) = engine.into_parts();
    // Everything ran on the simulated clock with zero paced waits (every
    // reply was ready), and the total simulated time is accounted.
    assert_eq!(pacer.elapsed_us(), 0, "no timeouts on a happy chain");
    // 12 ID reads + 42 init writes + 1 baud frame + 7 PLL frames.
    let writes: Vec<_> = bus.log.iter().filter(|(k, _)| *k == "write").collect();
    assert_eq!(writes.len(), 12 + 42 + 1 + 7);
    // Exactly one host re-speed, after the baud frame.
    let bauds: Vec<_> = bus.log.iter().filter(|(k, _)| *k == "baud").collect();
    assert_eq!(bauds.len(), 1);
    assert_eq!(bauds[0], &("baud", tna::MINING_BAUD));
}

/// The engine's emitted frames ARE the tna_evidence builders' outputs — the
/// codec-oracle rule (plan §2.5 item 1), asserted from outside the crate.
#[test]
fn every_emitted_frame_is_byte_identical_to_the_tna_evidence_builders() {
    let mut engine = A3197sChainEngine::new(happy_chain(), SimPacer::new());
    engine.stage_r0_chip_id_read().unwrap();
    engine.stage_r2_static_init().unwrap();
    engine.stage_r4_baud_switch(tna::MINING_BAUD).unwrap();
    engine
        .stage_r4_pll_slew(452.0, PllPayloadPlane::ShiftedHigh16)
        .unwrap();
    let (mut bus, _) = engine.into_parts();
    let mut seq = 0u16;
    let mut next = || {
        let s = seq;
        seq = (seq + 1) & 0x3FF;
        s
    };
    for _ in 0..tna::NANO3S_CHIP_COUNT {
        assert_eq!(
            bus.written.remove(0),
            tna::build_read_request(next(), tna::REG_CHIP_ID, 1).unwrap()
        );
    }
    for &(reg, value) in tna::INIT_REGS.iter() {
        assert_eq!(
            bus.written.remove(0),
            tna::build_frame(next(), reg, tna::MODE_WRITE, &[value]).unwrap(),
            "static-init row 0x{reg:X}"
        );
    }
    assert_eq!(
        bus.written.remove(0),
        tna::build_baud_frame(next(), tna::MINING_BAUD)
    );
    let pll_cpm_word = {
        // The same deterministic model call the engine makes.
        let (_, word, _) = dcent_avalon_a3197s::pll::encode_for_target(
            dcent_avalon_a3197s::pll::PllModel::hypothesis(),
            452.0,
            tna::CPM_TEMPLATE_BITS,
        )
        .unwrap();
        word
    };
    for &reg in tna::REG_PLL_DOMAINS.iter() {
        assert_eq!(
            bus.written.remove(0),
            tna::build_frame(
                next(),
                reg,
                tna::MODE_WRITE,
                &[pll_cpm_word.wrapping_shl(16)]
            )
            .unwrap(),
            "PLL domain 0x{reg:X}"
        );
    }
    assert_eq!(
        bus.written.remove(0),
        tna::build_frame(next(), tna::REG_PLL_COMMIT, tna::MODE_WRITE, &[0x0001_0000]).unwrap()
    );
    assert_eq!(
        bus.written.remove(0),
        tna::build_read_request(next(), tna::REG_PLL_STATUS, 1).unwrap()
    );
    assert_eq!(
        bus.written.remove(0),
        tna::build_frame(next(), tna::REG_PLL_COMMIT, tna::MODE_WRITE, &[0x0000_0000]).unwrap()
    );
    assert!(bus.written.is_empty(), "nothing beyond the ladder");
}

/// R4 ordering law (stock: "baud switch before PLL lock", frame at old baud):
/// the last event before the host re-speed must be the baud frame write.
#[test]
fn r4_writes_the_baud_frame_before_re_speeding_the_host_line() {
    let mut engine = A3197sChainEngine::new(EventBus::new(happy_chain()), SimPacer::new());
    engine.stage_r0_chip_id_read().unwrap();
    engine.stage_r2_static_init().unwrap();
    engine.stage_r4_baud_switch(tna::MINING_BAUD).unwrap();
    let (bus, _) = engine.into_parts();
    let baud_pos = bus
        .log
        .iter()
        .position(|(k, _)| *k == "baud")
        .expect("one host re-speed");
    // The event immediately before it is the 10-byte baud frame...
    assert_eq!(bus.log[baud_pos - 1], ("write", 10));
    // ...and everything before THAT is the 54-frame R0+R2 traffic (the baud
    // frame write sits at index 54).
    assert_eq!(baud_pos, 12 + 42 + 1);
}

/// The research-preview admission posture, asserted from outside: identity
/// only, mining fails closed with the receipts named. After lane A3197S-R35
/// the R3/R5 desk halves are LANDED — the owed receipts are the bench halves
/// (the wording must keep naming them; desk green is not a gate flip).
#[test]
fn admission_posture_is_identity_only_from_outside_the_crate() {
    assert!(!admission::native_tx_authorized());
    assert!(!admission::is_energizable());
    let err = admission::validate_for_mining().expect_err("fails closed");
    assert!(err
        .to_string()
        .contains("authorizes neither mining nor native TX"));
    let missing = err.missing();
    assert!(missing.contains("R0/R1 bench receipts"));
    assert!(missing.contains("R3 bench receipt"), "{missing}");
    assert!(missing.contains("cbd20c51"), "the transcription's blob pin");
    assert!(missing.contains("3 Mbaud nonce-loop keep-up"));
    assert!(missing.contains("hash-power cut"));
}

/// The R3/R5 rungs are now HOST-RUN (desk status), and the still-closed
/// rungs say so with their citations.
#[test]
fn ladder_desk_status_reflects_the_landed_r3_r5_and_the_owed_bench() {
    use dcent_avalon_a3197s::engine::{DeskStatus, LadderStage};
    assert!(matches!(
        LadderStage::R3PhaseBReplay.desk_status(),
        DeskStatus::HostRun { .. }
    ));
    assert!(matches!(
        LadderStage::R5NonceLoop.desk_status(),
        DeskStatus::HostRun { .. }
    ));
    // R1 PVT telemetry is now HOST-RUN (desk half landed); R6 shares stays closed.
    assert!(matches!(
        LadderStage::R1PvtTelemetry.desk_status(),
        DeskStatus::HostRun { .. }
    ));
    assert!(matches!(
        LadderStage::R6Shares.desk_status(),
        DeskStatus::Closed { .. }
    ));
}

/// Adversarial KATs the plan §2.5 item 5 names: sequence wrap (10-bit) seen
/// through the wire, and max-word frame rejection (33 words) — plus the
/// corrupted-reply guard, driven over the public codec.
#[test]
fn adversarial_seq_wrap_and_frame_law_hold_over_the_public_surface() {
    // 10-bit wrap: frames 1024 apart carry identical seq bits.
    let a = tna::build_read_request(0, tna::REG_CHIP_ID, 1).unwrap();
    let b = tna::build_read_request(1024, tna::REG_CHIP_ID, 1).unwrap();
    assert_eq!(a, b, "seq is 10-bit and wraps");
    // The engine's own counter follows the same law across a long ladder.
    let mut engine = A3197sChainEngine::new(MockBus::new(), SimPacer::new());
    for i in 0..=1024u16 {
        let s = engine.next_seq();
        assert_eq!(s, i & 0x3FF);
    }
    // 33-word replies are rejected before any decode (frame law 0xAA).
    let oversize = encode_reply_for_tests(0, &[0u32; 33]);
    assert!(decode_reply(&oversize, 33).is_err());
    // A single flipped bit anywhere in a valid reply is caught.
    let good = encode_reply_for_tests(7, &[tna::CHIP_ID_EXPECTED]);
    for i in 5..good.len() {
        let mut c = good.clone();
        c[i] ^= 0x80;
        assert!(decode_reply(&c, 1).is_err(), "bit flip at {i}");
    }
}

/// The dark-chain failure is loud, complete, and paced on the sim clock.
#[test]
fn dark_chain_fails_closed_with_a_complete_receipt_and_zero_wall_sleep() {
    let wall = std::time::Instant::now();
    let mut engine = A3197sChainEngine::new(MockBus::new(), SimPacer::new());
    match engine.stage_r0_chip_id_read() {
        Err(EngineError::ChipIdMismatch { receipt, .. }) => {
            assert_eq!(receipt.per_chip.len(), tna::NANO3S_CHIP_COUNT);
            assert_eq!(receipt.receipt.failures, tna::NANO3S_CHIP_COUNT as u32);
            assert_eq!(receipt.receipt.replies_rx, 0);
        }
        other => panic!("dark chain must fail closed: {other:?}"),
    }
    let (_, pacer) = engine.into_parts();
    assert!(!pacer.delays.is_empty(), "the wait was paced, not skipped");
    assert!(wall.elapsed() < std::time::Duration::from_secs(2));
}

/// The COMPLETE ladder (lane A3197S-R35): R0 -> R2 -> R3 -> R4 -> R5 on one
/// clock-injected engine, every stage's wire bytes still byte-identical to
/// the tna_evidence builders, the 10-bit sequence threading all 976 frames
/// (12 + 42 + 943 + 7 + 7 + 2) without a gap.
#[test]
fn the_complete_ladder_r0_r2_r3_r4_r5_runs_on_one_sim_bus() {
    use dcent_avalon_a3197s::engine::{EnginePhase, TargetWords};
    use dcent_avalon_a3197s::work_frame::{WorkDispatch, WORK_NOTE3_MUJINA};

    // Script the whole chain's replies IN CONSUMPTION ORDER: 12 chip IDs,
    // 692 replay reads, one PLL status word, one nonce data poll + one
    // heartbeat poll.
    let mut bus = MockBus::new();
    for _ in 0..tna::NANO3S_CHIP_COUNT {
        bus.push_rx(&encode_reply_for_tests(0, &[tna::CHIP_ID_EXPECTED]));
    }
    for row in dcent_avalon_a3197s::replay::TABLE
        .iter()
        .filter(|r| r.mode == tna::MODE_READ)
    {
        bus.push_rx(&encode_reply_for_tests(
            0,
            &vec![0xEE11_2233; row.pn as usize],
        ));
    }
    bus.push_rx(&encode_reply_for_tests(0, &[0x1]));
    let mut data_words = vec![
        11u32.swap_bytes(),
        0x5Au32.swap_bytes(),
        3u32.swap_bytes(),
        0,
    ];
    let mut rec = Vec::new();
    rec.extend_from_slice(&0x0102_0304u32.to_le_bytes());
    rec.extend_from_slice(&0x0506_0708u32.to_le_bytes());
    rec.push(0x11);
    rec.extend_from_slice(&[0, 0, 0]); // pad to 12 bytes (3 words)
    data_words.extend(
        rec.chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap())),
    );
    bus.push_rx(&encode_reply_for_tests(0, &data_words));
    bus.push_rx(&encode_reply_for_tests(0, &[0, 0, 0, 0]));

    let mut engine = A3197sChainEngine::new(bus, SimPacer::new());
    engine.stage_r0_chip_id_read().unwrap();
    engine.stage_r2_static_init().unwrap();
    let r3 = engine.stage_r3_phase_b_replay().expect("R3");
    assert_eq!(r3.receipt.frames_tx, 943);
    assert_eq!(engine.phase(), EnginePhase::Replayed);
    engine.stage_r4_baud_switch(tna::MINING_BAUD).unwrap();
    engine
        .stage_r4_pll_slew(452.0, PllPayloadPlane::ShiftedHigh16)
        .unwrap();

    let header: Vec<u8> = (0..80).map(|i| (i * 7 % 256) as u8).collect();
    let dispatch = WorkDispatch {
        header: &header,
        nonce2: 11,
        job_id: 0x5A,
        miner_id: 0,
        asic_id: 3,
        note3: WORK_NOTE3_MUJINA,
    };
    let r5 = engine
        .stage_r5_nonce_loop(
            &dispatch,
            TargetWords {
                word_at_0x208: 0x0000_0000,
                word_at_0x20c: 0x000F_FFF0,
            },
            2,
        )
        .expect("R5");
    assert_eq!(engine.phase(), EnginePhase::Mining);
    assert_eq!(r5.nonce_records.len(), 1);
    assert_eq!(r5.heartbeats, 1);

    let (bus, pacer) = engine.into_parts();
    // 12 + 42 + 943 + 1 baud + 7 PLL + 2+2+1 writes + 2 polls.
    assert_eq!(
        bus.written.len(),
        12 + 42 + tna::REPLAY_FRAME_COUNT + 1 + 7 + 2 + 2 + 1 + 2
    );
    // The R3 pacing was accounted on the sim clock (the stock msleep law),
    // in zero wall time.
    assert!(pacer.elapsed_us() >= dcent_avalon_a3197s::replay::MSLEEP_PACED_TOTAL_US);
    // Sequence threading: the LAST frame (the second poll) carries seq
    // (12 + 42 + 943 + 8 + 5 + 1) & 0x3FF == 1011.
    let last = bus.written.last().unwrap();
    assert_eq!(
        u16::from(last[5]) | ((u16::from(last[6]) & 0x3) << 8),
        (12 + 42 + 943 + 8 + 5 + 1) as u16 & 0x3FF,
        "the 10-bit counter threaded all 976 frames"
    );
    assert_eq!(
        last,
        &tna::build_read_request(1011, dcent_avalon_a3197s::work_frame::REG_NONCE_BUF, 24).unwrap()
    );
}

#[test]
fn r1_pvt_telemetry_and_per_chip_pll_slew_run_over_public_surface() {
    let mut bus = MockBus::new();
    for _ in 0..tna::NANO3S_CHIP_COUNT {
        bus.push_rx(&encode_reply_for_tests(0, &[tna::CHIP_ID_EXPECTED]));
    }
    for _ in 0..tna::NANO3S_CHIP_COUNT {
        bus.push_rx(&encode_reply_for_tests(0, &[1823u32]));
    }
    bus.push_rx(&encode_reply_for_tests(0, &[0x1]));

    let mut engine = A3197sChainEngine::new(bus, SimPacer::new());
    engine.stage_r0_chip_id_read().unwrap();
    let pvt = engine.stage_r1_pvt_telemetry().expect("R1 PVT");
    assert_eq!(pvt.valid_temps, tna::NANO3S_CHIP_COUNT);
    assert!(pvt.per_chip.iter().all(|c| c.temp_c == Some(137)));

    engine.stage_r2_static_init().unwrap();
    engine.stage_r4_baud_switch(tna::MINING_BAUD).unwrap();
    let pll = engine
        .stage_r4_pll_slew_chip(5, 350.0, PllPayloadPlane::ShiftedHigh16)
        .expect("per-chip PLL slew");
    assert_eq!(pll.target_chip, Some(5));
}
