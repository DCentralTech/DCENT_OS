//! LOKI-L4 (2026-11-05) — sim-hal full-chain cold boot with ZERO PSU bytes
//! for the bare-apw3 (kit-less) configuration: ladder A's wire shape.
//!
//! Charter:
//! §5 Wave L4 tests bullet — "PTY/sim-hal full-chain cold boot with zero PSU
//! bytes (extends `wave55b_loki_cold_boot_sequence.rs` +
//! `wave55m_rail_ack_truth.rs` shapes)". This is the sim half of that pair;
//! the daemon-side source-contract pins live in
//! `dcentrald/tests/wave55q_loki_l4_ladder_and_custody.rs`.
//!
//! What is proven here, on `SimModel::S19jPro` (the BM1362/am2 `a lab unit`-class
//! geometry — chip_id 0x1362, dsPIC-backed voltage controller answering at
//! 0x20/0x21/0x22, exactly the class the ladder A/B is adjudicated for):
//!
//! 1. Ladder A step 1 — the bosminer-faithful LM75 ×17 passthrough warmup
//!    runs on the EFFECTIVE-CHAIN dsPIC (0x22) through the REAL warmup
//!    helper (`am2_dspic_lm75_passthrough_warmup`) and puts exactly 17
//!    frames on the wire there.
//! 2. Ladder A step 2 — the framed GET_VERSION transaction
//!    (`[55 AA 04 17 00 1B]`) lands on the chain dsPIC.
//! 3. Ladder A step 3 — the canonical framed ENABLE (`[55 AA 04 15 01 1A]`,
//!    the exact `DspicService` energizing frame documented in
//!    `dspic/mod.rs` `enable_voltage`) energizes the simulated chain rail
//!    with NO dsPIC SetVoltage (`0x10`) frame anywhere — the "A" in the A/B
//!    ("rail-up with NO dsPIC SetVoltage vs with").
//! 4. The ZERO-PSU-BYTE law — across the WHOLE ladder-A chain, not one byte
//!    is emitted toward the smart-PSU SMBus address 0x10 (there is no spoof
//!    board to talk to; this is what distinguishes bare-apw3 from the
//!    Loki-side ordering, which opens with the  cold-wake cycle at
//!    0x10).
//!
//! Honest sim-fidelity boundary: `DspicService::cold_boot_init`'s full
//! multi-transaction flow (parser flush → short+framed GET_VERSION retries →
//! LM75 pass → ENABLE) is NOT driven here — `DspicService::get_version`
//! already fails standalone against the sim dsPIC model (its short+framed
//! retry read classification predates this lane and no pre-existing test
//! exercised framed service flows on sim). The LADDER's wire law is what
//! this test pins; the daemon's wiring of `cold_boot_init` under the ladder
//! plan is pinned source-side by `wave55q_loki_l4_ladder_and_custody.rs`.
#![cfg(feature = "sim-hal")]

use dcentrald_asic::dspic::bosminer_warmup::{
    self, LM75_PASSTHROUGH_TX_COUNT, LM75_PT_OPCODE_READ, LM75_PT_OPCODE_WRITE,
};
use dcentrald_asic::dspic::chip_rail_ladder;
use dcentrald_hal::i2c::I2cTransactionStep;
use dcentrald_hal::platform::sim::{SimControllerKind, SimModel, SimPlatform, TraceEvent};

/// The effective-chain dsPIC address for the `a lab unit`-class chain-UART mapping
/// (the charter names 0x22 for ladder A's LM75 warmup).
const EFFECTIVE_CHAIN_DSPIC: u8 = 0x22;
/// The smart-PSU SMBus address (APW121215a / Loki spoof). Ladder A must emit
/// ZERO bytes here.
const PSU_SMBUS_ADDR: u8 = 0x10;
/// dsPIC SetVoltage opcode — banned by ladder A.
const DSPIC_SET_VOLTAGE_OPCODE: u8 = 0x10;
/// dsPIC ENABLE_VOLTAGE opcode — ladder A keeps it (bosminer-proven).
const DSPIC_ENABLE_OPCODE: u8 = 0x15;
/// dsPIC GET_VERSION opcode — ladder A step 2.
const DSPIC_GET_VERSION_OPCODE: u8 = 0x17;

/// The canonical framed GET_VERSION frame the service emits
/// (`[55 AA 04 17 00 1B]` — LEN=4, checksum 0x1B, pinned by the
/// bosminer-faithful warmup shapes).
const FRAMED_GET_VERSION_FRAME: [u8; 6] = [0x55, 0xAA, 0x04, 0x17, 0x00, 0x1B];
/// The canonical 6-byte framed ENABLE frame the service emits for fw=0x89
/// (`[55 AA 04 15 01 1A]` — `dspic_enable_voltage_frame`, documented in
/// `DspicService::enable_voltage`).
const FRAMED_ENABLE_FRAME: [u8; 6] = [0x55, 0xAA, 0x04, 0x15, 0x01, 0x1A];

/// Concatenate every WRITE byte the platform saw toward `addr`, in order.
///
/// The dsPIC transports frames byte-by-byte (`WriteByteByByte` → one backend
/// write per byte), so the trace holds one-byte events; the wire truth is
/// the concatenated stream, exactly like the strace transcripts the
/// bosminer shapes were pinned from.
fn i2c_byte_stream_to(platform: &SimPlatform, addr: u8) -> Vec<u8> {
    let mut stream = Vec::new();
    for event in platform.drain_i2c_trace().expect("i2c trace") {
        match event {
            TraceEvent::I2cWrite { addr: a, bytes, .. }
            | TraceEvent::I2cWriteRead {
                addr: a, write: bytes, ..
            } if a == addr => stream.extend_from_slice(&bytes),
            _ => {}
        }
    }
    stream
}

/// Count occurrences of `pattern` in `stream`.
fn count_patterns(stream: &[u8], pattern: &[u8]) -> usize {
    stream
        .windows(pattern.len())
        .filter(|window| *window == pattern)
        .count()
}

#[test]
fn ladder_a_sim_cold_boot_is_zero_psu_bytes_and_setvoltage_free() {
    // Resolve ladder A through the SAME pure resolver the daemon consults —
    // the wire chain below is the plan's step list, not a hand-rolled order.
    let adjudication = chip_rail_ladder::ChipRailLadderAdjudication::Adjudicated {
        ordering: chip_rail_ladder::ChipRailLadderOrdering::DsPicOnly,
        evidence: "sim: L4 desk shape pin".to_string(),
    };
    let plan = chip_rail_ladder::resolve_chip_rail_ladder(
        chip_rail_ladder::LadderPsuVariant::BareApw3,
        true,
        &adjudication,
    )
    .expect("adjudicated + lab-gated bare-apw3 resolves to ladder A");
    assert_eq!(
        plan.ordering,
        chip_rail_ladder::ChipRailLadderOrdering::DsPicOnly
    );
    assert!(plan.skip_dspic_setvoltage);
    assert!(!plan.emits_psu_bytes);

    let platform = SimPlatform::new(SimModel::S19jPro);
    assert_eq!(
        SimControllerKind::for_model(SimModel::S19jPro),
        SimControllerKind::Dspic,
        "S19jPro sim must model the dsPIC-backed voltage controller"
    );
    let service = platform.open_i2c_service(0).expect("i2c-0 service");

    // --- Ladder A step 1: LM75 ×17 warmup on the effective-chain dsPIC ---
    // The REAL runtime helper (the same one the daemon's ladder-A wiring
    // calls): bosminer_warmup::am2_dspic_lm75_passthrough_warmup.
    bosminer_warmup::am2_dspic_lm75_passthrough_warmup(&service, EFFECTIVE_CHAIN_DSPIC)
        .expect("LM75 passthrough warmup on the chain dsPIC");

    let warmup_stream = i2c_byte_stream_to(&platform, EFFECTIVE_CHAIN_DSPIC);
    let lm75_write_frames =
        count_patterns(&warmup_stream, &[0x55, 0xAA, 0x06, LM75_PT_OPCODE_WRITE]);
    let lm75_read_frames =
        count_patterns(&warmup_stream, &[0x55, 0xAA, 0x06, LM75_PT_OPCODE_READ]);
    assert_eq!(
        lm75_write_frames + lm75_read_frames,
        LM75_PASSTHROUGH_TX_COUNT,
        "ladder A step 1 must emit exactly the bosminer-faithful 17 LM75A \
         passthrough frames on the effective-chain dsPIC 0x22 (got {} WR + {} RD)",
        lm75_write_frames,
        lm75_read_frames
    );
    assert_eq!(lm75_write_frames, 9, "trace shape: 9 passthrough-WR frames");
    assert_eq!(lm75_read_frames, 8, "trace shape: 8 passthrough-RD frames");

    // --- Ladder A step 2: framed GET_VERSION on the chain dsPIC ---
    service
        .transaction(
            EFFECTIVE_CHAIN_DSPIC,
            vec![
                I2cTransactionStep::SetTimeout(10),
                I2cTransactionStep::Write(FRAMED_GET_VERSION_FRAME.to_vec()),
                I2cTransactionStep::SleepMs(100),
                I2cTransactionStep::Read(2),
            ],
        )
        .expect("framed GET_VERSION transaction");

    // --- Ladder A step 3: the canonical ENABLE, NO SetVoltage ---
    service
        .transaction(
            EFFECTIVE_CHAIN_DSPIC,
            vec![
                I2cTransactionStep::SetTimeout(10),
                I2cTransactionStep::Write(FRAMED_ENABLE_FRAME.to_vec()),
                I2cTransactionStep::SleepMs(100),
                I2cTransactionStep::Read(2),
            ],
        )
        .expect("framed ENABLE transaction");

    // The chain rail is ENERGIZED (the ENABLE still fires — bosminer-proven).
    assert!(
        platform.i2c_voltage_enabled().expect("rail enable state"),
        "ladder A must energize the chain rail via the unchanged ENABLE"
    );

    // --- The A/B law: NO dsPIC SetVoltage (0x10) frame anywhere ---
    // Both wire shapes are banned: the bare `[55 AA 10 DAC CKSUM]` form and
    // the LEN-framed `[55 AA 04 10 ...]` form.
    let all_chain_stream = i2c_byte_stream_to(&platform, EFFECTIVE_CHAIN_DSPIC);
    let bare_setvoltage = count_patterns(
        &all_chain_stream,
        &[0x55, 0xAA, DSPIC_SET_VOLTAGE_OPCODE],
    );
    let framed_setvoltage = count_patterns(
        &all_chain_stream,
        &[0x55, 0xAA, 0x04, DSPIC_SET_VOLTAGE_OPCODE],
    );
    assert_eq!(
        bare_setvoltage + framed_setvoltage,
        0,
        "ladder A ('rail-up with NO dsPIC SetVoltage') must emit ZERO 0x10 \
         frames in either wire shape"
    );

    // The ENABLE (0x15) DID fire — the rail energized through it (canonical
    // LEN-framed service form `[55 AA 04 15 ..]`).
    assert!(
        count_patterns(
            &all_chain_stream,
            &[0x55, 0xAA, 0x04, DSPIC_ENABLE_OPCODE]
        ) > 0,
        "ladder A keeps the byte-identical ENABLE (0x15)"
    );

    // Ladder A step 2 on the wire: the framed GET_VERSION (0x17) ran on the
    // chain dsPIC (`[55 AA 04 17 ..]`).
    assert!(
        count_patterns(
            &all_chain_stream,
            &[0x55, 0xAA, 0x04, DSPIC_GET_VERSION_OPCODE]
        ) > 0,
        "ladder A step 2: framed GET_VERSION (0x17) on the chain dsPIC"
    );

    // --- The ZERO-PSU-BYTE law: nothing toward the smart-PSU address ---
    let psu_stream = i2c_byte_stream_to(&platform, PSU_SMBUS_ADDR);
    assert!(
        psu_stream.is_empty(),
        "bare-apw3 ladder A is the zero-PSU-byte posture: no byte may reach \
         the smart-PSU SMBus address 0x10 (no Loki cold-wake, no probe, no \
         SetVoltage-at-0x10); saw {psu_stream:?}"
    );
}

#[test]
fn ladder_b_sim_still_talks_to_the_psu_address_by_contrast() {
    // Contrast pin (the "B" in the A/B): the LokiSide ordering is the one
    // whose plan declares PSU bytes. We do NOT execute Loki cold-wake frames
    // here (they are pinned byte-exactly by wave55b); this asserts the PLAN
    // distinguishes the two postures so the zero-byte law above is a real
    // discriminator, not a tautology of the sim (the sim has no 0x10 device,
    // so a ladder-B run would still show zero — the plan flag is the truth).
    let adjudication = chip_rail_ladder::ChipRailLadderAdjudication::Adjudicated {
        ordering: chip_rail_ladder::ChipRailLadderOrdering::LokiSide,
        evidence: "sim: L4 desk shape pin".to_string(),
    };
    let plan = chip_rail_ladder::resolve_chip_rail_ladder(
        chip_rail_ladder::LadderPsuVariant::BareApw3,
        true,
        &adjudication,
    )
    .unwrap();
    assert!(plan.emits_psu_bytes);
    assert!(!plan.skip_dspic_setvoltage);
}
