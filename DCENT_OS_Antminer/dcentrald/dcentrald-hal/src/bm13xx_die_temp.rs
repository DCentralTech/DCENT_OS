//! BM13xx per-chip die-temperature readback (Synopsys DWC PVT macro).
//!
//! # What this module is
//!
//! The hardware-facing half of the T1/T3/W4 fix
//! ( §4 follow-up 1):
//! a per-chip-family die-temp register table, the frame decoder for the
//! register-read response, the BM1368 sensor enable/power-down executor, and
//! the shared snapshot store that serial mining runtimes publish into and the
//! daemon thermal loop reads at the `supervisor_board_sensors()` call site.
//! The decode constants and the transfer function live in
//! [`dcentrald_api_types::bm1368_temperature`] (the API contract crate); the
//! nonce-safe REGISTER CONVERSATION machinery lives in
//! `dcentrald_hal::serial_chain::BoundedSerialResponseIo` plus (for per-chip
//! correlated reads) `dcentrald_asic::register_transaction::read_register`.
//!
//! # Register evidence (desk-pinned, per family)
//!
//! Every family row below cites the exact held binary it was read from. A
//! family is only admitted when the DATA register is pinned by held evidence;
//! where the enable/control register is NOT pinned, the row says so and no
//! enable write is ever issued for that family (a read of the data register
//! is issued — it is read-only — but the reading may be absent until an
//! enable is proven).
//!
//! * **BM1368** (S21/T21) — FULLY pinned. Bitmain AMTC S21 factory
//!   single-board-test jig, decompiled tree
//!
//!   (byte-identical binary also held at ):
//!   * `set_chain_asic_synopsys_temp@CF5DC.c` — control register **0xB0**
//!     (176), value bits `ts_soft_rstn`=bit 17 (0x0002_0000),
//!     `ts_cload`=bit 24 (0x0100_0000), `run_en`=bit 28 (0x1000_0000),
//!     `ts_pd`=bit 31 (0x8000_0000), written via `send_set_config_command`;
//!   * `get_chain_asic_synopsys_temp@CF628.c` — data register **0xB4**
//!     (180) via `send_get_status_command` (the jig dispatch has both the
//!     unicast form with an explicit chip address and the broadcast form);
//!   * `read_temperature_from_asic@35B28.c` — enable sequence: three
//!     reg-0xB0 writes (soft_rstn → cload → run_en) 10 ms apart, then the
//!     0xB4 read loop; teardown writes `ts_pd`;
//!   * `get_register_value_with_ext_data@2CD9C.c` — response check
//!     `register_addr == 180`, valid = bit 31 of the BE32 value, decode
//!     `temp_c = (u16)value * 0.171342 - 299.5144`, per-chip index =
//!     `asic_addr / address_interval`.
//! * **BM1370** (S21 Pro / S21 XP; both held jigs are `Asic_Type == BM1370`)
//!   — DATA register **0xFF** (255) pinned by two independent Bitmain jigs:
//!   * `S21pro/single_board_test.dec/get_register_value_with_ext_data@2C51C.c`
//!     — fn 9 unicast `send_get_status_command(chain, 0, which_asic *
//!     gAddress_interval, 255)` and fn 5 broadcast
//!     `send_get_status_command(chain, 1u, 0, 255)`; response check
//!     `register_addr == 255`; identical transfer function and valid bit;
//!   * `S21xp/single_board_test.dec/get_register_value_with_ext_data@2F808.c`
//!     — same registers, both unicast and broadcast dispatch forms.
//!   The enable/control sequence for BM1370 is NOT pinned (the S21pro/S21xp
//!   `set_chain_asic_synopsys_temp` decompilations are stubbed) — no enable
//!   write is issued for this family.
//! * **BM1362** (S19j Pro) — DATA register **0xB4** pinned from the held
//!   LuxOS `luxminer` ELF (S19j Pro/BM1362 corpus,
//!   ,
//!   ARM32 disassembly): the die-temp decode path at `0x3cb13c-0x3cb178` is
//!   gated on the response register field `(word & 0xFF00) == 0xB400` and
//!   then multiplies the big-endian low 16 bits of the value field by the
//!   f64 pair `0.171342 / -299.5144` stored at file offsets
//!   `0x3CB490/0x3CB498` (byte-identical to the Bitmain S21 jig constants —
//!   REPORT.md row W4), clamping against 200.0 (`0x3CB4A0`). The
//!   enable/control register for BM1362 is NOT pinned by held evidence (the
//!   S19j Pro AMTC jig ELF is stripped and carries no Synopsys constants;
//!   LuxOS's enable path was not recovered) — no enable write is issued for
//!   this family.
//! * **BM1398** (S19 / S19 Pro / S19j / T19) — pinned from held VNish
//!   production firmware for the **Antminer S19j** (BM1398; package
//!   `fw-info` names the machine), `BM1398_REGISTER.md` §4:
//!   * data register **0xB4** — the broadcast read frame is built
//!     byte-exact as `[0x52, 0x05, 0x00, 0xB4, CRC5]` (VMA 0xc54d0-0xc5510 in
//!     `vnish-farm/s19j/vnishfarm-1.2.6-rc5-bb-nand-install/.../cgminer`;
//!     identical in the independent `awesome-1.2.6` branch at 0xcb52c) —
//!     the same `fifo_read_reg_bcast` grammar dcentrald-asic uses;
//!   * control register **0xB0** — three enable writes `{0x0002_0000,
//!     0x0102_0000, 0x0F02_0000}` 10 units apart (soft_rstn → cload-ish →
//!     multi-bit run word; NOTE: VNish's third word 0x0F02_0000 differs
//!     from the S21-jig run_en step 0x1002_0000) plus the 0x8000_0000
//!     `ts_pd`-class teardown write to 0xB0 (0xca708/0xca75c), and
//!     parameterized 0xB0 helpers OR-ing exactly the jig's four named bits
//!     {0x0002_0000, 0x0100_0000, 0x1000_0000, 0x8000_0000};
//!   * decode `u16 × 0.171342 − 299.5144` (constants verified in-binary,
//!     file 0xb58a8/0xb58b0);
//!   * corroborated by Bitmain's own BM1398 factory jig, whose protocol
//!     library SHIPS (unused, dead code) broadcast+unicast read accessors
//!     for regs 0xB0/0xB4/0xB8 and a 0xB0 RMW writer
//!     (`amtc-s19pro-jig/single_board_test_bm1398`, wrappers at
//!     VMA 0x2a86c-0x2a8ae; its live factory temp path is the NCT218
//!     chain pass-through via reg 0x1C reads).
//!   The BM1398 host lives in `dcentrald`'s native BM1398 runtime
//!   (`s19_bm1398_native_mining.rs`, gated poll); its enable/teardown
//!   executors are the family-scoped functions below
//!   ([`enable_die_temp_sensor_bm1398`] /
//!   [`power_down_die_temp_sensor_bm1398`]) because the VNish-pinned
//!   BM1398 enable words DIVERGE from the S21-jig words the generic
//!   BM1368 executor issues.
//! * **BM1366** (S19k Pro / S19 XP) — pinned from held VNish production
//!   firmware for the **Antminer S19k Pro** (BM1366; package `fw-info` names
//!   `miner=Antminer S19k Pro, model=s19kpro, platform=aml`),
//!   `S19K_DECODE_SITE.md`:
//!   * data register **0xB4** — the broadcast read frame is built byte-exact
//!     as `[0x52, 0x05, 0x00, 0xB4, CRC5]` (file 0xb5980-0xb59c0 in
//!     `vnish-farm/s19kpro/vnishfarm-1.2.6-rc5-aml-nand-install/rootfs/usr/bin/
//!     cgminer`, VMA 0xc5980), AND the response handler gates on the echoed
//!     register byte `resp[5] == 0xB4` plus the expected response count
//!     (file 0xb5ba0-0xb5bb4) — request-side AND response-side pins;
//!   * control register **0xB0** — three enable writes `{0x0002_0000,
//!     0x0102_0000, 0x0F02_0000}` 10 units apart (file 0xb58f4-0xb5978,
//!     byte-identical to the VNish BM1398 sequence) plus the `0x8000_0000`
//!     `ts_pd` teardown write to 0xB0 (file 0xb5d0c-0xb5d2c), and
//!     parameterized 0xB0 helpers OR-ing the jig bit set {0x0002_0000,
//!     0x0100_0000, 0x1000_0000, 0x8000_0000} (file 0xb6e04);
//!   * decode `(value & 0xFFFF) × 0.171342 − 299.5144` via `vmla.f64`
//!     (constants at file 0xb5db8/0xb5dc0);
//!   * four independent builds agree (vnishfarm-1.2.6-rc5 aml, awesome-1.2.6
//!     aml, vnish-1.2.7 aml + xil packages all carry the pair; the 1.2.7
//!     triple is byte-identical at file 0xbb25c-0xbb2b4).
//!   NO HOST consumes this row today (the S19k native executor is dormant
//!   and the modern-native die-temp arm gate excludes Bm1366 by identity) —
//!   nothing arms and no enable is issued by the row alone; the same
//!   third-enable-word caveat as BM1398 applies (VNish `0x0F02_0000`; the
//!   S21-jig `run_en` step `0x1002_0000`) — see
//!   [`bm1398_temp_ctrl_words`]. Contrast, same platform: Bitmain stock
//!   S19k Pro "chip temp" is the board NCT218/TMP451 chain pass-through
//!   (DIE_TEMP_EVIDENCE_ROUND2 §3.1) and Braiins's aarch64 bosminer decodes
//!   per-chip die temps ONLY in its bm1368 driver (the S19k decode site
//!   0x86B338 belongs to `hashchain/bm1368.rs`; the bm1366 driver carries no
//!   temperature read and the live `a lab unit` unit monitored LM75 sensors only —
//!   S19K_DECODE_SITE.md §2-4).
//! * **BM1387** — NOT admitted. No held evidence pins a die-temp data
//!   register (BM1387 has no Synopsys macro — REPORT.md W4 byte-pattern
//!   sweep). [`die_temp_spec`] returns `None` and
//!   [`die_temp_support_reason`] explains the refusal. Do NOT "extend" the
//!   table by family resemblance without a pinned binary.
//!
//! # Honesty
//!
//! *IMPLEMENTED, DESK-TESTED — NOT LIVE-PROVEN.* The decode is proven
//! against factory-jig golden vectors and the transfer constants are
//! multi-vendor-confirmed (Bitmain jig + LuxOS byte-identical; Braiins ships
//! the same slope with offset −298.829032, i.e. +0.685 °C hotter — recorded,
//! deliberately NOT adopted). No reading from a live miner exists yet: the
//! first live validation run must confirm frame shapes, the un-pinned
//! BM1362/BM1370 enable behaviour, and decode plausibility before any
//! control decision consumes these values. Until then the serial-runtime
//! poll is operator-gated (default OFF) and, where no feed is published, the
//! supervisor falls back to the gated board→chip estimator
//! (`THERMAL_FIX_NOTES.md` T1) exactly as before.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use dcentrald_api_types::bm1368_temperature::{
    bm1368_decode_synopsys_temp_c, BM1368_SYNOPSYS_TEMP_DATA_REG,
};
use dcentrald_common::AsicProtocolIdentity;

/// BM13xx serial response body length (value BE32 + asic + reg + 2 + flags).
/// Same shape as `dcentrald_common::s19k_bm1366_uart_rx::BM1366_UART_RESP_BODY_LEN`
/// and `dcentrald_asic::register_transaction::RegisterResponseLayout::Body9`.
pub const BM13XX_RESP_BODY_LEN: usize = 9;
/// Response body offset of the 32-bit big-endian register value.
pub const BM13XX_RESP_VALUE_OFF: usize = 0;
/// Response body offset of the responding ASIC address.
pub const BM13XX_RESP_ASIC_OFF: usize = 4;
/// Response body offset of the echoed register address.
pub const BM13XX_RESP_REG_OFF: usize = 5;
/// Response body offset of the flags/trailer byte (bit 7 set = job/nonce).
pub const BM13XX_RESP_FLAGS_OFF: usize = 8;
/// Flags-byte bit marking a job/nonce response (not a command reply).
pub const BM13XX_RESP_FLAGS_JOB_BIT: u8 = 0x80;

/// Synopsys die-temp data register used by BOTH BM1368 and BM1362
/// (0xB4; BM1368 pinned by the Bitmain S21 jig, BM1362 by the LuxOS ELF).
pub const SYNOPSYS_TEMP_DATA_REG_B4: u8 = BM1368_SYNOPSYS_TEMP_DATA_REG;
/// Synopsys die-temp data register pinned for BM1370 (S21 Pro / S21 XP jigs).
pub const SYNOPSYS_TEMP_DATA_REG_FF: u8 = 0xFF;
/// LuxOS's die-temp sanity bound (f64 `200.0` at luxminer file offset
/// 0x3CB4A0, immediately after the transfer pair): a decoded reading at or
/// above it is treated as non-physical and dropped.
pub const DIE_TEMP_PLAUSIBLE_MAX_C: f32 = 200.0;

/// Per-family die-temp readback contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bm13xxDieTempSpec {
    /// Register read for the die-temp code word (the response echoes it).
    pub data_reg: u8,
    /// `true` when held evidence shows a BROADCAST read of `data_reg`
    /// (every chip answers in one burst) in addition to the unicast form.
    pub broadcast_read_evidenced: bool,
    /// Control register of the Synopsys temp macro, when pinned. `None`
    /// means held evidence does NOT pin an enable sequence for this family
    /// and [`enable_die_temp_sensor`] refuses (writes nothing).
    pub ctrl_reg: Option<u8>,
    /// Evidence provenance string (held binary + function offsets).
    pub evidence: &'static str,
}

impl Bm13xxDieTempSpec {
    /// BM1368 (S21 jig): ctrl 0xB0 + data 0xB4, unicast and broadcast reads.
    pub const BM1368: Bm13xxDieTempSpec = Bm13xxDieTempSpec {
        data_reg: SYNOPSYS_TEMP_DATA_REG_B4,
        broadcast_read_evidenced: true,
        ctrl_reg: Some(0xB0),
        evidence: "Bitmain AMTC S21 jig: set_chain_asic_synopsys_temp@CF5DC (ctrl 0xB0), \
                   get_chain_asic_synopsys_temp@CF628 (data 0xB4), \
                   read_temperature_from_asic@35B28 (enable sequence), \
                   get_register_value_with_ext_data@2CD9C (decode); \
                   vendor-inputs/repos/bitmain-antminer-binaries/S21/single_board_test.dec",
    };

    /// BM1370 (S21 Pro / S21 XP jigs): data 0xFF, unicast + broadcast reads
    /// evidenced; enable sequence NOT pinned (stubbed decompilation).
    pub const BM1370: Bm13xxDieTempSpec = Bm13xxDieTempSpec {
        data_reg: SYNOPSYS_TEMP_DATA_REG_FF,
        broadcast_read_evidenced: true,
        ctrl_reg: None,
        evidence: "Bitmain AMTC S21pro + S21xp jigs (both Asic_Type=BM1370): \
                   get_register_value_with_ext_data@2C51C/@2F808 \
                   (fn 9 unicast / fn 5 broadcast read of reg 255, response check \
                   register_addr==255, transfer 0.171342/-299.5144, valid bit 31); \
                   enable sequence NOT pinned (set_chain_asic_synopsys_temp stubbed)",
    };

    /// BM1362 (S19j Pro; LuxOS luxminer ELF): data 0xB4, decode path gated on
    /// the response reg field 0xB4 with the byte-identical transfer pair;
    /// enable sequence NOT pinned.
    pub const BM1362: Bm13xxDieTempSpec = Bm13xxDieTempSpec {
        data_reg: SYNOPSYS_TEMP_DATA_REG_B4,
        broadcast_read_evidenced: false,
        ctrl_reg: None,
        evidence: "LuxOS luxminer ELF (S19j Pro/BM1362): transfer f64 pair \
                   0.171342/-299.5144 @0x3CB490/0x3CB498, decode gated on the \
                   response register field == 0xB4 (0x3cb13c: and r0,#0xFF00; \
                   cmp #0xB400), 200.0 sanity clamp @0x3CB4A0; \
                   vendor-inputs/research/luxos/79-live-2026-04-29/binaries/luxminer",
    };

    /// BM1398 (S19/S19 Pro/S19j/T19; VNish Antminer S19j builds): data 0xB4
    /// via a byte-exact broadcast read frame `[0x52 05 00 B4 CRC5]`, ctrl
    /// 0xB0 (3-step enable + 0x8000_0000 teardown), Bitmain-variant
    /// transfer. Enable-word divergence vs the BM1368 jig recorded below.
    pub const BM1398: Bm13xxDieTempSpec = Bm13xxDieTempSpec {
        data_reg: SYNOPSYS_TEMP_DATA_REG_B4,
        broadcast_read_evidenced: true,
        ctrl_reg: Some(0xB0),
        evidence: "VNish production firmware for the Antminer S19j (BM1398; \
                   rootfs/etc/fw-info: miner=Antminer S19J, model=s19j): \
                   vendor-inputs/extractions/vnish-farm/s19j/\
                   vnishfarm-1.2.6-rc5-bb-nand-install/rootfs/usr/bin/cgminer — \
                   three reg-0xB0 enable writes {0x0002_0000, 0x0102_0000, \
                   0x0F02_0000} 10 units apart (VMA 0xc5458-0xc54cc), then the \
                   broadcast die-temp read frame [0x52,0x05,0x00,0xB4,CRC5] \
                   (0xc54d0-0xc5510) and the u16*0.171342-299.5144 decode \
                   (constants @file 0xb58a8/0xb58b0, vldr @0xc55f6/0xc55fa); \
                   ts_pd-class teardown 0x8000_0000->reg 0xB0 @0xca708/0xca75c; \
                   0xB0 helpers OR-ing the jig bit set {0x20000,0x1000000,\
                   0x10000000,0x80000000} @0xc6958/0xcb8b0. Independent build \
                   branch byte-identical: awesome-1.2.6 (0xcb4c4-0xcb56c); \
                   third copy: vnish-firmware/s19j-bb-nand. Corroborated by \
                   the Bitmain BM1398 factory jig's shipped (dead) 0xB0/0xB4/\
                   0xB8 read accessors (amtc-s19pro-jig, VMA 0x2a86c-0x2a8ae). \
                   CAVEAT: VNish's third enable word 0x0F02_0000 differs from \
                   the BM1368 jig run_en step 0x1002_0000 — see \
                   \
                   BM1398_REGISTER.md §4.3 before wiring any enable executor \
                   for this family",
    };

    /// BM1366 (S19k Pro / S19 XP; VNish Antminer S19k Pro builds): data 0xB4
    /// via a byte-exact broadcast read frame `[0x52 05 00 B4 CRC5]` AND a
    /// response-side echo gate on reg 0xB4, ctrl 0xB0 (3-step enable +
    /// 0x8000_0000 teardown, words byte-identical to the BM1398 sequence).
    pub const BM1366: Bm13xxDieTempSpec = Bm13xxDieTempSpec {
        data_reg: SYNOPSYS_TEMP_DATA_REG_B4,
        broadcast_read_evidenced: true,
        ctrl_reg: Some(0xB0),
        evidence: "VNish production firmware for the Antminer S19k Pro (BM1366; \
                   rootfs/etc/fw-info: miner=Antminer S19k Pro, model=s19kpro, \
                   platform=aml): vendor-inputs/extractions/vnish-farm/s19kpro/\
                   vnishfarm-1.2.6-rc5-aml-nand-install/rootfs/usr/bin/cgminer — \
                   three reg-0xB0 enable writes {0x0002_0000, 0x0102_0000, \
                   0x0F02_0000} 10 units apart (file 0xb58f4-0xb5978, VMA \
                   0xc58f4), then the broadcast die-temp read frame \
                   [0x52,0x05,0x00,0xB4,CRC5] (file 0xb5980-0xb59c0) and the \
                   response gate ldrbeq r0,[resp,#5]; cmpeq #0xB4 + expected-\
                   response-count check (file 0xb5ba0-0xb5bb4), then the \
                   (value&0xFFFF)*0.171342-299.5144 decode via vmla.f64 \
                   (constants @file 0xb5db8/0xb5dc0); ts_pd teardown \
                   0x8000_0000->reg 0xB0 (file 0xb5d0c-0xb5d2c); parameterized \
                   0xB0 helpers OR-ing the jig bit set {0x20000,0x1000000,\
                   0x10000000,0x80000000} (file 0xb6e04). Second in-binary copy \
                   of the whole cycle at file 0xb5a24-0xb5ae8; third (generic \
                   reg-read) instance at file 0xba778-0xba828. Independent \
                   builds agree: awesome-1.2.6-aml-nand, vnish-1.2.7-s19kpro-aml \
                   (triple byte-identical @file 0xbb25c-0xbb2b4) and -xil \
                   packages all carry the transfer pair. CAVEAT: the third \
                   enable word 0x0F02_0000 differs from the BM1368 jig run_en \
                   step 0x1002_0000 (same recorded divergence as BM1398) — no \
                   enable executor is wired for this family. Contrast: Bitmain \
                   stock S19k Pro is board-sensor-only (chain I2C 0x98) and \
                   Braiins's aarch64 bosminer has NO bm1366 temp read (its sole \
                   die-temp decode, site 0x86B338, lives in hashchain/bm1368.rs; \
                   the live .78 unit monitored LM75 only) — see \
                   \
                   S19K_DECODE_SITE.md",
    };
}

/// The die-temp readback contract for an ASIC family, or `None` when held
/// evidence does not pin a data register for it (the honest stub).
pub fn die_temp_spec(identity: AsicProtocolIdentity) -> Option<&'static Bm13xxDieTempSpec> {
    match identity {
        AsicProtocolIdentity::Bm1362 => Some(&Bm13xxDieTempSpec::BM1362),
        AsicProtocolIdentity::Bm1366 => Some(&Bm13xxDieTempSpec::BM1366),
        AsicProtocolIdentity::Bm1368 => Some(&Bm13xxDieTempSpec::BM1368),
        AsicProtocolIdentity::Bm1370 => Some(&Bm13xxDieTempSpec::BM1370),
        AsicProtocolIdentity::Bm1398 => Some(&Bm13xxDieTempSpec::BM1398),
        _ => None,
    }
}

/// Why [`die_temp_spec`] refuses a family. Text is evidence-led, never a
/// guess; extend only when a held binary pins the family's data register.
pub fn die_temp_support_reason(identity: AsicProtocolIdentity) -> &'static str {
    match identity {
        AsicProtocolIdentity::Bm1362
        | AsicProtocolIdentity::Bm1366
        | AsicProtocolIdentity::Bm1368
        | AsicProtocolIdentity::Bm1370
        | AsicProtocolIdentity::Bm1398 => "supported: data register pinned by held evidence \
            (see Bm13xxDieTempSpec evidence field)",
        AsicProtocolIdentity::Bm1387 => "unsupported: BM1387 (S9) has no Synopsys temp macro \
            (REPORT.md W4 byte-pattern sweep: no hit in any S9-class corpus binary)",
        #[allow(unreachable_patterns)]
        _ => "unsupported: die-temp data register unknown for this ASIC family",
    }
}

/// Classification of one decoded die-temp response body.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bm13xxDieTempReading {
    /// Responding chip address (raw wire address, before interval division).
    pub chip_addr: u8,
    /// Decoded die temperature (°C). `None` when the data-ready flag (bit 31)
    /// is clear or the decoded value fails the luxminer 200 °C sanity bound —
    /// both mean "no usable reading this frame", never a fabricated value.
    pub temp_c: Option<f32>,
}

/// Decode ONE BM13xx register-read response body (the 9-byte frame body, no
/// `AA 55` preamble) as a die-temp reply for `spec`.
///
/// Refuses (returns `None`): wrong length, job/nonce frames (flags bit 7),
/// and any echoed register other than `spec.data_reg`. A data-ready-flag-clear
/// value yields `Some(Bm13xxDieTempReading { temp_c: None, .. })` — the chip
/// answered but has no valid sample yet (factory-jig semantics: log, don't
/// convert). Pure; no I/O.
pub fn decode_die_temp_response_body(
    body: &[u8],
    spec: &Bm13xxDieTempSpec,
) -> Option<Bm13xxDieTempReading> {
    if body.len() != BM13XX_RESP_BODY_LEN {
        return None;
    }
    if body[BM13XX_RESP_FLAGS_OFF] & BM13XX_RESP_FLAGS_JOB_BIT != 0 {
        // Job/nonce response sharing the wire — never a register reply.
        return None;
    }
    if body[BM13XX_RESP_REG_OFF] != spec.data_reg {
        return None;
    }
    let value = u32::from_be_bytes([
        body[BM13XX_RESP_VALUE_OFF],
        body[BM13XX_RESP_VALUE_OFF + 1],
        body[BM13XX_RESP_VALUE_OFF + 2],
        body[BM13XX_RESP_VALUE_OFF + 3],
    ]);
    let temp_c = bm1368_decode_synopsys_temp_c(value)
        // LuxOS sanity bound: >= 200 °C is non-physical for these parts.
        .filter(|t| *t < DIE_TEMP_PLAUSIBLE_MAX_C);
    Some(Bm13xxDieTempReading {
        chip_addr: body[BM13XX_RESP_ASIC_OFF],
        temp_c,
    })
}

/// Decode a whole readback burst into a dense per-chip temperature vector
/// indexed by `chip_addr / address_interval` (the factory-jig index
/// arithmetic), plus the count of usable readings.
///
/// Only finite, valid-flag-set, plausible readings are stored; every other
/// frame is skipped (never 0.0-filled — an absent reading must stay absent).
/// `expected_chips` bounds the vector; responses beyond it are dropped.
pub fn decode_die_temp_response_burst(
    bodies: &[Vec<u8>],
    spec: &Bm13xxDieTempSpec,
    address_interval: u8,
    expected_chips: usize,
) -> (Vec<Option<f32>>, usize) {
    let mut temps = vec![None; expected_chips];
    let mut usable = 0usize;
    if address_interval == 0 || expected_chips == 0 {
        return (temps, 0);
    }
    for body in bodies {
        let Some(reading) = decode_die_temp_response_body(body, spec) else {
            continue;
        };
        let Some(temp_c) = reading.temp_c else {
            continue;
        };
        let index = reading.chip_addr as usize / address_interval as usize;
        if index < expected_chips && temps[index].is_none() {
            temps[index] = Some(temp_c);
            usable += 1;
        }
    }
    (temps, usable)
}

/// BM1368 Synopsys temp-macro control word bits (S21 jig
/// `set_chain_asic_synopsys_temp@CF5DC`).
pub mod bm1368_temp_ctrl_bits {
    pub const TS_SOFT_RSTN: u32 = 0x0002_0000; // bit 17
    pub const TS_CLOAD: u32 = 0x0100_0000; // bit 24
    pub const RUN_EN: u32 = 0x1000_0000; // bit 28
    pub const TS_PD: u32 = 0x8000_0000; // bit 31
}

/// `true` only for the exact BM1368 row: the S21-jig enable/teardown word
/// sequence the generic executors below issue is evidence-pinned for that
/// macro alone. BM1398 also pins ctrl 0xB0 but with a DIFFERENT third enable
/// word (VNish `0x0F02_0000`; the jig `run_en` step `0x1002_0000`), so it
/// must never ride the generic executor — see
/// [`enable_die_temp_sensor_bm1398`].
fn jig_enable_word_sequence_admitted(spec: &Bm13xxDieTempSpec) -> bool {
    *spec == Bm13xxDieTempSpec::BM1368
}

/// Enable the BM1368 die-temp sensor on ONE chip (unicast) or the whole chain
/// (broadcast when `chip_addr.is_none()`), following the factory-jig sequence
/// `read_temperature_from_asic@35B28`: soft-reset → cload → run-enable, each
/// 10 ms apart, inside a caller-owned bounded register conversation. Only
/// BM1397+ register writes are admitted by that conversation, and interleaved
/// nonces stay retained by it (restored to the normal RX path on drop).
/// REFUSED (Ok(false), nothing written) for any spec that is not exactly the
/// BM1368 row: the jig word sequence is evidence-pinned ONLY for the S21
/// macro, and the ctrl-pinned BM1398 row deliberately diverges in its third
/// enable word — that family has its own executor
/// ([`enable_die_temp_sensor_bm1398`]).
pub fn enable_die_temp_sensor(
    io: &mut crate::serial_chain::BoundedSerialResponseIo<'_>,
    spec: &Bm13xxDieTempSpec,
    chip_addr: Option<u8>,
) -> crate::Result<bool> {
    use bm1368_temp_ctrl_bits::{RUN_EN, TS_CLOAD, TS_SOFT_RSTN};
    if !jig_enable_word_sequence_admitted(spec) {
        // Honest refusal: the jig words below are pinned only for the BM1368
        // row; issuing them on a divergent family (BM1398 today) would write
        // an unevidenced control word sequence.
        return Ok(false);
    }
    let ctrl_reg = spec
        .ctrl_reg
        .expect("the BM1368 row always pins its ctrl register");
    let write = |io: &mut crate::serial_chain::BoundedSerialResponseIo<'_>, value: u32| {
        let v = value.to_be_bytes();
        match chip_addr {
            Some(addr) => io.send_command(&[0x41, 0x09, addr, ctrl_reg, v[0], v[1], v[2], v[3]]),
            None => io.send_command(&[0x51, 0x09, 0, ctrl_reg, v[0], v[1], v[2], v[3]]),
        }
    };
    write(io, TS_SOFT_RSTN)?;
    std::thread::sleep(Duration::from_millis(10));
    write(io, TS_SOFT_RSTN | TS_CLOAD)?;
    std::thread::sleep(Duration::from_millis(10));
    write(io, TS_SOFT_RSTN | RUN_EN)?;
    std::thread::sleep(Duration::from_millis(10));
    Ok(true)
}

/// Power the BM1368 die-temp sensor down (`ts_pd`, the jig teardown word of
/// `read_temperature_from_asic@35B28`). REFUSED (Ok(false), nothing written)
/// for any spec that is not exactly the BM1368 row — the ctrl-pinned BM1398
/// row uses [`power_down_die_temp_sensor_bm1398`].
pub fn power_down_die_temp_sensor(
    io: &mut crate::serial_chain::BoundedSerialResponseIo<'_>,
    spec: &Bm13xxDieTempSpec,
    chip_addr: Option<u8>,
) -> crate::Result<bool> {
    if !jig_enable_word_sequence_admitted(spec) {
        return Ok(false);
    }
    let ctrl_reg = spec
        .ctrl_reg
        .expect("the BM1368 row always pins its ctrl register");
    let v = bm1368_temp_ctrl_bits::TS_PD.to_be_bytes();
    match chip_addr {
        Some(addr) => io.send_command(&[0x41, 0x09, addr, ctrl_reg, v[0], v[1], v[2], v[3]]),
        None => io.send_command(&[0x51, 0x09, 0, ctrl_reg, v[0], v[1], v[2], v[3]]),
    }?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// BM1398 (S19 / S19 Pro / S19j / T19) executors — VNish-pinned words, issued
// through a retained `Bm1397PlusChainBackend` command owner (the native
// BM1398 runtime's FPGA FIFO transport; this family has no UART serial actor,
// so the executors are typed against the chain-backend trait instead of
// `BoundedSerialResponseIo`).
// ---------------------------------------------------------------------------

/// BM1398 Synopsys temp-macro control-word sequence (VNish production
/// firmware for the Antminer S19j, `BM1398_REGISTER.md` §4.2 — the ONLY
/// pinned enable evidence for this family; VMA 0xc5458-0xc54cc in the
/// vnishfarm-1.2.6-rc5 cgminer, byte-identical in the independent
/// awesome-1.2.6 branch).
pub mod bm1398_temp_ctrl_words {
    /// Step 1: `ts_soft_rstn` (bit 17) — the same bit the S21 jig names.
    pub const STEP1_TS_SOFT_RSTN: u32 = 0x0002_0000;
    /// Step 2: `ts_soft_rstn | ts_cload` (bits 17 + 24).
    pub const STEP2_TS_SOFT_RSTN_CLOAD: u32 = 0x0102_0000;
    /// Step 3: VNish's multi-bit run word (bits 17, 24, 25, 26, 27). CAUTION:
    /// this is NOT the S21-jig `run_en` step `ts_soft_rstn | run_en` =
    /// `0x1002_0000` (bit 28) — the one recorded vendor divergence for the
    /// BM1398 register pair. VNish's own helpers separately evidence bit 28
    /// as a live control bit, but no held binary shows it inside this
    /// sequence; the observed words are what ships here.
    pub const STEP3_VNISH_RUN_WORD: u32 = 0x0F02_0000;
    /// `ts_pd` power-down word (bit 31) — the same bit as the BM1368 jig's
    /// teardown, byte-observed at VNish 0xca708/0xca75c.
    pub const TS_PD: u32 = 0x8000_0000;
    /// The full enable sequence, in issue order (each 10 ms apart).
    pub const ENABLE_SEQUENCE: [u32; 3] = [
        STEP1_TS_SOFT_RSTN,
        STEP2_TS_SOFT_RSTN_CLOAD,
        STEP3_VNISH_RUN_WORD,
    ];
}

/// The BM1398 broadcast die-temp read frame, byte-exact as pinned from the
/// VNish builds (VMA 0xc54d0-0xc5510: `0x52` broadcast read header, len 5,
/// addr 0, register 0xB4, command CRC5) — the request-side twin of our own
/// `fifo_read_reg_bcast` grammar. Pure; callers own the transport. The
/// gated poll host itself uses correlated UNICAST reads (`0x42` form) for
/// the rotating chip window, exactly like the BM1368/BM1362 lanes; this
/// builder pins the evidenced broadcast frame for KAT and any future
/// burst reader.
pub fn bm1398_die_temp_broadcast_read_frame() -> [u8; 5] {
    let body = [0x52, 0x05, 0x00, SYNOPSYS_TEMP_DATA_REG_B4];
    [
        body[0],
        body[1],
        body[2],
        body[3],
        dcentrald_common::bm1396_command_crc5(&body),
    ]
}

/// Enable the BM1398 die-temp sensor across the chain (broadcast to the
/// pinned ctrl register 0xB0), following the VNish sequence: three writes
/// 10 ms apart (`BM1398_REGISTER.md` §4.2). Runs on the caller's command
/// owner (the transport's conversation lock serializes against any other
/// register operation). REFUSED (Ok(false), nothing written) for any spec
/// that is not exactly the pinned BM1398 row.
pub fn enable_die_temp_sensor_bm1398(
    backend: &dyn crate::chain_backend::Bm1397PlusChainBackend,
    spec: &Bm13xxDieTempSpec,
) -> crate::Result<bool> {
    if *spec != Bm13xxDieTempSpec::BM1398 {
        return Ok(false);
    }
    let ctrl_reg = spec
        .ctrl_reg
        .expect("the BM1398 row always pins its ctrl register");
    for word in bm1398_temp_ctrl_words::ENABLE_SEQUENCE {
        backend.send_write_reg_broadcast_bm1397plus(ctrl_reg, word)?;
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(true)
}

/// Power the BM1398 die-temp sensor down (`ts_pd` word `0x8000_0000` to the
/// pinned ctrl register 0xB0 — VNish 0xca708/0xca75c). REFUSED (Ok(false),
/// nothing written) for any spec that is not exactly the pinned BM1398 row.
pub fn power_down_die_temp_sensor_bm1398(
    backend: &dyn crate::chain_backend::Bm1397PlusChainBackend,
    spec: &Bm13xxDieTempSpec,
) -> crate::Result<bool> {
    if *spec != Bm13xxDieTempSpec::BM1398 {
        return Ok(false);
    }
    let ctrl_reg = spec
        .ctrl_reg
        .expect("the BM1398 row always pins its ctrl register");
    backend.send_write_reg_broadcast_bm1397plus(ctrl_reg, bm1398_temp_ctrl_words::TS_PD)?;
    Ok(true)
}

/// A published die-temp snapshot for one chain (what the daemon thermal loop
/// consumes at `supervisor_board_sensors()`).
#[derive(Debug, Clone, PartialEq)]
pub struct Bm13xxDieTempSnapshot {
    /// Dense per-chip die temperatures (°C); `None` = no usable reading for
    /// that chip this window (never fabricated).
    pub chip_temps_c: Vec<Option<f32>>,
    /// Count of usable readings inside `chip_temps_c`.
    pub usable_readings: usize,
    /// The family spec evidence string the snapshot was decoded with.
    pub evidence: &'static str,
    /// Publisher label (e.g. "am2_hybrid_bm1362_gated_poll").
    pub source: &'static str,
    /// When the producer published this snapshot.
    pub published_at: Instant,
}

impl Bm13xxDieTempSnapshot {
    /// Flatten to measured values only, in chip order.
    pub fn measured(&self) -> Vec<f32> {
        self.chip_temps_c.iter().filter_map(|t| *t).collect()
    }

    /// `true` when at least one usable reading exists.
    pub fn any_usable(&self) -> bool {
        self.usable_readings > 0 && self.measured().len() == self.usable_readings
    }
}

/// Default freshness window for supervisor consumption: the gated serial
/// poll publishes every 15-30 s; twice the slower cadence bounds one missed
/// poll before the feed is treated as absent (the supervisor then falls back
/// to its board→chip estimate exactly as before this feed existed).
pub const DIE_TEMP_STALE_TIMEOUT: Duration = Duration::from_secs(60);

struct StoredDieTemperatures {
    readings: Vec<Option<(f32, Instant)>>,
    sample_lifetime: Duration,
    evidence: &'static str,
    source: &'static str,
    published_at: Instant,
}

fn die_temp_store() -> &'static Mutex<HashMap<u8, StoredDieTemperatures>> {
    static STORE: OnceLock<Mutex<HashMap<u8, StoredDieTemperatures>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Project current temperatures in chip order using each reading's acquisition time.
pub fn fresh_die_temperatures(
    readings: &[Option<(f32, Instant)>],
    max_age: Duration,
    now: Instant,
) -> impl Iterator<Item = Option<f32>> + '_ {
    readings.iter().map(move |reading| {
        let (temperature, acquired_at) = (*reading)?;
        (now.checked_duration_since(acquired_at)? <= max_age).then_some(temperature)
    })
}

/// Publish a complete snapshot of newly acquired readings. Rotating pollers
/// use [`publish_chain_die_temp_readings`] to retain each chip's acquisition time.
pub fn publish_chain_die_temps(
    chain_id: u8,
    spec: &Bm13xxDieTempSpec,
    chip_temps_c: Vec<Option<f32>>,
    usable_readings: usize,
    source: &'static str,
) {
    if usable_readings == 0 {
        return;
    }
    let now = Instant::now();
    let readings = chip_temps_c
        .into_iter()
        .map(|reading| reading.map(|temperature| (temperature, now)))
        .collect::<Vec<_>>();
    publish_chain_die_temp_readings(chain_id, spec, &readings, Duration::MAX, source);
}

/// Publish a rotating sweep without renewing the timestamps of earlier windows.
/// An empty sweep leaves previously acquired readings eligible until their deadlines.
pub fn publish_chain_die_temp_readings(
    chain_id: u8,
    spec: &Bm13xxDieTempSpec,
    readings: &[Option<(f32, Instant)>],
    sample_lifetime: Duration,
    source: &'static str,
) -> usize {
    let now = Instant::now();
    let usable = fresh_die_temperatures(readings, sample_lifetime, now)
        .flatten()
        .count();
    if usable != 0 {
        let mut store = die_temp_store().lock().unwrap_or_else(|e| e.into_inner());
        store.insert(
            chain_id,
            StoredDieTemperatures {
                readings: readings.to_vec(),
                sample_lifetime,
                evidence: spec.evidence,
                source,
                published_at: now,
            },
        );
    }
    usable
}

/// Read one chain's die-temp snapshot if it is fresh enough (daemon thermal
/// loop side). Stale or absent → `None` (the caller keeps
/// `chip_temps_c: Vec::new()` and the supervisor's gated estimator remains
/// the only board→chip fallback — it is NOT touched here).
pub fn chain_die_temps(chain_id: u8, max_age: Duration) -> Option<Bm13xxDieTempSnapshot> {
    chain_die_temps_at(chain_id, max_age, None)
}

fn chain_die_temps_at(
    chain_id: u8,
    max_age: Duration,
    at: Option<Instant>,
) -> Option<Bm13xxDieTempSnapshot> {
    let store = die_temp_store().lock().unwrap_or_else(|e| e.into_inner());
    let stored = store.get(&chain_id)?;
    let now = at.unwrap_or_else(Instant::now);
    let max_age = max_age.min(stored.sample_lifetime);
    let chip_temps_c = fresh_die_temperatures(&stored.readings, max_age, now).collect::<Vec<_>>();
    let usable_readings = chip_temps_c.iter().flatten().count();
    (usable_readings > 0).then_some(Bm13xxDieTempSnapshot {
        chip_temps_c,
        usable_readings,
        evidence: stored.evidence,
        source: stored.source,
        published_at: stored.published_at,
    })
}

/// Drop one chain's published snapshot (runtime teardown honesty: a chain
/// that stopped polling must not leave a vector that a clock stall could
/// serve past the staleness gate).
pub fn clear_chain_die_temps(chain_id: u8) {
    let mut store = die_temp_store().lock().unwrap_or_else(|e| e.into_inner());
    store.remove(&chain_id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcentrald_api_types::bm1368_temperature::BM1368_SYNOPSYS_TEMP_VALID_FLAG;
    use dcentrald_common::AsicProtocolIdentity;

    fn body(value_be: [u8; 4], asic: u8, reg: u8) -> Vec<u8> {
        vec![
            value_be[0],
            value_be[1],
            value_be[2],
            value_be[3],
            asic,
            reg,
            0x00,
            0x00,
            0x00, // flags: command reply (no job bit)
        ]
    }

    #[test]
    fn family_table_matches_the_pinned_evidence() {
        let bm1368 = die_temp_spec(AsicProtocolIdentity::Bm1368).expect("BM1368 pinned");
        assert_eq!(bm1368.data_reg, 0xB4);
        assert_eq!(bm1368.ctrl_reg, Some(0xB0));
        assert!(bm1368.broadcast_read_evidenced);

        let bm1370 = die_temp_spec(AsicProtocolIdentity::Bm1370).expect("BM1370 pinned");
        assert_eq!(bm1370.data_reg, 0xFF);
        assert_eq!(
            bm1370.ctrl_reg,
            None,
            "BM1370 enable is NOT pinned — no ctrl writes"
        );
        assert!(bm1370.broadcast_read_evidenced);

        let bm1362 = die_temp_spec(AsicProtocolIdentity::Bm1362).expect("BM1362 pinned");
        assert_eq!(
            bm1362.data_reg, 0xB4,
            "luxminer decode gate is the 0xB4 response field"
        );
        assert_eq!(
            bm1362.ctrl_reg,
            None,
            "BM1362 enable is NOT pinned — no ctrl writes"
        );

        let bm1398 = die_temp_spec(AsicProtocolIdentity::Bm1398).expect("BM1398 pinned");
        assert_eq!(
            bm1398.data_reg, 0xB4,
            "VNish S19j broadcast read frame [0x52,0x05,0x00,0xB4,CRC5]"
        );
        assert_eq!(bm1398.ctrl_reg, Some(0xB0));
        assert!(bm1398.broadcast_read_evidenced);
        // Constant-math KAT for the BM1398 row (transfer identical to the
        // family pair 0.171342/-299.5144; VNish S19j decode site, BM1398_REGISTER.md
        // §4.2 — no live capture exists, so this is the constants KAT, not a
        // wire-capture vector). raw 1894 = 0x0766 (BE u16 in the value word).
        let reading = decode_die_temp_response_body(
            &body([0x80, 0x00, 0x07, 0x66], 6, 0xB4),
            bm1398,
        )
        .expect("BM1398 0xB4 reply decodes");
        assert_eq!(reading.temp_c, Some(25.007347));

        // BM1366 (S19k Pro / S19 XP): VNish S19k Pro production firmware
        // pins BOTH sides of the exchange — the request frame byte 0xB4 and
        // the response echo gate resp[5]==0xB4 (S19K_DECODE_SITE.md §5).
        let bm1366 = die_temp_spec(AsicProtocolIdentity::Bm1366).expect("BM1366 pinned");
        assert_eq!(
            bm1366.data_reg, 0xB4,
            "VNish S19k Pro broadcast read frame [0x52,0x05,0x00,0xB4,CRC5] + \
             response echo gate resp[5]==0xB4"
        );
        assert_eq!(bm1366.ctrl_reg, Some(0xB0));
        assert!(bm1366.broadcast_read_evidenced);
        // The evidenced broadcast frame is byte-identical to the BM1398 one
        // (same 5 bytes, CRC5 included) — pin the family tie through the
        // shared builder so the two rows can never drift apart silently.
        assert_eq!(
            bm1398_die_temp_broadcast_read_frame()[3],
            bm1366.data_reg,
            "BM1366 rides the same evidenced broadcast frame grammar"
        );
        // Constants KAT through the BM1366 row: VNish S19k Pro decodes
        // (value & 0xFFFF) x 0.171342 - 299.5144 via vmla.f64 (file
        // 0xb5db8/0xb5dc0) — no live capture exists, so this pins the
        // constant math, not a wire vector. raw 1894 = 0x0766.
        let reading = decode_die_temp_response_body(
            &body([0x80, 0x00, 0x07, 0x66], 6, 0xB4),
            bm1366,
        )
        .expect("BM1366 0xB4 reply decodes");
        assert_eq!(reading.temp_c, Some(25.007347));

        for refused in [AsicProtocolIdentity::Bm1387] {
            assert!(
                die_temp_spec(refused).is_none(),
                "{refused:?} must stay an honest stub"
            );
            assert!(die_temp_support_reason(refused).starts_with("unsupported"));
        }
        assert!(die_temp_support_reason(AsicProtocolIdentity::Bm1362).starts_with("supported"));
        assert!(die_temp_support_reason(AsicProtocolIdentity::Bm1366).starts_with("supported"));
    }

    #[test]
    fn decode_golden_vector_matches_factory_jig_transfer_function() {
        // Golden vectors pinned by dcentrald-api-types'
        // bm1368_synopsys_temp_matches_factory_jig_transfer_function KAT
        // (raw 1894 -> 25.007347 C, raw 2000 -> 43.169601 C, raw 2048 ->
        // 51.394016 C), here as FULL frame bodies on the BM13xx wire shape.
        let spec = die_temp_spec(AsicProtocolIdentity::Bm1368).unwrap();
        let reading =
            decode_die_temp_response_body(&body([0x80, 0x00, 0x07, 0x66], 6, 0xB4), spec)
                .expect("valid frame");
        assert_eq!(reading.chip_addr, 6);
        assert!((reading.temp_c.unwrap() - 25.007_347).abs() < 1e-3);

        let reading =
            decode_die_temp_response_body(&body([0x80, 0x00, 0x07, 0xD0], 8, 0xB4), spec)
                .expect("valid frame");
        assert!((reading.temp_c.unwrap() - 43.169_601).abs() < 1e-3);

        let reading =
            decode_die_temp_response_body(&body([0x80, 0x00, 0x08, 0x00], 250, 0xB4), spec)
                .expect("valid frame");
        assert_eq!(reading.chip_addr, 250);
        assert!((reading.temp_c.unwrap() - 51.394_016).abs() < 1e-3);

        // BM1370 frames decode through the SAME transfer function with the
        // BM1370 data register (S21pro jig response check register_addr==255).
        let spec1370 = die_temp_spec(AsicProtocolIdentity::Bm1370).unwrap();
        let reading =
            decode_die_temp_response_body(&body([0x80, 0x00, 0x08, 0x00], 4, 0xFF), spec1370)
                .expect("valid frame");
        assert!((reading.temp_c.unwrap() - 51.394_016).abs() < 1e-3);
    }

    #[test]
    fn decode_refuses_invalid_flag_wrong_reg_nonce_and_length() {
        let spec = die_temp_spec(AsicProtocolIdentity::Bm1362).unwrap();
        // Data-ready (bit 31) clear: chip answered, no usable sample.
        let invalid =
            decode_die_temp_response_body(&body([0x00, 0x00, 0x07, 0x66], 4, 0xB4), spec)
                .expect("frame decodes");
        assert_eq!(invalid.temp_c, None, "cleared valid flag must not convert");
        // Wrong echoed register.
        assert!(
            decode_die_temp_response_body(&body([0x80, 0x00, 0x07, 0x66], 4, 0x08), spec)
                .is_none()
        );
        // Job/nonce frame (flags bit 7).
        let mut nonce = body([0x80, 0x00, 0x07, 0x66], 4, 0xB4);
        nonce[BM13XX_RESP_FLAGS_OFF] = 0x80;
        assert!(decode_die_temp_response_body(&nonce, spec).is_none());
        // Wrong length.
        assert!(decode_die_temp_response_body(&[0u8; 7], spec).is_none());
        assert!(decode_die_temp_response_body(&[0u8; 11], spec).is_none());
        // LuxOS 200 C sanity bound: raw 0xFFFF -> ~286 C must be dropped.
        let hot =
            decode_die_temp_response_body(&body([0x80, 0x00, 0xFF, 0xFF], 4, 0xB4), spec)
                .expect("frame decodes");
        assert_eq!(hot.temp_c, None, "non-physical reading (>=200 C) is dropped");
    }

    #[test]
    fn burst_decode_indexes_by_chip_addr_over_interval() {
        // BM1362 S19j Pro: interval 2, 126 chips; three responders at wire
        // addresses 0, 6, 10 (chip indices 0, 3, 5) with distinct raws.
        let spec = die_temp_spec(AsicProtocolIdentity::Bm1362).unwrap();
        let bodies = vec![
            body([0x80, 0x00, 0x07, 0x66], 0, 0xB4),  // 25.007 C  -> index 0
            body([0x80, 0x00, 0x07, 0xD0], 6, 0xB4),  // 43.170 C  -> index 3
            body([0x80, 0x00, 0x08, 0x00], 10, 0xB4), // 51.394 C  -> index 5
            body([0x00, 0x00, 0x07, 0x66], 8, 0xB4),  // valid flag clear -> skipped
            body([0x80, 0x00, 0x07, 0x66], 0x0B, 0xB4), // odd wire addr -> index 5 dup, first kept
        ];
        let (temps, usable) = decode_die_temp_response_burst(&bodies, spec, 2, 126);
        assert_eq!(usable, 3);
        assert_eq!(temps.len(), 126);
        assert!((temps[0].unwrap() - 25.007_347).abs() < 1e-3);
        assert_eq!(temps[1], None);
        assert_eq!(temps[2], None);
        assert!((temps[3].unwrap() - 43.169_601).abs() < 1e-3);
        assert_eq!(temps[4], None);
        assert!((temps[5].unwrap() - 51.394_016).abs() < 1e-3);
        // Out-of-range responder addresses are dropped, not panics.
        let far = vec![body([0x80, 0x00, 0x07, 0x66], 0xFF, 0xB4)];
        let (temps, usable) = decode_die_temp_response_burst(&far, spec, 2, 126);
        assert_eq!(usable, 0);
        assert!(temps.iter().all(|t| t.is_none()));
        // Degenerate interval/chip-count inputs yield an all-absent vector.
        let (temps, usable) = decode_die_temp_response_burst(&bodies, spec, 0, 126);
        assert_eq!((temps.len(), usable), (126, 0));
    }

    #[test]
    fn snapshot_store_roundtrip_staleness_and_clear() {
        let spec = die_temp_spec(AsicProtocolIdentity::Bm1362).unwrap();
        let chain = 0x5A;
        publish_chain_die_temps(
            chain,
            spec,
            vec![Some(48.5), None, Some(52.0)],
            2,
            "unit_test_publisher",
        );
        let snapshot = chain_die_temps(chain, DIE_TEMP_STALE_TIMEOUT).expect("fresh snapshot");
        assert_eq!(snapshot.measured(), vec![48.5, 52.0]);
        assert_eq!(snapshot.usable_readings, 2);
        assert!(snapshot.any_usable());
        assert_eq!(snapshot.source, "unit_test_publisher");
        assert_eq!(snapshot.evidence, spec.evidence);
        // Zero-usable snapshots are refused at publish (honest empty feed).
        publish_chain_die_temps(chain, spec, vec![None; 3], 0, "unit_test_publisher");
        let again = chain_die_temps(chain, DIE_TEMP_STALE_TIMEOUT).expect("prior entry kept");
        assert_eq!(again.usable_readings, 2);
        // Ancient max_age reads as absent.
        assert!(chain_die_temps(chain, Duration::from_nanos(1)).is_none());
        // Clear removes it entirely.
        clear_chain_die_temps(chain);
        assert!(chain_die_temps(chain, DIE_TEMP_STALE_TIMEOUT).is_none());
        // Unknown chain never yields a snapshot.
        assert!(chain_die_temps(0xFF, DIE_TEMP_STALE_TIMEOUT).is_none());
    }

    #[test]
    fn republishing_a_partial_sweep_cannot_extend_a_chip_reading() {
        let spec = die_temp_spec(AsicProtocolIdentity::Bm1368).unwrap();
        let chain = 0xA4;
        let now = Instant::now();
        let original = now - DIE_TEMP_STALE_TIMEOUT;
        let hot = Some((95.0, original));
        let current = Some((54.0, now));
        let sweep = Duration::from_secs(75);

        assert_eq!(
            publish_chain_die_temp_readings(chain, spec, &[hot, current], sweep, "test"),
            2
        );
        let boundary = chain_die_temps_at(chain, DIE_TEMP_STALE_TIMEOUT, Some(now)).unwrap();
        assert_eq!(boundary.chip_temps_c, vec![Some(95.0), Some(54.0)]);
        let expired = chain_die_temps_at(
            chain,
            DIE_TEMP_STALE_TIMEOUT,
            Some(now + Duration::from_secs(1)),
        )
        .unwrap();
        assert_eq!(expired.chip_temps_c, vec![None, Some(54.0)]);
        assert_eq!(expired.usable_readings, 1);
        assert_eq!(expired.published_at, boundary.published_at);

        let short = Duration::from_secs(20);
        assert_eq!(
            publish_chain_die_temp_readings(chain, spec, &[hot, current], short, "test"),
            1
        );
        assert_eq!(
            publish_chain_die_temp_readings(chain, spec, &[None; 2], short, "empty"),
            0
        );
        let partial = chain_die_temps_at(chain, DIE_TEMP_STALE_TIMEOUT, Some(now + short)).unwrap();
        assert_eq!(partial.chip_temps_c, vec![None, Some(54.0)]);
        assert_eq!(partial.source, "test");
        assert!(chain_die_temps_at(
            chain,
            DIE_TEMP_STALE_TIMEOUT,
            Some(now + short + Duration::from_nanos(1)),
        )
        .is_none());
        let recovered = Some((56.0, Instant::now()));
        assert_eq!(
            publish_chain_die_temp_readings(chain, spec, &[recovered, None], short, "test"),
            1
        );
        assert_eq!(
            chain_die_temps(chain, DIE_TEMP_STALE_TIMEOUT).unwrap().chip_temps_c,
            vec![Some(56.0), None]
        );
        clear_chain_die_temps(chain);
    }

    #[test]
    fn bm1368_ctrl_bits_match_the_jig_word_layout() {
        use bm1368_temp_ctrl_bits::*;
        assert_eq!(TS_SOFT_RSTN, 0x0002_0000); // bit 17
        assert_eq!(TS_CLOAD, 0x0100_0000); // bit 24
        assert_eq!(RUN_EN, 0x1000_0000); // bit 28
        assert_eq!(TS_PD, 0x8000_0000); // bit 31
        // The jig's final "run" word is soft_rstn|run_en (cload is a load
        // strobe between the first two writes).
        assert_eq!(TS_SOFT_RSTN | RUN_EN, 0x1002_0000);
        assert_eq!(
            BM1368_SYNOPSYS_TEMP_VALID_FLAG,
            TS_PD,
            "the valid bit of the data register and the power-down bit of the \
             control register are both bit 31 — distinct registers, one macro"
        );
    }

    #[test]
    fn bm1398_ctrl_words_and_broadcast_read_frame_match_the_vnish_evidence() {
        use bm1398_temp_ctrl_words::*;
        // Three enable words + teardown, byte-observed in the VNish S19j
        // builds (BM1398_REGISTER.md §4.2; vnishfarm-1.2.6-rc5 VMA
        // 0xc5458-0xc54cc + 0xca708, awesome-1.2.6 byte-identical).
        assert_eq!(STEP1_TS_SOFT_RSTN, 0x0002_0000);
        assert_eq!(STEP2_TS_SOFT_RSTN_CLOAD, 0x0102_0000);
        assert_eq!(STEP3_VNISH_RUN_WORD, 0x0F02_0000);
        assert_eq!(TS_PD, 0x8000_0000);
        assert_eq!(
            ENABLE_SEQUENCE,
            [0x0002_0000, 0x0102_0000, 0x0F02_0000]
        );
        // The recorded vendor divergence: VNish's third word is NOT the
        // S21-jig run_en step — pin that they differ so a "fix" to the jig
        // word can never silently replace the observed one.
        assert_ne!(
            STEP3_VNISH_RUN_WORD,
            bm1368_temp_ctrl_bits::TS_SOFT_RSTN | bm1368_temp_ctrl_bits::RUN_EN
        );
        // The pinned bits of the first word/teardown match the family macro.
        assert_eq!(STEP1_TS_SOFT_RSTN, bm1368_temp_ctrl_bits::TS_SOFT_RSTN);
        assert_eq!(TS_PD, bm1368_temp_ctrl_bits::TS_PD);
        // Broadcast read frame, byte-exact: header 0x52, len 5, addr 0,
        // register 0xB4, command CRC5 (VMA 0xc54d0-0xc5510).
        assert_eq!(
            bm1398_die_temp_broadcast_read_frame(),
            [0x52, 0x05, 0x00, 0xB4, 0x1B]
        );
    }

    #[test]
    fn bm1398_executors_write_exact_broadcast_frames_and_refuse_other_rows() {
        use crate::chain_backend::Bm1397PlusChainBackend;
        use std::sync::Mutex;

        /// Recording command owner: captures every broadcast write and read
        /// request; answers nothing (the executors under test never read).
        struct RecordingBackend {
            broadcast_writes: Mutex<Vec<(u8, u32)>>,
        }
        impl Bm1397PlusChainBackend for RecordingBackend {
            fn set_baud_rate(&self, _: u32) -> crate::Result<()> {
                Ok(())
            }
            fn set_response_body_len(&self, _: usize) -> crate::Result<()> {
                Ok(())
            }
            fn send_get_address_bm1397plus(&self) -> crate::Result<()> {
                Ok(())
            }
            fn send_chain_inactive_bm1397plus(&self) -> crate::Result<()> {
                Ok(())
            }
            fn send_set_address_bm1397plus(&self, _: u8) -> crate::Result<()> {
                Ok(())
            }
            fn send_write_reg_broadcast_bm1397plus(&self, reg: u8, value: u32) -> crate::Result<()> {
                self.broadcast_writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((reg, value));
                Ok(())
            }
            fn send_write_reg_bm1397plus(&self, _: u8, _: u8, _: u32) -> crate::Result<()> {
                Ok(())
            }
            fn send_read_reg_bm1397plus(&self, _: u8, _: u8) -> crate::Result<()> {
                Ok(())
            }
            fn read_response_frame(&self, _: &mut [u8], _: u64) -> crate::Result<usize> {
                Ok(0)
            }
            fn read_all_responses(&self, _: u64) -> crate::Result<Vec<Vec<u8>>> {
                Ok(Vec::new())
            }
            fn send_work_frame(&self, _: &[u8]) -> crate::Result<()> {
                Ok(())
            }
            fn poll_nonce_frame(&self, _: &mut [u8], _: u64) -> crate::Result<usize> {
                Ok(0)
            }
            fn chain_id(&self) -> u8 {
                0
            }
            fn transport_label(&self) -> &'static str {
                "recording-test-backend"
            }
        }

        let bm1398 = die_temp_spec(AsicProtocolIdentity::Bm1398).expect("BM1398 pinned");
        let backend = RecordingBackend {
            broadcast_writes: Mutex::new(Vec::new()),
        };

        // The generic jig executors must refuse every row but BM1368 —
        // especially the ctrl-pinned BM1398 row, whose evidenced words
        // differ (jig words on BM1398 would be an unevidenced sequence).
        assert!(!jig_enable_word_sequence_admitted(bm1398));
        assert!(jig_enable_word_sequence_admitted(
            die_temp_spec(AsicProtocolIdentity::Bm1368).unwrap()
        ));
        assert!(!jig_enable_word_sequence_admitted(
            die_temp_spec(AsicProtocolIdentity::Bm1362).unwrap()
        ));
        assert!(!jig_enable_word_sequence_admitted(
            die_temp_spec(AsicProtocolIdentity::Bm1370).unwrap()
        ));

        // Family-scoped enable: exactly three broadcast 0xB0 writes, VNish
        // words in issue order.
        assert!(enable_die_temp_sensor_bm1398(&backend, bm1398).unwrap());
        assert_eq!(
            backend.broadcast_writes.lock().unwrap_or_else(|e| e.into_inner()).as_slice(),
            &[
                (0xB0, 0x0002_0000),
                (0xB0, 0x0102_0000),
                (0xB0, 0x0F02_0000),
            ]
        );

        // Family-scoped teardown: the ts_pd word to the same register.
        assert!(power_down_die_temp_sensor_bm1398(&backend, bm1398).unwrap());
        assert_eq!(
            backend.broadcast_writes.lock().unwrap_or_else(|e| e.into_inner()).last(),
            Some(&(0xB0, 0x8000_0000))
        );

        // Any other row: honest refusal, nothing written.
        let before = backend
            .broadcast_writes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        for other in [
            die_temp_spec(AsicProtocolIdentity::Bm1368).unwrap(),
            die_temp_spec(AsicProtocolIdentity::Bm1362).unwrap(),
            die_temp_spec(AsicProtocolIdentity::Bm1370).unwrap(),
        ] {
            assert!(!enable_die_temp_sensor_bm1398(&backend, other).unwrap());
            assert!(!power_down_die_temp_sensor_bm1398(&backend, other).unwrap());
        }
        assert_eq!(
            backend
                .broadcast_writes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len(),
            before
        );
    }
}
