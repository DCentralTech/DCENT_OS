// SPDX-License-Identifier: GPL-3.0-or-later
//
// The A3197S uart3 serial engine — the FIRST CODE LANE of the Nano 3S
// Linux-native uart3 bring-up (plan
//  §2, first-code
// lane; campaign 2026-11-05, lane NANO3S-ENGINE).
//
// # Shape (mirrors the proven BM13xx serial-engine anatomy)
//
// `dcentaxe-asic/src/serial.rs` + `bm1366.rs` pin the in-house engine pattern:
// a transport that survives baud switches (`bus::HalfDuplexBus`, the seam the
// `SerialPort` transport fills on ESP32) + a stateful engine that owns
// enumerate -> init -> speed -> work -> nonce. This module is that shape for
// the A3197S chain over uart3: `A3197sChainEngine<B: HalfDuplexBus, P: Pacer>`
// owns the 10-bit frame sequence counter and the bring-up ladder phase, and
// every wire byte it emits is produced by the LANDED map
// (`crate::tna_evidence`) — never re-derived here.
//
// # The bring-up ladder (plan §2.3; bench-authorized only)
//
//   R0 identity     — 12x chip-ID read (reg 0x244, expect 0x00A3197A)   IMPLEMENTED (host-run)
//   R1 PVT telemetry— per-chip 0x3700/0x3704 quartic temp + volt decode IMPLEMENTED (host-run)
//   R2 static init  — the 42-row `a3197s_init_regs` broadcast write pass IMPLEMENTED (host-run)
//   R3 PHASE-B      — the 943-frame stock replay, TRANSCRIBED + pacing-   IMPLEMENTED (host-run)
//                     true player (`crate::replay`, lane A3197S-R35)
//   R4 speed        — baud frame (divisor law) + host switch, then the
//                     four PLL domain writes + commit/poll/clear handshake
//                     (broadcast and per-chip)                            IMPLEMENTED (desk half)
//   R5 nonce loop   — targets, double nonce-arm, 23-word work dispatch,
//                     0xA0-class nonce-FIFO poll + record decode           IMPLEMENTED (host-run)
//                     (`crate::work_frame`, lane A3197S-R35)
//   R6 shares                                                             CLOSED (typed refusal)
//
// R6 is the engine-beta admission rung (a pool-accepted share on OUR unit).
//
// # Honesty contract (research-preview admission posture)
//
// Everything here is DESK tier, driven by competitor-binary RE facts
// (`tna_evidence`), cross-checked against the nano-mujina GPL reference at the
// plan layer. Host/sim green is NOT a gate flip:
//
//   * `admission::native_tx_authorized()` is `false`, `is_energizable()` is
//     `false`, and `admission::validate_for_mining()` fails closed naming
//     every missing bench receipt + custody blocker — the exact posture of
//     `dcent-avalon-proto/src/nano3s_profile.rs` (identity-only).
//   * The REAL device transport (`serial_linux::TermiosBus`) additionally
//     requires `admission::BenchChainAuthority`, a sealed capability with no
//     public constructor — nothing outside this crate can open the chain UART.
//   * The reply grammar (see `decode_reply`) is a DOCUMENTED HYPOTHESIS: the
//     18 landed KATs pin every REQUEST byte-exact, but no held artifact pins
//     the reply frame form. The decoder validates structure (preamble, both
//     CRC classes, declared count, read mode) and never enforces unpinned
//     laws (seq echo semantics are parsed, not checked).
//
// # Clock injection (sim-hal pattern)
//
// The engine never reads the wall clock and never sleeps directly. All pacing
// (reply timeouts, poll intervals) flows through the injected `Pacer`, so
// host tests run the full ladder against `bus::MockBus` with a `SimPacer` in
// zero real time while accounting exact simulated microseconds — the
// campaign's clock-injected sim discipline.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::bus::{BusError, HalfDuplexBus};
use crate::pll::{self, PllModel};
use crate::tna_evidence as tna;
use crate::tuning::{VfStep, VfTransitionPlan};
use crate::work_frame;

// ── Admission (research-preview, identity-only — mirrors nano3s_profile.rs) ─

/// The plan document that owns this lane (evidence path for every admission
/// claim below).
pub const LANE_PLAN: &str = "";

/// Bench rungs still owed before any authority changes (plan §2.3/§3.4).
/// Updated by lane A3197S-R35: the R3 transcription and the R5 desk loop are
/// LANDED (host-run) — what stays owed for each is its BENCH receipt, never
/// the desk half.
pub const REMAINING_BENCH_RUNGS: [&str; 5] = [
    "R0/R1 bench receipts on OUR unit (chip-ID x12 @ 115200 + PVT decode) flip the B4 bench half",
    "R3 bench receipt: the 943-frame PHASE-B replay (blob sha cbd20c51…29983, transcription landed) \
     run on OUR unit at 115200 with stock pacing (~9.8 s), chip-select serialization resolved on wire",
    "R4 bench: baud switch + PLL lock with measured host-side rate error at 3 Mbaud (B10 bench half)",
    "R5 bench: the 3 Mbaud nonce-loop keep-up measurement on OUR unit (the Option A/B decision \
     input) + note[3]/target-word adjudication (stock 0x00104A10 vs mujina 0x0003E5C0)",
    "R6: at least one pool-accepted share on OUR bench unit",
];

/// The production custody blockers, restated from the 3S profile (the
/// `validate_for_mining` checklist of `dcent-avalon-proto/src/nano3s_profile.rs`).
pub const CUSTODY_BLOCKERS_TEXT: &str = concat!(
    "independent normally-open whole-device hash-power cut with observed rail collapse; ",
    "compile-pinned exact power-chain qualification record; ",
    "native A3197S driver live-validated on our own bench; ",
    "complete native Nano 3S init/job contract plus externally protected TX validation; ",
    "exclusive cooling-actuator custody with fresh fan-tach feedback; ",
    "exclusive temperature-sensor custody with a stale/sensor-loss cut trip; ",
    "exclusive watchdog custody with verified expiry-to-cut behavior",
);

/// Research-preview admission surface for the engine lane. Identity-only: no
/// native TX authority, no energization, mining validation fails closed.
pub mod admission {
    use super::{CUSTODY_BLOCKERS_TEXT, LANE_PLAN, REMAINING_BENCH_RUNGS};

    /// Native TX is NOT authorized: identity + host-run ladder only. The real
    /// transport stays behind `BenchChainAuthority`.
    pub const fn native_tx_authorized() -> bool {
        false
    }

    /// The engine authorizes no energization (no hash-power cut exists in our
    /// custody yet — plan §5.2 V8).
    pub const fn is_energizable() -> bool {
        false
    }

    /// Fail closed while naming every missing bench receipt + custody blocker
    /// (the `nano3s_profile.rs` `validate_for_mining` pattern).
    pub fn validate_for_mining() -> Result<(), EngineAdmissionError> {
        Err(EngineAdmissionError::not_mining_ready(&format!(
            "bench receipts still owed: {}; production custody blockers: {}",
            REMAINING_BENCH_RUNGS.join("; "),
            CUSTODY_BLOCKERS_TEXT,
        )))
    }

    /// Sealed capability required to open the REAL chain transport
    /// (`crate::serial_linux::TermiosBus`). Deliberately has no public
    /// constructor: no downstream crate can produce it in safe Rust, so the
    /// engine's device path stays closed until a separately reviewed
    /// bench-authorization boundary lands (mirrors
    /// `dcent-avalon-proto::nano3_uart_tx::Nano3TxResearchCapability`).
    ///
    /// ```compile_fail
    /// use dcent_avalon_a3197s::engine::admission::BenchChainAuthority;
    ///
    /// // The sealing field is private to this crate; there is no constructor.
    /// let _auth = BenchChainAuthority { _sealed: () };
    /// ```
    ///
    /// ```compile_fail
    /// use dcent_avalon_a3197s::engine::admission::BenchChainAuthority;
    ///
    /// // And no `new`, either.
    /// let _auth = BenchChainAuthority::new();
    /// ```
    #[derive(Debug, Clone, Copy)]
    #[non_exhaustive]
    pub struct BenchChainAuthority {
        _sealed: (),
    }

    impl BenchChainAuthority {
        /// Crate-internal: in-crate unit tests of the real transport (PTY tier).
        #[cfg(test)]
        pub(crate) const fn for_unit_tests() -> Self {
            Self { _sealed: () }
        }
    }

    /// The fail-closed mining error for the engine lane.
    #[derive(Debug, thiserror::Error)]
    #[error(
        "A3197S engine lane is research-preview (identity-only): authorizes neither mining nor \
         native TX; missing: {missing} (plan: {plan})"
    )]
    pub struct EngineAdmissionError {
        missing: std::borrow::Cow<'static, str>,
        plan: &'static str,
    }

    impl EngineAdmissionError {
        fn not_mining_ready(missing: &str) -> Self {
            Self {
                missing: std::borrow::Cow::Owned(missing.to_string()),
                plan: LANE_PLAN,
            }
        }

        /// The named missing requirements (bench receipts + custody blockers).
        pub fn missing(&self) -> &str {
            &self.missing
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn admission_is_identity_only_and_fails_closed() {
            assert!(!native_tx_authorized());
            assert!(!is_energizable());
            let err = validate_for_mining().expect_err("must fail closed");
            let text = err.missing();
            for rung in REMAINING_BENCH_RUNGS {
                assert!(
                    text.contains(rung),
                    "missing rung in admission error: {rung}"
                );
            }
            assert!(text.contains("hash-power cut"), "custody blockers present");
            assert!(err.to_string().contains("research-preview"));
        }
    }
}

pub use admission::BenchChainAuthority;

// ── Pacer: the injected clock (sim-hal discipline) ──────────────────────────

/// The engine's time source + delay provider. Production uses `RealPacer`
/// (wall clock); host tests inject `SimPacer` (recorded, zero wall time).
pub trait Pacer: Send {
    /// Advance/sleep for `us` microseconds. Must advance `now_us`.
    fn delay_us(&mut self, us: u64);
    /// Monotonic microsecond clock.
    fn now_us(&self) -> u64;
}

/// Wall-clock pacer (`std::thread::sleep` + `Instant`).
#[derive(Debug)]
pub struct RealPacer {
    origin: std::time::Instant,
}

impl RealPacer {
    pub fn new() -> Self {
        Self {
            origin: std::time::Instant::now(),
        }
    }
}

impl Default for RealPacer {
    fn default() -> Self {
        Self::new()
    }
}

impl Pacer for RealPacer {
    fn delay_us(&mut self, us: u64) {
        if us > 0 {
            std::thread::sleep(std::time::Duration::from_micros(us));
        }
    }
    fn now_us(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_micros()).unwrap_or(u64::MAX)
    }
}

/// Deterministic clock-injected pacer: records every delay, advances an
/// internal counter, never sleeps. The `RealPacer`/`SimPacer` pair is the
/// seam that keeps the whole ladder host-runnable in zero wall time.
#[derive(Debug, Default, Clone)]
pub struct SimPacer {
    now_us: u64,
    /// Every paced delay, in order (the pacing trace a receipt can cite).
    pub delays: Vec<u64>,
}

impl SimPacer {
    pub fn new() -> Self {
        Self::default()
    }
    /// Total simulated microseconds elapsed.
    pub fn elapsed_us(&self) -> u64 {
        self.now_us
    }
}

impl Pacer for SimPacer {
    fn delay_us(&mut self, us: u64) {
        self.now_us += us;
        self.delays.push(us);
    }
    fn now_us(&self) -> u64 {
        self.now_us
    }
}

// ── Engine configuration ────────────────────────────────────────────────────

/// Engine timing/limits. These are OUR desk choices (clearly labeled): the
/// stock reply timeout is not among the pinned facts; only the replay pacing
/// law (delays >= 1000 us become millisecond sleeps) is stock-characterized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineConfig {
    /// How long a reply may take after a request frame (sim/real us).
    pub reply_timeout_us: u32,
    /// Poll interval while waiting for a reply (drives the pacer).
    pub poll_interval_us: u32,
    /// Attempts to read the PLL status register before declaring it silent.
    pub pll_status_poll_attempts: u32,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            reply_timeout_us: 20_000,
            poll_interval_us: 1_000,
            pll_status_poll_attempts: 5,
        }
    }
}

impl EngineConfig {
    /// A tighter config for fast sim runs (still exercises the same paths).
    pub const fn fast_sim() -> Self {
        Self {
            reply_timeout_us: 5_000,
            poll_interval_us: 2_500,
            pll_status_poll_attempts: 2,
        }
    }
}

// ── Ladder model ────────────────────────────────────────────────────────────

/// The bring-up ladder rungs (plan §2.3). The enum is the engine's stage
/// vocabulary; `desk_status` states where each rung stands in THIS lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LadderStage {
    R0ChipIdentity,
    R1PvtTelemetry,
    R2StaticInit,
    R3PhaseBReplay,
    R4Speed,
    R5NonceLoop,
    R6Shares,
}

impl LadderStage {
    /// Where this rung stands (desk): implemented + host-run here, or closed
    /// with the citation that opens it.
    pub const fn desk_status(self) -> DeskStatus {
        match self {
            Self::R0ChipIdentity => DeskStatus::HostRun {
                bench_owed: "chip-ID x12 receipt on OUR unit flips the B4 bench half (plan PR-7)",
            },
            Self::R1PvtTelemetry => DeskStatus::HostRun {
                bench_owed: "per-chip PVT temp/volt readout receipt on OUR unit flips the B4 bench half (plan PR-6/PR-7)",
            },
            Self::R2StaticInit => DeskStatus::HostRun {
                bench_owed: "42-row write-pass receipt on OUR unit (plan PR-6 bench follow-up)",
            },
            Self::R3PhaseBReplay => DeskStatus::HostRun {
                bench_owed: "943-frame replay receipt on OUR unit at 115200 with stock pacing \
                             (transcription landed: replay::TABLE, blob sha cbd20c51…29983)",
            },
            Self::R4Speed => DeskStatus::HostRun {
                bench_owed: "measured host-side rate error at 3 Mbaud + PLL lock receipt (B10 bench half)",
            },
            Self::R5NonceLoop => DeskStatus::HostRun {
                bench_owed: "3 Mbaud keep-up measurement on OUR unit (desk loop landed: work_frame)",
            },
            Self::R6Shares => DeskStatus::Closed {
                citation: "pool-accepted share on OUR unit is the engine-beta admission rung (plan §3.4)",
            },
        }
    }
}

/// Desk status of a ladder rung in this lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeskStatus {
    /// Implemented and host-run against `MockBus`; bench receipt still owed.
    HostRun { bench_owed: &'static str },
    /// Not in the first code lane; the citation says what lands it.
    Closed { citation: &'static str },
}

// ── Receipts ────────────────────────────────────────────────────────────────

/// The typed per-rung journal record (plan §2.2 bringup.rs: "each rung returns
/// a typed `BringupReceipt` (frames TX, replies RX, failures)").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BringupReceipt {
    pub stage: LadderStage,
    /// Frames written on the bus during the rung.
    pub frames_tx: u32,
    /// Reply frames successfully decoded.
    pub replies_rx: u32,
    /// Soft failures (timeouts, decode rejects) — hard errors abort instead.
    pub failures: u32,
    /// Pacer-accounted microseconds the rung consumed (sim clock in tests).
    pub simulated_us: u64,
}

impl BringupReceipt {
    const fn zero(stage: LadderStage) -> Self {
        Self {
            stage,
            frames_tx: 0,
            replies_rx: 0,
            failures: 0,
            simulated_us: 0,
        }
    }
}

/// One chip-ID observation from R0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipIdRead {
    pub chip: u8,
    /// The decoded chip-ID word, or `None` if the read failed softly
    /// (timeout / undecodable reply).
    pub id: Option<u32>,
    /// Whether `id` equals `CHIP_ID_EXPECTED`.
    pub matched: bool,
}

/// R0 receipt: the 12 per-chip identity reads + the aggregate verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChipIdReceipt {
    pub receipt: BringupReceipt,
    pub per_chip: Vec<ChipIdRead>,
    /// Chips whose decoded id equals `CHIP_ID_EXPECTED`.
    pub matched: usize,
    /// Total chips probed (12 on a stock 3S chain).
    pub probed: usize,
}

impl ChipIdReceipt {
    pub fn all_match(&self) -> bool {
        self.matched == self.probed && self.probed == tna::NANO3S_CHIP_COUNT
    }
}

/// R4-baud receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaudReceipt {
    pub receipt: BringupReceipt,
    /// The baud the chain was told to switch to.
    pub baud: u32,
    /// Chip-side divisor for `baud` (the pinned ceil law).
    pub chip_divisor: u32,
    /// Whether the engine wrote the baud frame BEFORE switching the host line
    /// (the stock order — the frame itself rides the OLD baud).
    pub frame_before_host_switch: bool,
}

/// One per-chip PVT telemetry observation from R1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipPvtReading {
    pub chip: u8,
    /// Raw 16-bit word read from `tna::REG_PVT_DATA` (`0x3704`) after temperature select.
    pub temp_raw: Option<u16>,
    /// Decoded die temperature in °C via `tna::decode_pvt_temp` (`None` on soft read failure or
    /// stock out-of-window `0` reject).
    pub temp_c: Option<u32>,
    /// Raw 16-bit word read from `tna::REG_PVT_DATA` (`0x3704`) when a voltage select pair was
    /// provided by the caller.
    pub volt_raw: Option<u16>,
    /// Decoded PVT voltage code via `tna::decode_pvt_volt` (`None` if unpolled, read failed, or
    /// out-of-range).
    pub volt_code: Option<u32>,
}

/// R1 receipt: per-chip PVT telemetry across all 12 series-stacked A3197S chips.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PvtTelemetryReceipt {
    pub receipt: BringupReceipt,
    pub per_chip: Vec<ChipPvtReading>,
    pub valid_temps: usize,
    pub valid_volts: usize,
}

/// R4-PLL receipt.
#[derive(Debug, Clone, PartialEq)]
pub struct PllReceipt {
    pub receipt: BringupReceipt,
    /// Target chip index for per-chip PLL slews (`None` = broadcast across chain).
    pub target_chip: Option<u8>,
    /// Requested frequency.
    pub target_mhz: f64,
    /// Frequency the H-B-PLL fields actually encode (may differ from target).
    pub achieved_mhz: f64,
    /// The full CPM word computed from the model + template bits.
    pub cpm_word: u32,
    /// The word actually placed on the wire under the chosen payload plane.
    pub wire_word: u32,
    /// The payload-plane hypothesis used (bench adjudication flips it).
    pub plane: PllPayloadPlane,
    /// Raw 0x3F04 status words observed while polling (lock-bit semantics are
    /// a BENCH item — recorded, never interpreted).
    pub status_words_raw: Vec<u32>,
}

/// R3 receipt: the 943-frame stock PHASE-B replay, fully accounted against
/// the pinned characterization (`crate::replay`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayReceipt {
    pub receipt: BringupReceipt,
    /// Mode-0 (read) rows replayed.
    pub mode0_reads: u32,
    /// Mode-1 (write) rows replayed.
    pub mode1_writes: u32,
    /// Rows whose chip column is the broadcast sentinel (0x3FF).
    pub broadcast_rows: u32,
    /// Rows addressed to per-chip slots 0..=11 (chip-select serialization is
    /// DEFERRED — the column is honored as receipt data; see the stage docs).
    pub per_chip_rows: [u32; tna::NANO3S_CHIP_COUNT],
    /// Read rows that timed out or failed decode (soft failures).
    pub read_failures: u32,
    /// Sum of the raw `delay_us` column (== `tna_evidence::REPLAY_TOTAL_DELAY_US`).
    pub raw_delay_us: u64,
    /// Simulated time actually paced under the stock msleep law
    /// (== `replay::MSLEEP_PACED_TOTAL_US` when every reply is ready).
    pub paced_total_us: u64,
}

/// The report-target pair for R5. Wire ORDER is pinned (0x208 first, then
/// 0x20C — stock `toast_rearm_sys_target` @ 0x2000052DA/0x2000052F0 and
/// nano-mujina both write that order); the HI/LO NAMING is an open conflict
/// (plan §4.2: our TNA RE says 0x208=HI, nano-mujina says 0x208=LO) — the
/// field names here are deliberately order-neutral.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetWords {
    /// The word written to 0x208 (first on the wire).
    pub word_at_0x208: u32,
    /// The word written to 0x20C (second on the wire).
    pub word_at_0x20c: u32,
}

/// R5 receipt: one work dispatch + the bounded nonce-FIFO poll loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonceLoopReceipt {
    pub receipt: BringupReceipt,
    /// Polls that returned the 4-word heartbeat (no new nonce — clean).
    pub heartbeats: u32,
    /// Polls that timed out or failed decode (soft failures, counted).
    pub poll_failures: u32,
    /// Every decoded nonce record, in arrival order (the TNA DWARF record +
    /// the nano-mujina companions — see `work_frame::NonceRecord`).
    pub nonce_records: Vec<work_frame::NonceRecord>,
    /// The 23 wire words dispatched at reg 0x20 (byte-exact via the pinned
    /// builder; recorded so the bench journal can diff against the capture).
    pub work_words: [u32; tna::WORK_FRAME_WORDS],
}

// ── Errors ──────────────────────────────────────────────────────────────────

/// Errors from the engine ladder.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("bus: {0}")]
    Bus(#[from] BusError),
    #[error("reply decode failed: {0}")]
    Decode(String),
    #[error("reply timeout in {stage} after {sim_us} us of paced time")]
    ReplyTimeout { stage: &'static str, sim_us: u64 },
    #[error("ladder order: {needed} must complete before {attempted}")]
    StageOrder {
        needed: &'static str,
        attempted: &'static str,
    },
    #[error(
        "chip {chip} read id 0x{got:08X}, expected 0x{want:08X} ({mismatches}/12 mismatched; \
         rung FAILED, phase not advanced)"
    )]
    ChipIdMismatch {
        chip: u8,
        got: u32,
        want: u32,
        mismatches: usize,
        receipt: ChipIdReceipt,
    },
    #[error("PLL target {target} MHz is unreachable under the H-B-PLL field model")]
    PllTargetUnreachable { target: f64 },
    #[error("chip index {chip} out of range for {count}-chip A3197S chain")]
    InvalidChipIndex { chip: u8, count: usize },
    #[error("PLL status register 0x3F04 silent after {attempts} poll attempts")]
    PllStatusSilent { attempts: u32 },
    #[error(
        "R3 replay aborted after {consecutive} consecutive read failures (law: >{max} aborts; \
         stock log calls single failures 'non-fatal') at table frame {frame_index}; \
         {frames_tx} frames sent, {failures} total read failures before abort"
    )]
    ReplayAborted {
        consecutive: u32,
        max: u32,
        frame_index: usize,
        frames_tx: u32,
        failures: u32,
    },
    #[error("stage {stage} is closed in this lane: {citation}")]
    LadderClosed {
        stage: &'static str,
        citation: &'static str,
    },
}

// ── Reply codec (DOCUMENTED HYPOTHESIS — see module docs) ───────────────────

/// Decode a chain reply frame under the hypothesis grammar: the SAME frame law
/// as requests — 5x 0x5A preamble, 4 header bytes + CRC-8, then `n` words each
/// 4 LE bytes + CRC-8. Enforced (structural): preamble, header CRC, per-word
/// CRCs, declared count == `expected_words`, mode == MODE_READ, exact frame
/// length. Parsed but NOT enforced (unpinned): the seq echo semantics and any
/// chip/address echo fields.
///
/// Returns `(words, seq_echo)` — the seq the reply carries, for the bench
/// journal only.
pub fn decode_reply(bytes: &[u8], expected_words: usize) -> Result<(Vec<u32>, u16), String> {
    if bytes.len() < 10 {
        return Err(format!("reply too short: {} bytes", bytes.len()));
    }
    if bytes[..5] != tna::PREAMBLE_BYTES {
        return Err("reply preamble mismatch".to_string());
    }
    let header = [bytes[5], bytes[6], bytes[7], bytes[8]];
    if tna::crc8(&header) != bytes[9] {
        return Err("reply header CRC mismatch".to_string());
    }
    let mode = (header[1] >> 2) & 0x3;
    if mode != tna::MODE_READ {
        return Err(format!("reply mode {mode} is not a read reply"));
    }
    let declared = header[3] as usize;
    if declared != expected_words {
        return Err(format!(
            "reply declares {declared} words, expected {expected_words}"
        ));
    }
    if declared > tna::MAX_PAYLOAD_WORDS {
        return Err(format!("reply declares {declared} words (> frame law 32)"));
    }
    let want = 10 + declared * 5;
    if bytes.len() < want {
        return Err(format!(
            "reply truncated: {} of {} bytes",
            bytes.len(),
            want
        ));
    }
    if bytes.len() > want {
        return Err(format!(
            "reply has {} trailing bytes (length law: exactly {want})",
            bytes.len() - want
        ));
    }
    let mut words = Vec::with_capacity(declared);
    for i in 0..declared {
        let off = 10 + i * 5;
        let wb = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
        if tna::crc8(&wb) != bytes[off + 4] {
            return Err(format!("reply word {i} CRC mismatch"));
        }
        words.push(u32::from_le_bytes(wb));
    }
    let seq_echo = u16::from(header[0]) | ((u16::from(header[1]) & 0x3) << 8);
    Ok((words, seq_echo))
}

/// Build a hypothesis-grammar reply (sim/bench-journal helper — the mirror of
/// `decode_reply`). Used by the sim tier to script chain answers.
pub fn encode_reply_for_tests(seq: u16, words: &[u32]) -> Vec<u8> {
    let seq = seq & 0x3FF;
    let header = [
        (seq & 0xFF) as u8,
        ((seq >> 8) as u8 & 0x3) | (tna::MODE_READ << 2),
        0,
        words.len() as u8,
    ];
    let mut out = Vec::with_capacity(10 + words.len() * 5);
    out.extend_from_slice(&tna::PREAMBLE_BYTES);
    out.extend_from_slice(&header);
    out.push(tna::crc8(&header));
    for w in words {
        let wb = w.to_le_bytes();
        out.extend_from_slice(&wb);
        out.push(tna::crc8(&wb));
    }
    out
}

// ── The engine ──────────────────────────────────────────────────────────────

/// How a CPM word rides a PLL-domain write frame (DESK HYPOTHESIS, plan
/// §2.3 R4): every pinned static-init value carries its payload in bits
/// [31:16] (`tna_evidence::INIT_REGS` law), so the desk default shifts the
/// CPM word up 16 — which can carry only `cpm[15:0]`; whether the 0x9 template
/// nibble is implicit in the register or carried another way is a bench item.
/// `RawWord` is the alternative the bench adjudicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PllPayloadPlane {
    /// wire word = `cpm_word << 16` (observed static-init payload plane).
    ShiftedHigh16,
    /// wire word = `cpm_word` as-is.
    RawWord,
}

impl PllPayloadPlane {
    fn apply(self, cpm_word: u32) -> u32 {
        match self {
            Self::ShiftedHigh16 => cpm_word.wrapping_shl(16),
            Self::RawWord => cpm_word,
        }
    }
}

/// The ladder phase the engine is in (advances only on rung success).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EnginePhase {
    /// Fresh engine, line at the enumeration baud.
    Fresh,
    /// R0 passed: 12/12 chip IDs matched.
    Identified,
    /// R2 passed: the 42-row static init wrote cleanly.
    Initialized,
    /// R3 passed: the 943-frame stock PHASE-B replay completed within the
    /// failure law (lane A3197S-R35).
    Replayed,
    /// R4-baud passed: chain + host switched to the mining baud.
    SpeedSwitched,
    /// R4-PLL passed: domains programmed, handshake completed.
    PllProgrammed,
    /// R5 passed: targets + double nonce-arm + work dispatch written and the
    /// bounded nonce-FIFO poll loop completed (lane A3197S-R35).
    Mining,
}

/// The A3197S chain serial engine over an injected `HalfDuplexBus` (the
/// BM13xx-engine shape: transport survives baud switches; engine owns the
/// ladder). Generic over the `Pacer` clock so the whole ladder is host-runnable
/// with a simulated clock.
#[derive(Debug)]
pub struct A3197sChainEngine<B: HalfDuplexBus, P: Pacer> {
    bus: B,
    pacer: P,
    cfg: EngineConfig,
    seq: u16,
    baud: u32,
    phase: EnginePhase,
}

impl<B: HalfDuplexBus, P: Pacer> A3197sChainEngine<B, P> {
    /// New engine at the enumeration baud (115200, pinned) with default
    /// timing.
    pub fn new(bus: B, pacer: P) -> Self {
        Self::with_config(bus, pacer, EngineConfig::default())
    }

    /// New engine with explicit timing/limits.
    pub fn with_config(bus: B, pacer: P, cfg: EngineConfig) -> Self {
        Self {
            bus,
            pacer,
            cfg,
            seq: 0,
            baud: tna::ENUMERATION_BAUD,
            phase: EnginePhase::Fresh,
        }
    }

    /// Current ladder phase.
    pub fn phase(&self) -> EnginePhase {
        self.phase
    }

    /// Host baud the engine believes the line runs at.
    pub fn baud(&self) -> u32 {
        self.baud
    }

    /// Next 10-bit frame sequence (wraps at 1024, the §A5/stock counter law).
    pub fn next_seq(&mut self) -> u16 {
        let s = self.seq;
        self.seq = (self.seq + 1) & 0x3FF;
        s
    }

    /// Peek the sequence counter without consuming it.
    pub fn peek_seq(&self) -> u16 {
        self.seq
    }

    /// Release the underlying bus + pacer (the BM13xx post-`split()`
    /// transport-survival seam).
    pub fn into_parts(self) -> (B, P) {
        (self.bus, self.pacer)
    }

    /// Borrow the underlying bus.
    pub fn bus(&self) -> &B {
        &self.bus
    }

    /// Mutably borrow the underlying bus.
    pub fn bus_mut(&mut self) -> &mut B {
        &mut self.bus
    }

    /// Borrow the injected pacer.
    pub fn pacer(&self) -> &P {
        &self.pacer
    }

    /// Mutably borrow the injected pacer.
    pub fn pacer_mut(&mut self) -> &mut P {
        &mut self.pacer
    }

    // ── Wire primitives (every byte from `tna_evidence`) ───────────────────

    /// Broadcast register write (chip addressing is OUT-OF-BAND per the §A5 /
    /// TNA correction — a write with no chip selected is the broadcast form
    /// the `toast_chain_cal_broadcast` KAT pins).
    pub fn write_register_broadcast(
        &mut self,
        reg: u16,
        words: &[u32],
    ) -> Result<Vec<u8>, EngineError> {
        let frame = tna::build_frame(self.next_seq(), reg, tna::MODE_WRITE, words)
            .map_err(EngineError::Decode)?;
        self.bus.write_frame(&frame)?;
        Ok(frame)
    }

    /// Register read: send the byte-exact `toast_get_reg` request, then wait
    /// for and decode the reply under the hypothesis grammar. Returns the
    /// reply words.
    pub fn read_register_words(
        &mut self,
        stage: &'static str,
        reg: u16,
        reply_words: usize,
    ) -> Result<Vec<u32>, EngineError> {
        let request = tna::build_read_request(self.next_seq(), reg, reply_words as u8)
            .map_err(EngineError::Decode)?;
        self.bus.write_frame(&request)?;
        let (words, _seq_echo) = self.read_reply(stage, reply_words)?;
        Ok(words)
    }

    /// Emit the CHIPLAST frame primitive (form-pinned: mode 3, b2[7] = the
    /// chip-last bit). The full chip-select serialization law is DEFERRED
    /// (`tna_evidence`); this exposes exactly the pinned form for the bench
    /// card.
    pub fn send_chiplast(&mut self, chip_last_bit: bool) -> Result<Vec<u8>, EngineError> {
        let frame = tna::build_chiplast_frame(self.next_seq(), chip_last_bit);
        self.bus.write_frame(&frame)?;
        Ok(frame)
    }

    /// Read one reply frame of `expected_words` words, pacing with the
    /// injected clock until the deadline. Zero data + a sim pacer terminates
    /// exactly at the timeout (the clock-injected contract).
    fn read_reply(
        &mut self,
        stage: &'static str,
        expected_words: usize,
    ) -> Result<(Vec<u32>, u16), EngineError> {
        let want = 10 + expected_words * 5;
        let deadline = self.pacer.now_us() + u64::from(self.cfg.reply_timeout_us);
        let mut buf: Vec<u8> = Vec::with_capacity(want);
        loop {
            if buf.len() < want {
                let mut chunk = [0u8; tna::MAX_FRAME_BYTES];
                let ask = (want - buf.len()).min(chunk.len());
                let n = self
                    .bus
                    .read(&mut chunk[..ask], u64::from(self.cfg.poll_interval_us))?;
                buf.extend_from_slice(&chunk[..n]);
            }
            if buf.len() >= want {
                // Full frame collected: decode (structural validation only).
                return decode_reply(&buf[..want], expected_words).map_err(EngineError::Decode);
            }
            if self.pacer.now_us() >= deadline {
                return Err(EngineError::ReplyTimeout {
                    stage,
                    sim_us: self.pacer.now_us(),
                });
            }
            self.pacer.delay_us(u64::from(self.cfg.poll_interval_us));
        }
    }

    // ── R0 — identity (plan §2.3 R0) ───────────────────────────────────────

    /// The chip-ID rung: `build_read_request(seq, 0x244, 1)` for chips
    /// 0..=0xB, expecting `0x00A3197A` twelve times (`tna_evidence`
    /// `handle_set_base` provenance). The stock wake/broadcast serialization
    /// before the per-chip reads is NOT pinned — nothing is invented here;
    /// the bench card (plan PR-7) adds it if the wire shows one.
    ///
    /// Soft per-chip failures (timeout/undecodable) are recorded and the rung
    /// continues so the receipt shows the full chain state; any hard bus error
    /// aborts. On any mismatch the engine stays `Fresh` and the error carries
    /// the full receipt.
    pub fn stage_r0_chip_id_read(&mut self) -> Result<ChipIdReceipt, EngineError> {
        if self.phase != EnginePhase::Fresh {
            return Err(EngineError::StageOrder {
                needed: "a fresh engine",
                attempted: "R0 chip-identity (already completed)",
            });
        }
        let mut receipt = BringupReceipt::zero(LadderStage::R0ChipIdentity);
        let mut per_chip = Vec::with_capacity(tna::NANO3S_CHIP_COUNT);
        let start = self.pacer.now_us();
        for chip in 0..tna::NANO3S_CHIP_COUNT as u8 {
            receipt.frames_tx += 1;
            match self.read_register_words("R0 chip-ID", tna::REG_CHIP_ID, 1) {
                Ok(words) => {
                    receipt.replies_rx += 1;
                    let id = words[0];
                    per_chip.push(ChipIdRead {
                        chip,
                        id: Some(id),
                        matched: id == tna::CHIP_ID_EXPECTED,
                    });
                }
                Err(EngineError::ReplyTimeout { .. }) | Err(EngineError::Decode(_)) => {
                    // Soft failure: record, keep probing the rest of the chain.
                    receipt.failures += 1;
                    per_chip.push(ChipIdRead {
                        chip,
                        id: None,
                        matched: false,
                    });
                }
                Err(e) => return Err(e), // hard bus error aborts the rung
            }
        }
        receipt.simulated_us = self.pacer.now_us() - start;
        let matched = per_chip.iter().filter(|c| c.matched).count();
        let full = ChipIdReceipt {
            receipt,
            per_chip,
            matched,
            probed: tna::NANO3S_CHIP_COUNT,
        };
        if !full.all_match() {
            let bad = full
                .per_chip
                .iter()
                .find(|c| !c.matched)
                .expect("a mismatch exists");
            let mismatches = full.probed - full.matched;
            return Err(EngineError::ChipIdMismatch {
                chip: bad.chip,
                got: bad.id.unwrap_or(0),
                want: tna::CHIP_ID_EXPECTED,
                mismatches,
                receipt: full,
            });
        }
        self.phase = EnginePhase::Identified;
        Ok(full)
    }

    // ── R1 — PVT telemetry (plan §2.3 R1) ──────────────────────────────────

    /// The PVT telemetry rung (temperature channel pinned from TNA RE):
    /// writes the pinned `tna::PVT_SELECT_TEMP` pair (`0x16391`, `0x16393`) to
    /// `tna::REG_PVT_SELECT` (`0x3700`), reads 12 per-chip `tna::REG_PVT_DATA`
    /// (`0x3704`) words, and decodes each via `tna::decode_pvt_temp`.
    ///
    /// Callable at any phase after R0 (`Identified` or later); does not
    /// regress the ladder phase so it serves both bring-up R1 and steady-state
    /// thermal/droop supervision.
    pub fn stage_r1_pvt_telemetry(&mut self) -> Result<PvtTelemetryReceipt, EngineError> {
        self.stage_r1_pvt_telemetry_with_voltage(None)
    }

    /// Per-chip PVT temperature readout plus an optional caller-supplied
    /// voltage-select pair `(sel0, sel1)` for `tna::REG_PVT_SELECT`.
    ///
    /// Only the temperature select pair (`0x16391`, `0x16393`) is pinned in
    /// `tna_evidence`; voltage channel selection stays caller-supplied rather
    /// than guessed until bench capture confirms the voltage index.
    pub fn stage_r1_pvt_telemetry_with_voltage(
        &mut self,
        volt_select: Option<(u32, u32)>,
    ) -> Result<PvtTelemetryReceipt, EngineError> {
        if self.phase < EnginePhase::Identified {
            return Err(EngineError::StageOrder {
                needed: "R0 chip-identity",
                attempted: "R1 PVT telemetry",
            });
        }
        let mut receipt = BringupReceipt::zero(LadderStage::R1PvtTelemetry);
        let mut per_chip = Vec::with_capacity(tna::NANO3S_CHIP_COUNT);
        let start = self.pacer.now_us();

        // Select temperature sensor (`0x16391`, then `0x16393` at 0x3700).
        self.write_register_broadcast(tna::REG_PVT_SELECT, &[tna::PVT_SELECT_TEMP.0])?;
        receipt.frames_tx += 1;
        self.write_register_broadcast(tna::REG_PVT_SELECT, &[tna::PVT_SELECT_TEMP.1])?;
        receipt.frames_tx += 1;

        for chip in 0..tna::NANO3S_CHIP_COUNT as u8 {
            receipt.frames_tx += 1;
            match self.read_register_words("R1 PVT temp", tna::REG_PVT_DATA, 1) {
                Ok(words) => {
                    receipt.replies_rx += 1;
                    let raw = (words[0] & 0xFFFF) as u16;
                    let decoded = tna::decode_pvt_temp(raw);
                    per_chip.push(ChipPvtReading {
                        chip,
                        temp_raw: Some(raw),
                        temp_c: (decoded > 0).then_some(decoded),
                        volt_raw: None,
                        volt_code: None,
                    });
                }
                Err(EngineError::ReplyTimeout { .. }) | Err(EngineError::Decode(_)) => {
                    receipt.failures += 1;
                    per_chip.push(ChipPvtReading {
                        chip,
                        temp_raw: None,
                        temp_c: None,
                        volt_raw: None,
                        volt_code: None,
                    });
                }
                Err(e) => return Err(e),
            }
        }

        if let Some((sel0, sel1)) = volt_select {
            self.write_register_broadcast(tna::REG_PVT_SELECT, &[sel0])?;
            receipt.frames_tx += 1;
            self.write_register_broadcast(tna::REG_PVT_SELECT, &[sel1])?;
            receipt.frames_tx += 1;

            for reading in &mut per_chip {
                receipt.frames_tx += 1;
                match self.read_register_words("R1 PVT volt", tna::REG_PVT_DATA, 1) {
                    Ok(words) => {
                        receipt.replies_rx += 1;
                        let raw = (words[0] & 0xFFFF) as u16;
                        let decoded = tna::decode_pvt_volt(raw);
                        reading.volt_raw = Some(raw);
                        reading.volt_code = (decoded > 0).then_some(decoded);
                    }
                    Err(EngineError::ReplyTimeout { .. }) | Err(EngineError::Decode(_)) => {
                        receipt.failures += 1;
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        receipt.simulated_us = self.pacer.now_us() - start;
        let valid_temps = per_chip.iter().filter(|c| c.temp_c.is_some()).count();
        let valid_volts = per_chip.iter().filter(|c| c.volt_code.is_some()).count();
        Ok(PvtTelemetryReceipt {
            receipt,
            per_chip,
            valid_temps,
            valid_volts,
        })
    }

    // ── R2 — static init (plan §2.3 R2) ────────────────────────────────────

    /// The static-init rung: the 42-row `a3197s_init_regs` broadcast write
    /// pass, table order, values verbatim (payloads ride bits [31:16]).
    pub fn stage_r2_static_init(&mut self) -> Result<BringupReceipt, EngineError> {
        if self.phase < EnginePhase::Identified {
            return Err(EngineError::StageOrder {
                needed: "R0 chip-identity",
                attempted: "R2 static-init",
            });
        }
        let mut receipt = BringupReceipt::zero(LadderStage::R2StaticInit);
        let start = self.pacer.now_us();
        for &(reg, value) in tna::INIT_REGS.iter() {
            self.write_register_broadcast(reg, &[value])?;
            receipt.frames_tx += 1;
        }
        receipt.simulated_us = self.pacer.now_us() - start;
        self.phase = EnginePhase::Initialized;
        Ok(receipt)
    }

    // ── R3 — the 943-frame stock PHASE-B replay (plan §2.3 R3; PR-3) ───────

    /// The PHASE-B replay rung: the full 943-frame transcription
    /// (`crate::replay::TABLE`, blob sha256 `cbd20c51…29983` — byte-verified
    /// against the held artifact by `replay::verify_against_characterization`,
    /// which this rung calls BEFORE touching the bus: a drifted table refuses
    /// to replay), played with the characterized pacing law (delay precedes
    /// each frame; delays >= 1000 us become millisecond sleeps) and the
    /// characterized error policy (single read failures are "non-fatal",
    /// counted; MORE THAN `tna_evidence::REPLAY_MAX_CONSECUTIVE_FAILURES` (5)
    /// CONSECUTIVE read failures abort the rung — the 6th consecutive failure
    /// aborts; the phase does not advance).
    ///
    /// Wire bytes: mode-0 rows are byte-exact `tna::build_read_request`
    /// requests (pn = 1 or 7 across the whole table), mode-1 rows are
    /// byte-exact `tna::build_frame` writes carrying the row's verbatim
    /// payload words — an LA capture of STOCK traffic, so NO payload-plane
    /// transformation applies (the [31:16]-vs-raw plane question concerns
    /// synthesized writes only; note the stock capture itself writes raw CPM
    /// words like 0x90084302 at 0x300C where the 42-row static table carries
    /// 0x4302_0000 — both planes occur in stock traffic, which is exactly why
    /// the engine keeps the plane a per-write hypothesis).
    ///
    /// The per-row `chip` column (0x3FF broadcast run + per-chip 0..=11
    /// blocks) is honored as RECEIPT DATA: the chip-select serialization law
    /// (`uart_chip_select` + chiplast on the wire) is DEFERRED in
    /// `tna_evidence`, so this rung emits exactly the 943 register frames and
    /// nothing else — the bench R3 card resolves chip-select serialization
    /// before the first live replay.
    pub fn stage_r3_phase_b_replay(&mut self) -> Result<ReplayReceipt, EngineError> {
        if self.phase != EnginePhase::Initialized {
            return Err(EngineError::StageOrder {
                needed: "R2 static-init (exactly; the replay rides the 115200 line before R4)",
                attempted: "R3 PHASE-B replay",
            });
        }
        // Fail closed on table drift before any wire byte exists.
        let stats =
            crate::replay::verify_against_characterization().map_err(EngineError::Decode)?;

        let mut receipt = BringupReceipt::zero(LadderStage::R3PhaseBReplay);
        let mut mode0_reads: u32 = 0;
        let mut mode1_writes: u32 = 0;
        let mut broadcast_rows: u32 = 0;
        let mut per_chip_rows = [0u32; tna::NANO3S_CHIP_COUNT];
        let mut read_failures: u32 = 0;
        let mut raw_delay_us: u64 = 0;
        let mut paced_total_us: u64 = 0;
        let start = self.pacer.now_us();
        let mut consecutive_failures: u32 = 0;
        for (index, row) in crate::replay::TABLE.iter().enumerate() {
            // The pacing law: the LA-observed gap precedes the frame; delays
            // >= 1000 us truncate to whole milliseconds (stock msleep).
            if row.delay_us > 0 {
                let paced = crate::replay::paced_delay_us(row.delay_us);
                self.pacer.delay_us(paced);
                raw_delay_us += u64::from(row.delay_us);
                paced_total_us += paced;
            }
            receipt.frames_tx += 1;
            if u32::from(row.chip) == u32::from(tna::BROADCAST_CHIP) {
                broadcast_rows += 1;
            } else if (row.chip as usize) < tna::NANO3S_CHIP_COUNT {
                per_chip_rows[row.chip as usize] += 1;
            }
            match row.mode {
                tna::MODE_READ => {
                    mode0_reads += 1;
                    match self.read_register_words("R3 PHASE-B replay", row.reg, row.pn as usize) {
                        Ok(_) => {
                            receipt.replies_rx += 1;
                            consecutive_failures = 0;
                        }
                        Err(EngineError::ReplyTimeout { .. }) | Err(EngineError::Decode(_)) => {
                            receipt.failures += 1;
                            read_failures += 1;
                            consecutive_failures += 1;
                            if consecutive_failures > tna::REPLAY_MAX_CONSECUTIVE_FAILURES as u32 {
                                receipt.simulated_us = self.pacer.now_us() - start;
                                return Err(EngineError::ReplayAborted {
                                    consecutive: consecutive_failures,
                                    max: tna::REPLAY_MAX_CONSECUTIVE_FAILURES as u32,
                                    frame_index: index,
                                    frames_tx: receipt.frames_tx,
                                    failures: read_failures,
                                });
                            }
                        }
                        Err(e) => return Err(e), // hard bus error aborts
                    }
                }
                tna::MODE_WRITE => {
                    mode1_writes += 1;
                    self.write_register_broadcast(row.reg, &row.payload[..row.pn as usize])?;
                }
                _ => {
                    return Err(EngineError::Decode(format!(
                        "replay table row {index} carries unpinned mode {}",
                        row.mode
                    )))
                }
            }
        }
        debug_assert_eq!(stats.rows, crate::replay::TABLE.len());
        receipt.simulated_us = self.pacer.now_us() - start;
        self.phase = EnginePhase::Replayed;
        Ok(ReplayReceipt {
            receipt,
            mode0_reads,
            mode1_writes,
            broadcast_rows,
            per_chip_rows,
            read_failures,
            raw_delay_us,
            paced_total_us,
        })
    }

    // ── R4 — speed: baud then PLL (plan §2.3 R4, desk half) ────────────────

    /// The baud rung: write the pinned 10-byte mode-2 baud frame (chip-side
    /// divisor, low byte) and ONLY THEN reconfigure the host line — the frame
    /// itself rides the OLD baud, the exact order stock uses ("baud switch
    /// before PLL lock").
    pub fn stage_r4_baud_switch(&mut self, baud: u32) -> Result<BaudReceipt, EngineError> {
        if self.phase < EnginePhase::Initialized {
            return Err(EngineError::StageOrder {
                needed: "R2 static-init",
                attempted: "R4 baud-switch",
            });
        }
        if baud == 0 {
            return Err(EngineError::Decode("baud must be nonzero".to_string()));
        }
        let mut receipt = BringupReceipt::zero(LadderStage::R4Speed);
        let start = self.pacer.now_us();
        let frame = tna::build_baud_frame(self.next_seq(), baud);
        self.bus.write_frame(&frame)?;
        receipt.frames_tx = 1;
        // Host switch AFTER the frame is on the wire.
        self.bus.set_baud(baud)?;
        self.baud = baud;
        receipt.simulated_us = self.pacer.now_us() - start;
        self.phase = EnginePhase::SpeedSwitched;
        Ok(BaudReceipt {
            receipt,
            baud,
            chip_divisor: tna::baud_divisor(baud),
            frame_before_host_switch: true,
        })
    }

    /// The PLL rung (desk half): compute the CPM word from the H-B-PLL field
    /// model (validated against all 450 stock rows + the nano-mujina
    /// cross-check), write the four pinned domain registers, run the
    /// commit -> status-poll -> clear handshake (the init-table rows-37/39
    /// law), and record the raw status words. Lock-bit INTERPRETATION is a
    /// bench item: this rung records, it does not adjudicate.
    pub fn stage_r4_pll_slew(
        &mut self,
        target_mhz: f64,
        plane: PllPayloadPlane,
    ) -> Result<PllReceipt, EngineError> {
        if self.phase < EnginePhase::SpeedSwitched {
            return Err(EngineError::StageOrder {
                needed: "R4 baud-switch",
                attempted: "R4 PLL slew",
            });
        }
        // The CPM word comes from the crate's field model with the pinned
        // template bits (top nibble 0x9 + bit 0).
        let (_fields, cpm_word, achieved) =
            pll::encode_for_target(PllModel::hypothesis(), target_mhz, tna::CPM_TEMPLATE_BITS)
                .ok_or(EngineError::PllTargetUnreachable { target: target_mhz })?;
        let wire_word = plane.apply(cpm_word);

        let mut receipt = BringupReceipt::zero(LadderStage::R4Speed);
        let mut status_words = Vec::new();
        let start = self.pacer.now_us();
        // Four domain writes (same word per domain — desk hypothesis; the
        // per-domain values in the 943-frame blob are not yet transcribed).
        for &reg in tna::REG_PLL_DOMAINS.iter() {
            self.write_register_broadcast(reg, &[wire_word])?;
            receipt.frames_tx += 1;
        }
        // Commit (init-table row 37: 0x3F00 = 0x0001_0000).
        self.write_register_broadcast(tna::REG_PLL_COMMIT, &[0x0001_0000])?;
        receipt.frames_tx += 1;
        // Status poll: record raw words; never interpret the lock bit.
        for _ in 0..self.cfg.pll_status_poll_attempts {
            receipt.frames_tx += 1;
            match self.read_register_words("R4 PLL status", tna::REG_PLL_STATUS, 1) {
                Ok(words) => {
                    receipt.replies_rx += 1;
                    status_words.push(words[0]);
                    break;
                }
                Err(EngineError::ReplyTimeout { .. }) | Err(EngineError::Decode(_)) => {
                    receipt.failures += 1;
                }
                Err(e) => return Err(e),
            }
        }
        if status_words.is_empty() {
            return Err(EngineError::PllStatusSilent {
                attempts: self.cfg.pll_status_poll_attempts,
            });
        }
        // Clear (init-table row 39: 0x3F00 = 0x0000_0000).
        self.write_register_broadcast(tna::REG_PLL_COMMIT, &[0x0000_0000])?;
        receipt.frames_tx += 1;
        receipt.simulated_us = self.pacer.now_us() - start;
        self.phase = EnginePhase::PllProgrammed;
        Ok(PllReceipt {
            receipt,
            target_chip: None,
            target_mhz,
            achieved_mhz: achieved,
            cpm_word,
            wire_word,
            plane,
            status_words_raw: status_words,
        })
    }

    /// Per-chip R4 PLL slew for Stage-2 1-chip-at-a-time autotuning (`ChipTuner`).
    ///
    /// Brackets the four PLL domain writes + commit/status-poll/clear handshake
    /// with the pinned mode-3 CHIPLAST boundary frame (`send_chiplast`) and
    /// records `target_chip = Some(chip)` in the receipt. Full out-of-band
    /// chip-select serialization beyond the pinned CHIPLAST form stays
    /// bench-adjudicated under R3/R4 (`tna_evidence` deferred item).
    pub fn stage_r4_pll_slew_chip(
        &mut self,
        chip: u8,
        target_mhz: f64,
        plane: PllPayloadPlane,
    ) -> Result<PllReceipt, EngineError> {
        if self.phase < EnginePhase::SpeedSwitched {
            return Err(EngineError::StageOrder {
                needed: "R4 baud-switch",
                attempted: "R4 per-chip PLL slew",
            });
        }
        if usize::from(chip) >= tna::NANO3S_CHIP_COUNT {
            return Err(EngineError::InvalidChipIndex {
                chip,
                count: tna::NANO3S_CHIP_COUNT,
            });
        }
        let (_fields, cpm_word, achieved) =
            pll::encode_for_target(PllModel::hypothesis(), target_mhz, tna::CPM_TEMPLATE_BITS)
                .ok_or(EngineError::PllTargetUnreachable { target: target_mhz })?;
        let wire_word = plane.apply(cpm_word);

        let mut receipt = BringupReceipt::zero(LadderStage::R4Speed);
        let mut status_words = Vec::new();
        let start = self.pacer.now_us();

        // Mark chip-last boundary for the targeted chip (last chip in 12-chip string sets bit 7).
        let is_last = usize::from(chip) + 1 == tna::NANO3S_CHIP_COUNT;
        self.send_chiplast(is_last)?;
        receipt.frames_tx += 1;

        for &reg in tna::REG_PLL_DOMAINS.iter() {
            self.write_register_broadcast(reg, &[wire_word])?;
            receipt.frames_tx += 1;
        }
        self.write_register_broadcast(tna::REG_PLL_COMMIT, &[0x0001_0000])?;
        receipt.frames_tx += 1;
        for _ in 0..self.cfg.pll_status_poll_attempts {
            receipt.frames_tx += 1;
            match self.read_register_words("R4 per-chip PLL status", tna::REG_PLL_STATUS, 1) {
                Ok(words) => {
                    receipt.replies_rx += 1;
                    status_words.push(words[0]);
                    break;
                }
                Err(EngineError::ReplyTimeout { .. }) | Err(EngineError::Decode(_)) => {
                    receipt.failures += 1;
                }
                Err(e) => return Err(e),
            }
        }
        if status_words.is_empty() {
            return Err(EngineError::PllStatusSilent {
                attempts: self.cfg.pll_status_poll_attempts,
            });
        }
        self.write_register_broadcast(tna::REG_PLL_COMMIT, &[0x0000_0000])?;
        receipt.frames_tx += 1;
        // Restore non-chip-last broadcast boundary.
        self.send_chiplast(false)?;
        receipt.frames_tx += 1;

        receipt.simulated_us = self.pacer.now_us() - start;
        if self.phase < EnginePhase::PllProgrammed {
            self.phase = EnginePhase::PllProgrammed;
        }
        Ok(PllReceipt {
            receipt,
            target_chip: Some(chip),
            target_mhz,
            achieved_mhz: achieved,
            cpm_word,
            wire_word,
            plane,
            status_words_raw: status_words,
        })
    }

    /// Issue one 0xA0 nonce-FIFO poll request and decode the variable-length reply.
    pub fn poll_nonce_fifo_once(
        &mut self,
        polled_chip: u8,
    ) -> Result<work_frame::NonceFifoRead, EngineError> {
        let request = tna::build_read_request(
            self.next_seq(),
            work_frame::REG_NONCE_BUF,
            work_frame::NONCE_FIFO_POLL_WORDS as u8,
        )
        .map_err(EngineError::Decode)?;
        self.bus.write_frame(&request)?;
        let words = self.read_reply_variable("R5 nonce FIFO", work_frame::NONCE_FIFO_POLL_WORDS)?;
        work_frame::decode_nonce_fifo(&words, polled_chip).map_err(EngineError::Decode)
    }

    // ── R5 — nonce loop + work dispatch (plan §2.3 R5; PR-4) ───────────────

    /// Read one reply frame whose word count the CHIP declares (the 0xA0
    /// nonce-FIFO class: the request declares the poll cap, the reply
    /// declares its own length — 4-word heartbeat, or 7..24 words of data).
    /// Structurally validated exactly like `read_reply` (preamble, header
    /// CRC, read mode, per-word CRCs, exact length), with the declared count
    /// bounded by `max_words` instead of pre-agreed.
    fn read_reply_variable(
        &mut self,
        stage: &'static str,
        max_words: usize,
    ) -> Result<Vec<u32>, EngineError> {
        let deadline = self.pacer.now_us() + u64::from(self.cfg.reply_timeout_us);
        let mut buf: Vec<u8> = Vec::with_capacity(10 + max_words * 5);
        let mut expected: Option<usize> = None;
        loop {
            if buf.len() < 10 || expected.is_some_and(|w| buf.len() < 10 + w * 5) {
                let mut chunk = [0u8; tna::MAX_FRAME_BYTES];
                let want_total = expected.map_or(10, |w| 10 + w * 5);
                let ask = (want_total - buf.len()).min(chunk.len());
                let n = self
                    .bus
                    .read(&mut chunk[..ask], u64::from(self.cfg.poll_interval_us))?;
                buf.extend_from_slice(&chunk[..n]);
            }
            if buf.len() >= 10 && expected.is_none() {
                if buf[..5] != tna::PREAMBLE_BYTES {
                    return Err(EngineError::Decode("reply preamble mismatch".to_string()));
                }
                let header = [buf[5], buf[6], buf[7], buf[8]];
                if tna::crc8(&header) != buf[9] {
                    return Err(EngineError::Decode("reply header CRC mismatch".to_string()));
                }
                let mode = (header[1] >> 2) & 0x3;
                if mode != tna::MODE_READ {
                    return Err(EngineError::Decode(format!(
                        "reply mode {mode} is not a read reply"
                    )));
                }
                let declared = header[3] as usize;
                if declared > max_words || declared > tna::MAX_PAYLOAD_WORDS {
                    return Err(EngineError::Decode(format!(
                        "reply declares {declared} words (cap {max_words}, law {})",
                        tna::MAX_PAYLOAD_WORDS
                    )));
                }
                if declared == 0 {
                    return Err(EngineError::Decode(
                        "reply declares 0 words (nonce FIFO replies are 4 or >= 7)".to_string(),
                    ));
                }
                expected = Some(declared);
            }
            if let Some(w) = expected {
                if buf.len() >= 10 + w * 5 {
                    let (words, _seq_echo) =
                        decode_reply(&buf[..10 + w * 5], w).map_err(EngineError::Decode)?;
                    return Ok(words);
                }
            }
            if self.pacer.now_us() >= deadline {
                return Err(EngineError::ReplyTimeout {
                    stage,
                    sim_us: self.pacer.now_us(),
                });
            }
            self.pacer.delay_us(u64::from(self.cfg.poll_interval_us));
        }
    }

    /// The R5 rung (desk half): one full work dispatch + a bounded nonce-FIFO
    /// poll loop, every wire byte provenance-addressed:
    ///
    ///   1. report targets — 0x208 then 0x20C (wire order pinned by stock
    ///      `toast_rearm_sys_target` @ 0x2000052DA/0x2000052F0 and by
    ///      nano-mujina; the words are RAW on the wire per the mujina
    ///      observation — no [31:16] plane shift);
    ///   2. nonce-arm — broadcast `0x200 = 0x8000_0000` written TWICE (the
    ///      double-write law is pinned from the STOCK capture
    ///      `replay::TABLE` rows 941/942 and by nano-mujina
    ///      `main.c:950-952`; the wire word is stock-verbatim);
    ///   3. work dispatch — the 23-word frame at reg 0x20 built by the cited
    ///      layout law (`work_frame::build_work_frame_words`;
    ///      `tna_evidence::{REG_WORK, WORK_FRAME_WORDS}` pin the register and
    ///      width);
    ///   4. nonce-FIFO polls — `tna::build_read_request` at 0xA0 declaring
    ///      the 24-word cap, replies decoded by `work_frame::decode_nonce_fifo`
    ///      (heartbeat = clean no-data; bad lengths and timeouts are counted
    ///      soft failures; the loop is bounded by `polls` — the 3 Mbaud
    ///      keep-up MEASUREMENT is bench rung R5, not this desk loop).
    ///
    /// The records' `chip_id` is the out-of-band polled chip (the TNA law):
    /// this stage polls `dispatch.asic_id`.
    pub fn stage_r5_nonce_loop(
        &mut self,
        dispatch: &work_frame::WorkDispatch<'_>,
        targets: TargetWords,
        polls: u32,
    ) -> Result<NonceLoopReceipt, EngineError> {
        if self.phase < EnginePhase::PllProgrammed {
            return Err(EngineError::StageOrder {
                needed: "R4 speed (baud switch + PLL slew)",
                attempted: "R5 nonce loop",
            });
        }
        let work_words =
            work_frame::build_work_frame_words(dispatch).map_err(EngineError::Decode)?;
        let mut receipt = BringupReceipt::zero(LadderStage::R5NonceLoop);
        let mut heartbeats: u32 = 0;
        let mut poll_failures: u32 = 0;
        let mut nonce_records = Vec::new();
        let start = self.pacer.now_us();

        // 1. Report targets, pinned wire order (0x208 first). The HI/LO
        //    naming conflict is flagged in `TargetWords` — order is truth.
        self.write_register_broadcast(tna::REG_TARGET_HI, &[targets.word_at_0x208])?;
        receipt.frames_tx += 1;
        self.write_register_broadcast(tna::REG_TARGET_LO, &[targets.word_at_0x20c])?;
        receipt.frames_tx += 1;
        // 2. The double nonce-arm (stock-verbatim wire word).
        for _ in 0..work_frame::NONCE_ARM_WRITE_COUNT {
            self.write_register_broadcast(tna::REG_NONCE_ARM, &[work_frame::NONCE_ARM_WIRE_WORD])?;
            receipt.frames_tx += 1;
        }
        // 3. The 23-word work dispatch.
        self.write_register_broadcast(tna::REG_WORK, &work_words)?;
        receipt.frames_tx += 1;
        // 4. The bounded nonce-FIFO poll loop. A FRESH request per poll (the
        //    10-bit frame sequence advances on every wire frame — reusing one
        //    request's bytes would freeze its seq).
        for _ in 0..polls {
            let request = tna::build_read_request(
                self.next_seq(),
                work_frame::REG_NONCE_BUF,
                work_frame::NONCE_FIFO_POLL_WORDS as u8,
            )
            .map_err(EngineError::Decode)?;
            self.bus.write_frame(&request)?;
            receipt.frames_tx += 1;
            match self
                .read_reply_variable("R5 nonce FIFO", work_frame::NONCE_FIFO_POLL_WORDS)
                .and_then(|words| {
                    work_frame::decode_nonce_fifo(&words, dispatch.asic_id as u8)
                        .map_err(EngineError::Decode)
                }) {
                Ok(work_frame::NonceFifoRead::Heartbeat) => {
                    receipt.replies_rx += 1;
                    heartbeats += 1;
                }
                Ok(work_frame::NonceFifoRead::Records { records, .. }) => {
                    receipt.replies_rx += 1;
                    nonce_records.extend(records);
                }
                Err(EngineError::ReplyTimeout { .. }) | Err(EngineError::Decode(_)) => {
                    receipt.failures += 1;
                    poll_failures += 1;
                }
                Err(e) => return Err(e),
            }
        }
        receipt.simulated_us = self.pacer.now_us() - start;
        self.phase = EnginePhase::Mining;
        Ok(NonceLoopReceipt {
            receipt,
            heartbeats,
            poll_failures,
            nonce_records,
            work_words,
        })
    }

    /// Execute a Stage-2 `ChipTuner` V/F transition plan (`VfTransitionPlan`)
    /// in strict plan order (voltage-first on ramp-up, frequency-first on
    /// ramp-down) on top of our 450-row CPM model (broadcast `stage_r4_pll_slew`).
    pub fn stage_r4_apply_vf_plan<F>(
        &mut self,
        plan: &VfTransitionPlan,
        plane: PllPayloadPlane,
        set_voltage_mv: F,
    ) -> Result<VfApplyReceipt, EngineError>
    where
        F: FnMut(u16) -> Result<(), EngineError>,
    {
        self.stage_r4_apply_vf_plan_for_chip(None, plan, plane, set_voltage_mv)
    }

    /// Execute a Stage-2 `ChipTuner` V/F transition plan targeting either one
    /// chip (`Some(chip)` -> `stage_r4_pll_slew_chip`) or the whole chain
    /// (`None` -> `stage_r4_pll_slew`) in strict plan order.
    pub fn stage_r4_apply_vf_plan_for_chip<F>(
        &mut self,
        target_chip: Option<u8>,
        plan: &VfTransitionPlan,
        plane: PllPayloadPlane,
        mut set_voltage_mv: F,
    ) -> Result<VfApplyReceipt, EngineError>
    where
        F: FnMut(u16) -> Result<(), EngineError>,
    {
        if self.phase < EnginePhase::SpeedSwitched {
            return Err(EngineError::StageOrder {
                needed: "R4 baud-switch (after R0 -> R2 -> optional R3 943-frame replay)",
                attempted: "Stage-2 V/F transition plan",
            });
        }
        let mut applied_voltage_mv = None;
        let mut pll_receipt = None;
        let mut executed_order = Vec::with_capacity(plan.steps.len());

        for &step in &plan.steps {
            match step {
                VfStep::SetVoltageMv(mv) => {
                    set_voltage_mv(mv)?;
                    applied_voltage_mv = Some(mv);
                    executed_order.push("voltage");
                }
                VfStep::SetFrequencyMhz { mhz, .. } => {
                    let r = match target_chip {
                        Some(chip) => self.stage_r4_pll_slew_chip(chip, mhz, plane)?,
                        None => self.stage_r4_pll_slew(mhz, plane)?,
                    };
                    pll_receipt = Some(r);
                    executed_order.push("frequency");
                }
            }
        }

        Ok(VfApplyReceipt {
            target_chip,
            voltage_first: plan.voltage_first,
            applied_voltage_mv,
            pll_receipt,
            executed_order,
        })
    }
}

/// Receipt for executing a Stage-2 V/F transition plan over the A3197S engine.
#[derive(Debug, Clone, PartialEq)]
pub struct VfApplyReceipt {
    pub target_chip: Option<u8>,
    pub voltage_first: bool,
    pub applied_voltage_mv: Option<u16>,
    pub pll_receipt: Option<PllReceipt>,
    /// Exact sequence of actuator classes applied (`"voltage"` / `"frequency"`).
    pub executed_order: Vec<&'static str>,
}

// ── Core-1 Silence / Stall Recovery Supervisor (1h flash-wear backoff) ──────
//
// Adopts and hardens IxTech v5.1 `nano3s.rs` Core-1 silence escalation:
//   * 60s silence  -> active fan escalation warning
//   * 180s silence -> maximum permitted fan duty (100% in Standard/Performance,
//                     STRICTLY capped to 30% / 300 duty_x10 in Home mode per
//                     DCENT Home PWM-30 safety ceiling!)
//   * 300s (5m)    -> cut hash rail first, then request recovery reboot
//   * 3600s (1h)   -> flash-wear suppression backoff preventing reboot loops
//                     from wearing out K230 SPI-NAND / UBIFS erase blocks.

/// 60 seconds without Core-1 heartbeat/nonce -> warning & fan pre-escalation.
pub const CORE1_SILENCE_WARN_SECS: u64 = 60;
/// 180 seconds without Core-1 heartbeat/nonce -> max permitted fan duty.
pub const CORE1_SILENCE_FAN_MAX_SECS: u64 = 180;
/// 300 seconds (5 min) without Core-1 heartbeat/nonce -> recovery reboot.
pub const CORE1_SILENCE_REBOOT_SECS: u64 = 300;
/// 3600 seconds (1 hour) minimum interval between automatic recovery reboots.
pub const CORE1_REBOOT_BACKOFF_SECS: u64 = 3600;
/// Home mode unconditional PWM ceiling (30% == 300 duty_x10).
pub const HOME_MODE_MAX_FAN_PCT: u8 = 30;
/// Standard / unrestricted mode maximum fan duty (100%).
pub const STANDARD_MAX_FAN_PCT: u8 = 100;

/// Active acoustic/thermal profile governing emergency fan duty caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoolingProfile {
    /// Home / Quiet mode: fan duty NEVER exceeds 30% (300 duty_x10), even
    /// during silence, stall, or failed-cut recovery (hash rail cuts first).
    HomePwm30Cap,
    /// Standard / Work / Performance mode: allows escalation up to 100% fan.
    Unrestricted,
}

impl CoolingProfile {
    pub const fn max_fan_pct(self) -> u8 {
        match self {
            Self::HomePwm30Cap => HOME_MODE_MAX_FAN_PCT,
            Self::Unrestricted => STANDARD_MAX_FAN_PCT,
        }
    }

    pub const fn clamp_fan_pct(self, requested_pct: u8) -> u8 {
        let cap = self.max_fan_pct();
        if requested_pct > cap {
            cap
        } else {
            requested_pct
        }
    }
}

/// Configuration for `Core1Watchdog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Core1WatchdogConfig {
    pub warn_secs: u64,
    pub fan_max_secs: u64,
    pub reboot_secs: u64,
    pub reboot_backoff_secs: u64,
    pub cooling_profile: CoolingProfile,
}

impl Default for Core1WatchdogConfig {
    fn default() -> Self {
        Self {
            warn_secs: CORE1_SILENCE_WARN_SECS,
            fan_max_secs: CORE1_SILENCE_FAN_MAX_SECS,
            reboot_secs: CORE1_SILENCE_REBOOT_SECS,
            reboot_backoff_secs: CORE1_REBOOT_BACKOFF_SECS,
            // Conservative release default: Home PWM-30 cap until higher mode selected.
            cooling_profile: CoolingProfile::HomePwm30Cap,
        }
    }
}

/// Escalation action emitted by `Core1Watchdog::evaluate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Core1EscalationAction {
    /// Core-1 heartbeats/nonces are flowing normally and chain is not stuck paused.
    Healthy,
    /// 60s..180s silence: elevate fan cooling (respecting active profile cap).
    FanWarning {
        silent_secs: u64,
        fan_duty_pct: u8,
    },
    /// 180s..300s silence: command max permitted fan duty (100% standard, 30% Home).
    FanMaxEscalation {
        silent_secs: u64,
        fan_duty_pct: u8,
    },
    /// >=300s silence/stall and outside 1h backoff: cut hash rail FIRST, then reboot.
    RecoveryReboot {
        silent_secs: u64,
        fan_duty_pct: u8,
        rail_cut_required: bool,
    },
    /// >=300s silence/stall, but suppressed by 1h flash-wear backoff:
    /// keep hash rail cut and cooling active without re-flashing/reboot-looping.
    RecoveryRebootSuppressed {
        silent_secs: u64,
        remaining_backoff_secs: u64,
        fan_duty_pct: u8,
        rail_cut_required: bool,
    },
}

/// Default persistent `/data` path for the Core-1 recovery reboot timestamp.
pub const CORE1_WATCHDOG_STATE_DEFAULT_PATH: &str = "/data/dcent-core1-watchdog.state";

/// Load the persisted `last_recovery_reboot_us` timestamp from `path`.
/// Returns `Ok(None)` when the state file does not exist yet; fails closed with
/// `InvalidData` on corrupt contents rather than silently dropping the 1h
/// flash-wear suppression window.
pub fn load_recovery_reboot_us(path: &Path) -> std::io::Result<Option<u64>> {
    match fs::read_to_string(path) {
        Ok(raw) => {
            let trimmed = raw.trim();
            let val = trimmed
                .strip_prefix("last_recovery_reboot_us=")
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("malformed core1 watchdog state in {}", path.display()),
                    )
                })?
                .parse::<u64>()
                .map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("invalid core1 watchdog timestamp: {e}"),
                    )
                })?;
            Ok(Some(val))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Atomically persist `last_recovery_reboot_us` to `path` via a sibling `.tmp`
/// file + `sync_all()` + `fs::rename()` so UBIFS power-cuts never leave a
/// half-written file that would bypass the 1h flash-wear reboot backoff.
pub fn persist_recovery_reboot_us(path: &Path, timestamp_us: u64) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = {
        let mut s = path.as_os_str().to_os_string();
        s.push(".tmp");
        PathBuf::from(s)
    };
    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        writeln!(f, "last_recovery_reboot_us={timestamp_us}")?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Hardware/HAL actor seam driven by `Core1Watchdog::tick_and_act`.
///
/// Implementations bind fan PWM control, hash-rail cutoff, and platform reboot
/// while preserving the safety ordering (cut rail BEFORE reboot, and honor the
/// active `CoolingProfile` Home PWM-30 cap).
pub trait Core1WatchdogActors {
    /// Set fan PWM duty percentage (already clamped by `CoolingProfile`).
    fn set_fan_duty_pct(&mut self, duty_pct: u8) -> Result<(), String>;
    /// Cut the hash-board power rail before any recovery reboot or backoff hold.
    fn cut_hash_rail(&mut self) -> Result<(), String>;
    /// Trigger platform recovery reboot (invoked ONLY after `cut_hash_rail`
    /// succeeds and after persistent backoff state is durably written).
    fn request_reboot(&mut self) -> Result<(), String>;
}

/// Clock-injected Core-1 silence & stuck-paused-chain recovery supervisor.
#[derive(Debug, Clone)]
pub struct Core1Watchdog {
    cfg: Core1WatchdogConfig,
    last_activity_us: u64,
    paused_since_us: Option<u64>,
    last_recovery_reboot_us: Option<u64>,
    recovery_reboots_triggered: u32,
}

impl Core1Watchdog {
    /// Create a watchdog seeded at `start_us` with optional persisted
    /// `last_recovery_reboot_us` restored from persistent state so the 1h
    /// flash-wear suppression window survives across reboots.
    pub fn new(
        cfg: Core1WatchdogConfig,
        start_us: u64,
        last_recovery_reboot_us: Option<u64>,
    ) -> Self {
        Self {
            cfg,
            last_activity_us: start_us,
            paused_since_us: None,
            last_recovery_reboot_us,
            recovery_reboots_triggered: 0,
        }
    }

    /// Create a watchdog seeded from an atomic `/data` persistence file so the
    /// 1h flash-wear suppression window survives across recovery reboots.
    pub fn from_persisted_state(
        cfg: Core1WatchdogConfig,
        start_us: u64,
        state_path: &Path,
    ) -> std::io::Result<Self> {
        let last_reboot = load_recovery_reboot_us(state_path)?;
        Ok(Self::new(cfg, start_us, last_reboot))
    }

    pub fn config(&self) -> Core1WatchdogConfig {
        self.cfg
    }

    pub fn last_recovery_reboot_us(&self) -> Option<u64> {
        self.last_recovery_reboot_us
    }

    pub fn recovery_reboots_triggered(&self) -> u32 {
        self.recovery_reboots_triggered
    }

    /// Record a valid Core-1 heartbeat or nonce frame, clearing silence debt.
    pub fn record_core1_activity(&mut self, now_us: u64) {
        self.last_activity_us = now_us;
    }

    /// Record that the chain entered a paused state while pool work is present.
    pub fn record_chain_paused(&mut self, now_us: u64) {
        if self.paused_since_us.is_none() {
            self.paused_since_us = Some(now_us);
        }
    }

    /// Record that the chain resumed active hashing.
    pub fn record_chain_active(&mut self) {
        self.paused_since_us = None;
    }

    /// Evaluate Core-1 silence and stuck-paused-chain duration at `now_us`.
    pub fn evaluate(&mut self, now_us: u64) -> Core1EscalationAction {
        let silence_secs = now_us.saturating_sub(self.last_activity_us) / 1_000_000;
        let paused_secs = self
            .paused_since_us
            .map_or(0, |t| now_us.saturating_sub(t) / 1_000_000);
        let stall_secs = silence_secs.max(paused_secs);

        if stall_secs < self.cfg.warn_secs {
            return Core1EscalationAction::Healthy;
        }

        let max_fan = self.cfg.cooling_profile.clamp_fan_pct(STANDARD_MAX_FAN_PCT);
        if stall_secs < self.cfg.fan_max_secs {
            return Core1EscalationAction::FanWarning {
                silent_secs: stall_secs,
                fan_duty_pct: max_fan,
            };
        }
        if stall_secs < self.cfg.reboot_secs {
            return Core1EscalationAction::FanMaxEscalation {
                silent_secs: stall_secs,
                fan_duty_pct: max_fan,
            };
        }

        // >= 300s (5m): check 1h flash-wear suppression backoff before rebooting.
        if let Some(last_reboot_us) = self.last_recovery_reboot_us {
            let since_reboot_secs = now_us.saturating_sub(last_reboot_us) / 1_000_000;
            if since_reboot_secs < self.cfg.reboot_backoff_secs {
                return Core1EscalationAction::RecoveryRebootSuppressed {
                    silent_secs: stall_secs,
                    remaining_backoff_secs: self.cfg.reboot_backoff_secs - since_reboot_secs,
                    fan_duty_pct: max_fan,
                    rail_cut_required: true,
                };
            }
        }

        self.last_recovery_reboot_us = Some(now_us);
        self.recovery_reboots_triggered += 1;
        Core1EscalationAction::RecoveryReboot {
            silent_secs: stall_secs,
            fan_duty_pct: max_fan,
            rail_cut_required: true,
        }
    }

    /// Evaluate watchdog state at `now_us` and drive the bound fan/cutoff/reboot
    /// actors in strict safety order:
    /// 1. Fan duty is always clamped through `self.cfg.cooling_profile` (Home
    ///    never exceeds 30% PWM).
    /// 2. On `RecoveryRebootSuppressed`, cuts hash rail FIRST, then sets clamped
    ///    fan duty, and never reboots.
    /// 3. On `RecoveryReboot`, cuts hash rail FIRST, sets clamped fan duty,
    ///    durably persists `last_recovery_reboot_us` when `state_path` is
    ///    provided (refusing to reboot if persistence fails), and only then
    ///    invokes `request_reboot()`.
    pub fn tick_and_act(
        &mut self,
        now_us: u64,
        actors: &mut dyn Core1WatchdogActors,
        state_path: Option<&Path>,
    ) -> Result<Core1EscalationAction, String> {
        let action = self.evaluate(now_us);
        match action {
            Core1EscalationAction::Healthy => Ok(action),
            Core1EscalationAction::FanWarning { fan_duty_pct, .. }
            | Core1EscalationAction::FanMaxEscalation { fan_duty_pct, .. } => {
                let clamped = self.cfg.cooling_profile.clamp_fan_pct(fan_duty_pct);
                actors.set_fan_duty_pct(clamped)?;
                Ok(action)
            }
            Core1EscalationAction::RecoveryRebootSuppressed { fan_duty_pct, .. } => {
                actors.cut_hash_rail()?;
                let clamped = self.cfg.cooling_profile.clamp_fan_pct(fan_duty_pct);
                actors.set_fan_duty_pct(clamped)?;
                Ok(action)
            }
            Core1EscalationAction::RecoveryReboot { fan_duty_pct, .. } => {
                actors.cut_hash_rail()?;
                let clamped = self.cfg.cooling_profile.clamp_fan_pct(fan_duty_pct);
                actors.set_fan_duty_pct(clamped)?;
                if let Some(path) = state_path {
                    persist_recovery_reboot_us(path, now_us)
                        .map_err(|e| format!("persist core1 watchdog state failed: {e}"))?;
                }
                actors.request_reboot()?;
                Ok(action)
            }
        }
    }
}

// ── Unit tests (host, MockBus + SimPacer — the clock-injected tier) ─────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::MockBus;

    /// A bus that answers 12 chip-ID reads (and optionally more replies).
    fn scripted_bus(ids: u32, extra_replies: &[u32]) -> MockBus {
        let mut bus = MockBus::new();
        for _ in 0..tna::NANO3S_CHIP_COUNT {
            bus.push_rx(&encode_reply_for_tests(0, &[ids]));
        }
        for &word in extra_replies {
            bus.push_rx(&encode_reply_for_tests(0, &[word]));
        }
        bus
    }

    #[test]
    fn seq_counter_wraps_at_ten_bits() {
        let mut eng = A3197sChainEngine::new(MockBus::new(), SimPacer::new());
        assert_eq!(eng.next_seq(), 0);
        for i in 1..=1023 {
            assert_eq!(eng.next_seq(), i as u16);
        }
        // The 1024th increment wraps to 0 (the 10-bit law).
        assert_eq!(eng.next_seq(), 0);
        assert_eq!(eng.next_seq(), 1);
    }

    #[test]
    fn r0_sends_the_pinned_chip_id_frames_and_matches_twelve() {
        let mut eng =
            A3197sChainEngine::new(scripted_bus(tna::CHIP_ID_EXPECTED, &[]), SimPacer::new());
        let receipt = eng.stage_r0_chip_id_read().expect("12/12 stock chain");
        assert!(receipt.all_match());
        assert_eq!(receipt.matched, 12);
        assert_eq!(eng.phase(), EnginePhase::Identified);
        assert_eq!(eng.baud(), tna::ENUMERATION_BAUD);
        // Byte-exactness: every request frame equals the tna_evidence builder
        // output for its sequence number (frame 0 is the pinned KAT itself).
        let (bus, _) = eng.into_parts();
        assert_eq!(bus.written.len(), 12);
        for (i, frame) in bus.written.iter().enumerate() {
            assert_eq!(
                frame,
                &tna::build_read_request(i as u16, tna::REG_CHIP_ID, 1).unwrap(),
                "chip-ID request {i}"
            );
        }
        assert_eq!(
            bus.written[0],
            vec![0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x00, 0x10, 0x09, 0x01, 0x9F],
            "the pinned chip-ID read-request KAT bytes"
        );
    }

    #[test]
    fn r0_fails_closed_on_a_wrong_chip_id() {
        let mut eng = A3197sChainEngine::new(scripted_bus(0xDEAD_BEEF, &[]), SimPacer::new());
        let err = eng.stage_r0_chip_id_read().expect_err("wrong ids");
        match &err {
            EngineError::ChipIdMismatch {
                chip,
                got,
                want,
                mismatches,
                receipt,
            } => {
                assert_eq!(*chip, 0);
                assert_eq!(*got, 0xDEAD_BEEF);
                assert_eq!(*want, tna::CHIP_ID_EXPECTED);
                assert_eq!(*mismatches, 12);
                assert_eq!(receipt.per_chip.len(), 12, "full chain state recorded");
            }
            other => panic!("expected ChipIdMismatch, got {other:?}"),
        }
        assert_eq!(eng.phase(), EnginePhase::Fresh, "rung failed, no advance");
    }

    #[test]
    fn r0_timeout_is_paced_by_the_injected_clock_not_wall_time() {
        let cfg = EngineConfig {
            reply_timeout_us: 20_000,
            poll_interval_us: 1_000,
            pll_status_poll_attempts: 2,
        };
        let wall_start = std::time::Instant::now();
        let mut eng = A3197sChainEngine::with_config(MockBus::new(), SimPacer::new(), cfg);
        let err = eng.stage_r0_chip_id_read().expect_err("dark chain");
        assert!(matches!(err, EngineError::ChipIdMismatch { .. }));
        let (_, pacer) = eng.into_parts();
        // 12 reads, each pacing exactly to its deadline (within one poll
        // interval of overshoot) — all simulated, zero real sleep.
        let waited = pacer.elapsed_us();
        assert!(
            waited >= 12 * 20_000 && waited <= 12 * 21_000,
            "simulated wait {waited} us out of the paced budget"
        );
        assert!(wall_start.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn reply_codec_round_trips_and_rejects_every_single_bit_flip() {
        let reply = encode_reply_for_tests(0x1FF, &[tna::CHIP_ID_EXPECTED]);
        let (words, seq) = decode_reply(&reply, 1).expect("decodes");
        assert_eq!(words, vec![tna::CHIP_ID_EXPECTED]);
        assert_eq!(seq, 0x1FF);
        for i in 5..reply.len() {
            let mut c = reply.clone();
            c[i] ^= 0x01;
            assert!(decode_reply(&c, 1).is_err(), "flip at {i} must be caught");
        }
        // Preamble-in-payload ambiguity guard: a payload word that contains
        // preamble bytes still decodes by declared length (no mid-frame scan).
        let tricky = encode_reply_for_tests(3, &[0x5A5A_5A5A]);
        assert_eq!(decode_reply(&tricky, 1).unwrap().0, vec![0x5A5A_5A5A]);
    }

    #[test]
    fn reply_codec_enforces_count_mode_and_the_frame_law() {
        // Declared count must equal the expected reply length.
        let two = encode_reply_for_tests(0, &[1, 2]);
        assert!(decode_reply(&two, 1).is_err(), "count mismatch");
        // 33 words exceed the 32-word frame law even before decode.
        let oversize = encode_reply_for_tests(0, &[0u32; 33]);
        assert!(decode_reply(&oversize, 33).is_err());
        assert!(
            decode_reply(&oversize, 32).is_err(),
            "length law: 33 words do not fit the 0xAA frame cap"
        );
        // A CRC-valid write-mode header is not a read reply.
        let mut notread = encode_reply_for_tests(0, &[1]);
        notread[6] = (tna::MODE_WRITE << 2) | (notread[6] & 0xF3);
        notread[9] = tna::crc8(&notread[5..9]);
        let err = decode_reply(&notread, 1).expect_err("write-mode reply");
        assert!(err.contains("not a read reply"), "{err}");
        // Trailing bytes violate the exact length law.
        let mut trailing = encode_reply_for_tests(0, &[1]);
        trailing.push(0x00);
        assert!(decode_reply(&trailing, 1).is_err());
    }

    #[test]
    fn r2_replays_the_forty_two_row_table_byte_exact() {
        let mut eng =
            A3197sChainEngine::new(scripted_bus(tna::CHIP_ID_EXPECTED, &[]), SimPacer::new());
        eng.stage_r0_chip_id_read().unwrap();
        let receipt = eng.stage_r2_static_init().expect("init pass");
        assert_eq!(receipt.frames_tx, tna::INIT_REGS_COUNT as u32);
        assert_eq!(receipt.failures, 0);
        assert_eq!(eng.phase(), EnginePhase::Initialized);
        let (bus, _) = eng.into_parts();
        // 12 chip-ID frames + 42 init frames; init rows use seq 12..53.
        assert_eq!(bus.written.len(), 12 + tna::INIT_REGS_COUNT);
        for (i, &(reg, value)) in tna::INIT_REGS.iter().enumerate() {
            let frame = &bus.written[12 + i];
            assert_eq!(
                frame,
                &tna::build_frame((12 + i) as u16, reg, tna::MODE_WRITE, &[value]).unwrap(),
                "init row {i} (reg 0x{reg:X})"
            );
            assert_eq!(value & 0xFFFF, 0, "payload rides bits [31:16]");
        }
    }

    #[test]
    fn ladder_order_is_enforced() {
        let mut eng = A3197sChainEngine::new(MockBus::new(), SimPacer::new());
        // R2 before R0:
        assert!(matches!(
            eng.stage_r2_static_init(),
            Err(EngineError::StageOrder { .. })
        ));
        // R4-baud before R2:
        assert!(matches!(
            eng.stage_r4_baud_switch(tna::MINING_BAUD),
            Err(EngineError::StageOrder { .. })
        ));
        // PLL before baud:
        assert!(matches!(
            eng.stage_r4_pll_slew(300.0, PllPayloadPlane::ShiftedHigh16),
            Err(EngineError::StageOrder { .. })
        ));
        // R0 re-run after success is refused too.
        let mut eng2 =
            A3197sChainEngine::new(scripted_bus(tna::CHIP_ID_EXPECTED, &[]), SimPacer::new());
        eng2.stage_r0_chip_id_read().unwrap();
        assert!(matches!(
            eng2.stage_r0_chip_id_read(),
            Err(EngineError::StageOrder { .. })
        ));
    }

    #[test]
    fn r3_replays_the_whole_transcribed_table_byte_exact_with_stock_pacing() {
        // Script the bus with the 12 chip-ID replies, then one reply per
        // mode-0 row (692 replies).
        let mut bus = MockBus::new();
        for _ in 0..tna::NANO3S_CHIP_COUNT {
            bus.push_rx(&encode_reply_for_tests(0, &[tna::CHIP_ID_EXPECTED]));
        }
        for row in crate::replay::TABLE
            .iter()
            .filter(|r| r.mode == tna::MODE_READ)
        {
            bus.push_rx(&encode_reply_for_tests(
                0,
                &vec![0x1234_5678; row.pn as usize],
            ));
        }
        let mut eng = A3197sChainEngine::new(bus, SimPacer::new());
        eng.stage_r0_chip_id_read().unwrap();
        eng.stage_r2_static_init().unwrap();
        let before = eng.peek_seq();
        let receipt = eng.stage_r3_phase_b_replay().expect("full stock replay");
        assert_eq!(eng.phase(), EnginePhase::Replayed);
        // The full accounting against the pinned characterization:
        assert_eq!(receipt.receipt.frames_tx, tna::REPLAY_FRAME_COUNT as u32);
        assert_eq!(receipt.mode0_reads, tna::REPLAY_MODE0_ROWS as u32);
        assert_eq!(receipt.mode1_writes, tna::REPLAY_MODE1_ROWS as u32);
        assert_eq!(receipt.receipt.replies_rx, tna::REPLAY_MODE0_ROWS as u32);
        assert_eq!(receipt.read_failures, 0);
        assert_eq!(receipt.broadcast_rows, 179);
        assert_eq!(
            receipt.per_chip_rows.iter().sum::<u32>(),
            tna::REPLAY_FRAME_COUNT as u32 - 179
        );
        assert_eq!(receipt.raw_delay_us, tna::REPLAY_TOTAL_DELAY_US);
        assert_eq!(receipt.paced_total_us, crate::replay::MSLEEP_PACED_TOTAL_US);
        assert_eq!(
            receipt.receipt.simulated_us, receipt.paced_total_us,
            "instant replies: the only paced time is the stock delay law"
        );
        // Wire bytes: every one of the 943 frames equals the tna_evidence
        // builder output for its table row and sequence number (the
        // codec-oracle rule). Seq starts at 54 (12 ID + 42 init).
        let (bus, _) = eng.into_parts();
        assert_eq!(bus.written.len(), 12 + 42 + tna::REPLAY_FRAME_COUNT);
        for (i, row) in crate::replay::TABLE.iter().enumerate() {
            let frame = &bus.written[12 + 42 + i];
            let expected = if row.mode == tna::MODE_READ {
                tna::build_read_request(before + i as u16, row.reg, row.pn).unwrap()
            } else {
                tna::build_frame(
                    before + i as u16,
                    row.reg,
                    tna::MODE_WRITE,
                    &row.payload[..row.pn as usize],
                )
                .unwrap()
            };
            assert_eq!(frame, &expected, "replay row {i} (reg 0x{:X})", row.reg);
        }
    }

    #[test]
    fn r3_aborts_on_the_sixth_consecutive_read_failure_and_never_advances() {
        // A chain that answers identity but goes dark for the replay: every
        // read times out on the sim clock; the 6th consecutive read failure
        // aborts (law: > 5 consecutive).
        let mut eng =
            A3197sChainEngine::new(scripted_bus(tna::CHIP_ID_EXPECTED, &[]), SimPacer::new());
        eng.stage_r0_chip_id_read().unwrap();
        eng.stage_r2_static_init().unwrap();
        // Which table index is the 6th mode-0 row? (Writes between reads do
        // not reset the consecutive counter — only a successful read does.)
        let sixth_read_index = crate::replay::TABLE
            .iter()
            .enumerate()
            .filter(|(_, r)| r.mode == tna::MODE_READ)
            .nth(tna::REPLAY_MAX_CONSECUTIVE_FAILURES)
            .map(|(i, _)| i)
            .expect("at least six read rows");
        let err = eng
            .stage_r3_phase_b_replay()
            .expect_err("dark chain aborts");
        match &err {
            EngineError::ReplayAborted {
                consecutive,
                max,
                frame_index,
                frames_tx,
                failures,
            } => {
                assert_eq!((*consecutive, *max), (6, 5));
                assert_eq!(*frame_index, sixth_read_index);
                assert_eq!(*frames_tx, sixth_read_index as u32 + 1);
                assert_eq!(*failures, 6);
            }
            other => panic!("expected ReplayAborted, got {other:?}"),
        }
        assert_eq!(eng.phase(), EnginePhase::Initialized, "no phase advance");
        assert!(err.to_string().contains("non-fatal"));
    }

    #[test]
    fn r3_requires_the_exact_ladder_position() {
        let mut eng =
            A3197sChainEngine::new(scripted_bus(tna::CHIP_ID_EXPECTED, &[]), SimPacer::new());
        assert!(matches!(
            eng.stage_r3_phase_b_replay(),
            Err(EngineError::StageOrder { .. })
        ));
        eng.stage_r0_chip_id_read().unwrap();
        eng.stage_r2_static_init().unwrap();
        eng.stage_r4_baud_switch(tna::MINING_BAUD).unwrap();
        // After the baud switch the 115200 replay is out of position.
        assert!(matches!(
            eng.stage_r3_phase_b_replay(),
            Err(EngineError::StageOrder { .. })
        ));
    }

    #[test]
    fn r5_dispatches_work_and_polls_the_nonce_fifo_in_the_pinned_wire_order() {
        let mut bus = happy_pll_chain();
        // One data poll (7 words: FIFO header + one 10-byte record + pad)
        // followed by one heartbeat poll (4 words).
        let header = [
            11u32.swap_bytes(),
            0x5Au32.swap_bytes(),
            3u32.swap_bytes(),
            0xDEAD_BEEF,
        ];
        let mut rec_bytes = Vec::new();
        rec_bytes.extend_from_slice(&0xCAFE_F00Du32.to_le_bytes());
        rec_bytes.extend_from_slice(&0x1111_2222u32.to_le_bytes());
        rec_bytes.push(0x23);
        rec_bytes.push(0x00);
        rec_bytes.push(0x00);
        rec_bytes.push(0x00); // 10-byte record + 2 pad bytes -> 3 words
        let mut data_words = header.to_vec();
        data_words.extend(
            rec_bytes
                .chunks(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap())),
        );
        assert_eq!(data_words.len(), 7);
        bus.push_rx(&encode_reply_for_tests(0, &data_words));
        bus.push_rx(&encode_reply_for_tests(0, &[0, 0, 0, 0]));

        let mut eng = A3197sChainEngine::new(bus, SimPacer::new());
        eng.stage_r0_chip_id_read().unwrap();
        eng.stage_r2_static_init().unwrap();
        // Out of position (before R4): typed refusal.
        assert!(matches!(
            eng.stage_r5_nonce_loop(&r5_dispatch(), sample_targets(), 1),
            Err(EngineError::StageOrder { .. })
        ));
        eng.stage_r4_baud_switch(tna::MINING_BAUD).unwrap();
        assert!(matches!(
            eng.stage_r5_nonce_loop(&r5_dispatch(), sample_targets(), 1),
            Err(EngineError::StageOrder { .. })
        ));
        eng.stage_r4_pll_slew(452.0, PllPayloadPlane::ShiftedHigh16)
            .unwrap();
        let before = eng.peek_seq();
        let targets = TargetWords {
            word_at_0x208: 0xFFFF_FFFF,
            word_at_0x20c: 0x0000_FFF0,
        };
        let receipt = eng
            .stage_r5_nonce_loop(&r5_dispatch(), targets, 2)
            .expect("dispatch + 2 polls");
        assert_eq!(eng.phase(), EnginePhase::Mining);
        assert_eq!(receipt.receipt.replies_rx, 2);
        assert_eq!(receipt.heartbeats, 1);
        assert_eq!(receipt.poll_failures, 0);
        assert_eq!(receipt.nonce_records.len(), 1);
        let r = &receipt.nonce_records[0];
        assert_eq!(r.nonce, 0xCAFE_F00D);
        assert_eq!(r.nonce_extra, 11, "bswap32(FIFO word 0) = mujina nonce2");
        assert_eq!(r.vmask_raw, 0x1111_2222);
        assert_eq!(r.chip_id, 0x0B, "the polled chip (dispatch asic_id)");
        assert_eq!(r.engine_id, 0x3);
        assert_eq!(r.job_id, 0x5A);
        assert_eq!(r.ntime_raw, 0x23);
        assert!(r.is_valid());

        // Wire order + byte-exactness (seq continues after the 7 PLL frames):
        // targets (0x208 THEN 0x20C), arm twice, 23-word work frame, polls.
        let (bus, _) = eng.into_parts();
        let tail = &bus.written[(12 + 42 + 1 + 7)..];
        assert_eq!(tail.len(), 2 + 2 + 1 + 2);
        let s = before;
        assert_eq!(
            tail[0],
            tna::build_frame(s, tna::REG_TARGET_HI, tna::MODE_WRITE, &[0xFFFF_FFFF]).unwrap()
        );
        assert_eq!(
            tail[1],
            tna::build_frame(s + 1, tna::REG_TARGET_LO, tna::MODE_WRITE, &[0x0000_FFF0]).unwrap()
        );
        assert_eq!(
            tail[2],
            tna::build_frame(s + 2, tna::REG_NONCE_ARM, tna::MODE_WRITE, &[0x8000_0000]).unwrap()
        );
        assert_eq!(
            tail[3],
            tna::build_frame(s + 3, tna::REG_NONCE_ARM, tna::MODE_WRITE, &[0x8000_0000]).unwrap(),
            "the double-arm law (stock capture rows 941/942)"
        );
        assert_eq!(receipt.work_words.len(), tna::WORK_FRAME_WORDS);
        assert_eq!(
            tail[4],
            tna::build_frame(s + 4, tna::REG_WORK, tna::MODE_WRITE, &receipt.work_words).unwrap()
        );
        assert_eq!(tail[4].len(), 10 + 23 * 5);
        assert_eq!(
            tail[5],
            tna::build_read_request(s + 5, work_frame::REG_NONCE_BUF, 24).unwrap()
        );
        assert_eq!(
            tail[6],
            tna::build_read_request(s + 6, work_frame::REG_NONCE_BUF, 24).unwrap(),
            "a FRESH request per poll (the seq advances)"
        );
    }

    #[test]
    fn r5_counts_soft_poll_failures_and_survives_a_dark_fifo() {
        let mut eng = A3197sChainEngine::new(happy_pll_chain(), SimPacer::new());
        eng.stage_r0_chip_id_read().unwrap();
        eng.stage_r2_static_init().unwrap();
        eng.stage_r4_baud_switch(tna::MINING_BAUD).unwrap();
        eng.stage_r4_pll_slew(452.0, PllPayloadPlane::ShiftedHigh16)
            .unwrap();
        // No nonce replies queued: every poll times out softly; the loop is
        // bounded and the rung still completes (the bench keep-up measurement
        // wants the timing data, not an abort).
        let receipt = eng
            .stage_r5_nonce_loop(&r5_dispatch(), sample_targets(), 3)
            .expect("bounded loop completes");
        assert_eq!(receipt.poll_failures, 3);
        assert_eq!(receipt.receipt.replies_rx, 0);
        assert!(receipt.nonce_records.is_empty());
        assert_eq!(eng.phase(), EnginePhase::Mining);
    }

    fn happy_pll_chain() -> MockBus {
        scripted_bus(tna::CHIP_ID_EXPECTED, &[0x1])
    }

    fn sample_targets() -> TargetWords {
        TargetWords {
            word_at_0x208: 0xFFFF_FFFF,
            word_at_0x20c: 0x0000_FFF0,
        }
    }

    fn r5_dispatch() -> work_frame::WorkDispatch<'static> {
        static HEADER: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        let hdr = HEADER.get_or_init(|| {
            let mut h = vec![0u8; 80];
            for w in 1..20 {
                h[4 * w..4 * w + 4].copy_from_slice(&(0xA000_0000u32 + w as u32).to_le_bytes());
            }
            h
        });
        work_frame::WorkDispatch {
            header: hdr,
            nonce2: 11,
            job_id: 0x5A,
            miner_id: 0,
            asic_id: 0x0B,
            note3: work_frame::WORK_NOTE3_MUJINA,
        }
    }

    #[test]
    fn chiplast_primitive_emits_the_pinned_form() {
        let mut eng = A3197sChainEngine::new(MockBus::new(), SimPacer::new());
        let frame = eng.send_chiplast(true).expect("form-pinned primitive");
        assert_eq!(frame, tna::build_chiplast_frame(0, true));
        // The form's own header CRC law (self-consistent, preamble + CRC-8).
        assert_eq!(frame[9], tna::crc8(&frame[5..9]));
        assert_eq!(frame[7], 0x80, "chip-last bit rides b2[7]");
    }

    /// 100.5 MHz is exactly representable under the model multiple ways; the
    /// crate search's deterministic tie-break (smaller (refdiv, postdiv_exp)
    /// first) picks the (1, 67, 3) twin — NOT the stock table's (1, 134, 4)
    /// row. Both encode exactly 100.5 MHz; WHICH twin stock's 450-row table
    /// selects is a table-selection law this lane does not guess (bench item).
    const PLL_100_5_MODEL_WORD: u32 = 0x9006_2183; // (refdiv=1, fbdiv=67, postdiv=3)

    #[test]
    fn pll_stage_at_100_5_mhz_is_exact_and_cross_checks_the_cpm_anchor() {
        let mut eng =
            A3197sChainEngine::new(scripted_bus(tna::CHIP_ID_EXPECTED, &[1]), SimPacer::new());
        eng.stage_r0_chip_id_read().unwrap();
        eng.stage_r2_static_init().unwrap();
        let baud = eng.stage_r4_baud_switch(tna::MINING_BAUD).expect("baud");
        assert_eq!(baud.chip_divisor, 128, "3 Mbaud divisor law");
        assert!(baud.frame_before_host_switch);
        assert_eq!(eng.baud(), tna::MINING_BAUD);
        let receipt = eng
            .stage_r4_pll_slew(100.5, PllPayloadPlane::ShiftedHigh16)
            .expect("100.5 MHz is the CPM table's first row");
        // The model lands the target EXACTLY and stays anchor-shaped (template
        // bits + legal divider fields)...
        assert_eq!(receipt.cpm_word, PLL_100_5_MODEL_WORD);
        assert_eq!(
            receipt.cpm_word & tna::CPM_TEMPLATE_BITS,
            tna::CPM_TEMPLATE_BITS
        );
        assert!((receipt.achieved_mhz - 100.5).abs() < 1e-9);
        // ...and the pinned stock anchor word decodes to the SAME exact
        // frequency under the identical model (the H-B-PLL cross-validation
        // tna_evidence ran over all 450 rows).
        let anchor = crate::pll::CpmFields::from_word(0x9008_4303).expect("anchor fields");
        assert_eq!(
            (anchor.refdiv, anchor.fbdiv, anchor.postdiv_exp),
            (1, 134, 4)
        );
        assert!((anchor.fout_mhz(PllModel::hypothesis()) - 100.5).abs() < 1e-9);
        // The wire word rides the [31:16] payload plane under the desk default.
        assert_eq!(receipt.wire_word, PLL_100_5_MODEL_WORD.wrapping_shl(16));
        assert_eq!(
            receipt.status_words_raw,
            vec![1],
            "raw status recorded, not interpreted"
        );
        assert_eq!(eng.phase(), EnginePhase::PllProgrammed);

        // Wire order + byte-exactness: after 12 ID reads + 42 init rows + 1
        // baud frame (seq 0..54), the PLL rung emits seq 55..61:
        // 4 domain writes, commit, status read, clear.
        let (bus, _) = eng.into_parts();
        let tail = &bus.written[12 + 42 + 1..];
        assert_eq!(tail.len(), 4 + 1 + 1 + 1);
        let expected_wire = PLL_100_5_MODEL_WORD.wrapping_shl(16);
        for (i, &reg) in tna::REG_PLL_DOMAINS.iter().enumerate() {
            assert_eq!(
                tail[i],
                tna::build_frame((55 + i) as u16, reg, tna::MODE_WRITE, &[expected_wire]).unwrap(),
                "domain 0x{reg:X} write (seq {})",
                55 + i
            );
        }
        assert_eq!(
            tail[4],
            tna::build_frame(59, tna::REG_PLL_COMMIT, tna::MODE_WRITE, &[0x0001_0000]).unwrap(),
            "commit (row-37 law)"
        );
        assert_eq!(
            tail[5],
            tna::build_read_request(60, tna::REG_PLL_STATUS, 1).unwrap(),
            "status poll read"
        );
        assert_eq!(
            tail[6],
            tna::build_frame(61, tna::REG_PLL_COMMIT, tna::MODE_WRITE, &[0x0000_0000]).unwrap(),
            "clear (row-39 law)"
        );
    }

    #[test]
    fn pll_raw_word_plane_is_available_for_bench_adjudication() {
        let mut eng =
            A3197sChainEngine::new(scripted_bus(tna::CHIP_ID_EXPECTED, &[7]), SimPacer::new());
        eng.stage_r0_chip_id_read().unwrap();
        eng.stage_r2_static_init().unwrap();
        eng.stage_r4_baud_switch(tna::MINING_BAUD).unwrap();
        let receipt = eng
            .stage_r4_pll_slew(100.5, PllPayloadPlane::RawWord)
            .unwrap();
        assert_eq!(
            receipt.wire_word, PLL_100_5_MODEL_WORD,
            "raw plane carries the full word"
        );
    }

    #[test]
    fn pll_stage_refuses_unreachable_targets_and_silent_status() {
        let mut eng =
            A3197sChainEngine::new(scripted_bus(tna::CHIP_ID_EXPECTED, &[]), SimPacer::new());
        eng.stage_r0_chip_id_read().unwrap();
        eng.stage_r2_static_init().unwrap();
        eng.stage_r4_baud_switch(tna::MINING_BAUD).unwrap();
        // Unreachable target fails closed BEFORE any write.
        let before = eng.peek_seq();
        let err = eng
            .stage_r4_pll_slew(1.0e9, PllPayloadPlane::ShiftedHigh16)
            .expect_err("unreachable");
        assert!(matches!(err, EngineError::PllTargetUnreachable { .. }));
        assert_eq!(eng.peek_seq(), before, "no frames consumed");
        // Silent status register aborts the rung (no status replies queued).
        let err = eng
            .stage_r4_pll_slew(300.0, PllPayloadPlane::ShiftedHigh16)
            .expect_err("no status replies queued");
        assert!(matches!(err, EngineError::PllStatusSilent { attempts: 5 }));
    }

    #[test]
    fn every_engine_frame_is_lawful_under_the_tna_grammar() {
        // Full R0 -> R2 -> R4 sim run: every emitted frame carries the pinned
        // preamble, a CRC-8-valid header, and the exact declared length.
        let mut eng =
            A3197sChainEngine::new(scripted_bus(tna::CHIP_ID_EXPECTED, &[0]), SimPacer::new());
        eng.stage_r0_chip_id_read().unwrap();
        eng.stage_r2_static_init().unwrap();
        eng.stage_r4_baud_switch(tna::MINING_BAUD).unwrap();
        eng.stage_r4_pll_slew(452.0, PllPayloadPlane::ShiftedHigh16)
            .unwrap();
        let (bus, _) = eng.into_parts();
        assert!(!bus.written.is_empty());
        for (i, frame) in bus.written.iter().enumerate() {
            assert!(frame.len() >= 10, "frame {i} too short");
            assert_eq!(frame[..5], tna::PREAMBLE_BYTES[..], "frame {i} preamble");
            let header = [frame[5], frame[6], frame[7], frame[8]];
            assert_eq!(tna::crc8(&header), frame[9], "frame {i} header CRC");
            let declared = header[3] as usize;
            let mode = (header[1] >> 2) & 0x3;
            // Length law: read REQUESTS declare the reply length in b3 and
            // carry no payload (10 bytes); write frames carry 4+CRC per word.
            // (The baud/chiplast frames declare 0 and are 10 bytes too.)
            let lawful_len =
                frame.len() == 10 + declared * 5 || (mode == tna::MODE_READ && frame.len() == 10);
            assert!(
                lawful_len,
                "frame {i} length {} vs declared {declared}",
                frame.len()
            );
            for w in 0..declared {
                // Only write frames carry words on the wire.
                if frame.len() == 10 {
                    break;
                }
                let off = 10 + w * 5;
                let wb = [frame[off], frame[off + 1], frame[off + 2], frame[off + 3]];
                assert_eq!(tna::crc8(&wb), frame[off + 4], "frame {i} word {w} CRC");
            }
        }
    }

    #[test]
    fn stage_r4_apply_vf_plan_enforces_voltage_first_up_and_freq_first_down() {
        let bus = scripted_bus(tna::CHIP_ID_EXPECTED, &[1, 1]);
        let mut eng = A3197sChainEngine::new(bus, SimPacer::new());
        eng.stage_r0_chip_id_read().unwrap();
        eng.stage_r2_static_init().unwrap();
        eng.stage_r4_baud_switch(tna::MINING_BAUD).unwrap();

        let up_plan = crate::tuning::plan_vf_transition(3500, 3660, 340.0, 452.0).unwrap();
        let mut events = Vec::new();
        let up_receipt = eng
            .stage_r4_apply_vf_plan(&up_plan, PllPayloadPlane::ShiftedHigh16, |mv| {
                events.push(mv);
                Ok(())
            })
            .expect("voltage-first ramp up");
        assert!(up_receipt.voltage_first);
        assert_eq!(up_receipt.applied_voltage_mv, Some(3660));
        assert_eq!(up_receipt.executed_order, vec!["voltage", "frequency"]);
        assert_eq!(events, vec![3660]);
        assert!(up_receipt.pll_receipt.is_some());

        let down_plan = crate::tuning::plan_vf_transition(3660, 3500, 452.0, 340.0).unwrap();
        let down_receipt = eng
            .stage_r4_apply_vf_plan(&down_plan, PllPayloadPlane::ShiftedHigh16, |mv| {
                events.push(mv);
                Ok(())
            })
            .expect("frequency-first ramp down");
        assert!(!down_receipt.voltage_first);
        assert_eq!(down_receipt.applied_voltage_mv, Some(3500));
        assert_eq!(down_receipt.executed_order, vec!["frequency", "voltage"]);
        assert_eq!(events, vec![3660, 3500]);
    }

    #[test]
    fn core1_watchdog_escalates_60s_180s_300s_with_1h_flash_wear_backoff() {
        let cfg = Core1WatchdogConfig {
            cooling_profile: CoolingProfile::Unrestricted,
            ..Core1WatchdogConfig::default()
        };
        let mut wd = Core1Watchdog::new(cfg, 0, None);
        assert_eq!(wd.evaluate(59_000_000), Core1EscalationAction::Healthy);
        assert_eq!(
            wd.evaluate(60_000_000),
            Core1EscalationAction::FanWarning {
                silent_secs: 60,
                fan_duty_pct: 100
            }
        );
        assert_eq!(
            wd.evaluate(180_000_000),
            Core1EscalationAction::FanMaxEscalation {
                silent_secs: 180,
                fan_duty_pct: 100
            }
        );
        assert_eq!(
            wd.evaluate(300_000_000),
            Core1EscalationAction::RecoveryReboot {
                silent_secs: 300,
                fan_duty_pct: 100,
                rail_cut_required: true
            }
        );
        assert_eq!(wd.recovery_reboots_triggered(), 1);

        // Second stall 600s later is inside the 1h (3600s) flash-wear backoff window -> suppressed!
        wd.record_core1_activity(600_000_000);
        assert_eq!(
            wd.evaluate(900_000_000),
            Core1EscalationAction::RecoveryRebootSuppressed {
                silent_secs: 300,
                remaining_backoff_secs: 3000,
                fan_duty_pct: 100,
                rail_cut_required: true
            }
        );
        assert_eq!(wd.recovery_reboots_triggered(), 1);

        // Once 3600s have elapsed since last reboot (300 + 3600 = 3900s), reboot is permitted again.
        wd.record_core1_activity(3_600_000_000);
        assert_eq!(
            wd.evaluate(3_900_000_000),
            Core1EscalationAction::RecoveryReboot {
                silent_secs: 300,
                fan_duty_pct: 100,
                rail_cut_required: true
            }
        );
        assert_eq!(wd.recovery_reboots_triggered(), 2);
    }

    #[test]
    fn core1_watchdog_home_profile_never_exceeds_pwm_30_even_on_stall_or_reboot() {
        let mut wd = Core1Watchdog::new(Core1WatchdogConfig::default(), 0, None);
        assert_eq!(
            wd.evaluate(60_000_000),
            Core1EscalationAction::FanWarning {
                silent_secs: 60,
                fan_duty_pct: HOME_MODE_MAX_FAN_PCT
            }
        );
        assert_eq!(
            wd.evaluate(180_000_000),
            Core1EscalationAction::FanMaxEscalation {
                silent_secs: 180,
                fan_duty_pct: HOME_MODE_MAX_FAN_PCT
            }
        );
        assert_eq!(
            wd.evaluate(300_000_000),
            Core1EscalationAction::RecoveryReboot {
                silent_secs: 300,
                fan_duty_pct: HOME_MODE_MAX_FAN_PCT,
                rail_cut_required: true
            }
        );
        // Stuck paused-chain also escalates while keeping Home PWM <= 30%.
        wd.record_core1_activity(1_000_000_000);
        wd.record_chain_paused(1_000_000_000);
        wd.record_core1_activity(1_250_000_000); // heartbeats alive, but chain still stuck paused
        assert!(matches!(
            wd.evaluate(1_300_000_000),
            Core1EscalationAction::RecoveryRebootSuppressed {
                fan_duty_pct: HOME_MODE_MAX_FAN_PCT,
                rail_cut_required: true,
                ..
            }
        ));
    }

    #[test]
    fn stage_r1_pvt_telemetry_decodes_temp_and_optional_voltage() {
        let mut bus = MockBus::new();
        for _ in 0..tna::NANO3S_CHIP_COUNT {
            bus.push_rx(&encode_reply_for_tests(0, &[tna::CHIP_ID_EXPECTED]));
        }
        // 12 temp replies: chip 0..11 return raw 1823 -> 137°C; chip 11 returns 0 (out-of-window reject).
        for chip in 0..tna::NANO3S_CHIP_COUNT {
            let raw = if chip == 11 { 0u32 } else { 1823u32 };
            bus.push_rx(&encode_reply_for_tests(0, &[raw]));
        }
        // 12 optional volt replies: raw 6 -> decoded 7.
        for _ in 0..tna::NANO3S_CHIP_COUNT {
            bus.push_rx(&encode_reply_for_tests(0, &[6u32]));
        }

        let mut eng = A3197sChainEngine::new(bus, SimPacer::new());
        // Stage order enforced: cannot run R1 before R0.
        assert!(matches!(
            eng.stage_r1_pvt_telemetry(),
            Err(EngineError::StageOrder { .. })
        ));
        eng.stage_r0_chip_id_read().unwrap();
        let r1 = eng
            .stage_r1_pvt_telemetry_with_voltage(Some((0x16380, 0x16382)))
            .expect("R1 PVT telemetry");
        assert_eq!(r1.per_chip.len(), tna::NANO3S_CHIP_COUNT);
        assert_eq!(r1.valid_temps, 11);
        assert_eq!(r1.valid_volts, 12);
        assert_eq!(r1.per_chip[0].temp_c, Some(137));
        assert_eq!(r1.per_chip[11].temp_c, None);
        assert_eq!(r1.per_chip[0].volt_code, Some(7));
        assert_eq!(eng.phase(), EnginePhase::Identified);
    }

    #[test]
    fn stage_r4_pll_slew_chip_targets_single_chip_and_validates_bounds() {
        let bus = scripted_bus(tna::CHIP_ID_EXPECTED, &[1, 1]);
        let mut eng = A3197sChainEngine::new(bus, SimPacer::new());
        eng.stage_r0_chip_id_read().unwrap();
        eng.stage_r2_static_init().unwrap();
        eng.stage_r4_baud_switch(tna::MINING_BAUD).unwrap();

        assert!(matches!(
            eng.stage_r4_pll_slew_chip(12, 340.0, PllPayloadPlane::ShiftedHigh16),
            Err(EngineError::InvalidChipIndex {
                chip: 12,
                count: 12
            })
        ));

        let r = eng
            .stage_r4_pll_slew_chip(3, 340.0, PllPayloadPlane::ShiftedHigh16)
            .expect("per-chip PLL slew");
        assert_eq!(r.target_chip, Some(3));
        // 2 chiplast frames + 4 domains + commit + status + clear = 9 frames.
        assert_eq!(r.receipt.frames_tx, 9);

        let plan = crate::tuning::plan_vf_transition(3600, 3600, 340.0, 350.0).unwrap();
        let vf = eng
            .stage_r4_apply_vf_plan_for_chip(Some(3), &plan, PllPayloadPlane::ShiftedHigh16, |_| {
                Ok(())
            })
            .expect("per-chip V/F apply");
        assert_eq!(vf.target_chip, Some(3));
        assert_eq!(vf.pll_receipt.as_ref().and_then(|p| p.target_chip), Some(3));
    }

    #[test]
    fn core1_watchdog_persists_state_atomically_and_drives_actors_safely() {
        #[derive(Default)]
        struct RecordingActors {
            events: Vec<String>,
        }
        impl Core1WatchdogActors for RecordingActors {
            fn set_fan_duty_pct(&mut self, duty_pct: u8) -> Result<(), String> {
                self.events.push(format!("fan:{duty_pct}"));
                Ok(())
            }
            fn cut_hash_rail(&mut self) -> Result<(), String> {
                self.events.push("cut".to_string());
                Ok(())
            }
            fn request_reboot(&mut self) -> Result<(), String> {
                self.events.push("reboot".to_string());
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "dcent-a3197s-wd-state-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let state_path = dir.join("core1-watchdog.state");

        // Fresh boot: no state file yet.
        let mut wd = Core1Watchdog::from_persisted_state(
            Core1WatchdogConfig::default(),
            0,
            &state_path,
        )
        .expect("fresh load");
        assert_eq!(wd.last_recovery_reboot_us(), None);

        // Stall reaches 300s: cuts rail FIRST, honors Home PWM-30 cap, persists timestamp, then reboots.
        let mut actors = RecordingActors::default();
        let action = wd
            .tick_and_act(300_000_000, &mut actors, Some(&state_path))
            .expect("tick_and_act");
        assert!(matches!(
            action,
            Core1EscalationAction::RecoveryReboot {
                fan_duty_pct: HOME_MODE_MAX_FAN_PCT,
                ..
            }
        ));
        assert_eq!(actors.events, vec!["cut", "fan:30", "reboot"]);

        // Simulate post-reboot process reload: persisted timestamp suppresses another reboot inside 1h.
        let mut reloaded = Core1Watchdog::from_persisted_state(
            Core1WatchdogConfig::default(),
            600_000_000,
            &state_path,
        )
        .expect("reloaded state");
        assert_eq!(reloaded.last_recovery_reboot_us(), Some(300_000_000));
        let mut actors2 = RecordingActors::default();
        let action2 = reloaded
            .tick_and_act(900_000_000, &mut actors2, Some(&state_path))
            .expect("suppressed tick");
        assert!(matches!(
            action2,
            Core1EscalationAction::RecoveryRebootSuppressed {
                fan_duty_pct: HOME_MODE_MAX_FAN_PCT,
                ..
            }
        ));
        assert_eq!(actors2.events, vec!["cut", "fan:30"]);

        let _ = fs::remove_dir_all(&dir);
    }
}
