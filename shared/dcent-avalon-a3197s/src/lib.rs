// SPDX-License-Identifier: GPL-3.0-or-later
// D-Central Technologies — dcent-avalon-a3197s
//
// Clean-room NATIVE driver skeleton for the Canaan A3197S ASIC (Avalon Nano 3S
// HOME + Avalon Q INDUSTRIAL), spec-shaped per PLAN-B §4. This is the crate that
// lets DCENT ship — it replaces the BUSL-encumbered Canaan RT-core mining app
// and drives the A3197S bus directly. It sits BESIDE `dcent-avalon-proto` and
// implements `dcentaxe_asic::AsicDriver`, so the existing
// `dcentaxe_mining::MiningDispatcher` (Stratum -> work -> nonce -> share) drives
// it UNCHANGED — the same seam the Phase-1 shim uses today.
//
// # The honesty contract (why this crate looks the way it does)
//
// The TNA A3197S RE report hands us the entire protocol SHAPE but deliberately
// WITHHOLDS every implementable byte (CRC-8 poly blanked, register addresses
// absent, the two decisive byte-orders withheld). Several other facts are
// single-source and unverified, some SAFETY-critical. So this is a *capture*
// problem, not a discovery one.
//
// Every withheld / single-source value is a loud `BenchConfirm` placeholder
// (`bench_confirm`). Any production path that uses one fails CLOSED with a
// `BenchPending` carrying the risk id (e.g. B1), severity, and the exact bench
// procedure. `A3197sParams::production()` is the single resolution point; it
// currently fails on the first unset value (B4), so a production `A3197sDriver`
// cannot even be constructed. No guessed baud / voltage / PLL / byte-order is
// ever baked in. When a value is captured on the bench AND proven by pool-
// accepted shares, flip its constant to `BenchConfirm::confirmed(...)`.
//
// The frame codec, byte-order transforms, CRC-8 routine, Merkle fold, target
// math, and nonce-batch walk are all pure and host-testable — because their
// CORRECTNESS is a property that holds for any self-consistent params. Tests /
// capture replay inject clearly-synthetic params (`A3197sParams::synthetic()`,
// `FrameCodec::synthetic(...)`) to exercise the machinery; real captured params
// drop into the identical seam.
//
// # Modules (PLAN-B §4 RE-fact -> component map)
//
//   * `bench_confirm` — the `BenchConfirm<T>` fail-closed primitive + the 17-row
//                       PLAN-B §5 BENCH-CONFIRM table (B1..B17) as metadata.
//   * `frame`         — 5-byte preamble, CRC-8 (per header + per 32-bit word),
//                       fixed header, `FrameCodec` encode/decode.
//   * `regs`          — the 8 register classes, the withheld addr map (B4),
//                       indirect addr+data, report-target math, core-voltage (B7),
//                       + the `named` aliases on the tna-evidence pinned
//                       addresses (citations, no behavior).
//   * `work`          — the chip-specific work frame: header byte-order (B2),
//                       chip-identity byte-order -> engine slicing (B1), partition
//                       mask (B6), per-chip Merkle.
//   * `nonce`         — batched nonce decode + rolled version/ntime reconstruction.
//   * `bringup`       — enumerate / baud negotiate / efuse cal / PLL lock.
//   * `bus`           — the half-duplex UART trait + baud plan (B10) + a MockBus
//                       (+ the Linux `TermiosBus` re-export).
//   * `platform`      — HAL/IPC/part# (B11-B13,B17) + Avalon Q deltas (B14-B16).
//   * `params`        — `A3197sParams`, the single production/synthetic resolver.
//   * `driver`        — `A3197sDriver: AsicDriver`.
//   * `tna_evidence`  — the A3197S register/init map + wire protocol recovered
//                       from the held TNA-OS v0.4.7 competitor binary
//                       (campaign 2026-11-03, finding T-11). DESK evidence
//                       tier: provenance-addressed facts for the driver lane;
//                       flips NO BenchConfirm gate.
//   * `engine`        — the uart3 serial engine (first code lane, plan
//                       NANO3S-UART3-BRINGUP §2): BM13xx-shaped chain engine
//                       over any `HalfDuplexBus` with an injected clock
//                       (`Pacer`), the R0/R2/R3/R4/R5 ladder stages driven by
//                       `tna_evidence` + `replay` + `work_frame`, and the
//                       research-preview admission posture (identity-only,
//                       `validate_for_mining` fails closed, sealed
//                       `BenchChainAuthority`).
//   * `replay`        — the 943-frame stock PHASE-B replay TRANSCRIPTION
//                       (lane A3197S-R35, plan PR-3): the generated, blob-sha-
//                       verified table (`replay::table`, from
//                       `tools/replay_gen.py`) + the characterization
//                       invariants + the stock pacing law (delays >= 1000 us
//                       become msleeps; 8_467_176 us paced total).
//   * `work_frame`    — the R5 data laws (lane A3197S-R35, plan PR-4): the
//                       23-word work-frame layout at reg 0x20 (mujina law,
//                       cross-checked against the stock-captured row 940) and
//                       the 0xA0 nonce-FIFO record decode (TNA DWARF record
//                       + mujina companions; heartbeat/bad-length/count laws
//                       identical in both sources).
//   * `serial_linux`  — `TermiosBus`, the Linux-native /dev/ttyS3 transport
//                       (cfg `target_os = "linux"`): exclusive open, raw 8N1,
//                       B* + BOTHER re-speeding, half-duplex drain, poll(2)
//                       reads. Opening requires `BenchChainAuthority`.
//   * `tuning`        — tuning PERSISTENCE (adopt-candidate 1,
//                       MUJINA-ADVERSARIAL-R2 R2-01/§5.2): the typed
//                       equivalent of the fork's `/data/userconfig/tuning.conf`
//                       capability — per-mode temp-target throttle
//                       (competitor reference defaults 80/85/90 °C,
//                       public-claim tier), outlet-temp→duty fan curve with
//                       chip-temp escalation, optional fan-PID block (never
//                       guessed), autotune flag — with fail-closed
//                       encode/decode round-trip over OUR OWN DCA3TUN block
//                       format (their on-disk format is NOT held bytes).
//   * `updater`       — the SYMBOL-VALIDATING updater (adopt-candidate 2,
//                       MUJINA-ADVERSARIAL-R2 R2-06): a typed
//                       validate-then-apply transaction for RT-app ELFs
//                       (bounded size, ELF magic/class/ endian/machine law,
//                       required-symbol contract, refuse-on-unknown) and for
//                       K230 kdimgs (the held flasher parser's exact
//                       magic/CRC32/version/partition/SHA-256 law); `apply`
//                       accepts only validated tokens, never raw bytes.
//
// # License / clean-room
//
// GPL-3.0. NEVER copies or links Canaan's BUSL-1.1 `Avalon_mm`; the native
// driver is reverse-engineered from CAPTURES, not from BUSL source
//.
//
// Support D-Central's open-source mining work: https://d-central.tech/fund/

pub mod bench_confirm;
pub mod bringup;
pub mod bus;
pub mod driver;
pub mod engine;
pub mod error;
pub mod frame;
pub mod nonce;
pub mod params;
pub mod platform;
pub mod pll;
pub mod regs;
pub mod replay;
#[cfg(target_os = "linux")]
pub mod serial_linux;
pub mod tna_evidence;
pub mod tuning;
pub mod updater;
pub mod work;
pub mod work_frame;

pub use bench_confirm::{BenchConfirm, BenchMeta, BenchPending, Severity, REGISTRY};
pub use driver::{A3197sDriver, DriverWireMode};
pub use engine::{
    load_recovery_reboot_us, persist_recovery_reboot_us, ChipPvtReading, CoolingProfile,
    Core1EscalationAction, Core1Watchdog, Core1WatchdogActors, Core1WatchdogConfig,
    PvtTelemetryReceipt, VfApplyReceipt, CORE1_WATCHDOG_STATE_DEFAULT_PATH,
};
pub use error::A3197sError;
pub use params::A3197sParams;
pub use tuning::{
    ChainTelemetry, ChipTuner, ChipTunerConfig, SearchMemory, TrialRejectReason, TrialVerdict,
    TunerAction, VfStep, VfTransitionPlan,
};
pub use updater::{
    run_locked_rt_app_upload, AtomicFileStagingSink, Ed25519SignatureEnvelope,
    FailClosedSignatureVerifier, OtaLockError, OtaUploadError, OtaUploadGuard, OtaUploadLock,
    OtaUploadReceipt, SignatureVerifier, StreamingFileRtAppValidator, StreamingRtAppValidator,
    UbifsReclaimReceipt, ValidatedStagedRtApp,
};

/// The number of PLAN-B §5 BENCH-CONFIRM table rows (B1..B17).
pub const BENCH_CONFIRM_TABLE_ROWS: usize = REGISTRY.len();

/// Donation / funding page for D-Central's open-source mining tools.
pub const FUND_URL: &str = "https://d-central.tech/fund/";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bench_confirm_table_has_17_rows() {
        assert_eq!(BENCH_CONFIRM_TABLE_ROWS, 17);
    }

    #[test]
    fn a_production_driver_cannot_be_built_on_unverified_values() {
        // The whole point: no guessed chip-facing value can slip into a shippable
        // driver. Every one is a loud fail-closed gate today.
        assert!(A3197sParams::production().is_err());
    }
}
