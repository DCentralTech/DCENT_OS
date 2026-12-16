//! LOKI-L4 (2026-11-05) — cut/watchdog custody for fixed-rail (variant)
//! units: the typed manifest of every smart-PSU cut path and its
//! variant-unit counterpart, plus the PWR_CONTROL cut-custody receipt.
//!
//! Charter:
//! §5 "Wave L4 — bring-up ladder A/B + cut/watchdog custody (safety
//! interlocks)", watchdog/cut-custody bullet:
//! "enumerate every smart-PSU cut path (heartbeat thread, watchdog-disable
//! in teardown) and give each a variant-unit counterpart: kernel watchdog
//! retention, PWR_CONTROL `force_safe_off_verified` on (a) critical thermal,
//! (b) daemon shutdown, (c) chain-death RX cut — with the fans-100%-on-crash
//! override (init script) verified for variant units."
//!
//! # Why a manifest
//!
//! On a stock smart-APW12 unit the rail is cut through the PSU object
//! (PMBus opcodes, heartbeat thread, teardown watchdog-disable). On a
//! variant unit (`psu_hardware_variant` ∈ {loki, bare-apw3}) there is NO
//! smart PSU: the rail enable is the host GPIO `PWR_CONTROL` (the Loki
//! board merely passes it through to the APW3 EN pin — cont.19d), so every
//! cut path needs a GPIO-verified counterpart. Those counterparts EXIST in
//! the code (this module does not restructure any thermal/hal owner); what
//! Wave L4 adds is (1) the typed enumeration so a review/test can see the
//! whole story at once, and (2) an explicit [`Am2CutCustodyReceipt`] minted
//! on the hard-stop cut paths that previously verified the readback inside
//! `force_pwr_control_low_checked` but returned nothing to their caller.
//!
//! # The three charter triggers
//!
//! | Trigger | Smart-PSU path | Variant counterpart (existing code) |
//! |---|---|---|
//! | (a) critical thermal | PSU safe-direction shutdown + fan cap | `force_am2_thermal_hard_stop` → readback-checked PWR_CONTROL OFF write (power-precedes-fan asserted) + emergency fan cap |
//! | (b) daemon shutdown | PSU `safe_shutdown_to_min` + teardown watchdog-disable | `cut_am2_power_control_early_checked` (early checked cut, `Am2EarlyPowerCutReceipt`) + `close_am2_power_control_after_safe_off` → `force_safe_off_verified` [`PsuGpioSafeOffReceipt`] on BOTH possible owners incl. the (Some,Some) double-owner invariant |
//! | (c) chain-death RX cut | PSU shutdown after feeders | `force_am2_home_hard_stop("chain-uart-rx-gate-failed…")` → readback-checked PWR_CONTROL OFF + quiet-park fans |
//!
//! # Watchdog retention and fans-on-crash
//!
//! Daemon-death custody on a variant unit rests on the kernel SoC watchdog
//! (default-on; armed before energizing via
//! `SafetyWatchdogOwner::start_before_energizing`) — a reset releases the
//! sysfs GPIO line, so the rail DROPS at reboot rather than floating on.
//! Fans on daemon exit are held by the init script's fan custody helper
//! (`S82dcentrald` → `/usr/libexec/dcentos/dcentrald-fan-custody.sh`):
//! fans commanded to the safe home PWM (never above the PWM-30 home cap —
//!  / ), which is this
//! fleet's evolution of the §11 "fans 100% on crash" rule.
//!
//! This module is pure (no I/O, no logging) so every claim above is
//! testable without hardware; the wiring is pinned by
//! `tests/wave55q_loki_l4_ladder_and_custody.rs`.

use crate::config::PsuHardwareVariant;

/// The fixed-rail PSU hardware variants whose cut custody this manifest
/// owns. `StockApw12` units keep the smart-PSU cut paths.
pub const FIXED_RAIL_VARIANTS: [PsuHardwareVariant; 2] =
    [PsuHardwareVariant::Loki, PsuHardwareVariant::BareApw3];

/// Every smart-PSU cut path enumerated by the charter, each carrying its
/// variant-unit counterpart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CutPath {
    /// The 1 Hz smart-PSU heartbeat thread (spoof-watchdog maintenance on
    /// Loki-IN units; dropped at teardown).
    HeartbeatThread,
    /// The teardown `disable_watchdog` PMBus operation on a smart PSU.
    TeardownWatchdogDisable,
    /// Charter trigger (a): critical thermal hard stop.
    CriticalThermal,
    /// Charter trigger (b): daemon shutdown (normal + abnormal closeout).
    DaemonShutdown,
    /// Charter trigger (c): chain-death RX cut (post-ENABLE chain UART RX
    /// gate failure).
    ChainDeathRx,
    /// The fans-on-daemon-exit override owned by the init script.
    FansOnCrashOverride,
}

/// One manifest row: a smart-PSU cut path and what a fixed-rail variant
/// unit does instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CutCustodyEntry {
    /// The cut path being given a counterpart.
    pub path: CutPath,
    /// What the smart-PSU unit does (the path being replaced).
    pub smart_psu_path: &'static str,
    /// The variant-unit counterpart (PWR_CONTROL / kernel-watchdog story).
    pub fixed_rail_counterpart: &'static str,
    /// The fan posture that accompanies the cut.
    pub fan_posture: &'static str,
    /// Source anchor(s) pinning the counterpart (kept as text so tests and
    /// reviewers can grep them).
    pub evidence: &'static str,
}

/// The complete charter enumeration. Ordering matches the charter text.
pub const CUT_CUSTODY_MANIFEST: &[CutCustodyEntry] = &[
    CutCustodyEntry {
        path: CutPath::HeartbeatThread,
        smart_psu_path: "1 Hz APW121215a heartbeat thread keeps the spoof watchdog fed; \
                         thread drop = rail self-disable in ~30 s",
        fixed_rail_counterpart: "NO spoof watchdog exists on a variant unit — the rail enable \
                                 is the host GPIO PWR_CONTROL (cont.19d pass-through), which \
                                 DCENT_OS owns for the whole run; Phase 0c hard-skips the \
                                 probe so no heartbeat slot is ever registered (psu_arc=None)",
        fan_posture: "unaffected (no rail dependency)",
        evidence: "s19j_hybrid_mining.rs Phase 0c hard-skip branches (no_smbus_peer / \
                   bare-apw3 variant / ZERO_PSU_BYTES) + the heartbeat-spawn fail-closed bail",
    },
    CutCustodyEntry {
        path: CutPath::TeardownWatchdogDisable,
        smart_psu_path: "teardown issues the APW12 disable-watchdog PMBus opcode before \
                         releasing the PSU object",
        fixed_rail_counterpart: "kernel SoC watchdog RETENTION: default-on /dev/watchdog, \
                                 armed before energizing (start_before_energizing); a reset \
                                 releases the sysfs GPIO line so the PWR_CONTROL rail drops \
                                 at reboot rather than floating on",
        fan_posture: "fans handed to the init-script custody helper at daemon exit",
        evidence: "SafetyWatchdogOwner::start_before_energizing on the hybrid path; the \
                   watchdog-default-on config law; sysfs GPIO release on process reset",
    },
    CutCustodyEntry {
        path: CutPath::CriticalThermal,
        smart_psu_path: "critical thermal → PSU safe-direction shutdown + fan cap",
        fixed_rail_counterpart: "PWR_CONTROL readback-checked OFF write via the thermal \
                                 hard-stop's cut callback (power-precedes-fan asserted by \
                                 debug_assert) — now minting an explicit \
                                 Am2CutCustodyReceipt(CriticalThermal)",
        fan_posture: "emergency fan cap (never above the home PWM ceiling)",
        evidence: "force_am2_thermal_hard_stop → apply_safety_action cut callback → \
                   force_pwr_control_low_custody; power_precedes_fan_raise",
    },
    CutCustodyEntry {
        path: CutPath::DaemonShutdown,
        smart_psu_path: "PSU safe_shutdown_to_min + teardown watchdog-disable + gate Drop",
        fixed_rail_counterpart: "early checked PWR_CONTROL cut (Am2EarlyPowerCutReceipt, \
                                 TeardownBudget CutoffStart/CutoffComplete) + terminal \
                                 closeout of the retained PWR_CONTROL owners via \
                                 force_safe_off_verified minting a PsuGpioSafeOffReceipt on \
                                 BOTH possible owners, with the (Some,Some) double-owner \
                                 invariant refused",
        fan_posture: "quiet park under the home cap after checked OFF. Failed readback retains inherited cooling",
        evidence: "cut_am2_power_control_early_checked + close_am2_power_control_after_safe_off \
                   (Am2PowerControlCloseout::SmartPsu/Bypass receipts) + \
                   Am2TerminalSafeOffEvidence::from_completed_shutdown",
    },
    CutCustodyEntry {
        path: CutPath::ChainDeathRx,
        smart_psu_path: "post-ENABLE chain UART RX gate failure → feeders quiesced → PSU \
                         shutdown",
        fixed_rail_counterpart: "PIC voltage disable attempt + force_am2_home_hard_stop \
                                 (readback-checked PWR_CONTROL OFF) + PSU-after-feeders \
                                 teardown — now minting an explicit \
                                 Am2CutCustodyReceipt(ChainDeathRx)",
        fan_posture: "quiet park (home cap) after the hard-stop OFF readback. Failed readback retains inherited cooling",
        evidence: "s19j_hybrid_mining.rs 'chain-uart-rx-gate-failed' and \
                   'chain-uart-rx-gate-failed-after-fallback' blocks",
    },
    CutCustodyEntry {
        path: CutPath::FansOnCrashOverride,
        smart_psu_path: "fans controlled by the daemon's PID loop while the PSU object lives",
        fixed_rail_counterpart: "init-script fan custody: S82dcentrald holds/command fans to \
                                 the safe home PWM when dcentrald exits (never above PWM-30 \
                                 home cap), independent of any PSU owner",
        fan_posture: "safe PWM (PWM-30-capped) — the fleet evolution of the §11 \
                      fans-100%-on-crash rule per feedback_fan_max_30pwm / \
                      feedback_fan_never_blast",
        evidence: "board rootfs-overlays S82dcentrald + \
                   /usr/libexec/dcentos/dcentrald-fan-custody.sh (fan_safety_override: \
                   'fans commanded to safe PWM (dcentrald exited)')",
    },
];

/// Look up a manifest row by cut path.
pub fn cut_custody_entry(path: CutPath) -> &'static CutCustodyEntry {
    CUT_CUSTODY_MANIFEST
        .iter()
        .find(|entry| entry.path == path)
        .unwrap_or_else(|| panic!("cut custody manifest is missing {path:?}"))
}

/// Classify a hard-stop/cut `reason` string onto the charter's three
/// triggers (used to tag [`Am2CutCustodyReceipt`]s minted by the shared
/// home-hard-stop path, which serves many call sites).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CutTrigger {
    /// Charter trigger (a) — critical thermal.
    CriticalThermal,
    /// Fan failure at the thermal custody boundary.
    FanFailure,
    /// Charter trigger (b) — daemon shutdown.
    DaemonShutdown,
    /// Charter trigger (c) — chain-death RX cut.
    ChainDeathRx,
    /// Any other cut reason (diag stops, stalls, cancellations, …).
    Other,
}

impl CutTrigger {
    /// Map a hard-stop reason string onto the charter triggers. Pure and
    /// conservative: an unclassifiable reason is [`Self::Other`], never a
    /// mis-attributed charter trigger.
    pub fn from_reason(reason: &str) -> Self {
        let reason = reason.to_ascii_lowercase();
        if reason.contains("chain-uart-rx-gate") {
            Self::ChainDeathRx
        } else if reason.contains("fan-fault") {
            Self::FanFailure
        } else if reason.contains("thermal") {
            Self::CriticalThermal
        } else if reason.contains("shutdown") {
            Self::DaemonShutdown
        } else {
            Self::Other
        }
    }

    /// The manifest row this trigger feeds.
    pub const fn cut_path(&self) -> CutPath {
        match self {
            Self::CriticalThermal | Self::FanFailure => CutPath::CriticalThermal,
            Self::DaemonShutdown => CutPath::DaemonShutdown,
            Self::ChainDeathRx => CutPath::ChainDeathRx,
            Self::Other => CutPath::DaemonShutdown,
        }
    }
}

/// Explicit custody receipt for a PWR_CONTROL hard-stop cut on a fixed-rail
/// variant unit: the cut was attempted for `trigger`, targeted `gpio`, and
/// — when `verified` — the OFF write was READBACK-CONFIRMED by
/// `force_pwr_control_low_checked` (which also logs the confirmed readback
/// line on success and the failure warn on error; this receipt adds no log
/// lines, preserving the existing log shape exactly).
///
/// An unverified receipt is NEGATIVE custody evidence: the cut failed and
/// the independent backstops (kernel SoC watchdog, init-script fan custody)
/// own the residual risk. Callers must never treat a failed cut as success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Am2CutCustodyReceipt {
    /// The charter trigger (or Other) that fired the cut.
    pub trigger: CutTrigger,
    /// The resolved PWR_CONTROL gpio number (`None` = the spec did not
    /// even parse — the cut never reached the wire).
    pub gpio: Option<u32>,
    /// Whether the OFF write was readback-confirmed.
    pub verified: bool,
}

impl Am2CutCustodyReceipt {
    /// Positive custody: the rail cut is readback-verified.
    pub fn custody_complete(&self) -> bool {
        self.verified
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The manifest is the COMPLETE charter enumeration: every `CutPath`
    /// variant has exactly one row, in charter order.
    #[test]
    fn manifest_covers_every_cut_path_exactly_once_in_charter_order() {
        let paths: Vec<CutPath> = CUT_CUSTODY_MANIFEST.iter().map(|e| e.path).collect();
        assert_eq!(
            paths,
            vec![
                CutPath::HeartbeatThread,
                CutPath::TeardownWatchdogDisable,
                CutPath::CriticalThermal,
                CutPath::DaemonShutdown,
                CutPath::ChainDeathRx,
                CutPath::FansOnCrashOverride,
            ],
            "the manifest must enumerate every smart-PSU cut path the charter names, \
             in charter order (heartbeat thread, teardown watchdog-disable, then \
             triggers (a) critical thermal, (b) daemon shutdown, (c) chain-death RX, \
             then the fans-on-crash override)"
        );
        for entry in CUT_CUSTODY_MANIFEST {
            assert!(!entry.smart_psu_path.is_empty());
            assert!(
                entry.fixed_rail_counterpart.contains("PWR_CONTROL")
                    || entry.path == CutPath::FansOnCrashOverride,
                "{:?} counterpart must name the PWR_CONTROL story",
                entry.path
            );
            assert!(
                !entry.evidence.is_empty(),
                "{:?} must cite its source anchor",
                entry.path
            );
        }
    }

    #[test]
    fn daemon_shutdown_counterpart_names_force_safe_off_verified_receipt() {
        let entry = cut_custody_entry(CutPath::DaemonShutdown);
        assert!(entry.fixed_rail_counterpart.contains("force_safe_off_verified"));
        assert!(entry.fixed_rail_counterpart.contains("PsuGpioSafeOffReceipt"));
    }

    #[test]
    fn watchdog_counterpart_is_kernel_watchdog_retention() {
        let entry = cut_custody_entry(CutPath::TeardownWatchdogDisable);
        assert!(entry.fixed_rail_counterpart.contains("kernel SoC watchdog"));
        assert!(entry.fixed_rail_counterpart.contains("start_before_energizing"));
        assert!(
            entry.fixed_rail_counterpart.contains("drops"),
            "retention story must state the rail drops at reset"
        );
    }

    #[test]
    fn fans_on_crash_counterpart_cites_the_init_script_helper() {
        let entry = cut_custody_entry(CutPath::FansOnCrashOverride);
        assert!(entry.evidence.contains("S82dcentrald"));
        assert!(entry.evidence.contains("dcentrald-fan-custody.sh"));
    }

    // ---- trigger classification ----

    #[test]
    fn trigger_classification_maps_the_charter_reasons() {
        assert_eq!(
            CutTrigger::from_reason("serial-dispatch-runtime-thermal"),
            CutTrigger::CriticalThermal
        );
        assert_eq!(
            CutTrigger::from_reason("runtime-thermal-fail-closed"),
            CutTrigger::CriticalThermal
        );
        assert_eq!(
            CutTrigger::from_reason("dual-chain-fan-fault"),
            CutTrigger::FanFailure
        );
        assert_eq!(
            CutTrigger::from_reason("dual-chain-fan-fault").cut_path(),
            CutPath::CriticalThermal
        );
        assert_eq!(
            CutTrigger::from_reason("pre-stratum-thermal-proof-failed"),
            CutTrigger::CriticalThermal
        );
        assert_eq!(
            CutTrigger::from_reason("chain-uart-rx-gate-failed"),
            CutTrigger::ChainDeathRx
        );
        assert_eq!(
            CutTrigger::from_reason("chain-uart-rx-gate-failed-after-fallback"),
            CutTrigger::ChainDeathRx
        );
        assert_eq!(
            CutTrigger::from_reason("normal-shutdown-early-cut"),
            CutTrigger::DaemonShutdown
        );
        // Unrelated hard-stop reasons are Other, never a mis-attributed
        // charter trigger.
        assert_eq!(
            CutTrigger::from_reason("serial-dispatch-no-nonce-stall"),
            CutTrigger::Other
        );
        assert_eq!(CutTrigger::from_reason("diag-stop-after-psu"), CutTrigger::Other);
    }

    #[test]
    fn fixed_rail_variants_are_loki_and_bare_apw3() {
        assert!(FIXED_RAIL_VARIANTS.contains(&PsuHardwareVariant::Loki));
        assert!(FIXED_RAIL_VARIANTS.contains(&PsuHardwareVariant::BareApw3));
        assert!(!FIXED_RAIL_VARIANTS.contains(&PsuHardwareVariant::StockApw12));
    }

    #[test]
    fn unverified_receipt_is_negative_custody() {
        let receipt = Am2CutCustodyReceipt {
            trigger: CutTrigger::CriticalThermal,
            gpio: Some(907),
            verified: false,
        };
        assert!(!receipt.custody_complete());
        let ok = Am2CutCustodyReceipt {
            trigger: CutTrigger::CriticalThermal,
            gpio: Some(907),
            verified: true,
        };
        assert!(ok.custody_complete());
    }
}
