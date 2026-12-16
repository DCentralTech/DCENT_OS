//! ATM (Automatic Thermal Management) profiles and power presets.
//!
//! Thermal profiles define the temperature thresholds and fan behavior
//! for different operating conditions. Power presets define the target
//! wattage and associated hashrate/noise for Home mode.

use serde::{Deserialize, Serialize};

/// Thermal profile defining temperature thresholds and fan limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThermalProfile {
    /// Normal operating temperature target (celsius). Default: 55.
    pub target_temp_c: u8,

    /// Start throttling at this temperature. Default: 65.
    pub hot_temp_c: u8,

    /// Emergency shutdown threshold. Default: 70.
    ///
    /// X1 (competitor-diff 2026-11-01, follow-up 3): this field is NOT
    /// itself the cutting threshold on supervisor-enabled units — the
    /// thermal supervisor's `board_panic_c` (default
    /// [`crate::supervisor::BOARD_PANIC_CUT_AUTHORITY_C`] = 70 °C) is the
    /// single cutting authority there, and the effective cut is
    /// [`crate::supervisor::effective_board_panic_c`] =
    /// `min(dangerous_temp_c, board_panic_c)`. Consequences:
    /// - the DEFAULTS are bound to the authority BY CONSTRUCTION (this
    ///   `Default` impl and `home_quiet()` both derive the value from the
    ///   supervisor constant), so an omitted key can never sit above the
    ///   cut — the pre-X1 default (75) was unreachable dead-knob drift;
    /// - an operator value ABOVE the supervisor panic never cuts there
    ///   (upper bound only); a value BELOW tightens and is honored;
    /// - on supervisor-DISABLED lanes (unknown platform / explicit opt-out)
    ///   this field IS the cut: the controller's fail-closed
    ///   `EmergencyShutdown`, residential ceiling 90;
    /// - the explicit opt-out profiles (`hacker()` 85,
    ///   `s19j_pro_industrial()` 90) are documented upper bounds: raising
    ///   the actual cut on a supervisor-enabled unit requires raising
    ///   `[thermal.supervisor].board_panic_c`, not this field alone.
    pub dangerous_temp_c: u8,

    /// Minimum fan speed (PWM, 0-100 on BraiinsOS fan_ctrl scale).
    /// Default: 51 — the documented RE-005 floor. Scale note: RE-005 quotes
    /// "51 ≈ 20 %" on the 0-255 fan-register scale; this struct uses the
    /// 0-100 `fan_ctrl` scale, so the DEFAULT floor is reconciled against
    /// the platform cap at every consumption point —
    /// [`effective_fan_min_pwm`] (and the identical normalization inside
    /// [`crate::controller::ThermalController::new`] and the daemon's
    /// `normalize_fan_pwm_bounds`) yield `min(fan_min_pwm, fan_max_pwm)`.
    /// On the mandatory am2 home-unit quiet cap (PWM 30) the effective floor
    /// is therefore 30, never 51 — the floor can only tighten airflow, it
    /// can never push a command past a platform cap. T4
    /// (competitor-diff 2026-11-01): 0 is no longer shippable as a silent
    /// default — every vendor floors 10-20 % (VNish 10, LuxOS 20); the old
    /// "~900 RPM hardware minimum; fans never fully stop" claim was
    /// unmeasured per platform and is withdrawn.
    pub fan_min_pwm: u8,

    /// Maximum fan speed (PWM, 0-100 on BraiinsOS fan_ctrl scale).
    /// MUST NOT exceed 100 on BraiinsOS fan_ctrl (writing > 100 panics in the
    /// am2 IP; S9 am1 tolerates it but wastes register bandwidth).
    /// Default: 30 for home-quiet; 80 for S19j Pro industrial.
    /// — safety paths cap at this value,
    /// NEVER at the hardware maximum.
    pub fan_max_pwm: u8,

    /// Post-ramp stabilization delay in seconds. Default: 300.
    pub ramp_delay_s: u16,

    /// Temperature hysteresis band (celsius). Default: 3.
    pub hysteresis_c: u8,
}

impl Default for ThermalProfile {
    fn default() -> Self {
        Self {
            target_temp_c: 55,
            hot_temp_c: 65,
            // X1: bound BY CONSTRUCTION to the supervisor board-panic
            // authority (70), not a coincidental literal.
            dangerous_temp_c: crate::supervisor::BOARD_PANIC_CUT_AUTHORITY_C as u8,
            // T4: the documented RE-005 floor. Effective floor is always
            // reconciled to the platform cap (min(floor, cap)) — with this
            // struct's own default cap of 30 the effective floor is 30.
            fan_min_pwm: 51,
            fan_max_pwm: 30, // Home mining default — quiet
            ramp_delay_s: 300,
            hysteresis_c: 3,
        }
    }
}

impl ThermalProfile {
    /// Create a quiet profile for Home mode.
    pub fn home_quiet() -> Self {
        Self {
            target_temp_c: 55,
            hot_temp_c: 65,
            // X1: same by-construction binding as Default (was already 70).
            dangerous_temp_c: crate::supervisor::BOARD_PANIC_CUT_AUTHORITY_C as u8, // Tighter limit for home use
            fan_min_pwm: 10,      // Never fully silent (safety)
            fan_max_pwm: 30,      // Home mining — silent space heater
            ramp_delay_s: 300,
            hysteresis_c: 3,
        }
    }

    /// Create a hacker mode profile with relaxed limits.
    ///
    /// SAFETY: fan_max_pwm is capped at 100 (the BraiinsOS fan_ctrl IP ceiling).
    /// The old 127 value was a pre-am2 bug; writing >100 to the am2 uio16 IP
    /// will panic..
    pub fn hacker() -> Self {
        Self {
            target_temp_c: 60,
            hot_temp_c: 75,
            dangerous_temp_c: 85, // Relaxed for testing
            // T4: even the relaxed testing profile keeps a nonzero airflow
            // floor — VNish floors every model at 10 % duty ("never zero").
            fan_min_pwm: 10,
            fan_max_pwm: 100, // IP ceiling — never above this
            ramp_delay_s: 120,
            hysteresis_c: 5,
        }
    }

    /// S19j Pro am2 thermal profile — industrial 100 TH/s envelope.
    ///
    /// Thresholds per Phase engineering review 7 probe + bosminer TEMPCTRL:
    ///   target=60°C, hot=80°C, dangerous=90°C.
    ///
    /// Scope/truthfulness note: these thresholds are applied by `controller.rs`
    /// to whatever temperature it is handed each tick — the board PCB/composite
    /// when board sensors are present, or the XADC die-temp fallback when they
    /// are not. This profile (and `controller.rs`) does NOT carry a dedicated,
    /// separate chip-die ceiling; the only distinct chip-die limits in the
    /// system live in [`crate::supervisor`] (`chip_hot_c` / `chip_panic_c`,
    /// RE-005 defaults 93°C / 100°C). There is no 110°C BM1362 die-readback
    /// ceiling — earlier comments here that claimed one were inaccurate.
    ///
    /// fan_max_pwm=80 matches the industrial ceiling from
    ///  (home cap 30, industrial cap 80).
    /// BraiinsOS runs this model at PWM 45 under load — 80 provides thermal
    /// headroom without ever exceeding the IP ceiling of 100.
    pub fn s19j_pro_industrial() -> Self {
        Self {
            target_temp_c: 60,
            hot_temp_c: 80,
            dangerous_temp_c: 90,
            fan_min_pwm: 10, // never fully silent (belt-and-suspenders vs 0-RPM tach)
            fan_max_pwm: 80, // industrial cap; user can opt into 100 via custom config
            ramp_delay_s: 300,
            hysteresis_c: 3,
        }
    }
}

/// Power preset for Home mode.
///
/// Each preset maps to a target wattage with estimated heat output,
/// noise level, and hashrate. Presets are model-specific.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerPreset {
    /// Preset name (e.g., "whisper", "low", "medium", "high", "max").
    pub name: String,
    /// Target power consumption in watts (at the hash board).
    pub watts: u32,
    /// Estimated wall power consumption in watts (watts / 0.88 PSU efficiency at 120V).
    pub wall_watts: u32,
    /// Estimated heat output in BTU/h (watts * 3.412).
    pub btu_h: u32,
    /// Estimated noise level in dB.
    pub noise_db: f32,
    /// Estimated hashrate in TH/s.
    pub hashrate_ths: f32,
}

/// PSU efficiency at 120V (typical for home mining). Used to estimate wall power.
pub const PSU_EFFICIENCY_120V: f32 = 0.88;

/// Requested board-power ceilings, not calibrated operating points or acoustic
/// promises. The live heater owner retains its power, circuit and thermal guards.
/// S19j Pro uses an APW supply; S9's assumed 120 V PSU efficiency is not applied.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaterPowerTarget {
    pub name: &'static str,
    pub watts: u32,
}

pub const S19J_PRO_HEATER_TARGETS: [HeaterPowerTarget; 3] = [
    HeaterPowerTarget { name: "s19j_low", watts: 600 },
    HeaterPowerTarget { name: "s19j_medium", watts: 900 },
    HeaterPowerTarget { name: "s19j_high", watts: 1200 },
];

/// Exact identity keeps these requests off sibling models and controllers.
pub fn heater_target_watts(board_target: &str, name: &str) -> Option<u32> {
    match board_target {
        "am2-s19j" => S19J_PRO_HEATER_TARGETS.iter()
            .find(|preset| preset.name == name).map(|preset| preset.watts),
        "am1-s9" => PowerPreset::s9_presets().iter()
            .find(|preset| preset.name == name).map(|preset| preset.watts),
        _ => None,
    }
}

#[cfg(test)]
mod heater_target_tests {
    use super::*;

    #[test]
    fn s19j_targets_are_bounded_requests_and_reject_sibling_or_s9_names() {
        for preset in &S19J_PRO_HEATER_TARGETS {
            assert!((50..=1200).contains(&preset.watts));
            assert_eq!(heater_target_watts("am2-s19j", preset.name), Some(preset.watts));
            for board in ["am2-s19pro", "am3-bb-s19jpro", "am3-s19jpro-aml", "am1-s9", "unknown"] {
                assert_eq!(heater_target_watts(board, preset.name), None);
            }
        }
        assert_eq!(heater_target_watts("am2-s19j", "max"), None);
        assert_eq!(heater_target_watts("am1-s9", "max"), Some(1400));
    }
}

impl PowerPreset {
    /// Compute wall watts from board watts (accounting for PSU efficiency at 120V).
    pub fn compute_wall_watts(watts: u32) -> u32 {
        (watts as f32 / PSU_EFFICIENCY_120V) as u32
    }

    /// Get the default S9 power presets.
    pub fn s9_presets() -> Vec<PowerPreset> {
        vec![
            PowerPreset {
                name: "whisper".to_string(),
                watts: 300,
                wall_watts: Self::compute_wall_watts(300),
                btu_h: 1024,
                noise_db: 35.0,
                hashrate_ths: 4.5,
            },
            PowerPreset {
                name: "low".to_string(),
                watts: 500,
                wall_watts: Self::compute_wall_watts(500),
                btu_h: 1706,
                noise_db: 40.0,
                hashrate_ths: 7.5,
            },
            PowerPreset {
                name: "medium".to_string(),
                watts: 800,
                wall_watts: Self::compute_wall_watts(800),
                btu_h: 2730,
                noise_db: 48.0,
                hashrate_ths: 10.5,
            },
            PowerPreset {
                name: "high".to_string(),
                watts: 1200,
                wall_watts: Self::compute_wall_watts(1200),
                btu_h: 4094,
                noise_db: 58.0,
                hashrate_ths: 13.5,
            },
            PowerPreset {
                name: "max".to_string(),
                watts: 1400,
                wall_watts: Self::compute_wall_watts(1400),
                btu_h: 4777,
                noise_db: 65.0,
                hashrate_ths: 14.0,
            },
        ]
    }
}

/// Outcome of `enforce_amlogic_tach_safety_policy`. Daemon callers map
/// this to log lines + telemetry; tests assert the variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AmlogicTachPolicy {
    /// Profile is unchanged — either the platform is not am3-aml, the
    /// requested cap was already at or below `Balanced` (PWM 64), or
    /// the operator explicitly accepted degraded tach.
    Allowed,
    /// Profile was clamped down to `Balanced` (PWM 64) because the
    /// am3-aml tach hasn't been verified per-fan-channel yet. Operator
    /// can opt back into Advanced/HashrateMax with `--accept-degraded-tach`.
    ClampedToBalanced { requested_cap: u8, applied_cap: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "required energized-airflow PWM floor {required_min_pwm} exceeds configured fan_max_pwm {configured_max_pwm}"
)]
pub struct RequiredAirflowRefusal {
    pub required_min_pwm: u8,
    pub configured_max_pwm: u8,
}

/// Apply a platform capability's minimum energized-airflow command without
/// widening the configured maximum. A maximum below the capability floor is a
/// hard refusal: silently lowering the required floor would permit hashing
/// without an airflow command.
pub fn enforce_required_airflow_pwm(
    profile: &mut ThermalProfile,
    required_min_pwm: u8,
) -> std::result::Result<(), RequiredAirflowRefusal> {
    if profile.fan_max_pwm < required_min_pwm {
        return Err(RequiredAirflowRefusal {
            required_min_pwm,
            configured_max_pwm: profile.fan_max_pwm,
        });
    }
    profile.fan_min_pwm = profile
        .fan_min_pwm
        .max(required_min_pwm)
        .min(profile.fan_max_pwm);
    Ok(())
}

/// am3-aml fan-channel calibration is not yet live-verified per fan.
/// Until then, refuse Advanced (PWM 65-100) and HashrateMax (PWM 101+)
/// fan modes on Amlogic platforms and clamp the profile down to
/// `Balanced` (PWM 64). The operator can opt out with
/// `--accept-degraded-tach` (or the matching env var); in that case
/// the profile is left untouched and the daemon logs the override.
///
/// Inputs:
///   - `profile`: thermal profile coming from config; mutated in place
///     when clamping is required.
///   - `is_amlogic`: caller passes `true` iff the running platform is
///     am3-aml. Pure-function design keeps this crate no-HAL and unit-
///     testable on Windows.
///   - `accept_degraded_tach`: operator override flag (CLI or env var).
///
/// Returns `AmlogicTachPolicy::Allowed` when no clamp was applied,
/// `ClampedToBalanced` when the profile was lowered. Never panics, never
/// returns `Err`: the policy is fail-closed on safety (clamp down) but
/// it's a clamp, not a hard refusal — the daemon must keep running so
/// the user can still mine in Balanced mode.
///
/// / :
/// home mining default is PWM 30 anyway, so this clamp only ever hits
/// users who explicitly opted into Advanced/HashrateMax on Amlogic.
///
/// The native Amlogic serial-mining path applies this policy before acquiring
/// pre-energization fan-motion evidence. It additionally enforces the platform
/// capability's positive energized-airflow PWM floor; this function remains
/// concerned only with the upper mode ceiling.
pub fn enforce_amlogic_tach_safety_policy(
    profile: &mut ThermalProfile,
    is_amlogic: bool,
    accept_degraded_tach: bool,
) -> AmlogicTachPolicy {
    // Cap below which Advanced/HashrateMax don't apply. Mirrors the
    // FanMode::Balanced cap (PWM 64) in dcentrald-api-types.
    const BALANCED_MAX_PWM: u8 = 64;

    if !is_amlogic {
        return AmlogicTachPolicy::Allowed;
    }
    if profile.fan_max_pwm <= BALANCED_MAX_PWM {
        return AmlogicTachPolicy::Allowed;
    }
    if accept_degraded_tach {
        return AmlogicTachPolicy::Allowed;
    }

    let requested_cap = profile.fan_max_pwm;
    profile.fan_max_pwm = BALANCED_MAX_PWM;
    if profile.fan_min_pwm > profile.fan_max_pwm {
        profile.fan_min_pwm = profile.fan_max_pwm;
    }
    AmlogicTachPolicy::ClampedToBalanced {
        requested_cap,
        applied_cap: BALANCED_MAX_PWM,
    }
}

/// T4 (competitor-diff 2026-11-01): the single named reconciliation between
/// a profile's fan floor and a platform cap. The effective floor is always
/// `min(fan_min_pwm, fan_max_pwm)` (both first clamped into the 0-100
/// `fan_ctrl` scale): a floor may tighten airflow below the cap, but it can
/// NEVER push a command past a platform cap — on the mandatory am2 home-unit
/// quiet cap (PWM 30) a 51 floor reconciles to 30. This is the same policy
/// `ThermalController::new` applies to the profile it is handed and the
/// daemon applies via `normalize_fan_pwm_bounds`; it is named here so the
/// contract is directly testable.
pub fn effective_fan_min_pwm(fan_min_pwm: u8, fan_max_pwm: u8) -> u8 {
    fan_min_pwm.min(PWM_FAN_CTRL_MAX).min(fan_max_pwm.min(PWM_FAN_CTRL_MAX))
}

/// BraiinsOS `fan_ctrl` PWM scale ceiling (0-100; writing >100 panics the
/// am2 uio16 IP — see `ThermalProfile::fan_max_pwm`).
pub const PWM_FAN_CTRL_MAX: u8 = 100;

// ---------------------------------------------------------------------------
// T5: per-model decided thermal defaults (competitor-diff truth table §2,
// rows 1-3 / 5 / 6 — report follow-up 5, 2026-11-01)
// ---------------------------------------------------------------------------

/// ONE decided default-thermal row per supported model class, sourced
/// against the competitor-diff multi-vendor truth table
/// ( §2).
///
/// This table REPLACES the three-layer default drift the report's T5/X1
/// rows flagged (profile layer / supervisor layer / shipped-toml layer each
/// inventing numbers): the compiled defaults (`ThermalProfile::default()`,
/// `crate::supervisor::ThermalSupervisorConfig::default()`, and the daemon
/// `ThermalConfig` defaults) must stay CONSISTENT with their
/// row here — pinned by the `t5_model_default_table_tests` module and the
/// daemon-side `t5` config test. Changing a default without updating (and
/// re-sourcing) its row fails those tests.
///
/// Decisions are uniform across air-cooled rows because no held vendor
/// evidence differentiates per-model BOARD tiers (the truth-table
/// disagreements are vendor-wide, not per-model); every disagreement and
/// the chosen value + why is recorded in [`ModelThermalDefaults::decisions`]
/// citing the truth-table row. Per-platform caps keep winning: every row
/// carries the mandatory PWM-30 home quiet cap; the industrial envelope is
/// an operator-selectable opt-out, not a row default.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelThermalDefaults {
    /// The supervisor platform axis (mirrors `/etc/dcentos/board_target`
    /// classification via `crate::supervisor::SupervisorPlatform`).
    pub platform: crate::supervisor::SupervisorPlatform,
    /// Human model/chip names the row covers (evidence pointer, not a key).
    pub models: &'static str,
    /// Board PCB PID target (°C) — truth-table row 3.
    pub board_target_c: f32,
    /// Board PCB hot/throttle threshold (°C).
    pub board_hot_c: f32,
    /// Board PCB panic — the cutting authority (°C) — truth-table row 2.
    pub board_panic_c: f32,
    /// Chip die hot tier (°C) — truth-table row 1; `None` where no die
    /// feed is established for the model's chip family.
    pub chip_hot_c: Option<f32>,
    /// Chip die panic tier (°C); `None` where not established.
    pub chip_panic_c: Option<f32>,
    /// Working-fans floor — truth-table row 6.
    pub min_fans: u8,
    /// Fan duty floor — truth-table row 5.
    pub fan_min_pwm: u8,
    /// Fan duty cap (the mandatory home quiet cap wins per platform).
    pub fan_max_pwm: u8,
    /// Sourced decisions: chosen value + why per disagreeing vendor, citing
    /// truth-table rows (1/2/3/5/6/16/16b) and held-evidence file paths.
    pub decisions: &'static str,
}

/// The decided table — one row per [`crate::supervisor::SupervisorPlatform`].
pub const MODEL_THERMAL_DEFAULTS: &[ModelThermalDefaults] = &[
    ModelThermalDefaults {
        platform: crate::supervisor::SupervisorPlatform::Am1S9,
        models: "S9 / S9i / S9j (BM1387, am1)",
        board_target_c: 55.0,
        board_hot_c: 65.0,
        board_panic_c: 70.0,
        chip_hot_c: None,
        chip_panic_c: None,
        min_fans: 1,
        fan_min_pwm: 10,
        fan_max_pwm: 30,
        decisions: "board 55/65/70: rows 2-3 — panic 70 = LuxOS (the RE-005 \
            supervisor authority, [`BOARD_PANIC_CUT_AUTHORITY_C`]) chosen over VNish 80 \
            and Braiins-S21 90; target 55 = LuxOS chosen over VNish/Braiins 65. chip \
            tiers None: BM1387 has no Synopsys PVT macro (W4 sweep: no transfer-fn hit \
            in any S9-class binary) and no per-model VNish offset row — 93/100 stay \
            data-starved. min_fans 1 (row 6): S9-class chassis are 1-fan variants \
            (1-of-1 semantics); VNish 4-of-4 and Braiins 2 recorded, not adopted \
            without the T5 fan-kill bench. fan floor 10 (row 5: VNish 10 never-0, \
            adopted; LuxOS 20 recorded); cap 30 = mandatory home quiet cap.",
    },
    ModelThermalDefaults {
        platform: crate::supervisor::SupervisorPlatform::Am1C43,
        models: "S9 SE / S9k (BM1393, am1)",
        board_target_c: 55.0,
        board_hot_c: 65.0,
        board_panic_c: 70.0,
        chip_hot_c: None,
        chip_panic_c: None,
        min_fans: 1,
        fan_min_pwm: 10,
        fan_max_pwm: 30,
        decisions: "same decided ladder as the S9 row (no C43-specific vendor \
            evidence in the truth table); chip tiers None (no transfer-fn hit in the \
            W4 sweep for BM1393); the compulsory native cooling custodian documented \
            on [`SupervisorPlatform::Am1C43`] keeps runtime ownership.",
    },
    ModelThermalDefaults {
        platform: crate::supervisor::SupervisorPlatform::Am1Bm1391,
        models: "S15 / T15 (BM1391, am1)",
        board_target_c: 55.0,
        board_hot_c: 65.0,
        board_panic_c: 70.0,
        chip_hot_c: None,
        chip_panic_c: None,
        min_fans: 1,
        fan_min_pwm: 10,
        fan_max_pwm: 30,
        decisions: "same decided ladder as the S9 row (no BM1391-specific \
            vendor evidence); chip tiers None (no transfer-fn hit in the W4 sweep).",
    },
    ModelThermalDefaults {
        platform: crate::supervisor::SupervisorPlatform::Am2Bm1396,
        models: "T17e (BM1396, am2)",
        board_target_c: 55.0,
        board_hot_c: 65.0,
        board_panic_c: 70.0,
        chip_hot_c: None,
        chip_panic_c: None,
        min_fans: 1,
        fan_min_pwm: 10,
        fan_max_pwm: 30,
        decisions: "same decided ladder as the S9 row (no T17e-specific \
            vendor evidence); chip tiers None (no transfer-fn hit in the W4 sweep \
            for BM1396); the exact-T17e mandatory native thermal owner documented on \
            [`SupervisorPlatform::Am2Bm1396`] keeps runtime ownership.",
    },
    ModelThermalDefaults {
        platform: crate::supervisor::SupervisorPlatform::Am2Zynq,
        models: "S17 / S19 / S19j Pro (BM1398 / BM1362, am2)",
        board_target_c: 55.0,
        board_hot_c: 65.0,
        board_panic_c: 70.0,
        chip_hot_c: Some(93.0),
        chip_panic_c: Some(100.0),
        min_fans: 1,
        fan_min_pwm: 10,
        fan_max_pwm: 30,
        decisions: "board 55/65/70: rows 2-3 as the S9 row (LuxOS 70 panic \
            ; observed vendor settings: VNish 80, Braiins 90). chip tiers ESTABLISHED 93/100 (row 1: = \
            LuxOS hot 93 / panic 100, chosen over VNish 85/90 and Braiins board \
            80/danger 90/internal-die 110): the BM1362 Synopsys transfer fn is \
            multi-vendor-confirmed (row 16b — Bitmain S21 jig 0.171342/-299.5144 \
            byte-identical in the held LuxOS BM1362 binary; Braiins' -298.829032 \
            variant recorded, NOT adopted). VNish's S19j-Pro +15 chip offset (row \
            16 census) maps to the supervisor estimate knob, default OFF. min_fans \
            1 (row 6, LuxOS; VNish 4/4 / Braiins 2 recorded). floor 10 (row 5); \
            cap 30 home quiet cap. DOCUMENTED OPT-OUT: the operator-selectable \
            industrial envelope `ThermalProfile::s19j_pro_industrial` = 60/80/90 \
            (bosminer TEMPCTRL probe) with cap 80 — an explicit profile choice, \
            never this row's default; `hacker` = 60/75/85 likewise.",
    },
    ModelThermalDefaults {
        platform: crate::supervisor::SupervisorPlatform::Am3Aml,
        models: "S19j Pro AML / S19k Pro / S21 (BM1362 / BM1366 / BM1368, am3)",
        board_target_c: 55.0,
        board_hot_c: 65.0,
        board_panic_c: 70.0,
        chip_hot_c: Some(93.0),
        chip_panic_c: Some(100.0),
        min_fans: 1,
        fan_min_pwm: 10,
        fan_max_pwm: 30,
        decisions: "board 55/65/70: rows 2-3 — panic 70 = LuxOS authority \
            chosen over VNish 80 AND over Braiins-S21 board 80/danger 90 (tighter, \
            home-fleet margin); target 55; reference settings: LuxOS 55, VNish/Braiins 65, ePIC 60 \
            air (row 4, recorded). chip tiers ESTABLISHED 93/100 (row 1 = LuxOS) \
            for the BM1362/66/68 families: transfer fn confirmed Bitmain jig + \
            LuxOS + Braiins variants (row 16b). min_fans 1 (row 6): Braiins S21 \
            `default_min_fans: 2` and VNish 4-of-4 recorded, NOT adopted — no held \
            bench evidence that 1-of-4 with the temp-escalation net is insufficient \
            (the T5 fan-kill bench remains the named open test; adopting 2 without \
            it risks false shutdowns on tach glitches). floor 10 (row 5: VNish 10; \
            LuxOS 20 recorded); cap 30 mandatory home cap.",
    },
    ModelThermalDefaults {
        platform: crate::supervisor::SupervisorPlatform::Am3Bb,
        models: "S19j Pro BBB (BM1362, am3-bb)",
        board_target_c: 55.0,
        board_hot_c: 65.0,
        board_panic_c: 70.0,
        chip_hot_c: Some(93.0),
        chip_panic_c: Some(100.0),
        min_fans: 1,
        fan_min_pwm: 10,
        fan_max_pwm: 30,
        decisions: "same decided ladder and chip-tier evidence as the am3-AML \
            row (same BM1362 chip family; transfer fn row 16b).",
    },
    ModelThermalDefaults {
        platform: crate::supervisor::SupervisorPlatform::Cv1835,
        models: "Sophgo CV1835 (S19j Pro / S19k Pro / S19 XP / S19j XP / T21 / S21+ Hydro)",
        board_target_c: 55.0,
        board_hot_c: 65.0,
        board_panic_c: 70.0,
        chip_hot_c: Some(93.0),
        chip_panic_c: Some(100.0),
        min_fans: 1,
        fan_min_pwm: 10,
        fan_max_pwm: 30,
        decisions: "conservative home-cap ladder matching am3-AML/BM136x-BM1370 \
            silicon families (fan_min_pwm 10, fan_max_pwm 30 cap; hydro variants \
            enforce external-loop cut ladder with zero chassis fans).",
    },
    ModelThermalDefaults {
        platform: crate::supervisor::SupervisorPlatform::Unknown,
        models: "unregistered board targets (baseline, fail-closed)",
        board_target_c: 55.0,
        board_hot_c: 65.0,
        board_panic_c: 70.0,
        chip_hot_c: None,
        chip_panic_c: None,
        min_fans: 1,
        fan_min_pwm: 10,
        fan_max_pwm: 30,
        decisions: "BASELINE row — the ladder every code default must equal. \
            The supervisor is NOT armed on Unknown targets \
            (`supervisor_default_enabled`), so `[thermal] dangerous_temp_c` IS the \
            cutting threshold here (X1 trace) and no sibling model's thermal policy \
            is inherited. chip tiers None: nothing is established for an \
            unregistered board.",
    },
];

/// The decided default-thermal row for a platform (exact match; the
/// `Unknown` row is the baseline). Panics only on a table-construction bug
/// (pinned by `t5_table_covers_every_supervisor_platform`).
pub fn model_thermal_defaults(
    platform: crate::supervisor::SupervisorPlatform,
) -> &'static ModelThermalDefaults {
    MODEL_THERMAL_DEFAULTS
        .iter()
        .find(|row| row.platform == platform)
        .expect("MODEL_THERMAL_DEFAULTS covers every SupervisorPlatform (pinned by test)")
}

#[cfg(test)]
mod t5_model_default_table_tests {
    use super::*;
    use crate::supervisor::SupervisorPlatform;

    /// The table has exactly one row per `SupervisorPlatform` variant — no
    /// platform may carry drifted (or missing) defaults.
    #[test]
    fn t5_table_covers_every_supervisor_platform() {
        for platform in [
            SupervisorPlatform::Am1S9,
            SupervisorPlatform::Am1C43,
            SupervisorPlatform::Am1Bm1391,
            SupervisorPlatform::Am2Bm1396,
            SupervisorPlatform::Am2Zynq,
            SupervisorPlatform::Am3Aml,
            SupervisorPlatform::Am3Bb,
            SupervisorPlatform::Cv1835,
            SupervisorPlatform::Unknown,
        ] {
            let matches = MODEL_THERMAL_DEFAULTS
                .iter()
                .filter(|row| row.platform == platform)
                .count();
            assert_eq!(matches, 1, "exactly one decided row for {platform:?}");
            assert_eq!(model_thermal_defaults(platform).platform, platform);
        }
    }

    /// Table ↔ supervisor consistency: every row's board tiers, chip tiers
    /// (where established), fan floor/cap and min_fans equal the compiled
    /// `ThermalSupervisorConfig::default()` — the table and the supervisor
    /// layer cannot drift apart.
    #[test]
    fn t5_table_matches_the_compiled_supervisor_defaults() {
        let sup = crate::supervisor::ThermalSupervisorConfig::default();
        for row in MODEL_THERMAL_DEFAULTS {
            assert_eq!(row.board_target_c, sup.board_target_c, "{:?}", row.platform);
            assert_eq!(row.board_hot_c, sup.board_hot_c, "{:?}", row.platform);
            assert_eq!(row.board_panic_c, sup.board_panic_c, "{:?}", row.platform);
            assert_eq!(row.min_fans, sup.min_fans, "{:?}", row.platform);
            assert_eq!(row.fan_min_pwm, sup.fan_min_pwm, "{:?}", row.platform);
            assert_eq!(row.fan_max_pwm, sup.fan_max_pwm, "{:?}", row.platform);
            if let (Some(hot), Some(panic)) = (row.chip_hot_c, row.chip_panic_c) {
                assert_eq!(hot, sup.chip_hot_c, "{:?}", row.platform);
                assert_eq!(panic, sup.chip_panic_c, "{:?}", row.platform);
            } else {
                assert!(
                    row.chip_hot_c.is_none() && row.chip_panic_c.is_none(),
                    "{:?}: chip tiers are both-established or both-None",
                    row.platform
                );
            }
        }
    }

    /// Table ↔ profile consistency: the baseline (Unknown) row equals the
    /// compiled `ThermalProfile::default()` ladder, and the effective floor
    /// reconciles against the row's own cap (per-platform caps keep
    /// winning).
    #[test]
    fn t5_baseline_row_matches_the_profile_defaults() {
        let baseline = model_thermal_defaults(SupervisorPlatform::Unknown);
        let profile = ThermalProfile::default();
        assert_eq!(baseline.board_target_c, f32::from(profile.target_temp_c));
        assert_eq!(baseline.board_hot_c, f32::from(profile.hot_temp_c));
        assert_eq!(baseline.board_panic_c, f32::from(profile.dangerous_temp_c));
        // The profile struct's documented RE-005 floor (51) reconciles to
        // the row's PWM-30 cap; the row's own decided floor is 10.
        assert_eq!(
            effective_fan_min_pwm(profile.fan_min_pwm, baseline.fan_max_pwm),
            baseline.fan_max_pwm
        );
        assert_eq!(
            effective_fan_min_pwm(baseline.fan_min_pwm, baseline.fan_max_pwm),
            baseline.fan_min_pwm
        );
    }

    /// The chip-die tiers are established ONLY where the multi-vendor
    /// transfer-function evidence exists (row 16b: BM1362/66/68), never for
    /// the pre-Synopsys families (BM1387/1391/1393/1396 — no W4 hit).
    #[test]
    fn t5_chip_tiers_established_only_where_the_transfer_fn_is_confirmed() {
        let established = [
            SupervisorPlatform::Am2Zynq,
            SupervisorPlatform::Am3Aml,
            SupervisorPlatform::Am3Bb,
            SupervisorPlatform::Cv1835,
        ];
        for row in MODEL_THERMAL_DEFAULTS {
            let is_established = row.chip_hot_c.is_some();
            assert_eq!(
                is_established,
                established.contains(&row.platform),
                "{:?}: chip-tier establishment must match the W4/row-16b evidence",
                row.platform
            );
        }
    }

    /// The named opt-out profiles are recorded in the table's decisions —
    /// an operator-selectable envelope is a documented exception, never a
    /// silent second default (the T5/X1 drift this table replaces).
    #[test]
    fn t5_documented_opt_out_profiles_are_recorded_in_the_table() {
        let industrial = ThermalProfile::s19j_pro_industrial();
        let am2 = model_thermal_defaults(SupervisorPlatform::Am2Zynq);
        assert!(am2.decisions.contains("60/80/90"), "industrial ladder");
        assert!(am2.decisions.contains("60/75/85"), "hacker ladder");
        // And the opt-outs are NOT the row default (the row stays 55/65/70):
        assert_ne!(
            f32::from(industrial.dangerous_temp_c),
            am2.board_panic_c,
            "the industrial opt-out must never leak into the decided default"
        );
    }
}

/// BTU conversion factor (watts to BTU/h).
pub const WATTS_TO_BTU: f32 = 3.412;

/// Convert watts to BTU/h.
pub fn watts_to_btu(watts: u32) -> u32 {
    (watts as f32 * WATTS_TO_BTU) as u32
}

/// Estimate monthly electricity cost.
pub fn monthly_cost(watts: u32, rate_per_kwh: f32) -> f32 {
    watts as f32 * 24.0 * 30.0 * rate_per_kwh / 1000.0
}

/// Estimate daily electricity cost.
pub fn daily_cost(watts: u32, rate_per_kwh: f32) -> f32 {
    watts as f32 * 24.0 * rate_per_kwh / 1000.0
}

#[cfg(test)]
mod amlogic_tach_policy_tests {
    use super::*;

    #[test]
    fn required_airflow_floor_never_allows_an_energized_zero_command() {
        let mut profile = ThermalProfile {
            fan_min_pwm: 0,
            fan_max_pwm: 30,
            ..Default::default()
        };
        enforce_required_airflow_pwm(&mut profile, 10).unwrap();
        assert_eq!(profile.fan_min_pwm, 10);
        assert_eq!(profile.fan_max_pwm, 30);
    }

    #[test]
    fn required_airflow_floor_refuses_a_maximum_below_capability() {
        let mut profile = ThermalProfile {
            fan_min_pwm: 0,
            fan_max_pwm: 9,
            ..Default::default()
        };
        assert_eq!(
            enforce_required_airflow_pwm(&mut profile, 10),
            Err(RequiredAirflowRefusal {
                required_min_pwm: 10,
                configured_max_pwm: 9,
            })
        );
        assert_eq!(profile.fan_min_pwm, 0);
        assert_eq!(profile.fan_max_pwm, 9);
    }

    #[test]
    fn non_amlogic_platforms_are_never_clamped() {
        let mut p = ThermalProfile::hacker(); // fan_max_pwm = 100
        let policy = enforce_amlogic_tach_safety_policy(&mut p, false, false);
        assert_eq!(policy, AmlogicTachPolicy::Allowed);
        assert_eq!(p.fan_max_pwm, 100, "non-Amlogic profiles must be unchanged");
    }

    #[test]
    fn amlogic_balanced_or_below_passes_through() {
        let mut p = ThermalProfile::home_quiet(); // 30
        let policy = enforce_amlogic_tach_safety_policy(&mut p, true, false);
        assert_eq!(policy, AmlogicTachPolicy::Allowed);
        assert_eq!(p.fan_max_pwm, 30);

        // Edge case: exactly Balanced cap.
        let mut p = ThermalProfile {
            fan_max_pwm: 64,
            ..Default::default()
        };
        let policy = enforce_amlogic_tach_safety_policy(&mut p, true, false);
        assert_eq!(policy, AmlogicTachPolicy::Allowed);
        assert_eq!(p.fan_max_pwm, 64);
    }

    #[test]
    fn amlogic_advanced_clamps_to_balanced_without_override() {
        let mut p = ThermalProfile::hacker(); // 100
        let policy = enforce_amlogic_tach_safety_policy(&mut p, true, false);
        assert_eq!(
            policy,
            AmlogicTachPolicy::ClampedToBalanced {
                requested_cap: 100,
                applied_cap: 64,
            }
        );
        assert_eq!(
            p.fan_max_pwm, 64,
            "Advanced (PWM 100) clamps to Balanced (PWM 64)"
        );
    }

    #[test]
    fn amlogic_hashratemax_clamps_to_balanced_without_override() {
        // legacy HashrateMax cap (127) — should still clamp.
        let mut p = ThermalProfile {
            fan_max_pwm: 127,
            ..Default::default()
        };
        let policy = enforce_amlogic_tach_safety_policy(&mut p, true, false);
        assert_eq!(
            policy,
            AmlogicTachPolicy::ClampedToBalanced {
                requested_cap: 127,
                applied_cap: 64,
            }
        );
        assert_eq!(p.fan_max_pwm, 64);
    }

    #[test]
    fn amlogic_advanced_passes_through_with_explicit_override() {
        let mut p = ThermalProfile::hacker();
        let policy = enforce_amlogic_tach_safety_policy(&mut p, true, true);
        assert_eq!(policy, AmlogicTachPolicy::Allowed);
        assert_eq!(
            p.fan_max_pwm, 100,
            "explicit accept-degraded-tach must preserve Advanced cap"
        );
    }

    #[test]
    fn clamp_lowers_fan_min_if_it_exceeds_new_max() {
        let mut p = ThermalProfile {
            fan_max_pwm: 100,
            fan_min_pwm: 90,
            ..Default::default()
        };
        let policy = enforce_amlogic_tach_safety_policy(&mut p, true, false);
        assert!(matches!(
            policy,
            AmlogicTachPolicy::ClampedToBalanced { .. }
        ));
        assert_eq!(p.fan_max_pwm, 64);
        assert_eq!(p.fan_min_pwm, 64, "fan_min_pwm must not exceed new max");
    }

    // -- THERMAL-2: the daemon's "effective ceiling" derivation (the single u8
    // it now applies to EVERY am3-aml fan command) is exactly the post-policy
    // `fan_max_pwm`. This pins the contract the serial-mining loop relies on. --
    fn effective_ceiling(
        configured_max: u8,
        configured_min: u8,
        is_amlogic: bool,
        accept: bool,
    ) -> u8 {
        let mut p = ThermalProfile {
            fan_max_pwm: configured_max,
            fan_min_pwm: configured_min,
            ..Default::default()
        };
        let _ = enforce_amlogic_tach_safety_policy(&mut p, is_amlogic, accept);
        p.fan_max_pwm
    }

    #[test]
    fn thermal2_effective_ceiling_matches_daemon_contract() {
        // Amlogic, no override: >64 clamps to 64; <=64 untouched.
        assert_eq!(
            effective_ceiling(100, 10, true, false),
            64,
            "Advanced clamps to Balanced"
        );
        assert_eq!(
            effective_ceiling(127, 10, true, false),
            64,
            "HashrateMax clamps to Balanced"
        );
        assert_eq!(
            effective_ceiling(30, 10, true, false),
            30,
            "home cap untouched (cut-hash-before-noise preserved)"
        );
        assert_eq!(
            effective_ceiling(64, 10, true, false),
            64,
            "exactly Balanced untouched"
        );
        // Amlogic, operator override: configured cap preserved.
        assert_eq!(
            effective_ceiling(100, 10, true, true),
            100,
            "override preserves Advanced"
        );
        // Non-Amlogic: never clamped regardless.
        assert_eq!(
            effective_ceiling(100, 10, false, false),
            100,
            "non-Amlogic unchanged"
        );
        // The effective ceiling never EXCEEDS the configured max (only lowers).
        for max in [0u8, 10, 30, 64, 65, 100, 127, 255] {
            assert!(
                effective_ceiling(max, 0, true, false) <= max,
                "effective ceiling must only ever LOWER the configured max ({max})"
            );
        }
    }
}

#[cfg(test)]
mod t4_x1_default_floor_and_panic_tests {
    use super::*;

    // -- T4: a zero fan floor can no longer silently ship ---------------

    #[test]
    fn t4_struct_defaults_carry_a_nonzero_fan_floor() {
        assert_eq!(
            ThermalProfile::default().fan_min_pwm,
            51,
            "the documented RE-005 floor (51) replaces the silent 0-percent default"
        );
        assert_ne!(ThermalProfile::hacker().fan_min_pwm, 0);
        assert_ne!(ThermalProfile::home_quiet().fan_min_pwm, 0);
        assert_ne!(ThermalProfile::s19j_pro_industrial().fan_min_pwm, 0);
    }

    /// The mandatory am2 home-unit quiet cap (PWM 30) always wins over the
    /// new 51 floor: the effective floor is min(floor, cap).
    #[test]
    fn t4_home_unit_cap_wins_over_the_new_floor() {
        assert_eq!(effective_fan_min_pwm(51, 30), 30);
        assert_eq!(
            effective_fan_min_pwm(
                ThermalProfile::default().fan_min_pwm,
                ThermalProfile::default().fan_max_pwm
            ),
            30,
            "default profile (floor 51, home cap 30) must reconcile to 30"
        );
        // A configured floor below the cap is honored unchanged.
        assert_eq!(effective_fan_min_pwm(10, 30), 10);
        // Degenerate inputs stay inside the 0-100 fan_ctrl scale.
        assert_eq!(effective_fan_min_pwm(255, 255), 100);
        assert_eq!(effective_fan_min_pwm(255, 30), 30);
    }

    /// The pure reconciliation equals the contract `ThermalController::new`
    /// enforces on the profile it is handed (floor ≤ cap after the 0-100
    /// clamp). The controller-level pin of the DEFAULT profile lives in
    /// `controller.rs` (`t4_controller_normalizes_the_default_floor_to_the_cap`),
    /// where the normalized profile is inspectable.
    #[test]
    fn t4_reconciliation_matches_the_controller_contract() {
        for (floor, cap) in [
            (0u8, 30u8),
            (10, 30),
            (51, 30),
            (51, 80),
            (51, 100),
            (90, 64),
            (100, 100),
            (127, 30),
            (255, 255),
        ] {
            assert_eq!(
                effective_fan_min_pwm(floor, cap),
                floor.min(PWM_FAN_CTRL_MAX).min(cap.min(PWM_FAN_CTRL_MAX)),
                "({floor}, {cap})"
            );
        }
    }

    // -- X1: ONE board-panic authority (the supervisor, RE-005) ---------

    #[test]
    fn x1_profile_panic_default_is_unified_with_the_supervisor_authority() {
        let supervisor_panic =
            crate::supervisor::ThermalSupervisorConfig::default().board_panic_c;
        assert_eq!(supervisor_panic, 70.0);
        assert_eq!(
            ThermalProfile::default().dangerous_temp_c as f32,
            supervisor_panic,
            "the profile default must equal the supervisor board-panic authority (X1)"
        );
        assert_eq!(
            ThermalProfile::home_quiet().dangerous_temp_c as f32,
            supervisor_panic,
            "the home profile already sat at the unified value"
        );
    }

    /// X1 follow-up: the default is BOUND to the supervisor authority
    /// constant by construction — the profile reads the same exported const
    /// the supervisor's `default_board_panic()` returns, not a coincidental
    /// second literal. Changing the authority without re-binding the profile
    /// fails here.
    #[test]
    fn x1_defaults_bind_by_construction_to_the_authority_constant() {
        use crate::supervisor::BOARD_PANIC_CUT_AUTHORITY_C;
        assert_eq!(
            crate::supervisor::ThermalSupervisorConfig::default().board_panic_c,
            BOARD_PANIC_CUT_AUTHORITY_C,
            "the supervisor default must read the authority constant"
        );
        assert_eq!(
            ThermalProfile::default().dangerous_temp_c as f32,
            BOARD_PANIC_CUT_AUTHORITY_C,
            "the profile default must derive from the authority constant"
        );
        assert_eq!(
            ThermalProfile::home_quiet().dangerous_temp_c as f32,
            BOARD_PANIC_CUT_AUTHORITY_C,
            "the home profile must derive from the authority constant"
        );
    }

    /// X1 follow-up: the named effective board cut = min(knob, supervisor
    /// panic) when the supervisor is armed, and the knob alone when it is
    /// not (the per-platform plumbing trace, expressed as one contract).
    #[test]
    fn x1_effective_cut_is_min_with_the_supervisor_panic_when_armed() {
        use crate::supervisor::effective_board_panic_c;
        // Operator knob ABOVE the panic: the supervisor authority wins —
        // the knob is an upper bound only (the pre-X1 dead-knob trap).
        assert_eq!(effective_board_panic_c(80, true, 70.0), 70.0);
        assert_eq!(effective_board_panic_c(85, true, 70.0), 70.0);
        // Operator knob BELOW the panic: tightening is honored (cuts first).
        assert_eq!(effective_board_panic_c(65, true, 70.0), 65.0);
        // Equal: identical either way.
        assert_eq!(effective_board_panic_c(70, true, 70.0), 70.0);
        // Supervisor not armed (unknown platform / explicit opt-out): the
        // knob IS the cutting threshold (controller EmergencyShutdown).
        assert_eq!(effective_board_panic_c(80, false, 70.0), 80.0);
        assert_eq!(effective_board_panic_c(70, false, 70.0), 70.0);
    }
}
