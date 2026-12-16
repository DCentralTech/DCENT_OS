//! Cooling-mode profile switching arbiter ( / R1 tier 2, 2026-10-08).
//!
//! VNish-parity axis 5: settings track cooling conditions. This module is the
//! hysteresis-bounded profile RE-SELECTION FSM that maps
//! (declared medium × supervisor thermal class × hydro coolant band) → one of
//! the four ordinal product preset slugs, executed by the caller through the
//! existing `AutoTunerCommand::ApplySiliconProfile` path (announcement +
//! single-action revert). Design of record:
//! .
//!
//! # Two-tier shape (binding, ADJ-9)
//!
//! - **Tier 1** (existing, unchanged) is the ATM frequency-ceiling response
//!   to the supervisor's thermal class (`FrequencyLimitSource::AtmStep`).
//! - **Tier 2** (this module) switches **PROFILE SLUGS ONLY**. The cooling
//!   MEDIUM is operator-declared FOREVER: the only automatic medium movement
//!   is the fail-safe external-loop → air-managed fallback. The FSM has NO
//!   path from detection evidence (fan-tach impossibility S3, thermal
//!   trajectory shape S4) to a medium grant — those signals are
//!   challenge/corroboration-only, and [`CoolingSwitchTick`] structurally
//!   carries no detection field at all, so the class of grant cannot be
//!   expressed (test-pinned).
//!
//! # Safety contract (do not regress)
//!
//! - **DEFAULT-OFF.** `CoolingSwitchConfig::default().auto_profile_switch ==
//!   false` ⇒ the arbiter is never constructed by an honest caller and a
//!   constructed-but-disabled arbiter emits ZERO actions and persists
//!   NOTHING — byte-identical daemon behavior (test-pinned).
//! - **Air/undeclared NEVER auto-reaches an external-loop posture.** The only
//!   road to [`EffectiveCooling::ExternalLoop`] is a declared external-loop
//!   medium AND the operator gate (`ImmersionConfig::enabled`, i.e. an armed
//!   `ImmersionDecision` with `fans_bypassed()`) — see
//!   [`derive_effective_cooling`]. That composes exactly today's static
//!   opt-in: a registry-default medium row alone (C8-F9's hydro leg —
//!   `fan_bypass_permitted(Some(Hydro)) == true` with no `enabled`-style
//!   flag) still boots fans-managed, because the GRANT is the decision, not
//!   the bypass predicate (test-pinned over {Air, None, Hydro, Immersion} ×
//!   {enabled=false, registry-default-only}).
//! - **Boot-restore authority hole closed (C8-F10, binding).** The persisted
//!   record carries ONLY the oscillation budget/latch/dwell. The effective
//!   medium is re-derived from (config-backed decision + declared medium) at
//!   construction (always [`EffectiveCooling::AirManaged`] pre-first-tick)
//!   and again at EVERY tick — a state file that once recorded an
//!   ExternalLoop session can never resurrect it; an operator who disabled
//!   the gate while the unit was down boots air-managed within one tick
//!   (test-pinned).
//! - **Oscillation bound.** Minimum dwell between slug switches (default
//!   900 s, matching the ATM post-ramp grace), budget ≤ 4 switches/hour;
//!   a 5th attempt latches `oscillation_latched` → frozen at the
//!   most-conservative slug until operator reset or the 24 h cooldown.
//!   Budget + latch persist across reboots (`/data/dcent/cooling_switch.json`,
//!   stage→fsync→atomic-replace via `dcentrald_common::atomic_file`) so a
//!   reboot cannot bypass the bound (test-pinned).
//! - **Tier-2 switches reset the tier-1 ceiling.** Every
//!   [`CoolingSwitchAction::SwitchProfile`] carries
//!   `reset_atm_step_ceiling == true`: the caller must clear the AtmStep
//!   slot (`max_freq_mhz = None`) so no stale ceiling from the previous
//!   profile survives. Slug movement is policy-only: it can never raise
//!   voltage or exceed the operator's nominal frequency — those clamps live
//!   in the existing dispatcher/PVT-envelope contract, and step-UP is
//!   bounded by the operator's configured nominal slug (never passed,
//!   test-pinned).
//!
//! # Constants are DCENT-authored (C2-F2 oracle rule)
//!
//! The stock hydro corpus (derate→sleep→stop ladder, `pid_target_temp = 50`)
//! is oracle-class: direction corroboration only. The shipped numbers —
//! 900 s dwell, 4/hour, 24 h latch cooldown, slug ladder order — are ours,
//! chosen to match the ATM grace the supervisor already ships.

use serde::{Deserialize, Serialize};

use dcentrald_common::cooling_medium::{
    fan_bypass_permitted, CoolingClass, CoolingMedium,
};

/// Default durable store path for the oscillation budget (selfcal-store
/// pattern: stage → fsync → atomic replace; parent provisioning is the
/// caller's responsibility per `dcentrald_common::atomic_file`).
pub const DEFAULT_STORE_PATH: &str = "/data/dcent/cooling_switch.json";

/// Schema tag of the persisted budget record (refused on mismatch).
pub const BUDGET_RECORD_SCHEMA: u32 = 1;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// `[thermal.cooling_switch]` configuration. **Default-off**: with
/// `auto_profile_switch == false` (the default) the daemon constructs no
/// arbiter, emits zero `ApplySiliconProfile` commands from this path, and
/// writes no store — byte-identical to the pre-feature daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoolingSwitchConfig {
    /// **Default false.** Explicit operator opt-in to tier-2 automatic
    /// profile re-selection. When false the arbiter (if constructed at all)
    /// is dormant: zero actions, zero persistence.
    #[serde(default)]
    pub auto_profile_switch: bool,

    /// Operator's configured nominal slug — the ceiling tier 2 NEVER steps
    /// past on a step-up. `None` (default) resolves to the most conservative
    /// bound (`quiet_home`), i.e. step-up is fully disabled until the
    /// operator declares headroom. Accepted labels: `quiet_home`,
    /// `balanced_home`, `efficiency_max`, `hashrate_max`, `watt_cap`.
    /// `watt_cap` bounds step-up at `hashrate_max` (tier 2 never auto-enters
    /// a power-target preset); `advanced_manual` (or any unrecognized label)
    /// makes the arbiter decline switching entirely — an operator-tuned
    /// manual profile must not be clobbered.
    #[serde(default)]
    pub nominal_slug: Option<String>,

    /// Maximum automatic slug switches per rolling hour. Default 4;
    /// validated to [2, 12] by [`Self::validate`].
    #[serde(default = "default_max_switches_per_hour")]
    pub max_switches_per_hour: u32,

    /// Minimum dwell between slug switches (seconds). Default 900 (matches
    /// the supervisor's ATM post-ramp grace); validated to [300, 3600] by
    /// [`Self::validate`].
    #[serde(default = "default_min_dwell_s")]
    pub min_dwell_s: u32,

    /// How long the oscillation latch stays frozen before the automatic
    /// 24 h cooldown releases it (seconds). Default 86 400.
    #[serde(default = "default_latch_cooldown_s")]
    pub latch_cooldown_s: u64,
}

fn default_max_switches_per_hour() -> u32 {
    4
}
fn default_min_dwell_s() -> u32 {
    900
}
fn default_latch_cooldown_s() -> u64 {
    86_400
}

impl Default for CoolingSwitchConfig {
    fn default() -> Self {
        Self {
            auto_profile_switch: false,
            nominal_slug: None,
            max_switches_per_hour: default_max_switches_per_hour(),
            min_dwell_s: default_min_dwell_s(),
            latch_cooldown_s: default_latch_cooldown_s(),
        }
    }
}

impl CoolingSwitchConfig {
    /// Range-validate the operator-tunable knobs. Mirrors the autotuner-side
    /// clamps (`auto_profile_switch_max_per_hour` ∈ [2, 12],
    /// `auto_profile_switch_min_dwell_s` ∈ [300, 3600]) so both config
    /// surfaces agree.
    pub fn validate(&self) -> Result<(), String> {
        if !(2..=12).contains(&self.max_switches_per_hour) {
            return Err(format!(
                "thermal.cooling_switch.max_switches_per_hour ({}) must be in [2, 12]",
                self.max_switches_per_hour
            ));
        }
        if !(300..=3600).contains(&self.min_dwell_s) {
            return Err(format!(
                "thermal.cooling_switch.min_dwell_s ({}) must be in [300, 3600]",
                self.min_dwell_s
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Slugs + selection table inputs
// ---------------------------------------------------------------------------

/// The ordinal product preset slugs tier 2 may select among, ordered
/// conservative → aggressive (lower index = less power = cooler).
///
/// `watt_cap` and `advanced_manual` are deliberately NOT tier-2 slugs:
/// `watt_cap` is a Power-mode target the FSM never auto-enters (it only
/// bounds step-up), and `advanced_manual` is operator-tuned manual policy
/// that disables tier-2 switching entirely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CoolingProfileSlug {
    /// `quiet_home` — lowest power, the conservative floor.
    QuietHome,
    /// `balanced_home`.
    BalancedHome,
    /// `efficiency_max`.
    EfficiencyMax,
    /// `hashrate_max`.
    HashrateMax,
}

impl CoolingProfileSlug {
    /// Exact-match label (`"quiet_home"` … `"hashrate_max"`); anything else
    /// (including `watt_cap`/`advanced_manual`, deliberately) → `None`.
    pub fn parse_label(label: &str) -> Option<Self> {
        match label {
            "quiet_home" => Some(Self::QuietHome),
            "balanced_home" => Some(Self::BalancedHome),
            "efficiency_max" => Some(Self::EfficiencyMax),
            "hashrate_max" => Some(Self::HashrateMax),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::QuietHome => "quiet_home",
            Self::BalancedHome => "balanced_home",
            Self::EfficiencyMax => "efficiency_max",
            Self::HashrateMax => "hashrate_max",
        }
    }

    /// One slug toward the conservative floor (saturating at `quiet_home`).
    pub const fn step_down(self) -> Self {
        match self {
            Self::QuietHome => Self::QuietHome,
            Self::BalancedHome => Self::QuietHome,
            Self::EfficiencyMax => Self::BalancedHome,
            Self::HashrateMax => Self::EfficiencyMax,
        }
    }

    /// One slug toward the nominal bound, saturating at `bound`.
    pub const fn step_up_bounded(self, bound: Self) -> Self {
        match self {
            Self::QuietHome => match bound {
                Self::QuietHome => Self::QuietHome,
                _ => Self::BalancedHome,
            },
            Self::BalancedHome => match bound {
                Self::QuietHome | Self::BalancedHome => Self::BalancedHome,
                _ => Self::EfficiencyMax,
            },
            Self::EfficiencyMax => match bound {
                Self::HashrateMax => Self::HashrateMax,
                _ => Self::EfficiencyMax,
            },
            Self::HashrateMax => Self::HashrateMax,
        }
    }

    /// The conservative floor — where the oscillation latch freezes and where
    /// the fail-safe fallback re-lands.
    pub const FLOOR: Self = Self::QuietHome;
}

/// The operator's nominal-slug policy resolved from
/// `CoolingSwitchConfig::nominal_slug`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NominalProfilePolicy {
    /// Ordinal nominal: step-up may climb to (but never past) this slug.
    Slug(CoolingProfileSlug),
    /// `watt_cap` nominal: an explicit power-target policy. Tier 2 never
    /// auto-enters `watt_cap`; the step-up bound is `hashrate_max`.
    WattCap,
    /// `advanced_manual` / unrecognized / absent-with-headroom: tier-2
    /// switching is DISABLED (an unrecognized label is never guessed into a
    /// bound; the default `None` maps here with the floor bound so a bare
    /// `auto_profile_switch = true` yields step-DOWN only, never step-up).
    Manual {
        /// The step-up bound to hold while switching is limited to
        /// step-down + floor.
        bound: CoolingProfileSlug,
    },
}

impl NominalProfilePolicy {
    /// Resolve the policy from the configured nominal-slug label.
    pub fn resolve(configured: Option<&str>) -> Self {
        match configured {
            Some(label) => match CoolingProfileSlug::parse_label(label) {
                Some(slug) => Self::Slug(slug),
                None => match label {
                    // Explicit power-target nominal: bound at hashrate_max,
                    // never auto-enter watt_cap itself.
                    "watt_cap" => Self::WattCap,
                    // advanced_manual or any unrecognized label: decline
                    // automatic switching entirely.
                    _ => Self::Manual {
                        bound: CoolingProfileSlug::FLOOR,
                    },
                },
            },
            // Unset: the most conservative bound — step-up disabled until
            // the operator declares headroom.
            None => Self::Slug(CoolingProfileSlug::FLOOR),
        }
    }

    /// The slug step-up may climb to (never past).
    pub const fn step_up_bound(self) -> CoolingProfileSlug {
        match self {
            Self::Slug(slug) => slug,
            Self::WattCap => CoolingProfileSlug::HashrateMax,
            Self::Manual { bound } => bound,
        }
    }

    /// True when automatic slug switching is permitted at all.
    pub const fn switching_permitted(self) -> bool {
        !matches!(self, Self::Manual { .. })
    }
}

/// Supervisor thermal-class summary the arbiter consumes (tier 1's output,
/// derived by the caller from `SupervisorAction`s).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermalSwitchClass {
    /// Cool band + post-grace (supervisor emitted `RequestProfileStepUp`).
    Cool,
    /// Within the target band.
    Nominal,
    /// Hot band (supervisor emitted `RequestProfileStepDown`).
    Hot,
    /// Panic/hash-cut territory (board/chip panic, hydro panic, flow loss).
    Panic,
}

/// Hydro coolant band (supervisor summary; consulted only when the effective
/// medium is Hydro — an immersion rig has no coolant sensors to consult).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydroBand {
    /// Inlet below the warm-derate band and differential healthy.
    Healthy,
    /// Inlet at/above `hydro_inlet_derate_c` (default 45 °C) but below the
    /// panic cut (50 °C) — derate territory.
    Warm,
    /// Inlet at/above the panic cut — hash already cut fail-closed by the
    /// supervisor (tier 1); tier 2 lands at the floor.
    Hot,
    /// Flow loss / reversal — hash already cut fail-closed (tier 1).
    FlowLoss,
    /// Feed missing or stale while hydro is configured — hash already cut
    /// fail-closed (tier 1).
    NoFeed,
}

// ---------------------------------------------------------------------------
// Effective cooling + the grant gate
// ---------------------------------------------------------------------------

/// The effective cooling posture of the unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveCooling {
    /// Fans stay managed (air, undeclared, or a refused/disabled gate).
    AirManaged,
    /// Fan management bypassed under an armed external-loop medium.
    ExternalLoop { medium: CoolingMedium },
}

/// Derive the effective cooling posture from (declared medium, armed
/// immersion decision). PURE and LOAD-BEARING: this is the ONLY construction
/// path to [`EffectiveCooling::ExternalLoop`] in the crate, and it requires
/// BOTH
///
/// 1. an explicitly DECLARED external-loop medium (`Some(Hydro)` /
///    `Some(Immersion)` — `Some(Air)` and `None` never qualify), AND
/// 2. the operator gate holding: an armed `ImmersionDecision` with
///    `fans_bypassed()` (i.e. `ImmersionConfig::enabled == true`, plus the
///    air-cooled acknowledgement when the platform looks air-cooled).
///
/// This closes the C8-F9 hydro leg: `fan_bypass_permitted(Some(Hydro))` is
/// true (the predicate consults only the declaration), but the GRANT is the
/// decision — a registry-default hydro row with no operator `enabled` act
/// derives `AirManaged` here and boots fans-managed. No detection signal
/// (S3 tach impossibility, S4 trajectory shape) is an input to this
/// function, structurally demoting detection to corroboration-only.
pub fn derive_effective_cooling(
    declared: Option<CoolingMedium>,
    decision: crate::immersion::ImmersionDecision,
) -> EffectiveCooling {
    if decision.fans_bypassed() && fan_bypass_permitted(declared) {
        // fan_bypass_permitted is true only for a declared external-loop
        // medium, so this unwrap-free mapping is total.
        match declared {
            Some(medium) if medium.cooling_class() == CoolingClass::ExternalLoop => {
                EffectiveCooling::ExternalLoop { medium }
            }
            _ => EffectiveCooling::AirManaged,
        }
    } else {
        EffectiveCooling::AirManaged
    }
}

// ---------------------------------------------------------------------------
// Tick input / actions
// ---------------------------------------------------------------------------

/// One arbiter tick. Note the ABSENCE of detection fields (fan tach,
/// trajectory shape): there is deliberately no input path from detection
/// evidence to a medium grant (R1 §1 authority classes, test-pinned).
#[derive(Debug, Clone, Copy)]
pub struct CoolingSwitchTick {
    /// Unix seconds of this tick (drives dwell/budget/latch clocks).
    pub now_unix_s: u64,
    /// S1/S2 declared medium (operator config / registry row). `None` =
    /// undeclared.
    pub declared_medium: Option<CoolingMedium>,
    /// The CURRENTLY-ARMED immersion decision (the operator gate) as
    /// re-evaluated by the controller/supervisor arming path.
    pub immersion_decision: crate::immersion::ImmersionDecision,
    /// Supervisor thermal-class summary (tier-1 output).
    pub thermal_class: ThermalSwitchClass,
    /// Hydro coolant-band summary (consulted only on Hydro).
    pub hydro_band: HydroBand,
}

/// Why a slug switch (or latch event) fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchReason {
    /// Hot thermal class — one slug down.
    ThermalHot,
    /// Panic class — conservative floor.
    ThermalPanic,
    /// Cool + post-grace — one slug up, bounded by nominal.
    ThermalCoolRecovery,
    /// Hydro warm derate band — one slug down (advisory rung BEFORE the
    /// panic cut; direction corroborated by the stock derate ladder only).
    HydroWarmBand,
    /// Hydro hot / flow-loss / no-feed — floor (hash already cut by tier 1).
    HydroHotBand,
    HydroFlowLossBand,
    HydroNoFeedBand,
    /// Operator medium act — immediate re-selection under the new medium.
    MediumChange,
    /// Fail-safe external-loop → air fallback — conservative floor.
    FailSafeFallback,
    /// Oscillation latch engaged — frozen at the conservative floor.
    LatchFreeze,
    /// Latch released (24 h cooldown) — conservative re-selection.
    LatchRelease,
}

/// What the arbiter decided this tick. The caller (daemon wiring) maps:
/// `SwitchProfile` → announcement + single-action revert + the existing
/// `ApplySiliconProfile` dispatch + AtmStep ceiling clear;
/// `FailSafeFallbackToAirManaged` / `MediumChanged` → the §2.4 choreography
/// (re-arm controller+supervisor, `CoolingMediumChanged` to the tuner for
/// the selfcal cold recal + AtmStep clear).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CoolingSwitchAction {
    /// The ONLY automatic medium movement: the activation gate stopped
    /// holding while the unit was external-loop (medium redeclared, ack
    /// revoked, decision ≠ fans_bypassed). Fans re-manage, offset drops,
    /// thresholds revert — the caller re-arms `enable_immersion` with the
    /// new decision; the slug re-lands on the conservative floor, all
    /// within this one tick.
    FailSafeFallbackToAirManaged { was_medium: CoolingMedium },
    /// Operator medium act (grant or medium swap): re-arm + selfcal cold
    /// recal choreography (R1 §2.4).
    MediumChanged {
        from: EffectiveCooling,
        to: EffectiveCooling,
    },
    /// Switch the active preset slug. `reset_atm_step_ceiling` is always
    /// `true` — a tier-2 switch must clear the tier-1 AtmStep ceiling so no
    /// stale ceiling from the previous profile survives.
    SwitchProfile {
        from: CoolingProfileSlug,
        to: CoolingProfileSlug,
        reason: SwitchReason,
        /// The slug to restore on the operator's single-action revert.
        single_action_revert_to: CoolingProfileSlug,
        reset_atm_step_ceiling: bool,
    },
    /// The 5th-within-an-hour attempt tripped the oscillation latch: frozen
    /// at the conservative floor until operator reset or the 24 h cooldown.
    OscillationLatched {
        frozen_at: CoolingProfileSlug,
        /// The slug that was active when the latch engaged.
        was: CoolingProfileSlug,
    },
    /// The 24 h latch cooldown expired; switching resumes from the floor.
    LatchCleared { resumed_at: CoolingProfileSlug },
}

// ---------------------------------------------------------------------------
// Persisted budget record (C8-F10: budget/latch/dwell ONLY — never a medium)
// ---------------------------------------------------------------------------

/// The persisted oscillation-budget record. **Deliberately carries ONLY
/// budget/latch/dwell state** (C8-F10, binding): the effective medium is
/// re-derived from config + the declared medium at every boot and tick, so
/// a state file recorded during an ExternalLoop session can never restore
/// an external-loop posture. A stale schema line is refused, not guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoolingSwitchBudgetRecord {
    pub schema: u32,
    pub window_start_unix_s: u64,
    pub switches_this_hour: u32,
    pub last_switch_unix_s: Option<u64>,
    pub oscillation_latched: bool,
    pub latch_at_unix_s: Option<u64>,
}

impl Default for CoolingSwitchBudgetRecord {
    fn default() -> Self {
        Self {
            schema: BUDGET_RECORD_SCHEMA,
            window_start_unix_s: 0,
            switches_this_hour: 0,
            last_switch_unix_s: None,
            oscillation_latched: false,
            latch_at_unix_s: None,
        }
    }
}

impl CoolingSwitchBudgetRecord {
    /// Deterministic key=value text encoding (one field per line; `none`
    /// spells an absent option). Hand-rolled so the thermal crate needs no
    /// JSON dependency; durability comes from
    /// `dcentrald_common::atomic_file` (stage → fsync → atomic replace).
    pub fn to_text(&self) -> String {
        format!(
            "dcent_cooling_switch_budget v{}\n\
             window_start_unix_s={}\n\
             switches_this_hour={}\n\
             last_switch_unix_s={}\n\
             oscillation_latched={}\n\
             latch_at_unix_s={}\n",
            self.schema,
            self.window_start_unix_s,
            self.switches_this_hour,
            self.last_switch_unix_s
                .map(|v| v.to_string())
                .unwrap_or_else(|| "none".to_string()),
            u8::from(self.oscillation_latched),
            self.latch_at_unix_s
                .map(|v| v.to_string())
                .unwrap_or_else(|| "none".to_string()),
        )
    }

    /// Parse the text encoding. Fail-closed: a missing/unknown schema line,
    /// a wrong schema version, or an unparsable field → `None` (the caller
    /// starts from a fresh budget — the safe direction, since a fresh budget
    /// can only be MORE permissive-restricted by the dwell clock, and a
    /// refused record never carries a medium).
    pub fn from_text(text: &str) -> Option<Self> {
        let mut rec = Self::default();
        let mut saw_schema = false;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            // The schema tag line is not a key=value pair; accept both
            // spellings for forward compatibility within v1.
            if let Some(version) = line
                .strip_prefix("dcent_cooling_switch_budget v")
                .or_else(|| line.strip_prefix("dcent_cooling_budget v"))
            {
                if version.trim().parse::<u32>().ok()? != BUDGET_RECORD_SCHEMA {
                    return None;
                }
                saw_schema = true;
                continue;
            }
            let (key, value) = line.split_once('=')?;
            match key {
                "window_start_unix_s" => rec.window_start_unix_s = value.parse().ok()?,
                "switches_this_hour" => rec.switches_this_hour = value.parse().ok()?,
                "last_switch_unix_s" => {
                    rec.last_switch_unix_s = if value == "none" {
                        None
                    } else {
                        Some(value.parse().ok()?)
                    }
                }
                "oscillation_latched" => {
                    rec.oscillation_latched = value.parse::<u8>().ok()? != 0
                }
                "latch_at_unix_s" => {
                    rec.latch_at_unix_s = if value == "none" {
                        None
                    } else {
                        Some(value.parse().ok()?)
                    }
                }
                _ => return None, // unknown field: refuse the whole record
            }
        }
        if !saw_schema {
            return None;
        }
        Some(rec)
    }
}

/// Load the persisted budget record from `path`. `Ok(None)` covers both
/// "no store yet" and "unparsable store" (fail-closed to a fresh budget).
pub fn load_budget_record(path: &std::path::Path) -> std::io::Result<Option<CoolingSwitchBudgetRecord>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(CoolingSwitchBudgetRecord::from_text(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Persist the budget record (stage → fsync → atomic replace). Non-Unix
/// hosts receive the atomic-write `Unsupported` error by contract; the
/// arbiter itself never calls this (the daemon owns the store path).
pub fn store_budget_record(
    path: &std::path::Path,
    record: &CoolingSwitchBudgetRecord,
) -> std::io::Result<()> {
    dcentrald_common::atomic_file::atomic_write(
        path,
        record.to_text().into_bytes(),
        dcentrald_common::atomic_file::AtomicWriteOptions::state_file(4096),
    )
    .map(|_| ())
    .map_err(dcentrald_common::atomic_file::AtomicWriteError::into_io_error)
}

// ---------------------------------------------------------------------------
// Arbiter
// ---------------------------------------------------------------------------

/// Live oscillation-budget state (mirrored into
/// [`CoolingSwitchBudgetRecord`] for persistence).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OscillationBudget {
    window_start_unix_s: u64,
    switches_this_hour: u32,
    last_switch_unix_s: Option<u64>,
    oscillation_latched: bool,
    latch_at_unix_s: Option<u64>,
}

impl From<&CoolingSwitchBudgetRecord> for OscillationBudget {
    fn from(rec: &CoolingSwitchBudgetRecord) -> Self {
        Self {
            window_start_unix_s: rec.window_start_unix_s,
            switches_this_hour: rec.switches_this_hour,
            last_switch_unix_s: rec.last_switch_unix_s,
            oscillation_latched: rec.oscillation_latched,
            latch_at_unix_s: rec.latch_at_unix_s,
        }
    }
}

impl OscillationBudget {
    fn to_record(&self) -> CoolingSwitchBudgetRecord {
        CoolingSwitchBudgetRecord {
            schema: BUDGET_RECORD_SCHEMA,
            window_start_unix_s: self.window_start_unix_s,
            switches_this_hour: self.switches_this_hour,
            last_switch_unix_s: self.last_switch_unix_s,
            oscillation_latched: self.oscillation_latched,
            latch_at_unix_s: self.latch_at_unix_s,
        }
    }
}

/// The tier-2 profile re-selection arbiter. Pure, HAL-free, tick-driven
/// (supervisor pattern): the caller feeds [`CoolingSwitchTick`]s and
/// executes returned actions; the arbiter never touches hardware, channels,
/// or the store.
#[derive(Debug, Clone, PartialEq)]
pub struct CoolingSwitchArbiter {
    config: CoolingSwitchConfig,
    nominal: NominalProfilePolicy,
    /// Re-derived at EVERY tick (and pre-derived `AirManaged` at
    /// construction) — NEVER restored from the persisted record (C8-F10).
    effective: EffectiveCooling,
    active_slug: CoolingProfileSlug,
    budget: OscillationBudget,
}

impl CoolingSwitchArbiter {
    /// Construct the arbiter. `rehydrated_budget` is the persisted
    /// oscillation budget (budget/latch/dwell ONLY — the record type cannot
    /// carry a medium, so boot restoration can never resurrect an
    /// external-loop posture). The effective medium starts `AirManaged` and
    /// is re-derived on the first tick from the live decision — before that
    /// first re-derivation NO fan write can be justified by arbiter state.
    pub fn new(
        config: CoolingSwitchConfig,
        rehydrated_budget: Option<CoolingSwitchBudgetRecord>,
    ) -> Self {
        let nominal = NominalProfilePolicy::resolve(config.nominal_slug.as_deref());
        let budget = rehydrated_budget
            .map(|rec| OscillationBudget::from(&rec))
            .unwrap_or(OscillationBudget {
                window_start_unix_s: 0,
                switches_this_hour: 0,
                last_switch_unix_s: None,
                oscillation_latched: false,
                latch_at_unix_s: None,
            });
        Self {
            config,
            nominal,
            effective: EffectiveCooling::AirManaged,
            active_slug: CoolingProfileSlug::FLOOR,
            budget,
        }
    }

    /// Current effective cooling posture (re-derived every tick).
    pub fn effective_cooling(&self) -> EffectiveCooling {
        self.effective
    }

    /// Currently active slug.
    pub fn active_slug(&self) -> CoolingProfileSlug {
        self.active_slug
    }

    /// Current oscillation-budget state, for persistence by the caller.
    pub fn budget_record(&self) -> CoolingSwitchBudgetRecord {
        self.budget.to_record()
    }

    /// True iff tier-2 switching is armed (default-off ⇒ dormant).
    pub fn is_enabled(&self) -> bool {
        self.config.auto_profile_switch
    }

    /// Operator manual reset of the oscillation latch. Takes effect on the
    /// next tick (which re-selects from the conservative floor).
    pub fn operator_reset_latch(&mut self) {
        self.budget.oscillation_latched = false;
        self.budget.latch_at_unix_s = None;
    }

    /// Process one tick. Dormant (default-off) ⇒ always empty.
    pub fn tick(&mut self, t: &CoolingSwitchTick) -> Vec<CoolingSwitchAction> {
        if !self.config.auto_profile_switch {
            return Vec::new();
        }

        let mut actions = Vec::new();

        // 1. Re-derive the effective medium EVERY tick from
        //    (declared, gate). C8-F10: this precedes everything — no stale
        //    ExternalLoop can survive a config/ack change, at boot or later.
        let new_effective =
            derive_effective_cooling(t.declared_medium, t.immersion_decision);
        if new_effective != self.effective {
            let from = self.effective;
            let to = new_effective;
            let was_external = matches!(from, EffectiveCooling::ExternalLoop { .. });
            let now_external = matches!(to, EffectiveCooling::ExternalLoop { .. });
            self.effective = to;

            // Medium changes bypass the oscillation budget (operator act /
            // fail-safe direction) but re-arm the dwell clock.
            self.budget.last_switch_unix_s = Some(t.now_unix_s);

            let floor = CoolingProfileSlug::FLOOR;
            if was_external && !now_external {
                // The ONLY automatic medium movement: fail-safe
                // external-loop → air. Conservative floor, immediately.
                let was_medium = match from {
                    EffectiveCooling::ExternalLoop { medium } => medium,
                    EffectiveCooling::AirManaged => CoolingMedium::Air,
                };
                if self.active_slug != floor {
                    actions.push(CoolingSwitchAction::SwitchProfile {
                        from: self.active_slug,
                        to: floor,
                        reason: SwitchReason::FailSafeFallback,
                        single_action_revert_to: self.active_slug,
                        reset_atm_step_ceiling: true,
                    });
                    self.active_slug = floor;
                }
                actions.push(CoolingSwitchAction::FailSafeFallbackToAirManaged {
                    was_medium,
                });
            } else {
                // Operator act: grant, revocation-to-air while previously
                // air (cannot happen — from==to), or an external-loop
                // medium swap (hydro ↔ immersion). §2.4 choreography:
                // re-arm + selfcal cold recal; slug re-selected under the
                // new medium (conservative floor on any external-loop
                // entry — never a power raise on a fresh grant).
                if self.active_slug != floor {
                    actions.push(CoolingSwitchAction::SwitchProfile {
                        from: self.active_slug,
                        to: floor,
                        reason: SwitchReason::MediumChange,
                        single_action_revert_to: self.active_slug,
                        reset_atm_step_ceiling: true,
                    });
                    self.active_slug = floor;
                }
                actions.push(CoolingSwitchAction::MediumChanged { from, to });
            }
            return actions;
        }

        // 2. Roll the hourly budget window.
        if t.now_unix_s.saturating_sub(self.budget.window_start_unix_s) >= 3600 {
            self.budget.window_start_unix_s = t.now_unix_s;
            self.budget.switches_this_hour = 0;
        }

        // 3. Latch cooldown release (24 h default).
        if self.budget.oscillation_latched {
            let cooldown_elapsed = self
                .budget
                .latch_at_unix_s
                .map(|at| t.now_unix_s.saturating_sub(at) >= self.config.latch_cooldown_s)
                .unwrap_or(true);
            if cooldown_elapsed {
                self.budget.oscillation_latched = false;
                self.budget.latch_at_unix_s = None;
                actions.push(CoolingSwitchAction::LatchCleared {
                    resumed_at: self.active_slug,
                });
                // Fall through: normal selection resumes THIS tick from the
                // floor the latch froze at.
            } else {
                // Frozen at the conservative floor. No switching.
                return actions;
            }
        }

        // 4. Nominal-policy gate: advanced_manual / unrecognized nominal
        //    declines automatic switching entirely.
        if !self.nominal.switching_permitted() {
            return actions;
        }

        // 5. Pure table-driven selection under the current medium.
        let desired = select_slug(
            self.effective,
            t.thermal_class,
            t.hydro_band,
            self.active_slug,
            self.nominal.step_up_bound(),
        );
        if desired == self.active_slug {
            return actions;
        }

        // 6. Dwell gate (defer silently — no budget consumed, no latch).
        let dwell_ok = self
            .budget
            .last_switch_unix_s
            .map(|last| t.now_unix_s.saturating_sub(last) >= self.config.min_dwell_s as u64)
            .unwrap_or(true);
        if !dwell_ok {
            return actions;
        }

        // 7. Hourly budget gate: the attempt past the budget LATCHES
        //    (sticky) and freezes at the conservative floor.
        if self.budget.switches_this_hour >= self.config.max_switches_per_hour {
            self.budget.oscillation_latched = true;
            self.budget.latch_at_unix_s = Some(t.now_unix_s);
            let was = self.active_slug;
            self.active_slug = CoolingProfileSlug::FLOOR;
            self.budget.last_switch_unix_s = Some(t.now_unix_s);
            actions.push(CoolingSwitchAction::OscillationLatched {
                frozen_at: self.active_slug,
                was,
            });
            return actions;
        }

        // 8. Execute the switch: consume budget, re-arm dwell.
        let reason = switch_reason_for(self.effective, t.thermal_class, t.hydro_band);
        actions.push(CoolingSwitchAction::SwitchProfile {
            from: self.active_slug,
            to: desired,
            reason,
            single_action_revert_to: self.active_slug,
            reset_atm_step_ceiling: true,
        });
        self.active_slug = desired;
        self.budget.switches_this_hour += 1;
        self.budget.last_switch_unix_s = Some(t.now_unix_s);
        actions
    }
}

/// The pure selection table (R1 §2.2). Total function; no hidden state.
///
/// - Air-managed: Hot → one slug down; Panic → floor; Cool → one slug up
///   (bounded by nominal); Nominal → hold.
/// - Hydro: Warm → one slug down (the derate rung BEFORE the panic cut);
///   Hot / FlowLoss / NoFeed → floor (tier 1 already cut hash fail-closed);
///   Healthy → the thermal class drives, exactly as air.
/// - Immersion: no coolant sensors — the thermal class drives (against the
///   offset-widened thresholds `effective_thresholds()` already applies
///   upstream).
pub fn select_slug(
    effective: EffectiveCooling,
    class: ThermalSwitchClass,
    hydro_band: HydroBand,
    active: CoolingProfileSlug,
    step_up_bound: CoolingProfileSlug,
) -> CoolingProfileSlug {
    let class_driven = |class: ThermalSwitchClass| match class {
        ThermalSwitchClass::Panic => CoolingProfileSlug::FLOOR,
        ThermalSwitchClass::Hot => active.step_down(),
        ThermalSwitchClass::Nominal => active,
        ThermalSwitchClass::Cool => active.step_up_bounded(step_up_bound),
    };
    match effective {
        EffectiveCooling::AirManaged => class_driven(class),
        EffectiveCooling::ExternalLoop { medium } => match medium {
            CoolingMedium::Hydro => match hydro_band {
                HydroBand::Warm => active.step_down(),
                HydroBand::Hot => CoolingProfileSlug::FLOOR,
                HydroBand::FlowLoss => CoolingProfileSlug::FLOOR,
                HydroBand::NoFeed => CoolingProfileSlug::FLOOR,
                HydroBand::Healthy => class_driven(class),
            },
            CoolingMedium::Immersion => class_driven(class),
            CoolingMedium::Air => class_driven(class),
        },
    }
}

fn switch_reason_for(
    effective: EffectiveCooling,
    class: ThermalSwitchClass,
    hydro_band: HydroBand,
) -> SwitchReason {
    if let EffectiveCooling::ExternalLoop { medium: CoolingMedium::Hydro } = effective {
        match hydro_band {
            HydroBand::Warm => return SwitchReason::HydroWarmBand,
            HydroBand::Hot => return SwitchReason::HydroHotBand,
            HydroBand::FlowLoss => return SwitchReason::HydroFlowLossBand,
            HydroBand::NoFeed => return SwitchReason::HydroNoFeedBand,
            HydroBand::Healthy => {}
        }
    }
    match class {
        ThermalSwitchClass::Panic => SwitchReason::ThermalPanic,
        ThermalSwitchClass::Hot => SwitchReason::ThermalHot,
        ThermalSwitchClass::Nominal => SwitchReason::ThermalCoolRecovery,
        ThermalSwitchClass::Cool => SwitchReason::ThermalCoolRecovery,
    }
}

// ---------------------------------------------------------------------------
// Tests (T0 host; safety negatives first)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::immersion::ImmersionConfig;
    use crate::immersion::ImmersionDecision;

    fn cfg_on() -> CoolingSwitchConfig {
        CoolingSwitchConfig {
            auto_profile_switch: true,
            ..CoolingSwitchConfig::default()
        }
    }

    fn air_tick(now: u64, class: ThermalSwitchClass) -> CoolingSwitchTick {
        CoolingSwitchTick {
            now_unix_s: now,
            declared_medium: Some(CoolingMedium::Air),
            immersion_decision: ImmersionDecision::Disabled,
            thermal_class: class,
            hydro_band: HydroBand::Healthy,
        }
    }

    // -- Class 5: default-off byte identity --------------------------------

    /// Default-off ⇒ a constructed arbiter emits NOTHING, persists NOTHING,
    /// and derives AirManaged regardless of inputs. The daemon constructs no
    /// arbiter at all when the flag is false; this pins that an honest
    /// construction is still inert.
    #[test]
    fn default_off_emits_nothing_and_derives_air_managed() {
        let cfg = CoolingSwitchConfig::default();
        assert!(!cfg.auto_profile_switch);
        assert!(cfg.validate().is_ok());
        let mut arb = CoolingSwitchArbiter::new(cfg, None);
        assert!(!arb.is_enabled());
        // Even the most permissive tick inputs (declared immersion + armed
        // decision + panic) produce zero actions while default-off.
        let tick = CoolingSwitchTick {
            now_unix_s: 10_000,
            declared_medium: Some(CoolingMedium::Immersion),
            immersion_decision: ImmersionConfig {
                enabled: true,
                acknowledge_air_cooled_override: false,
                immersion_temp_offset_c: 0,
            }
            .decide(false),
            thermal_class: ThermalSwitchClass::Panic,
            hydro_band: HydroBand::Hot,
        };
        assert!(arb.tick(&tick).is_empty());
        assert_eq!(arb.effective_cooling(), EffectiveCooling::AirManaged);
        // Zero store writes: the budget record is untouched default state.
        assert_eq!(
            arb.budget_record(),
            CoolingSwitchBudgetRecord {
                schema: BUDGET_RECORD_SCHEMA,
                ..CoolingSwitchBudgetRecord::default()
            }
        );
    }

    // -- Class 1: air-never-EXTERNAL-LOOP (the master negative) ------------

    /// No tick/telemetry sequence on a declared AIR or UNDECLARED medium
    /// ever yields an external-loop posture. Detection signals (S3/S4) are
    /// structurally demoted: `CoolingSwitchTick` carries no detection field,
    /// and adversarial class/hydro-band alternation cannot construct a grant
    /// — only S1 (declared external-loop medium) composed with the operator
    /// `enabled` gate (S1's `ImmersionDecision`) ever derives ExternalLoop.
    #[test]
    fn air_never_auto_enters_external_loop() {
        for declared in [None, Some(CoolingMedium::Air)] {
            // Adversarial sequence: alternate every class and hydro band,
            // with the operator gate ARMED (worst case) — still air-managed,
            // because the declared medium is not external-loop.
            let mut arb = CoolingSwitchArbiter::new(cfg_on(), None);
            let mut now = 1_000u64;
            for class in [
                ThermalSwitchClass::Cool,
                ThermalSwitchClass::Hot,
                ThermalSwitchClass::Panic,
                ThermalSwitchClass::Nominal,
            ] {
                for band in [
                    HydroBand::Healthy,
                    HydroBand::Warm,
                    HydroBand::Hot,
                    HydroBand::FlowLoss,
                    HydroBand::NoFeed,
                ] {
                    now += 10_000; // past every dwell
                    let tick = CoolingSwitchTick {
                        now_unix_s: now,
                        declared_medium: declared,
                        immersion_decision: ImmersionDecision::Activated,
                        thermal_class: class,
                        hydro_band: band,
                    };
                    let actions = arb.tick(&tick);
                    assert_eq!(
                        arb.effective_cooling(),
                        EffectiveCooling::AirManaged,
                        "declared {declared:?}: adversarial tick must stay air-managed"
                    );
                    for a in &actions {
                        assert!(
                            !matches!(a, CoolingSwitchAction::FailSafeFallbackToAirManaged { .. }),
                            "no fallback can fire when never external: {a:?}"
                        );
                    }
                }
            }
            // And with the gate REFUSED (air-cooled look, no ack) — the
            // fail-closed refusal posture (G2) — also air-managed.
            let tick = CoolingSwitchTick {
                now_unix_s: now + 10_000,
                declared_medium: declared,
                immersion_decision: ImmersionDecision::RefusedAirCooled,
                thermal_class: ThermalSwitchClass::Panic,
                hydro_band: HydroBand::NoFeed,
            };
            arb.tick(&tick);
            assert_eq!(arb.effective_cooling(), EffectiveCooling::AirManaged);
        }
    }

    /// C8-F9 extended negative matrix: {Air, None, Hydro, Immersion} ×
    /// {enabled=false, registry-default-only}. Only
    /// (declared external-loop, enabled=true [, +ack on an air-cooled look])
    /// reaches `fans_bypassed`. In particular `fan_bypass_permitted(Some(
    /// Hydro)) == true` — the hydro leg where the declaration alone would
    /// suffice — still boots AIR-MANAGED without the operator `enabled`
    /// gate: the GRANT is the armed decision, not the bypass predicate.
    #[test]
    fn c8f9_matrix_no_bypass_without_operator_gate() {
        let disabled = ImmersionConfig {
            enabled: false,
            acknowledge_air_cooled_override: true, // worst case: ack present
            immersion_temp_offset_c: 0,
        };
        for declared in [
            None,
            Some(CoolingMedium::Air),
            Some(CoolingMedium::Hydro),
            Some(CoolingMedium::Immersion),
        ] {
            // enabled=false ⇒ Disabled ⇒ AirManaged for EVERY medium
            // (including the registry-default hydro row).
            let decision = disabled.decide_for_declared_medium(declared);
            assert_eq!(decision, ImmersionDecision::Disabled);
            assert_eq!(
                derive_effective_cooling(declared, decision),
                EffectiveCooling::AirManaged,
                "enabled=false + declared {declared:?} must stay air-managed"
            );
            // registry-default-only: the predicate may permit Hydro/
            // Immersion, but with no armed decision there is no grant.
            if matches!(declared, None | Some(CoolingMedium::Air)) {
                // Air/undeclared refuse even when enabled without ack.
                let enabled_no_ack = ImmersionConfig {
                    enabled: true,
                    acknowledge_air_cooled_override: false,
                    immersion_temp_offset_c: 0,
                };
                let decision = enabled_no_ack.decide_for_declared_medium(declared);
                assert_eq!(decision, ImmersionDecision::RefusedAirCooled);
                assert!(!decision.fans_bypassed());
                assert_eq!(
                    derive_effective_cooling(declared, decision),
                    EffectiveCooling::AirManaged
                );
            }
        }
        // The ONLY grant paths: declared external-loop + enabled (+
        // ack when the platform looks air-cooled).
        let enabled = ImmersionConfig {
            enabled: true,
            acknowledge_air_cooled_override: false,
            immersion_temp_offset_c: 0,
        };
        for medium in [CoolingMedium::Hydro, CoolingMedium::Immersion] {
            let decision = enabled.decide_for_declared_medium(Some(medium));
            assert!(decision.fans_bypassed());
            assert_eq!(
                derive_effective_cooling(Some(medium), decision),
                EffectiveCooling::ExternalLoop { medium }
            );
        }
        // Air-declared WITH ack activates only as the acknowledged override
        // (today's static opt-in; unchanged) — and even that is a declared
        // medium + operator act, not detection.
        let acked = ImmersionConfig {
            enabled: true,
            acknowledge_air_cooled_override: true,
            immersion_temp_offset_c: 0,
        };
        let decision = acked.decide_for_declared_medium(Some(CoolingMedium::Air));
        assert_eq!(decision, ImmersionDecision::ActivatedAirCooledOverride);
        assert!(decision.fans_bypassed());
        assert_eq!(
            derive_effective_cooling(Some(CoolingMedium::Air), decision),
            EffectiveCooling::AirManaged,
            "an AIR declaration never becomes ExternalLoop even with ack — \
             the override bypasses fan ramp under AIR management semantics"
        );
    }

    /// C8-F9's per-model cooling-facet catalog pin (the S2-default guard):
    /// every registered BoardDesc row must derive AIR-MANAGED at boot with
    /// no operator act. Today every row declares `cooling_medium: None`
    /// (medium is a hashboard facet — see board_desc.rs), so the daemon's
    /// derived `platform_looks_air_cooled` stays `true` for every registered
    /// model; the day a row declares Hydro/Immersion it must still derive
    /// air-managed without the `[thermal.immersion] enabled` gate.
    #[test]
    fn s2_registry_catalog_pins_no_default_bypass() {
        let registered = dcentrald_common::board_desc::BoardDesc::all_registered();
        assert!(!registered.is_empty(), "the registry must be non-empty");
        let disabled = ImmersionConfig::default();
        for row in registered {
            let decision = disabled.decide_for_declared_medium(row.cooling_medium);
            assert_eq!(
                decision,
                ImmersionDecision::Disabled,
                "{}: a registry row alone must never arm the gate",
                row.board_target
            );
            assert_eq!(
                derive_effective_cooling(row.cooling_medium, decision),
                EffectiveCooling::AirManaged,
                "{}: registry-default medium must boot air-managed",
                row.board_target
            );
            // And the daemon-side derivation input stays "looks air-cooled"
            // for every row shipping today (all None ⇒ predicate false).
            if row.cooling_medium.is_none() {
                assert!(!fan_bypass_permitted(row.cooling_medium));
            }
        }
    }

    // -- C8-F10: boot-restore authority hole --------------------------------

    /// Boot restore: a state file recorded during an ExternalLoop session
    /// rehydrates ONLY the budget; the effective medium re-derives to
    /// AirManaged within one tick when the config gate is disabled/None —
    /// and no fan write can be justified before that re-derivation.
    #[test]
    fn boot_restore_derives_air_managed_within_one_tick() {
        // A budget record persisted while the unit ran ExternalLoop
        // (e.g. latched mid-session): carries ONLY budget fields.
        let external_session_record = CoolingSwitchBudgetRecord {
            schema: BUDGET_RECORD_SCHEMA,
            window_start_unix_s: 5_000,
            switches_this_hour: 4,
            last_switch_unix_s: Some(7_200),
            oscillation_latched: false,
            latch_at_unix_s: None,
        };
        // Operator disabled the gate while the unit was down.
        let mut arb = CoolingSwitchArbiter::new(cfg_on(), Some(external_session_record));
        assert_eq!(
            arb.effective_cooling(),
            EffectiveCooling::AirManaged,
            "pre-first-tick state must be air-managed (C8-F10)"
        );
        // First tick with declared=Immersion but decision Disabled (gate
        // off), still inside the persisted hour window: air-managed
        // immediately; NO fallback event (was never external in this
        // process), NO medium-changed grant.
        let tick = CoolingSwitchTick {
            now_unix_s: 8_000,
            declared_medium: Some(CoolingMedium::Immersion),
            immersion_decision: ImmersionDecision::Disabled,
            thermal_class: ThermalSwitchClass::Nominal,
            hydro_band: HydroBand::Healthy,
        };
        let actions = arb.tick(&tick);
        assert_eq!(arb.effective_cooling(), EffectiveCooling::AirManaged);
        assert!(
            actions.is_empty(),
            "no grant, no fallback — the gate simply never held: {actions:?}"
        );
        // The persisted budget DID rehydrate (reboot cannot bypass the
        // bound) — 4 switches this hour carried over.
        assert_eq!(arb.budget_record().switches_this_hour, 4);
        assert_eq!(arb.budget_record().window_start_unix_s, 5_000);
    }

    /// Structural: the persisted record cannot express a medium — the parse
    /// refuses unknown fields (a tampered/poisoned store with extra fields
    /// is discarded wholesale, fail-closed to a fresh budget).
    #[test]
    fn persisted_record_carries_only_budget_fields() {
        let rec = CoolingSwitchBudgetRecord {
            schema: BUDGET_RECORD_SCHEMA,
            window_start_unix_s: 100,
            switches_this_hour: 2,
            last_switch_unix_s: Some(150),
            oscillation_latched: true,
            latch_at_unix_s: Some(200),
        };
        let text = rec.to_text();
        // Round-trips.
        assert_eq!(CoolingSwitchBudgetRecord::from_text(&text), Some(rec));
        // An injected `effective_medium=` line (the C8-F10 hole) refuses the
        // whole record — there is no field to restore, and no guessing.
        let poisoned = format!("{text}effective_medium=immersion\n");
        assert_eq!(CoolingSwitchBudgetRecord::from_text(&poisoned), None);
        // Wrong schema refuses.
        let wrong_schema = text.replace("v1", "v2");
        assert_eq!(CoolingSwitchBudgetRecord::from_text(&wrong_schema), None);
        // Absent schema refuses.
        let no_schema = text
            .lines()
            .filter(|l| !l.starts_with("dcent_cooling_switch_budget"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(CoolingSwitchBudgetRecord::from_text(&no_schema), None);
        // "none" options round-trip.
        let fresh = CoolingSwitchBudgetRecord::default();
        assert_eq!(
            CoolingSwitchBudgetRecord::from_text(&fresh.to_text()),
            Some(fresh)
        );
    }

    // -- Class 2: oscillation bound -----------------------------------------

    /// Dwell: a desired switch inside the 900 s minimum dwell is deferred
    /// (no action, no budget consumed); past it, it executes.
    #[test]
    fn oscillation_dwell_is_enforced() {
        let mut arb = CoolingSwitchArbiter::new(
            CoolingSwitchConfig {
                nominal_slug: Some("hashrate_max".into()),
                ..cfg_on()
            },
            None,
        );
        // Cool at t=1000 → FLOOR steps up to balanced_home (first switch).
        let a = arb.tick(&air_tick(1_000, ThermalSwitchClass::Cool));
        assert!(matches!(
            a.as_slice(),
            [CoolingSwitchAction::SwitchProfile {
                from: CoolingProfileSlug::QuietHome,
                to: CoolingProfileSlug::BalancedHome,
                ..
            }]
        ));
        // Cool at t=1000+899 → deferred (dwell not yet 900 s).
        let a = arb.tick(&air_tick(1_899, ThermalSwitchClass::Cool));
        assert!(a.is_empty(), "dwell 899 s must defer: {a:?}");
        assert_eq!(arb.active_slug(), CoolingProfileSlug::BalancedHome);
        assert_eq!(arb.budget_record().switches_this_hour, 1);
        // Cool at t=1000+900 → executes.
        let a = arb.tick(&air_tick(1_900, ThermalSwitchClass::Cool));
        assert!(matches!(
            a.as_slice(),
            [CoolingSwitchAction::SwitchProfile {
                to: CoolingProfileSlug::EfficiencyMax,
                ..
            }]
        ));
        assert_eq!(arb.active_slug(), CoolingProfileSlug::EfficiencyMax);
    }

    /// Budget: ≤ 4 switches per rolling hour; the 5th attempt LATCHES and
    /// freezes at the most-conservative slug. Adversarial alternation
    /// (the class flapping an attacker/summer-day would produce). Uses the
    /// minimum 300 s dwell so four switches AND the fifth attempt all fall
    /// inside one rolling hour window.
    #[test]
    fn oscillation_hourly_budget_and_fifth_attempt_latches() {
        let mut arb = CoolingSwitchArbiter::new(
            CoolingSwitchConfig {
                nominal_slug: Some("hashrate_max".into()),
                min_dwell_s: 300,
                ..cfg_on()
            },
            None,
        );
        // Drive 4 real switches (each past the 300 s dwell) inside the hour
        // window that opens at the first tick (t = 11_000).
        let mut now = 10_000u64;
        let classes = [
            ThermalSwitchClass::Cool, // → balanced_home (switch 1)
            ThermalSwitchClass::Hot,  // → quiet_home (switch 2)
            ThermalSwitchClass::Cool, // → balanced_home (switch 3)
            ThermalSwitchClass::Hot,  // → quiet_home (switch 4)
        ];
        for class in classes {
            now += 400; // > 300 s dwell each
            let actions = arb.tick(&air_tick(now, class));
            assert!(
                actions.iter().any(|a| matches!(
                    a,
                    CoolingSwitchAction::SwitchProfile { .. }
                )),
                "switch within budget must execute at t={now}: {actions:?}"
            );
        }
        assert_eq!(arb.budget_record().switches_this_hour, 4);
        assert!(!arb.budget_record().oscillation_latched);
        // The 5th desired switch (past dwell, still the same hour) LATCHES.
        now += 400;
        let actions = arb.tick(&air_tick(now, ThermalSwitchClass::Cool));
        assert!(
            actions.iter().any(|a| matches!(
                a,
                CoolingSwitchAction::OscillationLatched {
                    frozen_at: CoolingProfileSlug::QuietHome,
                    ..
                }
            )),
            "5th attempt within the hour must latch: {actions:?}"
        );
        assert!(arb.budget_record().oscillation_latched);
        assert_eq!(arb.active_slug(), CoolingProfileSlug::FLOOR);
        // Frozen: even Panic-class ticks emit nothing further.
        now += 10_000;
        assert!(arb.tick(&air_tick(now, ThermalSwitchClass::Panic)).is_empty());
    }

    /// The latch clears after the 24 h cooldown and switching resumes from
    /// the floor; the operator manual reset clears it immediately.
    #[test]
    fn latch_clears_after_cooldown_or_operator_reset() {
        // Cooldown path.
        let mut arb = CoolingSwitchArbiter::new(
            CoolingSwitchConfig {
                nominal_slug: Some("hashrate_max".into()),
                ..cfg_on()
            },
            Some(CoolingSwitchBudgetRecord {
                schema: BUDGET_RECORD_SCHEMA,
                window_start_unix_s: 0,
                switches_this_hour: 4,
                last_switch_unix_s: Some(500),
                oscillation_latched: true,
                latch_at_unix_s: Some(1_000),
            }),
        );
        // Before 24 h: frozen.
        assert!(arb
            .tick(&air_tick(1_000 + 86_399, ThermalSwitchClass::Cool))
            .is_empty());
        assert!(arb.budget_record().oscillation_latched);
        // At/after 24 h: LatchCleared + selection resumes (from floor).
        let actions = arb.tick(&air_tick(1_000 + 86_400, ThermalSwitchClass::Cool));
        assert!(
            actions.iter().any(|a| matches!(
                a,
                CoolingSwitchAction::LatchCleared { .. }
            )),
            "24 h cooldown must release the latch: {actions:?}"
        );
        assert!(!arb.budget_record().oscillation_latched);

        // Operator reset path.
        let mut arb = CoolingSwitchArbiter::new(
            cfg_on(),
            Some(CoolingSwitchBudgetRecord {
                schema: BUDGET_RECORD_SCHEMA,
                oscillation_latched: true,
                latch_at_unix_s: Some(1_000),
                ..CoolingSwitchBudgetRecord::default()
            }),
        );
        arb.operator_reset_latch();
        assert!(!arb.budget_record().oscillation_latched);
    }

    /// The oscillation budget survives a simulated reboot: the record taken
    /// from a live arbiter rehydrates into a fresh construction with the
    /// budget consumed (a reboot cannot bypass the bound).
    #[test]
    fn oscillation_budget_survives_simulated_reboot() {
        let mut arb = CoolingSwitchArbiter::new(
            CoolingSwitchConfig {
                nominal_slug: Some("hashrate_max".into()),
                ..cfg_on()
            },
            None,
        );
        arb.tick(&air_tick(1_000, ThermalSwitchClass::Cool)); // switch 1 (floor→balanced)
        let record = arb.budget_record();
        // "Reboot": fresh arbiter from the persisted text encoding.
        let rehydrated = CoolingSwitchBudgetRecord::from_text(&record.to_text())
            .expect("record round-trips");
        let mut arb2 = CoolingSwitchArbiter::new(
            CoolingSwitchConfig {
                nominal_slug: Some("hashrate_max".into()),
                ..cfg_on()
            },
            Some(rehydrated),
        );
        // The dwell clock also rehydrated: an immediate desired switch at
        // t=1_100 (100 s later, dwell 900) is deferred.
        assert!(arb2
            .tick(&air_tick(1_100, ThermalSwitchClass::Cool))
            .is_empty());
        assert_eq!(arb2.budget_record().switches_this_hour, 1);
    }

    // -- §2.3/§2.4: medium changes + fallback -------------------------------

    /// A medium change (operator act) bypasses the dwell/budget gates and
    /// re-selects under the new medium immediately, without consuming the
    /// hourly budget.
    #[test]
    fn medium_change_bypasses_budget_and_reselects() {
        let mut arb = CoolingSwitchArbiter::new(
            CoolingSwitchConfig {
                nominal_slug: Some("hashrate_max".into()),
                ..cfg_on()
            },
            None,
        );
        let enabled = ImmersionConfig {
            enabled: true,
            acknowledge_air_cooled_override: false,
            immersion_temp_offset_c: 0,
        };
        // Step up to hashrate_max first (3 switches, budget 3/4) inside the
        // hour window that opens at the first tick.
        let mut now = 10_000u64;
        for _ in 0..3 {
            now += 1_000;
            arb.tick(&air_tick(now, ThermalSwitchClass::Cool));
        }
        assert_eq!(arb.active_slug(), CoolingProfileSlug::HashrateMax);
        // Operator act: declare immersion (armed grant) at now+10 — inside
        // dwell AND inside the hour: executes anyway, budget NOT consumed.
        let tick = CoolingSwitchTick {
            now_unix_s: now + 10,
            declared_medium: Some(CoolingMedium::Immersion),
            immersion_decision: enabled.decide_for_declared_medium(Some(CoolingMedium::Immersion)),
            thermal_class: ThermalSwitchClass::Nominal,
            hydro_band: HydroBand::Healthy,
        };
        let actions = arb.tick(&tick);
        assert_eq!(
            arb.effective_cooling(),
            EffectiveCooling::ExternalLoop {
                medium: CoolingMedium::Immersion
            }
        );
        assert!(actions.iter().any(|a| matches!(
            a,
            CoolingSwitchAction::MediumChanged { .. }
        )));
        // Conservative floor on the fresh grant + the switch executed.
        assert!(actions.iter().any(|a| matches!(
            a,
            CoolingSwitchAction::SwitchProfile {
                to: CoolingProfileSlug::QuietHome,
                reason: SwitchReason::MediumChange,
                ..
            }
        )));
        assert_eq!(arb.active_slug(), CoolingProfileSlug::QuietHome);
        assert_eq!(
            arb.budget_record().switches_this_hour, 3,
            "medium changes must not consume the hourly budget"
        );
    }

    /// Class 7: the fail-safe fallback is IMMEDIATE and conservative — gate
    /// lost → fallback action + conservative floor within ONE tick; the
    /// slug re-selection respects the floor; and a subsequent tick cannot
    /// sneak an external-loop posture back without a fresh grant.
    #[test]
    fn fallback_is_immediate_and_conservative() {
        let enabled = ImmersionConfig {
            enabled: true,
            acknowledge_air_cooled_override: false,
            immersion_temp_offset_c: 0,
        };
        let declared = Some(CoolingMedium::Hydro);
        let mut arb = CoolingSwitchArbiter::new(cfg_on(), None);
        // Grant: external loop under hydro.
        arb.tick(&CoolingSwitchTick {
            now_unix_s: 1_000,
            declared_medium: declared,
            immersion_decision: enabled.decide_for_declared_medium(declared),
            thermal_class: ThermalSwitchClass::Nominal,
            hydro_band: HydroBand::Healthy,
        });
        assert_eq!(
            arb.effective_cooling(),
            EffectiveCooling::ExternalLoop {
                medium: CoolingMedium::Hydro
            }
        );
        // Gate lost next tick (medium redeclared air ⇒ decision Refused):
        // fallback within one tick.
        let actions = arb.tick(&CoolingSwitchTick {
            now_unix_s: 1_010,
            declared_medium: declared,
            immersion_decision: ImmersionDecision::RefusedAirCooled,
            thermal_class: ThermalSwitchClass::Nominal,
            hydro_band: HydroBand::Warm,
        });
        assert_eq!(arb.effective_cooling(), EffectiveCooling::AirManaged);
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, CoolingSwitchAction::FailSafeFallbackToAirManaged { .. })),
            "gate loss must emit the fail-safe fallback within one tick: {actions:?}"
        );
        assert_eq!(arb.active_slug(), CoolingProfileSlug::FLOOR);
        // And it stays air-managed.
        let after = arb.tick(&air_tick(20_000, ThermalSwitchClass::Cool));
        assert_eq!(arb.effective_cooling(), EffectiveCooling::AirManaged);
        assert!(after.iter().all(|a| !matches!(
            a,
            CoolingSwitchAction::FailSafeFallbackToAirManaged { .. }
        )));
    }

    // -- Class 6: tier-2 resets tier-1; nominal bound ------------------------

    /// Every tier-2 switch carries `reset_atm_step_ceiling == true` (no
    /// stale ceiling from the previous profile), and step-UP never passes
    /// the operator's nominal slug.
    #[test]
    fn switches_reset_atm_step_and_respect_nominal_bound() {
        let mut arb = CoolingSwitchArbiter::new(
            CoolingSwitchConfig {
                nominal_slug: Some("efficiency_max".into()),
                ..cfg_on()
            },
            None,
        );
        // Cool from floor for many dwell-separated ticks: climbs to
        // efficiency_max and NEVER past it.
        let mut now = 1_000u64;
        for i in 0..6 {
            now += 1_000;
            let actions = arb.tick(&air_tick(now, ThermalSwitchClass::Cool));
            for a in &actions {
                if let CoolingSwitchAction::SwitchProfile {
                    from,
                    to,
                    reset_atm_step_ceiling,
                    single_action_revert_to,
                    ..
                } = a
                {
                    assert!(reset_atm_step_ceiling, "tier-2 must reset AtmStep");
                    assert!(
                        to > from,
                        "a Cool-class step must be upward: {from:?} → {to:?}"
                    );
                    assert_eq!(
                        *single_action_revert_to, *from,
                        "the single-action revert target is the prior slug"
                    );
                }
            }
            if i >= 3 {
                assert_eq!(
                    arb.active_slug(),
                    CoolingProfileSlug::EfficiencyMax,
                    "step-up must never pass the nominal slug"
                );
            }
        }
        assert_eq!(arb.active_slug(), CoolingProfileSlug::EfficiencyMax);
    }

    // -- §2.2: hydro band table ----------------------------------------------

    /// External-loop hydro: Warm steps down; Hot / FlowLoss / NoFeed land
    /// on the floor (tier 1 already cut hash fail-closed); Healthy follows
    /// the thermal class.
    #[test]
    fn hydro_band_selection_table() {
        let enabled = ImmersionConfig {
            enabled: true,
            acknowledge_air_cooled_override: false,
            immersion_temp_offset_c: 0,
        };
        let declared = Some(CoolingMedium::Hydro);
        let mk = |now: u64, class, band| CoolingSwitchTick {
            now_unix_s: now,
            declared_medium: declared,
            immersion_decision: enabled.decide_for_declared_medium(declared),
            thermal_class: class,
            hydro_band: band,
        };
        // Warm: BalancedHome → QuietHome (one down).
        let mut arb = CoolingSwitchArbiter::new(
            CoolingSwitchConfig {
                nominal_slug: Some("hashrate_max".into()),
                ..cfg_on()
            },
            None,
        );
        arb.tick(&mk(1_000, ThermalSwitchClass::Nominal, HydroBand::Healthy)); // grant
        arb.tick(&mk(3_000, ThermalSwitchClass::Cool, HydroBand::Healthy)); // floor→balanced? (grant set floor; cool → up)
        let actions = arb.tick(&mk(5_000, ThermalSwitchClass::Nominal, HydroBand::Warm));
        assert!(actions.iter().any(|a| matches!(
            a,
            CoolingSwitchAction::SwitchProfile {
                reason: SwitchReason::HydroWarmBand,
                ..
            }
        )));
        // Hot / FlowLoss / NoFeed → floor.
        for band in [HydroBand::Hot, HydroBand::FlowLoss, HydroBand::NoFeed] {
            let mut arb = CoolingSwitchArbiter::new(
                CoolingSwitchConfig {
                    nominal_slug: Some("hashrate_max".into()),
                    ..cfg_on()
                },
                None,
            );
            arb.tick(&mk(1_000, ThermalSwitchClass::Nominal, HydroBand::Healthy)); // grant
            let actions = arb.tick(&mk(5_000, ThermalSwitchClass::Nominal, band));
            assert!(
                actions.iter().any(|a| matches!(
                    a,
                    CoolingSwitchAction::SwitchProfile {
                        to: CoolingProfileSlug::QuietHome,
                        ..
                    }
                )) || arb.active_slug() == CoolingProfileSlug::FLOOR,
                "band {band:?} must land on the floor (actions {actions:?})"
            );
            assert_eq!(arb.active_slug(), CoolingProfileSlug::QuietHome);
        }
    }

    // -- Nominal policy ------------------------------------------------------

    /// `watt_cap` nominal bounds step-up at hashrate_max and the FSM never
    /// auto-enters watt_cap (it is not even a tier-2 slug).
    #[test]
    fn nominal_watt_cap_bounds_at_hashrate_max() {
        let policy = NominalProfilePolicy::resolve(Some("watt_cap"));
        assert_eq!(policy, NominalProfilePolicy::WattCap);
        assert_eq!(
            policy.step_up_bound(),
            CoolingProfileSlug::HashrateMax
        );
        let mut arb = CoolingSwitchArbiter::new(
            CoolingSwitchConfig {
                nominal_slug: Some("watt_cap".into()),
                ..cfg_on()
            },
            None,
        );
        let mut now = 1_000u64;
        for _ in 0..6 {
            now += 1_000;
            arb.tick(&air_tick(now, ThermalSwitchClass::Cool));
        }
        assert_eq!(arb.active_slug(), CoolingProfileSlug::HashrateMax);
    }

    /// `advanced_manual` (or any unrecognized label) declines tier-2
    /// switching entirely — an operator-tuned manual profile is never
    /// clobbered.
    #[test]
    fn nominal_advanced_manual_disables_switching() {
        for label in ["advanced_manual", "turbo_ultra", ""] {
            let policy = NominalProfilePolicy::resolve(Some(label));
            assert!(
                matches!(policy, NominalProfilePolicy::Manual { .. }),
                "{label:?} must disable switching"
            );
            let mut arb = CoolingSwitchArbiter::new(
                CoolingSwitchConfig {
                    nominal_slug: Some(label.to_string()),
                    ..cfg_on()
                },
                None,
            );
            let mut now = 1_000u64;
            for class in [
                ThermalSwitchClass::Panic,
                ThermalSwitchClass::Cool,
                ThermalSwitchClass::Hot,
            ] {
                now += 10_000;
                assert!(
                    arb.tick(&air_tick(now, class)).is_empty(),
                    "manual nominal must stay dormant"
                );
            }
        }
        // Unset nominal: floor bound — step-up disabled, step-down works.
        let mut arb = CoolingSwitchArbiter::new(cfg_on(), None);
        let mut now = 1_000u64;
        now += 10_000;
        assert!(
            arb.tick(&air_tick(now, ThermalSwitchClass::Cool)).is_empty(),
            "unset nominal must refuse step-up"
        );
        now += 10_000;
        assert!(
            !arb.tick(&air_tick(now, ThermalSwitchClass::Hot)).is_empty()
                || arb.active_slug() == CoolingProfileSlug::FLOOR,
            "step-down from floor is a no-op but not an error"
        );
    }

    /// Slug labels parse exact-match; `watt_cap`/`advanced_manual` are
    /// deliberately NOT tier-2 slugs.
    #[test]
    fn slug_labels_parse_exact() {
        for (label, slug) in [
            ("quiet_home", CoolingProfileSlug::QuietHome),
            ("balanced_home", CoolingProfileSlug::BalancedHome),
            ("efficiency_max", CoolingProfileSlug::EfficiencyMax),
            ("hashrate_max", CoolingProfileSlug::HashrateMax),
        ] {
            assert_eq!(CoolingProfileSlug::parse_label(label), Some(slug));
            assert_eq!(slug.label(), label);
        }
        for rejected in [
            "watt_cap",
            "advanced_manual",
            "Quiet_Home",
            "",
            "quiet-home",
        ] {
            assert_eq!(CoolingProfileSlug::parse_label(rejected), None);
        }
        // Ladder ordering is the conservative→aggressive total order.
        assert!(CoolingProfileSlug::QuietHome < CoolingProfileSlug::BalancedHome);
        assert!(CoolingProfileSlug::BalancedHome < CoolingProfileSlug::EfficiencyMax);
        assert!(CoolingProfileSlug::EfficiencyMax < CoolingProfileSlug::HashrateMax);
    }

    /// Config clamps: max/hour ∈ [2,12], dwell ∈ [300,3600]; defaults are
    /// 4/hour and 900 s (matching the ATM post-ramp grace); defaults pass
    /// validate().
    #[test]
    fn config_validate_clamps() {
        let cfg = CoolingSwitchConfig::default();
        assert_eq!(cfg.max_switches_per_hour, 4);
        assert_eq!(cfg.min_dwell_s, 900);
        assert_eq!(cfg.latch_cooldown_s, 86_400);
        assert!(cfg.validate().is_ok());
        for bad_hour in [0u32, 1, 13, 99] {
            let cfg = CoolingSwitchConfig {
                max_switches_per_hour: bad_hour,
                ..CoolingSwitchConfig::default()
            };
            assert!(cfg.validate().is_err(), "hour {bad_hour} must be refused");
        }
        for bad_dwell in [0u32, 299, 3601, 9_999] {
            let cfg = CoolingSwitchConfig {
                min_dwell_s: bad_dwell,
                ..CoolingSwitchConfig::default()
            };
            assert!(cfg.validate().is_err(), "dwell {bad_dwell} must be refused");
        }
        for ok in [2u32, 8, 12] {
            assert!(CoolingSwitchConfig {
                max_switches_per_hour: ok,
                ..CoolingSwitchConfig::default()
            }
            .validate()
            .is_ok());
        }
        for ok in [300u32, 1800, 3600] {
            assert!(CoolingSwitchConfig {
                min_dwell_s: ok,
                ..CoolingSwitchConfig::default()
            }
            .validate()
            .is_ok());
        }
    }

    /// Store round-trip through the durable file layer (Unix only —
    /// `atomic_file` is Unix-gated by contract).
    #[cfg(unix)]
    #[test]
    fn store_load_roundtrip_through_atomic_file() {
        let dir = std::env::temp_dir().join(format!(
            "dcentos-cooling-switch-store-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cooling_switch.json");
        // Absent store loads None.
        assert!(load_budget_record(&path).unwrap().is_none());
        let rec = CoolingSwitchBudgetRecord {
            schema: BUDGET_RECORD_SCHEMA,
            window_start_unix_s: 7,
            switches_this_hour: 3,
            last_switch_unix_s: Some(99),
            oscillation_latched: true,
            latch_at_unix_s: Some(100),
        };
        store_budget_record(&path, &rec).unwrap();
        assert_eq!(load_budget_record(&path).unwrap(), Some(rec));
        // Garbage file (torn/poisoned) loads None (fail-closed fresh).
        std::fs::write(&path, b"not a budget record\n").unwrap();
        assert!(load_budget_record(&path).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
