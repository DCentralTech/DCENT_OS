//! `[thermal.hydro]` operator configuration + the published hydro snapshot
//! types (round-5 lane L-O, HYDRO-PLATFORM-DESIGN §4.3 / §4.2 / §2.1).
//!
//! # Why this lives in dcentrald-thermal (design deviation, recorded)
//!
//! HYDRO-PLATFORM-DESIGN §4.3 sketches the config struct in
//! `dcentrald-common` "pattern of `ImmersionConfig`" — but
//! `ImmersionConfig` itself lives in THIS crate
//! (`dcentrald-thermal::immersion`), and `dcentrald-common` is deliberately
//! serde-free (no serde dependency at all). The serde-bearing config and
//! snapshot types therefore live here, next to the ImmersionConfig
//! precedent and next to the owner (`hydro_owner`) that consumes them;
//! only the pure census data went to common
//! (`hydro_cooling_feedback::HYDRO_SENSOR_CENSUS`). The daemon-side
//! `[thermal.hydro]` embed (config.rs) re-exports from here when the wave-3
//! wiring lands.
//!
//! # Additive-key law
//!
//! Every field carries `#[serde(default)]` and the section struct is
//! `deny_unknown_fields`, so the migration is purely additive: an old
//! config file (no `[thermal.hydro]` section) deserializes to
//! [`HydroCoolingConfig::default`] (DISABLED) identically, while a new file
//! on an old daemon fails loudly on the unknown key — loud beats silent.
//! `enabled` defaults FALSE (§2.5 key 3 — the immersion default-off
//! pattern: on a normal air-cooled unit the hydro owner is never
//! constructed and daemon behavior stays byte-identical).

use dcentrald_common::hydro_cooling_feedback::{
    HydroSensorCensus, WaterPermitBounds, WaterTempSample,
};
use serde::{Deserialize, Serialize};

/// Hydro feed-staleness default: 3 ticks, parity with the supervisor's
/// `hydro_feed_stale_ticks` (TR-6 frozen-feed watchdog, `supervisor.rs`).
pub const DEFAULT_HYDRO_FEED_STALE_TICKS: u32 = 3;

/// `[thermal.hydro]` — the operator gate + bounds for the hydro cooling
/// owner. Default-OFF; see the module docs for the additive-key law.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HydroCoolingConfig {
    /// **Default false (§2.5 key 3).** The owner is constructed only when
    /// the three-key admission holds (registry medium + wire identity +
    /// this gate). With this false the daemon behaves byte-identically to
    /// a pre-hydro build.
    #[serde(default)]
    pub enabled: bool,

    /// **Default false.** Belt-and-braces acknowledgement mirroring
    /// `ImmersionConfig::acknowledge_air_cooled_override`: on a registry
    /// row that still declares an air-cooled medium the owner refuses
    /// construction outright unless this is set (fail-closed, loud).
    #[serde(default)]
    pub acknowledge_air_cooled_override: bool,

    /// Frozen-feed watchdog (checks): a water channel whose acquisition
    /// stamp or Celsius value repeats for MORE than this many distinct
    /// owner clock ticks is treated as MISSING before publication
    /// (TR-6's extension of the supervisor inlet watchdog to BOTH hydro
    /// channels — §2.2). Default 3 (supervisor parity).
    #[serde(default = "default_hydro_feed_stale_ticks")]
    pub feed_stale_ticks: u32,

    /// Water-permit bounds (window / delta / freshness). Defaults equal
    /// `WaterPermitBounds::conservative_default()`; `tightened()` applies
    /// at the point of use, so a fleet may only narrow.
    #[serde(default)]
    pub bounds: HydroBoundsToml,

    /// Optional operator re-labeling of the G4 four-channel → sensor-slot
    /// mapping (§1.4-3: the mapping is not pinned desk-side). Validated
    /// against the roster — it may only re-label addresses the census
    /// already carries, never invent channels.
    #[serde(default)]
    pub inlet_role_hint: Option<HydroChannelMap>,
}

impl Default for HydroCoolingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            acknowledge_air_cooled_override: false,
            feed_stale_ticks: default_hydro_feed_stale_ticks(),
            bounds: HydroBoundsToml::default(),
            inlet_role_hint: None,
        }
    }
}

impl HydroCoolingConfig {
    /// The composed [`WaterPermitBounds`] for this config (defaults fill
    /// unspecified fields; the owner tightens at construction).
    pub fn water_permit_bounds(&self) -> WaterPermitBounds {
        self.bounds.to_water_permit_bounds()
    }

    /// Validate the optional channel-map hint against a census roster.
    /// Fails closed: a hint naming an address the roster does not carry
    /// refuses (the hint may re-label, never invent — §4.3).
    pub fn validate_inlet_role_hint(
        &self,
        census: &HydroSensorCensus,
    ) -> Result<(), HydroChannelMapError> {
        match &self.inlet_role_hint {
            Some(hint) => hint.validate_against(census),
            None => Ok(()),
        }
    }
}

fn default_hydro_feed_stale_ticks() -> u32 {
    DEFAULT_HYDRO_FEED_STALE_TICKS
}

/// `[thermal.hydro.bounds]` — the numeric window, mirroring
/// `WaterPermitBounds` field-for-field with serde defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HydroBoundsToml {
    /// Minimum water temperature (°C) — "too low water temperature pic
    /// temp %d (min %d)". Default 5.
    #[serde(default = "default_min_water_c")]
    pub min_water_c: i16,
    /// Maximum water temperature (°C) — "too hot …". Default 60.
    #[serde(default = "default_max_water_c")]
    pub max_water_c: i16,
    /// Last allowed |inlet − outlet| delta (°C) — the G4+ delta law
    /// (jig "over 20" ⇒ refuse at >19). Default 20.
    #[serde(default = "default_max_delta_c")]
    pub max_inlet_outlet_delta_c: i16,
    /// Freshness bound (owner ticks) for every monitored channel.
    /// Default 10.
    #[serde(default = "default_freshness_ticks")]
    pub freshness_ticks: u64,
}

impl Default for HydroBoundsToml {
    fn default() -> Self {
        Self {
            min_water_c: default_min_water_c(),
            max_water_c: default_max_water_c(),
            max_inlet_outlet_delta_c: default_max_delta_c(),
            freshness_ticks: default_freshness_ticks(),
        }
    }
}

impl HydroBoundsToml {
    /// Compose into the common permit-bounds type, with `tightened()`
    /// applied (§4.3: "tightened() applies") — a fleet may only narrow
    /// the composition's safety bounds, never widen them past the laws.
    pub fn to_water_permit_bounds(self) -> WaterPermitBounds {
        WaterPermitBounds {
            min_water_c: self.min_water_c,
            max_water_c: self.max_water_c,
            max_inlet_outlet_delta_c: self.max_inlet_outlet_delta_c,
            freshness: dcentrald_common::hydro_cooling_feedback::FreshnessBound {
                max_age_ticks: self.freshness_ticks,
            },
        }
        .tightened()
    }
}

fn default_min_water_c() -> i16 {
    WaterPermitBounds::conservative_default().min_water_c
}
fn default_max_water_c() -> i16 {
    WaterPermitBounds::conservative_default().max_water_c
}
fn default_max_delta_c() -> i16 {
    WaterPermitBounds::conservative_default().max_inlet_outlet_delta_c
}
fn default_freshness_ticks() -> u64 {
    WaterPermitBounds::conservative_default().freshness.max_age_ticks
}

/// Operator channel-map hint (§4.3 `inlet_role_hint`): which roster
/// addresses to read as the water inlet/outlet pair. Addresses must be
/// present in the census roster — the hint re-labels held slots, it never
/// invents channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HydroChannelMap {
    /// Roster address serving `inlet_water_temp`.
    pub inlet_water_addr: u8,
    /// Roster address serving `outlet_water_temp`.
    pub outlet_water_addr: u8,
}

/// Why a [`HydroChannelMap`] hint was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydroChannelMapError {
    /// The hinted address is not on the roster (inventing channels is
    /// forbidden — §4.3).
    AddressNotOnRoster { addr: u8 },
    /// Inlet and outlet must be distinct channels.
    InletOutletIdentical,
}

impl HydroChannelMap {
    /// Validate against a census roster (fail-closed; see the struct docs).
    pub fn validate_against(&self, census: &HydroSensorCensus) -> Result<(), HydroChannelMapError> {
        if self.inlet_water_addr == self.outlet_water_addr {
            return Err(HydroChannelMapError::InletOutletIdentical);
        }
        let roster = census.all_slot_addresses();
        for addr in [self.inlet_water_addr, self.outlet_water_addr] {
            if !roster.contains(&addr) {
                return Err(HydroChannelMapError::AddressNotOnRoster { addr });
            }
        }
        Ok(())
    }
}

/// Owner-published gate cause, labeled per the §4.2 audit-label set
/// (`water_reverse`, `water_temp_range`, `inlet_outlet_delta`,
/// `hydro_flow_loss`, `monitor_lost`, `external_trip`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HydroCutoffCauseLabel {
    WaterReverse,
    WaterTempRange,
    InletOutletDelta,
    HydroFlowLoss,
    MonitorLost,
    ExternalTrip,
}

impl HydroCutoffCauseLabel {
    /// The audit label string (§4.2's `thermal_reason_label` extensions).
    pub const fn label(self) -> &'static str {
        match self {
            HydroCutoffCauseLabel::WaterReverse => "water_reverse",
            HydroCutoffCauseLabel::WaterTempRange => "water_temp_range",
            HydroCutoffCauseLabel::InletOutletDelta => "inlet_outlet_delta",
            HydroCutoffCauseLabel::HydroFlowLoss => "hydro_flow_loss",
            HydroCutoffCauseLabel::MonitorLost => "monitor_lost",
            HydroCutoffCauseLabel::ExternalTrip => "external_trip",
        }
    }
}

impl From<dcentrald_common::hydro_cooling_feedback::CutoffCause> for HydroCutoffCauseLabel {
    fn from(cause: dcentrald_common::hydro_cooling_feedback::CutoffCause) -> Self {
        use dcentrald_common::hydro_cooling_feedback::CutoffCause;
        match cause {
            CutoffCause::WaterFlowReverse => HydroCutoffCauseLabel::WaterReverse,
            CutoffCause::WaterTempOutOfRange => HydroCutoffCauseLabel::WaterTempRange,
            CutoffCause::InletOutletDelta => HydroCutoffCauseLabel::InletOutletDelta,
            CutoffCause::FlowLost => HydroCutoffCauseLabel::HydroFlowLoss,
            CutoffCause::MonitorLost => HydroCutoffCauseLabel::MonitorLost,
            CutoffCause::ExternalTrip => HydroCutoffCauseLabel::ExternalTrip,
        }
    }
}

/// Gate state as published (§4.2: `Armed` / `Latched{cause_label}`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HydroGateSummary {
    #[default]
    Armed,
    Latched { cause: HydroCutoffCauseLabel },
}

/// Permit state as published (§4.2: Granted / Refused reason).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HydroPermitSummary {
    Granted,
    Refused { reason: HydroPermitRefusalLabel },
}

impl Default for HydroPermitSummary {
    /// Fail-closed default: REFUSED (an absent evaluation never grants).
    fn default() -> Self {
        HydroPermitSummary::Refused {
            reason: HydroPermitRefusalLabel::MonitorLost,
        }
    }
}

/// Refusal reasons as published (label view of `WaterPermitRefusal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HydroPermitRefusalLabel {
    FeedbackAuthorityUnproven,
    CutoffLatched,
    SensorAbsent,
    SensorStale,
    WaterTooLow,
    WaterTooHot,
    DeltaTooLarge,
    NotFlowing,
    FlowReverse,
    #[default]
    MonitorLost,
}

impl From<&dcentrald_common::hydro_cooling_feedback::WaterPermitRefusal> for HydroPermitRefusalLabel {
    fn from(refusal: &dcentrald_common::hydro_cooling_feedback::WaterPermitRefusal) -> Self {
        use dcentrald_common::hydro_cooling_feedback::WaterPermitRefusal;
        match refusal {
            WaterPermitRefusal::FeedbackAuthorityUnproven => HydroPermitRefusalLabel::FeedbackAuthorityUnproven,
            WaterPermitRefusal::CutoffLatched(_) => HydroPermitRefusalLabel::CutoffLatched,
            WaterPermitRefusal::SensorAbsent(_) => HydroPermitRefusalLabel::SensorAbsent,
            WaterPermitRefusal::SensorStale(_) => HydroPermitRefusalLabel::SensorStale,
            WaterPermitRefusal::WaterTooLow { .. } => HydroPermitRefusalLabel::WaterTooLow,
            WaterPermitRefusal::WaterTooHot { .. } => HydroPermitRefusalLabel::WaterTooHot,
            WaterPermitRefusal::InletOutletDeltaTooLarge { .. } => HydroPermitRefusalLabel::DeltaTooLarge,
            WaterPermitRefusal::NotFlowing => HydroPermitRefusalLabel::NotFlowing,
            WaterPermitRefusal::FlowReverse => HydroPermitRefusalLabel::FlowReverse,
            WaterPermitRefusal::MonitorLost => HydroPermitRefusalLabel::MonitorLost,
        }
    }
}

/// Per-chain sensor verdict (§4.2 `per_chain_sensor_verdicts` — the TR-6
/// LuxOS-parity reliable/broken surface, scoped to the hydro channels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydroChainSensorVerdict {
    pub chain: u8,
    /// Chip-max channel answered this pass.
    pub chip_max_present: bool,
    /// Board-direct channels that answered this pass.
    pub board_channels: u16,
    /// PIC-path channels that answered this pass.
    pub pic_channels: u16,
}

/// The owner's published snapshot (§2.1 step 5 / §4.2). `hydro_inlet_c` /
/// `hydro_outlet_c` are `Option<f32>` matching the supervisor tick fields
/// the daemon feeds (`ThermalTick`): **measured-or-None, never invented**
/// (HYDRO_I18N law) — this is the object that replaces
/// `hydro_inlet_c: None` at `daemon.rs:14099-14107` when the wave-3 wiring
/// lands.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HydroSnapshot {
    /// Measured inlet water °C, or None when no live feed exists.
    pub hydro_inlet_c: Option<f32>,
    /// Measured outlet water °C, or None when no live feed exists.
    pub hydro_outlet_c: Option<f32>,
    /// outlet − inlet (heat gained through the loop; positive on a
    /// healthy loop — bench card C3), or None when either feed is absent.
    pub delta_c: Option<f32>,
    /// Owner gate state (first cause survives).
    pub gate_state: HydroGateSummary,
    /// Last permit evaluation summary.
    pub permit: HydroPermitSummary,
    /// Frozen-feed watchdog episodes since construction (both channels).
    pub frozen_watchdog_trips: u32,
    /// S9 G0 average (law-only row), when a source supplied it.
    pub s9_average_c: Option<f32>,
    /// Per-chain coverage verdicts for this pass.
    pub per_chain_sensor_verdicts: Vec<HydroChainSensorVerdict>,
}

impl HydroSnapshot {
    /// Helper for sources/tests: a measured sample's °C value.
    pub fn sample_c(sample: Option<WaterTempSample>) -> Option<f32> {
        sample.map(|s| f32::from(s.temp_c))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcentrald_common::hydro_cooling_feedback::hydro_census_row;

    #[test]
    fn default_config_is_off_and_matches_conservative_bounds() {
        let cfg = HydroCoolingConfig::default();
        assert!(!cfg.enabled);
        assert!(!cfg.acknowledge_air_cooled_override);
        assert_eq!(cfg.feed_stale_ticks, DEFAULT_HYDRO_FEED_STALE_TICKS);
        assert_eq!(cfg.feed_stale_ticks, 3, "supervisor hydro_feed_stale_ticks parity");
        assert_eq!(cfg.inlet_role_hint, None);
        let bounds = cfg.water_permit_bounds();
        assert_eq!(bounds, WaterPermitBounds::conservative_default());
        // Tightening the already-default bounds is a no-op.
        assert_eq!(bounds.tightened(), WaterPermitBounds::conservative_default());
    }

    #[test]
    fn config_toml_migration_matrix_is_additive_key_only() {
        // Old file: no [thermal.hydro] section → section-level default
        // (the section struct deserializes from an empty document).
        let old: HydroCoolingConfig = toml::from_str("").expect("empty section defaults");
        assert_eq!(old, HydroCoolingConfig::default());

        // New file: full section parses (section-scope fragment, the same
        // table the daemon embed will expose as [thermal.hydro]).
        let full: HydroCoolingConfig = toml::from_str(
            "enabled = true\nfeed_stale_ticks = 5\n\n[bounds]\nmin_water_c = 10\n",
        )
        .expect("full section parses");
        assert!(full.enabled);
        assert_eq!(full.feed_stale_ticks, 5);
        assert_eq!(full.bounds.min_water_c, 10);
        assert_eq!(full.bounds.max_water_c, 60, "unspecified bounds keep the conservative default");
        // Bounds compose tightened (narrowing only): min 10 survives.
        let bounds = full.water_permit_bounds();
        assert_eq!(bounds.min_water_c, 10);
        assert_eq!(bounds.max_water_c, 60);
        // A widened bound is silently clamped by the tightened() law.
        let widened = HydroBoundsToml { min_water_c: -40, max_water_c: 200, ..HydroBoundsToml::default() };
        let clamped = widened.to_water_permit_bounds();
        assert_eq!(clamped, WaterPermitBounds::conservative_default());
    }

    #[test]
    fn bounds_default_fields_parse_from_partial_toml() {
        // Partial bounds: unspecified fields fall back to the
        // conservative defaults, never to zero.
        let bounds: HydroBoundsToml =
            toml::from_str("min_water_c = 10").expect("partial bounds");
        assert_eq!(bounds.min_water_c, 10);
        assert_eq!(bounds.max_water_c, 60);
        assert_eq!(bounds.max_inlet_outlet_delta_c, 20);
        assert_eq!(bounds.freshness_ticks, 10);
    }

    #[test]
    fn unknown_key_fails_loudly_on_both_structs() {
        assert!(toml::from_str::<HydroCoolingConfig>("enabled = true\nbogus_key = 1").is_err());
        assert!(toml::from_str::<HydroBoundsToml>("min_water_c = 5\nbogus = 9").is_err());
    }

    #[test]
    fn channel_map_hint_may_relabel_but_never_invent() {
        let s21 = hydro_census_row("am2-s21-hydro").unwrap();
        // Both pair addresses are on the roster → valid.
        let ok = HydroChannelMap { inlet_water_addr: 0x48, outlet_water_addr: 0x4C };
        assert_eq!(ok.validate_against(s21), Ok(()));
        let cfg = HydroCoolingConfig { inlet_role_hint: Some(ok), ..HydroCoolingConfig::default() };
        assert_eq!(cfg.validate_inlet_role_hint(s21), Ok(()));
        // An address the roster does not carry refuses (invention ban).
        let invented = HydroChannelMap { inlet_water_addr: 0x48, outlet_water_addr: 0x4D };
        assert_eq!(
            invented.validate_against(s21),
            Err(HydroChannelMapError::AddressNotOnRoster { addr: 0x4D })
        );
        // Identical pair refuses.
        let identical = HydroChannelMap { inlet_water_addr: 0x48, outlet_water_addr: 0x48 };
        assert_eq!(identical.validate_against(s21), Err(HydroChannelMapError::InletOutletIdentical));
        // The S9 law-only roster carries no addresses at all.
        let s9 = hydro_census_row("am1-s9-hydro").unwrap();
        assert_eq!(
            ok.validate_against(s9),
            Err(HydroChannelMapError::AddressNotOnRoster { addr: 0x48 })
        );
    }

    #[test]
    fn cause_and_refusal_labels_cover_the_42_set() {
        use dcentrald_common::hydro_cooling_feedback::{CutoffCause, WaterChannel, WaterPermitRefusal};
        assert_eq!(HydroCutoffCauseLabel::from(CutoffCause::WaterFlowReverse).label(), "water_reverse");
        assert_eq!(HydroCutoffCauseLabel::from(CutoffCause::WaterTempOutOfRange).label(), "water_temp_range");
        assert_eq!(HydroCutoffCauseLabel::from(CutoffCause::InletOutletDelta).label(), "inlet_outlet_delta");
        assert_eq!(HydroCutoffCauseLabel::from(CutoffCause::FlowLost).label(), "hydro_flow_loss");
        assert_eq!(HydroCutoffCauseLabel::from(CutoffCause::MonitorLost).label(), "monitor_lost");
        assert_eq!(HydroCutoffCauseLabel::from(CutoffCause::ExternalTrip).label(), "external_trip");
        assert_eq!(
            HydroPermitRefusalLabel::from(&WaterPermitRefusal::SensorAbsent(WaterChannel::InletWater)),
            HydroPermitRefusalLabel::SensorAbsent
        );
        assert_eq!(
            HydroPermitRefusalLabel::from(&WaterPermitRefusal::FlowReverse),
            HydroPermitRefusalLabel::FlowReverse
        );
    }
}
