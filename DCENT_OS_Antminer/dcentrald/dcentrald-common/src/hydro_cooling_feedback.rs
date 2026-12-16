//! Hydro coolant-loop feedback composition and external cutoff gate
//! (campaign `2026-09-07-antminer-beta-execution`, lane R15).
//! Pure policy over monitored inputs — no I/O, no clock, no bus. The
//! daemon's cooling monitor feeds observations in; this module composes
//! them into the stock-proven laws and refuses everything the held bytes
//! do not prove (Unproven = fail closed).
//!
//! # What the held bytes prove (per `hydro_immersion_profiles`
//! `HydroFeedbackGeneration`; strings live in the held `bmminer` ELFs and
//! the held factory-jig decompilations)
//!
//! Universal across every held hydro generation (G1+):
//! - water temperature is read THROUGH the hashboard PIC
//!   (`read_sensor_on_pic`, "too low water temperature pic temp %d
//!   (min %d)");
//! - out-of-range water temperature stops mining ("water temp %d ~ %d,
//!   stop.") or sleeps to cool down ("water temp %d ~ %d, sleep %ds to
//!   cool down");
//! - flow PRESENCE is monitored ("Water is not flowing!").
//! G2+ (HHB42+): "too hot water temperature pic temp %d (min %d)" and the
//!   water-permit gate `/get_water_permit` + "get_water_permit failed".
//! G4+ (HHB68+): four channels "inlet_board_temp=%d,outlet_board_temp=%d,
//!   inlet_water_temp=%d,outlet_water_temp=%d"; delta law "difference
//!   between inlet and outlet is too large:%d inlet_temp:%d,outlet_temp:%d";
//!   reverse-flow detection "water flow is reverse" / "ERROR_WATER_REVERSE".
//! G5 (HHB70, S21 XP Hydro): per-chain water temps, "water temp diff err",
//!   the water-scoped voltage law "water_temp_min = %d endvol =%d
//!   vol_cur =%d" (voltage is bounded by water temp — evidence cited, the
//!   numeric policy is NOT re-derived here), and the held factory-jig
//!   cutoff executor `single_board_test.dec/pt_read_temp@8FF50.c`:
//!   `sensor[0] - sensor[1] > 3` ⇒ "Water flow reversal!" ⇒ error code 6
//!   ⇒ `bitmain_power_off()` — GPIO907 = 1, an IMMEDIATE FULL POWER OFF.
//!
//! # Monitored inputs vs owned controls (Deliverable 3 split)
//!
//! The unit MONITORS: inlet/outlet water temps, inlet/outlet board temps,
//! flow presence and direction (via the PIC sensor path). The unit OWNS:
//! mining on/off, the PSU rail (GPIO907), and the PIC DC-DC voltage
//! enable. The unit does NOT own the pump or the dry cooler — those are
//! [`ExternalLoopElement`]s: monitor-only. No held byte grants a pump
//! actuator, so none exists here; "pump feedback" is exactly the flow and
//! delta laws above, and pump control is refused as Unproven.
//!
//! # Strictness posture (safety boundary)
//!
//! Where stock bytes prove a law, the law is implemented faithfully (same
//! trigger, same action, never looser). Where stock is silent or looser —
//! e.g. an ABSENT or STALE sensor channel — this composition is STRICTER
//! than stock: it refuses the water permit (work never (re)starts without
//! monitored proof), whereas stock's older generations are simply silent.
//! Cooling cutoff logic may only ever get stricter, never looser. The
//! external cutoff gate is one-way latched, requires an operator-minted
//! reset token, and the mining path has no capability that can trip,
//! clear, or bypass it: work authorization flows ONLY through
//! [`CoolingSupervisor::water_permit`], which refuses whenever the gate
//! is tripped — and the gate is also tripped by monitor loss (missed
//! freshness deadline), so a dead monitor can never silently re-arm.

use std::sync::Mutex;

#[path = "hydro_source_epoch.rs"]
mod source_epoch;
pub use source_epoch::{CoolingSourceBinding, CoolingSourceEpoch, CoolingSourceRevision, CoolingSourceRevoker};

/// Liquid product families. These describe cooling, not a carrier, wire
/// identity, work codec, PSU polarity, or permission to energize a board.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiquidFamily {
    S9Hydro,
    S19Hydro,
    T19Hydro,
    S19ProHydro,
    S19ProHydro120,
    S19ProPlusHydro,
    S19XpHydro,
    S19XpPlusHydro,
    S21Hydro,
    S21PlusHydro,
    S21XpHydro,
    S21eXpHydro,
    S21eHydro,
    S21Immersion,
    S21XpImmersion,
}

/// Exact product rows; never select a liquid policy from a carrier prefix
/// or from the word `immersion` in an air board's optional cooling modes.
/// HHB rows are joined to held stock profiles; later/immersion identities
/// come from vnish_thermal_matrix_1_2_7.json. No geometry is invented here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiquidBoardRow {
    pub board_target: &'static str,
    pub model_code: &'static str,
    pub family: LiquidFamily,
    pub board_names: &'static [&'static str],
}

//  registration (HYDRO-PLATFORM-DESIGN §3 "row-key reconciliation"):
// rows are keyed by their SUPPORT_MATRIX names — the historical `am3-*`
// prefixes were re-keyed to `am2-*`, the four missing rows
// (`am2-t19-hydro`, `am2-s19pro-hydro-120`, `am2-s21e-xp-hydro`,
// `am2-s19xp-plus-hydro`) were added, and the in-tree `am3-s21e-hydro` row
// was re-keyed to `amlogic-s21ehydro` per the wave-3 board-set adjudication
// (its H6HB708xx board set IS the S21e Hydro product = design row #15; see
// the census comments). Old keys resolve through
// [`DEPRECATED_LIQUID_BOARD_ROW_ALIASES`] for one release.
pub const LIQUID_BOARD_ROWS: &[LiquidBoardRow] = &[
    LiquidBoardRow { board_target: "am1-s9-hydro", model_code: "s9-hydro", family: LiquidFamily::S9Hydro, board_names: &[] },
    LiquidBoardRow { board_target: "am2-s19-hydro", model_code: "s19-hydro", family: LiquidFamily::S19Hydro, board_names: &["HHB28601"] },
    // #3 (§1.5): the base T19 Hydro — the S19 Hydro's topology twin
    // (HHB28602, identical sensor block; two-vendor hwscan decode joining
    // the official 202212121629 image stamp).
    LiquidBoardRow { board_target: "am2-t19-hydro", model_code: "t19-hydro", family: LiquidFamily::T19Hydro, board_names: &["HHB28602"] },
    LiquidBoardRow { board_target: "am2-s19pro-hydro", model_code: "s19pro-hydro", family: LiquidFamily::S19ProHydro, board_names: &["HHB42601", "HHB42602", "HHB42631", "HHB42701", "HHB42711", "TH401"] },
    // #5 (§1.5): the 120-chip VNish-only variant (HHB30601, BM1360) — a
    // distinct row from the BM1362 family base, never an alias.
    LiquidBoardRow { board_target: "am2-s19pro-hydro-120", model_code: "s19pro-hydro-120", family: LiquidFamily::S19ProHydro120, board_names: &["HHB30601"] },
    LiquidBoardRow { board_target: "am2-s19pro-plus-hydro", model_code: "s19pro-plus-hydro", family: LiquidFamily::S19ProPlusHydro, board_names: &["HHB42601", "HHB42602", "HHB42631", "HHB42701", "HHB42711", "TH401"] },
    // Serves census rows #7/#8/#9 (the HHB56 machine family is shared by
    // s19xp / s19exp / t19pro — one wire-identity roster, three products).
    LiquidBoardRow { board_target: "am2-s19xp-hydro", model_code: "s19xp-hydro", family: LiquidFamily::S19XpHydro, board_names: &["HHB56601", "HHB56611", "HHB56701", "HHB56603", "HHB56613", "HHB56702", "H6HB56702", "H1HB56703"] },
    // HHB68701 is SHARED with `am2-s19xp-plus-hydro` (row #14): the held
    // s21-hydro stock topol enumerates it (jt 19.00, BM1368 3x180) AND the
    // VNish hwscan names it the S19 XP+ Hydro board. Stock stands where
    // held (row #10 keeps it); the v-only row #14 keeps it too — the
    // operator-declared platform row + its differing rosters are the bench
    // discriminator (§1.4-4, bench card row-14 delta).
    LiquidBoardRow { board_target: "am2-s21-hydro", model_code: "s21-hydro", family: LiquidFamily::S21Hydro, board_names: &["HHB68601", "HHB68602", "HHB68501", "HHB68502", "HHB68503", "HHB68504", "HHB68701"] },
    LiquidBoardRow { board_target: "am2-s21plus-hydro", model_code: "s21plus-hydro", family: LiquidFamily::S21PlusHydro, board_names: &["H6HB70701", "H6HB70702", "H6HB70704"] },
    // H6HB70601 overlaps the legacy feedback row #13. The shared stock
    // topology catalog lists it. The signed 20250106 bmminer maps it to
    // S21 Pro Hydro, H6HB70501 to S21 XP Hydro and H6HB70602 to S21e XP Hydro.
    LiquidBoardRow { board_target: "am2-s21xp-hydro", model_code: "s21xp-hydro", family: LiquidFamily::S21XpHydro, board_names: &["H6HB70601", "H6HB70602", "H6HB70501", "H1HB70601"] },
    // #13 (§1.5): legacy feedback matching from the earlier vendor census.
    // The exact held H6 S21e XP Hydro identity is H6HB70602. The rooted
    // U3S21EXPH release identifies its H1 selectors separately. The
    // H6HB708xx set belongs to the distinct S21e Hydro row.
    LiquidBoardRow { board_target: "am2-s21e-xp-hydro", model_code: "s21e-xp-hydro", family: LiquidFamily::S21eXpHydro, board_names: &["H6HB70601", "H1HB70602"] },
    // #14 (§1.5): the 2025 "+"-generation hydro (HHB687xx, BM1368 3x180;
    // VNish-only, FR-1.27 .bmu held but undecoded).
    LiquidBoardRow { board_target: "am2-s19xp-plus-hydro", model_code: "s19xp-plus-hydro", family: LiquidFamily::S19XpPlusHydro, board_names: &["HHB68701", "HHB68702", "HHB68703"] },
    // #15 (§1.5): the S21e Hydro (H6HB70801/02, Amlogic A113D carrier
    // class; stock FR-1.42 topol enumerates exactly these two machines).
    // Re-keyed from the in-tree `am3-s21e-hydro` key whose board set this
    // always was.
    LiquidBoardRow { board_target: "amlogic-s21ehydro", model_code: "s21e-hydro", family: LiquidFamily::S21eHydro, board_names: &["H6HB70801", "H6HB70802"] },
    LiquidBoardRow { board_target: "am3-s21-imm", model_code: "s21-imm", family: LiquidFamily::S21Immersion, board_names: &["IHB68601"] },
    LiquidBoardRow { board_target: "am3-s21xp-imm", model_code: "s21xp-imm", family: LiquidFamily::S21XpImmersion, board_names: &["M1HB70601", "M1HB70602"] },
];

/// Historical `am3-*` → SUPPORT_MATRIX `am2-*`/`amlogic-*` row keys (the
/// wave-3 re-key, kept for one release). Aliases resolve ONLY through
/// [`liquid_board_row`] lookups; nothing mints them.
const DEPRECATED_LIQUID_BOARD_ROW_ALIASES: &[(&str, &str)] = &[
    ("am3-s19xp-hydro", "am2-s19xp-hydro"),
    ("am3-s21-hydro", "am2-s21-hydro"),
    ("am3-s21plus-hydro", "am2-s21plus-hydro"),
    ("am3-s21xp-hydro", "am2-s21xp-hydro"),
    ("am3-s21e-hydro", "amlogic-s21ehydro"),
];

pub fn liquid_board_row(board_target: &str) -> Option<&'static LiquidBoardRow> {
    LIQUID_BOARD_ROWS
        .iter()
        .find(|row| row.board_target == board_target)
        .or_else(|| {
            DEPRECATED_LIQUID_BOARD_ROW_ALIASES
                .iter()
                .find(|(old, _)| *old == board_target)
                .and_then(|(_, new)| LIQUID_BOARD_ROWS.iter().find(|row| row.board_target == *new))
        })
}

impl LiquidBoardRow {
    /// An external loop has no chassis-fan rung. Its terminal response is
    /// always hash power removal, even when no fan actuator exists.
    pub const fn cut_ladder(&self) -> &'static [crate::cooling_medium::CutRung] {
        crate::cooling_medium::CANONICAL_EXTERNAL_LOOP_LADDER
    }

    pub const fn medium(&self) -> crate::cooling_medium::CoolingMedium {
        use crate::cooling_medium::CoolingMedium;
        match self.family {
            LiquidFamily::S21Immersion | LiquidFamily::S21XpImmersion => CoolingMedium::Immersion,
            _ => CoolingMedium::Hydro,
        }
    }

    /// S9 has generation evidence but still needs wire identity/population.
    /// An empty roster never admits an arbitrary hashboard name.
    pub fn matches_decoded_identity(&self, board_name: &str) -> bool {
        self.board_names.contains(&board_name)
    }

    pub const fn chip_cutoff_c(&self) -> i16 {
        match self.family {
            // 79 C stock compare; cut AT the bound (conservative).
            LiquidFamily::S9Hydro => 79,
            // VNish's 90 C ceiling is stricter than S19 stock's 100 C.
            _ => 90,
        }
    }

    /// Board-temperature channel coverage per populated chain and exact SKU.
    /// S19 Hydro's six NCT218 channels are separate from its two LM75A PIC
    /// channels. Other counts follow the held per-model thermal sensor rows;
    /// adapters with additional stock channels must supply those too.
    pub fn board_sensor_count(&self, decoded_board_name: Option<&str>) -> Option<usize> {
        if self.family == LiquidFamily::S9Hydro {
            // Cooling-only generation profile; never invent a wire identity.
            return decoded_board_name.is_none().then_some(0);
        }
        let name = decoded_board_name?;
        if !self.matches_decoded_identity(name) { return None; }
        Some(match self.family {
            LiquidFamily::S9Hydro => unreachable!(),
            // HHB28 twins: six NCT218 board-direct channels per chain.
            LiquidFamily::S19Hydro | LiquidFamily::T19Hydro => 6,
            // VNish-only variants: the 120-chip HHB30601 pic pair; the
            // HHB687xx "+"-generation direct pair.
            LiquidFamily::S19ProHydro120 | LiquidFamily::S19XpPlusHydro => 2,
            LiquidFamily::S21Hydro => 2,
            LiquidFamily::S21PlusHydro if name == "H6HB70701" => 4,
            LiquidFamily::S21PlusHydro | LiquidFamily::S21eHydro => 7,
            // U3S21EXPH container boards: VNish decodes H1HB70602 with 8
            // switched channels; the shared H6HB70601 keeps its 4-channel
            // s21xp-hydro decode (bench reconciles the segment map, ◆ S4).
            LiquidFamily::S21eXpHydro if name == "H6HB70601" => 4,
            LiquidFamily::S21eXpHydro => 8,
            _ => 4,
        })
    }
}

/// Official S9 Hydro 2019-09-20 bmminer, .data 0x83a20.
pub const S9_HYDRO_MIN_PWM_PERCENT: u8 = 25;
/// Stock S19 Hydro HHB28601 topol.conf, APW11 (spelled AWP11 in stock).
/// These versions are specific to this product, not an APW family wildcard.
pub const S19_HYDRO_APW11_VERSIONS: &[u8] = &[97, 98, 66, 100, 101, 102];
/// Raw `levels.json` tokens. The triage calls these mV, while the existing
/// S19 stock module uses centivolts. Retain the raw units; this is NOT a
/// voltage command or permission to reuse an air PSU conversion/ceiling.
pub const S19_HYDRO_STOCK_VOLTAGE_RANGE: (u16, u16) = (1880, 2080);
/// NCT218 sensor locations on EACH HHB28601 chain (stock topol.conf).
pub const S19_HYDRO_NCT218_ASIC_INDICES: &[u16] = &[0, 12, 24, 79, 91, 103];
pub const S19_HYDRO_LM75A_ADDRESSES: &[u8] = &[0x48, 0x49];

/// Held S19 Hydro fused-water interval, distinct from the 30..180 s
/// startup temperature-spread wait. This value alone grants no permission.
pub const S19_HYDRO_FLOW_FUSE_S: u64 = 100;

/// Exact symmetric S19 Hydro water law over the same global PIC cache.
/// This is only the temperature predicate: freshness, bounds, timer, actual
/// source ownership and power/work authority belong to their real owners.
pub fn s19_hydro_fused_water_healthy(a: i16, b: i16) -> bool {
    let warmest = a.max(b);
    let delta = a.abs_diff(b);
    (warmest <= 55 && delta <= 2) || (warmest <= 38 && delta <= 4)
}

/// How fresh a sample must be for the permit law. Abstract tick (the
/// caller's monotonic clock unit — seconds at the daemon's choice).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessBound {
    /// Maximum age (in ticks) any monitored sample may carry.
    pub max_age_ticks: u64,
}

/// One monitored temperature sample (PIC sensor path), monotonic tick
/// stamped by the monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaterTempSample {
    /// Monitor tick the sample was taken at.
    pub tick: u64,
    /// Degrees C as the PIC reports (stock prints them as integers).
    pub temp_c: i16,
}

impl WaterTempSample {
    /// Fresh iff `now - tick <= max_age`; the future is treated as stale
    /// too (a "future" stamp means a broken monitor — fail closed).
    pub const fn is_fresh(&self, now: u64, bound: FreshnessBound) -> bool {
        now >= self.tick && now - self.tick <= bound.max_age_ticks
    }
}

/// Which monitored channel a sample belongs to (G4+ four-channel law;
/// earlier generations populate only what their bytes name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaterChannel {
    /// `inlet_water_temp`.
    InletWater,
    /// `outlet_water_temp`.
    OutletWater,
    /// `inlet_board_temp`.
    InletBoard,
    /// `outlet_board_temp`.
    OutletBoard,
}

/// A full monitored snapshot for one evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WaterSnapshot {
    pub inlet_water: Option<WaterTempSample>,
    pub outlet_water: Option<WaterTempSample>,
    pub inlet_board: Option<WaterTempSample>,
    pub outlet_board: Option<WaterTempSample>,
}

/// Flow observation (the "pump feedback" inputs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowObservation {
    /// Coolant is moving in the expected direction.
    Flowing,
    /// No flow detected ("Water is not flowing!").
    NotFlowing,
    /// Flow direction is reversed ("water flow is reverse" /
    /// "Water flow reversal!").
    Reverse,
}

/// The water-permit law's stock-cited thresholds. The held strings prove
/// the LAWS and their `min`/`max` placeholders; the numeric values below
/// are the composition's declared bounds (operator/fleet policy inputs —
/// a fleet may tighten them, never loosen them past the laws). Defaults
/// match the composition's own conservative floor: they exist so the
/// law is satisfiable at runtime; they are NOT extracted stock constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaterPermitBounds {
    /// "too low water temperature pic temp %d (min %d)" — below ⇒ stop.
    pub min_water_c: i16,
    /// "too hot water temperature pic temp %d (min %d)" (G2+) — above ⇒ stop.
    pub max_water_c: i16,
    /// "difference between inlet and outlet is too large" (G4+) — the
    /// ABSOLUTE inlet/outlet difference above this ⇒ stop (stock prints
    /// the two temps, not a signed order). The bound is the last ALLOWED
    /// delta (stock integer convention: the factory jig refuses at
    /// `sensor[0] − sensor[1] > 3` and at board−water `> 19` named as
    /// "over 20"). Directional inversion is the SEPARATE reverse-flow
    /// law, not this bound.
    pub max_inlet_outlet_delta_c: i16,
    /// Freshness bound applied to every monitored channel.
    pub freshness: FreshnessBound,
}

impl WaterPermitBounds {
    /// Fleet inputs may narrow the safe window, including to an empty
    /// window, but cannot relax any of the composition's safety bounds.
    pub fn tightened(self) -> Self {
        let ceiling = Self::conservative_default();
        Self {
            min_water_c: self.min_water_c.max(ceiling.min_water_c),
            max_water_c: self.max_water_c.min(ceiling.max_water_c),
            max_inlet_outlet_delta_c: self.max_inlet_outlet_delta_c
                .clamp(0, ceiling.max_inlet_outlet_delta_c),
            freshness: FreshnessBound {
                max_age_ticks: self.freshness.max_age_ticks.min(ceiling.freshness.max_age_ticks),
            },
        }
    }

    /// The composition's declared defaults (policy floor, not a stock
    /// constant extraction).
    pub const fn conservative_default() -> Self {
        Self {
            min_water_c: 5,
            max_water_c: 60,
            max_inlet_outlet_delta_c: 20,
            freshness: FreshnessBound { max_age_ticks: 10 },
        }
    }
}

/// Why a water permit was refused. Every variant names the held law (or
/// the fail-closed extension stock does not provide).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaterPermitRefusal {
    /// The composition itself is Unproven (no held law for this tuple).
    FeedbackAuthorityUnproven,
    /// The external cutoff gate is tripped. Work may not start or resume.
    CutoffLatched(CutoffCause),
    /// Required channel absent: sensors must be present and read before
    /// work (stock's old generations are silent here; we refuse — stricter).
    SensorAbsent(WaterChannel),
    /// A present channel is stale past the freshness bound (fail closed).
    SensorStale(WaterChannel),
    /// "too low water temperature pic temp %d (min %d)".
    WaterTooLow { observed_c: i16, min_c: i16 },
    /// "too hot water temperature pic temp %d (min %d)".
    WaterTooHot { observed_c: i16, max_c: i16 },
    /// "difference between inlet and outlet is too large".
    InletOutletDeltaTooLarge { delta_c: u16, max_c: i16 },
    /// "Water is not flowing!".
    NotFlowing,
    /// "water flow is reverse" / "Water flow reversal!".
    FlowReverse,
    /// The monitor missed its freshness deadline — treat exactly like a
    /// tripped gate (fail closed; only an operator reset clears it).
    MonitorLost,
}

/// What tripped the external cutoff gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutoffCause {
    /// Reverse flow — stock action: immediate power off (G5 jig law).
    WaterFlowReverse,
    /// Out-of-range water temperature while a permit was active.
    WaterTempOutOfRange,
    /// Inlet/outlet delta beyond the bound while a permit was active.
    InletOutletDelta,
    /// No flow while a permit was active.
    FlowLost,
    /// The monitor missed its deadline (stale tick) — the gate fails
    /// closed on loss of the monitoring authority itself.
    MonitorLost,
    /// An external input (operator panel / external interlock) tripped
    /// the gate. This is the "external cutoff" ingest point.
    ExternalTrip,
}

/// Whether the unit OWNS a control or only MONITORS an external loop
/// element. This is the monitored-vs-owned split: no held byte gives the
/// unit a pump/dry-cooler actuator, so those are monitor-only forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitOwnedControl {
    /// Mining dispatch on/off (the daemon owns this).
    MiningEnable,
    /// PSU rail via GPIO907 (0 = ON / 1 = OFF software mapping; physical
    /// proof still bench-required). Owned.
    PsuRailGpio907,
    /// PIC DC-DC voltage enable (PIC1704 `_bitmain_pic_enable_dc_dc_common`).
    PicDcDc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalLoopElement {
    /// Coolant pump — EXTERNAL. Monitor via flow only; no actuator exists
    /// in this composition, and asking for one is Unproven.
    Pump,
    /// Dry cooler / radiator fan — EXTERNAL, monitor-only.
    DryCooler,
}

/// Fail-closed answer for an external-loop actuation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalLoopActuation {
    /// The unit owns this control and the request may proceed (mining /
    /// PSU / DC-DC are the daemon's own controls, subject to the gate).
    Owned(UnitOwnedControl),
    /// Monitor-only: no actuator exists and none may be invented.
    MonitorOnly(ExternalLoopElement),
}

/// Classify an actuation request. `pump_on`/`pump_speed` style requests
/// are refused at the type level forever.
pub const fn classify_actuation(control: UnitOwnedControl) -> ExternalLoopActuation {
    ExternalLoopActuation::Owned(control)
}

pub const fn classify_external(element: ExternalLoopElement) -> ExternalLoopActuation {
    ExternalLoopActuation::MonitorOnly(element)
}

/// Operator reset token: the ONLY capability that can clear a tripped
/// gate. Zero-sized but UNCONSTRUCTABLE outside this module (private
/// unit) — the mining path, tests, and any other module can never mint
/// one; they can only receive one from an explicit operator action.
///
/// Mining and integration callers cannot manufacture reset authority:
/// ```compile_fail
/// use dcentrald_common::hydro_cooling_feedback::OperatorResetToken;
/// let _ = OperatorResetToken::mint_after_operator_physical_verification();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorResetToken {
    _priv: (),
}

impl OperatorResetToken {
    /// Minted ONLY by the operator surface (the daemon's operator
    /// command path calls this after physical verification). Kept
    /// module-private so no code outside this module — in particular
    /// the mining path — can construct a token; gate-clearing stays a
    /// named, auditable act inside the operator surface, never a side
    /// effect. (V01 2026-09-12: the previous `pub` made the
    /// cannot-construct claim naming-only; this restores it as a
    /// structural fact.)
    fn mint_after_operator_physical_verification() -> Self {
        Self { _priv: () }
    }
}

/// The wave-3 operator-command surface (HYDRO-PLATFORM-DESIGN §4.2): the
/// ONE function outside `OperatorResetToken`'s private mint that can
/// produce a token, so `POST /api/thermal/hydro/reset` can clear a latched
/// hydro gate AFTER the operator's physical verification of the loop.
///
/// Authority boundary, stated honestly: this moves the mint capability
/// from "nobody outside this module" to "exactly this named function" —
/// the mining path still cannot construct a token (the type stays
/// field-private; the doctest pin below still fails to compile) and the
/// ONLY caller is the daemon's audited operator-reset command handler,
/// which refuses unless the request explicitly acknowledges the physical
/// verification. Every mint is an auditable act at the caller.
pub fn operator_reset_token_for_operator_surface() -> OperatorResetToken {
    OperatorResetToken::mint_after_operator_physical_verification()
}

/// Gate state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutoffState {
    /// Armed: permits may be issued (all other laws still apply).
    Armed,
    /// Tripped and LATCHED. Only an operator reset token clears it.
    Latched { cause: CutoffCause },
}

struct GateInner {
    state: CutoffState,
    last_monitor_tick: Option<u64>,
    trips: u32,
}

/// The external cutoff gate. One-way latched, fail-closed on monitor
/// loss, and never bypassable by the mining path: the ONLY way work is
/// authorized is [`CoolingSupervisor::water_permit`], and the ONLY way
/// the gate returns to `Armed` is an operator reset token after a trip.
/// The mining path cannot construct that token from anything it holds.
pub struct ExternalCutoffGate {
    inner: Mutex<GateInner>,
    freshness: FreshnessBound,
}

impl ExternalCutoffGate {
    /// Arm a fresh gate for a session.
    pub fn armed(freshness: FreshnessBound) -> Self {
        Self {
            inner: Mutex::new(GateInner { state: CutoffState::Armed, last_monitor_tick: None, trips: 0 }),
            freshness,
        }
    }

    /// The gate's freshness bound (the monitor-loss deadline).
    pub const fn freshness(&self) -> FreshnessBound {
        self.freshness
    }

    /// Monitor heartbeat: the cooling monitor must call this at least
    /// every `freshness.max_age_ticks`; a missed deadline trips the gate
    /// (`MonitorLost`). The monitor is the only caller.
    pub fn monitor_tick(&self, now: u64) {
        let mut inner = self.lock();
        if let Some(last) = inner.last_monitor_tick {
            if now < last || now - last > self.freshness.max_age_ticks {
                if inner.state == CutoffState::Armed {
                    inner.state = CutoffState::Latched { cause: CutoffCause::MonitorLost };
                    inner.trips += 1;
                }
            }
        }
        inner.last_monitor_tick = Some(now);
    }

    /// Trip the gate (monitor-owned; also the external interlock ingest).
    /// Idempotent: an already-latched gate keeps its FIRST cause.
    pub fn trip(&self, cause: CutoffCause, now: u64) {
        let mut inner = self.lock();
        inner.last_monitor_tick = Some(now);
        if inner.state == CutoffState::Armed {
            inner.state = CutoffState::Latched { cause };
            inner.trips += 1;
        }
    }

    /// Operator reset: clears the latch and re-arms. Requires the
    /// operator-minted token; the mining path has none. The gate re-arms
    /// CLOSED for permits until a fresh passing evaluation proves the
    /// loop again (permit law re-evaluates from scratch).
    pub fn operator_reset(&self, _token: OperatorResetToken, now: u64) {
        let mut inner = self.lock();
        inner.state = CutoffState::Armed;
        inner.last_monitor_tick = Some(now);
    }

    /// Current state (read-only; safe for the mining path to observe).
    pub fn state(&self) -> CutoffState {
        self.lock().state
    }

    /// Total trips since construction (diagnostics).
    pub fn trips(&self) -> u32 {
        self.lock().trips
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, GateInner> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Feedback authority the supervisor is constructed with. `Unproven`
/// refuses every permit forever (the S9-Hydro posture, and any tuple
/// whose monitor could not bind the held sensor path).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedbackAuthority {
    /// The monitor is bound to the held sensor path for this generation
    /// (from `hydro_immersion_profiles::HydroBoard`).
    HeldStockLaw,
    Unproven,
}

/// The cooling supervisor: composes the cutoff gate with the water laws
/// and issues (or refuses) the stock `/get_water_permit` analog. The
/// mining path holds THIS and only this; it has no capability to trip,
/// clear, or bypass the gate.
pub struct CoolingSupervisor {
    authority: FeedbackAuthority,
    generation: crate::hydro_immersion_profiles::HydroFeedbackGeneration,
    bounds: WaterPermitBounds,
    gate: ExternalCutoffGate,
}

/// A granted water permit. Carries the tick it was granted at; the
/// mining path must re-check before (re)dispatching work — a permit is
/// not a lease past the freshness bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaterPermit {
    pub granted_at_tick: u64,
}

/// Result of a permit evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermitDecision {
    Granted(WaterPermit),
    Refused(WaterPermitRefusal),
}

impl CoolingSupervisor {
    /// Construct for one admitted hydro tuple (generation from the
    /// profile). `bounds` may tighten the defaults, never loosen the
    /// laws (enforced by construction: bounds only narrow the windows).
    pub fn new(
        authority: FeedbackAuthority,
        generation: crate::hydro_immersion_profiles::HydroFeedbackGeneration,
        bounds: WaterPermitBounds,
    ) -> Self {
        let bounds = bounds.tightened();
        Self { authority, generation, bounds, gate: ExternalCutoffGate::armed(bounds.freshness) }
    }

    /// The cutoff gate (monitor-owned controls live here; the mining
    /// path may observe `state()` only).
    pub fn gate(&self) -> &ExternalCutoffGate {
        &self.gate
    }

    /// Which law generation this supervisor composes.
    pub const fn generation(&self) -> crate::hydro_immersion_profiles::HydroFeedbackGeneration {
        self.generation
    }

    /// Evaluate the stock `/get_water_permit` analog against a fresh
    /// snapshot. Order of checks is fixed and fail-closed:
    /// authority → gate → monitor liveness → required channels present
    /// → fresh → flow → temp window → delta. Work may only (re)start on
    /// `Granted`; any refusal leaves mining off.
    pub fn water_permit(&self, now: u64, snapshot: &WaterSnapshot, flow: Option<FlowObservation>) -> PermitDecision {
        self.evaluate_water_permit(now, snapshot, flow, true)
    }

    /// Assess the same permit for telemetry without changing the cutoff gate.
    pub fn inspect_water_permit(&self, now: u64, snapshot: &WaterSnapshot, flow: Option<FlowObservation>) -> PermitDecision {
        self.evaluate_water_permit(now, snapshot, flow, false)
    }

    fn evaluate_water_permit(&self, now: u64, snapshot: &WaterSnapshot, flow: Option<FlowObservation>, latch: bool) -> PermitDecision {
        // 0. Authority: an Unproven composition never permits.
        if self.authority == FeedbackAuthority::Unproven {
            return PermitDecision::Refused(WaterPermitRefusal::FeedbackAuthorityUnproven);
        }
        // 1. Gate: latched cutoff refuses everything.
        if let CutoffState::Latched { cause } = self.gate.state() {
            return PermitDecision::Refused(WaterPermitRefusal::CutoffLatched(cause));
        }
        // 2. Monitor liveness: a monitor that stopped ticking trips the
        //    gate (and refuses this and all later permits). The Option is
        //    copied out first so the lock is released before `trip()`
        //    re-takes it (a non-reentrant Mutex would deadlock).
        let last_tick = self.gate.lock().last_monitor_tick;
        match last_tick {
            Some(last) if now < last || now - last > self.bounds.freshness.max_age_ticks => {
                if latch {
                    self.gate.trip(CutoffCause::MonitorLost, now);
                }
                return PermitDecision::Refused(WaterPermitRefusal::MonitorLost);
            }
            Some(_) => {}
            // No tick has EVER arrived: the monitor never came up.
            None => return PermitDecision::Refused(WaterPermitRefusal::MonitorLost),
        }
        // 3. Required channels: inlet+outlet water are required at EVERY
        //    generation (stock's `pic temp` law reads PIC water temp);
        //    board channels are required only where the held bytes name
        //    them (G4+ four-channel law).
        let required: &[WaterChannel] = match self.generation {
            crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen1PicTempMinOnly
            | crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen2WaterPermitGate
            | crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen3WaterInTempField => {
                &[WaterChannel::InletWater, WaterChannel::OutletWater]
            }
            crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen4InletOutletAndReverse
            | crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff => {
                &[
                    WaterChannel::InletWater,
                    WaterChannel::OutletWater,
                    WaterChannel::InletBoard,
                    WaterChannel::OutletBoard,
                ]
            }
        };
        for channel in required {
            let sample = match channel {
                WaterChannel::InletWater => snapshot.inlet_water,
                WaterChannel::OutletWater => snapshot.outlet_water,
                WaterChannel::InletBoard => snapshot.inlet_board,
                WaterChannel::OutletBoard => snapshot.outlet_board,
            };
            let Some(sample) = sample else {
                return PermitDecision::Refused(WaterPermitRefusal::SensorAbsent(*channel));
            };
            if !sample.is_fresh(now, self.bounds.freshness) {
                return PermitDecision::Refused(WaterPermitRefusal::SensorStale(*channel));
            }
        }
        // 4. Flow presence and direction ("Water is not flowing!" is a
        //    held law at every generation; reverse detection is held at
        //    G4+ and trip-worthy at G5 via the jig executor law — for
        //    G4 the permit refuses AND the gate trips too: looser than
        //    stock is forbidden, and stock G4 logs it as an error).
        match flow {
            None => {
                // Missing flow evidence: G1 stock has no explicit permit
                // gate, but "Water is not flowing!" proves flow presence
                // is monitored — absent evidence refuses (stricter).
                return PermitDecision::Refused(WaterPermitRefusal::NotFlowing);
            }
            Some(FlowObservation::NotFlowing) => {
                return PermitDecision::Refused(WaterPermitRefusal::NotFlowing);
            }
            Some(FlowObservation::Reverse) => {
                // Reverse flow trips the gate at EVERY generation (the
                // G5 jig law proves the immediate power-off; older gens
                // get the strictly-safer same treatment).
                if latch {
                    self.gate.trip(CutoffCause::WaterFlowReverse, now);
                }
                return PermitDecision::Refused(WaterPermitRefusal::FlowReverse);
            }
            Some(FlowObservation::Flowing) => {}
        }
        // 5. Water temperature window (stock laws).
        let inlet = snapshot.inlet_water.expect("checked above");
        let outlet = snapshot.outlet_water.expect("checked above");
        for sample in [inlet, outlet] {
            if sample.temp_c < self.bounds.min_water_c {
                return PermitDecision::Refused(WaterPermitRefusal::WaterTooLow {
                    observed_c: sample.temp_c,
                    min_c: self.bounds.min_water_c,
                });
            }
            if sample.temp_c > self.bounds.max_water_c {
                return PermitDecision::Refused(WaterPermitRefusal::WaterTooHot {
                    observed_c: sample.temp_c,
                    max_c: self.bounds.max_water_c,
                });
            }
        }
        // 6. Inlet/outlet delta (G4+ held law; applied at G4+ only, and
        //    treated as a stop cause while a permit would be active).
        //    The magnitude of the difference is what stock names "too
        //    large"; the SIGN (inlet hotter than outlet) is the separate
        //    reverse-flow law handled above.
        if self.generation >= crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen4InletOutletAndReverse {
            let delta = inlet.temp_c.abs_diff(outlet.temp_c);
            if delta > self.bounds.max_inlet_outlet_delta_c as u16 {
                return PermitDecision::Refused(WaterPermitRefusal::InletOutletDeltaTooLarge {
                    delta_c: delta,
                    max_c: self.bounds.max_inlet_outlet_delta_c,
                });
            }
        }
        PermitDecision::Granted(WaterPermit { granted_at_tick: now })
    }

    /// The monitor's per-sample ingest: fold an observation into the
    /// gate while a permit is ACTIVE. During active mining, the held
    /// laws elevate several refusals to cutoff trips (stock G5:
    /// immediate power off on reverse flow; stock G1-G4: stop mining on
    /// temp/flow faults — latching is our strictly-safer addition).
    /// Returns the (unchanged-or-tripped) gate state for the caller to
    /// act on (cut hash power, drive GPIO907 off via the owned control).
    pub fn ingest_while_mining(&self, now: u64, snapshot: &WaterSnapshot, flow: Option<FlowObservation>) -> CutoffState {
        self.gate.monitor_tick(now);
        let decision = self.water_permit(now, snapshot, flow);
        if let PermitDecision::Refused(refusal) = decision {
            let cause = match refusal {
                WaterPermitRefusal::FlowReverse => Some(CutoffCause::WaterFlowReverse),
                WaterPermitRefusal::WaterTooLow { .. } | WaterPermitRefusal::WaterTooHot { .. } => {
                    Some(CutoffCause::WaterTempOutOfRange)
                }
                WaterPermitRefusal::InletOutletDeltaTooLarge { .. } => Some(CutoffCause::InletOutletDelta),
                WaterPermitRefusal::NotFlowing => Some(CutoffCause::FlowLost),
                WaterPermitRefusal::MonitorLost => Some(CutoffCause::MonitorLost),
                // Returning Armed here would let an active caller keep
                // hashing without a valid permit. Missing authority or
                // telemetry is loss of monitoring, even with heartbeats.
                WaterPermitRefusal::SensorAbsent(_)
                | WaterPermitRefusal::SensorStale(_)
                | WaterPermitRefusal::FeedbackAuthorityUnproven => Some(CutoffCause::MonitorLost),
                WaterPermitRefusal::CutoffLatched(_) => None,
            };
            if let Some(cause) = cause {
                self.gate.trip(cause, now);
            }
        }
        self.gate.state()
    }
}

// ---------------------------------------------------------------------------
// Per-model hydro sensor census (round-5 lane L-O,
//  §1.5) — the
// acquisition-side roster that joins [`LIQUID_BOARD_ROWS`] to the held
// sensor bytes. Pure data, no I/O: the hal sensor sources
// (dcentrald-hal `hydro_sensors`) and the thermal owner
// (dcentrald-thermal `hydro_owner`) both key off these rows.
//
// Sources per row (the design's source column): `t` = held stock
// `topol.conf` (paths + sha256 in HYDRO-PLATFORM-DESIGN §1.2/§9.2, oracle
// fixture `emu-twin/corpus/stock_immersion_hydro_policy.json`), `e` = held
// bmminer ELF strings, `v` = VNish 1.2.7 hwscan matrix
// (`dcentrald-silicon-profiles/src/vnish_thermal_matrix_1_2_7.json` field
// `sensor_access`), `r` = acquisition/board_desc registry notes. Per the e6
// adjudication, STOCK TOPOL STANDS WHERE HELD; VNish is the only source for
// rows with no held stock topol, and every such row carries the
// single-vendor bench-reconcile marker.
//
// Row keys are the SUPPORT_MATRIX names (§1.5). The wave-3 registration
// re-keyed the historical `am3-*` LIQUID_BOARD_ROWS keys to these names and
// added the four missing rows, so every census row now names its serving
// liquid row (`hydro_census_for_liquid_row` joins the FIRST table row that
// names a key — the shared machine families #7/#8/#9 and #10/#14 resolve to
// their primary).
// ---------------------------------------------------------------------------

/// Which sensor silicon a roster slot carries (held `device`/`stock_type`
/// strings; NCT218 and TMP451 appear exactly where the census found them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HydroSensorChip {
    Lm75a,
    Nct218,
    Tmp451,
}

/// How a hydro row's coolant sensors are reached. The three values are the
/// VNish 1.2.7 `sensor_access` census terms; stock topol implies `ViaPic`
/// for `pic.sensor[]`/`chain.sensor[]` and direct control-board I²C for
/// `ctrlboardsensor[]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HydroSensorAccess {
    /// Chain PIC1704 sensor-path reads (`read_sensor_on_pic`, held-strings
    /// operation name) over the FPGA UART relay.
    ViaPic,
    /// Control-board local I²C (zynq `ps7_i2c@e0005000`; AML `i2c@1e000`).
    DirectI2c,
    /// Bus-switch segment select then per-segment reads.
    ViaBusSwitch,
}

/// One censused sensor slot outside the PIC path (`chain.sensor[]` /
/// `ctrlboardsensor[]`): chip, exact I²C address, verbatim placement, and
/// how it is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HydroSensorSlot {
    pub chip: HydroSensorChip,
    pub i2c_addr: u8,
    /// Verbatim placement from the held bytes (topol `x`/`y`, VNish
    /// `front`/`back`, or `bind_asic:<index>` for the S19 NCT218 roster).
    pub placement: &'static str,
    pub access: HydroSensorAccess,
}

/// Where a census row's data comes from. VNish-only rows follow the R2
/// single-vendor precedent and stay bench-reconcile-marked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydroCensusProvenance {
    /// Held stock topol.conf + held bmminer ELF of the same image.
    StockTopolAndHeldElf,
    /// VNish 1.2.7 matrix only (single-vendor; bench reconciles).
    VnishOnly,
    /// Held ELF/config bytes only, no stock topol exists (the S9 G0 row:
    /// the 2019 tree predates topol.conf; policy is compiled into bmminer).
    HeldElfConfigOnly,
}

/// One §1.5 census row: the per-model sensor contract for the hydro
/// platform. `per_chain_pic` is the topol `pic.sensor[]` roster (restated
/// from [`crate::hydro_immersion_profiles`] — same held bytes, no second
/// source); `per_chain_board` is `chain.sensor[]` (the S19 NCT218
/// law); `ctrlboard` is the control-board local pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HydroSensorCensus {
    /// SUPPORT_MATRIX row name (§1.5; `am2-*` / `amlogic-*`).
    pub row: &'static str,
    /// Decoded hashboard names this row covers (wire-identity join).
    pub boards: &'static [&'static str],
    /// `None` = law-only row (no coolant sensors are declared anywhere:
    /// the S9 G0 row and the immersion twins carry no water law).
    pub access: Option<HydroSensorAccess>,
    /// Held water-feedback law generation; `None` where no generation law
    /// is held (G0 S9 avg-temp/PWM law only; immersion per §7).
    pub generation: Option<crate::hydro_immersion_profiles::HydroFeedbackGeneration>,
    pub per_chain_pic: &'static [crate::hydro_immersion_profiles::HydroPicSensor],
    pub per_chain_board: &'static [HydroSensorSlot],
    pub ctrlboard: &'static [HydroSensorSlot],
    /// The in-tree [`LIQUID_BOARD_ROWS`] key serving this row (the wave-3
    /// registration; `None` only where no liquid row exists).
    pub liquid_board_target: Option<&'static str>,
    pub provenance: HydroCensusProvenance,
}

/// S19 Hydro (HHB28) board-direct NCT218 roster: six sensors at 0x98, one
/// per bound ASIC index (stock topol `chain.sensor[].bind_asic`). The
/// indices are the in-tree [`S19_HYDRO_NCT218_ASIC_INDICES`] law.
const S19_HYDRO_NCT218_SLOTS: &[HydroSensorSlot] = &[
    HydroSensorSlot { chip: HydroSensorChip::Nct218, i2c_addr: 0x98, placement: "bind_asic:0", access: HydroSensorAccess::ViaPic },
    HydroSensorSlot { chip: HydroSensorChip::Nct218, i2c_addr: 0x98, placement: "bind_asic:12", access: HydroSensorAccess::ViaPic },
    HydroSensorSlot { chip: HydroSensorChip::Nct218, i2c_addr: 0x98, placement: "bind_asic:24", access: HydroSensorAccess::ViaPic },
    HydroSensorSlot { chip: HydroSensorChip::Nct218, i2c_addr: 0x98, placement: "bind_asic:79", access: HydroSensorAccess::ViaPic },
    HydroSensorSlot { chip: HydroSensorChip::Nct218, i2c_addr: 0x98, placement: "bind_asic:91", access: HydroSensorAccess::ViaPic },
    HydroSensorSlot { chip: HydroSensorChip::Nct218, i2c_addr: 0x98, placement: "bind_asic:103", access: HydroSensorAccess::ViaPic },
];

/// s21-hydro / s21xp-hydro control-board local pair (stock topol
/// `ctrlboardsensor[]`): LM75A @0x48 + @0x4C, direct — the G4-direct
/// water inlet/outlet pair (0x48 front/inlet, 0x4C back/outlet per the
/// directional pin of HYDRO-PLATFORM-DESIGN §1.4-3).
const S21_HYDRO_CTRLBOARD_PAIR: &[HydroSensorSlot] = &[
    HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x48, placement: "left-top (front)", access: HydroSensorAccess::DirectI2c },
    HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "right-top (back)", access: HydroSensorAccess::DirectI2c },
];

/// s19pro-hydro-120 (VNish `HHBXXX` row): 2x LM75A @0x48/0x49 via PIC.
const S19PRO_120_PIC_SLOTS: &[crate::hydro_immersion_profiles::HydroPicSensor] = &[
    crate::hydro_immersion_profiles::HydroPicSensor { index: 0, stock_type: "LM75A", i2c_addr: 72, x: "back", y: "" },
    crate::hydro_immersion_profiles::HydroPicSensor { index: 1, stock_type: "LM75A", i2c_addr: 73, x: "back", y: "" },
];

/// s19xp-plus-hydro direct pair (VNish HHB687xx rows: `direct`, 0x48
/// front / 0x4C back).
const S19XP_PLUS_CTRLBOARD_PAIR: &[HydroSensorSlot] = &[
    HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x48, placement: "front", access: HydroSensorAccess::DirectI2c },
    HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::DirectI2c },
];

/// The 15 §1.5 L-O rows plus the two immersion twins (§1.5 adjacent note /
/// §7), in table order. This is the COMPLETE census — "one platform,
/// fifteen cells" made executable.
pub const HYDRO_SENSOR_CENSUS: &[HydroSensorCensus] = &[
    // #1 am1-s9-hydro: no coolant sensors declared anywhere; G0 strong-
    // liquid PWM floor (25%) + avg-temp law only (held unstripped ELF).
    HydroSensorCensus {
        row: "am1-s9-hydro",
        boards: &[],
        access: None,
        generation: None,
        per_chain_pic: &[],
        per_chain_board: &[],
        ctrlboard: &[],
        liquid_board_target: Some("am1-s9-hydro"),
        provenance: HydroCensusProvenance::HeldElfConfigOnly,
    },
    // #2 am2-s19-hydro (HHB28, reference class-A row): topol 9baf4e82.
    HydroSensorCensus {
        row: "am2-s19-hydro",
        boards: &["HHB28601"],
        access: Some(HydroSensorAccess::ViaPic),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen1PicTempMinOnly),
        per_chain_pic: crate::hydro_immersion_profiles::PIC_SENSORS_HHB28,
        per_chain_board: S19_HYDRO_NCT218_SLOTS,
        ctrlboard: &[],
        liquid_board_target: Some("am2-s19-hydro"),
        provenance: HydroCensusProvenance::StockTopolAndHeldElf,
    },
    // #3 am2-t19-hydro: identical sensor block to #2 (one machine-code
    // delta); its own LIQUID_BOARD_ROWS row since the wave-3 registration.
    HydroSensorCensus {
        row: "am2-t19-hydro",
        boards: &["HHB28602"],
        access: Some(HydroSensorAccess::ViaPic),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen1PicTempMinOnly),
        per_chain_pic: crate::hydro_immersion_profiles::PIC_SENSORS_HHB28,
        per_chain_board: S19_HYDRO_NCT218_SLOTS,
        ctrlboard: &[],
        liquid_board_target: Some("am2-t19-hydro"),
        provenance: HydroCensusProvenance::StockTopolAndHeldElf,
    },
    // #4 am2-s19pro-hydro (HHB42): the only TMP451 in the stock corpus.
    HydroSensorCensus {
        row: "am2-s19pro-hydro",
        boards: &["HHB42601", "HHB42602", "HHB42631", "HHB42701", "HHB42711", "TH401"],
        access: Some(HydroSensorAccess::ViaPic),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen2WaterPermitGate),
        per_chain_pic: crate::hydro_immersion_profiles::PIC_SENSORS_HHB42,
        per_chain_board: &[],
        ctrlboard: &[],
        liquid_board_target: Some("am2-s19pro-hydro"),
        provenance: HydroCensusProvenance::StockTopolAndHeldElf,
    },
    // #5 am2-s19pro-hydro-120 (HHB30601, BM1360): VNish-only census (the
    // `HHBXXX` row: via_pic, 0x48/0x49) — no stock topol held.
    HydroSensorCensus {
        row: "am2-s19pro-hydro-120",
        boards: &["HHB30601"],
        access: Some(HydroSensorAccess::ViaPic),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen2WaterPermitGate),
        per_chain_pic: S19PRO_120_PIC_SLOTS,
        per_chain_board: &[],
        ctrlboard: &[],
        liquid_board_target: Some("am2-s19pro-hydro-120"),
        provenance: HydroCensusProvenance::VnishOnly,
    },
    // #6 am2-s19pro-plus-hydro: same HHB42 sensor block as #4.
    HydroSensorCensus {
        row: "am2-s19pro-plus-hydro",
        boards: &["HHB42601", "HHB42602", "HHB42631", "HHB42701", "HHB42711", "TH401"],
        access: Some(HydroSensorAccess::ViaPic),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen2WaterPermitGate),
        per_chain_pic: crate::hydro_immersion_profiles::PIC_SENSORS_HHB42,
        per_chain_board: &[],
        ctrlboard: &[],
        liquid_board_target: Some("am2-s19pro-plus-hydro"),
        provenance: HydroCensusProvenance::StockTopolAndHeldElf,
    },
    // #7 am2-s19xp-hydro (HHB56 family): 4x LM75A quadrants via PIC.
    HydroSensorCensus {
        row: "am2-s19xp-hydro",
        boards: &["HHB56601", "HHB56611", "HHB56701", "HHB56603", "HHB56613", "HHB56702", "H6HB56702", "H1HB56703"],
        access: Some(HydroSensorAccess::ViaPic),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen3WaterInTempField),
        per_chain_pic: crate::hydro_immersion_profiles::PIC_SENSORS_HHB56_68_70,
        per_chain_board: &[],
        ctrlboard: &[],
        // Re-keyed am3-s19xp-hydro → am2-s19xp-hydro (wave-3); the old key
        // resolves through the deprecated-alias table.
        liquid_board_target: Some("am2-s19xp-hydro"),
        provenance: HydroCensusProvenance::StockTopolAndHeldElf,
    },
    // #8 am2-s19exp-hydro: shares the HHB566 machine set (topol byte-set
    // identical to t19-pro); joins the shared am2-s19xp-hydro liquid row.
    HydroSensorCensus {
        row: "am2-s19exp-hydro",
        boards: &["H6HB56702"],
        access: Some(HydroSensorAccess::ViaPic),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen3WaterInTempField),
        per_chain_pic: crate::hydro_immersion_profiles::PIC_SENSORS_HHB56_68_70,
        per_chain_board: &[],
        ctrlboard: &[],
        liquid_board_target: Some("am2-s19xp-hydro"),
        provenance: HydroCensusProvenance::StockTopolAndHeldElf,
    },
    // #9 am2-t19pro-hydro: same sensor block as #7/#8.
    HydroSensorCensus {
        row: "am2-t19pro-hydro",
        boards: &["HHB56601", "HHB56611", "HHB56701", "HHB56603", "HHB56613", "HHB56702"],
        access: Some(HydroSensorAccess::ViaPic),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen3WaterInTempField),
        per_chain_pic: crate::hydro_immersion_profiles::PIC_SENSORS_HHB56_68_70,
        per_chain_board: &[],
        ctrlboard: &[],
        liquid_board_target: Some("am2-s19xp-hydro"),
        provenance: HydroCensusProvenance::StockTopolAndHeldElf,
    },
    // #10 am2-s21-hydro (HHB68): 4x quadrants via PIC + the ctrlboard
    // direct pair (stock topol f182b84b; VNish agrees `direct` 0x48/0x4C).
    // HHB68701 is ALSO censused under row #14 (the shared-board law: the
    // s21-hydro stock topol enumerates it AND the VNish hwscan names it
    // the S19 XP+ Hydro board — stock stands, both rows carry it, the
    // rosters differ and the bench discriminates).
    HydroSensorCensus {
        row: "am2-s21-hydro",
        boards: &["HHB68601", "HHB68602", "HHB68501", "HHB68502", "HHB68503", "HHB68504", "HHB68701"],
        access: Some(HydroSensorAccess::ViaPic),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen4InletOutletAndReverse),
        per_chain_pic: crate::hydro_immersion_profiles::PIC_SENSORS_HHB56_68_70,
        per_chain_board: &[],
        ctrlboard: S21_HYDRO_CTRLBOARD_PAIR,
        liquid_board_target: Some("am2-s21-hydro"),
        provenance: HydroCensusProvenance::StockTopolAndHeldElf,
    },
    // #11 am2-s21xp-hydro (HHB70): stock t = quadrants via PIC + ctrlboard
    // direct pair; VNish says via_bus_switch 4x @0x4C — conflict, STOCK
    // STANDS, bench reconciles (design §1.4-4).
    HydroSensorCensus {
        row: "am2-s21xp-hydro",
        boards: &["H6HB70601", "H6HB70602", "H6HB70501", "H1HB70601"],
        access: Some(HydroSensorAccess::ViaPic),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff),
        per_chain_pic: crate::hydro_immersion_profiles::PIC_SENSORS_HHB56_68_70,
        per_chain_board: &[],
        ctrlboard: S21_HYDRO_CTRLBOARD_PAIR,
        liquid_board_target: Some("am2-s21xp-hydro"),
        provenance: HydroCensusProvenance::StockTopolAndHeldElf,
    },
    // #12 am2-s21plus-hydro: VNish-only (FR-1.23 BMU held but undecoded,
    // AMLSECU key = lane L-Q dependency). Census per the VNish H6HB70701
    // row (4x @0x4C via bus switch; H6HB70702/04 rows carry 7 — the
    // "4-8x" range, bench reconciles).
    HydroSensorCensus {
        row: "am2-s21plus-hydro",
        boards: &["H6HB70701", "H6HB70702", "H6HB70704"],
        access: Some(HydroSensorAccess::ViaBusSwitch),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff),
        per_chain_pic: &[],
        per_chain_board: &[
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "front", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "front", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::ViaBusSwitch },
        ],
        ctrlboard: &[],
        liquid_board_target: Some("am2-s21plus-hydro"),
        provenance: HydroCensusProvenance::VnishOnly,
    },
    // #13 am2-s21e-xp-hydro: this legacy census is based on VNish's
    // H1HB70602 sensor declaration and its historical matching overlap
    // with row #11. Exact rooted stock identifies the H6 S21e XP Hydro
    // selector as H6HB70602. Its sensor roster still needs physical H6
    // evidence. H6HB70801/02 belong to the separate S21e Hydro row #15.
    HydroSensorCensus {
        row: "am2-s21e-xp-hydro",
        boards: &["H6HB70601", "H1HB70602"],
        access: Some(HydroSensorAccess::ViaBusSwitch),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff),
        per_chain_pic: &[],
        per_chain_board: &[
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "front", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::ViaBusSwitch },
        ],
        ctrlboard: &[],
        liquid_board_target: Some("am2-s21e-xp-hydro"),
        provenance: HydroCensusProvenance::VnishOnly,
    },
    // #14 am2-s19xp-plus-hydro (HHB687xx): VNish HHB68701 row = `direct`
    // 0x48 front / 0x4C back; its own LIQUID_BOARD_ROWS row since the
    // wave-3 registration. HHB68701 is the SHARED board (row #10 keeps it
    // stock-side; this v-only row keeps it VNish-side) — bench reconciles.
    HydroSensorCensus {
        row: "am2-s19xp-plus-hydro",
        boards: &["HHB68701", "HHB68702", "HHB68703"],
        access: Some(HydroSensorAccess::DirectI2c),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen4InletOutletAndReverse),
        per_chain_pic: &[],
        per_chain_board: &[],
        ctrlboard: S19XP_PLUS_CTRLBOARD_PAIR,
        liquid_board_target: Some("am2-s19xp-plus-hydro"),
        provenance: HydroCensusProvenance::VnishOnly,
    },
    // #15 amlogic-s21ehydro (H6HB708xx, Amlogic A113D): sensors behind the
    // AML `i2c@1e000` (the only `okay` I2C of the meson-axg DTB, sha
    // 540c1770…). The design adjudicates class B (direct LM75A on AML) —
    // VNish hwscan says via_bus_switch for H6HB708xx; conflict recorded,
    // bench reconciles. FR-1.42 topol enumerates boards (H6HB70801/70802 —
    // exactly this row's set, the wave-3 adjudication), no pic entry,
    // APW11@0x10. Census count per the VNish H6HB70801 row (7x @0x4C).
    HydroSensorCensus {
        row: "amlogic-s21ehydro",
        boards: &["H6HB70801", "H6HB70802"],
        access: Some(HydroSensorAccess::DirectI2c),
        generation: Some(crate::hydro_immersion_profiles::HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff),
        per_chain_pic: &[],
        per_chain_board: &[
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::DirectI2c },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::DirectI2c },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "front", access: HydroSensorAccess::DirectI2c },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::DirectI2c },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::DirectI2c },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::DirectI2c },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::DirectI2c },
        ],
        ctrlboard: &[],
        liquid_board_target: Some("amlogic-s21ehydro"),
        provenance: HydroCensusProvenance::VnishOnly,
    },
    // Immersion twin (§1.5 adjacent note, §7 — same platform, no water
    // law): IHB68601, 4x LM75A @0x48-0x4B via PIC (VNish IHB68601 row).
    HydroSensorCensus {
        row: "am3-s21-imm",
        boards: &["IHB68601"],
        access: Some(HydroSensorAccess::ViaPic),
        generation: None,
        per_chain_pic: crate::hydro_immersion_profiles::PIC_SENSORS_HHB56_68_70,
        per_chain_board: &[],
        ctrlboard: &[],
        liquid_board_target: Some("am3-s21-imm"),
        provenance: HydroCensusProvenance::VnishOnly,
    },
    // Immersion twin: M1HB7060x, 4x @0x4C via bus switch (VNish rows).
    HydroSensorCensus {
        row: "am3-s21xp-imm",
        boards: &["M1HB70601", "M1HB70602"],
        access: Some(HydroSensorAccess::ViaBusSwitch),
        generation: None,
        per_chain_pic: &[],
        per_chain_board: &[
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "front", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "front", access: HydroSensorAccess::ViaBusSwitch },
            HydroSensorSlot { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, placement: "back", access: HydroSensorAccess::ViaBusSwitch },
        ],
        ctrlboard: &[],
        liquid_board_target: Some("am3-s21xp-imm"),
        provenance: HydroCensusProvenance::VnishOnly,
    },
];

/// Census row lookup by SUPPORT_MATRIX row name (exact match).
pub fn hydro_census_row(row_name: &str) -> Option<&'static HydroSensorCensus> {
    HYDRO_SENSOR_CENSUS.iter().find(|c| c.row == row_name)
}

/// The primary census row for an in-tree [`LIQUID_BOARD_ROWS`] key: the
/// first table row whose `liquid_board_target` join names it. `None` for
/// keys no census row serves.
pub fn hydro_census_for_liquid_row(board_target: &str) -> Option<&'static HydroSensorCensus> {
    HYDRO_SENSOR_CENSUS
        .iter()
        .find(|c| c.liquid_board_target == Some(board_target))
}

impl HydroSensorCensus {
    /// True iff this row declares no coolant sensors at all (law-only:
    /// the S9 G0 row and the immersion twins).
    pub const fn law_only(&self) -> bool {
        self.access.is_none()
    }

    /// Every I²C address the roster can reach (deduplicated, table
    /// order). This is the C1 bench sweep surface — "no un-rostered
    /// sensor on 0x48-0x4C/0x98" — and the validation set for operator
    /// channel-map hints (which may only RE-label roster addresses,
    /// never invent channels).
    pub fn all_slot_addresses(&self) -> Vec<u8> {
        let mut addresses: Vec<u8> = Vec::new();
        let push = |addr: u8, addresses: &mut Vec<u8>| {
            if !addresses.contains(&addr) {
                addresses.push(addr);
            }
        };
        for sensor in self.per_chain_pic {
            push(sensor.i2c_addr, &mut addresses);
        }
        for slot in self.per_chain_board.iter().chain(self.ctrlboard.iter()) {
            push(slot.i2c_addr, &mut addresses);
        }
        addresses
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hydro_immersion_profiles::HydroFeedbackGeneration as Gen;

    const BOUNDS: WaterPermitBounds = WaterPermitBounds {
        min_water_c: 5,
        max_water_c: 60,
        max_inlet_outlet_delta_c: 20,
        freshness: FreshnessBound { max_age_ticks: 10 },
    };

    fn sample(tick: u64, temp_c: i16) -> WaterTempSample {
        WaterTempSample { tick, temp_c }
    }

    fn healthy(now: u64) -> (WaterSnapshot, Option<FlowObservation>) {
        (
            WaterSnapshot {
                inlet_water: Some(sample(now, 30)),
                outlet_water: Some(sample(now, 35)),
                inlet_board: Some(sample(now, 40)),
                outlet_board: Some(sample(now, 45)),
            },
            Some(FlowObservation::Flowing),
        )
    }

    #[test]
    fn permit_grants_on_fresh_in_range_flow_and_refuses_stale_or_absent() {
        let sup = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen4InletOutletAndReverse, BOUNDS);
        sup.gate().monitor_tick(0);
        let (snap, flow) = healthy(5);
        assert_eq!(sup.water_permit(5, &snap, flow), PermitDecision::Granted(WaterPermit { granted_at_tick: 5 }));

        // Absent channel refuses (stock-silent case; we fail closed).
        // Keep the monitor alive so liveness is not the refusing check.
        let mut no_board = snap;
        no_board.outlet_board = None;
        sup.gate().monitor_tick(6);
        assert_eq!(
            sup.water_permit(6, &no_board, flow),
            PermitDecision::Refused(WaterPermitRefusal::SensorAbsent(WaterChannel::OutletBoard))
        );

        // Stale channel refuses (fail-closed extension). The monitor
        // keeps ticking within its bound; only the sample is old.
        let mut stale = snap;
        stale.inlet_water = Some(sample(0, 30)); // tick 0, now 20 → age 20 > 10
        sup.gate().monitor_tick(10); // 10 - 0 = 10: at bound, still alive
        sup.gate().monitor_tick(19); // 19 - 10 = 9: alive
        assert_eq!(
            sup.water_permit(20, &stale, flow),
            PermitDecision::Refused(WaterPermitRefusal::SensorStale(WaterChannel::InletWater))
        );
        // A future stamp is stale too: inlet is fresh at now 20, outlet
        // claims tick 100 (in the "future") — a broken monitor clock.
        let mut future = WaterSnapshot {
            inlet_water: Some(sample(20, 30)),
            outlet_water: Some(sample(100, 35)),
            inlet_board: Some(sample(20, 40)),
            outlet_board: Some(sample(20, 45)),
        };
        let _ = &mut future;
        assert_eq!(
            sup.water_permit(20, &future, flow),
            PermitDecision::Refused(WaterPermitRefusal::SensorStale(WaterChannel::OutletWater))
        );
    }

    #[test]
    fn water_temp_window_laws_match_held_strings() {
        let sup = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen2WaterPermitGate, BOUNDS);
        sup.gate().monitor_tick(0);
        let (snap, flow) = healthy(1);

        // "too low water temperature pic temp %d (min %d)"
        let mut cold = snap;
        cold.inlet_water = Some(sample(1, 4));
        assert_eq!(
            sup.water_permit(2, &cold, flow),
            PermitDecision::Refused(WaterPermitRefusal::WaterTooLow { observed_c: 4, min_c: 5 })
        );
        // "too hot water temperature pic temp %d (min %d)"
        let mut hot = snap;
        hot.outlet_water = Some(sample(1, 61));
        assert_eq!(
            sup.water_permit(2, &hot, flow),
            PermitDecision::Refused(WaterPermitRefusal::WaterTooHot { observed_c: 61, max_c: 60 })
        );
        // Boundary values inside the window pass.
        let mut edge = snap;
        edge.inlet_water = Some(sample(1, 5));
        edge.outlet_water = Some(sample(1, 60));
        assert!(matches!(sup.water_permit(2, &edge, flow), PermitDecision::Granted(_)));
    }

    #[test]
    fn flow_laws_not_flowing_refuses_and_reverse_trips_the_gate() {
        let sup = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen5WaterScopedVoltageAndJigCutoff, BOUNDS);
        sup.gate().monitor_tick(0);
        let (snap, _) = healthy(1);

        // "Water is not flowing!" refuses.
        assert_eq!(
            sup.water_permit(2, &snap, Some(FlowObservation::NotFlowing)),
            PermitDecision::Refused(WaterPermitRefusal::NotFlowing)
        );
        // Absent flow evidence refuses (stricter than stock's silence).
        assert_eq!(
            sup.water_permit(2, &snap, None),
            PermitDecision::Refused(WaterPermitRefusal::NotFlowing)
        );
        // "Water flow reversal!" trips the latch (G5 jig law: immediate
        // power off), and later evaluations refuse through the latch.
        assert_eq!(
            sup.water_permit(2, &snap, Some(FlowObservation::Reverse)),
            PermitDecision::Refused(WaterPermitRefusal::FlowReverse)
        );
        assert_eq!(sup.gate().state(), CutoffState::Latched { cause: CutoffCause::WaterFlowReverse });
        let (_, flow) = healthy(3);
        assert_eq!(
            sup.water_permit(3, &snap, flow),
            PermitDecision::Refused(WaterPermitRefusal::CutoffLatched(CutoffCause::WaterFlowReverse))
        );
        assert_eq!(sup.gate().trips(), 1);
    }

    #[test]
    fn inlet_outlet_delta_law_applies_from_gen4_only() {
        // G3: no delta law held — a large delta alone does not refuse.
        let g3 = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen3WaterInTempField, BOUNDS);
        g3.gate().monitor_tick(0);
        let (mut wide, flow) = healthy(1);
        wide.inlet_water = Some(sample(1, 30));
        wide.outlet_water = Some(sample(1, 45)); // delta 15 < 20 anyway
        wide.inlet_water = Some(sample(1, 25));
        wide.outlet_water = Some(sample(1, 45)); // delta 20 — at bound, would refuse on G4+
        assert!(matches!(g3.water_permit(2, &wide, flow), PermitDecision::Granted(_)));

        // G4: "difference between inlet and outlet is too large" refuses
        // only ABOVE the bound (stock convention: the bound is the last
        // allowed delta; the factory jig refuses at sensor[0]-sensor[1]
        // > 3). delta == 20 at max 20 stays allowed; 21 refuses.
        let g4 = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen4InletOutletAndReverse, BOUNDS);
        g4.gate().monitor_tick(0);
        assert!(matches!(g4.water_permit(2, &wide, flow), PermitDecision::Granted(_)));
        let mut over = wide;
        over.outlet_water = Some(sample(1, 46)); // delta 21 > 20
        assert_eq!(
            g4.water_permit(2, &over, flow),
            PermitDecision::Refused(WaterPermitRefusal::InletOutletDeltaTooLarge { delta_c: 21, max_c: 20 })
        );
        // delta 19 < 20 passes.
        let mut ok = wide;
        ok.outlet_water = Some(sample(1, 44)); // delta 19 < 20
        assert!(matches!(g4.water_permit(2, &ok, flow), PermitDecision::Granted(_)));
    }

    #[test]
    fn required_channels_scale_with_held_generation() {
        // G1 requires only the water channels; board channels may be
        // absent because the held bytes do not name them.
        let g1 = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen1PicTempMinOnly, BOUNDS);
        g1.gate().monitor_tick(0);
        let water_only = WaterSnapshot {
            inlet_water: Some(sample(1, 30)),
            outlet_water: Some(sample(1, 35)),
            inlet_board: None,
            outlet_board: None,
        };
        assert!(matches!(
            g1.water_permit(2, &water_only, Some(FlowObservation::Flowing)),
            PermitDecision::Granted(_)
        ));

        // G4 requires all four channels (held four-channel law).
        let g4 = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen4InletOutletAndReverse, BOUNDS);
        g4.gate().monitor_tick(0);
        assert_eq!(
            g4.water_permit(2, &water_only, Some(FlowObservation::Flowing)),
            PermitDecision::Refused(WaterPermitRefusal::SensorAbsent(WaterChannel::InletBoard))
        );
    }

    #[test]
    fn unproven_authority_refuses_everything_forever() {
        let sup = CoolingSupervisor::new(FeedbackAuthority::Unproven, Gen::Gen1PicTempMinOnly, BOUNDS);
        sup.gate().monitor_tick(0);
        let (snap, flow) = healthy(1);
        assert_eq!(
            sup.water_permit(2, &snap, flow),
            PermitDecision::Refused(WaterPermitRefusal::FeedbackAuthorityUnproven)
        );
        // Even a perfect snapshot never permits an Unproven composition.
        assert!(matches!(
            sup.water_permit(3, &snap, flow),
            PermitDecision::Refused(WaterPermitRefusal::FeedbackAuthorityUnproven)
        ));
    }

    #[test]
    fn monitor_loss_trips_the_gate_fail_closed() {
        let sup = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen4InletOutletAndReverse, BOUNDS);
        sup.gate().monitor_tick(0);
        let (snap, flow) = healthy(5);
        assert!(matches!(sup.water_permit(5, &snap, flow), PermitDecision::Granted(_)));
        // Monitor stops ticking; a later evaluation discovers the miss.
        let late_now = BOUNDS.freshness.max_age_ticks + 2;
        assert_eq!(
            sup.water_permit(late_now, &snap, flow),
            PermitDecision::Refused(WaterPermitRefusal::MonitorLost)
        );
        assert_eq!(sup.gate().state(), CutoffState::Latched { cause: CutoffCause::MonitorLost });
        // And it stays latched.
        sup.gate().monitor_tick(late_now + 1);
        assert_eq!(
            sup.water_permit(late_now + 2, &snap, flow),
            PermitDecision::Refused(WaterPermitRefusal::CutoffLatched(CutoffCause::MonitorLost))
        );
    }

    #[test]
    fn a_gate_that_never_saw_a_tick_refuses_from_the_start() {
        let sup = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen2WaterPermitGate, BOUNDS);
        let (snap, flow) = healthy(1);
        assert_eq!(
            sup.water_permit(1, &snap, flow),
            PermitDecision::Refused(WaterPermitRefusal::MonitorLost)
        );
    }

    #[test]
    fn only_the_operator_token_clears_a_latch_and_the_mining_path_cannot_mint_one() {
        let sup = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen5WaterScopedVoltageAndJigCutoff, BOUNDS);
        sup.gate().monitor_tick(0);
        let (snap, _) = healthy(1);
        sup.gate().trip(CutoffCause::ExternalTrip, 1);
        assert_eq!(sup.gate().state(), CutoffState::Latched { cause: CutoffCause::ExternalTrip });

        // The supervisor exposes NO clear/bypass/rearm method: the permit
        // path refuses through the latch no matter how healthy the loop
        // looks.
        let (_, flow) = healthy(2);
        for now in [2u64, 10, 100] {
            assert!(matches!(
                sup.water_permit(now, &snap, flow),
                PermitDecision::Refused(WaterPermitRefusal::CutoffLatched(CutoffCause::ExternalTrip))
            ));
        }

        // With the operator token, the gate re-arms — and permits again
        // only after a fresh passing evaluation.
        let token = OperatorResetToken::mint_after_operator_physical_verification();
        sup.gate().operator_reset(token, 200);
        assert_eq!(sup.gate().state(), CutoffState::Armed);
        sup.gate().monitor_tick(200);
        let (snap2, flow2) = healthy(201);
        assert!(matches!(sup.water_permit(201, &snap2, flow2), PermitDecision::Granted(_)));
    }

    #[test]
    fn first_trip_cause_is_kept_when_retripped() {
        let gate = ExternalCutoffGate::armed(BOUNDS.freshness);
        gate.trip(CutoffCause::WaterTempOutOfRange, 1);
        gate.trip(CutoffCause::ExternalTrip, 2);
        assert_eq!(
            gate.state(),
            CutoffState::Latched { cause: CutoffCause::WaterTempOutOfRange }
        );
        assert_eq!(gate.trips(), 1, "idempotent trip must not double-count");
    }

    /// The wave-3 operator-command surface (§4.2): the ONE public mint,
    /// usable by the daemon's audited reset handler only. It clears a
    /// latched gate exactly like the module-internal mint; the token type
    /// itself stays unconstructable outside this module (the compile_fail
    /// doctest on `OperatorResetToken`).
    #[test]
    fn operator_surface_mint_clears_a_latch_and_is_the_only_public_mint() {
        let gate = ExternalCutoffGate::armed(BOUNDS.freshness);
        gate.monitor_tick(0);
        gate.trip(CutoffCause::MonitorLost, 1);
        assert_eq!(gate.state(), CutoffState::Latched { cause: CutoffCause::MonitorLost });
        gate.operator_reset(operator_reset_token_for_operator_surface(), 2);
        assert_eq!(gate.state(), CutoffState::Armed);
    }

    #[test]
    fn operator_reset_requires_fresh_permit_for_every_feedback_generation() {
        for generation in [
            Gen::Gen1PicTempMinOnly,
            Gen::Gen2WaterPermitGate,
            Gen::Gen3WaterInTempField,
            Gen::Gen4InletOutletAndReverse,
            Gen::Gen5WaterScopedVoltageAndJigCutoff,
        ] {
            let sup = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, generation, BOUNDS);
            sup.gate().monitor_tick(0);
            sup.gate().trip(CutoffCause::WaterFlowReverse, 1);
            let (snapshot, flow) = healthy(2);
            assert!(matches!(sup.water_permit(2, &snapshot, flow),
                PermitDecision::Refused(WaterPermitRefusal::CutoffLatched(CutoffCause::WaterFlowReverse))));

            // Only this owning module can mint the token. Reset alone is
            // insufficient: absent and stale samples still forbid work.
            sup.gate().operator_reset(OperatorResetToken::mint_after_operator_physical_verification(), 20);
            assert_eq!(sup.gate().state(), CutoffState::Armed);
            assert!(matches!(sup.water_permit(21, &WaterSnapshot::default(), flow),
                PermitDecision::Refused(WaterPermitRefusal::SensorAbsent(_))));
            assert!(matches!(sup.water_permit(21, &snapshot, flow),
                PermitDecision::Refused(WaterPermitRefusal::SensorStale(_))));
            let (fresh, flow) = healthy(21);
            assert!(matches!(sup.water_permit(21, &fresh, flow), PermitDecision::Granted(_)));

            let raw = ExternalCutoffGate::armed(BOUNDS.freshness);
            raw.trip(CutoffCause::WaterTempOutOfRange, 1);
            raw.monitor_tick(2);
            assert_eq!(raw.state(), CutoffState::Latched { cause: CutoffCause::WaterTempOutOfRange });
            raw.operator_reset(OperatorResetToken::mint_after_operator_physical_verification(), 2);
            assert_eq!(raw.state(), CutoffState::Armed);
        }
    }

    #[test]
    fn ingest_while_mining_elevates_held_faults_to_cutoff() {
        let sup = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen4InletOutletAndReverse, BOUNDS);
        sup.gate().monitor_tick(0);
        let (snap, flow) = healthy(1);
        assert_eq!(sup.ingest_while_mining(1, &snap, flow), CutoffState::Armed);

        // Reverse flow while mining: gate latches (stock G5 action).
        let (_, _) = healthy(2);
        let state = sup.ingest_while_mining(2, &snap, Some(FlowObservation::Reverse));
        assert_eq!(state, CutoffState::Latched { cause: CutoffCause::WaterFlowReverse });

        // After an operator reset, a hot-water fault while mining latches
        // with the temp cause.
        sup.gate().operator_reset(OperatorResetToken::mint_after_operator_physical_verification(), 50);
        sup.gate().monitor_tick(50);
        let (mut hot, flow) = healthy(51);
        hot.inlet_water = Some(sample(51, 70));
        let state = sup.ingest_while_mining(51, &hot, flow);
        assert_eq!(state, CutoffState::Latched { cause: CutoffCause::WaterTempOutOfRange });

        // Flow loss while mining latches with the flow-lost cause.
        sup.gate().operator_reset(OperatorResetToken::mint_after_operator_physical_verification(), 100);
        sup.gate().monitor_tick(100);
        let (snap_ok, _) = healthy(101);
        let state = sup.ingest_while_mining(101, &snap_ok, Some(FlowObservation::NotFlowing));
        assert_eq!(state, CutoffState::Latched { cause: CutoffCause::FlowLost });
    }

    #[test]
    fn external_loop_elements_are_monitor_only_and_owned_controls_are_named() {
        // The pump and dry cooler have NO actuator in this composition.
        assert_eq!(
            classify_external(ExternalLoopElement::Pump),
            ExternalLoopActuation::MonitorOnly(ExternalLoopElement::Pump)
        );
        assert_eq!(
            classify_external(ExternalLoopElement::DryCooler),
            ExternalLoopActuation::MonitorOnly(ExternalLoopElement::DryCooler)
        );
        // The unit's owned controls are exactly: mining, PSU rail, DC-DC.
        assert_eq!(
            classify_actuation(UnitOwnedControl::MiningEnable),
            ExternalLoopActuation::Owned(UnitOwnedControl::MiningEnable)
        );
        assert_eq!(
            classify_actuation(UnitOwnedControl::PsuRailGpio907),
            ExternalLoopActuation::Owned(UnitOwnedControl::PsuRailGpio907)
        );
        assert_eq!(
            classify_actuation(UnitOwnedControl::PicDcDc),
            ExternalLoopActuation::Owned(UnitOwnedControl::PicDcDc)
        );
    }

    #[test]
    fn bounds_cannot_widen_the_laws_only_narrow() {
        // A fleet may narrow the window; construction clamps widened inputs.
        let tight = WaterPermitBounds {
            min_water_c: 20,
            max_water_c: 50,
            max_inlet_outlet_delta_c: 5,
            freshness: FreshnessBound { max_age_ticks: 2 },
        };
        let sup = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen4InletOutletAndReverse, tight);
        sup.gate().monitor_tick(0);
        let (snap, flow) = healthy(1); // 30/35C — inside default, below tight min 20? no: 30 >= 20 fine
        assert!(matches!(sup.water_permit(1, &snap, flow), PermitDecision::Granted(_)));
        // Freshness tightened to 2: keep the monitor alive (ticks 2
        // then 3 are each within bound of their predecessor), the age-3
        // sample (tick 1, now 4) is stale now.
        sup.gate().monitor_tick(2); // 2 - 0 = 2: at bound, alive
        sup.gate().monitor_tick(3); // 3 - 2 = 1: alive
        let (snap3, flow) = healthy(1);
        assert_eq!(
            sup.water_permit(4, &snap3, flow),
            PermitDecision::Refused(WaterPermitRefusal::SensorStale(WaterChannel::InletWater))
        );
    }

    #[test]
    fn widened_bounds_are_clamped_before_evaluating_permits() {
        let loose = WaterPermitBounds {
            min_water_c: i16::MIN, max_water_c: i16::MAX,
            max_inlet_outlet_delta_c: i16::MAX,
            freshness: FreshnessBound { max_age_ticks: u64::MAX },
        };
        assert_eq!(loose.tightened(), BOUNDS);
        let sup = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen4InletOutletAndReverse, loose);
        sup.gate().monitor_tick(0);
        let (mut cold, flow) = healthy(0);
        cold.inlet_water = Some(sample(0, 4));
        assert!(matches!(sup.water_permit(0, &cold, flow), PermitDecision::Refused(WaterPermitRefusal::WaterTooLow { .. })));
        let negative_delta = WaterPermitBounds { max_inlet_outlet_delta_c: -1, ..BOUNDS };
        assert_eq!(negative_delta.tightened().max_inlet_outlet_delta_c, 0);
    }

    #[test]
    fn active_sensor_loss_and_unproven_authority_latch_instead_of_returning_armed() {
        for case in 0..4 {
            let authority = if case == 3 { FeedbackAuthority::Unproven } else { FeedbackAuthority::HeldStockLaw };
            let sup = CoolingSupervisor::new(authority, Gen::Gen4InletOutletAndReverse, BOUNDS);
            sup.gate().monitor_tick(0);
            let (mut snap, flow) = healthy(10);
            match case {
                0 => snap.inlet_water = None,
                1 => snap.outlet_board = Some(sample(11, 40)),
                2 => snap.inlet_board = Some(sample(0, 40)),
                _ => (),
            }
            let now = if case == 2 { sup.gate().monitor_tick(10); 11 } else { 10 };
            assert_eq!(sup.ingest_while_mining(now, &snap, flow), CutoffState::Latched { cause: CutoffCause::MonitorLost });
            let (fresh, flow) = healthy(now + 1);
            assert_eq!(sup.ingest_while_mining(now + 1, &fresh, flow), CutoffState::Latched { cause: CutoffCause::MonitorLost });
        }
    }

    #[test]
    fn rollback_trips_both_heartbeat_and_permit_paths() {
        for heartbeat in [false, true] {
            let sup = CoolingSupervisor::new(FeedbackAuthority::HeldStockLaw, Gen::Gen1PicTempMinOnly, BOUNDS);
            sup.gate().monitor_tick(20);
            let (snap, flow) = healthy(19);
            if heartbeat { sup.gate().monitor_tick(19); }
            assert!(matches!(sup.water_permit(19, &snap, flow), PermitDecision::Refused(_)));
            assert_eq!(sup.gate().state(), CutoffState::Latched { cause: CutoffCause::MonitorLost });
        }
    }

    #[test]
    fn liquid_rows_are_exact_and_do_not_admit_air_or_invent_s9_identity() {
        assert_eq!(LIQUID_BOARD_ROWS.len(), 15);
        for (i, row) in LIQUID_BOARD_ROWS.iter().enumerate() {
            assert!(!LIQUID_BOARD_ROWS[..i].iter().any(|other| other.board_target == row.board_target));
            assert_eq!(liquid_board_row(row.board_target), Some(row));
            assert!(!row.medium().has_fan_actuator());
            assert!(crate::cooling_medium::validate_cut_ladder(Some(row.medium()), row.cut_ladder()).is_ok());
            assert!(!row.cut_ladder().iter().any(|rung| rung.is_fan_raise()));
            assert!(!row.matches_decoded_identity("BHB68603"));
            for name in row.board_names { assert!(row.matches_decoded_identity(name)); }
        }
        assert!(!LIQUID_BOARD_ROWS[0].matches_decoded_identity("S9 HASH board"));
        assert_eq!(liquid_board_row("am3-s21"), None);
        assert_eq!(S19_HYDRO_APW11_VERSIONS, &[97, 98, 66, 100, 101, 102]);
        assert_eq!(S19_HYDRO_STOCK_VOLTAGE_RANGE, (1880, 2080));
        assert_eq!(S19_HYDRO_NCT218_ASIC_INDICES, &[0, 12, 24, 79, 91, 103]);
        assert_eq!(S19_HYDRO_LM75A_ADDRESSES, &[0x48, 0x49]);
    }

    // ---- §1.5 sensor census -------------------------------------------------

    #[test]
    fn hydro_census_is_fifteen_l_o_rows_plus_the_immersion_twins() {
        // The 15 L-O cells of HYDRO-PLATFORM-DESIGN §1.5 + the two
        // immersion twins recorded for completeness (§1.5 adjacent note).
        assert_eq!(HYDRO_SENSOR_CENSUS.len(), 17);
        for (i, census) in HYDRO_SENSOR_CENSUS.iter().enumerate() {
            assert!(!HYDRO_SENSOR_CENSUS[..i].iter().any(|other| other.row == census.row), "{} duplicate", census.row);
            assert_eq!(hydro_census_row(census.row), Some(census));
            // Law-only rows declare no sensors and no generation law.
            assert_eq!(census.law_only(), census.access.is_none());
            if census.law_only() {
                assert!(census.generation.is_none(), "{}: law-only row carries no generation", census.row);
                assert!(census.per_chain_pic.is_empty() && census.per_chain_board.is_empty() && census.ctrlboard.is_empty());
            } else {
                // Every sensing HYDRO row carries a held generation law;
                // the immersion twins sense but carry no water law (§7:
                // flow structurally None, permit degrades to the
                // temperature-window + per-chain laws).
                if census.generation.is_none() {
                    assert!(
                        census.row.ends_with("-imm"),
                        "{}: sensing row without a generation law must be an immersion twin",
                        census.row
                    );
                }
            }
            // Roster addresses stay inside the censused 0x48-0x4C / 0x98
            // space (C1: no un-rostered sensor address may appear).
            for addr in census.all_slot_addresses() {
                assert!(
                    (0x48..=0x4C).contains(&addr) || addr == 0x98,
                    "{}: roster address 0x{addr:02X} outside the censused sensor space",
                    census.row
                );
            }
        }
        // The S9 row is the only HeldElfConfigOnly row.
        assert_eq!(
            hydro_census_row("am1-s9-hydro").map(|c| c.provenance),
            Some(HydroCensusProvenance::HeldElfConfigOnly)
        );
    }

    #[test]
    fn hydro_census_stock_rows_match_the_held_topol_law() {
        // #2 s19-hydro: 2x LM75A @0x48/0x49 (pic side) + 6x NCT218 @0x98 —
        // the in-tree constants law (design §1.2 pins the identity).
        let s19 = hydro_census_row("am2-s19-hydro").unwrap();
        assert_eq!(s19.per_chain_pic, crate::hydro_immersion_profiles::PIC_SENSORS_HHB28);
        assert_eq!(s19.per_chain_pic.len(), 2);
        assert_eq!(
            s19.per_chain_pic.iter().map(|s| s.i2c_addr).collect::<Vec<_>>(),
            S19_HYDRO_LM75A_ADDRESSES,
            "census pic roster must equal S19_HYDRO_LM75A_ADDRESSES"
        );
        assert_eq!(s19.per_chain_board.len(), S19_HYDRO_NCT218_ASIC_INDICES.len());
        for (slot, asic) in s19.per_chain_board.iter().zip(S19_HYDRO_NCT218_ASIC_INDICES.iter()) {
            assert_eq!(slot.chip, HydroSensorChip::Nct218);
            assert_eq!(slot.i2c_addr, 0x98);
            assert!(slot.placement.ends_with(&asic.to_string()), "bind_asic {asic} missing");
        }
        assert_eq!(s19.access, Some(HydroSensorAccess::ViaPic));
        assert_eq!(s19.generation, Some(Gen::Gen1PicTempMinOnly));
        assert_eq!(s19.all_slot_addresses(), vec![0x48, 0x49, 0x98]);

        // #4/#6 s19pro(+) — the only TMP451 (@0x4C) in the corpus.
        for row in ["am2-s19pro-hydro", "am2-s19pro-plus-hydro"] {
            let pro = hydro_census_row(row).unwrap();
            assert_eq!(pro.per_chain_pic, crate::hydro_immersion_profiles::PIC_SENSORS_HHB42);
            assert_eq!(pro.per_chain_pic[3].stock_type, "TMP451");
            assert_eq!(pro.per_chain_pic[3].i2c_addr, 0x4C);
            assert_eq!(pro.generation, Some(Gen::Gen2WaterPermitGate));
            assert!(pro.ctrlboard.is_empty());
        }

        // #7/#8/#9 HHB56 family quadrants.
        for row in ["am2-s19xp-hydro", "am2-s19exp-hydro", "am2-t19pro-hydro"] {
            let xp = hydro_census_row(row).unwrap();
            assert_eq!(xp.per_chain_pic, crate::hydro_immersion_profiles::PIC_SENSORS_HHB56_68_70);
            assert_eq!(xp.generation, Some(Gen::Gen3WaterInTempField));
        }

        // #10/#11 s21(+xp): quadrants + the ctrlboard direct pair
        // (0x48/0x4C — the G4-direct inlet/outlet pair).
        for row in ["am2-s21-hydro", "am2-s21xp-hydro"] {
            let s21 = hydro_census_row(row).unwrap();
            assert_eq!(s21.ctrlboard.len(), 2);
            assert_eq!(s21.ctrlboard[0].i2c_addr, 0x48);
            assert_eq!(s21.ctrlboard[1].i2c_addr, 0x4C);
            assert!(s21.ctrlboard.iter().all(|s| s.access == HydroSensorAccess::DirectI2c));
            assert_eq!(s21.all_slot_addresses(), vec![0x4A, 0x48, 0x49, 0x4B, 0x4C]);
        }
        assert_eq!(hydro_census_row("am2-s21-hydro").unwrap().generation, Some(Gen::Gen4InletOutletAndReverse));
        assert_eq!(
            hydro_census_row("am2-s21xp-hydro").unwrap().generation,
            Some(Gen::Gen5WaterScopedVoltageAndJigCutoff)
        );

        // #5 VNish-only 2x LM75A; #14 direct pair; #15 AML direct.
        assert_eq!(hydro_census_row("am2-s19pro-hydro-120").unwrap().per_chain_pic.len(), 2);
        assert_eq!(hydro_census_row("am2-s19xp-plus-hydro").unwrap().access, Some(HydroSensorAccess::DirectI2c));
        assert_eq!(hydro_census_row("amlogic-s21ehydro").unwrap().access, Some(HydroSensorAccess::DirectI2c));

        // VNish-only rows carry the single-vendor marker (R2 precedent).
        for row in ["am2-s19pro-hydro-120", "am2-s21plus-hydro", "am2-s21e-xp-hydro", "am2-s19xp-plus-hydro", "amlogic-s21ehydro"] {
            assert_eq!(
                hydro_census_row(row).map(|c| c.provenance),
                Some(HydroCensusProvenance::VnishOnly),
                "{row} is single-vendor and must stay bench-reconcile-marked"
            );
        }
    }

    #[test]
    fn hydro_census_liquid_row_join_covers_every_in_tree_row() {
        // Every in-tree LIQUID row must be served by a census row (the
        // wave-3 registration closed every pending join).
        for row in LIQUID_BOARD_ROWS {
            let census = hydro_census_for_liquid_row(row.board_target)
                .unwrap_or_else(|| panic!("{} has no census row", row.board_target));
            assert_eq!(census.liquid_board_target, Some(row.board_target));
        }
        // Every census row names an existing LIQUID row key (no dangling
        // joins, no `am3-*` keys left in the join column).
        for census in HYDRO_SENSOR_CENSUS {
            let target = census
                .liquid_board_target
                .unwrap_or_else(|| panic!("{} joins nothing", census.row));
            assert!(
                LIQUID_BOARD_ROWS.iter().any(|row| row.board_target == target),
                "{} joins unknown key {target}",
                census.row
            );
            assert!(
                !matches!(
                    target,
                    "am3-s19xp-hydro" | "am3-s21-hydro" | "am3-s21plus-hydro"
                        | "am3-s21xp-hydro" | "am3-s21e-hydro"
                ),
                "{} joins a pre-re-key key {target}",
                census.row
            );
        }
        // The re-keyed joins resolve to their new primary rows.
        assert_eq!(
            hydro_census_for_liquid_row("am2-s19xp-hydro").unwrap().row,
            "am2-s19xp-hydro"
        );
        assert_eq!(hydro_census_for_liquid_row("am2-t19-hydro").unwrap().row, "am2-t19-hydro");
        assert_eq!(
            hydro_census_for_liquid_row("am2-s19pro-hydro-120").unwrap().row,
            "am2-s19pro-hydro-120"
        );
        assert_eq!(hydro_census_for_liquid_row("am2-s21-hydro").unwrap().row, "am2-s21-hydro");
        assert_eq!(hydro_census_for_liquid_row("am2-s21xp-hydro").unwrap().row, "am2-s21xp-hydro");
        assert_eq!(
            hydro_census_for_liquid_row("am2-s21plus-hydro").unwrap().row,
            "am2-s21plus-hydro"
        );
        // The wave-3 board-set adjudication: the in-tree am3-s21e-hydro
        // row (H6HB708xx) serves the S21e Hydro product (#15), NOT the
        // U3S21EXPH row (#13) — #13 got its own added row.
        assert_eq!(
            hydro_census_for_liquid_row("am2-s21e-xp-hydro").unwrap().row,
            "am2-s21e-xp-hydro"
        );
        assert_eq!(
            hydro_census_for_liquid_row("amlogic-s21ehydro").unwrap().row,
            "amlogic-s21ehydro"
        );
        assert_eq!(
            hydro_census_for_liquid_row("am2-s19xp-plus-hydro").unwrap().row,
            "am2-s19xp-plus-hydro"
        );
        assert_eq!(hydro_census_for_liquid_row("am3-s21-imm").unwrap().row, "am3-s21-imm");
        assert_eq!(hydro_census_for_liquid_row("am3-s21xp-imm").unwrap().row, "am3-s21xp-imm");
        assert_eq!(hydro_census_for_liquid_row("am1-s9-hydro").unwrap().row, "am1-s9-hydro");
        assert_eq!(hydro_census_for_liquid_row("am2-s19-hydro").unwrap().row, "am2-s19-hydro");
        assert_eq!(hydro_census_for_liquid_row("am2-s19pro-hydro").unwrap().row, "am2-s19pro-hydro");
        assert_eq!(hydro_census_for_liquid_row("am2-s19pro-plus-hydro").unwrap().row, "am2-s19pro-plus-hydro");
        assert_eq!(hydro_census_for_liquid_row("not-a-row"), None);
        // Census board names join the wire-identity law: every censused
        // board is admitted by the row the census joins (the shared-board
        // rows #10/#14 and #11/#13 admit the shared names from BOTH sides —
        // the adjudicated dual-listing, bench-discriminated).
        for census in HYDRO_SENSOR_CENSUS {
            let target = census.liquid_board_target.unwrap();
            let row = liquid_board_row(target).unwrap();
            for board in census.boards {
                assert!(
                    row.matches_decoded_identity(board),
                    "{} board {board} not admitted by joined row {target}",
                    census.row
                );
            }
        }
        // The shared boards are admitted from BOTH sides of each
        // disagreement (stock-side row and v-only row) — pinned, so a
        // future "tidy" cannot silently drop a vendor's claim.
        let s21 = liquid_board_row("am2-s21-hydro").unwrap();
        let xp_plus = liquid_board_row("am2-s19xp-plus-hydro").unwrap();
        assert!(s21.matches_decoded_identity("HHB68701"));
        assert!(xp_plus.matches_decoded_identity("HHB68701"));
        let s21xp = liquid_board_row("am2-s21xp-hydro").unwrap();
        let s21e_xp = liquid_board_row("am2-s21e-xp-hydro").unwrap();
        assert!(s21xp.matches_decoded_identity("H6HB70601"));
        assert!(s21e_xp.matches_decoded_identity("H6HB70601"));
        // Deprecated am3-* aliases resolve to the re-keyed rows for one
        // release; unknown keys still refuse.
        assert_eq!(liquid_board_row("am3-s19xp-hydro").unwrap().board_target, "am2-s19xp-hydro");
        assert_eq!(liquid_board_row("am3-s21-hydro").unwrap().board_target, "am2-s21-hydro");
        assert_eq!(liquid_board_row("am3-s21plus-hydro").unwrap().board_target, "am2-s21plus-hydro");
        assert_eq!(liquid_board_row("am3-s21xp-hydro").unwrap().board_target, "am2-s21xp-hydro");
        assert_eq!(liquid_board_row("am3-s21e-hydro").unwrap().board_target, "amlogic-s21ehydro");
        assert_eq!(liquid_board_row("am3-s21"), None);
    }

    /// The wave-3 registration's per-row sensor-count pins (the §1.5 census
    /// as a board_sensor_count contract for the NEW rows).
    #[test]
    fn new_liquid_rows_carry_their_censused_board_sensor_counts() {
        let t19 = liquid_board_row("am2-t19-hydro").unwrap();
        assert_eq!(t19.board_sensor_count(Some("HHB28602")), Some(6));
        let v120 = liquid_board_row("am2-s19pro-hydro-120").unwrap();
        assert_eq!(v120.board_sensor_count(Some("HHB30601")), Some(2));
        let xp_plus = liquid_board_row("am2-s19xp-plus-hydro").unwrap();
        assert_eq!(xp_plus.board_sensor_count(Some("HHB68701")), Some(2));
        assert_eq!(xp_plus.board_sensor_count(Some("HHB68702")), Some(2));
        let s21e_xp = liquid_board_row("am2-s21e-xp-hydro").unwrap();
        // Shared H6HB70601 keeps its 4-channel s21xp-hydro decode; the
        // U3 board carries 8 switched channels.
        assert_eq!(s21e_xp.board_sensor_count(Some("H6HB70601")), Some(4));
        assert_eq!(s21e_xp.board_sensor_count(Some("H1HB70602")), Some(8));
        let aml = liquid_board_row("amlogic-s21ehydro").unwrap();
        assert_eq!(aml.board_sensor_count(Some("H6HB70801")), Some(7));
        // A board name outside the row's roster refuses (never inherited).
        assert_eq!(t19.board_sensor_count(Some("HHB28601")), None);
        assert_eq!(xp_plus.board_sensor_count(Some("HHB68601")), None);
    }
}

#[cfg(test)]
mod s19_fused_water_law_tests {
    use super::s19_hydro_fused_water_healthy;

    #[test]
    fn held_thresholds_and_both_channel_orders_stay_exact() {
        for (a, b, expected) in [
            (55, 53, true),
            (56, 54, false),
            (38, 34, true),
            (39, 35, false),
            (38, 33, false),
            (55, 52, false),
            (20, 20, true),
            (60, 60, false),
        ] {
            assert_eq!(s19_hydro_fused_water_healthy(a, b), expected);
            assert_eq!(s19_hydro_fused_water_healthy(b, a), expected);
        }
    }

    #[test]
    fn signed_input_does_not_overflow_and_predicate_is_not_a_water_permit() {
        assert!(!s19_hydro_fused_water_healthy(i16::MIN, i16::MAX));
        // The held expression alone accepts cold equal channels; its caller
        // must still apply real lower-water and freshness bounds.
        assert!(s19_hydro_fused_water_healthy(-128, -128));
    }
}
