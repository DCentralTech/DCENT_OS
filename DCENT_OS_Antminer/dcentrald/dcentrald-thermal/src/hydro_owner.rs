//! The hydro/immersion cooling-custody platform owner (round-5 lane L-O,
//!  §2).
//!
//! `HydroCoolingOwner` is the single missing runtime object the round-4
//! PARITY-MATRIX §3.7 verdict named: it (a) ACQUIRES the coolant sensors
//! through an injectable [`HydroSensorSource`], (b) feeds the existing,
//! all-tested policy stack — [`LiquidCooling`] (per-chain coverage, S19
//! fused flow law, S9 law), [`CoolingSupervisor`] (G-law water permit +
//! one-way latched gate) and, through the published snapshot, the
//! supervisor tick's hydro rungs — and (c) EMITS the cut ladder for the
//! daemon's existing SafeOff/rail-cut custody chain. **The owner never
//! writes GPIO, fans, or power directly** (§2.1 step 4: it never owns a
//! rail — `UnitOwnedControl::PsuRailGpio907` / `PicDcDc` execution stays
//! with the daemon).
//!
//! Shape mirrors the `FanController` lifecycle discipline (one
//! construction site, snapshot type for the API, borrowed mining view) but
//! the class lives in `dcentrald-thermal` because it is custody, not bus
//! plumbing; the bus work is delegated to `dcentrald-hal` sources
//! (`hydro_sensors.rs`, wave 2). Pure/HAL-free/no-I/O/no clock — the
//! caller drives [`HydroCoolingOwner::tick`] at the daemon thermal task's
//! 5 s cadence and stamps the monotonic tick.
//!
//! # Honest-None discipline (§2.2 — the HYDRO_I18N law, made structural)
//!
//! Every channel the roster expects but the hardware did not answer stays
//! `None` and refuses the permit — never defaulted, never invented. The
//! owner additionally extends the supervisor's frozen-feed watchdog
//! to both water channels before publication. If either the acquisition
//! stamp or its temperature repeats beyond `feed_stale_ticks`, that
//! channel is missing. The supervisor sees `None` and cuts hash power.
//!
//! # Admission (§2.5 — three-key conjunction, fail-closed)
//!
//! DTB presence can never be the hydro admission signal (the hydro DTB is
//! byte-identical to the air zynq class — §1.1); a unit runs the hydro
//! owner iff ALL three keys hold: registry medium declaration
//! (`BoardDesc … cooling_medium: Some(Hydro)` — operator-declared forever,
//! detection can never mint it), decoded hashboard EEPROM wire identity ∈
//! the row's `board_names`, and the operator gate
//! (`[thermal.hydro].enabled`, default FALSE — the immersion pattern).
//! See [`decide_hydro_admission`].
//!
//! # Ladder (§2.4 — cut-hash-before-dry-run; never a fan raise)
//!
//! The escalation is advisory derate (HydroWarm, via the published feed →
//! the supervisor rungs) → hash cut → PSU rail (GPIO907) → PIC DC-DC off.
//! [`HydroOwnerAction::SafeStop`] (reverse flow — the G5 stock immediate
//! power-off law — and external interlock trips) carries the hash-cut +
//! rail-drop sequence; every other cause is a hash cut. The row's ladder
//! is `CANONICAL_EXTERNAL_LOOP_LADDER` — no fan rung by construction.

use dcentrald_common::cooling_medium::CoolingMedium;
use dcentrald_common::hydro_cooling_feedback::{
    hydro_census_for_liquid_row, s19_hydro_fused_water_healthy, CoolingSourceBinding, CoolingSourceEpoch, CoolingSourceRevision, CoolingSourceRevoker,
    CoolingSupervisor, CutoffCause, CutoffState, FeedbackAuthority,
    FlowObservation, FreshnessBound, HydroSensorCensus, LiquidBoardRow, LiquidFamily, OperatorResetToken,
    PermitDecision, WaterPermitRefusal, WaterSnapshot, WaterTempSample,
};
use dcentrald_common::hydro_immersion_profiles::HydroFeedbackGeneration;

use crate::hydro_config::{
    HydroChainSensorVerdict, HydroCoolingConfig, HydroGateSummary, HydroPermitRefusalLabel,
    HydroPermitSummary, HydroSnapshot,
};
use crate::liquid::{ChainCooling, FlowSample, LiquidAction, LiquidCooling, LiquidSnapshot, LoopStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// The G5 factory-jig reverse-flow constant: `sensor[0] − sensor[1] > 3`
/// ⇒ "Water flow reversal!" ⇒ immediate `bitmain_power_off()`
/// (hydro_cooling_feedback.rs:26-32; single_board_test.dec/pt_read_temp).
pub const HYDRO_REVERSE_DELTA_C: i16 = 3;

/// The flow-loss margin law (supervisor `hydro_flow_loss_margin_c`
/// default 1.0 °C, integer form): on a healthy loop the inlet (cold
/// supply) is colder than the outlet (warm return) by more than this;
/// `inlet >= outlet - margin` means flow stalled or reversed (stagnant
/// hot coolant on the cold side). Physics per bench card C3.
pub const HYDRO_FLOW_MARGIN_C: i16 = 1;

/// The S19 Hydro fused flow-law window, held constants (identical to the
/// `liquid.rs` law — the same stock bytes evaluated for the permit path;
/// the monitor evaluates it independently and both fire the same tick):
/// healthy iff `(warmest <= 55 && delta <= 2) || (warmest <= 38 && delta
/// <= 4)`, with stock's 100 s fuse on continuous unhealthiness.
pub use crate::liquid::S19_HYDRO_FLOW_FUSE_S;

/// One acquisition pass from an injected sensor source. EVERY channel the
/// roster expects but the hardware did not answer comes back `None` —
/// honest-None, never invented (§2.2). Freshness stamps are the caller's
/// tick (`acquire` receives it and must stamp fresh samples with it).
pub trait HydroSensorSource: Send {
    /// One acquisition pass over the roster.
    fn acquire(&mut self, tick: u64) -> HydroSensorReadings;
    /// Which census row this source declares it can serve; used by owner
    /// construction to refuse a source/board mismatch (§2.3).
    fn declares(&self) -> &'static HydroSensorCensus;
}

/// Per-channel bus diagnostics from one acquisition pass (NAK/timeout
/// counters — never a substitute for an absent reading).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HydroBusErrors {
    /// Per-address NAK/error counts from the last pass.
    pub per_address: Vec<(u8, u32)>,
    /// Total timeouts on the last pass.
    pub timeouts: u32,
}

/// The raw acquisition result the owner composes into the policy stack
/// (§2.1 sketch, verbatim field set).
#[derive(Debug, Clone, Default)]
pub struct HydroSensorReadings {
    pub inlet_water: Option<WaterTempSample>,
    pub outlet_water: Option<WaterTempSample>,
    pub inlet_board: Option<WaterTempSample>,
    pub outlet_board: Option<WaterTempSample>,
    /// Per-chain chip/board/PIC coverage (`ChainCooling`).
    pub per_chain: Vec<ChainCooling>,
    /// Source-reported flow evidence — `None` on every held row (no flow
    /// meter exists in any held hydro artifact, §1.4 honest negative; the
    /// owner derives the flow LAW from the water pair instead). A future
    /// flow-meter roster channel fills this; the source's evidence wins.
    pub flow: Option<FlowSample>,
    /// S9 G0 average (law-only row), when a source can supply it.
    pub s9_average: Option<WaterTempSample>,
    pub errors: HydroBusErrors,
}

/// Owner FSM state. The design sketch's `Disabled` lives at the admission
/// layer instead: a disabled owner is simply never constructed (§2.5
/// partial states), so no disabled owner object exists to observe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydroOwnerState {
    /// Constructed; the first acquisition pass has not completed.
    Starting,
    /// Acquiring; both gates armed.
    Observing,
    /// A gate latched (first cause survives); only an operator reset
    /// token can re-arm — a dead monitor can never silently re-arm.
    Latched { cause: CutoffCause },
}

/// What the owner emitted for one tick. The daemon's existing SafeOff /
/// rail-cut custody chain executes; the owner emits, never actuates.
/// There is deliberately NO fan action variant — an external loop has no
/// fan actuator (`CANONICAL_EXTERNAL_LOOP_LADDER` has no fan rung).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydroOwnerAction {
    /// Cooling custody healthy; publish the snapshot.
    Hold,
    /// Ladder rung `CutHashPower`: refuse work (the mining view already
    /// refuses) and hand the cause to the emergency-shutdown path.
    CutHashPower { cause: CutoffCause },
    /// Immediate safe-stop (reverse flow — the G5 stock action — or an
    /// external interlock/leak ingest): hash cut THEN rail drop
    /// (`PsuRailGpio907`/`PicDcDc` owned controls), gate latched; only an
    /// operator token re-arms.
    SafeStop { cause: CutoffCause },
}

/// Why the three-key admission (§2.5) refused construction. All refusal
/// variants are loud: the daemon logs them; none degrades to a silent
/// partial owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydroAdmissionRefusal {
    /// `board_target` names no `LIQUID_BOARD_ROWS` row.
    UnknownBoardTarget,
    /// The registry declaration is missing or Air while the row is an
    /// external loop (air-cooled-looking): construction refused outright
    /// unless the operator set `acknowledge_air_cooled_override`
    /// (mirrors `ImmersionDecision::RefusedAirCooled`).
    RefusedAirCooled { declared: Option<CoolingMedium> },
    /// The registry declares a DIFFERENT external-loop medium than the
    /// row (e.g. Hydro declared on an Immersion row) — a real mismatch,
    /// no acknowledgement escape.
    RefusedMediumMismatch { declared: CoolingMedium, row_medium: CoolingMedium },
    /// Wire identity missing or not in the row's roster (S9 Hydro's empty
    /// roster stays management-only until a wire identity exists).
    RefusedWireIdentity { row: &'static LiquidBoardRow },
}

/// The three-key admission outcome (§2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydroAdmissionDecision<'a> {
    /// All three keys hold — construct the owner from this unit.
    Admitted(HydroAdmittedUnit<'a>),
    /// Operator gate off (§2.5 key 3): the owner is NOT constructed and
    /// the daemon stays byte-identical (supervisor `hydro_configured`
    /// stays false). Not an error.
    OperatorGateDisabled,
    /// Construction refused (fail-closed, loud).
    Refused(HydroAdmissionRefusal),
}

/// The admitted tuple: the row, its §1.5 census row, and the wire
/// identity that admitted it (`None` only on the S9 cooling-only row).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HydroAdmittedUnit<'a> {
    pub row: &'static LiquidBoardRow,
    pub census: &'static HydroSensorCensus,
    pub decoded_board_name: Option<&'a str>,
}

impl<'a> HydroAdmissionDecision<'a> {
    /// The admitted unit, if admission held.
    pub fn admitted(self) -> Option<HydroAdmittedUnit<'a>> {
        match self {
            HydroAdmissionDecision::Admitted(unit) => Some(unit),
            _ => None,
        }
    }
}

/// Decide the three-key admission conjunction (§2.5). Pure; the daemon
/// calls this once next to the immersion capture, BEFORE the thermal task
/// spawn, and constructs the owner only on
/// [`HydroAdmissionDecision::Admitted`].
///
/// Order is fixed: operator gate (byte-identical daemon behavior when
/// off) → registry row → declared medium (air-cooled-looking refusal with
/// the explicit acknowledgement escape; a genuine medium mismatch never
/// escapes) → wire identity (EEPROM name ∈ row roster; the S9 law-only
/// row accepts `None` without asserting a wire SKU, and never admits an
/// arbitrary name).
pub fn decide_hydro_admission<'a>(
    declared_medium: Option<CoolingMedium>,
    board_target: &str,
    decoded_board_name: Option<&'a str>,
    operator_gate: &HydroCoolingConfig,
) -> HydroAdmissionDecision<'a> {
    // Key 3 first: gate off ⇒ owner not constructed ⇒ today's behavior.
    if !operator_gate.enabled {
        return HydroAdmissionDecision::OperatorGateDisabled;
    }
    let Some(row) = dcentrald_common::hydro_cooling_feedback::liquid_board_row(board_target) else {
        return HydroAdmissionDecision::Refused(HydroAdmissionRefusal::UnknownBoardTarget);
    };
    // Key 1: registry medium must declare exactly the row's loop medium.
    let row_medium = row.medium();
    match declared_medium {
        Some(declared) if declared == row_medium => {}
        None | Some(CoolingMedium::Air) => {
            // Air-cooled-looking registry on an external-loop row: refuse
            // outright unless the operator explicitly acknowledged
            // (ImmersionDecision::RefusedAirCooled mirror).
            if !operator_gate.acknowledge_air_cooled_override {
                return HydroAdmissionDecision::Refused(HydroAdmissionRefusal::RefusedAirCooled {
                    declared: declared_medium,
                });
            }
        }
        Some(declared) => {
            return HydroAdmissionDecision::Refused(
                HydroAdmissionRefusal::RefusedMediumMismatch { declared, row_medium },
            );
        }
    }
    // Key 2: wire identity. The S9 cooling-only generation profile accepts
    // None without asserting a wire SKU (and stays Unproven); every other
    // row requires a decoded name its roster admits.
    let identity_ok = if row.family == LiquidFamily::S9Hydro {
        decoded_board_name.is_none()
    } else {
        decoded_board_name.is_some_and(|name| row.matches_decoded_identity(name))
    };
    if !identity_ok {
        return HydroAdmissionDecision::Refused(HydroAdmissionRefusal::RefusedWireIdentity { row });
    }
    // Every admitted row must carry a §1.5 census row (test-pinned join).
    let Some(census) = hydro_census_for_liquid_row(row.board_target) else {
        return HydroAdmissionDecision::Refused(HydroAdmissionRefusal::UnknownBoardTarget);
    };
    HydroAdmissionDecision::Admitted(HydroAdmittedUnit { row, census, decoded_board_name })
}

/// Why [`HydroCoolingOwner::new`] refused to construct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydroOwnerConstructionError {
    /// The injected source declares a different census row than the
    /// admitted unit (§2.3 `declares()` admission check).
    SourceBoardMismatch { owner_row: &'static str, source_row: &'static str },
    /// The operator channel-map hint names channels the roster does not
    /// carry (the hint may re-label, never invent — §4.3).
    InvalidInletRoleHint,
    /// Observed chain population was empty or duplicated
    /// (`LiquidCooling` construction law).
    EmptyOrDuplicateChainPopulation,
}

/// One frozen-channel watchdog tracker (supervisor.rs:965-990 semantics,
/// extended to both channels — TR-6 / §2.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct FrozenChannelWatch {
    last_sample_tick: Option<u64>,
    last_value: Option<i16>,
    unchanged_value_ticks: u32,
    last_checked_tick: Option<u64>,
    unchanged_ticks: u32,
    /// True while the channel is being treated as missing (one episode).
    frozen: bool,
}

/// Process-local binding to one retained S19 Hydro/Gen1 flow evaluator.
/// Only an exact admitted owner can create it; there is no serialized or
/// operator-configured override for the generic differential policy.
#[derive(Debug, Clone)]
pub struct S19HydroFlowBinding {
    revision: Arc<AtomicU64>,
    source: CoolingSourceBinding,
}

/// One actual retained-owner evaluation. Private fields prevent a caller
/// from inventing a passing fused-flow verdict or relabeling its samples.
/// A new evaluation, external trip, reset or owner drop revokes old proofs.
#[derive(Debug, Clone)]
pub struct S19HydroFlowObservation {
    binding: S19HydroFlowBinding,
    source_revision: CoolingSourceRevision,
    source_valid_until: Option<u64>,
    revision: u64,
    evaluated_at: u64,
    water: [WaterTempSample; 2],
    freshness: FreshnessBound,
    /// The existing unhealthy-flow fuse expires at this exact tick,
    /// independently of a later owner poll or the sample freshness lease.
    fuse_expires_at: Option<u64>,
}

impl S19HydroFlowBinding {
    pub(crate) fn validates(
        &self,
        observation: &S19HydroFlowObservation,
        now: u64,
        inlet_c: f32,
        outlet_c: f32,
        acquisition_ticks: (u64, u64),
    ) -> bool {
        Arc::ptr_eq(&self.revision, &observation.binding.revision)
            && self.source.validates(&observation.source_revision)
            && observation.source_valid_until.is_none_or(|deadline| now < deadline)
            && observation.revision != u64::MAX
            && self.revision.load(Ordering::Acquire) == observation.revision
            && now >= observation.evaluated_at
            && now - observation.evaluated_at <= observation.freshness.max_age_ticks
            && observation.fuse_expires_at.is_none_or(|deadline| now < deadline)
            && observation.water.iter().all(|sample| sample.is_fresh(now, observation.freshness))
            && (observation.water[0].tick, observation.water[1].tick) == acquisition_ticks
            && f32::from(observation.water[0].temp_c).to_bits() == inlet_c.to_bits()
            && f32::from(observation.water[1].temp_c).to_bits() == outlet_c.to_bits()
    }
}

/// The cooling-custody platform owner (§2.1). Constructed exactly once per
/// unit by the daemon, next to `ThermalController::new`, when and only
/// when [`decide_hydro_admission`] admits — the FIRST runtime
/// construction site of `LiquidCooling` and `CoolingSupervisor`.
pub struct HydroCoolingOwner {
    row: &'static LiquidBoardRow,
    census: &'static HydroSensorCensus,
    source: Box<dyn HydroSensorSource>,
    source_epoch: CoolingSourceEpoch,
    last_source_revision: Option<CoolingSourceRevision>,
    live_source_bound: bool,
    source_valid_until: Option<u64>,
    monitor: LiquidCooling,
    permit: CoolingSupervisor,
    config: HydroCoolingConfig,
    state: HydroOwnerState,
    last_snapshot: HydroSnapshot,
    /// External interlock ingest state (leak custody: no leak sensor
    /// exists in any held artifact — §1.4 — custody is the fail-safe stop).
    external_tripped: bool,
    /// Frozen-feed watchdogs for BOTH water channels (TR-6 extension).
    inlet_watch: FrozenChannelWatch,
    outlet_watch: FrozenChannelWatch,
    frozen_trips: u32,
    /// S19 fused flow law state (permit path; mirrors the monitor's).
    s19_flow_unhealthy_since: Option<u64>,
    flow_revision: Arc<AtomicU64>,
    last_evaluation_at: Option<u64>,
    last_water: Option<[WaterTempSample; 2]>,
    last_permit_inputs: Option<(WaterSnapshot, Option<FlowObservation>)>,
}

/// Borrowed full-owner mining view. It cannot reset or reconstruct gates,
/// and cannot bypass source revision/age checks through the inner monitor.
pub struct HydroMiningCooling<'a> {
    owner: &'a HydroCoolingOwner,
}
impl HydroMiningCooling<'_> {
    pub fn permits_work(&self, now_s: u64) -> bool {
        self.owner.permits_work(now_s)
    }
}

impl HydroCoolingOwner {
    /// Construct from an admitted unit (call [`decide_hydro_admission`]
    /// first — this constructor never invents an admission). The source
    /// must declare the same census row; the role hint must validate.
    pub fn new(
        unit: HydroAdmittedUnit<'_>,
        chains: &[u8],
        config: HydroCoolingConfig,
        source: Box<dyn HydroSensorSource>,
    ) -> Result<Self, HydroOwnerConstructionError> {
        if source.declares().row != unit.census.row {
            return Err(HydroOwnerConstructionError::SourceBoardMismatch {
                owner_row: unit.census.row,
                source_row: source.declares().row,
            });
        }
        if config.validate_inlet_role_hint(unit.census).is_err() {
            return Err(HydroOwnerConstructionError::InvalidInletRoleHint);
        }
        let bounds = config.water_permit_bounds();
        let monitor = LiquidCooling::new(
            unit.row.board_target,
            unit.decoded_board_name,
            chains,
            bounds,
        )
        .map_err(|_| HydroOwnerConstructionError::EmptyOrDuplicateChainPopulation)?;
        // Feedback authority: a row whose census carries a held generation
        // law composes HeldStockLaw; law-only rows (S9 G0, immersion
        // twins) stay Unproven — they refuse every permit forever (§2.3-D,
        // §7). The generation value is inert under Unproven authority.
        let authority = if unit.census.generation.is_some() {
            FeedbackAuthority::HeldStockLaw
        } else {
            FeedbackAuthority::Unproven
        };
        let generation = unit
            .census
            .generation
            .unwrap_or(HydroFeedbackGeneration::Gen1PicTempMinOnly);
        let permit = CoolingSupervisor::new(authority, generation, bounds);
        Ok(Self {
            row: unit.row,
            census: unit.census,
            source,
            source_epoch: CoolingSourceEpoch::new(),
            last_source_revision: None,
            live_source_bound: false,
            source_valid_until: None,
            monitor,
            permit,
            config,
            state: HydroOwnerState::Starting,
            last_snapshot: HydroSnapshot::default(),
            external_tripped: false,
            inlet_watch: FrozenChannelWatch::default(),
            outlet_watch: FrozenChannelWatch::default(),
            frozen_trips: 0,
            s19_flow_unhealthy_since: None,
            flow_revision: Arc::new(AtomicU64::new(0)),
            last_evaluation_at: None,
            last_water: None,
            last_permit_inputs: None,
        })
    }

    /// The admitted row (`LiquidBoardRow`).
    pub const fn row(&self) -> &'static LiquidBoardRow {
        self.row
    }

    /// The §1.5 census row this owner acquires against.
    pub const fn census(&self) -> &'static HydroSensorCensus {
        self.census
    }

    /// The owner FSM state.
    pub const fn state(&self) -> HydroOwnerState {
        self.state
    }

    /// The snapshot captured at the last owner evaluation. Live consumers
    /// should use [`Self::supervisor_report`] to check source currency.
    pub fn snapshot(&self) -> &HydroSnapshot {
        &self.last_snapshot
    }

    /// Report current measurements and the read-only work verdict.
    pub fn snapshot_for_report(&self, now_s: u64) -> HydroSnapshot {
        self.supervisor_report(now_s).0
    }

    /// Project live coolant values and the corresponding acquisition stamps
    /// together. The owner keeps its last acquired snapshot for diagnostics.
    pub fn supervisor_report(&self, now_s: u64) -> (HydroSnapshot, Option<(u64, u64)>) {
        let mut snapshot = self.last_snapshot.clone();
        (snapshot.gate_state, snapshot.permit) = self.reported_custody(now_s);
        let source_current = self.has_current_source_revision();
        if !source_current && snapshot.permit == HydroPermitSummary::Granted {
            snapshot.permit = HydroPermitSummary::default();
        }
        let water = self
            .last_permit_inputs
            .filter(|_| {
                source_current
                    && self
                        .last_evaluation_at
                        .is_some_and(|evaluated_at| now_s >= evaluated_at)
            })
            .map(|(water, _)| water)
            .unwrap_or_default();
        let freshness = self.config.water_permit_bounds().freshness;
        let current = |sample: Option<WaterTempSample>| {
            sample.filter(|sample| {
                // Live-source acquisition stamps are floored. Their
                // deadline is exclusive, as in work admission.
                sample.is_fresh(now_s, freshness)
                    && (!self.live_source_bound
                        || sample
                            .tick
                            .checked_add(freshness.max_age_ticks)
                            .is_some_and(|deadline| now_s < deadline))
            })
        };
        let inlet = current(water.inlet_water);
        let outlet = current(water.outlet_water);
        snapshot.hydro_inlet_c = HydroSnapshot::sample_c(inlet);
        snapshot.hydro_outlet_c = HydroSnapshot::sample_c(outlet);
        snapshot.delta_c = snapshot
            .hydro_inlet_c
            .zip(snapshot.hydro_outlet_c)
            .map(|(inlet, outlet)| outlet - inlet);
        let observed_at = inlet.zip(outlet).map(|(inlet, outlet)| (inlet.tick, outlet.tick));
        (snapshot, observed_at)
    }

    /// The borrowed mining view (`liquid.rs:3-7` contract): mining
    /// receives ONLY this — it cannot reconstruct or reset the cutoff
    /// gate. The daemon passes this view, never the owner.
    pub fn mining(&self) -> HydroMiningCooling<'_> {
        HydroMiningCooling { owner: self }
    }

    /// Bind a live producer to this actual evaluator. Merely obtaining this
    /// creator-issued handle invalidates earlier decisions; it can only deny.
    /// A new full passing acquisition/evaluation is still required.
    pub fn bind_live_source(&mut self) -> CoolingSourceRevoker {
        self.live_source_bound = true;
        self.last_source_revision = None;
        self.source_valid_until = None;
        self.source_epoch.invalidate();
        self.revoke_flow_observations();
        self.source_epoch.revoker()
    }

    /// The water-permit join for mining admission (§4.1 serial-runtime
    /// gate): the monitor's valid window AND the permit gate must both
    /// hold. Call before EVERY dispatch.
    pub fn permits_work(&self, now_s: u64) -> bool {
        let permitted = self.evaluate_work(now_s, true);
        if !permitted {
            self.revoke_flow_observations();
        }
        permitted
    }

    fn evaluate_work(&self, now_s: u64, latch: bool) -> bool {
        // Run the retained policy before checking publication currency. An
        // expired or revoked publication still has to latch a monitor fault
        // when its observations have aged past the actual policy window.
        let monitor = self.monitor.mining();
        let monitor_permitted = if latch {
            monitor.permits_work(now_s)
        } else {
            monitor.has_current_permission(now_s)
        };
        monitor_permitted
            && self.last_permit_inputs.as_ref().is_some_and(|(water, flow)| {
                let decision = if latch {
                    self.permit.water_permit(now_s, water, *flow)
                } else {
                    self.permit.inspect_water_permit(now_s, water, *flow)
                };
                match decision {
                    PermitDecision::Granted(_) => true,
                    PermitDecision::Refused(WaterPermitRefusal::SensorStale(_)) if latch => {
                        // The G4+ water-permit board channels can age sooner
                        // than the independent per-chain monitor inputs.
                        self.permit.gate().trip(CutoffCause::MonitorLost, now_s);
                        false
                    }
                    PermitDecision::Refused(_) => false,
                }
            })
            && (!self.live_source_bound
                || self.source_valid_until.is_some_and(|deadline| now_s < deadline))
            && self.has_current_source_revision()
    }

    fn has_current_source_revision(&self) -> bool {
        self.last_source_revision
            .as_ref()
            .is_some_and(|revision| self.source_epoch.binding().validates(revision))
    }

    fn reported_custody(&self, now_s: u64) -> (HydroGateSummary, HydroPermitSummary) {
        let cutoff = match self.state {
            HydroOwnerState::Latched { cause } => CutoffState::Latched { cause },
            _ => self.monitor.state(),
        };
        let cutoff = match cutoff {
            CutoffState::Armed => self.permit.gate().state(),
            latched => latched,
        };
        match cutoff {
            CutoffState::Latched { cause } => (
                HydroGateSummary::Latched { cause: cause.into() },
                HydroPermitSummary::Refused {
                    reason: HydroPermitRefusalLabel::CutoffLatched,
                },
            ),
            CutoffState::Armed => (
                HydroGateSummary::Armed,
                if self.evaluate_work(now_s, false) {
                    HydroPermitSummary::Granted
                } else {
                    HydroPermitSummary::default()
                },
            ),
        }
    }

    fn uses_s19_fused_flow(&self) -> bool {
        self.row.family == LiquidFamily::S19Hydro
            && self.census.generation == Some(HydroFeedbackGeneration::Gen1PicTempMinOnly)
    }

    /// Bind the generic supervisor to this exact existing fused-law owner.
    /// T19 is a distinct family even though it shares the Gen1 label.
    pub fn supervisor_flow_binding(&self) -> Option<S19HydroFlowBinding> {
        self.uses_s19_fused_flow().then(|| S19HydroFlowBinding {
            revision: Arc::clone(&self.flow_revision),
            source: self.source_epoch.binding(),
        })
    }

    /// Read-only proof of the latest real evaluation, including a still
    /// running stock 100-second fuse. All source/chain/interlock and permit
    /// checks must already have passed; this never creates electrical or
    /// physical-flow authority, and never refreshes an old evaluation.
    pub fn supervisor_flow_observation(&self, now: u64) -> Option<S19HydroFlowObservation> {
        let binding = self.supervisor_flow_binding()?;
        let evaluated_at = self.last_evaluation_at?;
        let water = self.last_water?;
        let source_revision = self.last_source_revision.as_ref()?.clone();
        let freshness = self.config.water_permit_bounds().freshness;
        // The actual monitor, not the separate source-flow permit proxy,
        // owns this deadline. An explicit Flowing source cannot skip it;
        // a healthy monitor reset cannot inherit a stale proxy deadline.
        let fuse_expires_at = self.monitor.flow_fuse_expires_at();
        let revision = self.flow_revision.load(Ordering::Acquire);
        if self.state != HydroOwnerState::Observing || revision == u64::MAX
            || !self.permits_work(now) || now < evaluated_at
            || now - evaluated_at > freshness.max_age_ticks
            || water.iter().any(|sample| !sample.is_fresh(now, freshness))
            || fuse_expires_at.is_some_and(|deadline| now >= deadline)
        {
            return None;
        }
        Some(S19HydroFlowObservation { binding, source_revision, source_valid_until: self.source_valid_until, revision, evaluated_at, water, freshness, fuse_expires_at })
    }

    fn revoke_flow_observations(&self) {
        // Saturation permanently stops proof issuance, rather than wrapping
        // an ancient observation into the current epoch.
        let _ = self.flow_revision.fetch_update(Ordering::AcqRel, Ordering::Acquire,
            |value| Some(value.saturating_add(1)));
    }

    /// External interlock interrupt (leak custody ingest — §2.4: no leak
    /// sensor exists, custody is the fail-safe stop + audit event).
    /// Immediate, first-cause-surviving [`HydroOwnerAction::SafeStop`] on
    /// the next tick; the gate latches `ExternalTrip` now.
    pub fn external_trip(&mut self, now: u64) {
        self.revoke_flow_observations();
        self.external_tripped = true;
        self.monitor.external_trip(now);
        self.permit.gate().trip(CutoffCause::ExternalTrip, now);
        self.state = HydroOwnerState::Latched { cause: CutoffCause::ExternalTrip };
    }

    /// Operator reset: clears BOTH gates (monitor + permit), the
    /// interlock ingest, the fused S19 timer and the frozen trackers.
    /// Requires the operator-minted token — nothing outside
    /// `hydro_cooling_feedback`'s operator surface can construct one, so
    /// this owner (and the mining path, which only ever sees
    /// [`Self::mining`]) can never clear a latch on its own. Re-arms
    /// CLOSED: work resumes only after a fresh passing evaluation.
    pub fn operator_reset(&mut self, token: OperatorResetToken, now: u64) {
        self.revoke_flow_observations();
        self.last_evaluation_at = None;
        self.last_water = None;
        self.last_permit_inputs = None;
        self.last_source_revision = None;
        self.source_valid_until = None;
        self.monitor.operator_reset(token, now);
        self.permit.gate().operator_reset(token, now);
        self.external_tripped = false;
        self.s19_flow_unhealthy_since = None;
        self.inlet_watch = FrozenChannelWatch::default();
        self.outlet_watch = FrozenChannelWatch::default();
        self.state = HydroOwnerState::Starting;
    }

    /// One owner tick (§2.1's five-step pipeline). Drive at the daemon
    /// thermal task's 5 s cadence; `now` is the caller's monotonic tick
    /// (seconds). Returns the ladder emission for this pass.
    pub fn tick(&mut self, now: u64) -> HydroOwnerAction {
        self.revoke_flow_observations();
        self.last_source_revision = None;
        self.source_valid_until = None;
        let source_revision = self.source_epoch.snapshot();
        let readings = self.source.acquire(now);
        // Retain the revision captured BEFORE acquire. A concurrent producer
        // revoke/replacement during copying cannot bless old scalars.
        self.last_source_revision = Some(source_revision);

        // (0) TR-6 extension: the frozen-feed watchdog on BOTH water
        // channels, applied BEFORE anything else sees the readings — a
        // present-but-frozen channel is treated as MISSING (published
        // None ⇒ the supervisor's HydroFlowLoss fail-closed path).
        let inlet = self.frozen_guard(true, readings.inlet_water, now);
        let outlet = self.frozen_guard(false, readings.outlet_water, now);
        self.last_evaluation_at = Some(now);
        self.last_water = inlet.zip(outlet).map(|(inlet, outlet)| [inlet, outlet]);
        if self.live_source_bound {
            // Original worker instants are floored by the source adapter.
            // An exclusive floored deadline expires conservatively, instead
            // of granting an extra quantized second past the actual age.
            self.source_valid_until = self.last_water.and_then(|water|
                water[0].tick.min(water[1].tick).checked_add(
                    self.config.water_permit_bounds().freshness.max_age_ticks));
        }

        // (1) Flow LAW derivation (§2.4): no flow meter exists in any
        // held artifact; flow is the delta/presence law over the water
        // pair (source-reported evidence, if a future row carries a real
        // flow channel, wins).
        let flow = self.derive_flow(inlet, outlet, readings.flow, now);
        let flow_sample = readings.flow.or_else(|| {
            flow.map(|observation| FlowSample { tick: now, observation })
        });
        let pump = flow_sample.map(|sample| LoopStatus {
            tick: sample.tick,
            // Reverse flow still proves the PUMP contact asserted (water
            // IS moving) — the direction law below trips the sharper
            // `WaterFlowReverse` cause; only a stalled loop maps to a
            // pump-loss `FlowLost`.
            ready: !matches!(sample.observation, FlowObservation::NotFlowing),
        });

        // (2) Monitor pass: per-chain coverage, S19 fused law, S9 law.
        let liquid = LiquidSnapshot {
            inlet,
            outlet,
            pump,
            interlock: Some(LoopStatus { tick: now, ready: !self.external_tripped }),
            flow: flow_sample,
            chains: readings.per_chain,
            s9_average: readings.s9_average,
        };
        let monitor_action = self.monitor.observe(now, &liquid);

        // (3) G-law permit elevation (poll even while mining is stopped —
        // an idle fault latches too; a new Start cannot discard history).
        let water = WaterSnapshot {
            inlet_water: inlet,
            outlet_water: outlet,
            inlet_board: readings.inlet_board,
            outlet_board: readings.outlet_board,
        };
        let gate_state = self.permit.ingest_while_mining(now, &water, flow);
        self.last_permit_inputs = Some((water, flow));

        // (4) Map to custody (§2.4 ladder): reverse flow and external
        // trips are IMMEDIATE safe-stops (hash cut then rail drop — the
        // G5 stock action); every other cause is a hash cut.
        let action = match monitor_action {
            LiquidAction::CutHashPower(cause) => self.latch(cause),
            LiquidAction::Hold => match gate_state {
                CutoffState::Latched { cause } => self.latch(cause),
                CutoffState::Armed => {
                    self.state = HydroOwnerState::Observing;
                    HydroOwnerAction::Hold
                }
            },
        };

        // (5) Publish (measured-or-None).
        let (gate_state, permit) = self.reported_custody(now);
        self.last_snapshot = HydroSnapshot {
            hydro_inlet_c: HydroSnapshot::sample_c(inlet),
            hydro_outlet_c: HydroSnapshot::sample_c(outlet),
            delta_c: match (inlet, outlet) {
                (Some(inlet), Some(outlet)) => Some(f32::from(outlet.temp_c - inlet.temp_c)),
                _ => None,
            },
            gate_state,
            permit,
            frozen_watchdog_trips: self.frozen_trips,
            s9_average_c: HydroSnapshot::sample_c(liquid.s9_average),
            per_chain_sensor_verdicts: liquid
                .chains
                .iter()
                .map(|chain| HydroChainSensorVerdict {
                    chain: chain.chain,
                    chip_max_present: chain.chip_max.is_some(),
                    board_channels: chain.board_c.len() as u16,
                    pic_channels: chain.pic_c.len() as u16,
                })
                .collect(),
        };
        action
    }

    /// Latch the owner on `cause` (first cause survives) and map the
    /// cause onto the ladder emission (§2.4).
    fn latch(&mut self, cause: CutoffCause) -> HydroOwnerAction {
        if !matches!(self.state, HydroOwnerState::Latched { .. }) {
            self.state = HydroOwnerState::Latched { cause };
        }
        match cause {
            CutoffCause::WaterFlowReverse | CutoffCause::ExternalTrip => {
                HydroOwnerAction::SafeStop { cause }
            }
            _ => HydroOwnerAction::CutHashPower { cause },
        }
    }

    /// Acquisition stamps captured at the last owner evaluation. Use
    /// [`Self::supervisor_report`] for stamps checked at the current time.
    pub fn water_observation_ticks(&self) -> Option<(u64, u64)> {
        self.last_snapshot.hydro_inlet_c?;
        self.last_snapshot.hydro_outlet_c?;
        Some((self.inlet_watch.last_sample_tick?, self.outlet_watch.last_sample_tick?))
    }

    /// Bound source age, clock direction, repeated acquisition stamps and
    /// repeated water values independently. A fresh poll of a stuck sensor
    /// cannot qualify new work on either channel.
    fn frozen_guard(&mut self, inlet_side: bool, sample: Option<WaterTempSample>, now: u64) -> Option<WaterTempSample> {
        let threshold = self.config.feed_stale_ticks;
        let (watch, trips) = if inlet_side {
            (&mut self.inlet_watch, &mut self.frozen_trips)
        } else {
            (&mut self.outlet_watch, &mut self.frozen_trips)
        };
        let Some(sample) = sample else {
            // Absence remains absence. Returning samples still have to pass
            // the source-age bound AND the retained acquisition high-water
            // mark below; an absent read cannot authorize a clock rewind.
            watch.unchanged_ticks = 0;
            watch.last_value = None;
            watch.unchanged_value_ticks = 0;
            return None;
        };
        let invalid_clock = !sample.is_fresh(now, self.config.bounds.to_water_permit_bounds().freshness)
            || watch.last_sample_tick.is_some_and(|last| sample.tick < last)
            || watch.last_checked_tick.is_some_and(|last| now < last);
        if invalid_clock {
            if !watch.frozen {
                watch.frozen = true;
                *trips = trips.saturating_add(1);
            }
            return None;
        }
        if watch.last_sample_tick == Some(sample.tick) {
            // Multiple consumers in one clock tick are not multiple missed
            // acquisitions. The independent sample-age bound still applies.
            if watch.last_checked_tick != Some(now) {
                watch.unchanged_ticks = watch.unchanged_ticks.saturating_add(1);
            }
        } else {
            watch.last_sample_tick = Some(sample.tick);
            watch.unchanged_ticks = 0;
        }
        if watch.last_value == Some(sample.temp_c) {
            if watch.last_checked_tick != Some(now) {
                watch.unchanged_value_ticks = watch.unchanged_value_ticks.saturating_add(1);
            }
        } else {
            watch.last_value = Some(sample.temp_c);
            watch.unchanged_value_ticks = 0;
        }
        watch.last_checked_tick = Some(now);
        if watch.unchanged_ticks > threshold || watch.unchanged_value_ticks > threshold {
            if !watch.frozen {
                watch.frozen = true;
                *trips = trips.saturating_add(1);
            }
            return None; // frozen ⇒ treated MISSING (honest-None)
        }
        watch.frozen = false;
        Some(sample)
    }

    /// Derive the flow observation from the water pair (§2.4's law table):
    ///
    /// - source-reported evidence wins when present (none held today);
    /// - `None` when either water channel is missing (the law cannot see);
    /// - S19Hydro (G1): the fused temperature law — healthy iff
    ///   `(warmest <= 55 && delta <= 2) || (warmest <= 38 && delta <= 4)`
    ///   with stock's 100 s fuse; provisionally accepted while the fuse
    ///   runs (the monitor's identical law carries the same verdict);
    /// - every other sensing hydro row: the margin law — `Reverse` when
    ///   `inlet > outlet + 3` (the G5 jig constant, gate-tripping at every
    ///   generation per the common adjudication), `NotFlowing` when
    ///   `inlet >= outlet - 1` (collapsed delta — stagnant loop), else
    ///   `Flowing`.
    fn derive_flow(
        &mut self,
        inlet: Option<WaterTempSample>,
        outlet: Option<WaterTempSample>,
        source_flow: Option<FlowSample>,
        now: u64,
    ) -> Option<FlowObservation> {
        if let Some(sample) = source_flow {
            return Some(sample.observation);
        }
        let (inlet, outlet) = (inlet?, outlet?);
        if self.row.family == LiquidFamily::S19Hydro {
            // Identical held constants to the liquid.rs law (same stock
            // bytes; both evaluations fire the same tick at expiry).
            let healthy = s19_hydro_fused_water_healthy(inlet.temp_c, outlet.temp_c);
            if healthy {
                self.s19_flow_unhealthy_since = None;
                return Some(FlowObservation::Flowing);
            }
            let since = *self.s19_flow_unhealthy_since.get_or_insert(now);
            if now.saturating_sub(since) >= S19_HYDRO_FLOW_FUSE_S {
                return Some(FlowObservation::NotFlowing);
            }
            // Provisional while the fuse runs (stock sleeps/waits up to
            // 100 s before declaring flow loss).
            Some(FlowObservation::Flowing)
        } else {
            Some(if inlet.temp_c > outlet.temp_c + HYDRO_REVERSE_DELTA_C {
                FlowObservation::Reverse
            } else if inlet.temp_c >= outlet.temp_c - HYDRO_FLOW_MARGIN_C {
                FlowObservation::NotFlowing
            } else {
                FlowObservation::Flowing
            })
        }
    }
}

impl Drop for HydroCoolingOwner {
    fn drop(&mut self) {
        self.revoke_flow_observations();
    }
}

#[cfg(test)]
#[path = "hydro_owner_tests.rs"]
mod tests;
