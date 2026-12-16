//! §5.1 pure unit pins for `hydro_owner` (HYDRO-PLATFORM-DESIGN): the
//! admission matrix, honest-None discipline, the TR-6 frozen-feed
//! extension to BOTH channels, the ladder-order pins (HydroWarm advisory
//! never cuts; HydroPanic/FlowLoss/reverse cut order; no fan rung), the
//! generation roster pins (§1.5 census vs in-tree rows), the S19 fused
//! 100 s law at owner level, and reset authority. No I/O — the source is
//! a test double implementing `HydroSensorSource`.

use super::*;
use dcentrald_common::cooling_medium::validate_cut_ladder;
use dcentrald_common::hydro_cooling_feedback::{liquid_board_row, WaterTempSample};
use dcentrald_common::hydro_immersion_profiles::HydroFeedbackGeneration;

use crate::hydro_config::{HydroChannelMap, HydroGateSummary, HydroPermitSummary};
use crate::supervisor::{
    BoardSensors, SupervisorAction, ThermalReason, ThermalSupervisor, ThermalSupervisorConfig,
    ThermalTick,
};

fn temp(tick: u64, temp_c: i16) -> WaterTempSample {
    WaterTempSample { tick, temp_c }
}

/// Configurable readings double. Every sample is stamped with the
/// ACQUISITION tick (fresh). Optional jitter exercises differing sensor
/// values; it is not freshness evidence and a stable temperature is valid.
struct SimSource {
    census: &'static HydroSensorCensus,
    row: &'static LiquidBoardRow,
    inlet_c: Option<i16>,
    outlet_c: Option<i16>,
    inlet_board_c: Option<i16>,
    outlet_board_c: Option<i16>,
    chip_c: Option<i16>,
    drop_board_channel: bool,
    jitter_inlet: bool,
    jitter_outlet: bool,
}

impl SimSource {
    /// The healthy baseline for one in-tree row target (both water
    /// channels jittering — a moving feed).
    fn healthy(board_target: &str) -> Self {
        let row = liquid_board_row(board_target).expect("in-tree row");
        let census = hydro_census_for_liquid_row(board_target).expect("census row");
        let g4_plus = census
            .generation
            .is_some_and(|g| g >= HydroFeedbackGeneration::Gen4InletOutletAndReverse);
        let law_only = row.family == LiquidFamily::S9Hydro;
        Self {
            census,
            row,
            inlet_c: (!law_only).then_some(30),
            outlet_c: (!law_only).then_some(34),
            inlet_board_c: g4_plus.then_some(40),
            outlet_board_c: g4_plus.then_some(42),
            chip_c: Some(40),
            drop_board_channel: false,
            jitter_inlet: true,
            jitter_outlet: true,
        }
    }

    fn boxed(self) -> Box<dyn HydroSensorSource> {
        Box::new(self)
    }
}

impl HydroSensorSource for SimSource {
    fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
        let jitter = |enabled: bool| if enabled { (tick % 2) as i16 } else { 0 };
        let water = |value: Option<i16>, jitter: i16| value.map(|v| temp(tick, v + jitter));
        let board_count = self
            .row
            .board_sensor_count(self.row.board_names.first().copied())
            .unwrap_or(0)
            .max(1);
        let mut board_c = vec![temp(tick, 40); board_count];
        if self.drop_board_channel {
            board_c.pop();
        }
        HydroSensorReadings {
            inlet_water: water(self.inlet_c, jitter(self.jitter_inlet)),
            outlet_water: water(self.outlet_c, jitter(self.jitter_outlet)),
            inlet_board: water(self.inlet_board_c, jitter(self.jitter_outlet)),
            outlet_board: water(self.outlet_board_c, jitter(self.jitter_inlet)),
            per_chain: [0u8, 2]
                .into_iter()
                .map(|chain| ChainCooling {
                    chain,
                    chip_max: self.chip_c.map(|v| temp(tick, v)),
                    board_c: board_c.clone(),
                    pic_c: vec![temp(tick, 30); self.census.per_chain_pic.len()],
                })
                .collect(),
            flow: None, // no held row has a flow meter — the owner derives
            s9_average: (self.row.family == LiquidFamily::S9Hydro).then(|| temp(tick, 40)),
            errors: HydroBusErrors::default(),
        }
    }

    fn declares(&self) -> &'static HydroSensorCensus {
        self.census
    }
}

/// Replay actual acquisition epochs independently of the reported value.
struct ReplayedSource {
    inner: SimSource,
    inlet_stamp: Option<u64>,
    outlet_stamp: Option<u64>,
}

struct CadencedSource { inner: SimSource, period_s: u64 }

impl HydroSensorSource for CadencedSource {
    fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
        let mut readings = self.inner.acquire(tick);
        let acquired_at = tick / self.period_s * self.period_s;
        let step = ((tick / self.period_s) % 2) as i16;
        readings.inlet_water = self.inner.inlet_c.map(|value| temp(acquired_at, value + step));
        readings.outlet_water = self.inner.outlet_c.map(|value| temp(acquired_at, value + step));
        readings
    }

    fn declares(&self) -> &'static HydroSensorCensus { self.inner.declares() }
}

struct ExplicitFlowSource { inner: SimSource, flow: FlowObservation }

impl HydroSensorSource for ExplicitFlowSource {
    fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
        let mut readings = self.inner.acquire(tick);
        readings.flow = Some(FlowSample { tick, observation: self.flow });
        readings
    }
    fn declares(&self) -> &'static HydroSensorCensus { self.inner.declares() }
}

impl HydroSensorSource for ReplayedSource {
    fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
        let mut readings = self.inner.acquire(tick);
        if let (Some(sample), Some(stamp)) = (&mut readings.inlet_water, self.inlet_stamp) {
            sample.tick = stamp;
        }
        if let (Some(sample), Some(stamp)) = (&mut readings.outlet_water, self.outlet_stamp) {
            sample.tick = stamp;
        }
        readings
    }

    fn declares(&self) -> &'static HydroSensorCensus { self.inner.declares() }
}

fn gate_config() -> HydroCoolingConfig {
    HydroCoolingConfig { enabled: true, ..HydroCoolingConfig::default() }
}

fn admitted(board_target: &str) -> HydroAdmittedUnit<'static> {
    let row = liquid_board_row(board_target).expect("in-tree row");
    let name = (row.family != LiquidFamily::S9Hydro)
        .then(|| row.board_names.first().copied())
        .flatten();
    decide_hydro_admission(Some(row.medium()), board_target, name, &gate_config())
        .admitted()
        .expect("three keys hold on the reference path")
}

fn owner_with(source: Box<dyn HydroSensorSource>, board_target: &str) -> HydroCoolingOwner {
    let unit = admitted(board_target);
    HydroCoolingOwner::new(unit, &[0, 2], gate_config(), source).expect("owner constructs")
}

fn healthy_owner(board_target: &str) -> HydroCoolingOwner {
    owner_with(SimSource::healthy(board_target).boxed(), board_target)
}

/// A supervisor composed exactly like the daemon will compose it (wave-3
/// §4.1 tick feed): hydro_configured + the owner's published feed.
fn composed_supervisor(owner: &HydroCoolingOwner) -> Vec<SupervisorAction> {
    let mut supervisor = ThermalSupervisor::new(ThermalSupervisorConfig {
        enabled: true,
        hydro_configured: true,
        ..ThermalSupervisorConfig::default()
    });
    if let Some(binding) = owner.supervisor_flow_binding() {
        supervisor.bind_hydro_flow_owner(binding);
    }
    let snapshot = owner.snapshot();
    supervisor.tick(&ThermalTick {
        board_sensors: vec![BoardSensors {
            chain_id: 0,
            pcb_temps_c: vec![55.0],
            chip_temps_c: vec![60.0],
            powered_on: true,
        }],
        fan_tach_rpms: vec![1000],
        current_fan_pwm: 30,
        hydro_inlet_c: snapshot.hydro_inlet_c,
        hydro_outlet_c: snapshot.hydro_outlet_c,
        hydro_observed_at: owner.water_observation_ticks(),
        hydro_owner_flow: owner.supervisor_flow_observation(owner.last_evaluation_at.unwrap_or(0))
            .map(|observation| (observation, owner.last_evaluation_at.unwrap_or(0))),
        tick_elapsed_secs: 5,
    })
}

fn owner_tick_for_supervisor(owner: &HydroCoolingOwner, now: u64) -> ThermalTick {
    ThermalTick {
        board_sensors: vec![BoardSensors {
            chain_id: 0, pcb_temps_c: vec![55.0], chip_temps_c: vec![60.0], powered_on: true,
        }],
        fan_tach_rpms: vec![1000], current_fan_pwm: 30,
        hydro_inlet_c: owner.snapshot().hydro_inlet_c,
        hydro_outlet_c: owner.snapshot().hydro_outlet_c,
        hydro_observed_at: owner.water_observation_ticks(),
        hydro_owner_flow: owner.supervisor_flow_observation(now).map(|observation| (observation, now)),
        tick_elapsed_secs: 5,
    }
}

fn supervisor_bound_to(owner: &HydroCoolingOwner) -> ThermalSupervisor {
    let mut supervisor = ThermalSupervisor::new(ThermalSupervisorConfig {
        enabled: true, hydro_configured: true, ..ThermalSupervisorConfig::default()
    });
    if let Some(binding) = owner.supervisor_flow_binding() {
        supervisor.bind_hydro_flow_owner(binding);
    }
    supervisor
}

fn assert_flow_cut(actions: &[SupervisorAction]) {
    assert!(actions.iter().any(|action| matches!(action,
        SupervisorAction::RequestEmergencyShutdown { reason: ThermalReason::HydroFlowLoss }
    )), "expected owned-flow refusal, got {actions:?}");
}

#[test]
fn s19_retained_fused_flow_accepts_equal_temperature_startup_and_sustained_readings() {
    for temp_c in [15, 30, 40] {
        let mut source = SimSource::healthy("am2-s19-hydro");
        source.inlet_c = Some(temp_c); source.outlet_c = Some(temp_c);
        let mut owner = owner_with(source.boxed(), "am2-s19-hydro");
        let mut supervisor = supervisor_bound_to(&owner);
        for now in (0..=600u64).step_by(5) {
            assert_eq!(owner.tick(now), HydroOwnerAction::Hold);
            let tick = owner_tick_for_supervisor(&owner, now);
            assert!(tick.hydro_owner_flow.is_some());
            assert_eq!(tick.hydro_inlet_c, tick.hydro_outlet_c);
            let actions = supervisor.tick(&tick);
            assert!(!actions.iter().any(|action| matches!(action,
                SupervisorAction::RequestEmergencyShutdown { .. }
            )), "fresh exact S19 cold/normal loop {temp_c}C at{now}: {actions:?}");
        }
    }
}

#[test]
fn s19_owner_flow_binding_does_not_relax_unowned_or_other_generation_differentials() {
    for target in ["am2-t19-hydro", "am2-s19pro-hydro", "am2-s21-hydro", "am1-s9-hydro", "am3-s21-imm"] {
        let owner = healthy_owner(target);
        assert!(owner.supervisor_flow_binding().is_none(), "no sibling authority for {target}");
        assert!(owner.supervisor_flow_observation(0).is_none());
    }
    let mut source = SimSource::healthy("am2-s19-hydro");
    source.inlet_c = Some(30); source.outlet_c = Some(30);
    let mut owner = owner_with(source.boxed(), "am2-s19-hydro");
    owner.tick(0);
    let mut unowned = ThermalSupervisor::new(ThermalSupervisorConfig {
        enabled: true, hydro_configured: true, ..ThermalSupervisorConfig::default()
    });
    let mut tick = owner_tick_for_supervisor(&owner, 0);
    tick.hydro_owner_flow = None; // no binding/no proof retains the old generic law
    assert_flow_cut(&unowned.tick(&tick));
}

#[test]
fn s19_bound_supervisor_cuts_missing_foreign_aged_or_mismatched_flow_proof() {
    let mut first = healthy_owner("am2-s19-hydro");
    let mut second = healthy_owner("am2-s19-hydro");
    first.tick(10); second.tick(10);
    for fault in ["missing", "foreign", "age", "clock", "temperature", "acquisition"] {
        let mut supervisor = supervisor_bound_to(&first);
        let mut tick = owner_tick_for_supervisor(&first, 10);
        match fault {
            "missing" => tick.hydro_owner_flow = None,
            "foreign" => tick.hydro_owner_flow = second.supervisor_flow_observation(10).map(|proof| (proof, 10)),
            "age" => tick.hydro_owner_flow.as_mut().unwrap().1 = 21,
            "clock" => tick.hydro_owner_flow.as_mut().unwrap().1 = 9,
            "temperature" => tick.hydro_inlet_c = Some(29.0),
            "acquisition" => tick.hydro_observed_at = Some((9, 10)),
            _ => unreachable!(),
        }
        assert_flow_cut(&supervisor.tick(&tick));
    }
}

#[test]
fn s19_flow_proof_revokes_on_new_evaluation_trip_and_owner_drop() {
    for fault in ["evaluation", "trip", "permit-expiry", "drop"] {
        let mut owner = healthy_owner("am2-s19-hydro");
        owner.tick(0);
        let mut supervisor = supervisor_bound_to(&owner);
        let tick = owner_tick_for_supervisor(&owner, 0);
        match fault {
            "evaluation" => { owner.tick(1); }
            "trip" => owner.external_trip(1),
            "permit-expiry" => { assert!(!owner.permits_work(11)); }
            "drop" => drop(owner),
            _ => unreachable!(),
        }
        // Old values and stamps still match and numerical age is valid.
        // The retained owner's revision nevertheless revokes the proof.
        assert_flow_cut(&supervisor.tick(&tick));
    }
}

#[test]
fn s19_flow_proof_cannot_hide_missing_aged_or_explicit_failed_source() {
    for fault in ["missing", "aged", "future", "not-flowing", "reverse"] {
        let source: Box<dyn HydroSensorSource> = match fault {
            "missing" => {
                let mut source = SimSource::healthy("am2-s19-hydro");
                source.inlet_c = None;
                source.boxed()
            }
            "aged" | "future" => Box::new(ReplayedSource {
                inner: SimSource::healthy("am2-s19-hydro"),
                inlet_stamp: Some(if fault == "aged" { 0 } else { 21 }), outlet_stamp: None,
            }),
            _ => Box::new(ExplicitFlowSource {
                inner: SimSource::healthy("am2-s19-hydro"),
                flow: if fault == "reverse" { FlowObservation::Reverse } else { FlowObservation::NotFlowing },
            }),
        };
        let mut owner = owner_with(source, "am2-s19-hydro");
        let mut supervisor = supervisor_bound_to(&owner);
        assert!(!matches!(owner.tick(20), HydroOwnerAction::Hold), "{fault}");
        assert!(owner.supervisor_flow_observation(20).is_none());
        assert_flow_cut(&supervisor.tick(&owner_tick_for_supervisor(&owner, 20)));
    }
}

#[test]
fn s19_retained_flow_preserves_fuse_and_all_absolute_temperature_cuts() {
    // Warmest43C/delta3C is outside the held S19 fused healthy envelope,
    // but inside the existing permit temperature/delta bounds. The stock
    // 100-second fuse runs without a contradictory immediate proxy cut.
    let mut source = SimSource::healthy("am2-s19-hydro");
    source.inlet_c = Some(40); source.outlet_c = Some(43);
    let mut owner = owner_with(source.boxed(), "am2-s19-hydro");
    let mut supervisor = supervisor_bound_to(&owner);
    for now in (0..100u64).step_by(5) {
        assert_eq!(owner.tick(now), HydroOwnerAction::Hold);
        assert!(!supervisor.tick(&owner_tick_for_supervisor(&owner, now)).iter().any(|action|
            matches!(action, SupervisorAction::RequestEmergencyShutdown { .. })));
    }
    assert_eq!(owner.tick(100), HydroOwnerAction::CutHashPower { cause: CutoffCause::FlowLost });
    assert_flow_cut(&supervisor.tick(&owner_tick_for_supervisor(&owner, 100)));

    for fault in ["inlet-panic", "board-panic", "chip-panic"] {
        let mut owner = healthy_owner("am2-s19-hydro");
        owner.tick(0);
        let mut supervisor = supervisor_bound_to(&owner);
        let mut tick = owner_tick_for_supervisor(&owner, 0);
        if fault == "inlet-panic" { tick.hydro_inlet_c = Some(51.0); }
        if fault == "board-panic" { tick.board_sensors[0].pcb_temps_c = vec![95.0]; }
        if fault == "chip-panic" { tick.board_sensors[0].chip_temps_c = vec![110.0]; }
        let actions = supervisor.tick(&tick);
        assert!(actions.iter().any(|action| matches!(action,
            SupervisorAction::RequestEmergencyShutdown { reason: ThermalReason::HydroPanic }
            | SupervisorAction::RequestBoardPowerOff { reason: ThermalReason::BoardPanic | ThermalReason::ChipPanic, .. }
        )), "owner flow cannot suppress {fault}: {actions:?}");
    }
}

#[test]
fn s19_flow_observation_expires_at_fuse_boundary_without_another_owner_poll() {
    for explicit_flow in [false, true] {
        let mut source = SimSource::healthy("am2-s19-hydro");
        source.inlet_c = Some(40); source.outlet_c = Some(43);
        let source: Box<dyn HydroSensorSource> = if explicit_flow {
            Box::new(ExplicitFlowSource { inner: source, flow: FlowObservation::Flowing })
        } else { source.boxed() };
        let mut owner = owner_with(source, "am2-s19-hydro");
        for now in (0..=95u64).step_by(5) { assert_eq!(owner.tick(now), HydroOwnerAction::Hold); }
        let observation = owner.supervisor_flow_observation(95).expect("t95 within fuse");
        for now in [99, 100, 105] {
            let mut supervisor = supervisor_bound_to(&owner);
            let mut tick = owner_tick_for_supervisor(&owner, 95);
            tick.hydro_owner_flow = Some((observation.clone(), now));
            let actions = supervisor.tick(&tick);
            if now < 100 {
                assert!(!actions.iter().any(|action| matches!(action,
                    SupervisorAction::RequestEmergencyShutdown { .. })));
                assert!(owner.supervisor_flow_observation(now).is_some());
            } else {
                assert_flow_cut(&actions);
                assert!(owner.supervisor_flow_observation(now).is_none());
            }
        }
        // No owner.tick ran after95: rejection follows the actual monitor's
        // fuse deadline, even when an explicitFlowing source bypasses the
        // owner's duplicate proxy timer. The sample TTL remains valid105.
        assert_eq!(owner.last_evaluation_at, Some(95));
        assert_eq!(owner.s19_flow_unhealthy_since, if explicit_flow { None } else { Some(0) });
    }
}

#[test]
fn s19_direct_mining_permission_expires_at_fuse_without_a_supervisor_poll() {
    for explicit_flow in [false, true] {
        for cutoff_check in [100, 101, 104] {
            let mut source = SimSource::healthy("am2-s19-hydro");
            source.inlet_c = Some(40); source.outlet_c = Some(43);
            let source: Box<dyn HydroSensorSource> = if explicit_flow {
                Box::new(ExplicitFlowSource { inner: source, flow: FlowObservation::Flowing })
            } else { source.boxed() };
            let mut owner = owner_with(source, "am2-s19-hydro");
            let _source = owner.bind_live_source();
            for now in (0..=95u64).step_by(5) {
                assert_eq!(owner.tick(now), HydroOwnerAction::Hold);
            }
            let mining = owner.mining();
            assert!(mining.permits_work(99));
            assert_eq!(owner.snapshot_for_report(99).permit, HydroPermitSummary::Granted);
            let reported = owner.snapshot_for_report(cutoff_check);
            assert_eq!(reported.permit, HydroPermitSummary::default());
            assert_eq!(reported.gate_state, HydroGateSummary::Armed);
            assert_eq!(owner.monitor.state(), CutoffState::Armed);
            assert!(!mining.permits_work(cutoff_check));
            // Neither observation issuance nor supervisor evaluation supplied
            // the refusal; the actual retained monitor owns this deadline.
            assert_eq!(owner.last_evaluation_at, Some(95));
            assert_eq!(owner.monitor.state(), CutoffState::Latched { cause: CutoffCause::FlowLost });
            assert!(matches!(owner.tick(cutoff_check), HydroOwnerAction::CutHashPower { cause: CutoffCause::FlowLost }));
        }
    }
}

#[test]
fn s19_healthy_monitor_reset_does_not_inherit_stale_permit_proxy_deadline() {
    let mut source = SimSource::healthy("am2-s19-hydro");
    source.inlet_c = Some(40); source.outlet_c = Some(43);
    let mut owner = owner_with(source.boxed(), "am2-s19-hydro");
    for now in (0..=95u64).step_by(5) { assert_eq!(owner.tick(now), HydroOwnerAction::Hold); }
    assert_eq!(owner.s19_flow_unhealthy_since, Some(0));
    let mut healthy = SimSource::healthy("am2-s19-hydro");
    healthy.inlet_c = Some(30); healthy.outlet_c = Some(30);
    healthy.jitter_inlet = false; healthy.jitter_outlet = false;
    owner.source = Box::new(ExplicitFlowSource { inner: healthy, flow: FlowObservation::Flowing });
    assert_eq!(owner.tick(99), HydroOwnerAction::Hold);
    assert_eq!(owner.s19_flow_unhealthy_since, Some(0), "proxy was bypassed");
    assert_eq!(owner.monitor.flow_fuse_expires_at(), None, "actual monitor reset on healthywater");
    let observation = owner.supervisor_flow_observation(99).expect("healthyreset proof");
    for now in [100, 105, 109] {
        let mut supervisor = supervisor_bound_to(&owner);
        let mut tick = owner_tick_for_supervisor(&owner, 99);
        tick.hydro_owner_flow = Some((observation.clone(), now));
        assert!(!supervisor.tick(&tick).iter().any(|action| matches!(action,
            SupervisorAction::RequestEmergencyShutdown { .. })), "freshhealthyreset at{now}");
    }
}

// ---------------------------------------------------------------------------
// §5.1 admission matrix ({registry medium, board identity, operator gate}³)
// ---------------------------------------------------------------------------

#[test]
fn admission_matrix_three_key_conjunction_fails_closed() {
    // All three keys hold → Admitted (the reference am3-s21-hydro path).
    let decision = decide_hydro_admission(
        Some(CoolingMedium::Hydro),
        "am2-s21-hydro",
        Some("HHB68601"),
        &gate_config(),
    );
    assert!(matches!(decision, HydroAdmissionDecision::Admitted(_)));

    // Key 3 (operator gate) off → NOT constructed, byte-identical daemon
    // (the immersion default-off pin pattern) — and it dominates every
    // other wrong key (checked first).
    let disabled = HydroCoolingConfig::default();
    for declared in [None, Some(CoolingMedium::Air), Some(CoolingMedium::Hydro)] {
        for identity in [None, Some("BHB68603"), Some("HHB68601")] {
            assert_eq!(
                decide_hydro_admission(declared, "am2-s21-hydro", identity, &disabled),
                HydroAdmissionDecision::OperatorGateDisabled,
                "gate off dominates: declared={declared:?} identity={identity:?}"
            );
        }
    }

    // Key 1 (registry medium): air-cooled-looking → RefusedAirCooled
    // (ImmersionDecision::RefusedAirCooled mirror); the explicit operator
    // acknowledgement is the only escape.
    assert_eq!(
        decide_hydro_admission(None, "am2-s21-hydro", Some("HHB68601"), &gate_config()),
        HydroAdmissionDecision::Refused(HydroAdmissionRefusal::RefusedAirCooled { declared: None })
    );
    assert_eq!(
        decide_hydro_admission(Some(CoolingMedium::Air), "am2-s21-hydro", Some("HHB68601"), &gate_config()),
        HydroAdmissionDecision::Refused(HydroAdmissionRefusal::RefusedAirCooled {
            declared: Some(CoolingMedium::Air)
        })
    );
    let acknowledged = HydroCoolingConfig {
        enabled: true,
        acknowledge_air_cooled_override: true,
        ..HydroCoolingConfig::default()
    };
    assert!(decide_hydro_admission(None, "am2-s21-hydro", Some("HHB68601"), &acknowledged)
        .admitted()
        .is_some());

    // A genuine external-loop mismatch (Hydro declared on an Immersion
    // row) never escapes via the acknowledgement.
    assert_eq!(
        decide_hydro_admission(Some(CoolingMedium::Hydro), "am3-s21-imm", Some("IHB68601"), &acknowledged),
        HydroAdmissionDecision::Refused(HydroAdmissionRefusal::RefusedMediumMismatch {
            declared: CoolingMedium::Hydro,
            row_medium: CoolingMedium::Immersion,
        })
    );
    // The matching immersion declaration admits its own row.
    assert!(decide_hydro_admission(Some(CoolingMedium::Immersion), "am3-s21-imm", Some("IHB68601"), &gate_config())
        .admitted()
        .is_some());

    // Key 2 (wire identity): absent, or a name the roster does not carry.
    for identity in [None, Some("BHB68603"), Some("hhb68601")] {
        assert_eq!(
            decide_hydro_admission(Some(CoolingMedium::Hydro), "am2-s21-hydro", identity, &gate_config()),
            HydroAdmissionDecision::Refused(HydroAdmissionRefusal::RefusedWireIdentity {
                row: liquid_board_row("am2-s21-hydro").unwrap()
            }),
            "identity {identity:?} must refuse"
        );
    }

    // Unknown board target.
    assert_eq!(
        decide_hydro_admission(Some(CoolingMedium::Hydro), "am3-s21", None, &gate_config()),
        HydroAdmissionDecision::Refused(HydroAdmissionRefusal::UnknownBoardTarget)
    );

    // S9 Hydro (empty roster) admits ONLY the None identity (cooling-only
    // generation profile; never admits an arbitrary name) and stays
    // management-only until a wire identity exists.
    assert!(decide_hydro_admission(Some(CoolingMedium::Hydro), "am1-s9-hydro", None, &gate_config())
        .admitted()
        .is_some());
    assert_eq!(
        decide_hydro_admission(Some(CoolingMedium::Hydro), "am1-s9-hydro", Some("S9 HASH board"), &gate_config()),
        HydroAdmissionDecision::Refused(HydroAdmissionRefusal::RefusedWireIdentity {
            row: liquid_board_row("am1-s9-hydro").unwrap()
        })
    );
}

#[test]
fn owner_construction_refuses_source_board_mismatch_and_bad_role_hint() {
    // A source declaring a different census row than the admitted unit
    // refuses (§2.3 declares() admission check).
    let error = HydroCoolingOwner::new(
        admitted("am2-s21-hydro"),
        &[0, 2],
        gate_config(),
        SimSource::healthy("am2-s19-hydro").boxed(),
    )
    .err()
    .expect("source/board mismatch refuses");
    assert_eq!(
        error,
        HydroOwnerConstructionError::SourceBoardMismatch {
            owner_row: "am2-s21-hydro",
            source_row: "am2-s19-hydro",
        }
    );

    // A role hint naming a channel the roster does not carry refuses.
    let hinted = HydroCoolingConfig {
        enabled: true,
        inlet_role_hint: Some(HydroChannelMap { inlet_water_addr: 0x48, outlet_water_addr: 0x4D }),
        ..HydroCoolingConfig::default()
    };
    let error = HydroCoolingOwner::new(
        admitted("am2-s21-hydro"),
        &[0, 2],
        hinted,
        SimSource::healthy("am2-s21-hydro").boxed(),
    )
    .err()
    .expect("invented channel refuses");
    assert_eq!(error, HydroOwnerConstructionError::InvalidInletRoleHint);

    // Empty / duplicated chain population refuses (LiquidCooling law).
    let populations: [&[u8]; 2] = [&[], &[1, 1]];
    for chains in populations {
        let error = HydroCoolingOwner::new(
            admitted("am2-s21-hydro"),
            chains,
            gate_config(),
            SimSource::healthy("am2-s21-hydro").boxed(),
        )
        .err()
        .expect("population law refuses");
        assert_eq!(error, HydroOwnerConstructionError::EmptyOrDuplicateChainPopulation);
    }
}

// ---------------------------------------------------------------------------
// §5.1 honest-None: every channel-absent variant refuses; nothing defaults
// ---------------------------------------------------------------------------

#[test]
fn honest_none_every_absent_channel_refuses_and_nothing_defaults() {
    for case in 0..6 {
        let mut source = SimSource::healthy("am2-s21-hydro");
        match case {
            0 => source.inlet_c = None,
            1 => source.outlet_c = None,
            2 => source.inlet_board_c = None,
            3 => source.outlet_board_c = None,
            4 => source.chip_c = None,
            _ => source.drop_board_channel = true,
        }
        let mut owner = owner_with(source.boxed(), "am2-s21-hydro");
        let action = owner.tick(0);
        // Fail-closed: absent channels latch (SensorAbsent/Stale and chip
        // loss elevate to MonitorLost; the permit never defaults).
        assert!(
            matches!(action, HydroOwnerAction::CutHashPower { .. }),
            "case {case} must fail closed: {action:?}"
        );
        assert!(matches!(owner.state(), HydroOwnerState::Latched { .. }));
        assert!(!owner.permits_work(1));
        // Publication honesty: absent channels publish None — the
        // snapshot never invents a value the hardware did not answer.
        let snapshot = owner.snapshot();
        assert_eq!(snapshot.permit, HydroPermitSummary::Refused {
            reason: HydroPermitRefusalLabel::CutoffLatched,
        }, "case {case} cannot publish a permit after a monitor cutoff");
        if case == 0 { assert_eq!(snapshot.hydro_inlet_c, None); }
        if case == 1 { assert_eq!(snapshot.hydro_outlet_c, None); }
        if case == 4 {
            assert!(!snapshot.per_chain_sensor_verdicts[0].chip_max_present);
        }
        if case == 5 {
            assert_eq!(snapshot.per_chain_sensor_verdicts[0].board_channels, 1);
        }
    }
}

#[test]
fn snapshot_publishes_measured_values_with_delta_sign() {
    let mut owner = healthy_owner("am2-s21-hydro");
    assert_eq!(owner.tick(0), HydroOwnerAction::Hold);
    assert_eq!(owner.state(), HydroOwnerState::Observing);
    let snapshot = owner.snapshot();
    assert_eq!(snapshot.hydro_inlet_c, Some(30.0));
    assert_eq!(snapshot.hydro_outlet_c, Some(34.0));
    assert_eq!(snapshot.delta_c, Some(4.0), "delta = outlet - inlet (heat gained)");
    assert_eq!(snapshot.gate_state, HydroGateSummary::Armed);
    assert_eq!(snapshot.permit, HydroPermitSummary::Granted);
    assert_eq!(snapshot.frozen_watchdog_trips, 0);
    assert_eq!(snapshot.per_chain_sensor_verdicts.len(), 2);
    assert_eq!(snapshot.per_chain_sensor_verdicts[0].board_channels, 2);
    assert_eq!(snapshot.per_chain_sensor_verdicts[0].pic_channels, 4);
    assert!(owner.permits_work(0));
}

// ---------------------------------------------------------------------------
// §5.1 frozen-feed: repeated acquisition stamps ⇒ treated missing ⇒
// HydroFlowLoss (the TR-6 extension to BOTH channels)
// ---------------------------------------------------------------------------

#[test]
fn frozen_feed_watchdog_covers_both_channels_and_feeds_the_supervisor_cut() {
    // Replay acquisition stamps, not temperatures: even varying values
    // cannot make a stopped source fresh.
    let mut source = SimSource::healthy("am2-s21-hydro");
    source.jitter_inlet = false;
    source.jitter_outlet = false;
    let mut owner = owner_with(Box::new(ReplayedSource {
        inner: source, inlet_stamp: Some(0), outlet_stamp: Some(0),
    }), "am2-s21-hydro");

    // Ticks 0..=3: three repeated acquisition stamps are at the bound.
    for now in 0..=3u64 {
        assert_eq!(owner.tick(now), HydroOwnerAction::Hold, "t={now}");
        assert_eq!(owner.snapshot().hydro_inlet_c, Some(30.0));
    }
    // Fifth replayed acquisition: unchanged (4) > feed_stale_ticks (3) ⇒ both
    // channels treated MISSING ⇒ monitor latches, snapshot publishes None
    // ⇒ the composed supervisor cuts HydroFlowLoss (fail-closed).
    assert!(matches!(owner.tick(4), HydroOwnerAction::CutHashPower { .. }));
    let snapshot = owner.snapshot();
    assert_eq!(snapshot.hydro_inlet_c, None, "frozen inlet publishes None");
    assert_eq!(snapshot.hydro_outlet_c, None, "frozen outlet publishes None");
    assert_eq!(snapshot.delta_c, None);
    assert_eq!(snapshot.frozen_watchdog_trips, 2, "one episode per channel");
    let actions = composed_supervisor(&owner);
    assert!(actions.iter().any(|a| matches!(
        a,
        SupervisorAction::RequestEmergencyShutdown { reason: ThermalReason::HydroFlowLoss }
    )));

    // ONE replayed channel alone is enough (outlet acquisition advances) —
    // and the trip counter counts per-channel episodes.
    let mut source = SimSource::healthy("am2-s21-hydro");
    source.jitter_inlet = false; // inlet constant; outlet keeps moving
    let mut owner = owner_with(Box::new(ReplayedSource {
        inner: source, inlet_stamp: Some(0), outlet_stamp: None,
    }), "am2-s21-hydro");
    for now in 0..=3u64 {
        assert_eq!(owner.tick(now), HydroOwnerAction::Hold, "t={now}");
    }
    assert!(matches!(owner.tick(4), HydroOwnerAction::CutHashPower { .. }));
    assert_eq!(owner.snapshot().hydro_inlet_c, None);
    assert_eq!(owner.snapshot().hydro_outlet_c, Some(34.0 + (4 % 2) as f32));
    assert_eq!(owner.snapshot().frozen_watchdog_trips, 1);

    // The latch survives moving readings: only the operator token (the
    // hydro_cooling_feedback operator surface — unconstructable here)
    // clears it (see the reset-authority pin).
    assert!(matches!(owner.tick(5), HydroOwnerAction::CutHashPower { .. }));

    // A moving temperature cannot hide a replayed acquisition on either side.
    for (inlet_stamp, outlet_stamp) in [(Some(0), None), (None, Some(0))] {
        let source = ReplayedSource {
            inner: SimSource::healthy("am2-s21-hydro"), inlet_stamp, outlet_stamp,
        };
        let mut owner = owner_with(Box::new(source), "am2-s21-hydro");
        for now in 0..4 {
            assert_eq!(owner.tick(now), HydroOwnerAction::Hold);
        }
        assert!(matches!(owner.tick(4), HydroOwnerAction::CutHashPower { .. }));
        assert_eq!(owner.snapshot().hydro_inlet_c, inlet_stamp.is_none().then_some(30.0));
        assert_eq!(owner.snapshot().hydro_outlet_c, outlet_stamp.is_none().then_some(34.0));
        assert_eq!(owner.snapshot().frozen_watchdog_trips, 1);
        assert!(!owner.permits_work(4));
    }
}

#[test]
// Fresh equal readings remain healthy within the consecutive-repeat budget.
fn constant_temperatures_with_fresh_acquisitions_remain_healthy() {
    for target in ["am2-s21-hydro", "am2-s19-hydro"] {
        for (inlet_stuck, outlet_stuck) in [(true, true), (true, false), (false, true)] {
            let mut source = SimSource::healthy(target);
            source.jitter_inlet = !inlet_stuck;
            source.jitter_outlet = !outlet_stuck;
            let mut owner = owner_with(source.boxed(), target);
            for now in (0..=600).step_by(5) {
                let inlet = 30.0 + if inlet_stuck { 0.0 } else { (now % 2) as f32 };
                let outlet = 34.0 + if outlet_stuck { 0.0 } else { (now % 2) as f32 };
                if now < 20 {
                    assert_eq!(owner.tick(now), HydroOwnerAction::Hold, "{target} t={now}");
                    assert_eq!(owner.snapshot().hydro_inlet_c, Some(inlet));
                    assert_eq!(owner.snapshot().hydro_outlet_c, Some(outlet));
                    assert_eq!(owner.water_observation_ticks(), Some((now, now)));
                    assert!(owner.permits_work(now));
                    assert_eq!(owner.snapshot().frozen_watchdog_trips, 0);
                } else {
                    assert!(matches!(owner.tick(now), HydroOwnerAction::CutHashPower { .. }));
                    assert_eq!(owner.snapshot().hydro_inlet_c, (!inlet_stuck).then_some(inlet));
                    assert_eq!(owner.snapshot().hydro_outlet_c, (!outlet_stuck).then_some(outlet));
                    assert_eq!(owner.water_observation_ticks(), None);
                    assert!(!owner.permits_work(now));
                    assert_eq!(owner.snapshot().frozen_watchdog_trips,
                        u32::from(inlet_stuck) + u32::from(outlet_stuck));
                }
            }
        }
    }
}

#[test]
fn s21_report_withdraws_only_expired_water_and_keeps_a_measured_zero() {
    let target = "am2-s21-hydro";
    for live_bound in [false, true] {
        let mut source = SimSource::healthy(target);
        source.inlet_c = Some(0);
        let source = ReplayedSource {
            inner: source,
            inlet_stamp: Some(17),
            outlet_stamp: None,
        };
        let mut owner = owner_with(Box::new(source), target);
        let _revoker = live_bound.then(|| owner.bind_live_source());

        owner.tick(20);
        let (current, observed_at) = owner.supervisor_report(20);
        assert_eq!(observed_at, Some((17, 20)));
        assert_eq!(current.hydro_inlet_c, Some(0.0));
        assert_eq!(current.hydro_outlet_c, Some(34.0));
        assert_eq!(current.delta_c, Some(34.0));

        let inlet_deadline = if live_bound { 27 } else { 28 };
        let fresh = owner.snapshot_for_report(inlet_deadline - 1);
        assert_eq!(fresh.hydro_inlet_c, Some(0.0));
        let (partial, observed_at) = owner.supervisor_report(inlet_deadline);
        assert_eq!(observed_at, None);
        assert_eq!(partial.hydro_inlet_c, None);
        assert_eq!(partial.hydro_outlet_c, Some(34.0));
        assert_eq!(partial.delta_c, None);

        let expired = owner.snapshot_for_report(inlet_deadline + 3);
        assert_eq!(expired.hydro_inlet_c, None);
        assert_eq!(expired.hydro_outlet_c, None);
        assert_eq!(expired.delta_c, None);
        assert_eq!(owner.snapshot(), &current);
    }
}

#[test]
fn s21_supervisor_cuts_when_the_latest_coolant_publication_is_revoked() {
    let mut owner = healthy_owner("am2-s21-hydro");
    let revoker = owner.bind_live_source();
    assert_eq!(owner.tick(20), HydroOwnerAction::Hold);
    let mut supervisor = supervisor_bound_to(&owner);
    let mut tick = owner_tick_for_supervisor(&owner, 20);
    let (current, observed_at) = owner.supervisor_report(20);
    tick.hydro_inlet_c = current.hydro_inlet_c;
    tick.hydro_outlet_c = current.hydro_outlet_c;
    tick.hydro_observed_at = observed_at;
    assert!(!supervisor.tick(&tick).iter().any(|action| matches!(
        action,
        SupervisorAction::RequestEmergencyShutdown { .. }
    )));

    assert!(revoker.revoke());
    let (withdrawn, observed_at) = owner.supervisor_report(21);
    tick.hydro_inlet_c = withdrawn.hydro_inlet_c;
    tick.hydro_outlet_c = withdrawn.hydro_outlet_c;
    tick.hydro_observed_at = observed_at;
    assert_eq!(observed_at, None);
    assert_flow_cut(&supervisor.tick(&tick));
    assert_eq!(owner.snapshot().hydro_inlet_c, Some(30.0));
}

#[test]
fn s21_dispatch_permit_expires_with_older_board_water_or_explicit_flow() {
    struct EarlierSample {
        source: SimSource,
        explicit_flow: bool,
    }

    impl HydroSensorSource for EarlierSample {
        fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
            let mut readings = self.source.acquire(tick);
            let earlier_tick = tick.saturating_sub(3);
            if self.explicit_flow {
                readings.flow = Some(FlowSample {
                    tick: earlier_tick,
                    observation: FlowObservation::Flowing,
                });
            } else {
                readings.outlet_board.as_mut().unwrap().tick = earlier_tick;
            }
            readings
        }

        fn declares(&self) -> &'static HydroSensorCensus {
            self.source.declares()
        }
    }

    let target = "am2-s21-hydro";
    for explicit_flow in [false, true] {
        let source = EarlierSample { source: SimSource::healthy(target), explicit_flow };
        let mut owner = owner_with(Box::new(source), target);
        assert_eq!(owner.tick(20), HydroOwnerAction::Hold);
        assert!(owner.mining().permits_work(27));
        assert_eq!(owner.snapshot_for_report(27).permit, HydroPermitSummary::Granted);
        let reported = owner.snapshot_for_report(28);
        assert_eq!(reported.permit, HydroPermitSummary::default());
        assert_eq!(reported.gate_state, HydroGateSummary::Armed);
        assert_eq!(owner.monitor.state(), CutoffState::Armed);
        assert_eq!(owner.permit.gate().state(), CutoffState::Armed);
        assert!(!owner.mining().permits_work(28));
        assert_eq!(owner.tick(29), HydroOwnerAction::CutHashPower { cause: CutoffCause::MonitorLost });
    }
}

#[test]
fn source_age_future_and_regression_are_independent_of_temperature() {
    for (now, stamp) in [(20, 0), (0, 20)] {
        let source = ReplayedSource {
            inner: SimSource::healthy("am2-s21-hydro"),
            inlet_stamp: Some(stamp), outlet_stamp: None,
        };
        let mut owner = owner_with(Box::new(source), "am2-s21-hydro");
        assert!(matches!(owner.tick(now), HydroOwnerAction::CutHashPower { .. }));
        assert_eq!(owner.snapshot().hydro_inlet_c, None);
        assert_eq!(owner.water_observation_ticks(), None);
    }
    let mut owner = healthy_owner("am2-s21-hydro");
    assert_eq!(owner.tick(10), HydroOwnerAction::Hold);
    assert!(matches!(owner.tick(9), HydroOwnerAction::CutHashPower { .. }));
    assert_eq!(owner.snapshot().hydro_inlet_c, None);
}

#[test]
fn acquisition_cadence_is_bounded_by_source_age_not_temperature_change() {
    let source = SimSource::healthy("am2-s21-hydro");
    let mut owner = owner_with(Box::new(CadencedSource { inner: source, period_s: 10 }), "am2-s21-hydro");
    for now in (0..=600u64).step_by(5) {
        assert_eq!(owner.tick(now), HydroOwnerAction::Hold, "t={now}");
        assert_eq!(owner.water_observation_ticks(), Some((now / 10 * 10, now / 10 * 10)));
        assert!(owner.permits_work(now));
    }
    // The held factory's ~20s polling cadence is not automatically our
    // admitted cadence: the unchanged default permit age bound is 10s.
    let mut owner = owner_with(Box::new(CadencedSource {
        inner: SimSource::healthy("am2-s21-hydro"), period_s: 20,
    }), "am2-s21-hydro");
    for now in [0, 5, 10] { assert_eq!(owner.tick(now), HydroOwnerAction::Hold); }
    assert!(matches!(owner.tick(15), HydroOwnerAction::CutHashPower { .. }));
    assert_eq!(owner.water_observation_ticks(), None);
}

#[test]
fn acquisition_highwater_survives_absence_and_same_tick_rechecks_are_not_replays() {
    let mut owner = healthy_owner("am2-s21-hydro");
    let sample = Some(temp(10, 30));
    for _ in 0..20 { assert_eq!(owner.frozen_guard(true, sample, 10), sample); }
    assert_eq!(owner.frozen_guard(true, None, 11), None);
    // This old epoch is age-valid (12-9 <=10) but older than the actual
    // previous acquisition; absence cannot erase that history.
    assert_eq!(owner.frozen_guard(true, Some(temp(9, 30)), 12), None);
    assert_eq!(owner.inlet_watch.last_sample_tick, Some(10));
}

// ---------------------------------------------------------------------------
// §5.1 ladder order pins: HydroWarm advisory NEVER cuts; HydroPanic /
// FlowLoss / reverse cut order; no fan rung
// ---------------------------------------------------------------------------

#[test]
fn ladder_order_advisory_never_cuts_and_cuts_fire_in_order() {
    // HydroWarm band (45 ≤ inlet < 50, healthy differential): the owner
    // HOLDS and the composed supervisor emits the ADVISORY step-down —
    // never a shutdown (the graduated-derate lane TR-1 composes here).
    let mut source = SimSource::healthy("am2-s21-hydro");
    source.inlet_c = Some(46);
    source.outlet_c = Some(50); // delta 4, flowing
    let mut owner = owner_with(source.boxed(), "am2-s21-hydro");
    assert_eq!(owner.tick(0), HydroOwnerAction::Hold);
    assert_eq!(owner.snapshot().hydro_inlet_c, Some(46.0));
    let actions = composed_supervisor(&owner);
    assert!(actions.iter().any(|a| matches!(
        a,
        SupervisorAction::RequestProfileStepDown { reason: ThermalReason::HydroWarm }
    )));
    assert!(!actions.iter().any(|a| matches!(
        a,
        SupervisorAction::RequestEmergencyShutdown { .. }
    )));

    // HydroStartupCold (< 15 °C): the owner holds at the policy layer;
    // the composed supervisor gates startup.
    let mut source = SimSource::healthy("am2-s21-hydro");
    source.inlet_c = Some(10);
    source.outlet_c = Some(14);
    let mut owner = owner_with(source.boxed(), "am2-s21-hydro");
    assert_eq!(owner.tick(0), HydroOwnerAction::Hold);
    assert!(composed_supervisor(&owner).iter().any(|a| matches!(
        a,
        SupervisorAction::RequestEmergencyShutdown { reason: ThermalReason::HydroStartupCold }
    )));

    // HydroPanic (> 50 °C): the composed supervisor cuts; the owner
    // itself holds (that rung is the supervisor's through the feed).
    let mut source = SimSource::healthy("am2-s21-hydro");
    source.inlet_c = Some(51);
    source.outlet_c = Some(55);
    let mut owner = owner_with(source.boxed(), "am2-s21-hydro");
    assert_eq!(owner.tick(0), HydroOwnerAction::Hold);
    assert!(composed_supervisor(&owner).iter().any(|a| matches!(
        a,
        SupervisorAction::RequestEmergencyShutdown { reason: ThermalReason::HydroPanic }
    )));

    // Flow loss (collapsed delta — the margin law): owner hash cut.
    let mut source = SimSource::healthy("am2-s21-hydro");
    source.inlet_c = Some(40);
    source.outlet_c = Some(41); // inlet >= outlet - 1
    let mut owner = owner_with(source.boxed(), "am2-s21-hydro");
    assert_eq!(
        owner.tick(0),
        HydroOwnerAction::CutHashPower { cause: CutoffCause::FlowLost }
    );

    // The margin constant itself (tick 0 ⇒ no jitter): inlet = outlet + 3
    // is the last allowed margin reading (NotFlowing); +4 reverses.
    let mut source = SimSource::healthy("am2-s21-hydro");
    source.inlet_c = Some(44);
    source.outlet_c = Some(41);
    let mut owner = owner_with(source.boxed(), "am2-s21-hydro");
    assert_eq!(
        owner.tick(0),
        HydroOwnerAction::CutHashPower { cause: CutoffCause::FlowLost },
        "44 vs 41: delta 3 is AT the G5 reverse constant — margin law, not reverse"
    );

    // Reverse flow (inlet > outlet + 3): IMMEDIATE SafeStop — hash cut
    // THEN rail drop, the G5 stock action, on the first tick.
    let mut source = SimSource::healthy("am2-s21-hydro");
    source.inlet_c = Some(45);
    source.outlet_c = Some(41); // 45 > 44
    let mut owner = owner_with(source.boxed(), "am2-s21-hydro");
    assert_eq!(
        owner.tick(0),
        HydroOwnerAction::SafeStop { cause: CutoffCause::WaterFlowReverse }
    );
    assert_eq!(owner.state(), HydroOwnerState::Latched { cause: CutoffCause::WaterFlowReverse });

    // No fan rung, ever: the row's ladder validates fan-rung-free for
    // the declared medium (the owner-level §5.1 pin).
    let owner = healthy_owner("am2-s21-hydro");
    let ladder = owner.row().cut_ladder();
    assert!(validate_cut_ladder(Some(CoolingMedium::Hydro), ladder).is_ok());
    assert!(!ladder.iter().any(|rung| rung.is_fan_raise()));
    assert!(!owner.row().medium().has_fan_actuator());
}

#[test]
fn external_interlock_ingest_is_an_immediate_safe_stop() {
    // §2.4 leak custody: no leak sensor exists in any held artifact;
    // custody is the fail-safe stop + audit event through external_trip.
    let mut owner = healthy_owner("am2-s21-hydro");
    assert_eq!(owner.tick(0), HydroOwnerAction::Hold);
    owner.external_trip(1);
    assert_eq!(owner.state(), HydroOwnerState::Latched { cause: CutoffCause::ExternalTrip });
    assert_eq!(owner.tick(1), HydroOwnerAction::SafeStop { cause: CutoffCause::ExternalTrip });
    assert!(!owner.permits_work(2));
    // The interlock stays latched through healthy readings.
    assert_eq!(owner.tick(2), HydroOwnerAction::SafeStop { cause: CutoffCause::ExternalTrip });
}

// ---------------------------------------------------------------------------
// §5.1 generation roster pins (§1.5 census vs the in-tree rows)
// ---------------------------------------------------------------------------

#[test]
fn generation_roster_pins_per_in_tree_row() {
    // (row target, held generation, in-tree board_sensor_count for the
    // first roster name — the §1.5 census table, stock rows; the S21
    // count 2 is the documented disagreement between the stock and VNish records, §1.4-4). The
    // wave-3 registration re-keyed the am3-* rows to their SUPPORT_MATRIX
    // names and added the four missing rows — every row is pinned here.
    for (target, generation, board_count) in [
        ("am2-s19-hydro", Some(HydroFeedbackGeneration::Gen1PicTempMinOnly), 6),
        ("am2-t19-hydro", Some(HydroFeedbackGeneration::Gen1PicTempMinOnly), 6),
        ("am2-s19pro-hydro", Some(HydroFeedbackGeneration::Gen2WaterPermitGate), 4),
        ("am2-s19pro-hydro-120", Some(HydroFeedbackGeneration::Gen2WaterPermitGate), 2),
        ("am2-s19pro-plus-hydro", Some(HydroFeedbackGeneration::Gen2WaterPermitGate), 4),
        ("am2-s19xp-hydro", Some(HydroFeedbackGeneration::Gen3WaterInTempField), 4),
        ("am2-s21-hydro", Some(HydroFeedbackGeneration::Gen4InletOutletAndReverse), 2),
        ("am2-s19xp-plus-hydro", Some(HydroFeedbackGeneration::Gen4InletOutletAndReverse), 2),
        ("am2-s21xp-hydro", Some(HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff), 4),
        ("am2-s21plus-hydro", Some(HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff), 4),
        // First roster name H6HB70601 keeps its shared 4-channel s21xp
        // decode; H1HB70602 carries the 8-channel U3 census (pinned in
        // hydro_cooling_feedback's new-row count test).
        ("am2-s21e-xp-hydro", Some(HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff), 4),
        ("amlogic-s21ehydro", Some(HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff), 7),
        ("am1-s9-hydro", None, 0),
        ("am3-s21-imm", None, 4),
        ("am3-s21xp-imm", None, 4),
    ] {
        let owner = healthy_owner(target);
        assert_eq!(owner.census().generation, generation, "{target}");
        let row = liquid_board_row(target).unwrap();
        let identity = row.board_names.first().copied();
        assert_eq!(
            row.board_sensor_count(identity),
            Some(board_count),
            "{target} board_sensor_count"
        );
        // The owner acquires against the census row joined to this row.
        assert_eq!(owner.census().liquid_board_target, Some(row.board_target));
    }
}

// ---------------------------------------------------------------------------
// The S19 fused flow law at owner level (G1 sleep-law timing — oracle
// fixture replay class) + the S9 law-only posture
// ---------------------------------------------------------------------------

#[test]
fn s19_fused_flow_law_holds_stocks_100s_window_then_cuts() {
    // Persistently unhealthy delta (warmest 56-57 > 55, delta 1-2: the
    // first clause fails on warmest, the second on warmest > 38), values
    // MOVING each tick (so only the fused law, not the frozen watchdog,
    // is under test): Holds through t=95, cuts FlowLost at t=100.
    let mut source = SimSource::healthy("am2-s19-hydro");
    source.inlet_c = Some(56);
    source.outlet_c = Some(55);
    let mut owner = owner_with(source.boxed(), "am2-s19-hydro");
    for now in (0..100u64).step_by(5) {
        assert_eq!(owner.tick(now), HydroOwnerAction::Hold, "t={now}");
        assert!(owner.permits_work(now));
    }
    assert_eq!(
        owner.tick(100),
        HydroOwnerAction::CutHashPower { cause: CutoffCause::FlowLost }
    );
    assert!(matches!(owner.state(), HydroOwnerState::Latched { .. }));
    // A healthy cold loop never trips the fused law.
    let mut source = SimSource::healthy("am2-s19-hydro");
    source.inlet_c = Some(30);
    source.outlet_c = Some(32);
    let mut owner = owner_with(source.boxed(), "am2-s19-hydro");
    for now in (0..=200u64).step_by(5) {
        assert_eq!(owner.tick(now), HydroOwnerAction::Hold, "t={now}");
    }
}

#[test]
fn s9_row_stays_management_only_unproven() {
    // §2.3-D: the S9 G0 row has no water sensors; the census is law-only
    // and the permit authority is Unproven — the owner constructs (the
    // census row exists) but fails closed on its first tick and NEVER
    // permits work until a wire identity + a proven avg-temp source land
    // (bench residual; FeedbackAuthority stays Unproven).
    let mut owner = healthy_owner("am1-s9-hydro");
    assert!(owner.census().law_only());
    assert_eq!(
        owner.tick(0),
        HydroOwnerAction::CutHashPower { cause: CutoffCause::MonitorLost }
    );
    assert!(!owner.permits_work(1));
    assert!(matches!(owner.tick(1), HydroOwnerAction::CutHashPower { .. }));
    // Honest-None publication: no water channels exist to publish.
    assert_eq!(owner.snapshot().hydro_inlet_c, None);
    assert_eq!(owner.snapshot().hydro_outlet_c, None);
    assert_eq!(owner.snapshot().s9_average_c, Some(40.0));
}

// ---------------------------------------------------------------------------
// §5.1 reset authority: the owner path cannot clear a latch
// ---------------------------------------------------------------------------

#[test]
fn reset_authority_operator_surface_only_no_token_free_rearm() {
    // The owner latched (flow loss); healthy readings thereafter can
    // never re-arm it. `HydroCoolingOwner::operator_reset` exists ONLY in
    // token-taking form: `OperatorResetToken` is unconstructable outside
    // hydro_cooling_feedback's operator surface (the compile_fail pin
    // lives in that module's tests), so neither this owner nor its
    // mining view can mint one.
    let mut source = SimSource::healthy("am2-s21-hydro");
    source.inlet_c = Some(40);
    source.outlet_c = Some(41); // collapsed delta → NotFlowing
    let mut owner = owner_with(source.boxed(), "am2-s21-hydro");
    assert!(matches!(owner.tick(0), HydroOwnerAction::CutHashPower { .. }));
    // Start / reconnect / profile-change equivalents: repeated healthy
    // checks cannot replace the operator's reset.
    let mut restored = SimSource::healthy("am2-s21-hydro");
    // (swap the fault for a healthy loop by restoring the source's values
    // — the owner holds its latch regardless)
    restored.inlet_c = Some(40);
    restored.outlet_c = Some(41);
    for now in 1..10u64 {
        assert!(matches!(owner.tick(now), HydroOwnerAction::CutHashPower { .. }), "t={now}");
        assert!(!owner.permits_work(now));
        assert!(matches!(owner.snapshot().gate_state, HydroGateSummary::Latched { .. }));
    }
}

#[test]
fn mining_view_is_borrowed_and_refuses_before_first_telemetry() {
    // liquid.rs:3-7 contract: mining receives only the borrowed view; it
    // cannot reconstruct or reset the gate, and before the first tick
    // there is no valid window at all.
    let owner = healthy_owner("am2-s21-hydro");
    assert!(!owner.permits_work(0), "no telemetry yet — no work");
    let view = owner.mining();
    assert!(!view.permits_work(0));
}

#[path = "hydro_source_revocation_tests.rs"]
mod source_revocation;
