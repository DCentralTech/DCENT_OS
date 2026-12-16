//! Real raw-slot publisher -> daemon thermal producers -> real supervisor.
//! Authored atomic samples only; no device, FPGA MMIO, I2C, actor or compiler is run here.
use super::{
    controller_shutdown_evidence, fan_recovery_proven, fresh_runtime_board_temperature, fresh_xadc_proxy,
    record_supervisor_shutdown_evidence, tick_runtime_thermal_supervisor,
    RuntimeThermalChainTopology, ThermalShutdownEvidence, XadcProxyMeasurement,
};
use crate::work_dispatcher::publish_board_temperature_sample;
use dcentrald_common::thermal_lockout::ThermalLockoutSource;
use dcentrald_thermal::controller::{reconcile_with_supervisor, ThermalAction};
use dcentrald_thermal::supervisor::{BoardSensors, SupervisorAction, ThermalReason, ThermalSupervisor, ThermalSupervisorConfig, ThermalTick};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const NOW: u32 = 100;

#[test]
fn thermal_lockout_credits_hot_xadc_over_a_cool_board() {
    use dcentrald_thermal::{controller::ThermalController, profiles::ThermalProfile};

    let topology = RuntimeThermalChainTopology::from_metadata([(8, true)]);
    let mut controller = ThermalController::new(ThermalProfile {
        target_temp_c: 60,
        hot_temp_c: 70,
        dangerous_temp_c: 80,
        ..ThermalProfile::default()
    });
    let temps = dcentrald_api_types::thermal_model::assemble_thermal_input(
        &[Some(53.0)],
        86.0,
        false,
        true,
    );
    let action = controller.tick(&temps, 2000);
    assert!(matches!(action, ThermalAction::EmergencyShutdown));
    let evidence =
        controller_shutdown_evidence(&topology, &controller, &action, Some((0, 53.0)), Some(86.0))
            .unwrap();
    assert_eq!(evidence.source, ThermalLockoutSource::SocDie);
    assert_eq!(evidence.temp_c, Some(86.0));
    assert_eq!(
        evidence.lockout_policy(80, 5),
        (ThermalLockoutSource::SocDie, 80)
    );

    let action = controller.tick(&[82.0, 86.0], 2000);
    let measured_both =
        controller_shutdown_evidence(&topology, &controller, &action, Some((0, 82.0)), Some(86.0))
            .unwrap();
    assert_eq!(measured_both.source, ThermalLockoutSource::Unknown);
    assert_eq!(measured_both.temp_c, Some(86.0));

    let action = controller.tick(&[f32::NAN], 2000);
    assert!(matches!(action, ThermalAction::EmergencyShutdown));
    assert_eq!(
        controller_shutdown_evidence(&topology, &controller, &action, None, None),
        Some(ThermalShutdownEvidence::BLIND)
    );
}

fn supervise_lockout(
    topology: &RuntimeThermalChainTopology,
    raw_board_temps: &[Option<f32>],
    die: Option<f32>,
    adjust_tick: impl FnOnce(&mut ThermalTick),
    config: ThermalSupervisorConfig,
) -> ThermalShutdownEvidence {
    let mut tick = ThermalTick {
        board_sensors: topology.supervisor_board_sensors(raw_board_temps, die),
        fan_tach_rpms: vec![2000],
        current_fan_pwm: 10,
        hydro_inlet_c: None,
        hydro_outlet_c: None,
        hydro_observed_at: None,
        hydro_owner_flow: None,
        tick_elapsed_secs: 1,
    };
    adjust_tick(&mut tick);
    let mut supervisor = ThermalSupervisor::new(config);
    let actions = supervisor.tick(&tick);
    let mut evidence = None;
    record_supervisor_shutdown_evidence(
        &mut evidence,
        topology,
        raw_board_temps,
        die,
        &tick,
        &actions,
        supervisor.effective_thresholds(),
    );
    evidence.expect("supervisor action requests a cut")
}

#[test]
fn thermal_lockout_supervisor_board_and_xadc_keep_exact_domains_and_cutoff() {
    use dcentrald_common::thermal_lockout::{
        evaluate_thermal_lockout_release, TerminalThermalLockout, ThermalLockoutRefusal,
        ThermalLockoutReleaseDecision, SANE_WALL_CLOCK_MIN_UNIX_S,
    };

    let topology = RuntimeThermalChainTopology::from_metadata([(7, false), (42, true)]);
    let cfg = ThermalSupervisorConfig {
        board_panic_c: 70.5,
        ..ThermalSupervisorConfig::default()
    };
    let board_trip = supervise_lockout(
        &topology,
        &[Some(75.0), Some(71.0)],
        Some(47.0),
        |_| {},
        cfg.clone(),
    );
    assert_eq!(
        board_trip.source,
        ThermalLockoutSource::BoardSensor { chain_id: 42 }
    );
    assert_eq!(board_trip.temp_c, Some(71.0));

    let die_trip = supervise_lockout(&topology, &[None, None], Some(74.0), |_| {}, cfg);
    assert_eq!(die_trip.temp_c, Some(74.0));
    let (source, dangerous_temp_c) = die_trip.lockout_policy(80, 5);
    assert_eq!(
        (source, dangerous_temp_c),
        (ThermalLockoutSource::SocDie, 70)
    );
    let lockout = TerminalThermalLockout {
        observed_unix_s: SANE_WALL_CLOCK_MIN_UNIX_S,
        source,
        trigger_temp_milli_c: Some(74_000),
        dangerous_temp_c,
        hysteresis_c: 5,
    };
    let release = |samples_c: &[f32]| {
        evaluate_thermal_lockout_release(
            lockout,
            SANE_WALL_CLOCK_MIN_UNIX_S + 60,
            samples_c,
            80,
            5,
            true,
            false,
        )
    };
    assert_eq!(
        release(&[66.0; 3]),
        ThermalLockoutReleaseDecision::Refuse(
            ThermalLockoutRefusal::SampleAtOrAboveRecoveryBoundary,
        )
    );
    assert_eq!(
        release(&[64.0; 3]),
        ThermalLockoutReleaseDecision::ReleaseSameDomain
    );

    let mut board_and_die = Some(board_trip);
    die_trip.record(&mut board_and_die);
    let combined = board_and_die.unwrap();
    let (source, dangerous_temp_c) = combined.lockout_policy(80, 5);
    assert_eq!(
        (source, dangerous_temp_c),
        (ThermalLockoutSource::Unknown, 70)
    );
    assert_eq!(
        evaluate_thermal_lockout_release(
            TerminalThermalLockout {
                source,
                dangerous_temp_c,
                ..lockout
            },
            SANE_WALL_CLOCK_MIN_UNIX_S + 1200,
            &[64.0; 3],
            80,
            5,
            true,
            true,
        ),
        ThermalLockoutReleaseDecision::Refuse(ThermalLockoutRefusal::SensorVisibilityRequired),
    );
}

#[test]
fn thermal_lockout_fan_and_missing_sensor_cuts_never_borrow_sibling_temperature() {
    use dcentrald_common::thermal_lockout::{
        evaluate_thermal_lockout_release, TerminalThermalLockout, ThermalLockoutRefusal,
        ThermalLockoutReleaseDecision, SANE_WALL_CLOCK_MIN_UNIX_S,
    };

    let topology = RuntimeThermalChainTopology::from_metadata([(8, true), (7, true)]);
    let cfg = ThermalSupervisorConfig {
        min_fans: 1,
        ..ThermalSupervisorConfig::default()
    };
    let blind = supervise_lockout(&topology, &[Some(54.0), None], None, |_| {}, cfg.clone());
    assert_eq!(blind, ThermalShutdownEvidence::BLIND);
    let fan = supervise_lockout(
        &topology,
        &[Some(54.0), Some(55.0)],
        Some(45.0),
        |tick| tick.fan_tach_rpms = vec![0],
        cfg,
    );
    assert_eq!(fan, ThermalShutdownEvidence::FAN);
    let board = supervise_lockout(
        &topology,
        &[Some(82.0), Some(55.0)],
        None,
        |_| {},
        ThermalSupervisorConfig::default(),
    );
    let mut concurrent = Some(board);
    fan.record(&mut concurrent);
    assert_eq!(
        concurrent.unwrap().lockout_policy(80, 5).0,
        ThermalLockoutSource::Unknown
    );
    let mut fan_with_no_visibility = Some(fan);
    ThermalShutdownEvidence::BLIND.record(&mut fan_with_no_visibility);
    assert_eq!(fan_with_no_visibility, Some(ThermalShutdownEvidence::BLIND));

    let die = supervise_lockout(
        &topology,
        &[None, None],
        Some(74.0),
        |_| {},
        ThermalSupervisorConfig::default(),
    );
    let mut fan_and_die = Some(fan);
    die.record(&mut fan_and_die);
    let fan_and_die = fan_and_die.unwrap();
    let (source, dangerous_temp_c) = fan_and_die.lockout_policy(80, 5);
    assert_eq!(
        (source, dangerous_temp_c),
        (ThermalLockoutSource::FanFailure, 70)
    );
    assert_eq!(fan_and_die.temp_c, Some(74.0));

    let lockout = TerminalThermalLockout {
        observed_unix_s: SANE_WALL_CLOCK_MIN_UNIX_S,
        source,
        trigger_temp_milli_c: Some(74000),
        dangerous_temp_c,
        hysteresis_c: 5,
    };
    let release = |samples_c: &[f32], fan_ready| {
        evaluate_thermal_lockout_release(
            lockout,
            SANE_WALL_CLOCK_MIN_UNIX_S + 60,
            samples_c,
            80,
            5,
            fan_ready,
            false,
        )
    };
    for (available, rpms) in [
        (true, &[][..]),
        (true, &[1500][..]),
        (true, &[1500, 0][..]),
        (false, &[1500, 1500][..]),
    ] {
        assert_eq!(
            release(&[64.0; 3], fan_recovery_proven(available, rpms, 2)),
            ThermalLockoutReleaseDecision::Refuse(ThermalLockoutRefusal::FanReadinessRequired)
        );
    }
    let fan_ready = fan_recovery_proven(true, &[1500, 1500], 2);
    assert_eq!(
        release(&[66.0; 3], fan_ready),
        ThermalLockoutReleaseDecision::Refuse(
            ThermalLockoutRefusal::SampleAtOrAboveRecoveryBoundary,
        )
    );
    assert_eq!(
        release(&[64.0; 3], fan_ready),
        ThermalLockoutReleaseDecision::ReleaseSameDomain
    );
}

#[test]
fn thermal_lockout_reports_only_measured_chip_panic_and_requires_domain_proof() {
    let topology = RuntimeThermalChainTopology::from_metadata([(8, true)]);
    let cfg = ThermalSupervisorConfig {
        chip_panic_c: 100.0,
        chip_temp_offset_estimate_c: 40.0,
        ..ThermalSupervisorConfig::default()
    };
    let estimated = supervise_lockout(
        &topology,
        &[Some(64.0)],
        None,
        |tick| tick.board_sensors[0].chip_temps_c = vec![98.0],
        cfg.clone(),
    );
    assert_eq!(estimated, ThermalShutdownEvidence::UNKNOWN);
    let actual = supervise_lockout(
        &topology,
        &[Some(64.0)],
        None,
        |tick| tick.board_sensors[0].chip_temps_c = vec![105.0],
        cfg,
    );
    assert_eq!(actual.source, ThermalLockoutSource::Unknown);
    assert_eq!(actual.temp_c, Some(105.0));
}

struct RawSamples {
    temperatures: Vec<Arc<AtomicU32>>,
    seen_at: Vec<Arc<AtomicU32>>,
}

impl RawSamples {
    fn new(count: usize) -> Self {
        Self {
            temperatures: (0..count).map(|_| Arc::new(AtomicU32::new(0))).collect(),
            seen_at: (0..count).map(|_| Arc::new(AtomicU32::new(0))).collect(),
        }
    }

    fn publish(&self, raw_slot: usize, temp_c: f32, seen_at: u32) {
        // The same production function is called by BOTH real telemetry writers.
        publish_board_temperature_sample(&self.temperatures, &self.seen_at, raw_slot, temp_c, seen_at);
    }

    fn decode(&self, now_s: u32) -> Vec<Option<f32>> {
        self.temperatures.iter().zip(self.seen_at.iter()).map(|(temp, seen)| {
            fresh_runtime_board_temperature(temp.load(Ordering::Acquire), seen.load(Ordering::Acquire), now_s)
        }).collect()
    }
}

struct Observation {
    boards: Vec<BoardSensors>,
    actions: Vec<SupervisorAction>,
    first_boot_gate: bool,
    lockout_source: ThermalLockoutSource,
    global_temps: Vec<f32>,
}

impl Observation {
    fn panic_ids(&self) -> Vec<u8> {
        self.actions.iter().filter_map(|action| match action {
            SupervisorAction::RequestBoardPowerOff { chain_id, reason: ThermalReason::BoardPanic, .. } => Some(*chain_id),
            _ => None,
        }).collect()
    }

    fn emit(&self, case: &str) {
        println!("DCENT_THERMAL_CHAIN_IDENTITY_OBSERVATION {}", serde_json::json!({
            "schema": "DCENT-thermal-chain-slot-identity-observation/v1",
            "case": case,
            "board_ids": self.boards.iter().map(|board| board.chain_id).collect::<Vec<_>>(),
            "pcb_temps_c": self.boards.iter().map(|board| board.pcb_temps_c.clone()).collect::<Vec<_>>(),
            "panic_chain_ids": self.panic_ids(),
            "first_boot_gate": self.first_boot_gate,
            "lockout_source": format!("{:?}", self.lockout_source),
            "global_temps_c": self.global_temps,
            "hardware_io_started": false,
        }));
    }
}

fn observe(topology: &RuntimeThermalChainTopology, samples: &RawSamples,
           now_s: u32, die_temp: f32, gate_die_temp: f32, max_raw_slot: usize) -> Observation {
    let decoded = samples.decode(now_s);
    let boards = topology.supervisor_board_sensors(&decoded, Some(die_temp));
    let config = ThermalSupervisorConfig {
        min_fans: 1,
        atm_startup_grace_secs: 0,
        atm_post_ramp_grace_secs: 0,
        ..ThermalSupervisorConfig::default()
    };
    let mut supervisor = ThermalSupervisor::new(config);
    let actions = supervisor.tick(&ThermalTick {
        board_sensors: boards.clone(),
        fan_tach_rpms: vec![2000],
        current_fan_pwm: 10,
        hydro_inlet_c: None,
        hydro_outlet_c: None,
        hydro_observed_at: None,
        hydro_owner_flow: None,
        tick_elapsed_secs: 1,
    });
    let fresh_count = topology.fresh_board_temp_count(&samples.temperatures, &samples.seen_at, now_s);
    Observation {
        boards,
        actions,
        first_boot_gate: topology.first_boot_temperature_in_envelope(fresh_count, Some(gate_die_temp), true),
        lockout_source: topology.lockout_source_for_raw_slot(max_raw_slot),
        // This production global assembler deliberately keeps EVERY raw reading,
        // including a hot inactive board; identity repair never lowers that input.
        global_temps: dcentrald_api_types::thermal_model::assemble_thermal_input(&decoded, die_temp, false, false),
    }
}

#[test]
fn thermal_slot_01_leading_inactive_keeps_last_active_panic() {
    let topology = RuntimeThermalChainTopology::from_metadata([(6, false), (7, true), (8, true)]);
    let samples = RawSamples::new(3);
    samples.publish(1, 51.0, NOW - 1); samples.publish(2, 76.0, NOW - 1);
    let got = observe(&topology, &samples, NOW, 45.0, 0.0, 2);
    got.emit("leading_inactive_keeps_last_active_panic");
    assert_eq!(got.boards.iter().map(|b| (b.chain_id, b.pcb_temps_c[0])).collect::<Vec<_>>(), vec![(7, 51.0), (8, 76.0)]);
    assert_eq!(got.panic_ids(), vec![8]);
    assert!(matches!(reconcile_with_supervisor(ThermalAction::SetFanPwm(10), &got.actions, 30), ThermalAction::EmergencyShutdown));
}

#[test]
fn thermal_slot_02_interleaved_inactive_hot_is_not_another_board() {
    let topology = RuntimeThermalChainTopology::from_metadata([(6, true), (7, false), (8, true)]);
    let samples = RawSamples::new(3);
    samples.publish(0, 50.0, NOW - 1); samples.publish(1, 80.0, NOW - 1); samples.publish(2, 54.0, NOW - 1);
    let got = observe(&topology, &samples, NOW, 45.0, 0.0, 1);
    got.emit("interleaved_inactive_hot_is_not_another_board");
    assert_eq!(got.global_temps, vec![50.0, 80.0, 54.0]);
    assert_eq!(got.boards.iter().map(|b| (b.chain_id, b.pcb_temps_c[0])).collect::<Vec<_>>(), vec![(6, 50.0), (8, 54.0)]);
    assert!(got.panic_ids().is_empty());
}

#[test]
fn thermal_slot_03_gapped_ids_and_raw_slots_one_three() {
    // Abstract metadata geometry, not a claim about a four-board miner model.
    let topology = RuntimeThermalChainTopology::from_metadata([(9, false), (42, true), (3, false), (88, true)]);
    let samples = RawSamples::new(4);
    samples.publish(1, 52.0, NOW - 1); samples.publish(2, 98.0, NOW - 1); samples.publish(3, 81.0, NOW - 1);
    let got = observe(&topology, &samples, NOW, 45.0, 0.0, 2);
    got.emit("gapped_ids_and_raw_slots_one_three");
    assert_eq!(got.boards.iter().map(|b| (b.chain_id, b.pcb_temps_c[0])).collect::<Vec<_>>(), vec![(42, 52.0), (88, 81.0)]);
    assert_eq!(got.panic_ids(), vec![88]);
    assert_eq!(got.global_temps, vec![52.0, 98.0, 81.0]);
}

#[test]
fn thermal_slot_04_active_raw_max_lockout_has_physical_id() {
    let topology = RuntimeThermalChainTopology::from_metadata([(6, false), (7, true), (8, true)]);
    let samples = RawSamples::new(3);
    samples.publish(1, 51.0, NOW - 1); samples.publish(2, 76.0, NOW - 1);
    let got = observe(&topology, &samples, NOW, 45.0, 0.0, 2);
    got.emit("active_raw_max_lockout_has_physical_id");
    assert!(matches!(got.lockout_source, ThermalLockoutSource::BoardSensor { chain_id: 8 }));
}

#[test]
fn thermal_slot_05_inactive_raw_max_lockout_keeps_its_id() {
    let topology = RuntimeThermalChainTopology::from_metadata([(6, true), (7, false), (8, true)]);
    let samples = RawSamples::new(3);
    samples.publish(0, 50.0, NOW - 1); samples.publish(1, 80.0, NOW - 1); samples.publish(2, 54.0, NOW - 1);
    let got = observe(&topology, &samples, NOW, 45.0, 0.0, 1);
    got.emit("inactive_raw_max_lockout_keeps_its_id");
    assert!(matches!(got.lockout_source, ThermalLockoutSource::BoardSensor { chain_id: 7 }));
    assert_eq!(got.global_temps, vec![50.0, 80.0, 54.0]);
}

#[test]
fn thermal_slot_06_inactive_fresh_cannot_replace_missing_active() {
    let topology = RuntimeThermalChainTopology::from_metadata([(6, true), (7, false), (8, true)]);
    let samples = RawSamples::new(3);
    samples.publish(0, 50.0, NOW - 1); samples.publish(1, 54.0, NOW - 1);
    let got = observe(&topology, &samples, NOW, 45.0, 0.0, 0);
    got.emit("inactive_fresh_cannot_replace_missing_active");
    assert!(!got.first_boot_gate);
    let count = topology.fresh_board_temp_count(&samples.temperatures, &samples.seen_at, NOW);
    assert!(topology.first_boot_temperature_in_envelope(count, Some(45.0), true));
    assert!(topology.first_boot_temperature_in_envelope(count, None, false));
}

#[test]
fn xadc_fallback_is_only_evidence_after_a_measurement() {
    use dcentrald_api_types::thermal_model::{
        assemble_chain_published_temp, assemble_thermal_input, chain_temp_source,
    };

    let topology = RuntimeThermalChainTopology::from_metadata([(7, true)]);
    let no_board_sample = [None];
    for (measured_die_temp, expected_pcb, expected_source, expected_gate) in [
        (None, vec![], None, false),
        (
            Some(45.0),
            vec![45.0],
            Some(chain_temp_source::SOC_DIE_FALLBACK),
            true,
        ),
    ] {
        let primary_input = measured_die_temp.unwrap_or(45.0);
        assert_eq!(
            assemble_thermal_input(&no_board_sample, primary_input, false, false),
            vec![45.0],
        );
        let sensors = topology.supervisor_board_sensors(&no_board_sample, measured_die_temp);
        assert_eq!(sensors[0].pcb_temps_c, expected_pcb);
        assert_eq!(
            assemble_chain_published_temp(None, measured_die_temp.unwrap_or_default()),
            (expected_pcb.first().copied().unwrap_or_default(), expected_source),
        );
        assert_eq!(
            topology.first_boot_temperature_in_envelope(0, measured_die_temp, true),
            expected_gate,
        );
    }
    let sensors = topology.supervisor_board_sensors(&[Some(61.0)], None);
    assert_eq!(sensors[0].pcb_temps_c, vec![61.0]);
    assert_eq!(
        assemble_chain_published_temp(Some(61.0), 0.0),
        (61.0, Some(chain_temp_source::BOARD_SENSOR)),
    );
    assert!(topology.first_boot_temperature_in_envelope(1, None, true));
}

#[test]
fn xadc_watch_withdraws_failed_and_expired_board_proxies() {
    let observed_at = Instant::now();
    let interval = Duration::from_secs(5);
    let (sender, receiver) = tokio::sync::watch::channel(None);
    assert_eq!(fresh_xadc_proxy(&receiver, observed_at), None);

    sender.send_replace(XadcProxyMeasurement::new(45.0, observed_at, interval));
    let deadline = observed_at + interval + Duration::from_secs(1);
    assert_eq!(fresh_xadc_proxy(&receiver, deadline), Some(45.0));
    assert_eq!(fresh_xadc_proxy(&receiver, deadline + Duration::from_nanos(1)), None);

    sender.send_replace(None);
    assert_eq!(fresh_xadc_proxy(&receiver, observed_at), None);
    for temp in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -10.0, 0.0, 125.0] {
        assert!(XadcProxyMeasurement::new(temp, observed_at, interval).is_none());
    }
}

#[test]
fn xadc_and_nopic_runtime_join_defer_only_total_pcb_absence() {
    let topology = RuntimeThermalChainTopology::from_metadata([(6, true), (7, true), (8, false)]);
    for (raw_slot, temp_c, measured_xadc, expected_missing) in [
        (0, None, None, vec![]),
        (0, Some(50.0), None, vec![7]),
        (2, Some(50.0), None, vec![6, 7]),
        (0, None, Some(50.0), vec![]),
    ] {
        let samples = RawSamples::new(3);
        if let Some(temp) = temp_c {
            samples.publish(raw_slot, temp, NOW - 1);
        }
        // Each fixture starts with a distinct publication, including an inactive slot.
        let decoded = samples.decode(NOW);
        let mut supervisor = ThermalSupervisor::new(ThermalSupervisorConfig {
            min_fans: 1,
            ..ThermalSupervisorConfig::default()
        });
        let tick = ThermalTick {
            board_sensors: topology.supervisor_board_sensors(&decoded, measured_xadc),
            fan_tach_rpms: vec![2000],
            current_fan_pwm: 10,
            hydro_inlet_c: None,
            hydro_outlet_c: None,
            hydro_observed_at: None,
            hydro_owner_flow: None,
            tick_elapsed_secs: 1,
        };
        let actions = tick_runtime_thermal_supervisor(
            &mut supervisor, &tick, Duration::from_secs(1), decoded.iter().any(Option::is_some), measured_xadc,
        );
        let missing_chains: Vec<_> = actions.iter().filter_map(|action| match action {
            SupervisorAction::RequestBoardPowerOff {
                chain_id, reason: ThermalReason::SensorFailure, ..
            } => Some(*chain_id),
            _ => None,
        }).collect();
        assert_eq!(missing_chains, expected_missing);
    }
}

#[test]
fn thermal_slot_07_stale_active_never_borrows_inactive_hot_sample() {
    let now = dcentrald_autotuner::chip_stats::BOARD_TEMP_STALE_TIMEOUT_S as u32 + 100;
    let topology = RuntimeThermalChainTopology::from_metadata([(6, false), (7, true), (8, true)]);
    let samples = RawSamples::new(3);
    samples.publish(0, 80.0, now - 1); samples.publish(1, 74.0, 1); samples.publish(2, 55.0, now - 1);
    let got = observe(&topology, &samples, now, 45.0, 0.0, 0);
    got.emit("stale_active_never_borrows_inactive_hot_sample");
    assert_eq!(got.boards.iter().map(|b| (b.chain_id, b.pcb_temps_c[0])).collect::<Vec<_>>(), vec![(7, 45.0), (8, 55.0)]);
    assert!(got.panic_ids().is_empty()); assert!(!got.first_boot_gate);
    assert_eq!(got.global_temps, vec![80.0, 55.0]);
}

#[test]
fn thermal_slot_08_invalid_active_never_borrows_inactive_hot_sample() {
    let topology = RuntimeThermalChainTopology::from_metadata([(6, false), (7, true), (8, true)]);
    let samples = RawSamples::new(3);
    samples.publish(0, 80.0, NOW - 1); samples.publish(1, f32::NAN, NOW - 1); samples.publish(2, 55.0, NOW - 1);
    let got = observe(&topology, &samples, NOW, 45.0, 0.0, 0);
    got.emit("invalid_active_never_borrows_inactive_hot_sample");
    assert_eq!(got.boards.iter().map(|b| (b.chain_id, b.pcb_temps_c[0])).collect::<Vec<_>>(), vec![(7, 45.0), (8, 55.0)]);
    assert!(got.panic_ids().is_empty()); assert!(!got.first_boot_gate);
    assert_eq!(got.global_temps, vec![80.0, 55.0]);
}

#[test]
fn thermal_slot_09_all_mining_gapped_ids_unchanged() {
    let topology = RuntimeThermalChainTopology::from_metadata([(6, true), (42, true), (88, true)]);
    let samples = RawSamples::new(3);
    samples.publish(0, 51.0, NOW - 1); samples.publish(1, 81.0, NOW - 1); samples.publish(2, 52.0, NOW - 1);
    let got = observe(&topology, &samples, NOW, 45.0, 0.0, 1);
    got.emit("all_mining_gapped_ids_unchanged");
    assert_eq!(got.boards.iter().map(|b| (b.chain_id, b.pcb_temps_c[0])).collect::<Vec<_>>(), vec![(6, 51.0), (42, 81.0), (88, 52.0)]);
    assert_eq!(got.panic_ids(), vec![42]); assert!(got.first_boot_gate);
    assert!(matches!(got.lockout_source, ThermalLockoutSource::BoardSensor { chain_id: 42 }));
}

#[test]
fn thermal_slot_10_no_active_does_not_invent_sensors_or_cool_proof() {
    let topology = RuntimeThermalChainTopology::from_metadata([(6, false), (7, false)]);
    let samples = RawSamples::new(2); samples.publish(0, 80.0, NOW - 1);
    let got = observe(&topology, &samples, NOW, 45.0, 0.0, usize::MAX);
    got.emit("no_active_does_not_invent_sensors_or_cool_proof");
    assert!(got.boards.is_empty()); assert!(!got.first_boot_gate);
    assert_eq!(got.global_temps, vec![80.0]);
    assert!(!got.actions.iter().any(|a| matches!(a, SupervisorAction::RequestFansMin | SupervisorAction::RequestProfileStepUp)));
}

#[test]
fn thermal_slot_11_existing_emergency_and_throttle_hold_are_preserved() {
    let topology = RuntimeThermalChainTopology::from_metadata([(6, true), (42, true)]);
    let samples = RawSamples::new(2); samples.publish(0, 51.0, NOW - 1); samples.publish(1, 52.0, NOW - 1);
    let got = observe(&topology, &samples, NOW, 45.0, 0.0, usize::MAX);
    got.emit("existing_emergency_and_throttle_hold_are_preserved");
    assert!(matches!(reconcile_with_supervisor(ThermalAction::EmergencyShutdown, &got.actions, 30), ThermalAction::EmergencyShutdown));
    assert!(matches!(reconcile_with_supervisor(ThermalAction::ThrottleAndFan { pwm: 30, freq_reduction_pct: 12 }, &got.actions, 30), ThermalAction::ThrottleAndFan { pwm: 30, freq_reduction_pct: 12 }));
}

#[test]
fn thermal_slot_12_real_pic_address_router_uses_same_raw_publisher() {
    let topology = RuntimeThermalChainTopology::from_metadata([(6, false), (7, true), (8, true)]);
    let samples = RawSamples::new(3);
    let router = dcentrald_common::dspic_heartbeat::build_pic_temp_chain_map([Some(0x20), Some(0x21), Some(0x22)]);
    let raw_slot = *router.get(&0x22).expect("authored PIC endpoint is in the real router");
    assert_eq!(raw_slot, 2);
    samples.publish(*router.get(&0x21).unwrap(), 51.0, NOW - 1);
    samples.publish(raw_slot, 74.0, NOW - 1);
    let got = observe(&topology, &samples, NOW, 45.0, 0.0, raw_slot);
    got.emit("real_pic_address_router_uses_same_raw_publisher");
    assert_eq!(got.panic_ids(), vec![8]);
    assert!(matches!(got.lockout_source, ThermalLockoutSource::BoardSensor { chain_id: 8 }));
}


/// T1 (competitor-diff 2026-11-01): the production serial-path supervisor
/// tick is assembled by `RuntimeThermalChainTopology::supervisor_board_sensors`
/// and always carries `chip_temps_c: []` (no platform feeds measured per-chip
/// die temps today), so the 93/100 °C chip tiers are data-starved by default.
/// The supervisor's board→chip estimate input (`chip_temp_offset_estimate_c`)
/// is the gated only-tightens stand-in. This drives the REAL production tick
/// constructor shape end-to-end: default config stays chip-tier-silent; the
/// estimate-enabled config arms the chip tier from the same board samples —
/// without ever fabricating a `chip_temps_c` vector (T2 honesty).
#[test]
fn thermal_t1_chip_estimate_flows_through_production_tick_constructor() {
    let topology = RuntimeThermalChainTopology::from_metadata([(6, true), (7, true)]);
    let samples = RawSamples::new(2);
    // Chain 6 reads 55 °C; chain 7 reads 64 °C — both below board_hot 65 and
    // board_panic 70, the exact band where only a chip-tier verdict exists.
    samples.publish(0, 55.0, NOW - 1);
    samples.publish(1, 64.0, NOW - 1);
    let decoded = samples.decode(NOW);
    let boards = topology.supervisor_board_sensors(&decoded, Some(45.0));
    assert!(
        boards.iter().all(|b| b.chip_temps_c.is_empty()),
        "the production constructor publishes NO measured per-chip temps (T1/T2 honesty)"
    );

    let tick_from_boards = |b: Vec<BoardSensors>| ThermalTick {
        board_sensors: b,
        fan_tach_rpms: vec![2000],
        current_fan_pwm: 10,
        hydro_inlet_c: None,
        hydro_outlet_c: None,
        hydro_observed_at: None,
        hydro_owner_flow: None,
        tick_elapsed_secs: 1,
    };

    // Default config: no chip-tier action exists on the production shape.
    let mut default_sup = ThermalSupervisor::new(ThermalSupervisorConfig {
        min_fans: 1,
        atm_startup_grace_secs: 0,
        atm_post_ramp_grace_secs: 0,
        ..ThermalSupervisorConfig::default()
    });
    let default_actions = default_sup.tick(&tick_from_boards(boards.clone()));
    assert!(
        default_actions.iter().all(|a| !matches!(
            a,
            SupervisorAction::RequestFansMax { reason: ThermalReason::ChipHot }
                | SupervisorAction::RequestProfileStepDown { reason: ThermalReason::ChipHot }
                | SupervisorAction::RequestBoardPowerOff { reason: ThermalReason::ChipPanic, .. }
        )),
        "default (estimate off): board-only ticks cannot arm the chip tiers: {default_actions:?}"
    );

    // Estimate enabled (board 64 + 30 = 94 °C ≥ chip_hot 93): the SAME
    // production tick shape now arms the ChipHot rung.
    let mut estimate_sup = ThermalSupervisor::new(ThermalSupervisorConfig {
        min_fans: 1,
        chip_temp_offset_estimate_c: 30.0,
        atm_startup_grace_secs: 0,
        atm_post_ramp_grace_secs: 0,
        ..ThermalSupervisorConfig::default()
    });
    let estimate_actions = estimate_sup.tick(&tick_from_boards(boards));
    assert!(
        estimate_actions.iter().any(|a| matches!(
            a,
            SupervisorAction::RequestFansMax { reason: ThermalReason::ChipHot }
        )),
        "estimate-enabled production tick must arm ChipHot fans-max: {estimate_actions:?}"
    );
    assert!(
        estimate_actions.iter().any(|a| matches!(
            a,
            SupervisorAction::RequestProfileStepDown { reason: ThermalReason::ChipHot }
        )),
        "estimate-enabled production tick must carry the ChipHot step-down advisory: {estimate_actions:?}"
    );
}


/// Deterministic actual publisher/consumer interleavings, never sensor hardware.
mod thermal_pair_order {
    use super::RawSamples;
    use super::super::read_fresh_runtime_board_temperature;
    use crate::work_dispatcher::publish_board_temperature_sample;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    // A real publisher thread runs after whichever consumer atomic read is first.
    // The same consumed production reader chooses the read order; no old-reader
    // shim or separately decoded temperature is substituted in this fixture.
    fn publish_between_actual_reads(
        old_seen: u32, next_temp: f32, next_seen: u32, now: u32,
    ) -> Option<(u32, f32)> {
        let samples = RawSamples::new(1);
        samples.publish(0, 51.0, old_seen);
        let temps = samples.temperatures.clone();
        let seen = samples.seen_at.clone();
        let (start_tx, start_rx) = mpsc::sync_channel(0);
        let (done_tx, done_rx) = mpsc::sync_channel(0);
        let publisher = std::thread::spawn(move || {
            start_rx.recv_timeout(Duration::from_secs(3))
                .expect("consumer must reach its first actual atomic read");
            publish_board_temperature_sample(&temps, &seen, 0, next_temp, next_seen);
            done_tx.send(()).expect("reader retains the completion endpoint");
        });
        let reads = AtomicUsize::new(0);
        let after_read = || {
            if reads.fetch_add(1, Ordering::SeqCst) == 0 {
                start_tx.send(()).expect("real publisher remains available");
                done_rx.recv_timeout(Duration::from_secs(3))
                    .expect("publisher must complete before the second atomic read");
            }
        };
        let got = read_fresh_runtime_board_temperature(
            || { let value = samples.seen_at[0].load(Ordering::Acquire); after_read(); value },
            || { let value = samples.temperatures[0].load(Ordering::Acquire); after_read(); value },
            now,
        );
        publisher.join().expect("real publisher thread must retire");
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        assert_eq!(samples.seen_at[0].load(Ordering::Acquire), next_seen.max(1));
        assert_eq!(samples.temperatures[0].load(Ordering::Acquire), next_temp.to_bits());
        got
    }

    #[test]
    fn thermal_pair_01_old_stale_cool_value_cannot_borrow_new_timestamp() {
        assert!(publish_between_actual_reads(1, 95.0, 100, 100).is_none());
    }

    #[test]
    fn thermal_pair_02_interleaved_hot_sample_reaches_real_power_cut_policy() {
        let (_, temp) = publish_between_actual_reads(95, 95.0, 100, 100)
            .expect("older timestamp remains conservatively within the freshness window");
        let profile = dcentrald_thermal::profiles::ThermalProfile {
            target_temp_c: 60, hot_temp_c: 70, dangerous_temp_c: 80,
            fan_min_pwm: 10, fan_max_pwm: 30, ramp_delay_s: 300, hysteresis_c: 3,
        };
        let mut controller = dcentrald_thermal::controller::ThermalController::new(profile);
        let action = controller.tick(&[temp], 2000);
        assert!(action.clone().requires_power_cut(), "real controller must see the published heat: {action:?}");
        assert_eq!(temp, 95.0);
    }

    #[test]
    fn thermal_pair_03_interleaved_nonfinite_sample_does_not_reuse_old_cool_value() {
        for invalid in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert!(publish_between_actual_reads(95, invalid, 100, 100).is_none());
        }
    }

    #[test]
    fn thermal_pair_04_completed_real_publication_keeps_exact_value_and_timestamp() {
        let samples = RawSamples::new(1);
        samples.publish(0, 95.0, 99);
        let got = read_fresh_runtime_board_temperature(
            || samples.seen_at[0].load(Ordering::Acquire),
            || samples.temperatures[0].load(Ordering::Acquire), 100,
        );
        assert_eq!(got, Some((95.0f32.to_bits(), 95.0)));
        assert_eq!(samples.seen_at[0].load(Ordering::Acquire), 99);
        assert_eq!(samples.temperatures[0].load(Ordering::Acquire), 95.0f32.to_bits());
    }

    #[test]
    fn thermal_pair_05_original_freshness_boundary_and_range_remain_exact() {
        let samples = RawSamples::new(1);
        let age = dcentrald_autotuner::chip_stats::BOARD_TEMP_STALE_TIMEOUT_S as u32;
        samples.publish(0, 51.0, 100 - age);
        let read = || read_fresh_runtime_board_temperature(
            || samples.seen_at[0].load(Ordering::Acquire),
            || samples.temperatures[0].load(Ordering::Acquire), 100,
        );
        assert_eq!(read(), Some((51.0f32.to_bits(), 51.0)));
        samples.publish(0, 51.0, 99 - age);
        assert!(read().is_none());
        for invalid in [0.0, -1.0, 150.0, f32::NAN, f32::INFINITY] {
            samples.publish(0, invalid, 100);
            assert!(read().is_none());
        }
    }

    #[test]
    fn thermal_pair_06_zero_reset_representation_does_not_create_fresh_evidence() {
        let samples = RawSamples::new(1);
        let read = || read_fresh_runtime_board_temperature(
            || samples.seen_at[0].load(Ordering::Acquire),
            || samples.temperatures[0].load(Ordering::Acquire), 100,
        );
        assert!(read().is_none());
        samples.publish(0, 51.0, 100);
        // Authored representation of the existing sleep-reset stores. This is
        // not a claim that the hardware lifecycle reset path executed here.
        samples.temperatures[0].store(0, Ordering::Release);
        samples.seen_at[0].store(0, Ordering::Release);
        assert!(read().is_none());
        assert_eq!(samples.seen_at[0].load(Ordering::Acquire), 0);
    }
}
