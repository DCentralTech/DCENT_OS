use super::*;
use dcentrald_common::hydro_cooling_feedback::{FreshnessBound, LIQUID_BOARD_ROWS};

fn temp(tick: u64, temp_c: i16) -> WaterTempSample { WaterTempSample { tick, temp_c } }

fn healthy(target: &str, tick: u64) -> LiquidSnapshot {
    let row = liquid_board_row(target).unwrap();
    let s19 = row.family == LiquidFamily::S19Hydro;
    LiquidSnapshot {
        inlet: Some(temp(tick, 30)), outlet: Some(temp(tick, 32)),
        pump: Some(LoopStatus { tick, ready: true }),
        interlock: Some(LoopStatus { tick, ready: true }),
        flow: Some(FlowSample { tick, observation: FlowObservation::Flowing }),
        chains: [0, 2].into_iter().map(|chain| ChainCooling {
            chain, chip_max: Some(temp(tick, 40)),
            board_c: vec![temp(tick, 40); row.board_sensor_count(row.board_names.first().copied()).unwrap().max(1)],
            pic_c: vec![temp(tick, 30); if s19 { 2 } else { 0 }],
        }).collect(),
        s9_average: (row.family == LiquidFamily::S9Hydro).then_some(temp(tick, 40)),
    }
}

fn monitor(target: &str) -> LiquidCooling {
    let identity = liquid_board_row(target).unwrap().board_names.first().copied();
    LiquidCooling::new(target, identity, &[0, 2], WaterPermitBounds::conservative_default()).unwrap()
}

fn sim(target: &str) {
    let mut m = monitor(target);
    assert!(!m.mining().permits_work(0), "mining cannot begin without telemetry");
    for now in 0..5 {
        assert_eq!(m.observe(now, &healthy(target, now)), LiquidAction::Hold);
        assert!(m.mining().permits_work(now));
    }
    let mut fault = healthy(target, 5);
    fault.pump.as_mut().unwrap().ready = false;
    assert_eq!(m.observe(5, &fault), LiquidAction::CutHashPower(CutoffCause::FlowLost));
    // Simulate Start, work restart, reconnect and profile changes: repeated
    // checks and restored samples cannot replace the owner's original gate.
    for now in 6..20 {
        assert!(!m.mining().permits_work(now));
        assert_eq!(m.observe(now, &healthy(target, now)), LiquidAction::CutHashPower(CutoffCause::FlowLost));
    }
}

#[test] fn sim_s9_hydro() { sim("am1-s9-hydro"); }
#[test] fn sim_s19_hydro() { sim("am2-s19-hydro"); }
#[test] fn sim_s19_pro_hydro() { sim("am2-s19pro-hydro"); }
#[test] fn sim_s19_pro_plus_hydro() { sim("am2-s19pro-plus-hydro"); }
#[test] fn sim_s19_xp_hydro() { sim("am3-s19xp-hydro"); }
#[test] fn sim_s21_hydro() { sim("am3-s21-hydro"); }
#[test] fn sim_s21_plus_hydro() { sim("am3-s21plus-hydro"); }
#[test] fn sim_s21_xp_hydro() { sim("am3-s21xp-hydro"); }
#[test] fn sim_s21e_hydro() { sim("am3-s21e-hydro"); }
#[test] fn sim_s21_immersion() { sim("am3-s21-imm"); }
#[test] fn sim_s21_xp_immersion() { sim("am3-s21xp-imm"); }

#[test]
fn every_fault_is_latched_for_every_family_even_before_start() {
    for row in LIQUID_BOARD_ROWS {
        // One independent monitor per fault: ensure first-cause behavior
        // does not mask an unimplemented branch later in the matrix.
        for case in 0..22 {
            let mut m = monitor(row.board_target);
            let mut bad = healthy(row.board_target, 1);
            match case {
                0 => bad.inlet = None,
                1 => bad.outlet = None,
                2 => bad.inlet = Some(temp(2, 30)),
                3 => bad.pump = None,
                4 => bad.pump.as_mut().unwrap().ready = false,
                5 => bad.interlock = None,
                6 => bad.interlock.as_mut().unwrap().ready = false,
                7 => bad.flow.as_mut().unwrap().observation = FlowObservation::NotFlowing,
                8 => bad.flow.as_mut().unwrap().observation = FlowObservation::Reverse,
                9 => bad.inlet = Some(temp(1, 4)),
                10 => bad.outlet = Some(temp(1, 61)),
                11 => bad.chains.clear(),
                12 => bad.chains[1].chain = 0,
                13 => bad.chains[0].chip_max = None,
                14 => bad.chains[0].chip_max = Some(temp(1, row.chip_cutoff_c())),
                15 => bad.chains[0].board_c[0] = temp(1, 80),
                16 => bad.chains[0].board_c[0] = temp(2, 40),
                17 => bad.interlock.as_mut().unwrap().tick = 2,
                18 => bad.flow.as_mut().unwrap().tick = 2,
                19 => bad.outlet = Some(temp(1, 51)), // delta 21
                20 => bad.chains[0].chip_max = Some(temp(1, i16::MIN)),
                21 => bad.chains[0].board_c[0] = temp(1, 4),
                _ => unreachable!(),
            }
            assert!(matches!(m.observe(1, &bad), LiquidAction::CutHashPower(_)), "{} case {case}", row.board_target);
            assert!(!m.mining().permits_work(1));
            assert!(matches!(m.observe(2, &healthy(row.board_target, 2)), LiquidAction::CutHashPower(_)));
            assert!(!m.mining().permits_work(2));
        }
    }
}

#[test]
fn s19_requires_all_six_nct218_and_both_lm75a_on_every_chain() {
    for chain in 0..2 {
        for slot in 0..8 {
            let mut m = monitor("am2-s19-hydro");
            let mut s = healthy("am2-s19-hydro", 0);
            if slot < 6 { s.chains[chain].board_c.remove(slot); }
            else { s.chains[chain].pic_c.remove(slot - 6); }
            assert_eq!(m.observe(0, &s), LiquidAction::CutHashPower(CutoffCause::MonitorLost));
        }
        for pic in 0..2 {
            let mut m = monitor("am2-s19-hydro");
            let mut s = healthy("am2-s19-hydro", 0);
            s.chains[chain].pic_c[pic].temp_c = 4;
            assert_eq!(m.observe(0, &s), LiquidAction::CutHashPower(CutoffCause::WaterTempOutOfRange));
        }
    }
}

#[test]
fn later_families_cannot_drop_board_sensor_channels() {
    for (target, minimum) in [
        ("am2-s19pro-hydro", 4), ("am2-s19pro-plus-hydro", 4),
        ("am3-s19xp-hydro", 4), ("am3-s21-hydro", 2),
        ("am3-s21plus-hydro", 4), ("am3-s21xp-hydro", 4),
        ("am3-s21e-hydro", 7), ("am3-s21-imm", 4), ("am3-s21xp-imm", 4),
    ] {
        let mut m = monitor(target);
        let mut s = healthy(target, 0);
        assert_eq!(s.chains[0].board_c.len(), minimum);
        s.chains[0].board_c.pop();
        assert_eq!(m.observe(0, &s), LiquidAction::CutHashPower(CutoffCause::MonitorLost));
        assert!(!m.mining().permits_work(0));
    }
}

#[test]
fn s21_plus_sensor_count_is_selected_by_exact_decoded_sku() {
    for (name, count) in [("H6HB70701", 4), ("H6HB70702", 7), ("H6HB70704", 7)] {
        let mut m = LiquidCooling::new("am3-s21plus-hydro", Some(name), &[0, 2], WaterPermitBounds::conservative_default()).unwrap();
        let mut s = healthy("am3-s21plus-hydro", 0);
        for c in &mut s.chains { c.board_c = vec![temp(0, 40); count]; }
        assert_eq!(m.observe(0, &s), LiquidAction::Hold);
        s.chains[0].board_c.pop();
        assert_eq!(m.observe(1, &s), LiquidAction::CutHashPower(CutoffCause::MonitorLost));
    }
    for name in [None, Some("BHB68603"), Some("H6HB70703"), Some("H6HB70701-extra")] {
        assert!(matches!(LiquidCooling::new("am3-s21plus-hydro", name, &[0], WaterPermitBounds::conservative_default()), Err(LiquidConfigError::MissingOrMismatchedBoardIdentity)));
    }
}

#[test]
fn s19_flow_watch_trips_at_100_continuous_seconds_and_stays_latched() {
    // Covers the contradictory triage prose: >55 C is unhealthy even with
    // a LARGE delta; <=55 C with delta>2 is also unhealthy above 38 C.
    for (a, b) in [(56, 55), (56, 50), (50, 47), (38, 33)] {
        for reverse in [false, true] {
            let mut m = monitor("am2-s19-hydro");
            for now in (0..=100).step_by(5) {
                let mut s = healthy("am2-s19-hydro", now);
                s.flow = None; // stock has no dedicated flow switch
                s.inlet = Some(temp(now, if reverse { b } else { a }));
                s.outlet = Some(temp(now, if reverse { a } else { b }));
                let expected = if now < 100 { LiquidAction::Hold } else { LiquidAction::CutHashPower(CutoffCause::FlowLost) };
                assert_eq!(m.observe(now, &s), expected, "{a}/{b}, t={now}");
            }
            assert_eq!(m.observe(101, &healthy("am2-s19-hydro", 101)), LiquidAction::CutHashPower(CutoffCause::FlowLost));
        }
    }
}

#[test]
fn s19_cold_escape_and_healthy_tick_reset_continuous_flow_timer() {
    let mut m = monitor("am2-s19-hydro");
    for now in (0..=200).step_by(5) {
        let mut s = healthy("am2-s19-hydro", now);
        let (a, b) = if now % 95 == 0 { (38, 34) } else { (56, 55) };
        s.inlet = Some(temp(now, a)); s.outlet = Some(temp(now, b));
        assert_eq!(m.observe(now, &s), LiquidAction::Hold);
    }
}

#[test]
fn telemetry_cannot_be_kept_alive_by_restamping_only_the_poll() {
    for row in LIQUID_BOARD_ROWS {
        let mut m = monitor(row.board_target);
        assert_eq!(m.observe(10, &healthy(row.board_target, 0)), LiquidAction::Hold);
        assert!(m.mining().permits_work(10));
        assert!(!m.mining().permits_work(11));
        assert_eq!(m.observe(11, &healthy(row.board_target, 11)), LiquidAction::CutHashPower(CutoffCause::MonitorLost));
        let mut m = monitor(row.board_target);
        assert_eq!(m.observe(11, &healthy(row.board_target, 0)), LiquidAction::CutHashPower(CutoffCause::MonitorLost));
    }
}

#[test]
fn clock_rollback_and_monitor_reconnect_cannot_rearm() {
    for mining_read in [true, false] {
        let mut m = monitor("am3-s21xp-imm");
        m.observe(100, &healthy("am3-s21xp-imm", 100));
        if mining_read { assert!(!m.mining().permits_work(99)); }
        else { assert_eq!(m.observe(99, &healthy("am3-s21xp-imm", 99)), LiquidAction::CutHashPower(CutoffCause::MonitorLost)); }
        assert_eq!(m.observe(101, &healthy("am3-s21xp-imm", 101)), LiquidAction::CutHashPower(CutoffCause::MonitorLost));
    }
    let mut m = monitor("am3-s21xp-imm");
    m.observe(0, &healthy("am3-s21xp-imm", 0));
    assert_eq!(m.observe(11, &healthy("am3-s21xp-imm", 11)), LiquidAction::CutHashPower(CutoffCause::MonitorLost));
}

#[test]
fn external_interrupt_is_latched_before_next_poll() {
    let mut m = monitor("am3-s21-hydro");
    m.observe(0, &healthy("am3-s21-hydro", 0));
    let mining = m.mining();
    m.external_trip(1);
    assert!(!mining.permits_work(1));
    m.external_trip(2);
    assert_eq!(m.observe(2, &healthy("am3-s21-hydro", 2)), LiquidAction::CutHashPower(CutoffCause::ExternalTrip));
}

#[test]
fn s9_curve_and_home_cap_do_not_copy_stock_fault_fan_blast() {
    for (t, pwm) in [(0,100), (1,25), (35,25), (43,25), (44,38), (50,50), (74,98), (75,100), (i16::MAX,100), (i16::MIN,25)] {
        assert_eq!(s9_stock_pwm(t), pwm);
    }
    for t in i16::MIN..=i16::MAX { assert!((25..=30).contains(&s9_home_radiator_pwm(t))); }
    for avg in [i16::MIN, 0, 4, 44, 74, 75] {
        let mut m = monitor("am1-s9-hydro");
        let mut s = healthy("am1-s9-hydro", 0);
        s.s9_average = Some(temp(0, avg));
        assert_eq!(m.observe(0, &s), LiquidAction::CutHashPower(CutoffCause::WaterTempOutOfRange));
    }
    for chip in [0, 79, 89] {
        let mut m = monitor("am1-s9-hydro");
        let mut s = healthy("am1-s9-hydro", 0);
        s.chains[0].chip_max = Some(temp(0, chip));
        assert!(matches!(m.observe(0, &s), LiquidAction::CutHashPower(_)));
    }
}

#[test]
fn missing_flow_and_s9_average_fail_closed() {
    for row in LIQUID_BOARD_ROWS {
        if row.family == LiquidFamily::S19Hydro { continue; }
        let mut m = monitor(row.board_target);
        let mut s = healthy(row.board_target, 0);
        s.flow = None;
        assert_eq!(m.observe(0, &s), LiquidAction::CutHashPower(CutoffCause::MonitorLost));
    }
    let mut m = monitor("am1-s9-hydro");
    let mut s = healthy("am1-s9-hydro", 0);
    s.s9_average = None;
    assert_eq!(m.observe(0, &s), LiquidAction::CutHashPower(CutoffCause::MonitorLost));
}

#[test]
fn bounds_are_non_overridable_and_population_is_not_optional() {
    let loose = WaterPermitBounds { min_water_c: -100, max_water_c: 200,
        max_inlet_outlet_delta_c: i16::MAX, freshness: FreshnessBound { max_age_ticks: u64::MAX } };
    let mut m = LiquidCooling::new("am3-s21-hydro", Some("HHB68601"), &[0, 2], loose).unwrap();
    let mut s = healthy("am3-s21-hydro", 0);
    s.inlet = Some(temp(0, 4));
    assert!(matches!(m.observe(0, &s), LiquidAction::CutHashPower(_)));
    for population in [&[][..], &[1, 1][..]] {
        assert!(matches!(LiquidCooling::new("am3-s21-hydro", Some("HHB68601"), population, loose), Err(LiquidConfigError::EmptyOrDuplicateChainPopulation)));
    }
    for target in ["am3-s21", "am1-s9", "am3-s21-hydro-typo", ""] {
        assert!(matches!(LiquidCooling::new(target, None, &[0], loose), Err(LiquidConfigError::UnknownBoardTarget)));
    }
}

#[test]
fn s19_cached_mining_view_cannot_outlive_the_actual_flow_fuse() {
    for has_flow_contact in [false, true] {
        for cutoff_check in [100, 101, 105] {
            let mut m = monitor("am2-s19-hydro");
            for now in (0..=95).step_by(5) {
                let mut s = healthy("am2-s19-hydro", now);
                s.inlet = Some(temp(now, 56));
                s.outlet = Some(temp(now, 55));
                if !has_flow_contact { s.flow = None; }
                assert_eq!(m.observe(now, &s), LiquidAction::Hold);
            }
            // No later acquisition or supervisor observation: dispatch must
            // enforce the monitor-owned deadline from the retained sample.
            let mining = m.mining();
            assert!(mining.permits_work(99));
            assert!(!mining.permits_work(cutoff_check));
            assert_eq!(m.state(), CutoffState::Latched { cause: CutoffCause::FlowLost });
            assert_eq!(m.observe(cutoff_check, &healthy("am2-s19-hydro", cutoff_check)),
                LiquidAction::CutHashPower(CutoffCause::FlowLost));
        }
    }
}

#[test]
fn operator_reset_discards_cached_work_permission_for_every_liquid_family() {
    use dcentrald_common::hydro_cooling_feedback::operator_reset_token_for_operator_surface;
    for row in LIQUID_BOARD_ROWS {
        for reset_at in [0, 1, 10] {
            let mut m = monitor(row.board_target);
            assert_eq!(m.observe(0, &healthy(row.board_target, 0)), LiquidAction::Hold);
            assert!(m.mining().permits_work(0));
            m.external_trip(reset_at);
            m.operator_reset(operator_reset_token_for_operator_surface(), reset_at);
            assert_eq!(m.state(), CutoffState::Armed);
            assert!(!m.mining().permits_work(reset_at), "{} at {reset_at}", row.board_target);
            // Asking for work before telemetry is absent permission, not a
            // new fault; the fresh evaluation may establish a new lease.
            assert_eq!(m.state(), CutoffState::Armed);
            assert_eq!(m.observe(reset_at, &healthy(row.board_target, reset_at)), LiquidAction::Hold);
            assert!(m.mining().permits_work(reset_at));
        }
    }
}
