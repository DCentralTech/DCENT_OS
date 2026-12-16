//! WP-41 thermal-owner fault-campaign regression tests (`sim-hal` test-only).
//!
//! Exercises the production thermal scheduling, visibility deadline, controller,
//! and terminal cut-hash-before-noise orchestration across all four required PID
//! periods (`0.5`, `1.5`, `5.0`, and `60.0` s) with controlled virtual time and
//! observable `SimPlatform` adapters.

use super::{
    current_unix_s, orchestrate_terminal_thermal_generation, start_terminal_thermal_persistence,
    thermal_pid_interval_secs, TerminalThermalGenerationContext, TerminalThermalLockout,
    ThermalLockoutSource, ThermalVisibility, MAX_THERMAL_SENSING_INTERVAL,
    THERMAL_VISIBILITY_GRACE,
};
use dcentrald_api_types::thermal_model::assemble_thermal_input;
use dcentrald_common::WorkDispatchAdmissionPublication;
use dcentrald_hal::platform::sim::{SimModel, SimPlatform};
use dcentrald_hal::platform::Platform;
use dcentrald_thermal::controller::{ControllerEmergencyCause, ThermalAction, ThermalController};
use dcentrald_thermal::profiles::ThermalProfile;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn thermal_owner_cuts_on_blindness_at_every_pid_cadence() {
    // 1. Verify the production thermal loop itself polls on the bounded
    //    sensing cadence (<= 5 s) rather than sleeping for the full 60 s PID
    //    period. Overlaid onto release base (which slept on `thermal_pid_interval_s`),
    //    this fails red on base.
    let daemon_src = include_str!("daemon.rs");
    let prod_src = daemon_src
        .split("#[cfg(test)]\nmod sw02_perf004_wiring_tests")
        .next()
        .expect("daemon production source slice");
    let poll_pos = prod_src
        .find("let thermal_poll_interval = thermal_pid_period.min(MAX_THERMAL_SENSING_INTERVAL);")
        .expect("production loop must bound sensing poll to MAX_THERMAL_SENSING_INTERVAL");
    let wake_pos = prod_src
        .find("sleep_until(next_safety_read.min(next_pid_update).into())")
        .expect("production loop must wake at earliest of next_safety_read and next_pid_update");
    let fallback_pos = prod_src
        .find("controller.tick_with_unmeasured_fallback(&temps, fan_rpm, pid_due)")
        .expect("production loop must pass pid_due through unmeasured fallback path");
    assert!(
        poll_pos < wake_pos && wake_pos < fallback_pos,
        "bounded sensing poll must schedule wakes before thermal controller evaluation"
    );

    const HOME_CAP_PWM: u8 = 30;
    let platform = SimPlatform::new(SimModel::S9);
    let fan = platform.open_fan().expect("sim fan adapter");

    // 2. Drive the thermal owner across all four WP-41 PID periods.
    for raw_period in [0.5_f32, 1.5, 5.0, 60.0] {
        let clamped_s = thermal_pid_interval_secs(raw_period);
        let pid_period = Duration::from_secs_f32(clamped_s);
        let sensing_interval = pid_period.min(MAX_THERMAL_SENSING_INTERVAL);
        assert!(
            sensing_interval <= MAX_THERMAL_SENSING_INTERVAL,
            "sensing interval {sensing_interval:?} exceeded 5 s bound for PID period {raw_period} s"
        );

        let profile = ThermalProfile::home_quiet();
        assert!(profile.fan_max_pwm <= HOME_CAP_PWM);
        let mut controller = ThermalController::new(profile.clone());
        controller.set_tach_available(true);
        let mut visibility = ThermalVisibility::default();

        let origin = Instant::now();
        let mut now = origin;
        let mut next_pid = origin;

        // (a) Healthy baseline samples: board temps present -> no emergency, PWM <= 30.
        for _ in 0..3 {
            let pid_due = now >= next_pid;
            if pid_due {
                next_pid = now + pid_period;
            }
            let temps = assemble_thermal_input(&[Some(54.0), Some(53.0)], 45.0, false, false);
            let action = controller.tick_with_pid_update(&temps, 2400, pid_due);
            assert!(
                !visibility.blind_limit_reached(now, true, true, true, false),
                "healthy baseline must not trip visibility blindness (period={raw_period}s)"
            );
            match action {
                ThermalAction::SetFanPwm(pwm) => {
                    assert!(pwm <= HOME_CAP_PWM, "healthy PWM {pwm} exceeded home cap");
                    fan.set_speed(pwm);
                    assert!(fan.get_speed_pwm() <= HOME_CAP_PWM);
                }
                other => panic!("unexpected healthy baseline action {other:?} (period={raw_period}s)"),
            }
            now += sensing_interval;
        }

        // (b) Valid finite die-temp fallback with empty board sensors -> stays safe, no cut.
        {
            let pid_due = now >= next_pid;
            if pid_due {
                next_pid = now + pid_period;
            }
            let temps = assemble_thermal_input(&[None, None], 48.0, false, false);
            let action = controller.tick_with_pid_update(&temps, 2400, pid_due);
            assert!(
                !visibility.blind_limit_reached(now, true, true, false, false),
                "finite XADC die fallback must clear total blindness (period={raw_period}s)"
            );
            assert!(
                !matches!(action, ThermalAction::EmergencyShutdown),
                "finite die fallback must not false-trip emergency (period={raw_period}s)"
            );
            now += sensing_interval;
        }

        // (c) Transient total loss (< 10 s) followed by recovery -> clears deadline, no cut.
        assert!(
            !visibility.blind_limit_reached(now, true, false, false, false),
            "first blind observation must not cut immediately (period={raw_period}s)"
        );
        now += sensing_interval;
        assert!(
            !visibility.blind_limit_reached(now, true, true, true, false),
            "recovered sensor reading must clear transient blindness (period={raw_period}s)"
        );
        now += sensing_interval;

        // (d) Sustained total blindness: remove all usable sources and measure
        //     from the first observed total loss.
        let first_observed_loss = now;
        let mut cut_at: Option<Instant> = None;
        let mut cut_action: Option<ThermalAction> = None;

        for _ in 0..64 {
            let pid_due = now >= next_pid;
            if pid_due {
                next_pid = now + pid_period;
            }
            let fallback_temps = assemble_thermal_input(&[None, None], 45.0, false, false);
            let ctrl_action = controller.tick_with_unmeasured_fallback(&fallback_temps, 2400, pid_due);
            let blind_expired = visibility.blind_limit_reached(now, true, false, false, false);
            let effective_action = if blind_expired
                && !matches!(ctrl_action, ThermalAction::EmergencyShutdown | ThermalAction::FanFailure)
            {
                ThermalAction::EmergencyShutdown
            } else {
                ctrl_action
            };
            if matches!(effective_action, ThermalAction::EmergencyShutdown) {
                cut_at = Some(now);
                cut_action = Some(effective_action);
                break;
            }
            now += sensing_interval;
        }

        let cut_instant = cut_at.expect("total blindness must cut within sensing window");
        let elapsed_since_loss = cut_instant.saturating_duration_since(first_observed_loss);
        // Must cut on the first sensing tick at/after 10 s (or 5 consecutive blind ticks
        // when cadence <= 2 s), and strictly before 15 s (10 s grace + 5 s max sensing).
        assert!(
            elapsed_since_loss < THERMAL_VISIBILITY_GRACE + MAX_THERMAL_SENSING_INTERVAL,
            "period={raw_period}s: cut latency {elapsed_since_loss:?} missed <15s bound"
        );
        if sensing_interval >= Duration::from_secs(2) {
            assert!(
                elapsed_since_loss >= THERMAL_VISIBILITY_GRACE,
                "period={raw_period}s: cut latency {elapsed_since_loss:?} fired before 10s grace"
            );
        }

        // (e) Run the production terminal orchestration and verify strict
        //     deauthorization -> power cut -> fan raise ordering + home PWM <= 30.
        let latch = AtomicBool::new(false);
        let admission = WorkDispatchAdmissionPublication::new();
        admission.publish_admitted();
        let lifecycle_shutdown = CancellationToken::new();
        let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let requested_pwm = Arc::new(Mutex::new(None::<u8>));

        let ev_before = Arc::clone(&events);
        let ev_cut = Arc::clone(&events);
        let ev_fan = Arc::clone(&events);
        let req_fan = Arc::clone(&requested_pwm);
        let lockout_path = std::env::temp_dir().join(format!(
            "dcent-wp41-lockout-{}-{}.json",
            std::process::id(),
            (raw_period * 10.0) as u32
        ));
        let lockout_path_cleanup = lockout_path.clone();

        let result = orchestrate_terminal_thermal_generation(
            cut_action.expect("cut action"),
            TerminalThermalGenerationContext {
                latch: &latch,
                admission: &admission,
                feed_stop: None,
                lifecycle_shutdown: &lifecycle_shutdown,
                home_pwm: HOME_CAP_PWM,
                profile_max_pwm: profile.fan_max_pwm,
            },
            || {
                assert!(
                    !admission.is_admitted(),
                    "work dispatch must already be revoked before cut"
                );
                assert!(latch.load(Ordering::Acquire), "emergency latch must be set");
                ev_before.lock().expect("lock").push("dispatch_revoked");
            },
            async move {
                ev_cut.lock().expect("lock").push("power_cut");
            },
            |pwm| {
                assert!(
                    pwm <= HOME_CAP_PWM,
                    "requested emergency fan PWM {pwm} exceeded home cap {HOME_CAP_PWM}"
                );
                *req_fan.lock().expect("lock") = Some(pwm);
                fan.set_speed(pwm);
                assert!(
                    fan.get_speed_pwm() <= HOME_CAP_PWM,
                    "applied fan PWM {} exceeded home cap {HOME_CAP_PWM}",
                    fan.get_speed_pwm()
                );
                ev_fan.lock().expect("lock").push("fan_cmd");
            },
            || {
                let lockout = TerminalThermalLockout {
                    observed_unix_s: current_unix_s(),
                    source: ThermalLockoutSource::SensorBlind,
                    trigger_temp_milli_c: None,
                    dangerous_temp_c: profile.dangerous_temp_c,
                    hysteresis_c: profile.hysteresis_c,
                };
                let worker = start_terminal_thermal_persistence(&lockout_path, lockout);
                (lockout, worker)
            },
        )
        .await;

        let _ = std::fs::remove_file(&lockout_path_cleanup);
        assert!(result.persistence_result.is_ok(), "lockout persistence failed");
        assert!(lifecycle_shutdown.is_cancelled(), "lifecycle closeout not requested");
        let timeline = events.lock().expect("lock").clone();
        assert_eq!(
            timeline,
            vec!["dispatch_revoked", "power_cut", "fan_cmd"],
            "period={raw_period}s: must revoke dispatch and cut hash power strictly before fan raise"
        );
        assert!(
            requested_pwm.lock().expect("lock").is_some_and(|p| p <= HOME_CAP_PWM),
            "period={raw_period}s: emergency fan command missing or above home cap"
        );
    }

    // 3. Separate ordinary hot throttling from dangerous overtemperature shutdown
    //    and non-finite/missing sensor failure.
    let profile = ThermalProfile::home_quiet();
    let mut ctrl = ThermalController::new(profile);
    ctrl.set_tach_available(true);
    let hot_action = ctrl.tick_with_pid_update(&[66.0, 65.5], 2400, true);
    match hot_action {
        ThermalAction::ThrottleAndFan {
            pwm,
            freq_reduction_pct,
        } => {
            assert!(pwm <= HOME_CAP_PWM, "hot throttle PWM {pwm} exceeded home cap");
            assert!(freq_reduction_pct > 0, "hot throttle must reduce frequency");
        }
        other => panic!("ordinary hot temperature (66 C) must throttle, got {other:?}"),
    }

    let dangerous_action = ctrl.tick_with_pid_update(&[71.0, 68.0], 2400, false);
    assert!(
        matches!(dangerous_action, ThermalAction::EmergencyShutdown),
        "dangerous heat (71 C >= 70 C) must cut immediately even on non-PID tick, got {dangerous_action:?}"
    );
    assert_eq!(
        ctrl.emergency_cause(),
        Some(ControllerEmergencyCause::MeasuredOvertemperature)
    );

    let mut bad_ctrl = ThermalController::new(ThermalProfile::home_quiet());
    bad_ctrl.set_tach_available(true);
    let nan_action = bad_ctrl.tick_with_pid_update(&[f32::NAN], 2400, false);
    assert!(
        matches!(nan_action, ThermalAction::EmergencyShutdown),
        "non-finite sensor input must fail closed to EmergencyShutdown, got {nan_action:?}"
    );
}
