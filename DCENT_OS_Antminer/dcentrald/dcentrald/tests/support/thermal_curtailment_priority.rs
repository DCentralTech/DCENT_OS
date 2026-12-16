// Exercises the production priority seam and its actual terminal orchestrator.
// Injected software PIC/fan/persistence boundaries; no device or durable IO.
use super::*;
use crate::voltage_mailbox::{voltage_command_mailbox, VoltageTryRecvError};
use dcentrald_thermal::curtailment::{CurtailmentController, CurtailmentState};
use std::sync::atomic::AtomicUsize;
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Ordinary(CurtailmentState),
    BeforeCut,
    RealDisableReceived,
    Fan(u8),
    PersistenceWorkerExited,
}

fn controller_in(state: CurtailmentState) -> CurtailmentController {
    let mut value = CurtailmentController::new();
    if state != CurtailmentState::Active { assert!(value.enter_sleep()); }
    if matches!(state, CurtailmentState::Sleeping | CurtailmentState::Waking) { value.sleep_complete(); }
    if state == CurtailmentState::Waking { assert!(value.wake()); }
    assert_eq!(value.state(), state);
    value
}

async fn exercise(
    state: CurtailmentState,
    elapsed_seconds: &[u64],
    board_fresh: bool,
    xadc_measured: bool,
    skip_board_temp: bool,
    expect_terminal: bool,
    expected_ordinary: usize,
) -> std::result::Result<(), String> {
    const CHIP: u16 = 1;
    const ADDRESS: u8 = 2;
    let mut curtailment = controller_in(state);
    let origin = Instant::now();
    let mut visibility = ThermalVisibility::default();
    assert!(!visibility.expired(origin, false));
    let latch = Arc::new(AtomicBool::new(false));
    let admission = Arc::new(WorkDispatchAdmissionPublication::new());
    admission.publish_admitted();
    let feed_owner = Arc::new(WatchdogFeedGateOwner::new());
    let feed_gate = feed_owner.gate();
    let lifecycle = CancellationToken::new();
    let stop = CancellationToken::new();
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let ordinary_count = Arc::new(AtomicUsize::new(0));
    let (voltage_tx, voltage_rx) = voltage_command_mailbox();
    let mut worker = {
        let stop = stop.clone();
        let latch = Arc::clone(&latch);
        let admission = Arc::clone(&admission);
        let feed_owner = Arc::clone(&feed_owner);
        let lifecycle = lifecycle.clone();
        let events = Arc::clone(&events);
        tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match voltage_rx.try_recv() {
                        Ok(delivery) => {
                            let (command, completion) = delivery.into_parts();
                            if !matches!(command, VoltageCommand::DisableVoltage {
                                chain_id: None, chip_id: CHIP, pic_addr: ADDRESS, reply_tx: None,
                            }) { return Err("actual mailbox did not deliver priority DisableVoltage".to_string()); }
                            if !thermal_emergency_active(&latch) || admission.allow_work_commit()
                                || !admission.is_terminally_revoked() || feed_owner.is_terminally_closed()
                                || lifecycle.is_cancelled() {
                                return Err("wrong authority boundary when the real disable was delivered".to_string());
                            }
                            events.lock().unwrap().push(Event::RealDisableReceived);
                            completion.complete(Ok(VoltageCommandReply::Disabled {
                                operation_started_at: Instant::now(), operation_completed_at: Instant::now(),
                            }));
                            return Ok(true);
                        }
                        Err(VoltageTryRecvError::Empty) => {}
                        Err(other) => return Err(format!("mailbox receive: {other:?}")),
                    }
                    tokio::select! {
                        _ = stop.cancelled() => return Ok(false),
                        _ = tokio::time::sleep(Duration::from_millis(1)) => {}
                    }
                }
            }).await.map_err(|_| "mailbox worker deadline".to_string())?
        })
    };
    let mut terminal = None;
    let mut errors = Vec::new();
    for &elapsed in elapsed_seconds {
        // This is the real fallback helper for both flag values. It does not
        // create fresh board proof and cannot authorize the priority seam.
        let fallback = dcentrald_api_types::thermal_model::assemble_thermal_input(
            &[None], 45.0, skip_board_temp, false,
        );
        if fallback != [45.0] { errors.push("fallback policy unexpectedly changed".to_string()); }
        let current_state = curtailment.state();
        let stop_feed = feed_owner.stop_signal();
        let before_events = Arc::clone(&events);
        let fan_events = Arc::clone(&events);
        let persistence_events = Arc::clone(&events);
        let ordinary_events = Arc::clone(&events);
        let ordinary_count = Arc::clone(&ordinary_count);
        let ordinary_state = &mut curtailment;
        let now_s = 100;
        let seen_at_s = if board_fresh { now_s } else { 0 };
        let result = curtailment_with_sensor_priority(
            || visibility.expired_during_curtailment(
                origin + Duration::from_secs(elapsed),
                current_state,
                true,
                PicType::Pic16F1704,
                xadc_measured,
                || read_fresh_runtime_board_temperature(
                    || seen_at_s,
                    || 40.0f32.to_bits(),
                    now_s,
                ).is_some(),
            ),
            TerminalThermalGenerationContext {
                latch: &latch, admission: &admission, feed_stop: Some(&stop_feed),
                lifecycle_shutdown: &lifecycle, home_pwm: 100, profile_max_pwm: 100,
            },
            move || async move {
                ordinary_count.fetch_add(1, Ordering::Relaxed);
                ordinary_events.lock().unwrap().push(Event::Ordinary(ordinary_state.state()));
                match ordinary_state.state() {
                    CurtailmentState::EnteringSleep => {
                        // Injected ordinary disable error: remain pending, as
                        // the actual production closure does when sleep_ok=false.
                        ThermalCurtailmentStep::Continue
                    }
                    CurtailmentState::Sleeping => ThermalCurtailmentStep::Continue,
                    CurtailmentState::Waking => {
                        // This represents the ordinary SetVoltage boundary;
                        // no callback is permitted at the blind limit.
                        ordinary_state.wake_complete();
                        ThermalCurtailmentStep::Continue
                    }
                    CurtailmentState::Active => ThermalCurtailmentStep::Active,
                }
            },
            || { before_events.lock().unwrap().push(Event::BeforeCut); },
            async {
                attempt_terminal_emergency_pic_disable(Some(&voltage_tx), &[ADDRESS], CHIP).await;
            },
            |pwm| {
                if !feed_owner.is_terminally_closed() || !lifecycle.is_cancelled()
                    || admission.allow_work_commit() || !thermal_emergency_active(&latch) {
                    fan_events.lock().unwrap().push(Event::Fan(255));
                } else { fan_events.lock().unwrap().push(Event::Fan(pwm)); }
            },
            || {
                let lockout = TerminalThermalLockout {
                    observed_unix_s: 1_800_000_000, source: ThermalLockoutSource::SensorBlind,
                    trigger_temp_milli_c: None, dangerous_temp_c: 80, hysteresis_c: 3,
                };
                let worker = tokio::task::spawn_blocking(move || -> Result<
                    dcentrald_common::atomic_file::AtomicWriteOutcome,
                > {
                    persistence_events.lock().unwrap().push(Event::PersistenceWorkerExited);
                    Err(anyhow::anyhow!("injected persistence refusal; no durability receipt"))
                });
                (lockout, worker)
            },
        ).await;
        match result {
            ThermalCurtailmentStep::Terminal(completed) => { terminal = Some(completed); break; }
            ThermalCurtailmentStep::Continue | ThermalCurtailmentStep::Active => {}
        }
    }
    // Always stop and normally join the only mailbox task before assertions.
    stop.cancel();
    let worker_received = match tokio::time::timeout(Duration::from_secs(3), &mut worker).await {
        Ok(Ok(Ok(received))) => received,
        Ok(other) => { errors.push(format!("mailbox worker join/result: {other:?}")); false }
        Err(_) => {
            worker.abort();
            let _ = worker.await;
            errors.push("mailbox worker required test abort after its own bound".into());
            false
        }
    };
    if expect_terminal != terminal.is_some() || worker_received != expect_terminal {
        errors.push("terminal route and actual DisableVoltage delivery mismatch".into());
    }
    if ordinary_count.load(Ordering::Relaxed) != expected_ordinary {
        errors.push("ordinary curtailment callback ran at the wrong priority boundary".into());
    }
    if let Some(mut completed) = terminal {
        let unexpectedly_unjoined = completed.persistence_worker.is_some();
        if let Some(mut worker) = completed.persistence_worker.take() {
            match tokio::time::timeout(Duration::from_secs(2), &mut worker).await {
                Ok(Ok(Err(_))) => {},
                Ok(other) => errors.push(format!("persistence worker cleanup: {other:?}")),
                Err(_) => {
                    // This injected worker contains no blocking IO or wait;
                    // retain and join it even on a failed scheduling bound.
                    worker.abort();
                    let _ = worker.await;
                    errors.push("persistence worker exceeded cleanup observation bound".into());
                }
            }
        }
        if unexpectedly_unjoined { errors.push("immediate persistence worker was not joined by bounded orchestrator".into()); }
        if completed.disposition != ThermalCloseoutDisposition::FreshDaemonLifecycleRequired
            || completed.lockout.source != ThermalLockoutSource::SensorBlind
            || completed.lockout.trigger_temp_milli_c.is_some()
            || !completed.persistence_result.as_ref().err().is_some_and(|e| e.to_string().contains("injected persistence refusal")) {
            errors.push("typed closeout/unknown source/durability refusal mismatch".into());
        }
        if !lifecycle.is_cancelled() || !feed_owner.is_terminally_closed()
            || !admission.is_terminally_revoked() || !thermal_emergency_active(&latch) {
            errors.push("terminal generation did not consume all software authority".into());
        }
        admission.publish_admitted();
        let mut kicks = 0;
        if admission.allow_work_commit() || feed_gate.try_kick(|| { kicks += 1; Ok::<(), ()>(()) })
            != Ok(WatchdogFeedOutcome::WithheldTerminal) || kicks != 0 {
            errors.push("terminal priority allowed an old-generation reopening".into());
        }
        let observed = events.lock().unwrap();
        let boundary = expected_ordinary;
        if observed.len() != boundary + 4
            || observed[boundary..] != [Event::BeforeCut, Event::RealDisableReceived,
                Event::Fan(30), Event::PersistenceWorkerExited] {
            errors.push(format!("actual decision/cut/feed/fan/persistence order: {observed:?}"));
        }
    } else if lifecycle.is_cancelled() || feed_owner.is_terminally_closed()
        || admission.is_terminally_revoked() || thermal_emergency_active(&latch) {
        errors.push("healthy/covered/under-limit ordinary branch lost authority".into());
    }
    if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn curtailment_sensor_blindness_preempts_continue_and_voltage_enable() {
    exercise_ordinary_cut_receipts().await;
    for skip in [false, true] {
        let cases = [
            (CurtailmentState::EnteringSleep, vec![0, 2, 5, 9, 10], false, false, true, 4),
            (CurtailmentState::Waking, vec![10], false, false, true, 0),
            (CurtailmentState::Sleeping, vec![10], false, false, true, 0),
            (CurtailmentState::Waking, vec![9], false, false, false, 1),
            (CurtailmentState::Waking, vec![10], true, false, false, 1),
            (CurtailmentState::Waking, vec![10], false, true, false, 1),
            (CurtailmentState::Sleeping, vec![10], false, true, false, 1),
            // Active still evaluates visibility after collecting board samples.
            (CurtailmentState::Active, vec![10], false, false, false, 1),
        ];
        for (state, elapsed, board, measured, terminal, ordinary) in cases {
            if let Err(error) = exercise(state, &elapsed, board, measured, skip, terminal, ordinary).await {
                panic!("{state:?}, skip={skip}: {error}");
            }
        }
    }
    let bits = 40.0f32.to_bits();
    assert_eq!(fresh_runtime_board_temperature(bits, 1, 31), Some(40.0));
    assert_eq!(fresh_runtime_board_temperature(bits, 1, 32), None);
    assert_eq!(fresh_runtime_board_temperature(bits, 0, 0), None);
    assert_eq!(fresh_runtime_board_temperature(f32::NAN.to_bits(), 1, 1), None);
}

async fn exercise_ordinary_cut_receipts() {
    let origin = Instant::now();
    let (tx, rx) = voltage_command_mailbox();
    let mut cut = CurtailmentSleepCut::default();
    let pic = PicType::DsPic33EP;
    let step = |cut: &mut CurtailmentSleepCut, addrs: &[u8], at| {
        cut.advance(pic, Some(&tx), addrs, 1, at, || panic!("unexpected NoPic cut"))
    };
    // An empty roster, a wrong response and a partially acknowledged round.
    assert_eq!(step(&mut cut, &[], origin), SleepCutProgress::Pending);
    assert_eq!(step(&mut cut, &[2], origin), SleepCutProgress::Pending);
    rx.try_recv().unwrap().into_parts().1.complete(Ok(VoltageCommandReply::Verified(None)));
    assert_eq!(step(&mut cut, &[2], origin), SleepCutProgress::Pending);
    assert_eq!(step(&mut cut, &[2, 3], origin), SleepCutProgress::Pending);
    let (_, first) = rx.try_recv().unwrap().into_parts();
    let (_, other) = rx.try_recv().unwrap().into_parts();
    let disabled = || Ok(VoltageCommandReply::Disabled { operation_started_at: origin, operation_completed_at: origin });
    first.complete(disabled());
    assert_eq!(step(&mut cut, &[2, 3], origin), SleepCutProgress::Pending);
    assert_eq!(step(&mut cut, &[2, 3], origin + Duration::from_secs(3)), SleepCutProgress::Exhausted);
    drop(other);

    // A dropped reply fails the round; an on-time full retry is accepted even
    // when the next observation is after the receipt deadline.
    let mut retry = CurtailmentSleepCut::default();
    assert_eq!(step(&mut retry, &[2], origin), SleepCutProgress::Pending);
    drop(rx.try_recv().unwrap());
    assert_eq!(step(&mut retry, &[2], origin), SleepCutProgress::Pending);
    assert_eq!(retry.failures, 1);
    assert_eq!(step(&mut retry, &[2], origin), SleepCutProgress::Pending);
    rx.try_recv().unwrap().into_parts().1.complete(disabled());
    assert_eq!(step(&mut retry, &[2], origin + Duration::from_secs(5)), SleepCutProgress::Confirmed);
    assert_eq!(retry.failures, 0);
    let mut complete = CurtailmentSleepCut::default();
    assert_eq!(step(&mut complete, &[2, 3], origin), SleepCutProgress::Pending);
    rx.try_recv().unwrap().into_parts().1.complete(disabled());
    assert_eq!(step(&mut complete, &[2, 3], origin), SleepCutProgress::Pending);
    rx.try_recv().unwrap().into_parts().1.complete(disabled());
    assert_eq!(step(&mut complete, &[2, 3], origin), SleepCutProgress::Confirmed);

    // PIC16 has no qualified OFF observation. Exercise the same worker reply
    // timing and roster as the positive dsPIC control. Keep every peer cut
    // admissible, reject SET from teardown onward, and exhaust ordinary retries.
    let (s9_tx, s9_rx) = voltage_command_mailbox();
    let mut s9_cut = CurtailmentSleepCut::default();
    for expected in [SleepCutProgress::Pending, SleepCutProgress::Pending, SleepCutProgress::Exhausted] {
        let step_s9 = |cut: &mut CurtailmentSleepCut| {
            cut.advance(PicType::Pic16F1704, Some(&s9_tx), &[2, 3], 0x1387, origin, || unreachable!())
        };
        assert_eq!(step_s9(&mut s9_cut), SleepCutProgress::Pending);
        assert!(s9_tx.is_terminal_latched());
        for address in [2, 3] {
            let (cmd, completion) = s9_rx.try_recv().unwrap().into_parts();
            assert!(matches!(cmd, VoltageCommand::DisableVoltage { pic_addr, .. } if pic_addr == address));
            completion.complete(Ok(VoltageCommandReply::Pic16DisableWritten {
                operation_started_at: origin, operation_completed_at: origin,
            }));
        }
        assert!(matches!(s9_tx.try_send(VoltageCommand::SetVoltage {
            chain_id: None, chip_id: 0x1387, pic_addr: 2, target_mv: 9000, reply_tx: None,
        }), Err(VoltageTrySendError::TerminalLatched)));
        assert_eq!(step_s9(&mut s9_cut), expected);
        assert!(matches!(s9_rx.try_recv(), Err(VoltageTryRecvError::Empty)));
    }
    // A transport-only reply also cannot satisfy a standard teardown cut.
    assert!(confirmed_shutdown_cut(VoltageCommandReply::Pic16DisableWritten {
        operation_started_at: origin, operation_completed_at: origin,
    }).is_err());
    assert_eq!(confirmed_shutdown_cut(disabled().unwrap()).unwrap(), (origin, origin));
    assert!(confirmed_shutdown_cut(VoltageCommandReply::Disabled {
        operation_started_at: origin + Duration::from_secs(1), operation_completed_at: origin,
    }).is_err());

    let daemon = include_str!("../../src/daemon.rs");
    let cut_worker = daemon.split_once("fn write_pic16_shutdown_cut(").unwrap().1
        .split_once("fn confirmed_shutdown_cut(").unwrap().0;
    assert!(cut_worker.find("service.latch_terminal_safe_off()").unwrap()
        < cut_worker.find("service.disable_pic16_with_status(address, firmware)?").unwrap());
    assert!(cut_worker.contains("Ok(VoltageCommandReply::Pic16DisableWritten {"));
    assert_eq!(daemon.matches("write_pic16_shutdown_cut(&hb_i2c_svc, pic_addr, hb_i2c_fw)").count(), 2);
    let shutdown = daemon.split_once("async fn shutdown(&mut self) -> Result<StandardDaemonTerminalCloseout> {").unwrap().1;
    assert!(shutdown.contains("write_pic16_shutdown_cut(&service, pic_addr, census_cutoff_firmware)"));
    assert!(shutdown.contains("cut.and_then(confirmed_shutdown_cut)"));
    let cap = shutdown.split_once("let cooldown_pwm = if software_disable_failed {").unwrap().1
        .split_once("} else {").unwrap().0;
    assert!(cap.contains("FanCommand::emergency_cap(self.config.thermal.fan_max_pwm).effective_pwm()"));
    let idle = shutdown.split_once("// Step 9:").unwrap().1.split_once("let software_safe_off_receipt").unwrap().0;
    let (uncertain, confirmed) = idle.split_once("} else if let Some(fan)").unwrap();
    assert!(uncertain.contains("if software_disable_failed {") && !uncertain.contains("fan.set_speed("));
    assert!(confirmed.contains("fan.set_speed(FAN_PWM_QUIET_BOOT)"));
    let mut wake = CurtailmentWake::default();
    assert!(!wake.advance(Some(&tx), &[2, 3], 1, 9000, 9000, origin).unwrap());
    let (command, first) = rx.try_recv().unwrap().into_parts();
    assert!(matches!(command, VoltageCommand::SetVoltage { pic_addr: 2, target_mv: 9000, .. }));
    assert!(!wake.advance(Some(&tx), &[2, 3], 1, 9000, 9000, origin).unwrap());
    assert!(matches!(rx.try_recv(), Err(VoltageTryRecvError::Empty)));
    first.complete(Ok(VoltageCommandReply::Applied(9000)));
    wake.observe_reply().await;
    assert!(!wake.advance(Some(&tx), &[2, 3], 1, 9000, 9000, origin).unwrap());
    let (command, second) = rx.try_recv().unwrap().into_parts();
    assert!(matches!(command, VoltageCommand::SetVoltage { pic_addr: 3, target_mv: 9000, .. }));
    second.complete(Ok(VoltageCommandReply::Applied(8500)));
    wake.observe_reply().await;
    assert!(wake.advance(Some(&tx), &[2, 3], 1, 9000, 9000, origin).is_err());
    for expected in [SleepCutProgress::Pending, SleepCutProgress::Pending, SleepCutProgress::Exhausted] {
        assert_eq!(retry.advance(PicType::NoPic, None, &[], 1, origin, || Err("injected refusal".into())), expected);
    }
}
