/// Both revisions expose the live curtailment, fan and voltage paths in daemon.rs.
/// On the release base the first sleep fan write precedes any cut.
#[test]
fn curtailment_sleep_cut_failure_keeps_thermal_supervision() {
    let daemon = include_str!("../src/daemon.rs");
    let entry = daemon.split_once("match curtailment_state {").expect("curtailment dispatch").1;
    let (entering, later) = entry.split_once("dcentrald_thermal::curtailment::CurtailmentState::Sleeping =>")
        .expect("sleeping arm follows entering sleep");
    assert!(!entering.contains("fan.set_speed(sleep_fan_pwm)") && !entering.contains("publish_sleep_snapshot("),
        "an unconfirmed cut must retain active cooling and telemetry");
    assert!(entering.contains("ThermalCurtailmentStep::Active"));
    let pending = later.split_once("let entering_sleep =").expect("ordinary sleep after thermal evaluation").1;
    let progress = pending.split_once("match sleep_cut.advance(").unwrap().1;
    let confirmed = progress.split_once("SleepCutProgress::Confirmed =>").unwrap().1;
    let (success, failed) = confirmed.split_once("SleepCutProgress::Exhausted =>").unwrap();
    let fan = success.find("fan.set_speed(sleep_fan_pwm)").unwrap();
    let telemetry = success.find("publish_sleep_snapshot(").unwrap();
    let complete = success.find(".sleep_complete()").unwrap();
    assert!(fan < telemetry && telemetry < complete);
    assert!(failed.split_once("SleepCutProgress::Pending => {}").unwrap().0.contains("action = ThermalAction::EmergencyShutdown"));
    assert!(later.find("controller.tick_with_pid_update(").unwrap() < later.find("match sleep_cut.advance(").unwrap());
    let fan_gate = daemon.split_once("thermal_curtailment_gate.with_state(|phase|").unwrap().1;
    let guarded = fan_gate.split_once("fan.set_speed(applied)").unwrap().0;
    assert!(guarded.contains("CurtailmentState::EnteringSleep | CurtailmentState::Waking")
        && guarded.contains("pending_curtailment_fan_pwm(pwm, fan.get_speed_pwm_channels(), cfg_fan_max_pwm)"));
    assert!(daemon.split_once("XADC reading unavailable").unwrap().1
        .split_once("None").unwrap().0.contains("set_running_fan("));
    assert!(pending.split_once("match wake.advance(").unwrap().0.contains("set_running_fan(cfg_fan_min_pwm)"));
    assert!(later.split_once("let command_ordinary_fan =").unwrap().1
        .split_once("match action {").unwrap().0.contains("set_running_fan(pwm)"));
    assert_eq!(later.matches("command_ordinary_fan(plan_fan_pwm.unwrap_or(pwm))").count(), 2);

    let dispatcher = include_str!("../src/work_dispatcher.rs");
    let hash_tick = dispatcher.split_once("_ = hashrate_timer.tick() =>").unwrap().1;
    let poll = hash_tick.find("driver.read_board_temp(").unwrap();
    let confirmed = hash_tick[..poll].split_once("if self.curtailment.with_confirmed_sleep(").unwrap().1;
    let (only_sleep, _) = confirmed.split_once("continue;").unwrap();
    assert!(only_sleep.contains("|| self.publish_curtailment_sleep_snapshot()"));
    assert_eq!(dispatcher.matches("|| self.curtailment.with_work_commit(|| {").count(), 2);
}
