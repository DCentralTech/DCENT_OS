#[test]
fn thermal_safety_poll_uses_sensing_interval() {
    let src = include_str!("../src/daemon.rs").split("#[cfg(test)]\nmod sw02_perf004_wiring_tests").next().unwrap();
    let sensing = src.find("let thermal_poll_interval = thermal_pid_period.min(MAX_THERMAL_SENSING_INTERVAL)");
    let wake = src.find("sleep_until(next_safety_read.min(next_pid_update).into())");
    let schedule = src.find("next_safety_read = tick_started_at + thermal_poll_interval");
    let due = src.find("let pid_due = tick_started_at >= next_pid_update");
    let pid = src.find("next_pid_update = tick_started_at + thermal_pid_period");
    let tick = src.find("controller.tick_with_pid_update(&temps, fan_rpm, pid_due)");
    assert!(matches!((sensing, wake, schedule, due, pid, tick), (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)) if a < b && b < c && c < d && d < e && e < f),
        "safety must poll before a slow PID update without advancing PID on intermediate samples");
}

#[test]
fn census_watchdog_uses_sensing_interval() {
    let src = include_str!("../src/daemon.rs").split("#[cfg(test)]\nmod sw02_perf004_wiring_tests").next().unwrap();
    let kicker = src.split_once("let future = owned_watchdog_kicker(").expect("census watchdog").1;
    let args = kicker.split_once("self.watchdog_tasks.cancellation_token()").unwrap().0;
    assert!(args.contains("thermal_pid_interval_secs(self.config.thermal.pid_interval_s)"));
    assert!(args.contains(".min(MAX_THERMAL_SENSING_INTERVAL)"), "census liveness must follow safety sensing");
    assert!(src.contains("const MAX_THERMAL_SENSING_INTERVAL: Duration = Duration::from_secs(5);"));
}
