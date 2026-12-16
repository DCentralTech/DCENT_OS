// Included by the host-only AM3 BB suite in am3_bb_mining.rs.
#[cfg(test)]
#[test]
fn b3_bb_sleep_third_failed_cut_fences_real_uart_and_preserves_cooling() {
    struct CountingUart(Arc<Mutex<Vec<Vec<u8>>>>);
    impl ChainUart for CountingUart {
        fn write_frame(&mut self, bytes: &[u8]) -> Result<(), UartTransportError> {
            self.0.lock().unwrap().push(bytes.to_vec());
            Ok(())
        }
        fn read_avail(&mut self, _: &mut [u8]) -> usize {
            0
        }
    }
    let root = TempGpioRoot::new();
    let pin = root.add_gpio(65);
    let mut set = am3_bb_prepare_board_cutoff_set_at_with_direction_readback(
        root.path(),
        65,
        true,
        |_| Ok("out".to_owned()),
        Am3BbRetainedReadbackMode::OrdinaryFileFixture,
    )
    .unwrap();
    PreparedBoardEnable::assert_checked(&mut set.runtime).unwrap();
    let mut cutoff = Am3BbRuntimeCutoff {
        owner: &mut set.runtime,
    };
    let writes = Arc::new(Mutex::new(Vec::new()));
    let mut uart = Am335xUartTransport::new(vec![CountingUart(writes.clone())], 20_000);
    let (mut sleep, requests) = BbSleepOwner::new();
    let frame = [0x55; 88];
    assert_eq!(
        cutoff
            .dispatch_if_active(&sleep, || uart.try_send_raw(0, &frame, 8, 0))
            .unwrap()
            .unwrap(),
        true
    );
    let (fan, record) = recording_capped_fan(10, 30);
    let mut pid = Am3BbFanPid::new(fan, 65).unwrap();
    let cool = am3_bb_thermal_snapshot_from_chain_samples(&[1, 1, 1], 30.0);
    let commands = record.pwm_log.lock().unwrap().clone();
    requests.request();
    std::fs::write(pin.join("active_low"), "1").unwrap();
    let start = Instant::now();
    let mut attempts = 0;
    for (millis, expected_attempts) in [(0, 1), (99, 1), (100, 2), (199, 2), (200, 3)] {
        requests.request();
        // Reset just the ordinary direction file. A due owner transaction
        // overwrites it with raw LOW even when its active_low readback
        // later denies confirmation. A skipped retry leaves it untouched.
        std::fs::write(pin.join("direction"), "tag").unwrap();
        let service_start = Instant::now();
        let result = cutoff.service_sleep(&mut sleep, start + Duration::from_millis(millis));
        let service_us = service_start.elapsed().as_micros();
        if std::fs::read_to_string(pin.join("direction")).unwrap() == "low" {
            attempts += 1;
        }
        assert_eq!(attempts, expected_attempts);
        if attempts < 3 {
            assert_eq!(result.unwrap(), BbSleepState::Pending);
        } else {
            assert!(result.is_err());
            assert_eq!(requests.state(), BbSleepState::Terminal);
        }
        assert_ne!(requests.state(), BbSleepState::ConfirmedOff);
        assert!(!cutoff
            .dispatch_if_active(&sleep, || uart.try_send_raw(0, &frame, 16, 60_000))
            .unwrap()
            .unwrap());
        assert!(!sleep.service_cooling(|| pid.step(&cool, 90.0)).unwrap());
        assert_eq!(*record.pwm_log.lock().unwrap(), commands);
        assert_eq!(writes.lock().unwrap().len(), 1);
        println!(
            "B3_SLEEP_EVENT {}",
            serde_json::json!({
                "scenario": "failed-cut", "model_ms": millis, "cut_attempts": attempts,
                "state": format!("{:?}", requests.state()), "actual_service_us": service_us,
                "actual_elapsed_us": start.elapsed().as_micros(), "uart_writes": writes.lock().unwrap().len(),
                "fan_commands_after_request": record.pwm_log.lock().unwrap().len() - commands.len()
            })
        );
    }
    assert!(PreparedBoardEnable::assert_checked(&mut set.runtime).is_err());
}

#[cfg(test)]
#[test]
fn b3_bb_sleep_confirmed_gpio65_and_permanent_high_revocation() {
    let root = TempGpioRoot::new();
    let pin = root.add_gpio(65);
    let mut set = am3_bb_prepare_board_cutoff_set_at_with_direction_readback(
        root.path(),
        65,
        true,
        |_| Ok("out".to_owned()),
        Am3BbRetainedReadbackMode::OrdinaryFileFixture,
    )
    .unwrap();
    PreparedBoardEnable::assert_checked(&mut set.runtime).unwrap();
    let mut cutoff = Am3BbRuntimeCutoff {
        owner: &mut set.runtime,
    };
    let (mut owner, req) = BbSleepOwner::new();
    req.request();
    assert_eq!(req.state(), BbSleepState::Pending);
    let state = owner
        .service_cut(Instant::now(), || cutoff.cut_checked().map(|_| ()))
        .unwrap();
    assert_eq!(state, BbSleepState::ConfirmedOff);
    assert_eq!(std::fs::read_to_string(pin.join("value")).unwrap(), "0");
    let repeated = owner.service_cut(Instant::now(), || -> Result<()> { panic!("replayed cut") });
    assert_eq!(repeated.unwrap(), BbSleepState::ConfirmedOff);
    assert!(!cutoff
        .dispatch_if_active(&owner, || panic!("dispatched while asleep"))
        .unwrap()
        .unwrap());
    assert!(PreparedBoardEnable::assert_checked(&mut set.runtime).is_err());
    drop(owner);
    assert_eq!(req.state(), BbSleepState::Terminal);
}

#[cfg(test)]
#[tokio::test]
async fn b3_bb_sleep_router_uses_checked_gpio65_and_cannot_wake_through_competing_hold() {
    use dcentrald_thermal::curtailment::{CurtailmentController, CurtailmentOwner};
    use tonic::codegen::{http::Request, Service};

    // Exercise the shipped router in process. Outer listener authentication
    // and hardware identity are independent integration requirements.
    let state = dcentrald_api::build_minimal_app_state(dcentrald_api::MinimalAppStateInputs {
        api_config: dcentrald_api::ApiConfig::default(),
        pool_url: String::new(),
        pool_protocol: "sv1".into(),
        mode: dcentrald_api::OperatingMode::Home,
        firmware_version: "fixture".into(),
        fan_pwm: 30,
        network_block: dcentrald_api::NetworkBlockConfig::default(),
        profile_path: String::new(),
        control_board_label: "BB".into(),
        chip_type_label: "BM1362".into(),
        external_state_rx: None,
    });
    let (mut owner, request) = BbSleepOwner::new();
    *state.curtailment.lock().await = CurtailmentController::with_bb_owner(request.clone());
    let gpio = TempGpioRoot::new();
    let pin = gpio.add_gpio(65);
    let mut set = am3_bb_prepare_board_cutoff_set_at_with_direction_readback(
        gpio.path(),
        65,
        true,
        |_| Ok("out".to_owned()),
        Am3BbRetainedReadbackMode::OrdinaryFileFixture,
    )
    .unwrap();
    PreparedBoardEnable::assert_checked(&mut set.runtime).unwrap();
    let mut cutoff = Am3BbRuntimeCutoff {
        owner: &mut set.runtime,
    };
    let mut router = dcentrald_api::rest::build_router().with_state(state.clone());
    let sleep = Request::post("/api/action/sleep")
        .body(tonic::body::empty_body())
        .unwrap();
    let wake = Request::post("/api/action/wake")
        .body(tonic::body::empty_body())
        .unwrap();
    let start = Instant::now();
    let response = router.call(sleep);
    let actuation = async {
        tokio::time::timeout(Duration::from_secs(1), async {
            while request.state() != BbSleepState::Pending {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        println!(
            "B3_SLEEP_EVENT {}",
            serde_json::json!({
                "scenario": "inner-router", "event": "owner-request-pending",
                "actual_elapsed_us": start.elapsed().as_micros()
            })
        );
        assert_eq!(std::fs::read_to_string(pin.join("value")).unwrap(), "1");
        assert!(!cutoff
            .dispatch_if_active(&owner, || panic!("dispatched pending cut"))
            .unwrap()
            .unwrap());
        assert_eq!(
            cutoff.service_sleep(&mut owner, Instant::now()).unwrap(),
            BbSleepState::ConfirmedOff
        );
        assert_eq!(std::fs::read_to_string(pin.join("value")).unwrap(), "0");
        println!(
            "B3_SLEEP_EVENT {}",
            serde_json::json!({
                "scenario": "inner-router", "event": "gpio65-confirmed-off",
                "actual_elapsed_us": start.elapsed().as_micros()
            })
        );
        state
            .curtailment
            .lock()
            .await
            .request_sleep(CurtailmentOwner::OffGrid);
    };
    let (reply, ()) = tokio::join!(response, actuation);
    assert_eq!(reply.unwrap().status().as_u16(), 200);
    println!(
        "B3_SLEEP_EVENT {}",
        serde_json::json!({
            "scenario": "inner-router", "event": "sleep-response-200",
            "actual_elapsed_us": start.elapsed().as_micros()
        })
    );
    assert_eq!(router.call(wake).await.unwrap().status().as_u16(), 409);
    println!(
        "B3_SLEEP_EVENT {}",
        serde_json::json!({
            "scenario": "inner-router", "event": "competing-wake-409",
            "actual_elapsed_us": start.elapsed().as_micros()
        })
    );
    let controller = state.curtailment.lock().await;
    assert!(controller.holds().contains(&CurtailmentOwner::OffGrid));
    assert!(!controller.holds().contains(&CurtailmentOwner::Operator));
    assert!(!cutoff
        .dispatch_if_active(&owner, || panic!("dispatched on contested wake"))
        .unwrap()
        .unwrap());
    assert!(PreparedBoardEnable::assert_checked(&mut set.runtime).is_err());
}

#[cfg(test)]
#[test]
fn b3_bb_sleep_independent_trip_denies_delayed_ack_and_new_requests() {
    let (mut sleep, request) = BbSleepOwner::new();
    let trip = sleep.terminal_signal();
    request.request();
    let completed = sleep.service_cut(Instant::now(), || {
        // Models a preempted owner returning a successful readback after
        // the watchdog has taken independent custody of this generation.
        trip.revoke();
        Ok::<_, ()>(())
    });
    assert_eq!(completed, Ok(BbSleepState::Terminal));
    request.request();
    assert_eq!(request.state(), BbSleepState::Terminal);
    let cooling = sleep.service_cooling(|| -> Result<()> { panic!("stale cooling permission") });
    assert!(!cooling.unwrap());
}

#[cfg(test)]
#[test]
fn b3_bb_sleep_unbound_cooling_observer_cannot_enable_fixture_gpio() {
    let root = TempGpioRoot::new();
    let pin = root.add_gpio(65);
    let mut set = am3_bb_prepare_board_cutoff_set_at_with_direction_readback(
        root.path(),
        65,
        true,
        |_| Ok("out".to_owned()),
        Am3BbRetainedReadbackMode::OrdinaryFileFixture,
    )
    .unwrap();
    set.runtime.fan_motion = None;
    assert!(PreparedBoardEnable::assert_checked(&mut set.runtime).is_err());
    assert_eq!(std::fs::read_to_string(pin.join("value")).unwrap(), "0");
    assert!(set.runtime.io.terminal.load(Ordering::SeqCst));
}

/// Force a Rust panic through the BB crash callback in a fresh process. The
/// process-wide arming cell starts empty for each case. All GPIO descriptors
/// point at ordinary files and the fixture declares zero physical reset pins.
#[cfg(test)]
#[test]
fn b3_bb_forced_panic_observes_armed_unarmed_and_failed_psu65_cut() {
    use crate::runtime::watchdog_feed_gate::WatchdogFeedGateOwner;

    const CHILD: &str = "DCENT_TEST_B3_BB_PANIC_CASE";
    const NAME: &str =
        "am3_bb_mining::tests::b3_bb_forced_panic_observes_armed_unarmed_and_failed_psu65_cut";
    let Ok(case) = std::env::var(CHILD) else {
        for case in ["unarmed", "armed", "failed-write"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(CHILD, case)
                .output()
                .unwrap();
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(
                output.status.success(),
                "{case}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                stdout.contains(&format!("B3_PANIC_WITNESS {case} ")),
                "{stdout}"
            );
            print!("{stdout}");
        }
        return;
    };
    assert!(matches!(
        case.as_str(),
        "unarmed" | "armed" | "failed-write"
    ));
    let root = TempGpioRoot::new();
    let gpio = root.add_gpio(65);
    let feed = WatchdogFeedGateOwner::new();
    let mut set = am3_bb_prepare_board_cutoff_set_at_with_direction_readback(
        root.path(),
        65,
        true,
        |_| Ok("out".to_owned()),
        Am3BbRetainedReadbackMode::OrdinaryFileFixture,
    )
    .unwrap();
    if case == "unarmed" {
        // Represent an independently owned HIGH fixture. This helper has no
        // registered cutoff and must leave both the pin and feed gate alone.
        std::fs::write(gpio.join("value"), "1").unwrap();
    } else {
        if case == "failed-write" {
            set.panic.direction_writer = std::fs::File::open(gpio.join("direction")).unwrap();
        }
        arm_am3_bb_teardown(&test_platform(), 0, set.panic, feed.stop_signal()).unwrap();
        PreparedBoardEnable::assert_checked(&mut set.runtime).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(gpio.join("value")).unwrap().trim(),
        "1"
    );
    assert!(!feed.is_terminally_closed());
    let prior = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| am3_bb_panic_hook_best_effort_teardown()));
    let result = std::panic::catch_unwind(|| panic!("forced BB owner panic"));
    std::panic::set_hook(prior);
    assert!(result.is_err());
    let value = std::fs::read_to_string(gpio.join("value")).unwrap();
    assert_eq!(value.trim(), if case == "armed" { "0" } else { "1" });
    assert_eq!(feed.is_terminally_closed(), case != "unarmed");
    if case != "unarmed" {
        assert!(PreparedBoardEnable::assert_checked(&mut set.runtime).is_err());
    }
    println!(
        "B3_PANIC_WITNESS {case} gpio65={} terminal_feed={}",
        value.trim(),
        feed.is_terminally_closed()
    );
}

#[cfg(test)]
#[tokio::test]
async fn b3_bb_threaded_stall_observes_retained_gpio65() {
    async fn stall(write_failure: bool) {
        let config: DcentraldConfig = toml::from_str(include_str!(
            "../../../br2_external_dcentos/board/beaglebone/am3-bb-s19jpro/rootfs-overlay/etc/dcentrald.toml"
        ))
        .unwrap();
        let expected = am3_bb_expected_safety_liveness_interval(config.thermal.pid_interval_s);
        assert_eq!(expected, Duration::from_secs(4));
        assert_eq!(config.watchdog.kick_interval_s, 5);
        assert_eq!(config.watchdog.timeout_s, 30);
        let root = TempGpioRoot::new();
        let pin = root.add_gpio(65);
        let mut set = am3_bb_prepare_board_cutoff_set_at_with_direction_readback(
            root.path(),
            65,
            true,
            |_| Ok("out".to_owned()),
            Am3BbRetainedReadbackMode::OrdinaryFileFixture,
        )
        .unwrap();
        let start = Instant::now();
        let (mut watchdog, liveness, watchdog_events) =
            crate::runtime::safety_watchdog::b3_recording_bb_watchdog(
                &config.watchdog,
                AM3_BB_WATCHDOG_BRINGUP_GRACE,
                expected,
            )
            .await;
        assert_eq!(watchdog_events(), ["set-timeout", "kick"]);
        let (sleep, request) = BbSleepOwner::new();
        let trip = sleep.terminal_signal();
        let mut retained = set.stall;
        if write_failure {
            // Preserve the open GPIO65 inode but deny the worker its LOW write.
            retained.direction_writer = std::fs::File::open(pin.join("direction")).unwrap();
        }
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        liveness
            .arm_stall_cut(move || {
                trip.revoke();
                let result = retained.cut_checked();
                let current = std::thread::current();
                tx.send((
                    current.name() == Some("soc-safety-watchdog"),
                    start.elapsed(),
                    result.is_ok(),
                ))
                .unwrap();
                result.map(|_| ())
            })
            .unwrap();
        PreparedBoardEnable::assert_checked(&mut set.runtime).unwrap();
        assert_eq!(std::fs::read_to_string(pin.join("value")).unwrap(), "1");
        watchdog.enter_mining().await.unwrap();
        let mining = start.elapsed();
        // The mining task does not poll a deadline or call the cutoff. Only
        // the watchdog's independently scheduled worker can signal the test.
        let (worker, attempted, confirmed) =
            tokio::time::timeout(Duration::from_secs(35), rx.recv())
                .await
                .unwrap()
                .unwrap();
        assert!(worker);
        assert_eq!(confirmed, !write_failure);
        assert_eq!(request.state(), BbSleepState::Terminal);
        let level = std::fs::read_to_string(pin.join("value")).unwrap();
        assert_eq!(level, if write_failure { "1" } else { "0" });
        assert!(set.runtime.io.terminal.load(Ordering::SeqCst));
        assert!(PreparedBoardEnable::assert_checked(&mut set.runtime).is_err());
        let feed = watchdog_events();
        assert_eq!(feed, ["set-timeout", "kick", "kick", "kick"]);
        // Cross the next real feed tick with new progress. Neither the feed
        // gate nor the single writer may reopen after the terminal decision.
        liveness.mark_progress();
        tokio::time::sleep(Duration::from_millis(5500)).await;
        assert_eq!(feed, watchdog_events());
        assert!(rx.try_recv().is_err());
        assert!(PreparedBoardEnable::assert_checked(&mut set.runtime).is_err());
        println!(
            "B3_THREADED_STALL {}",
            serde_json::json!({
                "write_failure":write_failure, "mining_us":mining.as_micros() as u64,
                "cut_return_us":attempted.as_micros() as u64, "late_progress_checked_us":start.elapsed().as_micros() as u64,
                "software_cut_confirmed":confirmed, "ordinary_gpio65":level, "watchdog_kicks":3,
                "worker":"soc-safety-watchdog", "owner_high_revoked":true
            })
        );
    }

    tokio::join!(stall(false), stall(true));
}

/// The WP-03 namespace can supervise this very same child with the installed
/// session latch. A SIGKILL cannot run an in-process panic hook or destructor.
#[cfg(all(test, target_os = "linux"))]
#[test]
fn b3_bb_process_loss_after_gpio65_arming() {
    use crate::runtime::watchdog_feed_gate::WatchdogFeedGateOwner;
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::process::ExitStatusExt;
    const NAME: &str = "am3_bb_mining::tests::b3_bb_process_loss_after_gpio65_arming";
    const CHILD: &str = "b3_armed_gpio65_fixture_child";
    const FIXTURE: &[u8] = b"B3 ordinary GPIO65 process-loss fixture\n";
    if std::env::args().any(|arg| arg == CHILD) {
        let root = std::env::current_dir().unwrap();
        assert!(root.starts_with(std::env::temp_dir()) || root == Path::new("/case/gpio"));
        assert_eq!(std::fs::read(root.join("b3-ordinary-gpio")).unwrap(), FIXTURE);
        assert!(root.join("gpio65").symlink_metadata().unwrap().is_dir());
        for f in ["export", "gpio65/active_low", "gpio65/direction", "gpio65/value"] {
            assert!(root.join(f).symlink_metadata().unwrap().is_file());
        }
        let feed = WatchdogFeedGateOwner::new();
        let mut set = am3_bb_prepare_board_cutoff_set_at_with_direction_readback(
            &root, 65, true, |_| Ok("out".to_owned()),
            Am3BbRetainedReadbackMode::OrdinaryFileFixture,
        ).unwrap();
        assert_eq!(std::fs::read_to_string(root.join("gpio65/value")).unwrap().trim(), "0");
        arm_am3_bb_teardown(&test_platform(), 0, set.panic, feed.stop_signal()).unwrap();
        PreparedBoardEnable::assert_checked(&mut set.runtime).unwrap();
        assert_eq!(std::fs::read_to_string(root.join("gpio65/value")).unwrap().trim(), "1");
        let note = root.join("b3-armed-ready.tmp");
        std::fs::write(&note, std::process::id().to_string()).unwrap();
        std::fs::rename(note, root.join("b3-armed-ready")).unwrap();
        std::thread::sleep(Duration::from_secs(30));
        panic!("the process-loss fixture was not killed within its deadline");
    }

    let parent = TempGpioRoot::new();
    let private = parent.path().join("armed-loss");
    std::fs::DirBuilder::new().mode(0o700).create(&private).unwrap();
    let root = TempGpioRoot(private);
    std::fs::write(root.path().join("export"), b"").unwrap();
    let pin = root.add_gpio(65);
    std::fs::write(root.path().join("b3-ordinary-gpio"), FIXTURE).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--skip", CHILD, "--test-threads=1"])
        .current_dir(root.path())
        .stdout(std::process::Stdio::null())
        .spawn().unwrap();
    let start = Instant::now();
    let ready = root.path().join("b3-armed-ready");
    let id = child.id().to_string();
    let seen = loop {
        if std::fs::read_to_string(&ready).ok().as_deref() == Some(id.as_str()) {
            break true;
        }
        if child.try_wait().unwrap().is_some() || start.elapsed() >= Duration::from_secs(10) {
            break false;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let before = std::fs::read_to_string(pin.join("value")).unwrap();
    let killed = start.elapsed();
    let kill = child.kill();
    let exit = child.wait().unwrap();
    assert!(seen, "terminated fixture did not publish its pre-armed owner");
    kill.unwrap();
    assert_eq!(exit.signal(), Some(libc::SIGKILL));
    assert_eq!(before.trim(), "1");
    assert_eq!(std::fs::read_to_string(pin.join("value")).unwrap().trim(), "1");
    println!("B3_ARMED_PROCESS_LOSS {}", serde_json::json!({
        "owner_pid": child.id(), "signal": libc::SIGKILL, "gpio65_before":"1", "gpio65_after_exit":"1",
        "kill_us":killed.as_micros() as u64, "observed_death_us":start.elapsed().as_micros() as u64
    }));
}
