//! Ordinary thread/channel fixtures; no hardware paths or native drivers.
use super::*;
use super::super::{SerialRuntimeThreads, NoPicSerialThreadSlot,
    SerialRouteDomains, ExactSerialRoute,
    SafetyWatchdogOwner};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Default)]
struct Fixture {
    block_sample: AtomicBool,
    block_command: AtomicBool,
    entered: AtomicBool,
    released: Mutex<bool>,
    wake: Condvar,
    calls: AtomicUsize,
    pwm: Mutex<u8>,
    fail_command: AtomicBool,
    available: AtomicBool,
}
impl Fixture {
    fn healthy() -> Arc<Self> {
        Arc::new(Self { available: AtomicBool::new(true), ..Self::default() })
    }
    fn block(&self, active: bool) {
        if active {
            self.entered.store(true, Ordering::Release);
            let mut released = self.released.lock().unwrap();
            while !*released { released = self.wake.wait(released).unwrap(); }
        }
    }
    fn release(&self) { *self.released.lock().unwrap() = true; self.wake.notify_all(); }
}
impl FanAccess for Fixture {
    fn set_speed(&self, pwm: u8) { *self.pwm.lock().unwrap() = pwm; }
    fn set_speed_checked(&self, pwm: u8) -> dcentrald_hal::Result<FanCommandReceipt> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.block(self.block_command.load(Ordering::Acquire));
        if self.fail_command.load(Ordering::Acquire) {
            return Err(dcentrald_hal::HalError::Fan("fixture command error".into()));
        }
        self.set_speed(pwm);
        FanCommandReceipt::from_matching_readback(pwm, self.get_speed_pwm())
    }
    fn get_speed_pwm(&self) -> u8 { *self.pwm.lock().unwrap() }
    fn get_rpm(&self) -> u32 { 2_400 }
    fn get_per_fan_rpm(&self) -> Vec<(u8, u32)> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.block(self.block_sample.load(Ordering::Acquire));
        vec![(0, 2_400), (1, 2_500)]
    }
    fn fan_count(&self) -> u8 { 2 }
    fn tach_available(&self) -> bool { self.available.load(Ordering::Acquire) }
}
/// Unwind-safe fixture release prevents a failed assertion leaving a native
/// test worker permanently blocked. Native completion is still checked below.
struct Release(Arc<Fixture>);
impl Drop for Release { fn drop(&mut self) { self.0.release(); } }
async fn entered(fixture: &Fixture) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !fixture.entered.load(Ordering::Acquire) { tokio::task::yield_now().await; }
    }).await.expect("fixture native operation started");
}
async fn join_owner(owner: &mut PreWatchdogFanIo) {
    owner.final_stop();
    let handle = owner.handle.take().expect("test retains original handle");
    tokio::time::timeout(Duration::from_secs(2), async {
        while !handle.is_finished() { tokio::task::yield_now().await; }
    }).await.expect("released original worker finishes");
    handle.join().unwrap();
}
fn combined_frame(ticket: Ticket) -> Option<CoolingContinuation> {
    Some(CoolingContinuation::Am2Combined { ticket, observation: super::super::Am2ThermalObservation {
        temp_c: 40.0, source: crate::s19j_hybrid_mining::Am2ThermalSource::DspicBoardSensor,
    } })
}
fn command_frame(ticket: Ticket) -> Option<CoolingContinuation> {
    Some(CoolingContinuation::NoPicCommand { ticket,
        finish: NoPicCommandFinish::Healthy { airflow_healthy: true } })
}

#[tokio::test]
async fn owned_startup_command_and_sample_use_one_worker_and_real_receipt() {
    let fixture = Fixture::healthy();
    let mut owner = PreWatchdogFanIo::start(fixture.clone(), CancellationToken::new()).unwrap();
    let io = owner.client();
    let completion = io.request_startup(Operation::CommandAndSample(30), &CancellationToken::new()).await.unwrap();
    assert_eq!(completion.command.unwrap().observed_pwm(), 30);
    let sample = completion.sample.unwrap();
    assert!(sample.available); assert_eq!(sample.expected_channels, 2);
    assert_eq!(sample.readings, [(0, 2400), (1, 2500)]);
    assert!(completion.ticket.issued_at <= completion.started_at);
    assert!(completion.started_at <= completion.completed_at);
    assert!(completion.completed_at < completion.ticket.deadline);
    assert_eq!(fixture.calls.load(Ordering::Acquire), 2);
    assert!(io.idle());
    join_owner(&mut owner).await;
}

#[tokio::test]
async fn pending_inflight_and_unconsumed_reply_both_refuse_another_request() {
    let fixture = Fixture::healthy(); let _release = Release(fixture.clone());
    fixture.block_sample.store(true, Ordering::Release);
    let mut owner = PreWatchdogFanIo::start(fixture.clone(), CancellationToken::new()).unwrap();
    let io = owner.client(); let ticket = io.submit(Operation::Sample, Duration::from_secs(2)).unwrap();
    entered(&fixture).await;
    assert!(io.submit(Operation::Command(20), FAN_IO_DEADLINE).is_err());
    fixture.release();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if io.shared.state.lock().unwrap().reply.is_some() { break; }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    assert!(io.submit(Operation::Sample, FAN_IO_DEADLINE).is_err());
    assert!(io.poll(ticket, Instant::now()).unwrap().is_some());
    assert!(io.idle()); assert_eq!(fixture.calls.load(Ordering::Acquire), 1);
    join_owner(&mut owner).await;
}

#[tokio::test]
async fn runtime_outer_select_can_observe_actor_terminal_while_capture_is_blocked() {
    let fixture = Fixture::healthy(); let _release = Release(fixture.clone());
    fixture.block_sample.store(true, Ordering::Release);
    let mut owner = PreWatchdogFanIo::start(fixture.clone(), CancellationToken::new()).unwrap();
    let io = owner.client(); let ticket = io.submit(Operation::CommandAndSample(30), FAN_IO_DEADLINE).unwrap();
    entered(&fixture).await;
    let frame = combined_frame(ticket); // Same AM2 runtime request/frame path.
    let mut timer = tokio::time::interval(FAN_IO_POLL);
    let (actor_tx, mut actor_rx) = tokio::sync::mpsc::unbounded_channel();
    actor_tx.send("terminal heartbeat failure").unwrap();
    let event = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            tokio::select! {
                result = poll_cooling_tick(&mut timer, &frame, Some(&io)) => {
                    assert!(result.unwrap().is_none());
                }
                exit = actor_rx.recv() => break exit.unwrap(),
            }
        }
    }).await.unwrap();
    assert_eq!(event, "terminal heartbeat failure");
    assert_eq!(fixture.calls.load(Ordering::Acquire), 2);
    assert!(!io.idle()); fixture.release(); join_owner(&mut owner).await;
}

#[tokio::test]
async fn runtime_outer_select_observes_shutdown_without_waiting_for_command() {
    let fixture = Fixture::healthy(); let _release = Release(fixture.clone());
    fixture.block_command.store(true, Ordering::Release);
    let mut owner = PreWatchdogFanIo::start(fixture.clone(), CancellationToken::new()).unwrap();
    let io = owner.client(); let ticket = io.submit(Operation::Command(20), FAN_IO_DEADLINE).unwrap();
    entered(&fixture).await; let frame = command_frame(ticket);
    let shutdown = CancellationToken::new(); shutdown.cancel();
    let mut timer = tokio::time::interval(FAN_IO_POLL);
    tokio::time::timeout(Duration::from_millis(500), async {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => io.close_ordinary(),
            _ = poll_cooling_tick(&mut timer, &frame, Some(&io)) => panic!("shutdown must remain selectable"),
        }
    }).await.unwrap();
    assert!(io.poll(ticket, Instant::now()).is_err());
    fixture.release(); join_owner(&mut owner).await;
}

#[tokio::test]
async fn expiration_retains_pending_and_rejects_late_healthy_completion() {
    let fixture = Fixture::healthy(); let _release = Release(fixture.clone());
    fixture.block_command.store(true, Ordering::Release);
    let mut owner = PreWatchdogFanIo::start(fixture.clone(), CancellationToken::new()).unwrap();
    let io = owner.client(); let ticket = io.submit(Operation::Command(30), Duration::from_millis(80)).unwrap();
    entered(&fixture).await;
    let frame = command_frame(ticket); let mut timer = tokio::time::interval(Duration::from_millis(10));
    tokio::time::timeout(Duration::from_secs(1), async {
        loop { if poll_cooling_tick(&mut timer, &frame, Some(&io)).await.is_err() { break; } }
    }).await.unwrap();
    assert!(io.shared.state.lock().unwrap().pending.is_some());
    assert!(!io.idle()); assert!(io.submit(Operation::Sample, FAN_IO_DEADLINE).is_err());
    fixture.release();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(io.poll(ticket, Instant::now()).is_err());
    assert!(io.shared.state.lock().unwrap().pending.is_some());
    assert_eq!(fixture.calls.load(Ordering::Acquire), 1);
    join_owner(&mut owner).await;
}

#[tokio::test]
async fn startup_shutdown_returns_with_original_native_handle_still_outstanding() {
    let fixture = Fixture::healthy(); let _release = Release(fixture.clone());
    fixture.block_sample.store(true, Ordering::Release);
    let mut owner = PreWatchdogFanIo::start(fixture.clone(), CancellationToken::new()).unwrap();
    let io = owner.client(); let shutdown = CancellationToken::new();
    let requesting = io.request_startup(Operation::Sample, &shutdown);
    tokio::pin!(requesting);
    tokio::select! {
        _ = entered(&fixture) => {},
        _ = &mut requesting => panic!("blocked fixture cannot complete startup"),
    }
    shutdown.cancel();
    assert!(tokio::time::timeout(Duration::from_millis(500), &mut requesting).await.unwrap().is_err());
    assert!(!owner.handle.as_ref().unwrap().is_finished());
    assert!(io.shared.state.lock().unwrap().pending.is_some());
    fixture.release(); join_owner(&mut owner).await;
}

#[tokio::test]
async fn command_error_keeps_slot_occupied_and_never_returns_sample_evidence() {
    let fixture = Fixture::healthy(); fixture.fail_command.store(true, Ordering::Release);
    let mut owner = PreWatchdogFanIo::start(fixture.clone(), CancellationToken::new()).unwrap();
    let io = owner.client();
    assert!(io.request_startup(Operation::CommandAndSample(30), &CancellationToken::new()).await.is_err());
    assert_eq!(fixture.calls.load(Ordering::Acquire), 1);
    assert!(io.shared.state.lock().unwrap().pending.is_some());
    assert!(io.submit(Operation::Sample, FAN_IO_DEADLINE).is_err());
    join_owner(&mut owner).await;
}

#[tokio::test]
async fn shared_cancel_rejects_ordinary_commands_and_final_stop_ends_idle_owner() {
    let fixture = Fixture::healthy(); let cancellation = CancellationToken::new();
    let mut owner = PreWatchdogFanIo::start(fixture.clone(), cancellation.clone()).unwrap();
    let io = owner.client(); cancellation.cancel();
    assert!(io.submit(Operation::Command(30), FAN_IO_DEADLINE).is_err());
    // The private post-cut variant's worker behavior is checked here; this test
    // does not fabricate the production checked-cut receipt or admit hardware.
    let ticket = io.submit(Operation::QuietAfterCheckedCut(30), FAN_IO_DEADLINE).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop { if io.poll(ticket, Instant::now()).unwrap().is_some() { break; } tokio::task::yield_now().await; }
    }).await.unwrap();
    assert_eq!(*fixture.pwm.lock().unwrap(), 30);
    assert!(io.submit(Operation::Command(20), FAN_IO_DEADLINE).is_err());
    assert!(io.submit(Operation::QuietAfterCheckedCut(31), FAN_IO_DEADLINE).is_err());
    join_owner(&mut owner).await;
    assert!(io.submit(Operation::QuietAfterCheckedCut(30), FAN_IO_DEADLINE).is_err());
}

#[tokio::test]
async fn sequence_never_wraps_and_matching_issued_identity_is_required() {
    let fixture = Fixture::healthy();
    let mut owner = PreWatchdogFanIo::start(fixture, CancellationToken::new()).unwrap();
    let io = owner.client(); io.shared.state.lock().unwrap().next_sequence = u64::MAX;
    assert!(io.submit(Operation::Sample, FAN_IO_DEADLINE).is_err());
    assert!(io.shared.state.lock().unwrap().pending.is_none());
    io.shared.state.lock().unwrap().next_sequence = 0;
    let ticket = io.submit(Operation::Sample, FAN_IO_DEADLINE).unwrap();
    let wrong = Ticket { sequence: ticket.sequence + 1, ..ticket };
    assert!(io.poll(wrong, Instant::now()).is_err());
    assert!(io.poll(ticket, Instant::now()).is_err(), "wrong identity failure is permanent even for the correct next poll");
    assert!(io.shared.state.lock().unwrap().pending.is_some());
    assert!(!io.idle());
    join_owner(&mut owner).await;
}

#[tokio::test]
async fn prewatchdog_transfer_is_once_and_preserves_same_handle_and_cancellation() {
    let fixture = Fixture::healthy(); let mut threads = SerialRuntimeThreads::new();
    let io = threads.bind_fan_io(fixture.clone()).unwrap();
    io.request_startup(Operation::Sample, &CancellationToken::new()).await.unwrap();
    let original_id = threads.fan_io.as_ref().unwrap().handle.as_ref().unwrap().thread().id();
    let mut watchdog = SafetyWatchdogOwner::inert_for_pre_hardware_test();
    let mut domains = SerialRouteDomains::claim(&mut watchdog, ExactSerialRoute::NoPic).unwrap();
    threads.activate_nopic(domains.take_nopic_actor_owner().unwrap()).unwrap();
    assert!(threads.fan_io.as_ref().unwrap().transferred);
    assert!(threads.fan_io.as_ref().unwrap().handle.is_none());
    assert!(threads.fan_io.as_mut().unwrap().transfer().is_err());
    // Compare the actual executing worker's identity with the original native
    // handle; a replacement thread/client cannot satisfy this join.
    assert_eq!(io.shared.state.lock().unwrap().native_id, Some(original_id));
    assert!(Arc::ptr_eq(&threads.bind_fan_io(fixture).unwrap().shared, &io.shared));
    let (serial, _api) = domains.begin_closeout().unwrap().split_for_closeout();
    let mut serial = serial.complete(Duration::from_secs(1), "fan transfer fixture").await.unwrap();
    let admission = serial.take_actor_closeout_admission().unwrap();
    let stop = threads.stop_and_join(Duration::from_secs(1), Some(admission)).await;
    let receipt = stop.into_nopic_receipt().unwrap();
    assert!(receipt.joined(NoPicSerialThreadSlot::FanIo));
    assert!(io.shared.cancellation.is_cancelled());
}

#[tokio::test]
async fn blocked_original_worker_prevents_clean_runtime_closeout() {
    let fixture = Fixture::healthy(); let _release = Release(fixture.clone());
    fixture.block_sample.store(true, Ordering::Release);
    let mut threads = SerialRuntimeThreads::new(); let io = threads.bind_fan_io(fixture.clone()).unwrap();
    let mut watchdog = SafetyWatchdogOwner::inert_for_pre_hardware_test();
    let mut domains = SerialRouteDomains::claim(&mut watchdog, ExactSerialRoute::NoPic).unwrap();
    threads.activate_nopic(domains.take_nopic_actor_owner().unwrap()).unwrap();
    io.submit(Operation::Sample, FAN_IO_DEADLINE).unwrap(); entered(&fixture).await;
    let (serial, _api) = domains.begin_closeout().unwrap().split_for_closeout();
    let mut serial = serial.complete(Duration::from_secs(1), "blocked owner fixture").await.unwrap();
    let admission = serial.take_actor_closeout_admission().unwrap();
    let stop = threads.stop_and_join(Duration::from_millis(30), Some(admission)).await;
    assert!(stop.any_timed_out()); assert!(stop.into_nopic_receipt().is_err());
    assert!(io.shared.state.lock().unwrap().final_stop);
    assert!(!io.shared.state.lock().unwrap().exited);
    assert!(!io.idle()); fixture.release();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !io.shared.state.lock().unwrap().exited { tokio::task::yield_now().await; }
    }).await.unwrap();
}

#[tokio::test]
async fn early_pending_closeout_final_stops_and_joins_same_owner_without_exact_admission() {
    let fixture = Fixture::healthy(); let mut threads = SerialRuntimeThreads::new();
    let io = threads.bind_fan_io(fixture).unwrap();
    let stop = threads.stop_and_join(Duration::from_secs(1), None).await;
    assert!(!stop.any_timed_out());
    assert!(io.shared.state.lock().unwrap().final_stop);
    assert!(io.shared.state.lock().unwrap().exited);
}

#[tokio::test]
async fn track1_excludes_fan_io_and_native_route_cannot_activate_without_owner() {
    let mut watchdog = SafetyWatchdogOwner::inert_for_pre_hardware_test();
    let admission = watchdog.claim_serial_route_scope(
        crate::runtime::safety_watchdog::SerialWatchdogComposition::S19kTrack1).unwrap();
    let (_scope, owner, _expectation) = admission.into_s19k_track1_parts().unwrap();
    let mut threads = SerialRuntimeThreads::new(); threads.activate_s19k_track1(owner).unwrap();
    assert!(threads.fan_io_client().is_none());
    assert!(threads.bind_fan_io(Fixture::healthy()).is_err());
    let mut native_watchdog = SafetyWatchdogOwner::inert_for_pre_hardware_test();
    let admission = native_watchdog.claim_serial_route_scope(
        crate::runtime::safety_watchdog::SerialWatchdogComposition::NoPic).unwrap();
    let (_scope, owner, _expectation) = admission.into_nopic_parts().unwrap();
    assert!(SerialRuntimeThreads::new().activate_nopic(owner).is_err());
}

#[tokio::test]
async fn owned_airflow_envelope_consumes_actual_startup_path_and_preserves_ceiling() {
    let fixture = Fixture::healthy(); let mut owner = PreWatchdogFanIo::start(fixture.clone(), CancellationToken::new()).unwrap();
    let mut safety = super::super::FanTachSafety::with_minimum_credible_rpm(
        super::super::DEFAULT_FAN_BELOW_MINIMUM_FAILURE_TICKS,
        dcentrald_hal::platform::amlogic::REQUIRED_AIRFLOW_MIN_RPM);
    let receipt = super::super::admit_fan_airflow_envelope_owned(
        &owner.client(), &CancellationToken::new(), &mut safety, 10, 30).await.unwrap();
    assert_eq!(receipt.observed_pwm(), 30);
    assert_eq!(*fixture.pwm.lock().unwrap(), 30);
    // Max command/sample, min command/sample, final max command.
    assert_eq!(fixture.calls.load(Ordering::Acquire), 5);
    join_owner(&mut owner).await;
}

#[tokio::test]
async fn fresh_availability_loss_is_delivered_after_sampling_without_cached_rpm_admission() {
    let fixture = Fixture::healthy(); let mut owner = PreWatchdogFanIo::start(fixture.clone(), CancellationToken::new()).unwrap();
    let io = owner.client();
    let first = io.request_startup(Operation::Sample, &CancellationToken::new()).await.unwrap();
    assert!(first.sample.unwrap().available);
    fixture.available.store(false, Ordering::Release);
    let next = io.request_startup(Operation::Sample, &CancellationToken::new()).await.unwrap();
    let sample = next.sample.unwrap(); assert!(!sample.available);
    let mut safety = super::super::FanTachSafety::with_minimum_credible_rpm(
        super::super::DEFAULT_FAN_BELOW_MINIMUM_FAILURE_TICKS,
        dcentrald_hal::platform::amlogic::REQUIRED_AIRFLOW_MIN_RPM);
    let state = safety.observe_required_airflow(sample.available, 30, sample.expected_channels, &sample.rpms());
    assert_eq!(super::super::nopic_fan_loop_disposition(&state), super::super::NoPicFanLoopDisposition::SafeOffAndStop);
    assert_eq!(fixture.calls.load(Ordering::Acquire), 2);
    join_owner(&mut owner).await;
}

#[tokio::test]
async fn follow_on_command_cannot_refresh_the_original_sample_deadline() {
    let fixture = Fixture::healthy(); let _release = Release(fixture.clone());
    let mut owner = PreWatchdogFanIo::start(fixture.clone(), CancellationToken::new()).unwrap();
    let io = owner.client();
    let first = io.submit(Operation::Sample, Duration::from_millis(300)).unwrap();
    let sample = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(completion) = io.poll(first, Instant::now()).unwrap() { break completion; }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    fixture.block_command.store(true, Ordering::Release);
    let command = io.submit_until(Operation::Command(30), sample.ticket.deadline).unwrap();
    assert_eq!(command.deadline, first.deadline);
    entered(&fixture).await;
    let frame = command_frame(command); let mut timer = tokio::time::interval(Duration::from_millis(10));
    tokio::time::timeout(Duration::from_secs(1), async {
        loop { if poll_cooling_tick(&mut timer, &frame, Some(&io)).await.is_err() { break; } }
    }).await.unwrap();
    assert!(io.shared.state.lock().unwrap().pending.is_some());
    assert!(!io.idle()); fixture.release(); join_owner(&mut owner).await;
}

#[tokio::test]
async fn poll_rechecks_real_time_after_mutex_delay_instead_of_trusting_old_caller_time() {
    let fixture = Fixture::healthy(); let mut owner = PreWatchdogFanIo::start(fixture, CancellationToken::new()).unwrap();
    let io = owner.client(); let ticket = io.submit(Operation::Sample, Duration::from_millis(300)).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if io.shared.state.lock().unwrap().reply.is_some() { break; }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    let caller_now = Instant::now(); assert!(caller_now < ticket.deadline);
    let shared = io.shared.clone(); let (held_tx, held_rx) = std::sync::mpsc::sync_channel(1);
    let holder = std::thread::spawn(move || {
        let _held = shared.state.lock().unwrap(); held_tx.send(()).unwrap();
        std::thread::sleep(ticket.deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(30));
    });
    held_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(io.poll(ticket, caller_now).is_err()); holder.join().unwrap();
    assert!(io.shared.state.lock().unwrap().pending.is_some());
    assert!(!io.idle()); join_owner(&mut owner).await;
}

#[tokio::test]
async fn accepted_completion_cannot_publish_liveness_after_its_original_deadline() {
    let fixture = Fixture::healthy(); let mut owner = PreWatchdogFanIo::start(fixture, CancellationToken::new()).unwrap();
    let io = owner.client(); let ticket = io.submit(Operation::Command(30), Duration::from_millis(300)).unwrap();
    let completion = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(completion) = io.poll(ticket, Instant::now()).unwrap() { break completion; }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    io.require_fresh_completion(&completion).unwrap();
    tokio::time::sleep_until(tokio::time::Instant::from_std(ticket.deadline + Duration::from_millis(20))).await;
    assert!(io.require_fresh_ticket(completion.ticket).is_err());
    assert!(io.submit(Operation::QuietAfterCheckedCut(30), FAN_IO_DEADLINE).is_err());
    join_owner(&mut owner).await;
}

#[test]
fn actual_shutdown_requires_checked_cut_before_quiet_and_never_spawns_after_join() {
    let source = include_str!("serial_mining.rs");
    let run = source.split("pub async fn run(&mut self)").nth(1).unwrap();
    let cut = run.find("\"NoPic operator-stop first-stage safe-off\"").unwrap();
    let quiet = run[cut..].find("io.try_quiet_after_checked_cut(&timed.value,").unwrap() + cut;
    let join = run[quiet..].find(".stop_and_join(").unwrap() + quiet;
    assert!(cut < quiet && quiet < join);
    assert!(run[cut..quiet].contains("first_stage_result.as_ref()"));
    assert!(!run[join..].contains("fan.set_speed_checked("));
    assert!(run.contains("_ = dispatch_timer.tick(), if cooling_continuation.is_none()"));
    assert!(run.contains("_ = mining_sync_timer.tick(), if cooling_continuation.is_none()"));
    assert!(run.contains("Some(job) = job_rx.recv(), if cooling_continuation.is_none()"));
}

#[tokio::test]
async fn already_requested_shutdown_precedes_ready_fan_completions_in_production_select() {
    // Pin consumption by the real outer loop, rather than testing an unused
    // helper with a different order from the deployed serial select.
    let source = include_str!("serial_mining.rs");
    let production = source.split("\n#[cfg(test)]\nmod tests {").next().unwrap();
    let outer = production.split("let serial_fan_io = runtime_threads.fan_io_client();").nth(1).unwrap();
    assert_eq!(outer.matches("serial_fan_io::serial_shutdown_first_select!").count(), 1);
    assert!(outer.contains("shutdown = &self.shutdown;"));

    for operation in [Operation::Command(20), Operation::CommandAndSample(30)] {
        let fixture = Fixture::healthy();
        // Process shutdown and the worker cancellation owner are intentionally
        // distinct, exactly as in SerialRuntimeThreads and SerialMining::run.
        let mut owner = PreWatchdogFanIo::start(fixture.clone(), CancellationToken::new()).unwrap();
        let io = owner.client();
        let ticket = io.submit(operation, FAN_IO_DEADLINE).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if io.shared.state.lock().unwrap().reply.is_some() { break; }
                tokio::task::yield_now().await;
            }
        }).await.expect("healthy native reply must be ready before shutdown selection");
        {
            let state = io.shared.state.lock().unwrap();
            let reply = state.reply.as_ref().unwrap();
            assert!(reply.result.is_ok());
            assert_eq!(reply.ticket, ticket);
            assert_eq!(state.pending, Some(ticket));
            assert!(Instant::now() < ticket.deadline);
        }
        let frame = match operation {
            Operation::Command(_) => command_frame(ticket),
            Operation::CommandAndSample(_) => combined_frame(ticket),
            _ => unreachable!(),
        };
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        assert!(!io.shared.cancellation.is_cancelled());
        // Tokio intervals have an immediately ready initial tick. Together
        // with the verified unconsumed reply, both selection arms are ready.
        let mut timer = tokio::time::interval(FAN_IO_POLL);
        let calls_before = fixture.calls.load(Ordering::Acquire);
        let pwm_before = *fixture.pwm.lock().unwrap();
        let mut stopped = false;
        let mut consumed = false;
        let mut enqueued = false;
        let mut liveness = 0u64;
        serial_shutdown_first_select! {
            shutdown = &shutdown;
            on_shutdown = { stopped = true; };
            result = poll_cooling_tick(&mut timer, &frame, Some(&io)) => {
                let completion = result.unwrap().expect("healthy reply was already ready");
                io.require_fresh_completion(&completion).unwrap();
                consumed = true;
                enqueued = io.submit(Operation::Command(30), FAN_IO_DEADLINE).is_ok();
                liveness += 1;
            }
        }
        assert!(stopped);
        assert!(!consumed);
        assert!(!enqueued);
        assert_eq!(liveness, 0);
        assert_eq!(fixture.calls.load(Ordering::Acquire), calls_before);
        assert_eq!(*fixture.pwm.lock().unwrap(), pwm_before);
        {
            let state = io.shared.state.lock().unwrap();
            assert_eq!(state.pending, Some(ticket));
            assert_eq!(state.next_sequence, ticket.sequence);
            assert!(state.reply.is_some());
        }
        join_owner(&mut owner).await;
    }
}
