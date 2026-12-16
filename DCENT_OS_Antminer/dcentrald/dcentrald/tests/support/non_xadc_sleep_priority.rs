// Shared production-wrapper regression with injected NoPic I/O callbacks.
// No GPIO/MMIO/PIC/fan/durable-write or electrical-off authority is exercised.
use super::*;
use dcentrald_thermal::curtailment::{CurtailmentController, CurtailmentState};
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Ordinary(CurtailmentState, bool),
    BeforeCut,
    TerminalCutRefused,
    Fan(u8),
    PersistenceWorkerExited,
}

#[derive(Clone, Copy)]
struct Case {
    state: CurtailmentState,
    has_xadc: bool,
    no_pic: bool,
    xadc_measured: bool,
    already_blind: bool,
    fresh_board: bool,
    elapsed_seconds: &'static [u32],
    ordinary_cut_succeeds: bool,
}

struct Outcome {
    missing_since_seconds: Option<u64>,
    active_visibility_expired: Option<bool>,
    state: CurtailmentState,
    terminal: bool,
    ordinary_count: usize,
    events: Vec<Event>,
}

fn controller_in(state: CurtailmentState) -> CurtailmentController {
    let mut controller = CurtailmentController::new();
    if state != CurtailmentState::Active { assert!(controller.enter_sleep()); }
    if matches!(state, CurtailmentState::Sleeping | CurtailmentState::Waking) {
        controller.sleep_complete();
    }
    if state == CurtailmentState::Waking { assert!(controller.wake()); }
    assert_eq!(controller.state(), state);
    controller
}

async fn exercise(case: Case, skip: bool) -> std::result::Result<Outcome, String> {
    let mut controller = controller_in(case.state);
    let origin = Instant::now();
    let mut visibility = ThermalVisibility::default();
    if case.already_blind {
        assert!(!visibility.expired(origin, false));
    }
    let pic_type = if case.no_pic { PicType::NoPic } else { PicType::Pic16F1704 };
    let bits = std::sync::atomic::AtomicU32::new(40.0f32.to_bits());
    let seen = std::sync::atomic::AtomicU32::new(if case.fresh_board { 100 } else { 1 });
    let latch = AtomicBool::new(false);
    let admission = WorkDispatchAdmissionPublication::new();
    admission.publish_admitted();
    let feed_owner = WatchdogFeedGateOwner::new();
    let feed_gate = feed_owner.gate();
    let lifecycle = CancellationToken::new();
    let events = Arc::new(Mutex::new(Vec::new()));
    let violations = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut terminal = None;

    for &elapsed in case.elapsed_seconds {
        // The actual assembler retains the same fallback under both flags;
        // it creates neither real board proof nor an exemption from THERMAL-8.
        if dcentrald_api_types::thermal_model::assemble_thermal_input(
            &[None], 45.0, skip, false,
        ) != [45.0] {
            violations.lock().unwrap().push("fallback policy changed".into());
        }
        let current = controller.state();
        let stop_feed = feed_owner.stop_signal();
        let ordinary_events = Arc::clone(&events);
        let before_events = Arc::clone(&events);
        let cut_events = Arc::clone(&events);
        let fan_events = Arc::clone(&events);
        let persistence_events = Arc::clone(&events);
        let before_errors = Arc::clone(&violations);
        let cut_errors = Arc::clone(&violations);
        let fan_errors = Arc::clone(&violations);
        let ordinary_controller = &mut controller;
        let ordinary_bits = &bits;
        let ordinary_seen = &seen;
        let step = curtailment_with_sensor_priority(
            || visibility.expired_during_curtailment(
                origin + Duration::from_secs(u64::from(elapsed)),
                current,
                case.has_xadc,
                pic_type,
                case.xadc_measured,
                || read_fresh_runtime_board_temperature(
                    || seen.load(Ordering::Acquire),
                    || bits.load(Ordering::Acquire),
                    100 + elapsed,
                ).is_some(),
            ),
            TerminalThermalGenerationContext {
                latch: &latch, admission: &admission, feed_stop: Some(&stop_feed),
                lifecycle_shutdown: &lifecycle, home_pwm: 100, profile_max_pwm: 100,
            },
            move || async move {
                // Only this ordinary I/O boundary is substituted. The actual
                // shared production wrapper chooses whether it is reachable.
                let mut cut_ok = false;
                match ordinary_controller.state() {
                    CurtailmentState::EnteringSleep => {
                        let injected_cut: std::result::Result<(), &str> =
                            if case.ordinary_cut_succeeds { Ok(()) }
                            else { Err("injected ordinary NoPic cutoff refusal") };
                        cut_ok = injected_cut.is_ok();
                        if cut_ok {
                            ordinary_bits.store(0, Ordering::Release);
                            ordinary_seen.store(0, Ordering::Release);
                            ordinary_controller.sleep_complete();
                        }
                    }
                    CurtailmentState::Sleeping => {
                        ordinary_bits.store(0, Ordering::Release);
                        ordinary_seen.store(0, Ordering::Release);
                    }
                    CurtailmentState::Waking if case.no_pic => {
                        // Existing NoPic wake refusal; no enable or completion.
                    }
                    CurtailmentState::Waking => ordinary_controller.wake_complete(),
                    CurtailmentState::Active => {}
                }
                ordinary_events.lock().unwrap().push(Event::Ordinary(current, cut_ok));
                if current == CurtailmentState::Active {
                    ThermalCurtailmentStep::Active
                } else { ThermalCurtailmentStep::Continue }
            },
            || {
                if !thermal_emergency_active(&latch) || admission.allow_work_commit()
                    || !admission.is_terminally_revoked() || feed_owner.is_terminally_closed()
                    || lifecycle.is_cancelled() {
                    before_errors.lock().unwrap().push("revoke-before-cut boundary violated".into());
                }
                before_events.lock().unwrap().push(Event::BeforeCut);
            },
            async {
                if !thermal_emergency_active(&latch) || admission.allow_work_commit()
                    || !admission.is_terminally_revoked() || feed_owner.is_terminally_closed()
                    || lifecycle.is_cancelled() {
                    cut_errors.lock().unwrap().push("cut/feed/lifecycle order violated".into());
                }
                // Deliberately unconfirmed cut: no electrical SafeOff proof.
                let injected_cut: std::result::Result<(), &str> =
                    Err("injected terminal NoPic cutoff refusal");
                if injected_cut.is_err() {
                    cut_events.lock().unwrap().push(Event::TerminalCutRefused);
                }
            },
            |pwm| {
                if !feed_owner.is_terminally_closed() || !lifecycle.is_cancelled()
                    || !admission.is_terminally_revoked() || !thermal_emergency_active(&latch) {
                    fan_errors.lock().unwrap().push("fan preceded terminal handoff".into());
                }
                fan_events.lock().unwrap().push(Event::Fan(pwm));
            },
            || {
                let lockout = TerminalThermalLockout {
                    observed_unix_s: 1_800_000_000, source: ThermalLockoutSource::SensorBlind,
                    trigger_temp_milli_c: None, dangerous_temp_c: 75, hysteresis_c: 3,
                };
                let worker = tokio::task::spawn_blocking(move || -> Result<
                    dcentrald_common::atomic_file::AtomicWriteOutcome,
                > {
                    persistence_events.lock().unwrap().push(Event::PersistenceWorkerExited);
                    Err(anyhow::anyhow!("injected persistence refusal; no durability proof"))
                });
                (lockout, worker)
            },
        ).await;
        if let ThermalCurtailmentStep::Terminal(completed) = step {
            terminal = Some(completed);
            break;
        }
    }

    let terminal_seen = terminal.is_some();
    if let Some(mut completed) = terminal {
        // Positive path requires the real bounded await to have joined this
        // immediate worker. Always clean up a returned handle before errors.
        if let Some(mut worker) = completed.persistence_worker.take() {
            violations.lock().unwrap().push("bounded orchestrator left immediate worker unjoined".into());
            match tokio::time::timeout(Duration::from_secs(2), &mut worker).await {
                Ok(Ok(Err(_))) => {}
                Ok(other) => violations.lock().unwrap().push(format!("worker cleanup: {other:?}")),
                Err(_) => {
                    worker.abort();
                    let _ = worker.await;
                    violations.lock().unwrap().push("worker cleanup required abort".into());
                }
            }
        }
        if completed.disposition != ThermalCloseoutDisposition::FreshDaemonLifecycleRequired
            || completed.lockout.source != ThermalLockoutSource::SensorBlind
            || completed.lockout.trigger_temp_milli_c.is_some()
            || !completed.persistence_result.as_ref().err()
                .is_some_and(|e| e.to_string().contains("injected persistence refusal")) {
            violations.lock().unwrap().push("typed terminal/unmeasured/persistence result mismatch".into());
        }
        if !lifecycle.is_cancelled() || !feed_owner.is_terminally_closed()
            || !admission.is_terminally_revoked() || !thermal_emergency_active(&latch) {
            violations.lock().unwrap().push("terminal software authority remained open".into());
        }
        admission.publish_admitted();
        let mut kicks = 0;
        if admission.allow_work_commit() || feed_gate.try_kick(|| {
            kicks += 1; Ok::<(), ()>(())
        }) != Ok(WatchdogFeedOutcome::WithheldTerminal) || kicks != 0 {
            violations.lock().unwrap().push("old generation reopened work/feed".into());
        }
    } else if lifecycle.is_cancelled() || feed_owner.is_terminally_closed()
        || admission.is_terminally_revoked() || thermal_emergency_active(&latch) {
        violations.lock().unwrap().push("ordinary control lost software authority".into());
    }
    let observed = events.lock().unwrap().clone();
    let ordinary_count = observed.iter().filter(|e| matches!(e, Event::Ordinary(_, _))).count();
    let errors = violations.lock().unwrap();
    if !errors.is_empty() { return Err(errors.join("; ")); }
    let missing_since_seconds = visibility.missing_since.map(|time| time.duration_since(origin).as_secs());
    let active_visibility_expired = (case.state == CurtailmentState::Active).then(|| {
        // The active branch applies the same elapsed deadline after collecting
        // board proof. The curtailment check should have left this clock alone.
        let elapsed = *case.elapsed_seconds.last().unwrap();
        let board_proof = read_fresh_runtime_board_temperature(
            || seen.load(Ordering::Acquire),
            || bits.load(Ordering::Acquire),
            100 + elapsed,
        ).is_some();
        visibility.expired(origin + Duration::from_secs(u64::from(elapsed)), case.xadc_measured || board_proof)
    });
    Ok(Outcome {
        missing_since_seconds,
        active_visibility_expired,
        state: controller.state(),
        terminal: terminal_seen,
        ordinary_count,
        events: observed,
    })
}

fn pending_case() -> Case {
    Case {
        state: CurtailmentState::EnteringSleep,
        has_xadc: false,
        no_pic: true,
        xadc_measured: false,
        already_blind: true,
        fresh_board: false,
        elapsed_seconds: &[9, 10],
        ordinary_cut_succeeds: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_xadc_pending_sleep_counts_cutoff_refusal_then_terminally_hands_off() {
    for skip in [false, true] {
        let result = exercise(pending_case(), skip).await.expect("joined software fixture");
        assert_eq!(result.missing_since_seconds, Some(0));
        assert_eq!(result.active_visibility_expired, None);
        assert_eq!(result.state, CurtailmentState::EnteringSleep);
        assert!(result.terminal);
        assert_eq!(result.ordinary_count, 1);
        assert_eq!(result.events, [
            Event::Ordinary(CurtailmentState::EnteringSleep, false),
            Event::BeforeCut, Event::TerminalCutRefused, Event::Fan(30),
            Event::PersistenceWorkerExited,
        ]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn board_sleep_wrapper_preserves_sleep_wake_active_skip_and_xadc_delegation() {
    use CurtailmentState::{Active, EnteringSleep, Sleeping, Waking};
    let due = Case { elapsed_seconds: &[10], ..pending_case() };
    let xadc = Case { has_xadc: true, no_pic: false, ..due };
    // Case, start of blindness, ordinary callbacks, terminal, resulting state,
    // active-branch deadline.
    let cases = [
        (
            Case { already_blind: false, elapsed_seconds: &[0, 2, 5, 9], ..due },
            Some(0), 4, false, EnteringSleep, None,
        ),
        (
            Case { already_blind: false, elapsed_seconds: &[0, 1, 2, 3, 4], no_pic: false, ..due },
            Some(0), 4, true, EnteringSleep, None,
        ),
        (Case { fresh_board: true, ..due }, None, 1, false, EnteringSleep, None),
        (
            Case { state: Sleeping, elapsed_seconds: &[10, 12, 14, 17, 19, 30], ..due },
            None, 6, false, Sleeping, None,
        ),
        (
            Case { ordinary_cut_succeeds: true, elapsed_seconds: &[0, 2, 5, 9, 10, 15], ..due },
            None, 6, false, Sleeping, None,
        ),
        (Case { state: Waking, ..due }, Some(0), 0, true, Waking, None),
        (Case { state: Active, ..due }, Some(0), 1, false, Active, Some(true)),
        (Case { no_pic: false, ..due }, Some(0), 0, true, EnteringSleep, None),
        (xadc, Some(0), 0, true, EnteringSleep, None),
        (Case { state: Waking, ..xadc }, Some(0), 0, true, Waking, None),
        (Case { state: Waking, fresh_board: true, ..xadc }, None, 1, false, Active, None),
        (Case { state: Sleeping, xadc_measured: true, ..xadc }, None, 1, false, Sleeping, None),
        (Case { state: Active, ..xadc }, Some(0), 1, false, Active, Some(true)),
    ];
    for skip in [false, true] {
        for (case, missing_since, ordinary, terminal, state, active_expired) in cases {
            let outcome = exercise(case, skip).await.expect("all injected workers joined");
            assert_eq!(outcome.missing_since_seconds, missing_since);
            assert_eq!(outcome.ordinary_count, ordinary);
            assert_eq!(outcome.terminal, terminal);
            assert_eq!(outcome.state, state);
            assert_eq!(outcome.active_visibility_expired, active_expired);
        }
    }
}
