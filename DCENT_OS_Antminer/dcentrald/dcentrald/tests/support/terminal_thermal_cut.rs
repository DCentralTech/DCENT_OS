// Executes the shared production terminal-thermal ordering function. No HAL
// constructor, device, fan output or filesystem persistence is used here.
use super::*;
use crate::voltage_mailbox::{
    voltage_command_mailbox, VoltageCommandCompletion, VoltageMailboxCapacity,
    VoltageTryRecvError, DEFAULT_NORMAL_CAPACITY,
};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy)]
enum CutCase {
    Emergency,
    FanFailure,
}

impl CutCase {
    fn action(self) -> ThermalAction {
        match self {
            Self::Emergency => ThermalAction::EmergencyShutdown,
            Self::FanFailure => ThermalAction::FanFailure,
        }
    }

    fn source(self) -> ThermalLockoutSource {
        match self {
            Self::Emergency => ThermalLockoutSource::SocDie,
            Self::FanFailure => ThermalLockoutSource::FanFailure,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AuthoritySnapshot {
    thermal_latched: bool,
    work_admitted: bool,
    feed_closed: bool,
    lifecycle_cancelled: bool,
}

fn snapshot(
    latch: &AtomicBool,
    admission: &WorkDispatchAdmissionPublication,
    feed_owner: &WatchdogFeedGateOwner,
    lifecycle: &CancellationToken,
) -> AuthoritySnapshot {
    AuthoritySnapshot {
        thermal_latched: thermal_emergency_active(latch),
        work_admitted: admission.allow_work_commit(),
        feed_closed: feed_owner.is_terminally_closed(),
        lifecycle_cancelled: lifecycle.is_cancelled(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    BeforeCut(AuthoritySnapshot),
    CutReturned(Duration),
    FanRequested(u8, AuthoritySnapshot),
    PersistenceEntered(AuthoritySnapshot),
    LateAck,
    PersistenceTimedOut,
    PersistenceReleased,
}

macro_rules! require {
    ($condition:expr, $message:expr) => {
        if !$condition {
            return Err($message.to_string());
        }
    };
}

async fn exercise_cut(case: CutCase) -> std::result::Result<(), String> {
    // Opaque software endpoint IDs, not a physical bus/register fixture.
    const CHIP: u16 = 1;
    const DISABLE_ADDR: u8 = 2;
    const ORDINARY_ADDR: u8 = 3;
    const PEER_ADDR: u8 = 4;
    let (voltage_tx, voltage_rx) = voltage_command_mailbox();
    let mut ordinary_replies = Vec::new();
    for _ in 0..DEFAULT_NORMAL_CAPACITY {
        let (reply_tx, reply_rx) = oneshot::channel();
        voltage_tx
            .try_send(VoltageCommand::SetVoltage {
                chain_id: None,
                chip_id: CHIP,
                pic_addr: ORDINARY_ADDR,
                target_mv: 1,
                reply_tx: Some(reply_tx),
            })
            .map_err(|e| format!("initial normal FIFO fill failed: {e}"))?;
        ordinary_replies.push(reply_rx);
    }
    require!(
        matches!(
            voltage_tx.try_send(VoltageCommand::SetVoltage {
                chain_id: None,
                chip_id: CHIP,
                pic_addr: ORDINARY_ADDR,
                target_mv: 1,
                reply_tx: None,
            }),
            Err(VoltageTrySendError::Full(VoltageMailboxCapacity::NormalCommands))
        ),
        "fixture must really saturate the ordinary voltage FIFO"
    );

    let latch = Arc::new(AtomicBool::new(false));
    let admission = Arc::new(WorkDispatchAdmissionPublication::new());
    admission.publish_admitted();
    let feed_owner = Arc::new(WatchdogFeedGateOwner::new());
    let feed_gate = feed_owner.gate();
    let lifecycle = CancellationToken::new();
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (entered_tx, mut entered_rx) = oneshot::channel();
    let (done_tx, mut done_rx) = oneshot::channel();
    let (cut_pending_tx, cut_pending_rx) = oneshot::channel();
    let mut completion: Option<VoltageCommandCompletion> = None;
    let mut peer_completion: Option<VoltageCommandCompletion> = None;
    let mut completed = None;
    let mut coordinator_consumed = false;

    let mut coordinator = {
        let latch = Arc::clone(&latch);
        let admission = Arc::clone(&admission);
        let feed_owner = Arc::clone(&feed_owner);
        let lifecycle = lifecycle.clone();
        let events = Arc::clone(&events);
        let voltage_tx = voltage_tx.clone();
        tokio::spawn(async move {
            let stop = feed_owner.stop_signal();
            let before_events = Arc::clone(&events);
            let cut_events = Arc::clone(&events);
            let fan_events = Arc::clone(&events);
            let persistence_events = Arc::clone(&events);
            let worker_events = Arc::clone(&events);
            let before_latch = Arc::clone(&latch);
            let before_admission = Arc::clone(&admission);
            let before_owner = Arc::clone(&feed_owner);
            let before_lifecycle = lifecycle.clone();
            let fan_latch = Arc::clone(&latch);
            let fan_admission = Arc::clone(&admission);
            let fan_owner = Arc::clone(&feed_owner);
            let fan_lifecycle = lifecycle.clone();
            let worker_latch = Arc::clone(&latch);
            let worker_admission = Arc::clone(&admission);
            let worker_owner = Arc::clone(&feed_owner);
            let worker_lifecycle = lifecycle.clone();
            orchestrate_terminal_thermal_generation(
                case.action(),
                TerminalThermalGenerationContext {
                    latch: &latch,
                    admission: &admission,
                    feed_stop: Some(&stop),
                    lifecycle_shutdown: &lifecycle,
                    home_pwm: 100,
                    // Deliberately above the home cap: the independent oracle
                    // below requires the actual SafetyAction request to be 30.
                    profile_max_pwm: 100,
                },
                move || {
                    before_events.lock().unwrap().push(Event::BeforeCut(snapshot(
                        &before_latch, &before_admission, &before_owner, &before_lifecycle,
                    )));
                },
                async move {
                    let started = Instant::now();
                    // Poll the real production cut to its first pending ACK
                    // wait before allowing the consumer to inspect the mailbox.
                    // Both helpers try_send DisableVoltage before that await.
                    let cut = async {
                        match case {
                            CutCase::Emergency => attempt_terminal_emergency_pic_disable(
                                Some(&voltage_tx), &[DISABLE_ADDR, PEER_ADDR], CHIP,
                            ).await,
                            CutCase::FanFailure => attempt_terminal_fan_failure_pic_disable(
                                Some(&voltage_tx), &[DISABLE_ADDR, PEER_ADDR], CHIP,
                            ).await,
                        }
                    };
                    tokio::pin!(cut);
                    let mut cut_pending_tx = Some(cut_pending_tx);
                    std::future::poll_fn(|cx| {
                        let polled = std::future::Future::poll(cut.as_mut(), cx);
                        if polled.is_pending() {
                            if let Some(tx) = cut_pending_tx.take() {
                                let _ = tx.send(());
                            }
                        }
                        polled
                    }).await;
                    cut_events.lock().unwrap().push(Event::CutReturned(started.elapsed()));
                },
                move |pwm| {
                    fan_events.lock().unwrap().push(Event::FanRequested(pwm, snapshot(
                        &fan_latch, &fan_admission, &fan_owner, &fan_lifecycle,
                    )));
                },
                move || {
                    let lockout = TerminalThermalLockout {
                        observed_unix_s: 1_800_000_000,
                        source: case.source(),
                        trigger_temp_milli_c: Some(100_000),
                        dangerous_temp_c: 90,
                        hysteresis_c: 10,
                    };
                    // No disk or fake durability receipt. The worker really
                    // blocks, is released by the test and is normally joined.
                    let worker = tokio::task::spawn_blocking(move || -> Result<
                        dcentrald_common::atomic_file::AtomicWriteOutcome,
                    > {
                        persistence_events.lock().unwrap().push(Event::PersistenceEntered(
                            snapshot(&worker_latch, &worker_admission, &worker_owner, &worker_lifecycle),
                        ));
                        let _ = entered_tx.send(());
                        let released = release_rx.recv_timeout(Duration::from_secs(12)).is_ok();
                        if released {
                            worker_events.lock().unwrap().push(Event::PersistenceReleased);
                        }
                        let _ = done_tx.send(released);
                        Err(anyhow::anyhow!("injected persistence worker has no durability receipt"))
                    });
                    (lockout, worker)
                },
            ).await
        })
    };

    // All fallible observations below return through cleanup. An assertion
    // never strands the deliberately blocked spawn_blocking worker.
    let observation: std::result::Result<(), String> = async {
        tokio::time::timeout(Duration::from_secs(1), cut_pending_rx)
            .await.map_err(|_| "production cut did not reach its first pending ACK wait".to_string())?
            .map_err(|_| "production cut completed before its pending ACK handshake".to_string())?;
        let delivery = voltage_rx.try_recv()
            .map_err(|e| format!("mailbox had no delivery after the production cut pending handshake: {e:?}"))?;
        let (command, held_completion) = delivery.into_parts();
        completion = Some(held_completion);
        require!(
            matches!(&command, VoltageCommand::DisableVoltage {
                chain_id: None, chip_id: CHIP, pic_addr: DISABLE_ADDR, reply_tx: None,
            }),
            format!("actual first delivery must be the priority disable with mailbox-owned reply; observed command: {command:?}")
        );
        let peer = voltage_rx.try_recv().map_err(|e| format!(
            "first board's withheld ACK delayed the peer DISABLE: {e:?}"))?;
        let (peer_command, peer_cut) = peer.into_parts();
        peer_completion = Some(peer_cut);
        require!(matches!(peer_command, VoltageCommand::DisableVoltage {
            chain_id: None, chip_id: CHIP, pic_addr: PEER_ADDR, reply_tx: None,
        }), "the second board must receive its DISABLE before the first ACK");
        require!(thermal_emergency_active(&latch), "thermal latch must precede cut delivery");
        require!(admission.is_terminally_revoked() && !admission.allow_work_commit(),
                 "actual work admission must already be revoked");
        require!(!feed_owner.is_terminally_closed() && !lifecycle.is_cancelled(),
                 "direct cut must still own the feedable interval");
        let mut early_kicks = 0;
        require!(
            feed_gate.try_kick(|| { early_kicks += 1; Ok::<(), ()>(()) }) == Ok(WatchdogFeedOutcome::Kicked)
                && early_kicks == 1,
            "feed service must remain possible while the cut ACK is unresolved"
        );
        require!(events.lock().unwrap().len() == 1,
                 "no fan or persistence may run while the cut is pending");
        for reply in ordinary_replies {
            let result = tokio::time::timeout(Duration::from_millis(250), reply)
                .await.map_err(|_| "ordinary waiter was not superseded".to_string())?
                .map_err(|_| "ordinary reply disappeared".to_string())?;
            require!(result.is_err(), "queued ordinary voltage work must not be applied");
        }
        require!(matches!(voltage_rx.try_recv(), Err(VoltageTryRecvError::Empty)),
                 "ordinary backlog must be cleared rather than executed");

        // Withhold both completions through all three shared deadlines. A retry
        // joins the original in-flight endpoint and cannot execute it twice.
        tokio::time::timeout(Duration::from_secs(9), &mut entered_rx)
            .await.map_err(|_| "cut/typed handoff did not reach persistence in bound".to_string())?
            .map_err(|_| "persistence worker did not enter".to_string())?;
        let terminal = AuthoritySnapshot {
            thermal_latched: true, work_admitted: false, feed_closed: true, lifecycle_cancelled: true,
        };
        require!(snapshot(&latch, &admission, &feed_owner, &lifecycle) == terminal,
                 "typed closeout must consume work/feed/lifecycle before blocked persistence");
        {
            let observed = events.lock().unwrap();
            require!(observed.len() == 4, "unexpected I/O order before the late ACK");
            require!(observed[0] == Event::BeforeCut(AuthoritySnapshot {
                thermal_latched: true, work_admitted: false, feed_closed: false, lifecycle_cancelled: false,
            }), "shared orchestration must revoke before cut work");
            require!(matches!(observed[1], Event::CutReturned(elapsed) if elapsed >= Duration::from_secs(6)),
                     "all three real two-second ACK waits must finish before fan/persistence");
            require!(observed[2] == Event::FanRequested(30, terminal),
                     "one home-capped fan request must follow cut and typed handoff");
            require!(observed[3] == Event::PersistenceEntered(terminal),
                     "persistence worker must enter only after the terminal fan request");
        }
        require!(matches!(voltage_rx.try_recv(), Err(VoltageTryRecvError::Empty)),
                 "coalesced retries must not become additional worker deliveries");
        completion.take().ok_or("held ACK completion was lost")?.complete(Ok(
            VoltageCommandReply::Disabled {
                operation_started_at: Instant::now(), operation_completed_at: Instant::now(),
            },
        ));
        peer_completion.take().ok_or("held peer ACK was lost")?.complete(Ok(
            VoltageCommandReply::Disabled {
                operation_started_at: Instant::now(), operation_completed_at: Instant::now(),
            },
        ));
        events.lock().unwrap().push(Event::LateAck);
        admission.publish_admitted();
        require!(snapshot(&latch, &admission, &feed_owner, &lifecycle) == terminal,
                 "late Disabled ACK and green publication must not reopen this generation");
        let mut late_kicks = 0;
        require!(
            feed_gate.try_kick(|| { late_kicks += 1; Ok::<(), ()>(()) }) == Ok(WatchdogFeedOutcome::WithheldTerminal)
                && late_kicks == 0,
            "late ACK must not authorize another watchdog callback"
        );

        let joined = tokio::time::timeout(Duration::from_secs(4), &mut coordinator)
            .await.map_err(|_| "bounded persistence did not return".to_string())?;
        coordinator_consumed = true;
        completed = Some(joined.map_err(|e| format!("shared orchestration task failed: {e}"))?);
        let result = completed.as_ref().unwrap();
        require!(result.disposition == ThermalCloseoutDisposition::FreshDaemonLifecycleRequired,
                 "typed closeout disposition must require a fresh lifecycle");
        require!(result.lockout.source == case.source(), "branch lockout source changed");
        require!(result.persistence_worker.is_some(), "timed-out persistence must retain its unjoined worker");
        let error = result.persistence_result.as_ref().err().ok_or("blocked persistence falsely admitted durability")?;
        require!(error.to_string().contains("exceeded") && error.to_string().contains("durability is not admitted"),
                 "must observe the actual production persistence timeout refusal");
        require!(matches!(done_rx.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
                 "worker must still be blocked when bounded orchestration returns");
        events.lock().unwrap().push(Event::PersistenceTimedOut);
        require!(snapshot(&latch, &admission, &feed_owner, &lifecycle) == terminal,
                 "persistence timeout must retain terminal authority");
        Ok(())
    }.await;

    // Release first on every path. If an early observation failed, dropping the
    // held completion also prevents an unrelated fixture wait from hiding it.
    let _ = release_tx.send(());
    drop(completion.take());
    drop(peer_completion.take());
    let cleanup = async {
        if completed.is_none() {
            require!(!coordinator_consumed, "coordinator failed without returning its persistence worker");
            let joined = tokio::time::timeout(Duration::from_secs(12), &mut coordinator)
                .await.map_err(|_| "coordinator failed to finish during cleanup".to_string())?;
            coordinator_consumed = true;
            completed = Some(joined.map_err(|e| format!("coordinator join failed during cleanup: {e}"))?);
        }
        if let Some(worker) = completed.take().unwrap().persistence_worker {
            let joined = tokio::time::timeout(Duration::from_secs(3), worker)
                .await.map_err(|_| "released persistence worker did not join".to_string())?
                .map_err(|e| format!("persistence worker join failed: {e}"))?;
            require!(joined.is_err(), "fixture must never manufacture a durability outcome");
        }
        // None means the production bounded wait already joined the worker
        // after an earlier failed observation released it; never poll it twice.
        require!(tokio::time::timeout(Duration::from_secs(1), &mut done_rx)
            .await.map_err(|_| "released persistence worker did not acknowledge exit".to_string())?
            .map_err(|_| "persistence exit barrier was lost".to_string())?,
            "persistence worker reached its emergency self-timeout instead of explicit release");
        Ok::<(), String>(())
    }.await;
    if cleanup.is_err() && !coordinator_consumed {
        coordinator.abort();
        let _ = coordinator.await;
    }
    observation?;
    cleanup?;
    let observed = events.lock().unwrap();
    require!(observed.len() == 7 && observed[4] == Event::LateAck
        && observed[5] == Event::PersistenceTimedOut && observed[6] == Event::PersistenceReleased,
        "late ACK, actual persistence timeout, explicit release and joins must all be observed");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_pic_disable_ack_cannot_reopen_thermal_generation_or_block_closeout() {
    for case in [CutCase::Emergency, CutCase::FanFailure] {
        if let Err(error) = exercise_cut(case).await {
            panic!("{case:?}: {error}");
        }
    }
}
