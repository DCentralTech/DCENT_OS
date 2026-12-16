//! The existing actual retained worker runs against ordinary recording I/O.
//! Epochs here are evaluator lifetimes, not fabricated hardware identity.
use super::*;
use dcentrald_common::hydro_cooling_feedback::CoolingSourceEpoch;

#[tokio::test]
async fn registration_then_actual_complete_publication_invalidates_the_bound_evaluation() {
    let (_fixture, sampler, port, _) = setup(false);
    let feed = sampler.feed();
    let evaluator = CoolingSourceEpoch::new();
    let binding = evaluator.binding();
    let before_registration = evaluator.snapshot();
    feed.bind_source_revoker(evaluator.revoker()).unwrap();
    assert!(!binding.validates(&before_registration));
    let before_read = evaluator.snapshot();
    assert!(binding.validates(&before_read));
    feed.refresh(until()).await.unwrap();
    assert_eq!(port.state.lock().unwrap().commands.len(), 200);
    assert!(!binding.validates(&before_read));
    let published = feed
        .observe(Instant::now(), Duration::from_secs(10))
        .unwrap();
    let evaluated = evaluator.snapshot();
    assert!(binding.validates(&evaluated));
    assert!(published
        .current_for(feed, Instant::now(), Duration::from_secs(10))
        .is_ok());
    feed.refresh(until()).await.unwrap();
    assert!(!binding.validates(&evaluated));
    assert!(published
        .current_for(feed, Instant::now(), Duration::from_secs(10))
        .is_err());
    assert!(feed
        .observe(Instant::now(), Duration::from_secs(10))
        .is_ok());
    assert!(binding.validates(&evaluator.snapshot()));
}

#[tokio::test]
async fn failed_new_worker_read_revokes_the_evaluator_before_error_returns() {
    let (_fixture, sampler, port, _) = setup(false);
    let feed = sampler.feed();
    let evaluator = CoolingSourceEpoch::new();
    feed.bind_source_revoker(evaluator.revoker()).unwrap();
    feed.refresh(until()).await.unwrap();
    let evaluated = evaluator.snapshot();
    port.state.lock().unwrap().fail_ready = true;
    assert!(feed.refresh(until()).await.is_err());
    assert!(!evaluator.binding().validates(&evaluated));
    assert!(feed
        .observe(Instant::now(), Duration::from_secs(10))
        .is_err());
    assert!(feed.owner().terminal());
    assert!(!feed.owner().quarantined.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_a_started_read_revokes_consumers_before_owned_worker_drains() {
    let (_fixture, sampler, port, _) = setup(false);
    let feed = sampler.feed().clone();
    let evaluator = CoolingSourceEpoch::new();
    feed.bind_source_revoker(evaluator.revoker()).unwrap();
    feed.refresh(until()).await.unwrap();
    let evaluated = evaluator.snapshot();
    let entered = port.block_next();
    let _release = ReleaseOnDrop(port.clone());
    let retained = feed.clone();
    let task = tokio::spawn(async move { retained.refresh(until()).await });
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        evaluator.binding().validates(&evaluated),
        "pending read retains original age"
    );
    task.abort();
    assert!(task.await.is_err());
    assert!(!evaluator.binding().validates(&evaluated));
    let retained = feed.clone();
    let drain = tokio::spawn(async move { retained.drain(until()).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !drain.is_finished(),
        "worker still owns the started recording query"
    );
    port.unblock();
    drain.await.unwrap().unwrap();
    assert_eq!(port.state.lock().unwrap().commands.len(), 225);
    assert!(feed
        .observe(Instant::now(), Duration::from_secs(10))
        .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiting_refresh_cancel_does_not_revoke_another_active_publisher() {
    let (_fixture, sampler, port, _) = setup(false);
    let feed = sampler.feed().clone();
    let evaluator = CoolingSourceEpoch::new();
    feed.bind_source_revoker(evaluator.revoker()).unwrap();
    feed.refresh(until()).await.unwrap();
    let evaluated = evaluator.snapshot();
    let entered = port.block_next();
    let _release = ReleaseOnDrop(port.clone());
    let retained = feed.clone();
    let active = tokio::spawn(async move { retained.refresh(until()).await });
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    let retained = feed.clone();
    let waiting = tokio::spawn(async move { retained.refresh(until()).await });
    tokio::task::yield_now().await;
    waiting.abort();
    assert!(waiting.await.is_err());
    assert!(evaluator.binding().validates(&evaluated));
    port.unblock();
    active.await.unwrap().unwrap();
    assert!(!evaluator.binding().validates(&evaluated));
    assert!(feed
        .observe(Instant::now(), Duration::from_secs(10))
        .is_ok());
    assert_eq!(port.state.lock().unwrap().commands.len(), 400);
}

#[tokio::test]
async fn explicit_revoke_sampler_drop_and_feed_drop_invalidate_without_retaining_evaluators() {
    let (_fixture, sampler, _port, _) = setup(false);
    let feed = sampler.feed().clone();
    let evaluator = CoolingSourceEpoch::new();
    feed.bind_source_revoker(evaluator.revoker()).unwrap();
    feed.refresh(until()).await.unwrap();
    let evaluated = evaluator.snapshot();
    feed.revoke();
    assert!(!evaluator.binding().validates(&evaluated));
    feed.refresh(until()).await.unwrap();
    let evaluated = evaluator.snapshot();
    drop(sampler);
    assert!(!evaluator.binding().validates(&evaluated));
    let before_drop = evaluator.snapshot();
    drop(feed);
    assert!(!evaluator.binding().validates(&before_drop));
}

#[tokio::test]
async fn dead_creator_registration_refuses_and_a_live_subscription_does_not_retain_it() {
    let (_fixture, sampler, _port, _) = setup(false);
    let feed = sampler.feed();
    let evaluator = CoolingSourceEpoch::new();
    let revoker = evaluator.revoker();
    // Re-registering uses the same private identity, never another owner.
    feed.bind_source_revoker(revoker.clone()).unwrap();
    feed.bind_source_revoker(revoker.clone()).unwrap();
    drop(evaluator);
    assert!(!revoker.is_live());
    assert!(feed.bind_source_revoker(revoker.clone()).is_err());
    let live = CoolingSourceEpoch::new();
    feed.bind_source_revoker(live.revoker()).unwrap();
    let evaluated = live.snapshot();
    feed.refresh(until()).await.unwrap();
    assert!(!live.binding().validates(&evaluated));
    assert!(feed
        .observe(Instant::now(), Duration::from_secs(10))
        .is_ok());
}

#[tokio::test]
async fn direct_management_latch_and_bound_gpio_stop_revoke_before_a_feed_tick() {
    for via_gpio in [false, true] {
        let (fixture, sampler, _port, stop) = setup(false);
        let feed = sampler.feed();
        let evaluator = CoolingSourceEpoch::new();
        feed.bind_source_revoker(evaluator.revoker()).unwrap();
        feed.refresh(until()).await.unwrap();
        let actual_pass = feed
            .observe(Instant::now(), Duration::from_secs(10))
            .unwrap();
        let copied_revision = evaluator.snapshot();
        assert!(evaluator.binding().validates(&copied_revision));
        if via_gpio {
            assert!(stop.terminal_stop().unwrap().is_terminal());
            assert_eq!(fixture.text("gpio907/value"), "1");
        } else {
            feed.owner().latch_terminal();
        }
        // No feed.revoke, acquire, policy tick or current_for has run since
        // the management choke. The previously copied evaluation is denied.
        assert!(!evaluator.binding().validates(&copied_revision));
        assert!(feed.owner().terminal());
        assert!(actual_pass
            .current_for(feed, Instant::now(), Duration::from_secs(10))
            .is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn management_latch_revokes_while_the_same_iic_worker_is_still_blocked() {
    let (_fixture, sampler, port, _) = setup(false);
    let feed = sampler.feed().clone();
    let evaluator = CoolingSourceEpoch::new();
    feed.bind_source_revoker(evaluator.revoker()).unwrap();
    feed.refresh(until()).await.unwrap();
    let copied_revision = evaluator.snapshot();
    let entered = port.block_next();
    let _release = ReleaseOnDrop(port.clone());
    let retained = feed.clone();
    let task = tokio::spawn(async move { retained.refresh(until()).await });
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(evaluator.binding().validates(&copied_revision));
    let (completed, receive) = mpsc::sync_channel(1);
    let retained = feed.owner().clone();
    let latch = std::thread::spawn(move || {
        retained.latch_terminal();
        completed.send(()).unwrap();
    });
    // Bound the fixture observation and rescue the recording worker even if a
    // regression accidentally couples this choke to the blocked IIC lane.
    let completed_before_release = receive.recv_timeout(Duration::from_secs(2)).is_ok();
    let revoked_before_release = !evaluator.binding().validates(&copied_revision);
    let worker_still_blocked = !task.is_finished();
    port.unblock();
    let acquisition = task.await.unwrap();
    latch.join().unwrap();
    feed.drain(until()).await.unwrap();
    assert!(completed_before_release && revoked_before_release);
    assert!(
        worker_still_blocked,
        "revocation does not wait for the IIC lane"
    );
    assert!(acquisition.is_err());
    assert_eq!(port.state.lock().unwrap().commands.len(), 225);
    assert!(!feed.owner().quarantined.load(Ordering::SeqCst));
}

#[tokio::test]
async fn terminal_mapping_refuses_new_subscription_and_invalidates_the_attempted_evaluator() {
    let (_fixture, sampler, _port, _) = setup(false);
    let feed = sampler.feed();
    feed.owner().latch_terminal();
    let evaluator = CoolingSourceEpoch::new();
    let before_registration = evaluator.snapshot();
    assert!(feed.bind_source_revoker(evaluator.revoker()).is_err());
    assert!(!evaluator.binding().validates(&before_registration));
    assert!(feed.owner().terminal());
}

#[tokio::test]
async fn terminal_transition_after_revocation_cannot_copy_cached_water_under_a_new_revision() {
    let (_fixture, sampler, _port, _) = setup(false);
    let feed = sampler.feed();
    let evaluator = CoolingSourceEpoch::new();
    feed.bind_source_revoker(evaluator.revoker()).unwrap();
    feed.refresh(until()).await.unwrap();
    let old_revision = evaluator.snapshot();
    let (reached, receive) = mpsc::sync_channel(1);
    let (release, gate) = mpsc::sync_channel(1);
    *feed.owner().terminal_transition_test.lock().unwrap() =
        Some(management::TerminalTransitionTest {
            reached,
            release: gate,
        });
    let retained = feed.owner().clone();
    let latch = std::thread::spawn(move || retained.latch_terminal());
    let gate_reached = receive.recv_timeout(Duration::from_secs(2)).is_ok();
    // Capture AFTER the actual owner has revoked previous evaluations, while
    // its latch is still paused. This new revision is not itself forbidden:
    // the source must refuse to pair it with pre-terminal cached readings.
    let new_revision = evaluator.snapshot();
    let copied_cached_pass = gate_reached
        && feed
            .observe(Instant::now(), Duration::from_secs(10))
            .is_ok();
    let _ = release.try_send(());
    latch.join().unwrap();
    let new_current = evaluator.binding().validates(&new_revision);
    let old_current = evaluator.binding().validates(&old_revision);
    let terminal = feed.owner().terminal();
    eprintln!("MANAGEMENT_TERMINAL_CAPTURE cached_read={} new_revision_current={} old_revision_current={} terminal_after_return={}", copied_cached_pass, new_current, old_current, terminal);
    assert!(
        gate_reached,
        "bounded actual terminal-transition observation was reached"
    );
    assert!(
        !copied_cached_pass && new_current && !old_current && terminal,
        "a newly captured software revision must never bless cached water after terminal returns"
    );
}
