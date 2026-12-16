//! Startup-decision fixtures only: no HAL/device access or physical cutoff proof.
//! Blocking fixtures use a real Tokio blocking worker and coordinated completion.
use super::*;
use std::sync::mpsc;

fn live_deadline() -> Instant { Instant::now() + Duration::from_secs(60) }

#[test]
fn live_complete_coverage_is_ready() {
    assert!(nopic_startup_thermal_ready(&CancellationToken::new(), live_deadline(), true).unwrap());
}

#[test]
fn live_incomplete_coverage_retries() {
    assert!(!nopic_startup_thermal_ready(&CancellationToken::new(), live_deadline(), false).unwrap());
}

#[test]
fn already_cancelled_complete_coverage_is_refused() {
    let shutdown = CancellationToken::new();
    shutdown.cancel();
    let error = nopic_startup_thermal_ready(&shutdown, live_deadline(), true).unwrap_err();
    assert!(error.to_string().contains("cancelled or deadline elapsed before ASIC initialization"));
}

#[test]
fn already_expired_complete_coverage_is_refused() {
    let error = nopic_startup_thermal_ready(&CancellationToken::new(), Instant::now(), true).unwrap_err();
    assert!(error.to_string().contains("cancelled or deadline elapsed before ASIC initialization"));
}

#[test]
fn cancelled_incomplete_coverage_remains_refused() {
    let shutdown = CancellationToken::new();
    shutdown.cancel();
    assert!(nopic_startup_thermal_ready(&shutdown, live_deadline(), false).is_err());
}

#[test]
fn expired_incomplete_coverage_remains_refused() {
    assert!(nopic_startup_thermal_ready(&CancellationToken::new(), Instant::now(), false).is_err());
}

async fn blocked_complete_read() -> (tokio::task::JoinHandle<bool>, mpsc::Sender<()>) {
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let worker = tokio::task::spawn_blocking(move || {
        let _ = entered_tx.send(());
        release_rx.recv().expect("test read release");
        // Model only complete coverage from a non-dangerous returned snapshot.
        // Production's unchanged hottest-temperature check precedes this gate.
        true
    });
    tokio::time::timeout(Duration::from_secs(2), entered_rx).await
        .expect("blocking worker started").expect("blocking worker entry signal");
    (worker, release_tx)
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_during_blocking_read_refuses_complete_result() {
    let shutdown = CancellationToken::new();
    let deadline = live_deadline();
    let (worker, release) = blocked_complete_read().await;
    shutdown.cancel();
    release.send(()).expect("release completed read after cancellation");
    let complete = tokio::time::timeout(Duration::from_secs(2), worker).await
        .expect("blocking read returned").expect("blocking read joined");
    assert!(nopic_startup_thermal_ready(&shutdown, deadline, complete).is_err(),
        "complete coverage returned after cancellation must not admit ASIC initialization");
}

#[tokio::test(flavor = "current_thread")]
async fn deadline_during_blocking_read_refuses_complete_result() {
    let shutdown = CancellationToken::new();
    let (worker, release) = blocked_complete_read().await;
    let deadline = Instant::now() + Duration::from_millis(5);
    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
    assert!(Instant::now() >= deadline, "startup deadline elapsed before read completion");
    release.send(()).expect("release completed read after deadline");
    let complete = tokio::time::timeout(Duration::from_secs(2), worker).await
        .expect("blocking read returned").expect("blocking read joined");
    assert!(nopic_startup_thermal_ready(&shutdown, deadline, complete).is_err(),
        "complete coverage returned after the powered deadline must not admit ASIC initialization");
}
