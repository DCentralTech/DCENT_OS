//! A serial owner polls every MQTT operation inside one retained task.
use std::{future::Future, pin::Pin, time::Duration};
use tokio_util::sync::CancellationToken;
use tokio::sync::{broadcast, watch};

/// Sample the same owner state served by the API. Closing the mining-state
/// channel ends publication and drops its connection, including its offline will.
pub(super) async fn sample(
    mut state: watch::Receiver<dcentrald_api::MinerState>,
    mut power: watch::Receiver<dcentrald_autotuner::LivePowerEstimate>,
    stats: broadcast::Sender<String>,
    interval: Duration,
) {
    use dcentrald_api::websocket::{build_stats_message, energy_integration_watts, EnergyAccumulator};

    let mut timer = tokio::time::interval(interval);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut energy = EnergyAccumulator::new();
    let mut last = std::time::Instant::now();
    let mut initial = true;
    loop {
        timer.tick().await;
        let now = std::time::Instant::now();
        let elapsed = (now - last).as_secs_f64().min(60.0);
        last = now;
        let measured = if matches!(power.has_changed(), Ok(changed) if changed || initial) {
            power.borrow_and_update().clone()
        } else {
            dcentrald_autotuner::LivePowerEstimate::default()
        };
        // A publisher heartbeat cannot make unchanged owner data fresh. Consume
        // the power update even when this tick has no matching mining snapshot.
        match state.has_changed() {
            Err(_) => return,
            Ok(false) if !initial => continue,
            _ => {}
        }
        initial = false;
        let snapshot = state.borrow_and_update();
        let kwh = energy.add_sample(energy_integration_watts(&measured), elapsed);
        if stats.receiver_count() > 0 {
            let frame = build_stats_message(&snapshot, &measured, kwh);
            let _ = stats.send(frame);
        }
    }
}

pub(super) type Operation = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>;

/// Refresh returns the active publication settings, or None when disabled.
/// Keep an old identity until the broker acknowledges its last tombstone.
pub(super) async fn maintain<C: PartialEq>(
    stop: CancellationToken,
    interval: Duration,
    mut refresh: impl FnMut() -> Option<C>,
    mut start: impl FnMut(&C) -> Operation,
    mut must_retire: impl FnMut(&C, Option<&C>) -> bool,
    mut withdraw: impl FnMut(&C) -> Operation,
) {
    let mut timer = tokio::time::interval(interval);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut publisher: Option<Operation> = None;
    let mut active = None;
    let mut retiring = None;
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            result = async { publisher.as_mut().unwrap().await }, if publisher.is_some() => {
                if result.is_err() {
                    tracing::warn!("Serial MQTT publisher stopped; retrying on the next settings check");
                }
                publisher = None;
            }
            _ = timer.tick() => {
                let desired = refresh();
                if desired != active {
                    publisher = None;
                    if let Some(old) = active.take() {
                        if must_retire(&old, desired.as_ref()) {
                            retiring = Some(old);
                        }
                    }
                }
                if let Some(old) = retiring.as_ref() {
                    let result = tokio::select! {
                        biased;
                        _ = stop.cancelled() => return,
                        result = withdraw(old) => result,
                    };
                    if result.is_err() {
                        tracing::warn!("Waiting for MQTT discovery retirement acknowledgements");
                        continue;
                    }
                    retiring = None;
                    // Reload after the acknowledgement. The operator may have
                    // changed settings again while the old broker was slow.
                    continue;
                }
                if let Some(config) = desired {
                    if publisher.is_none() {
                        publisher = Some(start(&config));
                        active = Some(config);
                    }
                }
            }
        }
    }
}
