//! No-socket control for the actual lifecycle used by both proposed observers.
#[path = "../src/serial_mining/b4_mqtt_lifecycle.rs"]
mod lifecycle;

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn old_discovery_acknowledgement_precedes_replacement_publication() {
    let settings = Arc::new(AtomicU8::new(0));
    let desired = settings.clone();
    let ack = Arc::new(Notify::new());
    let gate = ack.clone();
    let (events, mut observed) = mpsc::unbounded_channel();
    let publishes = events.clone();
    let stop = CancellationToken::new();
    let actor = tokio::spawn(lifecycle::maintain(stop.clone(), Duration::from_millis(5),
        move || match desired.load(Ordering::SeqCst) { 0 => None, value => Some(value) },
        move |identity| {
            let identity = *identity;
            let events = publishes.clone();
            Box::pin(async move {
                events.send(("publish", identity)).unwrap();
                std::future::pending().await
            })
        },
        |_, _| true,
        move |identity| {
            let identity = *identity;
            let gate = gate.clone();
            let events = events.clone();
            Box::pin(async move {
                events.send(("withdraw", identity)).unwrap();
                gate.notified().await;
                events.send(("ack", identity)).unwrap();
                Ok(())
            })
        },
    ));
    let quiet = Duration::from_millis(35);
    let limit = Duration::from_secs(2);
    assert!(tokio::time::timeout(quiet, observed.recv()).await.is_err());
    settings.store(1, Ordering::SeqCst);
    assert_eq!(tokio::time::timeout(limit, observed.recv()).await.unwrap(), Some(("publish", 1)));
    settings.store(0, Ordering::SeqCst);
    assert_eq!(tokio::time::timeout(limit, observed.recv()).await.unwrap(), Some(("withdraw", 1)));
    settings.store(2, Ordering::SeqCst);
    assert!(tokio::time::timeout(quiet, observed.recv()).await.is_err());
    ack.notify_one();
    assert_eq!(tokio::time::timeout(limit, observed.recv()).await.unwrap(), Some(("ack", 1)));
    assert_eq!(tokio::time::timeout(limit, observed.recv()).await.unwrap(), Some(("publish", 2)));
    settings.store(0, Ordering::SeqCst);
    assert_eq!(tokio::time::timeout(limit, observed.recv()).await.unwrap(), Some(("withdraw", 2)));
    ack.notify_one();
    assert_eq!(tokio::time::timeout(limit, observed.recv()).await.unwrap(), Some(("ack", 2)));
    assert!(tokio::time::timeout(quiet, observed.recv()).await.is_err());
    stop.cancel();
    tokio::time::timeout(limit, actor).await.unwrap().unwrap();
    assert_eq!(observed.recv().await, None);
}

#[tokio::test]
async fn observer_frames_follow_owner_telemetry_and_end_with_the_owner() {
    use dcentrald_api::MinerState;
    use tokio::sync::{broadcast, watch};
    for scope in ["aggregate_serial_runtime", "physical_chains"] {
        let input = serde_json::json!({
            "hashrate_ghs": 1234.0, "hashrate_5s_ghs": 1200.0, "accepted": 3, "rejected": 1,
            "chains": [], "chains_scope": scope, "fans": {"pwm": 30, "rpm": 1400},
            "pool": {"url": "", "worker": "", "status": "Alive", "difficulty": 512.0,
                     "last_share_at": 0, "donating": false},
            "uptime_s": 5, "firmware_version": "fixture", "mode": "standard"
        });
        let (owner, state) = watch::channel(serde_json::from_value::<MinerState>(input).unwrap());
        let (power_owner, power) = watch::channel(dcentrald_autotuner::LivePowerEstimate::default());
        drop(power_owner); // Classic has no live power producer.
        let (stats, mut frames) = broadcast::channel(16);
        let actor = tokio::spawn(lifecycle::sample(state, power, stats, Duration::from_millis(5)));
        let limit = Duration::from_secs(2);
        let first = tokio::time::timeout(limit, frames.recv()).await.unwrap().unwrap();
        let active: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert_eq!(active["hashrate_ghs"], 1234.0);
        assert_eq!(active["accepted"], 3);
        assert_eq!(active["chains_scope"], scope);
        assert_eq!(active["fans"]["pwm"], 30);
        assert_eq!(active["live_power_available"], false);
        assert!(tokio::time::timeout(Duration::from_millis(35), frames.recv()).await.is_err(),
                "the observer refreshed a stalled owner snapshot");
        owner.send_modify(|s| {
            s.hashrate_ghs = 0.0;
            s.hashrate_5s_ghs = 0.0;
            s.pool.status = "Disconnected".into();
        });
        tokio::time::timeout(limit, async {
            loop {
                let frame: serde_json::Value = serde_json::from_str(&frames.recv().await.unwrap()).unwrap();
                if frame["hashrate_ghs"] == 0.0 {
                    assert_eq!(frame["accepted"], 3);
                    assert_eq!(frame["pool"]["status"], "Disconnected");
                    break;
                }
            }
        }).await.unwrap();
        drop(owner);
        tokio::time::timeout(limit, actor).await.unwrap().unwrap();
    }
}

/// Drive the serial lifecycle and the first-party MQTT connection plan through
/// in-process channels. Transport delivery and the installed owners need a guest.
async fn replay_connection_plan(model: &'static str, mac: &'static str, aggregate: bool, disable: bool) {
    use dcentrald_api::mqtt::{build_on_connect_plan, MqttConnectOp, MqttDeviceIdentity};
    use dcentrald_api::{MinerState, OperatingMode, CHAINS_SCOPE_AGGREGATE_SERIAL_RUNTIME};
    use tokio::sync::{broadcast, watch};

    #[derive(Debug, PartialEq)]
    enum Event {
        Connected(Vec<MqttConnectOp>, Vec<MqttConnectOp>),
        State(String),
        Retired,
    }

    let mut snapshot = MinerState::empty(OperatingMode::Standard);
    snapshot.hashrate_ghs = 1234.0;
    snapshot.accepted = 3;
    snapshot.fans.pwm = 30;
    snapshot.pool.status = "Alive".into();
    snapshot.chains_scope = aggregate.then(|| CHAINS_SCOPE_AGGREGATE_SERIAL_RUNTIME.to_owned());
    let (owner, state) = watch::channel(snapshot);
    let dispatch = owner.clone();
    let (_power_owner, power) = watch::channel(dcentrald_autotuner::LivePowerEstimate::default());
    let (stats, _) = broadcast::channel(16);
    let samples = tokio::spawn(lifecycle::sample(state, power, stats.clone(), Duration::from_millis(5)));
    let (setting, enabled) = watch::channel(true);
    let (event, mut received) = mpsc::unbounded_channel();
    let retirement = event.clone();
    let stop = CancellationToken::new();
    let actor = tokio::spawn(lifecycle::maintain(
        stop.clone(), Duration::from_millis(5), move || enabled.borrow().then_some(()),
        move |_| {
            let mut frames = stats.subscribe();
            dispatch.send_modify(|state| state.uptime_s += 1);
            let event = event.clone();
            Box::pin(async move {
                let frame = frames.recv().await?;
                let prefix = format!("dcentos/{mac}");
                let device = MqttDeviceIdentity { model: Some(model.into()), ..Default::default() };
                let connect = || build_on_connect_plan(&prefix, mac, true, false, &device, Some(&frame));
                event.send(Event::Connected(connect(), connect())).unwrap();
                if disable {
                    loop {
                        event.send(Event::State(frames.recv().await?)).unwrap();
                    }
                }
                std::future::pending().await
            })
        },
        |_, _| true,
        move |_| {
            let event = retirement.clone();
            Box::pin(async move { event.send(Event::Retired).unwrap(); Ok(()) })
        },
    ));
    let limit = Duration::from_secs(2);
    let Some(Event::Connected(first, reconnect)) = tokio::time::timeout(limit, received.recv()).await.unwrap() else {
        panic!("missing serial connection plan");
    };
    assert_eq!(first, reconnect);
    assert!(first.len() > 2);
    let prefix = format!("dcentos/{mac}");
    let mut topics = std::collections::BTreeSet::new();
    for (index, op) in first.iter().enumerate() {
        let MqttConnectOp::Publish {topic, payload, retain, ..} = op else {
            panic!("a serial observer subscribed to a command");
        };
        assert!(topics.insert(topic));
        if index + 1 == first.len() {
            assert_eq!(topic, &format!("{prefix}/state"));
            assert!(!*retain);
            let value: serde_json::Value = serde_json::from_str(payload).unwrap();
            assert_eq!(value["hashrate_ghs"], 1234.0);
            assert_eq!(value["accepted"], 3);
            assert_eq!(value["fans"]["pwm"], 30);
            assert_eq!(value["pool"]["status"], "Alive");
            assert_eq!(value["chains_scope"].as_str(), aggregate.then_some(CHAINS_SCOPE_AGGREGATE_SERIAL_RUNTIME));
            assert_eq!(value["live_power_available"], false);
        } else if index + 2 == first.len() {
            assert_eq!(topic, &format!("{prefix}/availability"));
            assert_eq!(payload, "online");
            assert!(*retain);
        } else {
            assert!(topic.starts_with("homeassistant/") && topic.ends_with("/config") && *retain);
            let entity: serde_json::Value = serde_json::from_str(payload).unwrap();
            assert_eq!(entity["device"]["identifiers"][0], format!("dcentrald_{mac}"));
            assert_eq!(entity["device"]["model"], model);
        }
    }
    if disable {
        owner.send_modify(|state| state.uptime_s += 1);
        let Some(Event::State(frame)) = tokio::time::timeout(limit, received.recv()).await.unwrap() else {
            panic!("the enabled fixture never published a periodic state");
        };
        let live: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(live["accepted"], 3);
        setting.send(false).unwrap();
        tokio::time::timeout(limit, async {
            loop {
                match received.recv().await {
                    Some(Event::State(_)) => continue,
                    Some(Event::Retired) => break,
                    other => panic!("unexpected event while disabling: {other:?}"),
                }
            }
        }).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(50), received.recv()).await.is_err());
    }
    stop.cancel();
    tokio::time::timeout(limit, actor).await.unwrap().unwrap();
    assert_eq!(received.recv().await, None);
    drop(owner);
    tokio::time::timeout(limit, samples).await.unwrap().unwrap();
}

#[tokio::test]
async fn generic_serial_active_connection_plan() {
    replay_connection_plan("Generic serial fixture", "020000000001", true, false).await;
}

#[tokio::test]
async fn generic_serial_disabled_after_active_connection_plan() {
    replay_connection_plan("Generic serial fixture", "020000000001", true, true).await;
}

#[tokio::test]
async fn classic_serial_active_connection_plan() {
    replay_connection_plan("Classic serial fixture", "020000000002", false, false).await;
}

#[tokio::test]
async fn classic_serial_disabled_after_active_connection_plan() {
    replay_connection_plan("Classic serial fixture", "020000000002", false, true).await;
}
