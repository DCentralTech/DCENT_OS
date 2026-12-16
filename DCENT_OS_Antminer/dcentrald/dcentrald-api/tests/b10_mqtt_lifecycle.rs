//! Observe actual publisher traffic in the broker's isolated loopback namespace.
use dcentrald_api::mqtt::{build_ha_discovery_entities, run_publisher, withdraw_device_discovery,
                        MqttDeviceIdentity, MqttPublisherConfig};
use std::{collections::BTreeSet, time::Duration};
use sha2::{Digest, Sha256};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}, sync::broadcast};
use tokio_util::sync::CancellationToken;

const MAC: &str = "02:11:22:33:44:55";
const ID: &str = "021122334455";
const PREFIX: &str = "owner/room";

async fn packet(socket: &mut TcpStream) -> (u8, Vec<u8>) {
    let kind = socket.read_u8().await.unwrap();
    let mut size = 0usize;
    for shift in [0, 7, 14, 21] {
        let byte = socket.read_u8().await.unwrap();
        size |= usize::from(byte & 127) << shift;
        assert!(size < 65536);
        if byte < 128 {
            let mut data = vec![0; size];
            socket.read_exact(&mut data).await.unwrap();
            return (kind, data);
        }
    }
    panic!("invalid MQTT remaining length");
}

async fn accept(listener: &TcpListener) -> TcpStream {
    let (mut socket, peer) = listener.accept().await.unwrap();
    assert!(peer.ip().is_loopback());
    assert_eq!(packet(&mut socket).await.0, 0x10);
    socket.write_all(&[0x20, 2, 0, 0]).await.unwrap();
    socket
}

async fn publication(socket: &mut TcpStream, phase: &str) -> (String, Vec<u8>) {
    let (kind, bytes) = packet(socket).await;
    // QoS 1 retained PUBLISH. A blocked observer must never subscribe to commands.
    assert_eq!(kind & !8, 0x33);
    let end = 2 + usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    let topic = String::from_utf8(bytes[2..end].to_vec()).unwrap();
    socket.write_all(&[0x40, 2, bytes[end], bytes[end + 1]]).await.unwrap();
    let body = bytes[end + 2..].to_vec();
    let observation = serde_json::json!({
        "phase": phase, "topic": &topic, "retained": kind & 1 != 0,
        "qos": (kind >> 1) & 3, "duplicate": kind & 8 != 0,
        "payload_bytes": body.len(), "payload_sha256": format!("{:x}", Sha256::digest(&body)),
    });
    println!("B10-MQTT-PUBLISH {observation}");
    (topic, body)
}

#[tokio::test]
async fn retained_identity_migration() {
    tokio::time::timeout(Duration::from_secs(40), async {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let config = MqttPublisherConfig {
            broker: format!("mqtt://{}", listener.local_addr().unwrap()),
            topic_prefix: PREFIX.into(), discovery: true, username: None, password: None,
            publish_interval_s: 60, device: MqttDeviceIdentity::default(),
        };
        let topics = |controls| -> BTreeSet<String> {
            build_ha_discovery_entities(PREFIX, ID, controls, &config.device)
                .into_iter().map(|entity| entity.config_topic).collect()
        };
        let sensors = topics(false);
        let all = topics(true);
        assert!(sensors.len() > 3 && all.len() > sensors.len());
        let mut expected = BTreeSet::new();
        for name in ["hashrate", "temperature", "power", "btu", "fan_rpm", "efficiency",
                     "accepted", "rejected", "uptime", "energy", "power_provenance"] {
            expected.insert(format!("homeassistant/sensor/dcentrald_{ID}/{name}/config"));
        }
        for name in ["mining", "pool"] {
            expected.insert(format!("homeassistant/binary_sensor/dcentrald_{ID}/{name}/config"));
        }
        assert_eq!(sensors, expected);
        assert_eq!(all.len(), expected.len() + 3);
        let mut formerly_advertised = expected.clone();
        for (class, name) in [("number", "fan_pwm_set"), ("number", "target_watts_set"), ("climate", "heater")] {
            formerly_advertised.insert(format!("homeassistant/{class}/dcentrald_{ID}/{name}/config"));
        }
        assert_eq!(all, formerly_advertised);
        let (_tx, rx) = broadcast::channel(2);
        let stop = CancellationToken::new();
        let publisher = tokio::spawn(run_publisher(config.clone(), rx, MAC.into(), stop.clone(), None));
        for phase in ["connected", "reconnected"] {
            let mut socket = accept(&listener).await;
            let mut seen = BTreeSet::new();
            let mut online = false;
            while seen != sensors || !online {
                let (topic, body) = publication(&mut socket, phase).await;
                if topic == "owner/room/availability" {
                    assert_eq!(body, b"online");
                    online = true;
                } else if body.is_empty() {
                    assert!(all.contains(&topic) && !sensors.contains(&topic));
                } else {
                    assert!(sensors.contains(&topic));
                    let entity: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(entity["state_topic"], "owner/room/state");
                    assert_eq!(entity["availability_topic"], "owner/room/availability");
                    assert!(topic.contains("/dcentrald_021122334455/"));
                    assert_eq!(entity["device"]["identifiers"], serde_json::json!([format!("dcentrald_{ID}")]));
                    assert!(entity.get("command_topic").is_none());
                    if topic.ends_with("/power/config") {
                        assert_eq!(entity["unit_of_measurement"], "W");
                        assert_eq!(entity["json_attributes_topic"], "owner/room/state");
                        assert!(entity["value_template"].as_str().unwrap().contains("live_power_available"));
                    }
                    seen.insert(topic);
                }
            }
            // Dropping the socket forces a second CONNACK on the same running publisher.
        }
        stop.cancel();
        publisher.await.unwrap().unwrap();
        let (withdrawal_peer, result) = tokio::join!(async {
            let mut socket = accept(&listener).await;
            let mut withdrawn = BTreeSet::new();
            while withdrawn.len() < all.len() {
                let (topic, body) = publication(&mut socket, "withdrawn").await;
                assert!(body.is_empty() && all.contains(&topic));
                assert!(withdrawn.insert(topic));
            }
            assert_eq!(withdrawn, all);
            // Keep the connection open while the client reads its final PUBACK.
            socket
        }, withdraw_device_discovery(&config, MAC));
        result.unwrap();
        drop(withdrawal_peer);

        // Keep the unit identity across an operator prefix change. The retired
        // configs must now point exclusively at the replacement state stream.
        let replacement = MqttPublisherConfig { topic_prefix: "home/renamed".into(), ..config };
        let (_keep_stats, rx) = broadcast::channel(2);
        let stop = CancellationToken::new();
        let publisher = tokio::spawn(run_publisher(replacement, rx, MAC.into(), stop.clone(), None));
        let mut socket = accept(&listener).await;
        let mut replaced = BTreeSet::new();
        let mut online = false;
        while replaced != expected || !online {
            let (topic, body) = publication(&mut socket, "new-prefix").await;
            if topic == "home/renamed/availability" {
                assert_eq!(body, b"online");
                online = true;
            } else if body.is_empty() {
                assert!(all.contains(&topic) && !expected.contains(&topic));
            } else {
                assert!(expected.contains(&topic));
                let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(value["device"]["identifiers"], serde_json::json!([format!("dcentrald_{ID}")]));
                assert_eq!(value["state_topic"], "home/renamed/state");
                assert_eq!(value["availability_topic"], "home/renamed/availability");
                replaced.insert(topic);
            }
        }
        stop.cancel();
        publisher.await.unwrap().unwrap();
    }).await.expect("two publisher sessions and acknowledged retirement");
}

/// A stalled stats producer must let HA expire its value even while MQTT stays online.
#[tokio::test]
#[ignore = "requires unmerged cross-lane upgrade-compat/mqtt.rs.B10-05.patch (expire_after + one-shot frame delivery)"]
async fn stale_sensor_frames_expire() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let config = MqttPublisherConfig {
            broker: format!("mqtt://{}", listener.local_addr().unwrap()),
            topic_prefix: PREFIX.into(),
            discovery: true,
            publish_interval_s: 1,
            username: None,
            password: None,
            device: MqttDeviceIdentity::default(),
        };
        let (stats, rx) = broadcast::channel(2);
        let stop = CancellationToken::new();
        let publisher = tokio::spawn(run_publisher(config, rx, MAC.into(), stop.clone(), None));
        let mut socket = accept(&listener).await;
        let mut expiry = None;
        loop {
            let (topic, body) = publication(&mut socket, "expiry-control").await;
            if topic.ends_with("/power/config") {
                let entity: serde_json::Value = serde_json::from_slice(&body).unwrap();
                expiry = entity["expire_after"].as_u64();
            }
            if topic == format!("{PREFIX}/availability") {
                break;
            }
        }

        let frame = serde_json::json!({
            "wall_watts": 1410, "power_source": "estimated", "power_modeled": true,
            "live_power_available": true, "chains": [{"temp_c": 51}]
        }).to_string();
        stats.send(frame.clone()).unwrap();
        let mut states = 0;
        let mut heartbeats_after_first = 0;
        while heartbeats_after_first < 3 {
            let (kind, bytes) = packet(&mut socket).await;
            let end = 2 + usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
            match kind {
                0x30 => {
                    assert_eq!(&bytes[2..end], b"owner/room/state");
                    assert_eq!(&bytes[end..], frame.as_bytes());
                    states += 1;
                }
                0x33 => {
                    assert_eq!(&bytes[2..end], b"owner/room/availability");
                    assert_eq!(&bytes[end + 2..], b"online");
                    socket.write_all(&[0x40, 2, bytes[end], bytes[end + 1]]).await.unwrap();
                    if states > 0 {
                        heartbeats_after_first += 1;
                    }
                }
                _ => panic!("unexpected MQTT packet type {kind}"),
            }
        }
        stop.cancel();
        publisher.await.unwrap().unwrap();
        println!("B10-MQTT-STALE received={states} post_sample_heartbeats={heartbeats_after_first} expire_after={expiry:?}");
        assert_eq!(states, 1, "a stopped source refreshed a cached measurement");
        assert_eq!(expiry, Some(2), "sensor availability must expire after two publish intervals");
    }).await.expect("publisher kept its connection alive after sample generation stopped");
}
