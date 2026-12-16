//! Discovery intake e2e ( / H3, R3 §1.4/§1.5) over the DEFAULT
//! loopback unicast JSON transport — no cargo feature, no multicast: the
//! burst-collapse coalesce gate, the spoof laws, and the enrolled-device
//! re-address alert, all through the REAL controller intake thread.
//!
//! The mDNS transport rides the SAME ingest path (feature-gated listener
//! feeds the same channel), so these laws hold for both — the feature-
//! gated cross-parity + live-socket tests live in `mdns_e2e.rs`.

mod common;

use common::{wait_until, AlertSink};
use dcent_fleet_controller::inventory::DeviceRecord;
use dcent_fleet_controller::sign::OperatorSigner;
use dcent_fleet_controller::{AlertEngine, ControllerConfig, FleetController};
use std::net::UdpSocket;
use std::time::Duration;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("dcent-intake-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn announce_json(device_id: &str, ip: &str, api_port: u16, extra: &str) -> Vec<u8> {
    format!(
        concat!(
            r#"{{"profile":"dcentos.fleet-announce/v1","schema":1,"device_id":"{id}","#,
            r#""model":"S9","hostname":"miner","ip":"{ip}","api_port":{port},"#,
            r#""mac":"02:00:00:00:00:7a","board_target":"am1-s9","sw_version":"0.9.0"{extra}}}"#
        ),
        id = device_id,
        ip = ip,
        port = api_port,
        extra = extra
    )
    .into_bytes()
}

fn boot(tag: &str) -> (AlertSink, FleetController, std::path::PathBuf) {
    let sink = AlertSink::spawn();
    let alerts = AlertEngine {
        rules: Vec::new(),
        sink: dcent_fleet_controller::WebhookSink::from_url(&sink.url).expect("url"),
    };
    let inventory_path = temp_dir(tag).join("inventory.jsonl");
    let controller = FleetController::start(
        ControllerConfig {
            inventory_path: Some(inventory_path.clone()),
            intake_port: 0,
            alert_webhook_url: Some(sink.url.clone()),
        },
        OperatorSigner::from_seed([0x77; 32]),
        alerts,
    )
    .expect("controller starts");
    (sink, controller, inventory_path)
}

fn jsonl_lines(path: &std::path::Path) -> usize {
    std::fs::read_to_string(path)
        .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0)
}

/// The announcer's real burst shape over the wire: 5 identical datagrams
/// → the device appears AND exactly ONE JSONL line lands (R3 §1.4).
#[test]
fn e2e_burst_of_five_datagrams_lands_one_jsonl_line() {
    let (_sink, controller, inventory_path) = boot("burst");
    let intake = controller.intake_addr().expect("intake");
    let sock = UdpSocket::bind(("127.0.0.1", 0)).expect("client");
    let pkt = announce_json("burst-dev", "127.0.0.1", 41000, "");
    for _ in 0..5 {
        sock.send_to(&pkt, intake).expect("send");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        wait_until(Duration::from_secs(10), || controller.devices().len() == 1),
        "device appears"
    );
    // Let any (wrong) extra appends surface before counting.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        jsonl_lines(&inventory_path),
        1,
        "burst of 5 → exactly 1 JSONL line"
    );
    let dev = controller.devices().first().cloned().expect("row");
    assert!(!dev.verified, "announce-only rows are unverified");
    controller.stop();
}

/// Spoof law (F4 re-proof through the default transport): an announce
/// claiming `enrolled:true` + `cert_sha256` never marks the row verified
/// and never sets cert fields — enrollment truth is the inventory.
#[test]
fn e2e_spoofed_enrolled_hint_never_enrolls() {
    let (_sink, controller, _path) = boot("spoof");
    let intake = controller.intake_addr().expect("intake");
    let sock = UdpSocket::bind(("127.0.0.1", 0)).expect("client");
    let pkt = announce_json(
        "spoof-dev",
        "127.0.0.1",
        41000,
        r#","enrolled":true,"cert_sha256":"ab00000000000000000000000000000000000000000000000000000000000000""#,
    );
    sock.send_to(&pkt, intake).expect("send");
    assert!(
        wait_until(Duration::from_secs(10), || controller.devices().len() == 1),
        "row appears (unverified)"
    );
    let dev = controller.devices().first().cloned().expect("row");
    assert!(!dev.verified);
    assert!(dev.cert_serial.is_none());
    assert!(dev.cert_expires_unix.is_none());
    // Malformed packets are ignored; the listener keeps listening.
    sock.send_to(b"garbage-not-json", intake).expect("send");
    sock.send_to(&announce_json("second-dev", "127.0.0.1", 41001, ""), intake)
        .expect("send");
    assert!(
        wait_until(Duration::from_secs(10), || controller.devices().len() == 2),
        "listener survived garbage"
    );
    controller.stop();
}

/// Same device_id from a second address inside the window: last-wins
/// (documented) and — for an UNENROLLED device — NO alert fires.
#[test]
fn e2e_unenrolled_readdress_is_last_wins_and_silent() {
    let (sink, controller, _path) = boot("spoof-dup");
    let intake = controller.intake_addr().expect("intake");
    let sock = UdpSocket::bind(("127.0.0.1", 0)).expect("client");
    sock.send_to(&announce_json("dup-dev", "127.0.0.1", 41000, ""), intake)
        .expect("send 1");
    assert!(wait_until(Duration::from_secs(10), || controller.devices().len() == 1));
    sock.send_to(&announce_json("dup-dev", "10.9.9.9", 42222, ""), intake)
        .expect("send 2");
    assert!(wait_until(Duration::from_secs(10), || controller
        .devices()
        .first()
        .is_some_and(|d| d.ip == "10.9.9.9")));
    let dev = controller.devices().first().cloned().expect("row");
    assert_eq!(dev.api_port, 42222, "last-wins");
    std::thread::sleep(Duration::from_millis(400));
    assert!(
        sink.hits().is_empty(),
        "unenrolled address moves are silent: {:?}",
        sink.hits()
    );
    controller.stop();
}

/// An ENROLLED device (pre-seeded certified inventory row) that changes
/// its REST address raises the `device_readdressed` alert at the operator
/// webhook — surfaced for adjudication, never auto-acted-on.
#[test]
fn e2e_enrolled_readdress_raises_operator_alert() {
    let dir = temp_dir("readdress");
    let inventory_path = dir.join("inventory.jsonl");
    // Pre-seed a certified row (the enrollment choke point's output shape).
    let seeded = DeviceRecord {
        device_id: "enrolled-dev".into(),
        model: "S9".into(),
        hostname: "miner".into(),
        ip: "127.0.0.1".into(),
        api_port: 41000,
        mac: "02:00:00:00:00:7a".into(),
        board_target: "am1-s9".into(),
        sw_version: "0.9.0".into(),
        first_seen_unix: 1,
        last_seen_unix: 1,
        verified: true,
        cert_serial: Some("00a1".into()),
        cert_expires_unix: Some(1_900_000_000),
    };
    std::fs::write(
        &inventory_path,
        serde_json::to_string(&seeded).expect("ser") + "\n",
    )
    .expect("seed");

    let sink = AlertSink::spawn();
    let alerts = AlertEngine {
        rules: Vec::new(),
        sink: dcent_fleet_controller::WebhookSink::from_url(&sink.url).expect("url"),
    };
    let controller = FleetController::start(
        ControllerConfig {
            inventory_path: Some(inventory_path),
            intake_port: 0,
            alert_webhook_url: Some(sink.url.clone()),
        },
        OperatorSigner::from_seed([0x78; 32]),
        alerts,
    )
    .expect("controller starts");
    assert_eq!(controller.devices().len(), 1, "certified row loaded");

    let intake = controller.intake_addr().expect("intake");
    let sock = UdpSocket::bind(("127.0.0.1", 0)).expect("client");
    // The device (or an imitator) now announces from a different address.
    sock.send_to(&announce_json("enrolled-dev", "10.66.66.66", 43333, ""), intake)
        .expect("send");
    assert!(
        wait_until(Duration::from_secs(10), || controller
            .devices()
            .first()
            .is_some_and(|d| d.ip == "10.66.66.66")),
        "address updated last-wins"
    );
    assert!(
        wait_until(Duration::from_secs(20), || sink
            .hits()
            .iter()
            .any(|h| h.contains("device_readdressed") && h.contains("enrolled-dev"))),
        "re-address alert at the sink: {:?}",
        sink.hits()
    );
    // The certified trust state survives the move (listing changed,
    // trust did not — control-plane traffic is signature-gated anyway).
    let dev = controller.devices().first().cloned().expect("row");
    assert!(dev.verified);
    assert!(dev.cert_serial.is_some());
    controller.stop();
}
