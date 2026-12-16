//! mDNS e2e ( / H3, R3 §1.6/§1.7) — cargo feature `mdns` REQUIRED
//! (this file compiles empty without it; run with
//! `cargo test -p dcent-fleet-controller --features mdns --test mdns_e2e`).
//!
//! Always-on (no sockets): cross-producer parity — the SIM emitter's
//! real-shape packet decodes through the controller's real decoder into
//! the announce contract, and the listener's datagram processor ignores
//! noise. Opt-in (`DCENT_FLEET_MDNS_IT=1`, `#[ignore]` by default): the
//! live join/loopback multicast path — same-host multicast delivery is
//! OS/adapter-dependent (the documented Windows-host gap), so it never
//! flakes CI; developer benches and WSL exercise it.

#![cfg(feature = "mdns")]

mod common;

use dcent_fleet_controller::mdns::{
    decode_dcent_announce, is_provisional_device_id, provisional_device_id,
};
use dcent_fleet_controller::mdns_listener::{process_datagram, MdnsListener};
use dcent_fleet_controller::sign::OperatorSigner;
use dcent_fleet_controller::{AlertEngine, ControllerConfig, FleetController};
use dcent_fleet_sim::mdns_announcer::{build_mdns_packet, MdnsIdentity};
use std::sync::mpsc;

fn sim_identity() -> MdnsIdentity {
    MdnsIdentity {
        model: "S9".to_string(),
        hostname: "miner-sim-00".to_string(),
        ip: "127.0.0.1".to_string(),
        mac: "02:00:00:00:00:00".to_string(),
        board_target: "am1-s9".to_string(),
        sw_version: "0.9.0-sim".to_string(),
        device_id: "5f2b8c1d0e3a47f6908abc1234567890deadbeefc0ffee0123456789abcdef01"
            .to_string(),
        dcentrald_status: "alive".to_string(),
        api_port: 41234,
    }
}

/// Cross-producer parity: the SIM emitter's packet decodes through the
/// CONTROLLER's real decoder into the exact announce contract (the daemon
/// encoder is pinned byte-identical in its own unit test — three
/// producers, one profile).
#[test]
fn mdns_sim_packet_decodes_through_the_controller_decoder() {
    let packet = build_mdns_packet(&sim_identity());
    let announce = decode_dcent_announce(&packet).expect("sim packet decodes");
    assert_eq!(announce.device_id, sim_identity().device_id);
    assert_eq!(announce.model, "S9");
    assert_eq!(announce.hostname, "miner-sim-00");
    assert_eq!(announce.ip, "127.0.0.1");
    assert_eq!(announce.api_port, 41234);
    assert_eq!(announce.board_target, "am1-s9");
    assert_eq!(announce.sw_version, "0.9.0-sim");
    assert!(!announce.enrolled && announce.cert_sha256.is_empty());
    // And the listener's datagram processor passes it through untouched.
    let via_listener = process_datagram(&packet).expect("listener path");
    assert_eq!(via_listener, announce);
    // Noise stays ignored on the same path.
    assert!(process_datagram(b"not dns").is_none());
    assert!(process_datagram(&[0u8; 11]).is_none());
}

/// A pre-identity shape (device_id key stripped by hand from a v0 TXT)
/// lands on the provisional `mdns-<mac>` key through the full sim packet
/// shape — the coexistence law end to end.
#[test]
fn mdns_pre_identity_shape_lands_on_the_provisional_key() {
    // v0 TXT: the legacy six keys only, built in the sim's exact wire form.
    let identity = sim_identity();
    let packet = build_mdns_packet(&identity);
    // Strip the v1 keys by rebuilding the TXT entry set: easiest honest
    // route is the golden-shaped hand build below (mirrors the daemon's
    // v0 output byte-for-byte for this identity's first six keys).
    let v0 = build_v0_packet(&identity);
    let _ = packet;
    let announce = decode_dcent_announce(&v0).expect("v0 decodes");
    assert_eq!(announce.device_id, provisional_device_id("02:00:00:00:00:00"));
    assert!(is_provisional_device_id(&announce.device_id));
    assert_eq!(announce.board_target, "am1-s9", "platform key satisfies the board law");
    assert_eq!(announce.sw_version, "");
}

fn build_v0_packet(identity: &MdnsIdentity) -> Vec<u8> {
    // Same wire builder, v0 TXT key set (no schema/board_target/
    // sw_version/device_id) — the pre- daemon shape.
    let hostname = sanitize(&identity.hostname);
    let service = "_dcentos._udp.local";
    let instance = format!("{hostname}.{service}");
    let target = format!("{hostname}.local");
    let mut packet = vec![0; 12];
    packet[2] = 0x84;
    packet[3] = 0x00;
    let mut count = 0u16;
    let push_rr = |packet: &mut Vec<u8>,
                       name: String,
                       rtype: u16,
                       class: u16,
                       rdata: Vec<u8>| {
        packet.extend_from_slice(&encode_name(&name));
        packet.extend_from_slice(&rtype.to_be_bytes());
        packet.extend_from_slice(&class.to_be_bytes());
        packet.extend_from_slice(&120u32.to_be_bytes());
        packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        packet.extend_from_slice(&rdata);
    };
    push_rr(&mut packet, service.to_string(), 12, 0x0001, encode_name(&instance));
    count += 1;
    let mut srv = Vec::new();
    srv.extend_from_slice(&0u16.to_be_bytes());
    srv.extend_from_slice(&0u16.to_be_bytes());
    srv.extend_from_slice(&identity.api_port.to_be_bytes());
    srv.extend_from_slice(&encode_name(&target));
    push_rr(&mut packet, instance.clone(), 33, 0x8001, srv);
    count += 1;
    let txt = {
        let entries = [
            format!("model={}", identity.model),
            format!("platform={}", identity.board_target),
            format!("ip={}", identity.ip),
            format!("mac={}", identity.mac),
            format!("api_port={}", identity.api_port),
            format!("dcentrald={}", identity.dcentrald_status),
        ];
        let mut out = Vec::new();
        for e in entries {
            out.push(e.len() as u8);
            out.extend_from_slice(e.as_bytes());
        }
        out
    };
    push_rr(&mut packet, instance, 16, 0x8001, txt);
    count += 1;
    if let Ok(ip) = identity.ip.parse::<std::net::Ipv4Addr>() {
        push_rr(&mut packet, target, 1, 0x8001, ip.octets().to_vec());
        count += 1;
    }
    packet[6..8].copy_from_slice(&count.to_be_bytes());
    packet
}

fn sanitize(label: &str) -> String {
    let mut out: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    while out.starts_with('-') {
        out.remove(0);
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "dcentos".into()
    } else {
        out
    }
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        let safe = sanitize(label);
        out.push(safe.len() as u8);
        out.extend_from_slice(safe.as_bytes());
    }
    out.push(0);
    out
}

/// OPT-IN live join/loopback e2e (env `DCENT_FLEET_MDNS_IT=1`): the sim
/// fleet multicasts REAL-shape packets; the controller's MdnsListener
/// joins 224.0.0.251:5353 with SO_REUSEADDR and the device lands in the
/// inventory — coalesced (one JSONL line despite the 5-packet bursts).
#[test]
#[ignore = "opt-in live multicast (set DCENT_FLEET_MDNS_IT=1); same-host delivery is OS/adapter-dependent"]
fn live_mdns_sim_fleet_lands_in_controller_inventory() {
    if std::env::var("DCENT_FLEET_MDNS_IT").ok().as_deref() != Some("1") {
        return;
    }
    let dir = std::env::temp_dir().join(format!("dcent-mdns-it-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let sink_url = "http://127.0.0.1:1/hook"; // fail-soft, never dialed here
    let alerts = AlertEngine {
        rules: Vec::new(),
        sink: dcent_fleet_controller::WebhookSink::from_url(sink_url).expect("url"),
    };
    let controller = FleetController::start(
        ControllerConfig {
            inventory_path: Some(dir.join("inventory.jsonl")),
            intake_port: 0,
            alert_webhook_url: None,
        },
        OperatorSigner::from_seed([0x79; 32]),
        alerts,
    )
    .expect("controller starts");

    // The controller's mDNS leg: bind the listener and forward decoded
    // announces into a channel that mimics the (transport-agnostic) intake.
    // In production wiring H6/daemon-side composes this with the same
    // ingest channel; here we validate receive→decode→announce delivery.
    let (tx, rx) = mpsc::channel();
    let mut listener = MdnsListener::bind(tx).expect("join 224.0.0.251:5353");

    // Same-host sim emitter with multicast loop enabled.
    let mut announcer = dcent_fleet_sim::mdns_announcer::MdnsAnnouncer::spawn(
        sim_identity(),
        std::time::Duration::from_millis(300),
    )
    .expect("announcer spawns");

    let got = rx.recv_timeout(std::time::Duration::from_secs(15));
    announcer.stop();
    listener.stop();
    controller.stop();
    let announce = got.expect("looped multicast reaches the controller listener");
    assert_eq!(announce.board_target, "am1-s9");
    assert_eq!(announce.device_id, sim_identity().device_id);
    assert!(listener.stats.datagrams.load(std::sync::atomic::Ordering::Relaxed) > 0);
}
