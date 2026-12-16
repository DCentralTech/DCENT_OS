//! Device-side (fleet-sim) negative and contract tests over the REAL TCP
//! surface: the REST endpoint itself must reject unsigned / tampered /
//! wrong-key / signed-but-forbidden pushes — not just the verify function.

use dcent_fleet_sim::device::{SimDevice, SimDeviceConfig};
use dcent_fleet_sim::envelope::{
    ConfigPushPayload, PushSemantics, SignedConfigPush, CONFIG_PUSH_PROFILE, CONFIG_PUSH_SCHEMA,
};
use dcent_fleet_sim::SimHandle;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

fn lower_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Test-only operator keypair, generated in-test, never printed.
fn operator_pair() -> (SigningKey, VerifyingKey, String) {
    let seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(17));
    let sk = SigningKey::from_bytes(&seed);
    let vk = VerifyingKey::from(&sk);
    (sk, vk, lower_hex(&vk.to_bytes()))
}

fn spawn_device(pubkey_hex: &str) -> SimHandle {
    let cfg = SimDeviceConfig::from_slot(
        7,
        "S9",
        "am1-s9",
        13.5,
        780.0,
        vec![61.5, 58.25],
        pubkey_hex,
    );
    SimDevice::spawn(cfg).expect("sim device spawns")
}

fn post_envelope(dev: &SimHandle, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(dev.addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let req = format!(
        "POST /api/config/apply HTTP/1.1\r\nHost: sim\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    s.write_all(req.as_bytes()).expect("write");
    let mut buf = String::new();
    s.read_to_string(&mut buf).expect("read");
    let status: u16 = buf
        .split_whitespace()
        .nth(1)
        .and_then(|t| t.parse().ok())
        .unwrap_or(0);
    let body = buf
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

fn safe_payload() -> ConfigPushPayload {
    let mut config = BTreeMap::new();
    config.insert(
        "pool_url".to_string(),
        serde_json::json!("stratum+tcp://t.local:3333"),
    );
    ConfigPushPayload {
        schema: CONFIG_PUSH_SCHEMA,
        product: "DCENT_OS".to_string(),
        board_targets: vec!["am1-s9".to_string()],
        semantics: PushSemantics::Merge,
        config,
    }
}

fn signed_body(sk: &SigningKey, payload: &ConfigPushPayload) -> String {
    let payload_str = serde_json::to_string(payload).expect("ser payload");
    let sig = sk.sign(payload_str.as_bytes());
    serde_json::to_string(&SignedConfigPush {
        profile: CONFIG_PUSH_PROFILE.to_string(),
        payload: payload_str,
        signature: lower_hex(&sig.to_bytes()),
    })
    .expect("ser envelope")
}

#[test]
fn device_rejects_unsigned_push_with_401() {
    let (_sk, _vk, pk) = operator_pair();
    let mut dev = spawn_device(&pk);
    let payload_str = serde_json::to_string(&safe_payload()).expect("ser");
    let unsigned = serde_json::to_string(&SignedConfigPush {
        profile: CONFIG_PUSH_PROFILE.to_string(),
        payload: payload_str,
        signature: "00".repeat(64),
    })
    .expect("ser");
    let (status, body) = post_envelope(&dev, &unsigned);
    assert_eq!(status, 401, "unsigned push must be unauthorized: {body}");
    assert!(body.contains("error"));
    dev.stop();
}

#[test]
fn device_rejects_tampered_payload_with_401() {
    let (sk, _vk, pk) = operator_pair();
    let mut dev = spawn_device(&pk);
    // Signature over payload A...
    let payload_str = serde_json::to_string(&safe_payload()).expect("ser");
    let sig = sk.sign(payload_str.as_bytes());
    // ...but ship payload B (pool_user injected) under signature A.
    let mut tampered = safe_payload();
    tampered
        .config
        .insert("pool_user".to_string(), serde_json::json!("evil-worker"));
    let tampered_str = serde_json::to_string(&tampered).expect("ser");
    let body = serde_json::to_string(&SignedConfigPush {
        profile: CONFIG_PUSH_PROFILE.to_string(),
        payload: tampered_str,
        signature: lower_hex(&sig.to_bytes()),
    })
    .expect("ser");
    let (status, resp) = post_envelope(&dev, &body);
    assert_eq!(status, 401, "tampered payload must be unauthorized: {resp}");
    dev.stop();
}

#[test]
fn device_rejects_wrong_operator_key_with_401() {
    let (_sk, _vk, pk) = operator_pair();
    // Sign with a DIFFERENT key than the one pinned into the device.
    let imposter_seed: [u8; 32] =
        core::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(101));
    let imposter = SigningKey::from_bytes(&imposter_seed);
    let mut dev = spawn_device(&pk);
    let body = signed_body(&imposter, &safe_payload());
    let (status, resp) = post_envelope(&dev, &body);
    assert_eq!(status, 401, "wrong-key push must be unauthorized: {resp}");
    dev.stop();
}

/// C2-F1 mandatory negative test, over the wire, for EVERY exact denylist
/// entry (exhaustive sweep — not samples).
#[test]
fn device_rejects_signed_but_forbidden_config_for_every_denylist_entry() {
    let (sk, _vk, pk) = operator_pair();
    let mut dev = spawn_device(&pk);
    for field in dcent_fleet_sim::denylist::DEVICE_SAFETY_DENYLIST {
        let mut payload = safe_payload();
        payload
            .config
            .insert((*field).to_string(), serde_json::json!(true));
        let body = signed_body(&sk, &payload);
        let (status, resp) = post_envelope(&dev, &body);
        assert_eq!(
            status, 403,
            "signed-but-forbidden {field} must be forbidden: {resp}"
        );
        assert!(resp.contains(*field), "error must name {field}: {resp}");
    }
    // And a renamed family variant the exact list cannot see.
    let mut payload = safe_payload();
    payload
        .config
        .insert("am2_immersion_profile".to_string(), serde_json::json!(true));
    let (status, resp) = post_envelope(&dev, &signed_body(&sk, &payload));
    assert_eq!(status, 403, "family-rule variant must be forbidden: {resp}");
    // C6-F1: the selfcal family catches rename variants the exact list
    // cannot see, exactly like the immersion family does.
    let mut payload = safe_payload();
    payload
        .config
        .insert("chain0_selfcal_gain".to_string(), serde_json::json!(true));
    let (status, resp) = post_envelope(&dev, &signed_body(&sk, &payload));
    assert_eq!(status, 403, "selfcal family variant must be forbidden: {resp}");
    dev.stop();
}

#[test]
fn device_rejects_oversized_body_and_unknown_routes() {
    let (_sk, _vk, pk) = operator_pair();
    let mut dev = spawn_device(&pk);
    // Body over MAX_CONFIG_PUSH_BYTES: rejected at the HTTP layer.
    let mut s = TcpStream::connect(dev.addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let big = "x".repeat(70 * 1024);
    let req = format!(
        "POST /api/config/apply HTTP/1.1\r\nHost: sim\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        big.len(),
        big
    );
    s.write_all(req.as_bytes()).expect("write");
    let mut buf = String::new();
    s.read_to_string(&mut buf).expect("read");
    assert!(
        buf.starts_with("HTTP/1.1 400"),
        "oversized body must 400: {buf}"
    );

    // Unknown route 404s.
    let mut s2 = TcpStream::connect(dev.addr).expect("connect 2");
    s2.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout 2");
    s2.write_all(b"GET /nope HTTP/1.1\r\nHost: sim\r\nConnection: close\r\n\r\n")
        .expect("write 2");
    let mut buf2 = String::new();
    s2.read_to_string(&mut buf2).expect("read 2");
    assert!(buf2.starts_with("HTTP/1.1 404"));
    dev.stop();
}

#[test]
fn valid_signed_push_is_applied_and_visible_in_status() {
    let (sk, _vk, pk) = operator_pair();
    let mut dev = spawn_device(&pk);
    let (status, resp) = post_envelope(&dev, &signed_body(&sk, &safe_payload()));
    assert_eq!(status, 200, "valid push must apply: {resp}");

    let mut s = TcpStream::connect(dev.addr).expect("connect status");
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    s.write_all(b"GET /api/status HTTP/1.1\r\nHost: sim\r\nConnection: close\r\n\r\n")
        .expect("write status");
    let mut buf = String::new();
    s.read_to_string(&mut buf).expect("read status");
    let body = buf
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or_default();
    let parsed: serde_json::Value = serde_json::from_str(body).expect("status json");
    assert_eq!(
        parsed["pool_url"].as_str(),
        Some("stratum+tcp://t.local:3333")
    );
    dev.stop();
}
