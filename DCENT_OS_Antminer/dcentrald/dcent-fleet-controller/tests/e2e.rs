//! End-to-end fleet suite: controller + simulator, all on loopback, zero
//! live hardware. Covers the mission's required story:
//! - discovery of a 5-device sim fleet;
//! - inventory persistence round-trip;
//! - signed push accepted (valid signature, safe fields);
//! - NEGATIVE: unsigned push rejected, tampered payload rejected,
//!   FORBIDDEN-FIELD push rejected at BOTH controller and device;
//! - alert fires to a localhost test sink;
//! - no-egress assertion via the connection guard/counter.

mod common;

use common::{wait_until, AlertSink};
use dcent_fleet_controller::alerts::{AlertEngine, AlertRule, Comparator, Metric};
use dcent_fleet_controller::envelope::{
    ConfigPushPayload, PushSemantics, SignedConfigPush, CONFIG_PUSH_PROFILE, CONFIG_PUSH_SCHEMA,
};
use dcent_fleet_controller::error::FleetError;
use dcent_fleet_controller::inventory::Inventory;
use dcent_fleet_controller::sign::OperatorSigner;
use dcent_fleet_controller::{ControllerConfig, FleetController};
use dcent_fleet_sim::device::{SimFleet, SimFleetSpec};
use std::collections::BTreeMap;
use std::time::Duration;

fn operator() -> OperatorSigner {
    // Test-only key, generated in-test, never printed, never committed.
    OperatorSigner::from_seed([0xd5; 32])
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("dcent-fleet-e2e-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

/// Boot the full stack: alert sink + controller + 5-device sim fleet
/// (device slot 4 gets a degraded hashrate for the alert test).
struct Stack {
    sink: AlertSink,
    controller: FleetController,
    fleet: SimFleet,
    inventory_path: std::path::PathBuf,
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.controller.stop();
    }
}

fn boot(tag: &str) -> Stack {
    let sink = AlertSink::spawn();
    let inventory_path = temp_dir(tag).join("inventory.jsonl");
    let _ = std::fs::remove_file(&inventory_path);

    let alerts = AlertEngine {
        rules: vec![AlertRule {
            name: "hashrate-collapse".to_string(),
            metric: Metric::HashrateThs,
            comparator: Comparator::Below,
            threshold: 5.0,
            board_target: None,
        }],
        sink: dcent_fleet_controller::alerts::WebhookSink::from_url(&sink.url).expect("url"),
    };

    // Controller first: the sim fleet needs the intake address.
    let controller = FleetController::start(
        ControllerConfig {
            inventory_path: Some(inventory_path.clone()),
            intake_port: 0,
            alert_webhook_url: Some(sink.url.clone()),
        },
        operator(),
        alerts,
    )
    .expect("controller starts");

    let intake = controller.intake_addr().expect("intake bound");
    let spec = SimFleetSpec::default_fleet(5, Some(4))
        .with_operator_pubkey(operator().public_key_hex())
        .with_announce_addr(intake);
    let fleet = SimFleet::spawn(&spec).expect("fleet spawns");

    Stack {
        sink,
        controller,
        fleet,
        inventory_path,
    }
}

fn safe_push_payload(boards: &[&str]) -> ConfigPushPayload {
    let mut config = BTreeMap::new();
    config.insert(
        "pool_url".to_string(),
        serde_json::json!("stratum+tcp://fleet-e2e.local:3333"),
    );
    config.insert("pool_user".to_string(), serde_json::json!("fleet-worker"));
    ConfigPushPayload {
        schema: CONFIG_PUSH_SCHEMA,
        product: "DCENT_OS".to_string(),
        board_targets: boards.iter().map(|s| s.to_string()).collect(),
        semantics: PushSemantics::Merge,
        config,
    }
}

#[test]
fn e2e_discover_persist_push_alert_and_prove_no_egress() {
    let mut stack = boot("full");

    // --- 1. Discovery: 5 devices land in the inventory. ---
    let discovered = wait_until(Duration::from_secs(15), || {
        stack.controller.devices().len() == 5
    });
    assert!(
        discovered,
        "expected 5 devices, got {}",
        stack.controller.devices().len()
    );
    assert_eq!(stack.fleet.len(), 5, "sim fleet itself has 5 devices");
    let devices = stack.controller.devices();
    assert_eq!(devices.len(), 5);
    let boards: Vec<&str> = devices.iter().map(|d| d.board_target.as_str()).collect();
    for expected in ["am1-s9", "am2-s19", "am3-s21"] {
        assert!(
            boards.contains(&expected),
            "missing board {expected} in {boards:?}"
        );
    }

    // --- 2. Inventory persistence round-trip (fresh load sees all 5). ---
    stack.controller.stop();
    let reloaded = Inventory::load(&stack.inventory_path).expect("reload");
    assert_eq!(reloaded.len(), 5, "JSONL must round-trip every device");

    // --- 3. Signed push accepted by every device (valid sig, safe fields). ---
    let envelope = stack
        .controller
        .compose_signed_push(safe_push_payload(&["am1-s9", "am2-s19", "am3-s21"]))
        .expect("safe push composes");
    let outcomes = stack.controller.push("", &envelope);
    assert_eq!(outcomes.len(), 5);
    for o in &outcomes {
        assert!(
            o.accepted,
            "device {} rejected valid push: {} {}",
            o.device_id, o.status, o.detail
        );
    }
    // The applied config is visible in collected status.
    let sample = stack.controller.devices().first().cloned().expect("device");
    let status = stack.controller.collect_status(&sample).expect("status");
    assert_eq!(status.pool_url, "stratum+tcp://fleet-e2e.local:3333");

    // --- 4a. NEGATIVE: forbidden-field push rejected at the CONTROLLER ---
    // (composition time, before anything is signed or sent).
    let mut forbidden = safe_push_payload(&["am1-s9"]);
    forbidden
        .config
        .insert("voltage_actuation".to_string(), serde_json::json!(true));
    match stack.controller.compose_signed_push(forbidden) {
        Err(FleetError::ForbiddenSafetyFields(msg)) => {
            assert!(msg.contains("C2-F1"));
            assert!(msg.contains("voltage_actuation"));
        }
        other => panic!("controller must refuse to compose forbidden push, got {other:?}"),
    }

    // --- 4b. NEGATIVE: forbidden-field push rejected at the DEVICE ---
    // (signed with the REAL operator key — bypassing compose on purpose —
    // the device's independent denylist wall must still refuse it).
    let mut evil = safe_push_payload(&["am1-s9", "am2-s19", "am3-s21"]);
    evil.config
        .insert("immersion_enabled".to_string(), serde_json::json!(true));
    let evil_env = hand_signed_envelope(&evil);
    let outcomes = stack.controller.push("", &evil_env);
    assert_eq!(outcomes.len(), 5);
    for o in &outcomes {
        assert_eq!(
            o.status, 403,
            "device must 403 a signed-but-forbidden push: {}",
            o.detail
        );
        assert!(
            o.detail.contains("C2-F1"),
            "device error must be the loud C2-F1 line: {}",
            o.detail
        );
    }

    // --- 4c. NEGATIVE: unsigned push rejected by controller verify AND ---
    // by the device over the wire.
    let mut unsigned = hand_signed_envelope(&safe_push_payload(&["am1-s9"]));
    unsigned.signature = "00".repeat(64);
    let raw_unsigned = serde_json::to_vec(&unsigned).expect("ser");
    let verify =
        dcent_fleet_controller::envelope::verify_signed_push(&raw_unsigned, &operator().verifier());
    assert!(
        matches!(verify, Err(FleetError::Verification(_))),
        "controller verify must reject unsigned"
    );
    let outcomes = stack.controller.push("", &unsigned);
    assert!(
        outcomes.iter().all(|o| o.status == 401),
        "devices must 401 unsigned: {outcomes:?}"
    );

    // --- 4d. NEGATIVE: tampered payload rejected (signature covers the ---
    // exact payload bytes; swapping the payload breaks verification).
    let mut tampered = hand_signed_envelope(&safe_push_payload(&["am1-s9"]));
    tampered.payload = {
        let mut p = safe_push_payload(&["am1-s9"]);
        p.config
            .insert("pool_user".to_string(), serde_json::json!("evil-worker"));
        serde_json::to_string(&p).expect("ser")
    };
    let raw_tampered = serde_json::to_vec(&tampered).expect("ser");
    assert!(matches!(
        dcent_fleet_controller::envelope::verify_signed_push(&raw_tampered, &operator().verifier()),
        Err(FleetError::Verification(_))
    ));
    let outcomes = stack.controller.push("", &tampered);
    assert!(
        outcomes.iter().all(|o| o.status == 401),
        "devices must 401 tampered: {outcomes:?}"
    );

    // --- 5. Alert: the degraded device (slot 4, ~5% hashrate) fires the ---
    // rule and the localhost sink receives the webhook POST.
    let fired = stack.controller.evaluate_alerts();
    assert_eq!(
        fired.len(),
        1,
        "exactly the degraded device fires: {fired:?}"
    );
    assert_eq!(
        fired.first().map(|e| e.rule.as_str()),
        Some("hashrate-collapse")
    );
    let sink_got = wait_until(Duration::from_secs(5), || !stack.sink.hits().is_empty());
    assert!(sink_got, "alert webhook must reach the sink");
    let hit = stack.sink.hits().first().cloned().unwrap_or_default();
    assert!(hit.contains("hashrate-collapse"), "sink body: {hit}");
    assert!(hit.contains("\"device_id\""), "sink body: {hit}");

    // --- 6. NO-EGRESS assertion (C2-F3 falsification hook): during the ---
    // whole run the guard accepted ONLY loopback device-API connections
    // and the operator-configured webhook, and refused nothing-suspicious.
    let refused = stack.controller.egress.forbidden_attempts();
    assert!(
        refused.is_empty(),
        "guard must have refused nothing-normal, got {refused:?}"
    );
    let counts = stack.controller.egress.connection_counts();
    let device_conns = counts.get("device-api").copied().unwrap_or(0);
    let webhook_conns = counts.get("operator-webhook").copied().unwrap_or(0);
    assert!(
        device_conns >= 5,
        "expected device API traffic, counts: {counts:?}"
    );
    assert_eq!(
        webhook_conns, 1,
        "exactly one webhook delivery, counts: {counts:?}"
    );
    // And the guard actively refuses internet destinations when asked.
    let blocked = stack.controller.egress.connect(
        "93.184.216.34",
        443,
        dcent_fleet_controller::egress::EgressPurpose::DeviceApi,
    );
    assert!(blocked.is_err(), "internet dial must be refused");
    assert_eq!(stack.controller.egress.forbidden_attempts().len(), 1);

    // Drop order: controller threads stopped by Drop; sim fleet stops on drop.
    let _ = &mut stack;
}

/// Build a signed envelope WITHOUT the compose gate — used only by the
/// negative tests to simulate an attacker (or a buggy future controller)
/// that signs forbidden or tampered content directly.
fn hand_signed_envelope(payload: &ConfigPushPayload) -> SignedConfigPush {
    let signer = operator();
    let payload_str = serde_json::to_string(payload).expect("ser payload");
    SignedConfigPush {
        profile: CONFIG_PUSH_PROFILE.to_string(),
        signature: signer.sign_hex(payload_str.as_bytes()),
        payload: payload_str,
    }
}

#[test]
fn e2e_push_targets_only_the_addressed_board() {
    let mut stack = boot("boards");
    assert!(wait_until(Duration::from_secs(15), || stack
        .controller
        .devices()
        .len()
        == 5));

    // Push addressing only am1-s19... (am1-s9) — S19/S21 devices must 409.
    let envelope = stack
        .controller
        .compose_signed_push(safe_push_payload(&["am1-s9"]))
        .expect("composes");
    let outcomes = stack.controller.push("", &envelope);
    assert_eq!(outcomes.len(), 5);
    for o in &outcomes {
        let device = stack
            .controller
            .devices()
            .iter()
            .find(|d| d.device_id == o.device_id)
            .cloned()
            .unwrap_or_else(|| panic!("unknown device {}", o.device_id));
        if device.board_target == "am1-s9" {
            assert!(o.accepted, "addressed device must accept: {}", o.detail);
        } else {
            assert_eq!(
                o.status, 409,
                "unaddressed device must 409: {} {}",
                o.device_id, o.detail
            );
        }
    }
    let _ = &mut stack;
}

#[test]
fn e2e_metrics_endpoint_is_scrapeable() {
    let mut stack = boot("metrics");
    assert!(wait_until(Duration::from_secs(15), || stack
        .controller
        .devices()
        .len()
        == 5));
    let device = stack.controller.devices().first().cloned().expect("device");
    let resp = dcent_fleet_controller::httpc::get(
        &stack.controller.egress,
        &device.ip,
        device.api_port,
        "/metrics",
        dcent_fleet_controller::egress::EgressPurpose::DeviceApi,
    )
    .expect("scrape");
    assert_eq!(resp.status, 200);
    let text = String::from_utf8_lossy(&resp.body).to_string();
    assert!(text.contains("dcentos_sim_hashrate_ths"), "metrics: {text}");
    let _ = &mut stack;
}
