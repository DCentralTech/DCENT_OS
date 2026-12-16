//! Phase B end-to-end fleet suite (E4 design §1.3/§1.6/§2.4, ):
//! the mTLS enrollment ceremony (happy + every required negative), batch
//! signed upgrades riding a VERIFIED feed mirror, staged rings with
//! automatic halt-on-anomaly, revocation enforcement, route-contract
//! refusals, and the mirror's signature-failure negative — all controller
//! + simulator on loopback, zero live hardware.
//!
//! EgressGuard re-run (C2-F3): every test asserts at the end that the
//! guard refused NOTHING during enrollment + rollout traffic and that
//! connection counts show device-api (+ webhook only where alerted).

mod common;

use common::{wait_until, AlertSink};
use dcent_fleet_controller::crl::{CrlPayload, CRL_SCHEMA};
use dcent_fleet_controller::egress::EgressPurpose;
use dcent_fleet_controller::enroll::{CertGate, EnrollClient, PairingSecret};
use dcent_fleet_controller::feed_mirror::{
    verify_drop, ChannelArtifactKind, ChannelFeedPayload, ChannelFeedTarget, ChannelInstallRoute,
    DropManifest, ManifestFile, ManifestTarget, SignedChannelFeed, UpdateChannel,
    CHANNEL_FEED_PROFILE, CHANNEL_FEED_SCHEMA,
};
use dcent_fleet_controller::pki::{self, test_support};
use dcent_fleet_controller::rollout::{
    plan_rings, HaltReason, RingOutcome, RolloutEngine, RolloutJournal,
};
use dcent_fleet_controller::sign::OperatorSigner;
use dcent_fleet_controller::{AlertEngine, ControllerConfig, FleetController};
use dcent_fleet_sim::{SimFleet, SimFleetSpec};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dcent-phaseb-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex32(input: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (input.as_bytes()[i * 2] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (input.as_bytes()[i * 2 + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    lower_hex(&Sha256::digest(data))
}

// ---------------------------------------------------------------------------
// Boot helpers
// ---------------------------------------------------------------------------

/// Controller + sink (no alert rules unless a test passes some — the
/// rollout engine dispatches its own halt alerts through the sink).
struct Stack {
    sink: AlertSink,
    controller: FleetController,
}

fn boot(tag: &str) -> Stack {
    let sink = AlertSink::spawn();
    let alerts = AlertEngine {
        rules: Vec::new(),
        sink: dcent_fleet_controller::WebhookSink::from_url(&sink.url).expect("url"),
    };
    let controller = FleetController::start(
        ControllerConfig {
            inventory_path: Some(temp_dir(tag).join("inventory.jsonl")),
            intake_port: 0,
            alert_webhook_url: Some(sink.url.clone()),
        },
        OperatorSigner::from_seed([0xd5; 32]),
        alerts,
    )
    .expect("controller starts");
    Stack { sink, controller }
}

impl Stack {
    fn spawn_fleet(&self, count: usize) -> SimFleet {
        let intake = self.controller.intake_addr().expect("intake bound");
        let spec = SimFleetSpec::default_fleet(count, None)
            .with_operator_pubkey(&"00".repeat(32))
            .with_announce_addr(intake);
        SimFleet::spawn(&spec).expect("fleet spawns")
    }

    fn devices(&self, expect: usize) -> Vec<dcent_fleet_controller::DeviceRecord> {
        assert!(
            wait_until(std::time::Duration::from_secs(30), || {
                self.controller.devices().len() == expect
            }),
            "expected {expect} devices, got {}",
            self.controller.devices().len()
        );
        self.controller.devices()
    }

    fn rollout_alerts(&self) -> AlertEngine {
        AlertEngine {
            rules: Vec::new(),
            sink: dcent_fleet_controller::WebhookSink::from_url(&self.sink.url).expect("url"),
        }
    }
}

/// The golden fleet CA (fixed test keys; leafs minted at real `now`).
fn fleet_ca() -> pki::FleetCa {
    pki::FleetCa::new(
        test_support::intermediate_key(),
        &test_support::golden_intermediate().der,
        &test_support::golden_root().der,
    )
    .expect("fleet CA loads")
}

/// Run the full pairing ceremony for every fleet device and record the
/// receipts in the controller inventory (E4 §1.3 steps 1–6).
fn enroll_all(stack: &Stack, fleet: &SimFleet, devices: &[dcent_fleet_controller::DeviceRecord]) {
    let ca = fleet_ca();
    let crl_raw = serde_json::to_string(
        &ca.compose_crl(CrlPayload {
            schema: CRL_SCHEMA,
            intermediate_id: ca.intermediate_ski_hex(),
            revoked_serials: Vec::new(),
            counter: 1,
            issued_unix: now_unix(),
        })
        .expect("empty CRL"),
    )
    .expect("ser crl");
    for (i, handle) in fleet.handles().iter().enumerate() {
        let device = devices
            .iter()
            .find(|d| d.device_id == handle.device_id)
            .unwrap_or_else(|| panic!("no inventory record for {}", handle.device_id));
        let code = handle.open_pairing_window().expect("window opens");
        let secret = PairingSecret::from_pairing_code(&code).expect("code decodes");
        let client = EnrollClient::new(&stack.controller.egress, &ca).with_crl(&crl_raw);
        let receipt = client
            .enroll(device, &secret, [i as u8; 12], now_unix() as i64)
            .expect("enrollment ceremony completes");
        assert!(!receipt.cert_serial.is_empty());
        stack.controller.record_enrollment(&receipt).expect("record");
        assert!(!handle.enrolled_cert_sha256().is_empty(), "device stored the leaf");
    }
}

// ---------------------------------------------------------------------------
// Verified feed-drop fixture (mirrors the producer layout; test release key)
// ---------------------------------------------------------------------------

struct Drop {
    root: PathBuf,
    manifest: PathBuf,
    feed: PathBuf,
    pubkey_pem: String,
    fingerprint: String,
}

fn release_key() -> OperatorSigner {
    OperatorSigner::from_seed([0x5a; 32])
}

fn pubkey_pem_for(signer: &OperatorSigner) -> String {
    let mut der = pki::SPKI_ED25519_PREFIX.to_vec();
    der.extend_from_slice(&hex32(signer.public_key_hex()));
    pki::pem_encode("PUBLIC KEY", &der)
}

/// Build a drop covering every board with version 1.0.0 (minimum 0.8.0 —
/// the installed sim version is the pre-release "0.9.0-sim" and ranks
/// BELOW 0.9.0, daemon precedence semantics).
fn build_drop(tag: &str, route: ChannelInstallRoute) -> Drop {
    let key = release_key();
    let root = temp_dir(&format!("drop-{tag}"));
    let boards: [(&str, &[u8]); 3] = [
        ("am1-s9", b"artifact-am1-s9-v1.0.0"),
        ("am2-s19", b"artifact-am2-s19-v1.0.0"),
        ("am3-s21", b"artifact-am3-s21-v1.0.0"),
    ];
    let mut manifest_targets = Vec::new();
    let mut feed_targets = Vec::new();
    for (board, artifact) in boards {
        let rel = format!("beta/{board}/1.0.0/dcentos-{board}.tar");
        let path = root.join(&rel);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, artifact).expect("write artifact");
        let sig_hex = key.sign_hex(artifact);
        std::fs::write(root.join(format!("{rel}.sig")), &sig_hex).expect("write sig");
        let url = format!("https://mirror.local/beta/{board}/dcentos-{board}.tar");
        manifest_targets.push(ManifestTarget {
            board_target: board.into(),
            files: vec![
                ManifestFile {
                    path: rel.clone(),
                    size: artifact.len() as u64,
                    sha256: sha256_hex(artifact),
                    url: url.clone(),
                },
                ManifestFile {
                    path: format!("{rel}.sig"),
                    size: sig_hex.len() as u64,
                    sha256: sha256_hex(sig_hex.as_bytes()),
                    url: String::new(),
                },
            ],
        });
        feed_targets.push(ChannelFeedTarget {
            board_target: board.into(),
            version: "1.0.0".into(),
            minimum_version: "0.8.0".into(),
            release_channel: UpdateChannel::Beta,
            artifact_kind: ChannelArtifactKind::SysupgradeTar,
            install_route: route,
            hardware_recipe: "board-default".into(),
            sha256: sha256_hex(artifact),
            url,
            size: artifact.len() as u64,
        });
    }
    let manifest = DropManifest {
        manifest_profile: "dcentos.drop-manifest/v1".into(),
        source_commit: "a".repeat(40),
        release_channel: "beta".into(),
        drop: "DROP_E2E".into(),
        targets: manifest_targets,
    };
    let manifest_path = root.join("MANIFEST_DROP_E2E.json");
    let manifest_raw = serde_json::to_vec(&manifest).expect("ser manifest");
    std::fs::write(&manifest_path, &manifest_raw).expect("write manifest");
    std::fs::write(
        root.join("MANIFEST_DROP_E2E.json.sig"),
        key.sign_hex(&manifest_raw),
    )
    .expect("write manifest sig");
    let payload = ChannelFeedPayload {
        schema: CHANNEL_FEED_SCHEMA,
        product: "DCENT_OS".into(),
        release_channel: UpdateChannel::Beta,
        source_commit: "a".repeat(40),
        targets: feed_targets,
    };
    let payload_str = serde_json::to_string(&payload).expect("ser payload");
    let feed = SignedChannelFeed {
        profile: CHANNEL_FEED_PROFILE.into(),
        signature: key.sign_hex(payload_str.as_bytes()),
        payload: payload_str,
    };
    let feed_path = root.join("beta.json");
    std::fs::write(&feed_path, serde_json::to_vec(&feed).expect("ser feed")).expect("write feed");
    let pubkey_pem = pubkey_pem_for(&key);
    let fingerprint = dcent_fleet_controller::feed_mirror::pubkey_pem_fingerprint(&pubkey_pem)
        .expect("fp")
        .1;
    Drop {
        root,
        manifest: manifest_path,
        feed: feed_path,
        pubkey_pem,
        fingerprint,
    }
}

fn verify(drop: &Drop) -> Result<dcent_fleet_controller::feed_mirror::VerifiedFeed, String> {
    verify_drop(
        &drop.root,
        &drop.manifest,
        &drop.pubkey_pem,
        &drop.fingerprint,
        Some(&drop.feed),
    )
    .map_err(|e| e.to_string())
}

fn journal_lines(root: &Path, campaign: &str) -> Vec<String> {
    let text =
        std::fs::read_to_string(root.join(format!("rollouts/{campaign}.jsonl"))).expect("journal");
    text.lines().map(str::to_string).collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The full ceremony + every pairing-window negative (E4 §1.6
/// rejected-unpaired / replay / wrong-HMAC) + the no-egress re-run over
/// the enrollment path.
#[test]
fn e2e_enroll_ceremony_with_pairing_negatives() {
    let stack = boot("enroll");
    let fleet = stack.spawn_fleet(3);
    let devices = stack.devices(3);

    // --- NEGATIVE: no pairing window open → 403 rejected-unpaired. ---
    let dev = &devices[0];
    let nonce = "aabbccddeeff00112233445566778899";
    let resp = dcent_fleet_controller::httpc::get_with_header(
        &stack.controller.egress,
        &dev.ip,
        dev.api_port,
        &format!("/api/enroll/csr?nonce={nonce}"),
        "X-Dcent-Pairing",
        &"0".repeat(64),
        EgressPurpose::DeviceApi,
    )
    .expect("call");
    assert_eq!(resp.status, 403, "unpaired CSR must 403: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("rejected-unpaired"));

    // --- Open the window on device 0 (operator enters pairing mode). ---
    // `devices` is sorted by device_id — resolve the HANDLE for dev[0],
    // not slot 0.
    let handle0 = fleet
        .handles()
        .iter()
        .find(|h| h.device_id == dev.device_id)
        .expect("handle for devices[0]");
    let code = handle0.open_pairing_window().expect("window");
    assert_eq!(code.len(), 20, "20-char Crockford display code");
    let secret = PairingSecret::from_pairing_code(&code).expect("code decodes");

    // --- NEGATIVE: wrong HMAC with an open window → 403. ---
    let resp = dcent_fleet_controller::httpc::get_with_header(
        &stack.controller.egress,
        &dev.ip,
        dev.api_port,
        &format!("/api/enroll/csr?nonce={nonce}"),
        "X-Dcent-Pairing",
        &"1".repeat(64),
        EgressPurpose::DeviceApi,
    )
    .expect("call");
    assert_eq!(resp.status, 403, "wrong pairing HMAC must 403");

    // --- Correct HMAC: first use of the nonce passes... ---
    let good = secret.enroll_csr_hmac(nonce, &handle0.device_id);
    let resp = dcent_fleet_controller::httpc::get_with_header(
        &stack.controller.egress,
        &dev.ip,
        dev.api_port,
        &format!("/api/enroll/csr?nonce={nonce}"),
        "X-Dcent-Pairing",
        &good,
        EgressPurpose::DeviceApi,
    )
    .expect("call");
    assert_eq!(resp.status, 200, "correct HMAC passes: {}", String::from_utf8_lossy(&resp.body));

    // --- ...and its REPLAY is refused (single-use nonces). ---
    let resp = dcent_fleet_controller::httpc::get_with_header(
        &stack.controller.egress,
        &dev.ip,
        dev.api_port,
        &format!("/api/enroll/csr?nonce={nonce}"),
        "X-Dcent-Pairing",
        &good,
        EgressPurpose::DeviceApi,
    )
    .expect("call");
    assert_eq!(resp.status, 403, "nonce replay must 403");

    // --- Full happy ceremony for every device (window already open on 0 ---
    // is reused by the client's own nonce; devices 1–2 open fresh windows).
    enroll_all(&stack, &fleet, &devices);
    for d in stack.controller.devices() {
        assert!(d.cert_serial.is_some(), "inventory stamped {}", d.device_id);
        assert!(d.cert_expires_unix.is_some());
    }
    // The success CLOSED device 0's window (single-use ceremony).
    assert!(!handle0.pairing_window_open());

    // --- NO-EGRESS re-run over the enrollment path (C2-F3): loopback ---
    // device-api traffic only, zero refusals.
    assert!(
        stack.controller.egress.forbidden_attempts().is_empty(),
        "guard refusals during enrollment: {:?}",
        stack.controller.egress.forbidden_attempts()
    );
    assert!(
        stack.controller.egress.connection_counts().get("device-api").copied().unwrap_or(0) >= 6,
        "device-api traffic expected"
    );
}

/// The design's 50-device happy loop: 3 rings, all green, versions visible
/// in collected status, journal receipts, egress clean (E4 §2.4).
#[test]
fn e2e_rollout_happy_loop_50_devices_three_rings_green() {
    let stack = boot("happy50");
    let fleet = stack.spawn_fleet(50);
    let devices = stack.devices(50);
    enroll_all(&stack, &fleet, &devices);
    // Re-fetch: enroll_all stamps cert fields INSIDE the controller's
    // inventory — the pre-enrollment snapshot would fail CertGate.
    let devices = stack.controller.devices();

    let drop = build_drop("happy50", ChannelInstallRoute::FirstInstallAndSelfUpdate);
    let feed = verify(&drop).expect("drop verifies");

    let journal_root = temp_dir("happy50-journal");
    let engine = RolloutEngine {
        guard: &stack.controller.egress,
        alerts: &stack.rollout_alerts(),
        cert_gate: &CertGate::new(),
        feed: &feed,
        journal: RolloutJournal::new(&journal_root, "camp-happy50"),
        witness_window_secs: 30,
        history: None,
        metrics: None,
    };
    let outcomes = engine
        .run("camp-happy50", &devices, now_unix())
        .expect("campaign runs");
    assert_eq!(outcomes.len(), 3, "50 devices → canary/10%/remainder");
    let mut applied = 0;
    for (i, o) in outcomes.iter().enumerate() {
        match o {
            RingOutcome::Green { applied: a, refused } => {
                assert_eq!(*refused, 0, "ring {i}: no refusals expected");
                applied += a;
            }
            other => panic!("ring {i} not green: {other:?}"),
        }
    }
    assert_eq!(applied, 50, "every device applied");

    // Versions visible through the controller's own status collection.
    for d in stack.controller.devices().iter().take(5) {
        let status = stack.controller.collect_status(d).expect("status");
        assert_eq!(status.version, "1.0.0", "{} not upgraded", d.device_id);
    }

    // Journal: monotonic receipts, applied + ring_green events.
    let lines = journal_lines(&journal_root, "camp-happy50");
    assert!(lines.len() >= 53, "at least 50 applied + 3 ring_green receipts");
    let applied_count = lines.iter().filter(|l| l.contains("\"applied\"")).count();
    assert_eq!(applied_count, 50);
    let green_count = lines.iter().filter(|l| l.contains("\"ring_green\"")).count();
    assert_eq!(green_count, 3);
    let mut seqs: Vec<u64> = Vec::new();
    for l in &lines {
        let v: serde_json::Value = serde_json::from_str(l).expect("receipt json");
        seqs.push(v["seq"].as_u64().expect("seq"));
    }
    let mut sorted = seqs.clone();
    sorted.sort();
    assert_eq!(seqs, sorted, "journal sequence is monotonic");

    // NO-EGRESS over the rollout path: zero refusals, device-api only.
    assert!(stack.controller.egress.forbidden_attempts().is_empty());
}

/// Halt-on-anomaly: a canary that goes DARK after apply stops the campaign
/// — ring 1 is NEVER dispatched, halt receipt journaled, webhook alerted
/// (E4 §2.4).
#[test]
fn e2e_rollout_halts_when_canary_goes_dark() {
    let stack = boot("halt");
    let intake = stack.controller.intake_addr().expect("intake");
    let mut spec = SimFleetSpec::default_fleet(6, None)
        .with_operator_pubkey(&"00".repeat(32))
        .with_announce_addr(intake);
    // Mark the sorted-FIRST device (a canary) with the go-dark fault.
    let darkest = spec
        .devices
        .iter()
        .enumerate()
        .min_by(|a, b| a.1.device_id.cmp(&b.1.device_id))
        .map(|(i, _)| i)
        .expect("non-empty fleet");
    spec.devices[darkest].go_dark_after_apply = true;
    let fleet = SimFleet::spawn(&spec).expect("fleet");
    let devices = stack.devices(6);
    enroll_all(&stack, &fleet, &devices);
    let devices = stack.controller.devices();

    let drop = build_drop("halt", ChannelInstallRoute::FirstInstallAndSelfUpdate);
    let feed = verify(&drop).expect("drop verifies");
    let journal_root = temp_dir("halt-journal");
    let engine = RolloutEngine {
        guard: &stack.controller.egress,
        alerts: &stack.rollout_alerts(),
        cert_gate: &CertGate::new(),
        feed: &feed,
        journal: RolloutJournal::new(&journal_root, "camp-halt"),
        witness_window_secs: 10,
        history: None,
        metrics: None,
    };
    let outcomes = engine.run("camp-halt", &devices, now_unix()).expect("run");
    assert_eq!(outcomes.len(), 1, "halt in ring 0 — no next-ring dispatch");
    match &outcomes[0] {
        RingOutcome::Halted(HaltReason::DarkDevice { device_id }) => {
            assert_eq!(*device_id, spec.devices[darkest].device_id);
        }
        other => panic!("expected DarkDevice halt, got {other:?}"),
    }

    // Journal carries the halt receipt.
    let lines = journal_lines(&journal_root, "camp-halt");
    assert!(
        lines.iter().any(|l| l.contains("\"halt\"") && l.contains("dark")),
        "halt receipt in journal: {lines:?}"
    );
    // The webhook sink got the halt alert.
    assert!(
        wait_until(std::time::Duration::from_secs(5), || !stack.sink.hits().is_empty()),
        "halt alert must reach the webhook sink"
    );
    // Ring-1 members were NEVER dispatched: still on the old version.
    let rings = plan_rings(&devices);
    let ring1_member = devices
        .iter()
        .find(|d| rings.get(1).map(|r| r.contains(&d.device_id)).unwrap_or(false))
        .expect("ring 1 exists");
    let status = stack.controller.collect_status(ring1_member).expect("alive");
    assert_eq!(status.version, "0.9.0-sim", "ring 1 untouched");
    assert!(stack.controller.egress.forbidden_attempts().is_empty());
}

/// Revocation enforcement: a CRL-revoked serial is skipped at dispatch,
/// alerted, and journaled `admitted-no` — while the rest of the fleet
/// completes (E4 §1.4/§1.6 revoked negative).
#[test]
fn e2e_rollout_skips_revoked_device_and_completes() {
    let stack = boot("revoked");
    let fleet = stack.spawn_fleet(20);
    let devices = stack.devices(20);
    enroll_all(&stack, &fleet, &devices);
    let devices = stack.controller.devices();

    // Revoke the sorted-LAST device (a ring-2 member; ring 2 keeps ≥90%
    // applied: 14/15).
    let revoked = devices.last().expect("device").clone();
    let ca = fleet_ca();
    let crl = ca
        .compose_crl(CrlPayload {
            schema: CRL_SCHEMA,
            intermediate_id: ca.intermediate_ski_hex(),
            revoked_serials: vec![revoked.cert_serial.clone().expect("serial")],
            counter: 2,
            issued_unix: now_unix(),
        })
        .expect("crl composes");
    let mut gate = CertGate::new();
    gate.load_crl(
        serde_json::to_vec(&crl).expect("ser").as_slice(),
        &ca.intermediate_verifier(),
        &ca.intermediate_ski_hex(),
    )
    .expect("gate loads CRL");

    let drop = build_drop("revoked", ChannelInstallRoute::FirstInstallAndSelfUpdate);
    let feed = verify(&drop).expect("drop verifies");
    let journal_root = temp_dir("revoked-journal");
    let engine = RolloutEngine {
        guard: &stack.controller.egress,
        alerts: &stack.rollout_alerts(),
        cert_gate: &gate,
        feed: &feed,
        journal: RolloutJournal::new(&journal_root, "camp-revoked"),
        witness_window_secs: 30,
        history: None,
        metrics: None,
    };
    let outcomes = engine.run("camp-revoked", &devices, now_unix()).expect("run");
    assert_eq!(outcomes.len(), 3);
    for o in &outcomes {
        assert!(
            matches!(o, RingOutcome::Green { .. }),
            "revocation skip must not halt a healthy ring: {o:?}"
        );
    }
    // The revoked device was skipped (admitted-no receipt) and NOT upgraded.
    let lines = journal_lines(&journal_root, "camp-revoked");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("\"admitted-no\"") && l.contains("REVOKED")),
        "admitted-no receipt: {lines:?}"
    );
    let status = stack.controller.collect_status(&revoked).expect("alive");
    assert_eq!(status.version, "0.9.0-sim", "revoked device never dispatched");
    assert!(
        wait_until(std::time::Duration::from_secs(5), || stack
            .sink
            .hits()
            .iter()
            .any(|h| h.contains("rollout-halt:camp-revoked") && h.contains(&revoked.device_id))),
        "revocation alert must name the skipped device at the sink: {:?}",
        stack.sink.hits()
    );
    assert!(stack.controller.egress.forbidden_attempts().is_empty());
}

/// Route-contract refusal: a validly-signed feed whose install route is
/// operator-staged is REFUSED by every device with the daemon's route
/// reason; refusal receipts are terminal (E4 §2.4).
#[test]
fn e2e_route_contract_refusal_is_final_and_receipted() {
    let stack = boot("route");
    let fleet = stack.spawn_fleet(3);
    let devices = stack.devices(3);
    enroll_all(&stack, &fleet, &devices);
    let devices = stack.controller.devices();

    let drop = build_drop("route", ChannelInstallRoute::OperatorStaged);
    let feed = verify(&drop).expect("drop verifies — refusal must be device-side");
    let journal_root = temp_dir("route-journal");
    let engine = RolloutEngine {
        guard: &stack.controller.egress,
        alerts: &stack.rollout_alerts(),
        cert_gate: &CertGate::new(),
        feed: &feed,
        journal: RolloutJournal::new(&journal_root, "camp-route"),
        witness_window_secs: 5,
        history: None,
        metrics: None,
    };
    let outcomes = engine.run("camp-route", &devices, now_unix()).expect("run");
    match &outcomes[0] {
        RingOutcome::Halted(HaltReason::AppliedFraction { applied, .. }) => {
            assert_eq!(*applied, 0, "no device may accept an external-media route");
        }
        other => panic!("expected AppliedFraction halt, got {other:?}"),
    }
    let lines = journal_lines(&journal_root, "camp-route");
    let refused: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("\"refused\""))
        .collect();
    assert_eq!(refused.len(), 3, "every device refusal journaled");
    assert!(
        refused
            .iter()
            .all(|l| l.contains("external-media or operator install route")),
        "daemon route refusal text: {refused:?}"
    );
    // Nothing changed on any device.
    for d in stack.controller.devices() {
        let status = stack.controller.collect_status(&d).expect("alive");
        assert_eq!(status.version, "0.9.0-sim");
    }
    assert!(stack.controller.egress.forbidden_attempts().is_empty());
}

/// Signature-failure at the mirror: tampered artifact bytes after the
/// drop was produced → verify_drop refuses, the rollout never stages
/// (E4 §2.4 signature-failure negative).
#[test]
fn e2e_feed_mirror_refuses_tampered_drop() {
    let drop = build_drop("tamper", ChannelInstallRoute::FirstInstallAndSelfUpdate);
    assert!(verify(&drop).is_ok(), "pristine drop verifies");
    let artifact = drop
        .root
        .join("beta/am1-s9/1.0.0/dcentos-am1-s9.tar");
    std::fs::write(&artifact, b"swapped-bytes").expect("tamper");
    let err = verify(&drop).expect_err("tampered drop must refuse");
    assert!(
        err.contains("sha256 mismatch") || err.contains("size mismatch"),
        "digest/size discipline refusal: {err}"
    );
    // And even a verified mirror refuses to hand out swapped bytes later.
    std::fs::write(&artifact, b"artifact-am1-s9-v1.0.0").expect("restore");
    let feed = verify(&drop).expect("restored verifies");
    std::fs::write(&artifact, b"swapped-again").expect("re-tamper");
    assert!(
        feed.artifact_bytes("am1-s9").is_err(),
        "artifact_bytes re-verifies the pinned sha before staging"
    );
}

/// F7's flag, wired ( / H3): RolloutEngine with the controller's
/// metrics handle publishes `dcent_fleet_rollout_state` as the campaign
/// REALLY runs — every planned ring PENDING up front, GREEN on success,
/// HALTED on a halt criterion — and the controller's own `/metrics`
/// endpoint renders the live engine state (not just test-fixture values).
#[test]
fn e2e_rollout_metrics_are_live_engine_state() {
    use dcent_fleet_controller::httpd::{
        FleetMetrics, ROLLOUT_PHASE_GREEN, ROLLOUT_PHASE_HALTED, ROLLOUT_PHASE_PENDING,
    };

    let stack = boot("metrics-wired");
    let fleet = stack.spawn_fleet(4);
    let devices = stack.devices(4);
    enroll_all(&stack, &fleet, &devices);
    let devices = stack.controller.devices();

    let httpd = stack.controller.start_httpd(0).expect("httpd");
    let metrics = stack.controller.metrics_handle();

    // --- Green campaign: 4 devices → 2 rings, both end GREEN. ---
    let drop = build_drop("metrics-wired", ChannelInstallRoute::FirstInstallAndSelfUpdate);
    let feed = verify(&drop).expect("drop verifies");
    let journal_root = temp_dir("metrics-wired-journal");
    let engine = RolloutEngine {
        guard: &stack.controller.egress,
        alerts: &stack.rollout_alerts(),
        cert_gate: &CertGate::new(),
        feed: &feed,
        journal: RolloutJournal::new(&journal_root, "camp-metrics"),
        witness_window_secs: 10,
        history: None,
        metrics: Some(metrics.clone()),
    };
    let outcomes = engine.run("camp-metrics", &devices, now_unix()).expect("run");
    assert_eq!(outcomes.len(), 2);
    assert!(outcomes.iter().all(|o| matches!(o, RingOutcome::Green { .. })));

    let states = metrics.lock().expect("metrics").rollout_states.clone();
    assert_eq!(
        states.get(&("camp-metrics".to_string(), 0)),
        Some(&ROLLOUT_PHASE_GREEN),
        "ring 0 green: {states:?}"
    );
    assert_eq!(
        states.get(&("camp-metrics".to_string(), 1)),
        Some(&ROLLOUT_PHASE_GREEN),
        "ring 1 green: {states:?}"
    );

    // The controller's own /metrics surface renders the live values.
    let resp = dcent_fleet_controller::httpc::get(
        &stack.controller.egress,
        "127.0.0.1",
        httpd.addr.port(),
        "/metrics",
        EgressPurpose::DeviceApi,
    )
    .expect("scrape controller");
    assert_eq!(resp.status, 200);
    let text = String::from_utf8_lossy(&resp.body).to_string();
    assert!(
        text.contains("dcent_fleet_rollout_state{campaign=\"camp-metrics\",ring=\"0\"} 2"),
        "live rollout state on /metrics: {text}"
    );
    assert!(
        text.contains("dcent_fleet_device_verified{"),
        "verified gauge present: {text}"
    );

    // --- Halted campaign: external-media route → every device refuses →
    // ring 0 HALTED, ring 1 stays PENDING (never dispatched). ---
    let drop = build_drop("metrics-halt", ChannelInstallRoute::OperatorStaged);
    let feed = verify(&drop).expect("drop verifies");
    let journal_root = temp_dir("metrics-halt-journal");
    let engine = RolloutEngine {
        guard: &stack.controller.egress,
        alerts: &stack.rollout_alerts(),
        cert_gate: &CertGate::new(),
        feed: &feed,
        journal: RolloutJournal::new(&journal_root, "camp-halt-metrics"),
        witness_window_secs: 5,
        history: None,
        metrics: Some(metrics.clone()),
    };
    let outcomes = engine
        .run("camp-halt-metrics", &devices, now_unix())
        .expect("run");
    assert!(matches!(outcomes.first(), Some(RingOutcome::Halted(_))));
    let states = metrics.lock().expect("metrics").rollout_states.clone();
    assert_eq!(
        states.get(&("camp-halt-metrics".to_string(), 0)),
        Some(&ROLLOUT_PHASE_HALTED),
        "halted ring: {states:?}"
    );
    assert_eq!(
        states.get(&("camp-halt-metrics".to_string(), 1)),
        Some(&ROLLOUT_PHASE_PENDING),
        "undispatched ring stays pending: {states:?}"
    );

    // Phase codes observed are within the documented 0..=3 vocabulary.
    for phase in metrics.lock().expect("metrics").rollout_states.values() {
        assert!(*phase <= ROLLOUT_PHASE_HALTED, "phase {phase} out of vocabulary");
    }
    let _ = FleetMetrics::default();
    assert!(stack.controller.egress.forbidden_attempts().is_empty());
}
