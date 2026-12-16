//! W9-D G1 — the `dcent-fleet-receipts` operator CLI, driven end-to-end
//! against the virtual fleet (`dcent-fleet-sim`; zero live hardware):
//! consent → healthy tick → CLI pull (journal intake) → idempotent
//! re-pull → CLI export (signed controller pack) → verify under the
//! operator public key. Also pins the key-material law: the operator
//! seed is never printed.

use dcent_fleet_controller::sign::Ed25519Verifier;
use dcent_fleet_controller::telemetry::{save_anchor, EvidencePack};
use dcent_fleet_sim::device::{SimDevice, SimDeviceConfig};
use std::io::{BufRead, BufReader, Write};

fn receipts_bin() -> &'static str {
    env!("CARGO_BIN_EXE_dcent-fleet-receipts")
}

fn run_cli(args: &[&str]) -> (String, String, Option<i32>) {
    let out = std::process::Command::new(receipts_bin())
        .args(args)
        .output()
        .expect("spawn dcent-fleet-receipts");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    )
}

fn one_status_read(addr: std::net::SocketAddr) {
    // The sim's healthy tick: a served status read emits the (consented)
    // boot_witness row before answering.
    let mut stream = std::net::TcpStream::connect(addr).expect("connect sim");
    stream
        .write_all(b"GET /api/status HTTP/1.1\r\nHost: sim\r\nConnection: close\r\n\r\n")
        .expect("write");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read status line");
}

#[test]
fn receipts_cli_pull_and_export_against_the_virtual_fleet() {
    let root = std::env::temp_dir().join(format!("dcent-receipts-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("mkdir root");

    let cfg = SimDeviceConfig::from_slot(
        0,
        "S9",
        "am1-s9",
        13.5,
        780.0,
        vec![60.0],
        &"00".repeat(32),
    );
    let sim = SimDevice::spawn(cfg).expect("spawn sim device");
    sim.set_telemetry_consent(serde_json::json!({
        "enabled": true,
        "classes": ["boot_witness", "mining_health", "fault", "update_transition"],
        "health_tier": 0,
        "transmit": {"enabled": true},
    }))
    .expect("consent on");
    one_status_read(sim.addr);

    // The controller-host state the CLI reads: inventory JSONL + the
    // enrollment anchor written by FleetController::record_enrollment's
    // persistence path (controller-local, public halves only).
    let record = serde_json::json!({
        "device_id": sim.device_id_ref(),
        "model": "S9",
        "hostname": "miner-sim-00",
        "ip": sim.addr.ip().to_string(),
        "api_port": sim.addr.port(),
        "mac": "02:00:00:00:00:00",
        "board_target": "am1-s9",
        "sw_version": "0.9.0-sim",
        "first_seen_unix": 0u64,
        "last_seen_unix": 0u64,
    });
    std::fs::write(root.join("inventory.jsonl"), format!("{record}\n")).expect("inventory");
    save_anchor(&root, sim.device_id_ref(), &sim.identity_pubkey_hex()).expect("anchor");

    // Operator seed file (from the protected store, in tests: fixed bytes).
    let seed_path = root.join("operator.seed");
    std::fs::write(&seed_path, "42".repeat(32)).expect("seed");
    let root_s = root.display().to_string();
    let seed_s = seed_path.display().to_string();

    // pubkey: prints the PUBLIC half only — the seed never appears.
    let (out, err, code) = run_cli(&["pubkey", "--operator-key", &seed_s]);
    assert_eq!(code, Some(0), "stderr: {err}");
    let operator_pub = out.trim().to_string();
    assert_eq!(operator_pub.len(), 64);
    assert!(!out.contains(&"42".repeat(32)), "seed material must never be printed");
    assert!(!err.contains(&"42".repeat(32)));

    // anchors: lists the device with its public identity half.
    let (out, err, code) = run_cli(&["anchors", "--root", &root_s]);
    assert_eq!(code, Some(0), "stderr: {err}");
    assert!(out.contains(sim.device_id_ref()));
    assert!(out.contains(&sim.identity_pubkey_hex()));

    // pull: the boot_witness row lands in the durable journal.
    let (out, err, code) = run_cli(&["pull", "--root", &root_s]);
    assert_eq!(code, Some(0), "stderr: {err}");
    assert!(out.contains("1 new row(s) accepted"), "stdout: {out}");
    let journal = root.join("telemetry").join(format!(
        "{}.jsonl",
        // pid files: exactly one file exists after the first pull.
        std::fs::read_dir(root.join("telemetry"))
            .expect("telemetry dir")
            .next()
            .expect("one journal file")
            .unwrap()
            .file_name()
            .to_string_lossy()
            .trim_end_matches(".jsonl")
            .to_string()
    ));
    let line_count = || -> usize {
        std::fs::read_to_string(&journal)
            .expect("journal")
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count()
    };
    assert_eq!(line_count(), 1);

    // Re-pull is idempotent: the cursor + journal replay make the
    // overlapping window a no-op (no duplicate journal line).
    let (out, err, code) = run_cli(&["pull", "--root", &root_s]);
    assert_eq!(code, Some(0), "stderr: {err}");
    assert!(out.contains("0 new row(s) accepted"), "stdout: {out}");
    assert_eq!(line_count(), 1, "no duplicate journal lines on re-pull");

    // export: signed controller pack for the SKU; verifies under the
    // operator PUBLIC key; pid-keyed (no device identifier anywhere).
    let pack_path = root.join("evidence-pack.json");
    let pack_s = pack_path.display().to_string();
    let (out, err, code) = run_cli(&[
        "export",
        "--root",
        &root_s,
        "--operator-key",
        &seed_s,
        "--sku",
        "am1-s9",
        "--out",
        &pack_s,
    ]);
    assert_eq!(code, Some(0), "stderr: {err}");
    assert!(out.contains("evidence pack written"), "stdout: {out}");
    assert!(out.contains(&operator_pub), "the operator public half is surfaced for the receiver");
    let pack_text = std::fs::read_to_string(&pack_path).expect("pack");
    let pack: EvidencePack = serde_json::from_str(&pack_text).expect("pack shape");
    let verifier = Ed25519Verifier::from_public_key_hex(&operator_pub).expect("verifier");
    pack.verify(&verifier).expect("pack verifies under the operator key");
    let payload = pack.payload().expect("payload");
    assert_eq!(payload.kind, "controller");
    assert!(!payload.rows.is_empty());
    assert!(payload.rows.iter().all(|r| r.class == "boot_witness"));
    assert!(!pack_text.contains(sim.device_id_ref()), "exports are pid-keyed, never device-keyed");
    assert!(pack_text.contains("receipt_pid"));

    // Usage errors exit 2 without touching anything.
    let (_out, _err, code) = run_cli(&["pull"]);
    assert_eq!(code, Some(2));
    let (_out, _err, code) = run_cli(&["no-such-command"]);
    assert_eq!(code, Some(2));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn receipts_cli_pull_without_anchor_skips_the_device_honestly() {
    let root =
        std::env::temp_dir().join(format!("dcent-receipts-cli-noanchor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("mkdir root");
    // An inventory with a device but NO enrollment anchor: the pull
    // reports the skip (receipts chain to enrolled keys) and exits 0 —
    // an unanchored device is not an error, it is a skip.
    let record = serde_json::json!({
        "device_id": "d-noanchor",
        "model": "S9",
        "hostname": "h",
        "ip": "127.0.0.1",
        "api_port": 1,
        "mac": "02:00:00:00:00:01",
        "board_target": "am1-s9",
        "sw_version": "0.9.0",
        "first_seen_unix": 0u64,
        "last_seen_unix": 0u64,
    });
    std::fs::write(root.join("inventory.jsonl"), format!("{record}\n")).expect("inventory");
    let root_s = root.display().to_string();
    let (out, err, code) = run_cli(&["pull", "--root", &root_s]);
    assert_eq!(code, Some(0), "stderr: {err}");
    assert!(out.contains("no enrolled identity anchor"), "stdout: {out}");
    let _ = std::fs::remove_dir_all(&root);
}
