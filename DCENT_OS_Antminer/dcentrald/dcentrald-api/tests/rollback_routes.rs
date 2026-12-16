//! Integration tests for the REVERT-RAIL rollback REST surface
//! (wave 17).
//!
//! Pure-logic tests against `dcentrald_api::routes::rollback`:
//! target enumeration from synthetic device snapshots, plan building,
//! the never-destructive refusal states, receipt reading, and the
//! post-reboot verification verdicts. No HTTP server is brought up
//! (AppState requires a live HAL surface); the grammar gates
//! (capability, typed confirm string, concurrency) are exercised at
//! the pure-function level exactly like `restore_to_stock_routes.rs`.
//!
//! Run with `cargo test -p dcentrald-api --test rollback_routes`.

#![cfg(unix)]

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use dcentrald_api::routes::rollback::{
    build_targets, flip_slot_value, parse_env_dump, plan_for,
    read_rollback_receipts_with_policy, selector_from_env, verify_post_reboot,
    OtaNativeTransaction, RollbackSnapshot, RollbackTargetState, ROLLBACK_CONFIRM_STRING,
};

/// Host tests cannot chown fixtures to uid 0; the production reader
/// keeps the strict root-ownership policy (see the policy seam).
fn read_receipts(root: &std::path::Path) -> Vec<serde_json::Value> {
    read_rollback_receipts_with_policy(root, false)
}

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("dcent-rollback-test-{nanos}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir test root");
    dir
}

const ZYNQ_PROC_MTD: &str = "dev:    size   erasesize  name\n\
mtd0: 00800000 00020000 \"boot\"\n\
mtd1: 00c00000 00020000 \"boot-failover\"\n\
mtd2: 00200000 00020000 \"fpga1\"\n\
mtd3: 00200000 00020000 \"fpga2\"\n\
mtd4: 00080000 00020000 \"uboot_env\"\n\
mtd5: 00080000 00020000 \"miner_cfg\"\n\
mtd6: 05700000 00020000 \"recovery\"\n\
mtd7: 03900000 00020000 \"firmware1\"\n\
mtd8: 03900000 00020000 \"firmware2\"\n\
mtd9: 01e00000 00020000 \"factory\"\n";

fn zynq_snapshot(env: &str) -> RollbackSnapshot {
    RollbackSnapshot {
        env_dump: Some(env.to_string()),
        proc_mtd: Some(ZYNQ_PROC_MTD.to_string()),
        ota_native: Vec::new(),
        board_target: Some("am2-s19jpro-zynq".into()),
        storage_topology: Some("redundant_slots".into()),
    }
}

// ---------------------------------------------------------------------------
// Selector vocabulary
// ---------------------------------------------------------------------------

#[test]
fn test_flip_slot_value_evidenced_vocabularies() {
    assert_eq!(flip_slot_value("1").as_deref(), Some("2"));
    assert_eq!(flip_slot_value("2").as_deref(), Some("1"));
    assert_eq!(flip_slot_value("a").as_deref(), Some("b"));
    assert_eq!(flip_slot_value("b").as_deref(), Some("a"));
    assert_eq!(flip_slot_value("3"), None);
    assert_eq!(flip_slot_value(""), None);
    assert_eq!(flip_slot_value("slot-one"), None);
}

#[test]
fn test_selector_from_env_prefers_and_refuses_ambiguity() {
    let pairs = parse_env_dump("firmware=2\nbootcount=7\nnandboot=run vendor_boot\n");
    let (key, current, flipped) = selector_from_env(&pairs).expect("selector");
    assert_eq!(key, "firmware");
    assert_eq!(current, "2");
    assert_eq!(flipped, "1");

    // No selector present.
    assert!(selector_from_env(&parse_env_dump("bootcount=7\n")).is_none());
    // Conflicting selectors are a refusal, never a guess.
    let conflict = parse_env_dump("firmware=1\nbootslot=2\n");
    assert!(selector_from_env(&conflict).is_none());
}

// ---------------------------------------------------------------------------
// Target enumeration per class
// ---------------------------------------------------------------------------

#[test]
fn test_zynq_slot_flip_eligible_when_selector_and_slots_present() {
    let snapshot = zynq_snapshot("firmware=2\nbootcount=3\n");
    let targets = build_targets(&snapshot);
    let flip = targets
        .iter()
        .find(|t| t.kind == "zynq_slot_flip")
        .expect("slot flip target");
    assert_eq!(flip.state, RollbackTargetState::Eligible);
    assert_eq!(flip.env_value_current.as_deref(), Some("2"));
    assert_eq!(flip.env_value_target.as_deref(), Some("1"));
    assert_eq!(flip.target_slot_mtd.as_deref(), Some("/dev/mtd7"));
}

#[test]
fn test_zynq_slot_flip_unknown_when_slot_census_absent() {
    // The QEMU am2 twin reality: an env exists but there is no MTD —
    // the previous slot cannot be verified, so the state is honestly
    // Unknown (never Eligible).
    let mut snapshot = zynq_snapshot("firmware=1\n");
    snapshot.proc_mtd = None;
    let targets = build_targets(&snapshot);
    let flip = targets
        .iter()
        .find(|t| t.kind == "zynq_slot_flip")
        .expect("slot flip target");
    assert_eq!(flip.state, RollbackTargetState::Unknown);
}

#[test]
fn test_zynq_slot_flip_unknown_when_no_selector() {
    let snapshot = zynq_snapshot("bootcount=1\n");
    let targets = build_targets(&snapshot);
    let flip = targets
        .iter()
        .find(|t| t.kind == "zynq_slot_flip")
        .expect("slot flip target");
    assert_eq!(flip.state, RollbackTargetState::Unknown);
    assert!(flip.reason.as_deref().unwrap().contains("selector"));
}

#[test]
fn test_am2_native_env_replay_verified_previous_from_valid_receipt() {
    let mut snapshot = zynq_snapshot("firmware=2\n");
    snapshot.ota_native.push(OtaNativeTransaction {
        transaction: "am2-native-boot-20261015".into(),
        receipt_valid: true,
        previous_slot: Some(1),
        package_sha256: Some("a".repeat(64)),
        receipt_error: None,
    });
    let targets = build_targets(&snapshot);
    let replay = targets
        .iter()
        .find(|t| t.kind == "am2_native_env_replay")
        .expect("replay target");
    assert_eq!(replay.state, RollbackTargetState::VerifiedPrevious);
    assert_eq!(replay.env_value_target.as_deref(), Some("1"));
    assert_eq!(replay.target_slot_mtd.as_deref(), Some("/dev/mtd7"));
    assert!(replay.provenance.as_deref().unwrap().contains("sha256"));
}

#[test]
fn test_am2_native_env_replay_unknown_on_invalid_receipt() {
    let mut snapshot = zynq_snapshot("firmware=2\n");
    snapshot.ota_native.push(OtaNativeTransaction {
        transaction: "broken".into(),
        receipt_valid: false,
        previous_slot: None,
        package_sha256: None,
        receipt_error: Some("receipt is not JSON".into()),
    });
    let targets = build_targets(&snapshot);
    let replay = targets
        .iter()
        .find(|t| t.kind == "am2_native_env_replay")
        .expect("replay target");
    assert_eq!(replay.state, RollbackTargetState::Unknown);
    assert!(replay.reason.as_deref().unwrap().to_lowercase().contains("receipt"));
}

#[test]
fn test_external_media_class_is_honestly_not_eligible() {
    let snapshot = RollbackSnapshot {
        env_dump: Some("firmware=1\n".into()),
        proc_mtd: None,
        ota_native: Vec::new(),
        board_target: Some("am3-bb-s19jpro".into()),
        storage_topology: Some("external_media_only".into()),
    };
    let targets = build_targets(&snapshot);
    let target = &targets[0];
    assert_eq!(target.kind, "media_swap_back");
    assert_eq!(target.state, RollbackTargetState::NotEligible);
    assert!(target.reason.as_deref().unwrap().contains("external media"));
}

#[test]
fn test_single_slot_class_points_at_restore_to_stock() {
    let snapshot = RollbackSnapshot {
        env_dump: None,
        proc_mtd: None,
        ota_native: Vec::new(),
        board_target: Some("am3-s21".into()),
        storage_topology: Some("single_slot".into()),
    };
    let targets = build_targets(&snapshot);
    let target = &targets[0];
    assert_eq!(target.kind, "single_slot_no_ab");
    assert_eq!(target.state, RollbackTargetState::NotEligible);
    assert!(target
        .reason
        .as_deref()
        .unwrap()
        .contains("restore-to-stock"));
}

#[test]
fn test_unknown_topology_refuses() {
    let snapshot = RollbackSnapshot::default();
    let targets = build_targets(&snapshot);
    assert_eq!(targets[0].state, RollbackTargetState::NotEligible);
    assert_eq!(targets[0].kind, "unknown_class");
}

// ---------------------------------------------------------------------------
// Plan building
// ---------------------------------------------------------------------------

#[test]
fn test_plan_for_slot_flip_binds_executor_and_verification() {
    let snapshot = zynq_snapshot("firmware=2\n");
    let targets = build_targets(&snapshot);
    let flip = targets.iter().find(|t| t.kind == "zynq_slot_flip").unwrap();
    let plan = plan_for(&snapshot, flip, "plan-1").expect("plan");
    assert_eq!(plan.schema, 1);
    assert_eq!(plan.kind, "zynq_slot_flip");
    assert_eq!(plan.executor, "/usr/sbin/dcent-rollback-slot-flip");
    assert!(plan.verification.iter().any(|v| v.contains("uImage")));
    assert!(plan.reboot_after_commit);
    assert!(plan.never_destructive);
    assert_eq!(plan.env_value_target.as_deref(), Some("1"));
}

#[test]
fn rollback_preflights_the_destination_config_schema() {
    for (current, destination) in [("1", "/dev/mtd8"), ("2", "/dev/mtd7")] {
        let snapshot = zynq_snapshot(&format!("firmware={current}\n"));
        let targets = build_targets(&snapshot);
        let flip = targets.iter().find(|t| t.kind == "zynq_slot_flip").unwrap();
        let plan = serde_json::to_value(plan_for(&snapshot, flip, "dry-run").unwrap()).unwrap();
        assert_eq!(plan["target_slot_mtd"], destination);
        assert_eq!(plan["destination_config"], "pending");
        assert!(plan["verification"].as_array().unwrap().iter()
            .any(|step| step.as_str().unwrap().contains("read-only rootfs_data")));
    }
}

#[test]
fn test_plan_for_am2_native_replay_uses_the_sanctioned_executor() {
    let mut snapshot = zynq_snapshot("firmware=2\n");
    snapshot.ota_native.push(OtaNativeTransaction {
        transaction: "txn-1".into(),
        receipt_valid: true,
        previous_slot: Some(1),
        package_sha256: None,
        receipt_error: None,
    });
    let targets = build_targets(&snapshot);
    let replay = targets
        .iter()
        .find(|t| t.kind == "am2_native_env_replay")
        .unwrap();
    let plan = plan_for(&snapshot, replay, "plan-2").expect("plan");
    assert_eq!(plan.executor, "/usr/sbin/dcent-am2-ota-rollback");
}

#[test]
fn test_plan_refuses_not_eligible_targets() {
    let snapshot = RollbackSnapshot {
        board_target: Some("am3-s21".into()),
        storage_topology: Some("single_slot".into()),
        ..Default::default()
    };
    let targets = build_targets(&snapshot);
    let err = plan_for(&snapshot, &targets[0], "p").unwrap_err();
    assert!(err.contains("single-slot piggyback class"));
}

#[test]
fn test_confirm_string_grammar_is_verbatim() {
    // The typed-confirmation contract: exact string, uppercase, with
    // single spaces — mirrors INSTALL VERIFIED UPDATE.
    assert_eq!(ROLLBACK_CONFIRM_STRING, "ROLL BACK FIRMWARE");
}

// ---------------------------------------------------------------------------
// Receipts + post-reboot verification
// ---------------------------------------------------------------------------

fn write_receipt(root: &std::path::Path, plan_id: &str, extra: serde_json::Value) {
    use std::os::unix::fs::PermissionsExt;
    let dir = root.join(plan_id);
    std::fs::create_dir_all(&dir).unwrap();
    let mut record = serde_json::json!({
        "schema": 1,
        "kind": "zynq_slot_flip",
        "plan_id": plan_id,
        "status": "env_committed",
        "env_key": "firmware",
        "env_value_before": "2",
        "env_value_after": "1",
        "boot_id_at_commit": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "committed_at_epoch": 1792300000_u64,
    });
    if let serde_json::Value::Object(map) = &mut record {
        if let serde_json::Value::Object(extra) = extra {
            for (k, v) in extra {
                map.insert(k, v);
            }
        }
    }
    let path = dir.join("receipt.json");
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn test_receipt_reader_admits_only_schema1_root_files() {
    let root = temp_dir();
    write_receipt(&root, "11111111-1111-4111-8111-111111111111", serde_json::json!({}));
    // A non-JSON receipt is skipped, not fatal.
    let bad = root.join("22222222-2222-4222-8222-222222222222");
    std::fs::create_dir_all(&bad).unwrap();
    std::fs::write(bad.join("receipt.json"), b"not json").unwrap();
    let receipts = read_receipts(&root);
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        receipts[0]["plan_id"].as_str().unwrap(),
        "11111111-1111-4111-8111-111111111111"
    );
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn test_post_reboot_verification_verdicts() {
    let root = temp_dir();
    write_receipt(&root, "33333333-3333-4333-8333-333333333333", serde_json::json!({}));
    let receipts = read_receipts(&root);

    // Same boot + env selects target -> pending_reboot.
    let v = verify_post_reboot(
        &receipts,
        Some("firmware=1\nbootcount=4\n"),
        Some("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
    )
    .unwrap();
    assert_eq!(v["state"], "pending_reboot");

    // New boot + env selects target -> verified.
    let v = verify_post_reboot(
        &receipts,
        Some("firmware=1\nbootcount=1\n"),
        Some("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
    )
    .unwrap();
    assert_eq!(v["state"], "verified");
    assert_eq!(v["boot_changed"], true);

    // New boot but env drifted -> honest mismatch, never a success claim.
    let v = verify_post_reboot(
        &receipts,
        Some("firmware=2\n"),
        Some("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
    )
    .unwrap();
    assert_eq!(v["state"], "env_mismatch");

    // No env observable -> no verification claim.
    let v = verify_post_reboot(
        &receipts,
        None,
        Some("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
    )
    .unwrap();
    assert_eq!(v["state"], "env_mismatch");

    // Empty receipts -> no verdict at all.
    assert!(verify_post_reboot(&[], None, None).is_none());
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn test_post_reboot_not_committed_receipt_reports_honestly() {
    let root = temp_dir();
    write_receipt(
        &root,
        "44444444-4444-4444-8444-444444444444",
        serde_json::json!({"status": "refused"}),
    );
    let receipts = read_receipts(&root);
    let v = verify_post_reboot(&receipts, Some("firmware=2\n"), None).unwrap();
    assert_eq!(v["state"], "not_committed");
    std::fs::remove_dir_all(&root).ok();
}
