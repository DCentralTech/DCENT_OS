//! Rollback rail backend (REVERT-RAIL, wave 17 — census gap W13-J).
//!
//! Plans and executes a verified change to the previous boot selection on
//! supported storage layouts.
//!
//! ## What "go back" means, per board class
//!
//! - **Zynq am1/am2 (`redundant_slots` + `zynq_ubi_fw_setenv`)** — two
//!   honest mechanisms:
//!   1. *A/B slot flip*: after a sysupgrade, the previous image still
//!      lives in the OTHER firmware slot (mtd7/mtd8). Rollback verifies
//!      that slot intact (kernel uImage CRC + rootfs magic on its UBI
//!      volumes) and flips the boot selector back through
//!      `fw_setenv --script` (libubootenv redundant-copy atomic; the
//!      pl35x raw-write law forbids anything else).
//!   2. *am2 native OTA env replay*: the updater persists the complete
//!      previous boot tuple under `/data/dcent/ota-native/<txn>/`
//!      (`receipt.json` + `env.rollback` + `env.before`);
//!      `dcent-am2-ota-rollback` replays it with the full deploy-lock +
//!      sysupgrade-lock + env-admission discipline.
//! - **BeagleBone am3-bb (`external_media_only`)** — the first-install
//!   capsule preserves the factory kernel/recovery partitions and a
//!   verified bootenv backup, but the physical rollback is a media /
//!   env-backup restore, not a slot flip. This route reports the
//!   preserved assets and directs the operator to recovery media.
//! - **Amlogic am3-aml (`single_slot` + `host_rootfs_window`)** — no
//!   A/B slot; the honest way back is restore-to-stock (existing
//!   `/api/system/restore-to-stock` route) or vendor SDC-burn.
//! - **CVITEK (`emmc_content_selector_evidence_only`)** — evidence-only,
//!   zero rails. Not eligible.
//!
//! ## The never-destructive law
//!
//! Confirmed execution REFUSES unless the rollback target can be
//! verified intact. The device-side executors own the physical
//! discipline (`/usr/sbin/dcent-rollback-slot-flip`,
//! `/usr/sbin/dcent-am2-ota-rollback`); this module owns enumeration,
//! the plan/confirm grammar, receipts, and the post-reboot
//! verification hook. No best-effort rollback that bricks.
//!
//! ## HTTP surface
//!
//! | Method | Path | Behavior |
//! |---|---|---|
//! | GET  | `/api/system/rollback/targets` | Read-only target enumeration from the device's actual state (env, /proc/mtd, ota-native receipts, update jobs) with provenance + dates. |
//! | POST | `/api/system/rollback` | Plan/confirm two-step. Default `confirm:false` returns the full dry-run plan. `confirm:true` + typed `ROLL BACK FIRMWARE` runs the executor; success schedules a reboot. |
//! | GET  | `/api/system/rollback/status` | Last plan/execution + durable receipts + the post-reboot verification verdict. |
//!
//! Auth: same dashboard cookie session as the rest of `dcentrald-api`;
//! capability gate `RuntimeCapability::Restore` (a hardware lifecycle
//! action — the same family restore-to-stock uses).
//!
//! ## Body shape (`POST /api/system/rollback`)
//!
//! ```json
//! {
//!   "kind": "zynq_slot_flip",
//!   "target_id": "slot:1",
//!   "confirm_string_typed": "ROLL BACK FIRMWARE",
//!   "confirm": false
//! }
//! ```

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use dcent_schema::capability::RuntimeCapability;

use dcentrald_api_types::audit_log::AuditEvent;

use crate::{push_audit_event, AppState};

/// Typed confirmation string — mirrors the "INSTALL VERIFIED UPDATE"
/// grammar of `/api/system/update/apply`. A rollback flips the boot
/// selection; the operator must type the intent verbatim.
pub const ROLLBACK_CONFIRM_STRING: &str = "ROLL BACK FIRMWARE";

/// Selector keys probed in priority order (the union of the per-platform
/// PROFILE_TABLE vocabularies; the executor re-validates against its own
/// allowlist before any mutation).
pub const SELECTOR_ENV_KEYS: &[&str] = &[
    "firmware",
    "bootslot",
    "active_slot",
    "dcent_boot_slot",
];

/// Where durable rollback receipts live (published by the executors).
pub const ROLLBACK_RECEIPT_ROOT: &str = "/data/dcent/rollback";

/// One am2-native OTA rollback transaction discovered on persistent
/// storage. Provenance comes from the updater's own receipt.
#[derive(Debug, Clone, Serialize)]
pub struct OtaNativeTransaction {
    pub transaction: String,
    pub receipt_valid: bool,
    pub previous_slot: Option<u8>,
    pub package_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_error: Option<String>,
}

/// The device-state snapshot every decision is made from. Built by
/// production readers; tests construct it directly.
#[derive(Debug, Clone, Default)]
pub struct RollbackSnapshot {
    /// Full `fw_printenv` dump (None when the utility/config is absent).
    pub env_dump: Option<String>,
    /// `/proc/mtd` contents (None when absent — e.g. SD-boot twin).
    pub proc_mtd: Option<String>,
    /// Discovered am2-native rollback transactions.
    pub ota_native: Vec<OtaNativeTransaction>,
    /// The running board target (exact typed identity).
    pub board_target: Option<String>,
    /// Storage topology of the running board (from BoardDesc).
    pub storage_topology: Option<String>,
}

/// Eligibility state for one rollback target. `VerifiedPrevious` is only
/// ever set from a verified receipt chain; `Unknown` stays unknown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackTargetState {
    /// A previous image exists and its evidence chain verifies.
    VerifiedPrevious,
    /// The mechanism exists on this class but live evidence is
    /// incomplete (e.g. no env selector set, slot census absent).
    Eligible,
    /// The storage class requires a different recovery route.
    NotEligible,
    /// Evidence is contradictory or unreadable.
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct RollbackTarget {
    pub kind: String,
    pub target_id: String,
    pub state: RollbackTargetState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_at_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_value_current: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_value_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_slot_mtd: Option<String>,
}

/// Parse a `fw_printenv` full dump into key/value pairs.
pub fn parse_env_dump(dump: &str) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for line in dump.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        pairs.push((key.to_string(), value.to_string()));
    }
    pairs
}

/// Find the first present selector key; refuse ambiguity.
pub fn selector_from_env(pairs: &[(String, String)]) -> Option<(String, String, String)> {
    let found: Vec<&(String, String)> = pairs
        .iter()
        .filter(|(key, _)| SELECTOR_ENV_KEYS.contains(&key.as_str()))
        .collect();
    match found.as_slice() {
        [] => None,
        [first] => Some((first.0.clone(), first.1.clone(), flip_slot_value(&first.1)?)),
        many => {
            let values: std::collections::BTreeSet<&str> =
                many.iter().map(|(_, v)| v.as_str()).collect();
            if values.len() == 1 {
                let (k, v) = (many[0].0.clone(), many[0].1.clone());
                let flipped = flip_slot_value(&v)?;
                Some((k, v, flipped))
            } else {
                None // conflicting selectors — Unknown, never a guess
            }
        }
    }
}

/// The other slot value in the same evidenced vocabulary.
pub fn flip_slot_value(value: &str) -> Option<String> {
    match value {
        "1" => Some("2".into()),
        "2" => Some("1".into()),
        "a" => Some("b".into()),
        "b" => Some("a".into()),
        _ => None,
    }
}

/// Slot value -> the OTHER slot's mtd index on the evidenced Zynq
/// 10-partition layout (mtd7=firmware1, mtd8=firmware2).
pub fn target_mtd_for_value(value: &str) -> Option<&'static str> {
    match value {
        "1" | "a" => Some("/dev/mtd7"),
        "2" | "b" => Some("/dev/mtd8"),
        _ => None,
    }
}

/// Do firmware1/firmware2 partitions appear in a `/proc/mtd` census?
pub fn slot_pair_present(proc_mtd: &str) -> bool {
    proc_mtd.lines().any(|l| l.contains("\"firmware1\""))
        && proc_mtd.lines().any(|l| l.contains("\"firmware2\""))
}

/// Build the rollback-target enumeration from a snapshot. Pure: no I/O.
pub fn build_targets(snapshot: &RollbackSnapshot) -> Vec<RollbackTarget> {
    let mut targets = Vec::new();
    let topology = snapshot.storage_topology.as_deref();

    // am2-native OTA env-replay targets (discovered from receipts).
    for txn in &snapshot.ota_native {
        targets.push(RollbackTarget {
            kind: "am2_native_env_replay".into(),
            target_id: format!("ota-native:{}", txn.transaction),
            state: if txn.receipt_valid {
                RollbackTargetState::VerifiedPrevious
            } else {
                RollbackTargetState::Unknown
            },
            reason: txn.receipt_error.clone().or_else(|| {
                if txn.receipt_valid {
                    None
                } else {
                    Some("the persisted native OTA receipt did not validate".into())
                }
            }),
            provenance: txn
                .package_sha256
                .as_ref()
                .map(|s| format!("update package sha256 {s}")),
            recorded_at_epoch: None,
            env_key: None,
            env_value_current: None,
            env_value_target: txn
                .previous_slot
                .map(|slot| slot.to_string()),
            target_slot_mtd: txn
                .previous_slot
                .and_then(|slot| match slot {
                    1 => Some("/dev/mtd7".to_string()),
                    2 => Some("/dev/mtd8".to_string()),
                    _ => None,
                }),
        });
    }

    match topology {
        Some("redundant_slots") => {
            let selector = snapshot
                .env_dump
                .as_deref()
                .map(parse_env_dump)
                .and_then(|pairs| selector_from_env(&pairs));
            let slots = snapshot.proc_mtd.as_deref().map(slot_pair_present);
            match (selector, slots) {
                (Some((key, current, flipped)), Some(true)) => {
                    targets.push(RollbackTarget {
                        kind: "zynq_slot_flip".into(),
                        target_id: format!("slot:{flipped}"),
                        state: RollbackTargetState::Eligible,
                        reason: Some(format!(
                            "the previous image should still live in the other \
                             firmware slot; the executor verifies its kernel \
                             uImage CRC + rootfs magic before flipping"
                        )),
                        provenance: Some(format!("boot selector {key}={current}")),
                        recorded_at_epoch: None,
                        env_key: Some(key),
                        env_value_current: Some(current),
                        env_value_target: Some(flipped.clone()),
                        target_slot_mtd: target_mtd_for_value(&flipped).map(String::from),
                    });
                }
                (Some((key, current, flipped)), _) => {
                    targets.push(RollbackTarget {
                        kind: "zynq_slot_flip".into(),
                        target_id: format!("slot:{flipped}"),
                        state: RollbackTargetState::Unknown,
                        reason: Some(
                            "selector is set but the firmware1/firmware2 slot \
                             census is absent or incomplete; the previous slot \
                             cannot be verified"
                                .into(),
                        ),
                        provenance: Some(format!("boot selector {key}={current}")),
                        recorded_at_epoch: None,
                        env_key: Some(key),
                        env_value_current: Some(current),
                        env_value_target: Some(flipped.clone()),
                        target_slot_mtd: target_mtd_for_value(&flipped).map(String::from),
                    });
                }
                (None, _) => {
                    targets.push(RollbackTarget {
                        kind: "zynq_slot_flip".into(),
                        target_id: "slot:unknown".into(),
                        state: RollbackTargetState::Unknown,
                        reason: Some(
                            "no slot selector key is set in the boot \
                             environment (or selectors disagree)"
                                .into(),
                        ),
                        provenance: None,
                        recorded_at_epoch: None,
                        env_key: None,
                        env_value_current: None,
                        env_value_target: None,
                        target_slot_mtd: None,
                    });
                }
            }
        }
        Some("external_media_only") => {
            targets.push(RollbackTarget {
                kind: "media_swap_back".into(),
                target_id: "external-media".into(),
                state: RollbackTargetState::NotEligible,
                reason: Some(
                    "this class boots from external media; the physical \
                     rollback is removing/swapping the media (or restoring \
                     the verified bootenv backup the first-install capsule \
                     preserved)."
                        .into(),
                ),
                provenance: None,
                recorded_at_epoch: None,
                env_key: None,
                env_value_current: None,
                env_value_target: None,
                target_slot_mtd: None,
            });
        }
        Some("single_slot") => {
            targets.push(RollbackTarget {
                kind: "single_slot_no_ab".into(),
                target_id: "single-slot".into(),
                state: RollbackTargetState::NotEligible,
                reason: Some(
                    "single-slot piggyback class: there is no second slot to \
                     flip to. Use POST /api/system/restore-to-stock (re-flash \
                     stock) or the vendor SDC-burn recovery."
                        .into(),
                ),
                provenance: None,
                recorded_at_epoch: None,
                env_key: None,
                env_value_current: None,
                env_value_target: None,
                target_slot_mtd: None,
            });
        }
        _ => {
            targets.push(RollbackTarget {
                kind: "unknown_class".into(),
                target_id: "unknown".into(),
                state: RollbackTargetState::NotEligible,
                reason: Some(
                    "the running board's storage topology is unknown or \
                     evidence-only; no rollback mechanism is admitted"
                        .into(),
                ),
                provenance: None,
                recorded_at_epoch: None,
                env_key: None,
                env_value_current: None,
                env_value_target: None,
                target_slot_mtd: None,
            });
        }
    }
    targets
}

/// The dry-run plan for one confirmed target kind.
#[derive(Debug, Clone, Serialize)]
pub struct RollbackPlan {
    pub schema: u32,
    pub plan_id: String,
    pub kind: String,
    pub target_id: String,
    pub board_target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_value_current: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_value_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_slot_mtd: Option<String>,
    /// The pure planner marks this pending. The dry-run response adds the
    /// read-only inspection, and execution rechecks under the transaction lock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_config: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_incompatible_rollback_config: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm_string_typed: Option<String>,
    pub executor: &'static str,
    pub verification: Vec<String>,
    pub never_destructive: bool,
    pub reboot_after_commit: bool,
}

pub fn plan_for(
    snapshot: &RollbackSnapshot,
    target: &RollbackTarget,
    plan_id: &str,
) -> Result<RollbackPlan, String> {
    if target.state == RollbackTargetState::NotEligible {
        return Err(target
            .reason
            .clone()
            .unwrap_or_else(|| "target is not eligible for rollback".into()));
    }
    Ok(RollbackPlan {
        schema: 1,
        plan_id: plan_id.to_string(),
        kind: target.kind.clone(),
        target_id: target.target_id.clone(),
        board_target: snapshot
            .board_target
            .clone()
            .unwrap_or_else(|| "unknown".into()),
        env_key: target.env_key.clone(),
        env_value_current: target.env_value_current.clone(),
        env_value_target: target.env_value_target.clone(),
        target_slot_mtd: target.target_slot_mtd.clone(),
        destination_config: (target.kind == "zynq_slot_flip").then_some("pending"),
        accept_incompatible_rollback_config: None,
        confirm_string_typed: None,
        executor: match target.kind.as_str() {
            "zynq_slot_flip" => "/usr/sbin/dcent-rollback-slot-flip",
            "am2_native_env_replay" => "/usr/sbin/dcent-am2-ota-rollback",
            other => return Err(format!("no executor is admitted for kind {other}")),
        },
        verification: match target.kind.as_str() {
            "zynq_slot_flip" => vec![
                "target slot kernel uImage header + data CRC verified on its UBI volume"
                    .into(),
                "target slot rootfs magic + superblock geometry verified".into(),
                "check the destination config on read-only rootfs_data against the identified rootfs schema".into(),
                "environment re-observed unchanged immediately before the commit is armed"
                    .into(),
            ],
            "am2_native_env_replay" => vec![
                "persisted receipt validated (schema + slot + package digest)".into(),
                "complete previous environment replayed through fw_setenv only".into(),
                "post-flip readback classified: committed / unchanged / indeterminate".into(),
            ],
            _ => Vec::new(),
        },
        never_destructive: true,
        reboot_after_commit: true,
    })
}

// ---------------------------------------------------------------------------
// Status / receipts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct RollbackStatus {
    pub last_plan: Option<RollbackPlan>,
    pub last_execution: Option<Value>,
    pub receipts: Vec<Value>,
    pub post_reboot_verification: Option<Value>,
}

/// Read durable rollback receipts (bounded, root-owned, regular files
/// only — the update-job journal discipline).
pub fn read_rollback_receipts(root: &Path) -> Vec<Value> {
    read_rollback_receipts_with_policy(root, true)
}

/// Policy variant: `require_root_ownership == false` is the TEST seam
/// for host-side unit tests that cannot chown to uid 0; production
/// callers always keep the strict policy.
pub fn read_rollback_receipts_with_policy(
    root: &Path,
    require_root_ownership: bool,
) -> Vec<Value> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for entry in entries.flatten().take(64) {
        let path = entry.path().join("receipt.json");
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.file_type().is_file() || metadata.len() > 8192 {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o022 != 0 {
                continue;
            }
            if require_root_ownership && metadata.uid() != 0 {
                continue;
            }
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if let Ok(record) = serde_json::from_slice::<Value>(&bytes) {
            if record.get("schema").and_then(Value::as_u64) == Some(1)
                && record.get("plan_id").and_then(Value::as_str).is_some()
            {
                records.push(record);
            }
        }
    }
    records.sort_by_key(|record| {
        std::cmp::Reverse(
            record
                .get("committed_at_epoch")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        )
    });
    records.truncate(8);
    records
}

/// Post-reboot verification: a receipt is `verified` only when the
/// current boot differs from the boot the commit ran under AND the
/// current environment selects the committed target. Anything else
/// stays honestly pending / mismatched — never a success claim.
pub fn verify_post_reboot(
    receipts: &[Value],
    env_dump: Option<&str>,
    current_boot_id: Option<&str>,
) -> Option<Value> {
    let latest = receipts.first()?;
    let plan_id = latest.get("plan_id")?.as_str()?;
    let commit_boot = latest
        .get("boot_id_at_commit")
        .and_then(Value::as_str)
        .unwrap_or("");
    let env_key = latest.get("env_key").and_then(Value::as_str);
    let env_target = latest.get("env_value_after").and_then(Value::as_str);
    let status = latest.get("status").and_then(Value::as_str)?;
    if status != "env_committed" {
        return Some(json!({
            "plan_id": plan_id,
            "state": "not_committed",
            "detail": "the recorded rollback did not reach env_committed",
        }));
    }
    let boot_changed = match current_boot_id {
        Some(current) => !current.is_empty() && current != commit_boot,
        None => false,
    };
    let env_ok = match (env_key, env_target, env_dump) {
        (Some(key), Some(target), Some(dump)) => dump
            .lines()
            .any(|l| l.trim() == format!("{key}={target}")),
        _ => false,
    };
    let state = match (boot_changed, env_ok) {
        (true, true) => "verified",
        (false, true) => "pending_reboot",
        (_, false) => "env_mismatch",
    };
    Some(json!({
        "plan_id": plan_id,
        "state": state,
        "boot_changed": boot_changed,
        "env_selects_target": env_ok,
        "committed_at_epoch": latest.get("committed_at_epoch"),
    }))
}

// ---------------------------------------------------------------------------
// Production state readers
// ---------------------------------------------------------------------------

async fn run_fw_printenv_full() -> Option<String> {
    let output = tokio::process::Command::new("fw_printenv")
        .output()
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&output.stdout).to_string();
    if s.trim().is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Validate one discovered ota-native transaction receipt (bounded,
/// root-owned, regular file). Returns (valid, previous_slot, sha, error).
pub fn validate_ota_native_receipt(dir: &Path) -> (bool, Option<u8>, Option<String>, Option<String>) {
    let receipt = dir.join("receipt.json");
    let rollback = dir.join("env.rollback");
    let before = dir.join("env.before");
    for path in [&receipt, &rollback, &before] {
        let Ok(metadata) = std::fs::symlink_metadata(path) else {
            return (false, None, None, Some("missing receipt member".into()));
        };
        if !metadata.file_type().is_file() || metadata.len() > 262_144 {
            return (false, None, None, Some("receipt member malformed".into()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return (false, None, None, Some("receipt member not root-owned".into()));
            }
        }
    }
    let Ok(bytes) = std::fs::read(&receipt) else {
        return (false, None, None, Some("receipt unreadable".into()));
    };
    let Ok(record) = serde_json::from_slice::<Value>(&bytes) else {
        return (false, None, None, Some("receipt is not JSON".into()));
    };
    if record.get("schema").and_then(Value::as_str) != Some("dcentos.am2-native-boot/v1") {
        // The updater's receipt schema is authoritative; a mismatched
        // schema is an unknown receipt, never a validated one.
        let found = record
            .get("schema")
            .and_then(Value::as_str)
            .unwrap_or("<absent>")
            .to_string();
        return (
            false,
            None,
            None,
            Some(format!("receipt schema is not the native OTA receipt ({found})")),
        );
    }
    let previous_slot = record
        .get("previous_firmware")
        .or(record.get("previous_slot"))
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok());
    let package = record
        .get("package_sha256")
        .and_then(Value::as_str)
        .map(String::from);
    (true, previous_slot, package, None)
}

fn discover_ota_native(root: &Path) -> Vec<OtaNativeTransaction> {
    let base = root.join("dcent").join("ota-native");
    let Ok(entries) = std::fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten().take(32) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
            || name == "." || name == ".."
        {
            continue;
        }
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let (valid, previous_slot, package, error) = validate_ota_native_receipt(&entry.path());
        found.push(OtaNativeTransaction {
            transaction: name,
            receipt_valid: valid,
            previous_slot,
            package_sha256: package,
            receipt_error: error,
        });
    }
    found
}

pub async fn collect_snapshot(state: &Arc<AppState>) -> RollbackSnapshot {
    // Same canonical typed-identity source the OTA policy uses; a
    // rollback plan is board-class-specific, so an unreadable board
    // target yields an honest Unknown class, never a guess.
    let board_target = crate::rest::read_running_board_target_for_update().await.ok();
    let _ = state; // reserved: future per-session policy inputs
    let storage_topology = board_target.as_deref().and_then(|board| {
        dcentrald_common::BoardDesc::lookup(board)
            .map(|desc| desc.enablement.storage_topology.as_str().to_string())
    });
    RollbackSnapshot {
        env_dump: run_fw_printenv_full().await,
        proc_mtd: std::fs::read_to_string("/proc/mtd").ok(),
        ota_native: discover_ota_native(Path::new("/data")),
        board_target,
        storage_topology,
    }
}

// ---------------------------------------------------------------------------
// Router + handlers
// ---------------------------------------------------------------------------

static ROLLBACK_LOCK: OnceLock<Mutex<Option<()>>> = OnceLock::new();

/// Phantom guard (the restore_to_stock Send discipline): the
/// `MutexGuard` is released inside `try_lock_rollback`, so the handler
/// future stays Send while the phantom's Drop marks the slot free.
pub struct RollbackLockGuard {
    _phantom: (),
}

impl Drop for RollbackLockGuard {
    fn drop(&mut self) {
        if let Some(lock) = ROLLBACK_LOCK.get() {
            if let Ok(mut guard) = lock.lock() {
                *guard = None;
            }
        }
    }
}

/// Try to claim the process-wide rollback slot. `None` = another
/// rollback request is already in flight.
pub fn try_lock_rollback() -> Option<RollbackLockGuard> {
    let lock = ROLLBACK_LOCK.get_or_init(|| Mutex::new(None));
    let mut guard = lock.lock().ok()?;
    if guard.is_some() {
        return None;
    }
    *guard = Some(());
    Some(RollbackLockGuard { _phantom: () })
}

#[derive(Debug, Clone, Default, Serialize)]
struct LastExecution {
    plan_id: String,
    kind: String,
    started_at_ms: u64,
    finished_at_ms: Option<u64>,
    exit_code: Option<i32>,
    stdout_tail: Option<String>,
    stderr_tail: Option<String>,
    receipt_path: Option<String>,
    reboot_scheduled: bool,
}

static LAST_EXECUTION: OnceLock<Mutex<Option<LastExecution>>> = OnceLock::new();
static LAST_PLAN: OnceLock<Mutex<Option<(RollbackPlan, u64)>>> = OnceLock::new();

fn record_plan(plan: &RollbackPlan) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if let Ok(mut slot) = LAST_PLAN
        .get_or_init(|| Mutex::new(None))
        .lock()
    {
        *slot = Some((plan.clone(), now));
    }
}

fn record_execution(execution: LastExecution) {
    if let Ok(mut slot) = LAST_EXECUTION
        .get_or_init(|| Mutex::new(None))
        .lock()
    {
        *slot = Some(execution);
    }
}

fn last_execution_snapshot() -> Option<LastExecution> {
    LAST_EXECUTION
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
}

fn last_plan_snapshot() -> Option<RollbackPlan> {
    LAST_PLAN
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()
        .and_then(|slot| slot.as_ref().map(|(plan, _)| plan.clone()))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/system/rollback/targets", get(rollback_targets))
        .route("/api/system/rollback", post(rollback_request))
        .route("/api/system/rollback/status", get(rollback_status))
}

/// GET /api/system/rollback/targets — read-only enumeration.
async fn rollback_targets(State(state): State<Arc<AppState>>) -> axum::response::Response {
    let snapshot = collect_snapshot(&state).await;
    let targets = build_targets(&snapshot);
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "read_only": true,
            "board_target": snapshot.board_target,
            "storage_topology": snapshot.storage_topology,
            "selector_observed": snapshot
                .env_dump
                .as_deref()
                .map(parse_env_dump)
                .and_then(|pairs| selector_from_env(&pairs))
                .map(|(k, v, _)| json!({"key": k, "value": v})),
            "targets": targets,
            "limitations": [
                "Enumeration is read-only; eligibility states are preliminary until the executor re-verifies at confirm time.",
                "A VerifiedPrevious state reflects the persisted receipt chain, not a fresh slot read."
            ],
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackBody {
    /// Target kind (`zynq_slot_flip` or `am2_native_env_replay`).
    pub kind: String,
    /// Exact target id from the enumeration (e.g. `slot:1`,
    /// `ota-native:<transaction>`).
    pub target_id: String,
    /// The typed confirmation string (required when `confirm` is true).
    #[serde(default)]
    pub confirm_string_typed: Option<String>,
    /// false (default) = dry-run plan; true = execute.
    #[serde(default)]
    pub confirm: bool,
    #[serde(default)]
    pub accept_incompatible_rollback_config: Option<String>,
}

/// POST /api/system/rollback — plan/confirm two-step.
async fn rollback_request(
    State(state): State<Arc<AppState>>,
    Json(body): Json<RollbackBody>,
) -> axum::response::Response {
    // CE-174 discipline: rollback is a hardware lifecycle action in the
    // Restore write-capability family. Read-only / unknown-identity /
    // Amlogic sessions fail closed (409) before any planning I/O.
    if let Err(response) = crate::rest::require_antminer_runtime_capability(
        &state,
        RuntimeCapability::Restore,
        "/api/system/rollback",
    ) {
        return response;
    }
    let Some(_guard) = try_lock_rollback() else {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "rollback_conflict",
                "detail": "another rollback request is already in progress"})),
        )
            .into_response();
    };
    let snapshot = collect_snapshot(&state).await;
    let targets = build_targets(&snapshot);
    let Some(target) = targets
        .iter()
        .find(|t| t.kind == body.kind && t.target_id == body.target_id)
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "rollback_target_unknown",
                "detail": format!(
                    "no rollback target matches kind {} id {}; enumerate GET /api/system/rollback/targets",
                    body.kind, body.target_id)})),
        )
            .into_response();
    };
    let plan_id = uuid::Uuid::new_v4().to_string();
    let mut plan = match plan_for(&snapshot, target, &plan_id) {
        Ok(plan) => plan,
        Err(detail) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({"error": "rollback_refused", "detail": detail})),
            )
                .into_response()
        }
    };
    record_plan(&plan);
    push_audit_event(
        &state,
        "operator",
        AuditEvent::Free {
            category: "rollback".into(),
            message: format!(
                "rollback plan: kind={} target={} (dry_run={})",
                plan.kind, plan.target_id, !body.confirm
            ),
        },
    );
    if !body.confirm {
        let review = if plan.kind == "zynq_slot_flip" {
            match run_slot_inspection(&plan).await {
                Ok(value) => value,
                Err(_) => json!({"status": "unknown", "reason": "destination_inspection_unavailable"}),
            }
        } else { Value::Null };
        return (
            StatusCode::OK,
            Json(json!({
                "status": "plan",
                "dry_run": true,
                "destination_review": review,
                "plan": plan,
                "confirm_string_required": ROLLBACK_CONFIRM_STRING,
            })),
        )
            .into_response();
    }
    if body.confirm_string_typed.as_deref() != Some(ROLLBACK_CONFIRM_STRING) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "rollback_confirmation_mismatch",
                "detail": format!("type {} exactly to confirm a rollback", ROLLBACK_CONFIRM_STRING)})),
        )
            .into_response();
    }
    plan.confirm_string_typed = body.confirm_string_typed;
    plan.accept_incompatible_rollback_config = body.accept_incompatible_rollback_config;
    execute_plan(state, plan).await.into_response()
}

fn stage_rollback_plan(plan: &RollbackPlan) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let path = std::env::temp_dir().join(format!("dcent-rollback-plan-{}.json", plan.plan_id));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    if let Err(e) = file.write_all(&serde_json::to_vec(plan)?) {
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    Ok(path)
}

async fn run_slot_inspection(plan: &RollbackPlan) -> anyhow::Result<Value> {
    let path = stage_rollback_plan(plan)?;
    let output = tokio::process::Command::new(plan.executor)
        .arg("--inspect").arg("--plan").arg(&path)
        .stdin(std::process::Stdio::null()).output().await;
    let _ = std::fs::remove_file(path);
    let output = output?;
    anyhow::ensure!(output.status.success(), "destination inspection failed");
    Ok(serde_json::from_slice(&output.stdout)?)
}

async fn execute_plan(state: Arc<AppState>, plan: RollbackPlan) -> impl IntoResponse {
    let started_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    // Refuse while any update worker could still own the device.
    for job in crate::update_job::read_jobs(Path::new("/data/dcent/update-jobs")) {
        if matches!(
            job.get("state").and_then(Value::as_str),
            Some("scheduled" | "preparing" | "running")
        ) {
            return (
                StatusCode::CONFLICT,
                Json(json!({"error": "rollback_refused",
                    "detail": "an update worker is still scheduled/running on this device; let it finish or fail first"})),
            );
        }
    }
    // Stage the plan file for the device-side executor (root-owned staging
    // area discipline: 0600, /tmp, removed by the executor's workspace).
    let stage_path = match stage_rollback_plan(&plan) {
        Ok(path) => path,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "rollback_plan_staging_failed"}))),
    };
    let mut command = tokio::process::Command::new(plan.executor);
    command.arg("--plan").arg(&stage_path);
    let output = command
        .stdin(std::process::Stdio::null())
        .output()
        .await;
    let _ = std::fs::remove_file(&stage_path);
    let mut execution = LastExecution {
        plan_id: plan.plan_id.clone(),
        kind: plan.kind.clone(),
        started_at_ms,
        finished_at_ms: Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        ),
        exit_code: None,
        stdout_tail: None,
        stderr_tail: None,
        receipt_path: Some(format!("{ROLLBACK_RECEIPT_ROOT}/{}/receipt.json", plan.plan_id)),
        reboot_scheduled: false,
    };
    match output {
        Ok(output) => {
            execution.exit_code = output.status.code();
            execution.stdout_tail =
                Some(tail_utf8(&output.stdout)).filter(|s| !s.is_empty());
            execution.stderr_tail =
                Some(tail_utf8(&output.stderr)).filter(|s| !s.is_empty());
            if output.status.success() {
                execution.reboot_scheduled = true;
                record_execution(execution);
                push_audit_event(
                    &state,
                    "operator",
                    AuditEvent::Free {
                        category: "rollback".into(),
                        message: format!(
                            "rollback committed: kind={} target={}; reboot scheduled",
                            plan.kind, plan.target_id
                        ),
                    },
                );
                // Deferred reboot, detached where setsid exists (the
                // restore-to-stock pattern — the dashboard gets its
                // response before the network drops).
                tokio::spawn(async {
                    let _ = tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    let setsid = tokio::process::Command::new("setsid")
                        .arg("reboot")
                        .output()
                        .await;
                    if setsid.is_err() {
                        let _ = tokio::process::Command::new("reboot").output().await;
                    }
                });
                (
                    StatusCode::OK,
                    Json(json!({
                        "status": "rollback_committed",
                        "update_started": false,
                        "plan": plan,
                        "execution": last_execution_snapshot(),
                        "message": "Boot selection flipped to the verified previous image. Reboot scheduled.",
                    })),
                )
            } else {
                record_execution(execution.clone());
                push_audit_event(
                    &state,
                    "operator",
                    AuditEvent::Free {
                        category: "rollback".into(),
                        message: format!(
                            "rollback REFUSED by the executor: kind={} exit={:?}",
                            plan.kind, execution.exit_code
                        ),
                    },
                );
                (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "status": "rollback_refused",
                        "plan": plan,
                        "execution": execution,
                        "detail": "the device-side executor refused; the boot selection is unchanged",
                    })),
                )
            }
        }
        Err(e) => {
            execution.exit_code = None;
            execution.stderr_tail = Some(format!("executor could not be spawned: {e}"));
            record_execution(execution.clone());
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "status": "rollback_executor_unavailable",
                    "plan": plan,
                    "execution": execution,
                })),
            )
        }
    }
}

fn tail_utf8(bytes: &[u8]) -> String {
    let mut tail: Vec<u8> = bytes
        .iter()
        .copied()
        .rev()
        .take(512)
        .collect::<Vec<u8>>();
    tail.reverse();
    String::from_utf8_lossy(&tail).to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusQuery {
    #[serde(default)]
    plan_id: Option<String>,
}

/// GET /api/system/rollback/status — last plan/execution + receipts +
/// the post-reboot verification verdict.
async fn rollback_status(
    State(state): State<Arc<AppState>>,
    Query(_query): Query<StatusQuery>,
) -> axum::response::Response {
    let receipts = read_rollback_receipts(Path::new(ROLLBACK_RECEIPT_ROOT));
    let env_dump = run_fw_printenv_full().await;
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string());
    let post_reboot = verify_post_reboot(&receipts, env_dump.as_deref(), boot_id.as_deref());
    let _ = &state;
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "read_only": true,
            "last_plan": last_plan_snapshot(),
            "last_execution": last_execution_snapshot(),
            "receipts": receipts,
            "post_reboot_verification": post_reboot,
            "limitations": [
                "Post-reboot verification proves the boot selection and a boot-id change; it is not a mining or accepted-share proof.",
                "A daemon restart forgets the in-process plan/execution records; durable receipts persist."
            ],
        })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Test seams
// ---------------------------------------------------------------------------

/// Test seam: reset in-process status records between tests.
pub fn reset_status_for_test() {
    if let Ok(mut slot) = LAST_PLAN.get_or_init(|| Mutex::new(None)).lock() {
        *slot = None;
    }
    if let Ok(mut slot) = LAST_EXECUTION.get_or_init(|| Mutex::new(None)).lock() {
        *slot = None;
    }
}
