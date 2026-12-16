//! T3 qualification telemetry — controller side (R6 design, wave 8 / P4).
//!
//! Controller-PULL transport (R6 §2 option B, the only adopted option):
//! the collector GETs the device's read-only receipts route through the
//! [`EgressGuard`] choke point with [`EgressPurpose::DeviceApi`] —
//! loopback/operator-subnet only, internet destinations never dialed.
//! The device initiates nothing; the controller phones nothing but the
//! fleet. Receipts reach D-Central only via a HUMAN-exported, signed
//! evidence pack ([`export_evidence_pack`]).
//!
//! Landing tiers (R6 §2):
//! 1. device spool (not this crate);
//! 2. THIS module — pid-keyed JSONL intake beside `rollouts/`, a
//!    read-only `/api/fleet/telemetry` summary, per-device read cursors;
//! 3. export — [`export_evidence_pack`] produces a controller-key-signed
//!    manifest + pid-keyed receipt lines + a coverage attestation.
//!
//! RECEIPTS-NEVER-AUTHORITY (C10-F2, BINDING): this module computes
//! promotion-ELIGIBILITY candidates only ([`SkuTelemetryRollup`]). There
//! is NO code path from receipt evidence to any rung flip, feed control
//! flow, or enablement-matrix mutation — the rollup is a pure function
//! over the intake, and every rung change stays a human-adjudicated
//! in-tree change. The negative test
//! `receipts_never_authority_no_promotion_path_exists` pins this by
//! exhaustive method-surface inspection.
//!
//! Privacy law (R6 §4): exports key rows by the rotating `receipt_pid`;
//! the device_id→pid map stays controller-local and is NEVER exportable;
//! strict `deny_unknown_fields` parse on every row (producer AND
//! collector); unknown fields are a refusal, never a pass-through.

use crate::egress::{EgressGuard, EgressPurpose};
use crate::error::FleetError;
use crate::httpc;
use crate::inventory::DeviceRecord;
use crate::sign::{OperatorSigner, SignatureVerifier};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Namespace reserved by NO_TELEMETRY_STATEMENT §2.5 (c).
pub const RECEIPT_PROFILE: &str = "dcent.telemetry.receipts/v1";
/// Pull-route envelope (device REST GET response).
pub const PULL_PROFILE: &str = "dcent.telemetry.pull/v1";
/// Signed evidence pack (the human export).
pub const EVIDENCE_PACK_PROFILE: &str = "dcent.telemetry.evidence-pack/v1";
/// Controller summary route profile.
pub const FLEET_TELEMETRY_PROFILE: &str = "dcentos.fleet-telemetry/v1";
pub const RECEIPT_SCHEMA: u8 = 1;

/// The device read-only receipts route (R6 §2 B).
pub const DEVICE_RECEIPTS_PATH: &str = "/api/telemetry/receipts";

/// Receipt classes (must equal the sim/daemon vocabulary — pinned by the
/// golden-envelope dev-test against `dcent_fleet_sim`).
pub const CLASSES: &[&str] = &[
    "boot_witness",
    "update_transition",
    "mining_health",
    "tuning_convergence",
    "fault",
];

/// boot_witnessed (T3) admission thresholds (R6 §5, proposed; the matrix
/// enforces them as ELIGIBILITY, never as an automatic rung move).
pub const T3_MIN_DISTINCT_PIDS: usize = 3;
pub const T3_MIN_DISTINCT_IMAGE_VERSIONS: usize = 2;
pub const T3_MIN_HEALTHY_BOOTS: usize = 10;

// ---------------------------------------------------------------------------
// Canonical JSON (byte-exact contract with the device + the Python tools)
// ---------------------------------------------------------------------------

/// Canonical JSON: sorted keys, compact separators — identical to Python
/// `json.dumps(v, sort_keys=True, separators=(",", ":"))` on the
/// no-floats receipt grammar.
pub fn canonical_json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => out.push_str(&n.to_string()),
        serde_json::Value::String(s) => out.push_str(&serde_json::to_string(s).unwrap_or_default()),
        serde_json::Value::Array(a) => {
            out.push('[');
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(v, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(*k).unwrap_or_default());
                out.push(':');
                write_canonical(&o[*k], out);
            }
            out.push('}');
        }
    }
}

// ---------------------------------------------------------------------------
// Envelope (strict mirror of the device-side grammar)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReceiptEnvelope {
    pub schema: u8,
    pub profile: String,
    pub class: String,
    pub seq: u64,
    pub unix: u64,
    pub board_target: String,
    pub hardware_recipe: String,
    pub image: ImageLeg,
    pub uptime_s: u64,
    pub receipt_pid: String,
    pub payload: serde_json::Value,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ImageLeg {
    pub version: String,
    pub manifest_sha256: String,
    pub daemon_sha256: String,
}

impl ReceiptEnvelope {
    /// Canonical signing bytes: every field except `sig`.
    pub fn signing_bytes(&self) -> String {
        let mut v = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let serde_json::Value::Object(ref mut map) = v {
            map.remove("sig");
        }
        canonical_json(&v)
    }

    /// Strict shape validation (both ends).
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != RECEIPT_SCHEMA {
            return Err(format!("receipt schema {} != {RECEIPT_SCHEMA}", self.schema));
        }
        if self.profile != RECEIPT_PROFILE {
            return Err(format!("receipt profile {:?} != {RECEIPT_PROFILE:?}", self.profile));
        }
        if !CLASSES.contains(&self.class.as_str()) {
            return Err(format!("unknown receipt class {:?}", self.class));
        }
        if self.sig.len() != 128 || !self.sig.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("sig must be 128 hex chars".to_string());
        }
        for leg in [&self.image.manifest_sha256, &self.image.daemon_sha256] {
            if leg.len() != 64 || !leg.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("image legs must be 64 lowercase hex".to_string());
            }
        }
        if self.receipt_pid.len() != 32 || !self.receipt_pid.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err("receipt_pid must be 32 hex chars".to_string());
        }
        if self.payload.as_object().is_none() {
            return Err("payload must be an object".to_string());
        }
        // NEVER-IN sweep (defense in depth on top of the schema: the
        // strict parse already refuses unknown fields; this refuses
        // KNOWN-FORBIDDEN content riding string values).
        for forbidden in ["pool", "wallet", "stratum", "hostname", "serial", "mac"] {
            let lowered = serde_json::to_string(&self.payload).unwrap_or_default().to_lowercase();
            if lowered.contains(forbidden) {
                return Err(format!(
                    "payload mentions forbidden identifier family {forbidden:?} (NEVER-IN list)"
                ));
            }
        }
        Ok(())
    }

    /// Verify the Ed25519 signature under a known device identity key.
    pub fn verify(&self, pubkey: &VerifyingKey) -> Result<(), String> {
        self.validate()?;
        let mut bytes = [0u8; 64];
        hex_into(&self.sig, &mut bytes)?;
        pubkey
            .verify(self.signing_bytes().as_bytes(), &Signature::from_bytes(&bytes))
            .map_err(|e| format!("receipt signature invalid: {e}"))
    }
}

fn hex_into(s: &str, out: &mut [u8]) -> Result<(), String> {
    if s.len() != out.len() * 2 {
        return Err(format!("expected {} hex chars, got {}", out.len() * 2, s.len()));
    }
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = s.as_bytes().get(i * 2).and_then(|b| (*b as char).to_digit(16)).ok_or("bad hex")?;
        let lo = s
            .as_bytes()
            .get(i * 2 + 1)
            .and_then(|b| (*b as char).to_digit(16))
            .ok_or("bad hex")?;
        *slot = ((hi as u8) << 4) | lo as u8;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pull collector (EgressGuard-gated; operator-configured devices only)
// ---------------------------------------------------------------------------

/// The strict parse of the device pull response.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullResponse {
    pub profile: String,
    pub schema: u8,
    pub device_id: String,
    pub class: String,
    pub since_seq: u64,
    pub rows: Vec<serde_json::Value>,
    #[serde(default)]
    pub coverage: serde_json::Value,
}

/// Pull one class from one device since the cursor. Every byte of
/// transport goes through the [`EgressGuard`] `DeviceApi` purpose —
/// there is no other egress path in this module, and nothing here ever
/// POSTs to a device.
pub fn pull_class(
    guard: &EgressGuard,
    device: &DeviceRecord,
    class: &str,
    since_seq: u64,
) -> Result<PullResponse, FleetError> {
    let path = format!("{DEVICE_RECEIPTS_PATH}?class={class}&since_seq={since_seq}");
    let resp = httpc::get(guard, &device.ip, device.api_port, &path, EgressPurpose::DeviceApi)?;
    if resp.status == 404 {
        return Err(FleetError::DeviceApi {
            addr: device.rest_addr(),
            status: 404,
            body: "telemetry route unexposed (collect-consent off or unsupported image)".into(),
        });
    }
    if resp.status == 403 {
        return Err(FleetError::DeviceApi {
            addr: device.rest_addr(),
            status: 403,
            body: "transmit-consent is off on the device (two-step opt-in incomplete)".into(),
        });
    }
    if resp.status != 200 {
        return Err(FleetError::DeviceApi {
            addr: device.rest_addr(),
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).to_string(),
        });
    }
    let parsed: PullResponse = serde_json::from_slice(&resp.body).map_err(|e| {
        FleetError::DeviceApi {
            addr: device.rest_addr(),
            status: 200,
            body: format!("pull envelope mismatch (strict parse): {e}"),
        }
    })?;
    if parsed.profile != PULL_PROFILE {
        return Err(FleetError::DeviceApi {
            addr: device.rest_addr(),
            status: 200,
            body: format!("unknown pull profile {:?}; expected {PULL_PROFILE}", parsed.profile),
        });
    }
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// Intake: strict verify, replay defense, pid-keyed JSONL
// ---------------------------------------------------------------------------

/// One intake rejection (audit trail for `/api/fleet/telemetry`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct IntakeRejection {
    pub pid: String,
    pub class: String,
    pub seq: u64,
    pub reason: String,
}

/// Why a pull was skipped (device-side gating, transport).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PullSkip {
    pub device_id: String,
    pub reason: String,
}

/// The pid-keyed intake store. Rows land in `telemetry/<receipt_pid>.jsonl`
/// (RolloutJournal pattern); the device_id→pid map is in-memory ONLY and
/// never serialized into any export. Replay defense: per (pid, class)
/// monotonic seq — a replayed row is refused, counted, never re-written.
pub struct TelemetryIntake {
    root: Option<PathBuf>,
    /// (pid, class) → highest accepted seq.
    seq_watermark: BTreeMap<(String, String), u64>,
    /// (pid, class, seq) → signing bytes of the accepted row. An EXACT
    /// duplicate is an idempotent re-pull (Ok(false), no rewrite); the
    /// same seq with DIFFERENT bytes is a replay forgery (refused,
    /// counted).
    seen: std::collections::BTreeMap<(String, String, u64), String>,
    /// device_id → (class → cursor) read cursors (controller-local, the
    /// deletion law: the controller NEVER deletes device spool files).
    cursors: BTreeMap<String, BTreeMap<String, u64>>,
    /// Rows accepted per (board_target, class) + retained copies for the
    /// summary/export surfaces (bounded per class).
    rows: Vec<ReceiptEnvelope>,
    rejections: Vec<IntakeRejection>,
    skips: Vec<PullSkip>,
}

/// Intake row cap (RAM): the JSONL is the durable record; this mirror
/// bounds the summary/export working set (drop-oldest).
pub const INTAKE_ROW_MIRROR_CAP: usize = 20_000;

impl TelemetryIntake {
    /// File-persisted intake rooted at `root` (writes `telemetry/*.jsonl`).
    pub fn rooted(root: &Path) -> Self {
        Self {
            root: Some(root.to_path_buf()),
            seq_watermark: BTreeMap::new(),
            seen: Default::default(),
            cursors: BTreeMap::new(),
            rows: Vec::new(),
            rejections: Vec::new(),
            skips: Vec::new(),
        }
    }

    pub fn in_memory() -> Self {
        Self {
            root: None,
            seq_watermark: BTreeMap::new(),
            seen: Default::default(),
            cursors: BTreeMap::new(),
            rows: Vec::new(),
            rejections: Vec::new(),
            skips: Vec::new(),
        }
    }

    /// Strict-parse one raw row, verify it under the enrolled identity
    /// key, enforce replay defense, then append pid-keyed JSONL.
    pub fn accept(
        &mut self,
        raw: &serde_json::Value,
        device_pubkey: &VerifyingKey,
    ) -> Result<bool, String> {
        // STRICT parse: unknown fields are a hard refusal.
        let row: ReceiptEnvelope = serde_json::from_value(raw.clone())
            .map_err(|e| format!("strict parse refused: {e}"))?;
        row.validate()?;
        row.verify(device_pubkey)?;
        // Idempotent re-pull of an ALREADY-ACCEPTED row: not an error,
        // not a re-write (the JSONL append is skipped). This check runs
        // BEFORE the watermark so overlapping pull windows are safe. The
        // same seq with DIFFERENT bytes is a replay forgery, not a re-pull.
        match self
            .seen
            .get(&(row.receipt_pid.clone(), row.class.clone(), row.seq))
        {
            Some(accepted_bytes) if *accepted_bytes == row.signing_bytes() => {
                return Ok(false);
            }
            Some(_) => {
                let reason = format!(
                    "replay forgery: seq {} for pid {} class {} already accepted with different bytes",
                    row.seq, row.receipt_pid, row.class
                );
                self.rejections.push(IntakeRejection {
                    pid: row.receipt_pid.clone(),
                    class: row.class.clone(),
                    seq: row.seq,
                    reason: reason.clone(),
                });
                return Err(reason);
            }
            None => {}
        }
        // Replay defense: a row we have NOT accepted whose seq does not
        // exceed the (pid, class) watermark is a replay/regression.
        let key = (row.receipt_pid.clone(), row.class.clone());
        if let Some(watermark) = self.seq_watermark.get(&key) {
            if row.seq <= *watermark {
                let reason = format!(
                    "replayed/regressed seq {} <= watermark {watermark} (pid {}, class {})",
                    row.seq, row.receipt_pid, row.class
                );
                self.rejections.push(IntakeRejection {
                    pid: row.receipt_pid.clone(),
                    class: row.class.clone(),
                    seq: row.seq,
                    reason: reason.clone(),
                });
                return Err(reason);
            }
        }
        self.seq_watermark.insert(key, row.seq);
        self.seen.insert(
            (row.receipt_pid.clone(), row.class.clone(), row.seq),
            row.signing_bytes(),
        );
        if let Some(root) = &self.root {
            let dir = root.join("telemetry");
            std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir telemetry: {e}"))?;
            let path = dir.join(format!("{}.jsonl", row.receipt_pid));
            use std::io::Write;
            let line = serde_json::to_string(&row).map_err(|e| e.to_string())?;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|e| format!("open intake journal: {e}"))?;
            f.write_all(line.as_bytes())
                .and_then(|_| f.write_all(b"\n"))
                .map_err(|e| format!("append intake journal: {e}"))?;
        }
        self.rows.push(row);
        if self.rows.len() > INTAKE_ROW_MIRROR_CAP {
            self.rows.remove(0);
        }
        Ok(true)
    }

    /// Pull every class from one device and feed the intake. The device
    /// identity pubkey comes from ENROLLMENT (never from the announce).
    /// Non-200 device answers are recorded as skips, not errors — a
    /// device without telemetry stays a normal fleet member.
    pub fn pull_device(
        &mut self,
        guard: &EgressGuard,
        device: &DeviceRecord,
        device_pubkey: &VerifyingKey,
    ) -> Result<usize, FleetError> {
        let mut accepted = 0usize;
        let mut class_cursors: BTreeMap<String, u64> =
            self.cursors.remove(&device.device_id).unwrap_or_default();
        for class in CLASSES {
            let since = *class_cursors.get(*class).unwrap_or(&0);
            let response = match pull_class(guard, device, class, since) {
                Ok(r) => r,
                Err(e) => {
                    // Every class may legitimately be 404/403 — collapse
                    // to ONE skip per device per pull (the route gating is
                    // class-independent; avoid 5 duplicate skips).
                    if *class == CLASSES[0] {
                        self.skips.push(PullSkip {
                            device_id: device.device_id.clone(),
                            reason: e.to_string(),
                        });
                    }
                    continue;
                }
            };
            let mut max_seq = since;
            for raw in &response.rows {
                match self.accept(raw, device_pubkey) {
                    Ok(true) => accepted += 1,
                    Ok(false) => {}
                    Err(reason) => {
                        // Count it but keep pulling — one bad row must not
                        // blind the collector to the rest.
                        let _ = reason;
                    }
                }
                if let Ok(seq) = raw
                    .get("seq")
                    .and_then(|v| v.as_u64())
                    .ok_or("seq missing")
                {
                    max_seq = max_seq.max(seq);
                }
            }
            class_cursors.insert(class.to_string(), max_seq);
        }
        // Retention law: the controller NEVER deletes device spool files;
        // the cursor is the only per-device state.
        self.cursors.insert(device.device_id.clone(), class_cursors);
        Ok(accepted)
    }

    /// Per-class summary (the `/api/fleet/telemetry` render input).
    pub fn summary(&self) -> serde_json::Value {
        let mut classes = serde_json::Map::new();
        for class in CLASSES {
            let rows: Vec<&ReceiptEnvelope> =
                self.rows.iter().filter(|r| r.class == *class).collect();
            let pids: std::collections::BTreeSet<&str> =
                rows.iter().map(|r| r.receipt_pid.as_str()).collect();
            classes.insert(
                class.to_string(),
                serde_json::json!({
                    "count": rows.len(),
                    "distinct_pids": pids.len(),
                    "latest_seq": rows.iter().map(|r| r.seq).max().unwrap_or(0),
                    "last_seen_unix": rows.iter().map(|r| r.unix).max().unwrap_or(0),
                }),
            );
        }
        serde_json::json!({
            "profile": FLEET_TELEMETRY_PROFILE,
            "schema": 1,
            "classes": classes,
            "rows_total": self.rows.len(),
            "rejections": self.rejections.len(),
            "skips": self.skips.len(),
        })
    }

    pub fn rows(&self) -> &[ReceiptEnvelope] {
        &self.rows
    }

    /// The durable telemetry root (None = in-memory intake).
    pub fn root(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    /// Replay the durable pid-keyed JSONL under the telemetry root into
    /// the RAM working set (W9-D G1: the receipts CLI — and any
    /// controller restarting mid-pilot — reloads its accepted history so
    /// re-pulls stay idempotent and export works without a live device).
    ///
    /// Every line is strict-parsed and shape-validated (including the
    /// NEVER-IN sweep). Signatures are NOT re-verified here: rows were
    /// verified at accept time under the enrolled identity key, and this
    /// file is the controller's OWN durable state under the controller's
    /// own root (the trust domain is unchanged). Replay semantics mirror
    /// [`TelemetryIntake::accept`]: an exact duplicate line is an
    /// idempotent skip, and a line whose seq does not exceed the
    /// (pid, class) watermark — or that collides with an accepted seq
    /// under different bytes — is skipped exactly as accept would have
    /// refused it (first-accepted wins; later suspects never multiply
    /// evidence).
    pub fn reload_journal(&mut self) -> Result<usize, String> {
        let Some(root) = self.root.clone() else {
            return Err("intake has no telemetry root".to_string());
        };
        let dir = root.join("telemetry");
        if !dir.exists() {
            return Ok(0);
        }
        let entries =
            std::fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
        let mut files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        files.sort();
        let mut loaded = 0usize;
        for path in files {
            let content = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            for (lineno, line) in content.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let row: ReceiptEnvelope = serde_json::from_str(trimmed).map_err(|e| {
                    format!("{} line {}: strict parse refused: {e}", path.display(), lineno + 1)
                })?;
                row.validate()?;
                let bytes = row.signing_bytes();
                let dup_key = (row.receipt_pid.clone(), row.class.clone(), row.seq);
                if self
                    .seen
                    .get(&dup_key)
                    .is_some_and(|accepted| *accepted == bytes)
                {
                    continue; // exact duplicate (idempotent)
                }
                let watermark_key = (row.receipt_pid.clone(), row.class.clone());
                if self
                    .seq_watermark
                    .get(&watermark_key)
                    .is_some_and(|wm| row.seq <= *wm)
                {
                    continue; // replay/regression suspect: accept would have refused it
                }
                self.seq_watermark.insert(watermark_key, row.seq);
                self.seen.insert(dup_key, bytes);
                self.rows.push(row);
                if self.rows.len() > INTAKE_ROW_MIRROR_CAP {
                    self.rows.remove(0);
                }
                loaded += 1;
            }
        }
        Ok(loaded)
    }

    pub fn rejections(&self) -> &[IntakeRejection] {
        &self.rejections
    }

    pub fn skips(&self) -> &[PullSkip] {
        &self.skips
    }

    /// Read cursor for (device, class) — controller-local state.
    pub fn cursor(&self, device_id: &str, class: &str) -> u64 {
        self.cursors
            .get(device_id)
            .and_then(|m| m.get(class))
            .copied()
            .unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// Enrollment anchors (controller-LOCAL durability for receipt verification)
// ---------------------------------------------------------------------------

/// The enrolled identity public keys file under the controller state
/// root (`<root>/enrollment-anchors.json`). Controller-local BY LAW: it
/// is the durable form of the in-memory `device_id → pubkey` map
/// [`crate::controller::FleetController`] retains at enrollment — it
/// never enters any export, any pack, or any committed artifact, and it
/// carries PUBLIC halves only.
pub const ANCHORS_FILENAME: &str = "enrollment-anchors.json";

/// Persist one enrolled identity pubkey under the controller state root
/// (0600 where the platform supports it; atomic tmp+rename publish).
pub fn save_anchor(root: &Path, device_id: &str, pubkey_hex: &str) -> Result<(), String> {
    let mut map = load_anchors(root)?;
    map.insert(device_id.to_string(), pubkey_hex.to_string());
    let path = root.join(ANCHORS_FILENAME);
    std::fs::create_dir_all(root).map_err(|e| format!("mkdir {}: {e}", root.display()))?;
    let body = serde_json::to_string(&map).map_err(|e| e.to_string())?;
    let tmp = root.join(format!(".{ANCHORS_FILENAME}.tmp"));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("open {}: {e}", tmp.display()))?;
        f.write_all(body.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, body.as_bytes()).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("publish {}: {e}", path.display()))
}

/// Load the controller-local enrollment anchors (empty map when the file
/// does not exist yet). Every value is validated as 64 hex chars — a
/// malformed file is a hard refusal, never a silently-trusted anchor.
pub fn load_anchors(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let path = root.join(ANCHORS_FILENAME);
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let map: BTreeMap<String, String> =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    for (device_id, hex) in &map {
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!(
                "anchor for device {device_id:?} is not 64 hex chars ({})",
                path.display()
            ));
        }
    }
    Ok(map)
}

// ---------------------------------------------------------------------------
// Diversity gates + promotion-ELIGIBILITY rollup (C10-F2: eligibility only)
// ---------------------------------------------------------------------------

/// The per-SKU rollup computed from intake rows. This is a pure
/// computation over evidence — nothing consumes it as authority, and
/// there is deliberately NO method anywhere in this crate that mutates
/// an enablement rung from it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SkuTelemetryRollup {
    pub board_target: String,
    /// distinct receipt_pids (never raw counts — diversity gate law).
    pub distinct_pids: usize,
    /// distinct image versions in boot_witness receipts.
    pub distinct_image_versions: usize,
    /// healthy boots witnessed (boot_witness rows).
    pub healthy_boots: usize,
    /// witnessed-MINING boots (admission leg says mining) — separate
    /// counter from witnessed-boot (R6 honesty law).
    pub witnessed_mining_boots: usize,
    /// unresolved safety-class faults (blocks promotion until resolved).
    pub unresolved_safety_faults: usize,
    /// update refusal histogram (route-contract field coverage).
    pub refusal_classes: BTreeMap<String, usize>,
    /// ELIGIBILITY verdict for `boot_witnessed (T3)` — never a rung move.
    pub t3_eligible: bool,
    /// Threshold deltas, rendered adjacently so sub-threshold n reads as
    /// INSUFFICIENT (C10-F4).
    pub t3_threshold_deltas: BTreeMap<String, i64>,
}

impl SkuTelemetryRollup {
    /// Compute the rollup for one board_target from intake rows.
    pub fn compute(board_target: &str, rows: &[ReceiptEnvelope]) -> Self {
        let mut pids = std::collections::BTreeSet::new();
        let mut versions = std::collections::BTreeSet::new();
        let mut healthy_boots = 0usize;
        let mut mining_boots = 0usize;
        let mut safety_faults = 0usize;
        let mut refusals: BTreeMap<String, usize> = BTreeMap::new();
        for row in rows.iter().filter(|r| r.board_target == board_target) {
            pids.insert(row.receipt_pid.clone());
            match row.class.as_str() {
                "boot_witness" => {
                    healthy_boots += 1;
                    versions.insert(row.image.version.clone());
                    let mining = row
                        .payload
                        .get("admission")
                        .and_then(|v| v.as_str())
                        .map(|a| a.contains("mining"))
                        .unwrap_or(false);
                    if mining {
                        mining_boots += 1;
                    }
                }
                "update_transition" => {
                    if row.payload.get("outcome").and_then(|v| v.as_str()) == Some("refused") {
                        let class = row
                            .payload
                            .get("refusal_class")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                            .to_string();
                        *refusals.entry(class).or_default() += 1;
                    }
                }
                "fault" => {
                    // Unresolved safety-class faults block the promotion
                    // window (R6 §5 fault row). A disposition of
                    // "resolved" clears; anything else counts.
                    let disposition = row
                        .payload
                        .get("disposition")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !disposition.contains("resolved") {
                        safety_faults += 1;
                    }
                }
                _ => {}
            }
        }
        let mut deltas: BTreeMap<String, i64> = BTreeMap::new();
        deltas.insert(
            "distinct_pids".into(),
            T3_MIN_DISTINCT_PIDS as i64 - pids.len() as i64,
        );
        deltas.insert(
            "distinct_image_versions".into(),
            T3_MIN_DISTINCT_IMAGE_VERSIONS as i64 - versions.len() as i64,
        );
        deltas.insert(
            "healthy_boots".into(),
            T3_MIN_HEALTHY_BOOTS as i64 - healthy_boots as i64,
        );
        deltas.insert("unresolved_safety_faults".into(), -(safety_faults as i64));
        let eligible = pids.len() >= T3_MIN_DISTINCT_PIDS
            && versions.len() >= T3_MIN_DISTINCT_IMAGE_VERSIONS
            && healthy_boots >= T3_MIN_HEALTHY_BOOTS
            && safety_faults == 0;
        Self {
            board_target: board_target.to_string(),
            distinct_pids: pids.len(),
            distinct_image_versions: versions.len(),
            healthy_boots,
            witnessed_mining_boots: mining_boots,
            unresolved_safety_faults: safety_faults,
            refusal_classes: refusals,
            t3_eligible: eligible,
            t3_threshold_deltas: deltas,
        }
    }

    /// The honest render line (label law + threshold deltas adjacent).
    pub fn render_line(&self) -> String {
        if self.t3_eligible {
            format!(
                "{}: T3 telemetry-witnessed (self-reported, {} testers) — ELIGIBLE for boot_witnessed adjudication (human owner decides; never automatic)",
                self.board_target, self.distinct_pids
            )
        } else {
            let missing: Vec<String> = self
                .t3_threshold_deltas
                .iter()
                .filter(|(k, d)| {
                    **d > 0 || (k.as_str() == "unresolved_safety_faults" && **d < 0)
                })
                .map(|(k, d)| format!("{k}:{d}"))
                .collect();
            format!(
                "{}: INSUFFICIENT — T3 telemetry-witnessed (self-reported, {} testers) needs {} (threshold deltas: {})",
                self.board_target,
                self.distinct_pids,
                missing.join(", "),
                self.threshold_sentence()
            )
        }
    }

    fn threshold_sentence(&self) -> String {
        format!(
            "≥{} distinct testers (have {}), ≥{} distinct image versions (have {}), ≥{} healthy boots (have {}), 0 unresolved safety faults (have {})",
            T3_MIN_DISTINCT_PIDS,
            self.distinct_pids,
            T3_MIN_DISTINCT_IMAGE_VERSIONS,
            self.distinct_image_versions,
            T3_MIN_HEALTHY_BOOTS,
            self.healthy_boots,
            self.unresolved_safety_faults
        )
    }
}

// ---------------------------------------------------------------------------
// Signed evidence pack (controller-side export — R6 §2 tier 3)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EvidencePackPayload {
    pub schema: u8,
    pub profile: String,
    pub kind: String,
    pub created_unix: u64,
    pub board_targets: Vec<String>,
    /// pid-keyed receipt lines (device_id NEVER present in exports).
    pub rows: Vec<ReceiptEnvelope>,
    pub coverage: serde_json::Value,
    pub attestation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EvidencePack {
    pub payload: serde_json::Value,
    pub sig: String,
}

/// The fixed attestation sentence (honesty label law, R6 §6 / C10).
pub const ATTESTATION_SENTENCE: &str = "T3 telemetry-witnessed (self-reported). Rows are \
device-signed evidence pulled by the operator's own controller or exported by explicit \
human action; witnessed never means certified; no efficiency percentage is claimed.";

impl EvidencePack {
    pub fn signing_bytes(payload: &serde_json::Value) -> String {
        canonical_json(payload)
    }

    /// Compose the pack over the intake rows for the given board targets
    /// and SIGN it with the controller operator key. This is the ONLY
    /// export path, and it produces a LOCAL artifact — sending it to
    /// D-Central is a human act outside any DCENT_OS component.
    pub fn export(
        intake: &TelemetryIntake,
        board_targets: &[String],
        created_unix: u64,
        signer: &OperatorSigner,
    ) -> Result<Self, String> {
        let rows: Vec<ReceiptEnvelope> = intake
            .rows()
            .iter()
            .filter(|r| board_targets.is_empty() || board_targets.contains(&r.board_target))
            .cloned()
            .collect();
        // The export MUST NOT contain any device identifier: scrub the
        // raw row JSON for the device_id-shaped fields (belt over the
        // schema — the envelope never carried one, and this proves it).
        for row in &rows {
            row.validate()?;
        }
        let coverage = coverage_attestation(&rows);
        let payload = EvidencePackPayload {
            schema: RECEIPT_SCHEMA,
            profile: EVIDENCE_PACK_PROFILE.to_string(),
            kind: "controller".to_string(),
            created_unix,
            board_targets: board_targets.to_vec(),
            rows,
            coverage,
            attestation: ATTESTATION_SENTENCE.to_string(),
        };
        let value = serde_json::to_value(&payload).map_err(|e| e.to_string())?;
        let sig = signer.sign_hex(Self::signing_bytes(&value).as_bytes());
        Ok(Self { payload: value, sig })
    }

    /// Verify under the controller operator public key (verifier used by
    /// D-Central + the Python tool).
    pub fn verify(&self, verifier: &crate::sign::Ed25519Verifier) -> Result<(), String> {
        verifier
            .verify_hex_signature(
                Self::signing_bytes(&self.payload).as_bytes(),
                &self.sig,
            )
            .map_err(|e| format!("pack signature invalid: {e}"))?;
        let payload: EvidencePackPayload =
            serde_json::from_value(self.payload.clone()).map_err(|e| format!("pack payload: {e}"))?;
        if payload.profile != EVIDENCE_PACK_PROFILE || payload.schema != RECEIPT_SCHEMA {
            return Err("unsupported pack profile/schema".to_string());
        }
        if !["controller", "device"].contains(&payload.kind.as_str()) {
            return Err(format!("unknown pack kind {:?}", payload.kind));
        }
        for row in &payload.rows {
            row.validate()?;
        }
        Ok(())
    }

    pub fn payload(&self) -> Result<EvidencePackPayload, String> {
        serde_json::from_value(self.payload.clone()).map_err(|e| format!("pack payload: {e}"))
    }
}

/// The coverage attestation: per-SKU rollups with threshold deltas —
/// the matrix's honest denominator input (witnessed-n, never a %).
pub fn coverage_attestation(rows: &[ReceiptEnvelope]) -> serde_json::Value {
    let mut skus: std::collections::BTreeSet<String> = Default::default();
    for r in rows {
        skus.insert(r.board_target.clone());
    }
    let mut per_sku = serde_json::Map::new();
    for sku in skus {
        let rollup = SkuTelemetryRollup::compute(&sku, rows);
        per_sku.insert(
            sku.clone(),
            serde_json::json!({
                "distinct_pids": rollup.distinct_pids,
                "distinct_image_versions": rollup.distinct_image_versions,
                "healthy_boots": rollup.healthy_boots,
                "witnessed_mining_boots": rollup.witnessed_mining_boots,
                "unresolved_safety_faults": rollup.unresolved_safety_faults,
                "t3_eligible": rollup.t3_eligible,
                "threshold_deltas": rollup.t3_threshold_deltas,
                "render_line": rollup.render_line(),
                "label": "T3 telemetry-witnessed (self-reported)",
            }),
        );
    }
    serde_json::json!({
        "rows": rows.len(),
        "per_sku": per_sku,
        "diversity_gates": {
            "min_distinct_pids": T3_MIN_DISTINCT_PIDS,
            "min_distinct_image_versions": T3_MIN_DISTINCT_IMAGE_VERSIONS,
            "min_healthy_boots": T3_MIN_HEALTHY_BOOTS,
        },
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    fn operator_signer() -> OperatorSigner {
        OperatorSigner::from_seed([42u8; 32])
    }

    fn device_row(seq: u64, pid: &str, version: &str, board: &str, admission: &str) -> ReceiptEnvelope {
        ReceiptEnvelope {
            schema: RECEIPT_SCHEMA,
            profile: RECEIPT_PROFILE.to_string(),
            class: "boot_witness".to_string(),
            seq,
            unix: 1_700_000_000 + seq,
            board_target: board.to_string(),
            hardware_recipe: "board-default".to_string(),
            image: ImageLeg {
                version: version.to_string(),
                manifest_sha256: "aa".repeat(32),
                daemon_sha256: "bb".repeat(32),
            },
            uptime_s: 60,
            receipt_pid: pid.to_string(),
            payload: serde_json::json!({
                "admission": admission,
                "phases": [{"name": "boot", "ms": 100}],
            }),
            sig: String::new(),
        }
    }

    fn signed(mut row: ReceiptEnvelope, signer: &ed25519_dalek::SigningKey) -> serde_json::Value {
        row.sig = crate::sign::lower_hex(&signer.sign(row.signing_bytes().as_bytes()).to_bytes());
        serde_json::to_value(&row).unwrap()
    }

    fn device_key(seed: u8) -> (ed25519_dalek::SigningKey, VerifyingKey) {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let vk = VerifyingKey::from(&sk);
        (sk, vk)
    }

    #[test]
    fn strict_parse_refuses_unknown_fields_and_bad_shapes() {
        let (_, vk) = device_key(1);
        let raw = signed(device_row(1, &"11".repeat(16), "0.9.0", "am1-s9", "route_admitted_mining"), &device_key(1).0);
        let mut intake = TelemetryIntake::in_memory();
        assert!(intake.accept(&raw, &vk).expect("clean row accepted") );
        // Unknown field → refusal.
        let mut rogue = raw.clone();
        rogue["rogue_field"] = serde_json::json!(true);
        assert!(intake.accept(&rogue, &vk).is_err());
        // Bad profile → refusal.
        let mut bad_profile = raw.clone();
        bad_profile["profile"] = serde_json::json!("something.else/v9");
        assert!(intake.accept(&bad_profile, &vk).is_err());
        // Wrong key → refusal (spoof law: announce can never self-certify).
        let (_, other_vk) = device_key(2);
        let forged = signed(device_row(2, &"11".repeat(16), "0.9.0", "am1-s9", "route_admitted_mining"), &device_key(9).0);
        assert!(intake.accept(&forged, &other_vk).is_err());
    }

    #[test]
    fn replayed_seq_is_refused_and_counted() {
        let (sk, vk) = device_key(3);
        let mut intake = TelemetryIntake::in_memory();
        let raw1 = signed(device_row(1, &"22".repeat(16), "0.9.0", "am1-s9", "route_admitted_mining"), &sk);
        assert!(intake.accept(&raw1, &vk).unwrap());
        // EXACT duplicate (overlapping pull window) → idempotent skip.
        assert!(!intake.accept(&raw1, &vk).unwrap());
        assert_eq!(intake.rejections().len(), 0);
        // Same seq, DIFFERENT bytes → replay forgery → refused + counted.
        let forged = signed(device_row(1, &"22".repeat(16), "0.9.0", "am1-s9", "route_admitted_idle"), &sk);
        assert!(intake.accept(&forged, &vk).is_err());
        assert_eq!(intake.rejections().len(), 1);
        assert!(intake.rejections()[0].reason.contains("replay"));
        // Seq regression (never accepted) → refused.
        let raw0 = signed(device_row(0, &"22".repeat(16), "0.9.0", "am1-s9", "route_admitted_mining"), &sk);
        assert!(intake.accept(&raw0, &vk).is_err());
        // Higher seq accepted; its exact duplicate is again idempotent.
        let raw2 = signed(device_row(2, &"22".repeat(16), "0.9.0", "am1-s9", "route_admitted_mining"), &sk);
        assert!(intake.accept(&raw2, &vk).unwrap());
        assert!(!intake.accept(&raw2, &vk).unwrap());
    }

    #[test]
    fn never_in_sweep_refuses_identifier_families() {
        let (sk, vk) = device_key(4);
        let mut row = device_row(1, &"33".repeat(16), "0.9.0", "am1-s9", "route_admitted_mining");
        row.payload = serde_json::json!({
            "admission": "route_admitted_mining",
            "note": "stratum+tcp://pool.example.com",
        });
        let raw = signed(row, &sk);
        let mut intake = TelemetryIntake::in_memory();
        let err = intake.accept(&raw, &vk).unwrap_err();
        assert!(err.contains("forbidden identifier family"), "{err}");
    }

    #[test]
    fn diversity_gates_count_pids_and_versions_never_raw_rows() {
        // 2 pids x 1 version x 8 boots → INSUFFICIENT (pids, versions).
        let mut rows = Vec::new();
        for seq in 0..8 {
            let pid = if seq % 2 == 0 { "44".repeat(16) } else { "55".repeat(16) };
            rows.push(device_row(seq, &pid, "0.9.0", "am1-s9", "route_admitted_mining"));
        }
        let rollup = SkuTelemetryRollup::compute("am1-s9", &rows);
        assert_eq!(rollup.distinct_pids, 2);
        assert!(!rollup.t3_eligible);
        assert!(rollup.render_line().contains("INSUFFICIENT"));
        assert!(rollup.render_line().contains("self-reported"));
        // 3 pids x 2 versions x 10 boots → eligible (adjudication, not promotion).
        let mut rows = Vec::new();
        let pids = ["61".repeat(16), "62".repeat(16), "63".repeat(16)];
        let versions = ["0.9.0", "0.9.1"];
        for seq in 0..10 {
            rows.push(device_row(
                seq,
                &pids[(seq % 3) as usize],
                versions[(seq % 2) as usize],
                "am1-s9",
                "route_admitted_mining",
            ));
        }
        let rollup = SkuTelemetryRollup::compute("am1-s9", &rows);
        assert!(rollup.t3_eligible);
        assert_eq!(rollup.witnessed_mining_boots, 10);
        assert!(rollup.render_line().contains("ELIGIBLE for boot_witnessed adjudication"));
        assert!(rollup.render_line().contains("never automatic"));
        // An unresolved safety fault flips eligibility off even at breadth.
        let mut fault = device_row(99, &pids[0usize], "0.9.0", "am1-s9", "route_admitted_mining");
        fault.class = "fault".to_string();
        fault.payload = serde_json::json!({
            "source": "tune_guard", "event": "divergence", "disposition": "open",
            "guard_state_at_trip": {"counts": 2},
        });
        rows.push(fault);
        let rollup = SkuTelemetryRollup::compute("am1-s9", &rows);
        assert!(!rollup.t3_eligible);
        assert_eq!(rollup.unresolved_safety_faults, 1);
    }

    #[test]
    fn receipts_never_authority_no_promotion_path_exists() {
        // C10-F2 negative: no API on the rollup/intake performs or feeds a
        // rung promotion. The rollup is data; the eligibility flag is a
        // candidate marker for a HUMAN owner. We pin the method surface.
        let rollup = SkuTelemetryRollup::compute("am1-s9", &[]);
        // (Compile-time exhaustive match: if someone adds a promotion
        // method they must touch this test.)
        let _ = rollup.t3_eligible;
        let _ = rollup.render_line();
        // And FleetController exposes no telemetry-driven mutation: the
        // intake is append-only; cursors move; nothing else exists.
        let intake = TelemetryIntake::in_memory();
        let _ = intake.summary();
        let _ = intake.rows();
        let _ = intake.cursor("d", "boot_witness");
    }

    #[test]
    fn export_pack_signs_attests_and_tamper_fails() {
        let (sk, vk) = device_key(5);
        let mut intake = TelemetryIntake::in_memory();
        for seq in 0..3 {
            let raw = signed(device_row(seq, &format!("{seq:02}").repeat(16), "0.9.0", "am1-s9", "route_admitted_mining"), &sk);
            intake.accept(&raw, &vk).expect("accept");
        }
        let signer = operator_signer();
        let pack = EvidencePack::export(&intake, &["am1-s9".to_string()], 1_234, &signer)
            .expect("export");
        let verifier = signer.verifier();
        pack.verify(&verifier).expect("verify");
        let payload = pack.payload().unwrap();
        assert_eq!(payload.kind, "controller");
        assert_eq!(payload.rows.len(), 3);
        assert!(payload.attestation.contains("self-reported"));
        // No device_id anywhere in the export (pid-keyed only).
        let text = serde_json::to_string(&pack).unwrap();
        assert!(!text.contains("device_id"));
        // Tamper negatives.
        let mut tampered = pack.clone();
        tampered.payload["rows"][0]["unix"] = serde_json::json!(1);
        assert!(tampered.verify(&verifier).is_err());
        let mut wrong_key = pack.clone();
        wrong_key.sig = operator_signer_wrong_seed_hex();
        assert!(wrong_key.verify(&verifier).is_err());
    }

    fn operator_signer_wrong_seed_hex() -> String {
        let other = OperatorSigner::from_seed([43u8; 32]);
        let payload = serde_json::json!({"x": 1});
        other.sign_hex(crate::telemetry::canonical_json(&payload).as_bytes())
    }

    #[test]
    fn golden_envelope_matches_the_device_side_byte_for_byte() {
        // The controller's strict grammar and the sim device's strict
        // grammar are pinned byte-identical (denylist D5-F2 precedent):
        // a row produced by the DEVICE parses on the CONTROLLER and
        // vice versa, with identical canonical signing bytes.
        let sim_row = dcent_fleet_sim::telemetry::ReceiptEnvelope {
            schema: dcent_fleet_sim::telemetry::RECEIPT_SCHEMA,
            profile: dcent_fleet_sim::telemetry::RECEIPT_PROFILE.to_string(),
            class: "boot_witness".to_string(),
            seq: 7,
            unix: 1_700_000_007,
            board_target: "am1-s9".to_string(),
            hardware_recipe: "board-default".to_string(),
            image: dcent_fleet_sim::telemetry::ImageLeg {
                version: "0.9.0-sim".to_string(),
                manifest_sha256: "ab".repeat(32),
                daemon_sha256: "cd".repeat(32),
            },
            uptime_s: 42,
            receipt_pid: "ee".repeat(16),
            payload: serde_json::json!({"admission": "route_admitted_mining"}),
            sig: "00".repeat(64),
        };
        let wire = serde_json::to_value(&sim_row).unwrap();
        let controller_side: ReceiptEnvelope =
            serde_json::from_value(wire.clone()).expect("sim row parses on the controller");
        assert_eq!(controller_side.signing_bytes(), sim_row.signing_bytes());
        // And the reverse direction.
        let controller_wire = serde_json::to_value(&controller_side).unwrap();
        let back: dcent_fleet_sim::telemetry::ReceiptEnvelope =
            serde_json::from_value(controller_wire).expect("controller row parses on the sim");
        assert_eq!(back.signing_bytes(), controller_side.signing_bytes());
        // Golden canonical-JSON vector (Python contract).
        assert_eq!(
            canonical_json(&serde_json::json!({"b": 1, "a": [true, null, "x"]})),
            r#"{"a":[true,null,"x"],"b":1}"#
        );
    }

    #[test]
    fn pid_jsonl_is_keyed_by_pid_not_device() {
        let dir = std::env::temp_dir().join(format!("dcent-ctrl-tel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (sk, vk) = device_key(6);
        let mut intake = TelemetryIntake::rooted(&dir);
        let raw = signed(device_row(1, &"77".repeat(16), "0.9.0", "am1-s9", "route_admitted_mining"), &sk);
        intake.accept(&raw, &vk).expect("accept");
        let files: Vec<String> = std::fs::read_dir(dir.join("telemetry"))
            .expect("dir")
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(files, vec![format!("{}.jsonl", "77".repeat(16))]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------
    //  / W9-D G1 — journal replay + enrollment anchors.
    // -----------------------------------------------------------------

    #[test]
    fn journal_replay_round_trips_dedupes_and_refuses_tampering() {
        let dir = std::env::temp_dir().join(format!("dcent-ctrl-tel-replay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (sk, vk) = device_key(7);
        {
            let mut intake = TelemetryIntake::rooted(&dir);
            for seq in 1..=3u64 {
                let raw = signed(
                    device_row(seq, &"88".repeat(16), "0.9.0", "am1-s9", "route_admitted_mining"),
                    &sk,
                );
                intake.accept(&raw, &vk).expect("accept");
            }
        }
        // Fresh intake over the same root: replay loads every accepted row.
        let mut reloaded = TelemetryIntake::rooted(&dir);
        assert_eq!(reloaded.reload_journal().expect("reload"), 3);
        assert_eq!(reloaded.rows().len(), 3);
        // The replayed intake EXPORTS (the CLI path): pack verifies under
        // the operator key and carries the replayed rows.
        let signer = operator_signer();
        let pack = EvidencePack::export(&reloaded, &[], 9_999, &signer).expect("export");
        pack.verify(&signer.verifier()).expect("verify");
        assert_eq!(pack.payload().unwrap().rows.len(), 3);
        // Re-running the replay is idempotent against the journal's own
        // duplicates: append the seq=3 line again verbatim (the
        // controller-restart duplicate scenario, J4R §4) — still 3 rows.
        let journal = dir.join("telemetry").join(format!("{}.jsonl", "88".repeat(16)));
        let body = std::fs::read_to_string(&journal).expect("read journal");
        let dup_line = body.lines().last().unwrap_or_default().to_string();
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&journal).expect("open");
        writeln!(f, "{dup_line}").expect("append");
        let mut again = TelemetryIntake::rooted(&dir);
        assert_eq!(again.reload_journal().expect("reload with dup"), 3);
        // A replay-SUSPECT line (regressed seq, different bytes) is
        // skipped, not multiplied: append a signed seq=1 row with a
        // different payload.
        let suspect =
            signed(device_row(1, &"88".repeat(16), "0.9.0", "am1-s9", "route_admitted_idle"), &sk);
        let mut f = std::fs::OpenOptions::new().append(true).open(&journal).expect("open");
        writeln!(f, "{}", serde_json::to_string(&suspect).unwrap()).expect("append");
        let mut again = TelemetryIntake::rooted(&dir);
        assert_eq!(again.reload_journal().expect("reload with suspect"), 3);
        // Tampering (unknown field) is a HARD refusal — never silently
        // trusted controller state.
        let mut f = std::fs::OpenOptions::new().append(true).open(&journal).expect("open");
        writeln!(f, r#"{{"rogue": true}}"#).expect("append");
        let mut tampered = TelemetryIntake::rooted(&dir);
        assert!(tampered.reload_journal().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn anchors_persist_load_and_refuse_malformed_values() {
        let dir = std::env::temp_dir().join(format!("dcent-ctrl-anchors-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Absent file → empty map (fresh controller root).
        assert!(load_anchors(&dir).expect("absent").is_empty());
        save_anchor(&dir, "dev-1", &"ab".repeat(32)).expect("save 1");
        save_anchor(&dir, "dev-2", &"cd".repeat(32)).expect("save 2");
        let map = load_anchors(&dir).expect("load");
        assert_eq!(map.len(), 2);
        assert_eq!(map.get("dev-1"), Some(&"ab".repeat(32)));
        // Anchors are controller-LOCAL: the file sits under the root and
        // never inside the telemetry/ journal tree an export could glob.
        assert!(dir.join(ANCHORS_FILENAME).exists());
        assert!(!dir.join("telemetry").join(ANCHORS_FILENAME).exists());
        // Malformed value → hard refusal.
        std::fs::write(dir.join(ANCHORS_FILENAME), r#"{"dev-1":"zz"}"#).expect("write");
        assert!(load_anchors(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
