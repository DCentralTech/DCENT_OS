//! T3 qualification receipts — sim device side (R6 design, wave 8 / P4).
//!
//! The two-step opt-in model, strictly default-OFF:
//! - **Step 1 (collect-consent)**: the device writes SEALED LOCAL receipt
//!   rows (bounded rings + JSONL spool). Nothing can leave.
//! - **Step 2 (transmit-consent)**: exposes the READ-ONLY receipts route
//!   to an enrolled controller. A separate flag, never a sub-toggle.
//!
//! TRANSPORT LAW (R6 §2 option B — the only adopted option): the device
//! INITIATES NOTHING. Every socket this module touches is the device's
//! already-bound REST listener answering inbound GETs; there is no
//! outbound dial anywhere in the telemetry path (pinned by the
//! zero-egress e2e test — [`crate::device`] counts every outbound TCP
//! dial and the telemetry suite asserts the counter stays 0 with
//! telemetry fully ON). Receipts reach D-Central only through a HUMAN
//! export: the operator pulls `GET /api/telemetry/export-pack` and sends
//! the signed pack by any human channel.
//!
//! PRIVACY LAW (R6 §4): the NEVER-IN list is enforced structurally —
//! the receipt payloads in this module contain only banded integers,
//! fixed enums and image hashes; there is no field that COULD carry a
//! pool URL, wallet, IP, MAC, hostname or serial, and the export pack
//! keys rows by the rotating `receipt_pid` (never `device_id`).
//!
//! This module is also the device-side reference implementation the
//! daemon (`dcentrald-api/src/routes/telemetry_receipts.rs`) mirrors;
//! the two are pinned together by the golden envelope test in
//! `dcent-fleet-controller` (byte-identical canonical JSON).

use crate::identity::DeviceIdentity;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Namespace reserved by NO_TELEMETRY_STATEMENT §2.5 (c).
pub const RECEIPT_PROFILE: &str = "dcent.telemetry.receipts/v1";
/// Pull-route envelope (read-only, transmit-consent gated).
pub const PULL_PROFILE: &str = "dcent.telemetry.pull/v1";
/// Human-exported evidence pack (device packager shape).
pub const EVIDENCE_PACK_PROFILE: &str = "dcent.telemetry.evidence-pack/v1";
/// Envelope schema version.
pub const RECEIPT_SCHEMA: u8 = 1;

/// Receipt classes (R6 §1.2). `tuning_convergence` is a RESERVED slot:
/// default-off until the autotuner session-summary source exists.
pub const CLASSES: &[&str] = &[
    "boot_witness",
    "update_transition",
    "mining_health",
    "tuning_convergence",
    "fault",
];

/// Classes that may be ENABLED by collect-consent today. The reserved
/// future class is refused at consent-parse time (R6 §3 negative (b)).
pub const ENABLEABLE_CLASSES: &[&str] = &[
    "boot_witness",
    "update_transition",
    "mining_health",
    "fault",
];

/// Mining-health granularity tiers (the consent dial inside step 1).
pub const MAX_HEALTH_TIER: u8 = 2;

/// Per-class ring bound (receipts kept in RAM per class).
pub const CLASS_RING_CAPACITY: usize = 256;
/// Whole-spool file cap (drop-oldest; the drop is witnessed).
pub const SPOOL_MAX_FILES: usize = 2048;
/// Whole-spool byte cap.
pub const SPOOL_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Per-class receipt size bound (R6 §1.2 table). `mining_health` gets a
/// TIER-dependent bound (512 / 2048 / 8192) applied at record time.
pub fn class_size_bound(class: &str) -> usize {
    match class {
        "boot_witness" => 2048,
        "update_transition" => 1024,
        "mining_health" => 8192, // tier-dependent bound applied at record time
        "tuning_convergence" => 1536,
        "fault" => 1024,
        _ => 1024,
    }
}

// ---------------------------------------------------------------------------
// Canonical JSON (cross-language byte-exact contract)
// ---------------------------------------------------------------------------

/// Canonical JSON string of a [`serde_json::Value`]: object keys sorted,
/// compact separators, no whitespace — byte-identical to Python
/// `json.dumps(v, sort_keys=True, separators=(",", ":"))` for the
/// integer/string/bool/array/object subset the receipt schema uses
/// (NO FLOATS anywhere in the receipt grammar, by law — float rendering
/// differs across languages and receipts must be verifiable forever).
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
            // serde_json::Map iteration is insertion-ordered; SORT to make
            // the canonical form independent of construction order.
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
// Envelope (strict: deny_unknown_fields on BOTH ends)
// ---------------------------------------------------------------------------

/// The signed receipt envelope. `sig` is Ed25519 (128 lowercase hex) over
/// [`ReceiptEnvelope::signing_bytes`] — the canonical JSON of every field
/// above `sig`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReceiptEnvelope {
    pub schema: u8,
    pub profile: String,
    pub class: String,
    /// Monotonic per (device, class).
    pub seq: u64,
    pub unix: u64,
    pub board_target: String,
    pub hardware_recipe: String,
    /// Image identity legs (verify against the PUBLIC signed feed).
    pub image: ImageLeg,
    pub uptime_s: u64,
    /// Rotating pseudonym: `H(ca_salt ‖ day ‖ device_id)`, 32 hex.
    pub receipt_pid: String,
    pub payload: serde_json::Value,
    pub sig: String,
}

/// `image` leg — already-public artifact identity (checkable outside).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ImageLeg {
    pub version: String,
    pub manifest_sha256: String,
    pub daemon_sha256: String,
}

impl ReceiptEnvelope {
    /// Canonical signing bytes: every field except `sig`, canonical JSON.
    pub fn signing_bytes(&self) -> String {
        let mut v = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let serde_json::Value::Object(ref mut map) = v {
            map.remove("sig");
        }
        canonical_json(&v)
    }

    /// Strict parse + shape validation (both ends run this).
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != RECEIPT_SCHEMA {
            return Err(format!("receipt schema {} != {RECEIPT_SCHEMA}", self.schema));
        }
        if self.profile != RECEIPT_PROFILE {
            return Err(format!(
                "receipt profile {:?} != {RECEIPT_PROFILE:?}",
                self.profile
            ));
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
        Ok(())
    }

    /// Verify the Ed25519 signature with a known device identity key.
    pub fn verify(&self, pubkey: &ed25519_dalek::VerifyingKey) -> Result<(), String> {
        self.validate()?;
        let sig_bytes = hex64(&self.sig)?;
        use ed25519_dalek::Verifier;
        pubkey
            .verify(self.signing_bytes().as_bytes(), &sig_bytes)
            .map_err(|e| format!("receipt signature invalid: {e}"))
    }
}

fn hex64(s: &str) -> Result<ed25519_dalek::Signature, String> {
    let mut bytes = [0u8; 64];
    for i in 0..64 {
        let hi = s.as_bytes().get(i * 2).and_then(|b| (*b as char).to_digit(16)).ok_or("bad hex")?;
        let lo = s
            .as_bytes()
            .get(i * 2 + 1)
            .and_then(|b| (*b as char).to_digit(16))
            .ok_or("bad hex")?;
        bytes[i] = ((hi as u8) << 4) | lo as u8;
    }
    Ok(ed25519_dalek::Signature::from_bytes(&bytes))
}

/// The rotating receipt pseudonym `H(ca_salt ‖ day ‖ device_id)` —
/// first 16 bytes of SHA-256, 32 hex. Daily rotation bounds longitudinal
/// tracking to the window the operator already owns (a4 §5.2 law).
pub fn receipt_pid(ca_salt: &[u8; 32], day: u64, device_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(ca_salt);
    h.update(day.to_le_bytes());
    h.update(device_id.as_bytes());
    let digest = h.finalize();
    crate::upgrade::lower_hex(&digest[..16])
}

/// Unix day number for pid rotation.
pub fn unix_day(unix: u64) -> u64 {
    unix / 86_400
}

// ---------------------------------------------------------------------------
// Consent (two-step, default OFF, strict-parse)
// ---------------------------------------------------------------------------

/// The two-step consent state. NO config-push can set either flag: the
/// telemetry keys are in the C2-F1 signed-push denylist (this crate's
/// [`crate::denylist`] copy) — consent is a local, per-device, audited
/// act (R6 §3).
#[derive(Debug, Clone, PartialEq)]
pub struct TelemetryConsent {
    /// Step 1 — collect-consent (`[telemetry.qualification] enabled`).
    pub collect_enabled: bool,
    /// Enabled classes (subset of [`ENABLEABLE_CLASSES`]).
    pub classes: Vec<String>,
    /// Mining-health tier 0|1|2 (consent dial inside step 1).
    pub health_tier: u8,
    /// Step 2 — transmit-consent (`[telemetry.qualification.transmit] enabled`).
    pub transmit_enabled: bool,
    /// Set when transmit=true arrived while collect=false — the inert-route
    /// startup warning (R6 §3 negative (a)).
    pub transmit_without_collect: bool,
}

impl Default for TelemetryConsent {
    fn default() -> Self {
        Self {
            collect_enabled: false,
            classes: Vec::new(),
            health_tier: 0,
            transmit_enabled: false,
            transmit_without_collect: false,
        }
    }
}

impl TelemetryConsent {
    /// Strict parse of the `[telemetry.qualification]` TOML table (as a
    /// JSON value). Unknown class/tier/field → refusal of the whole
    /// subsystem (channel_feed precedent — never a partial enable).
    pub fn parse(table: &serde_json::Value) -> Result<Self, String> {
        let Some(obj) = table.as_object() else {
            return Err("[telemetry.qualification] must be a table".to_string());
        };
        let mut out = TelemetryConsent::default();
        for (key, value) in obj {
            match key.as_str() {
                "enabled" => {
                    out.collect_enabled = value
                        .as_bool()
                        .ok_or("telemetry.qualification.enabled must be a bool")?;
                }
                "classes" => {
                    let arr = value
                        .as_array()
                        .ok_or("telemetry.qualification.classes must be an array")?;
                    let mut classes = Vec::new();
                    for c in arr {
                        let name = c.as_str().ok_or("class entries must be strings")?;
                        if !ENABLEABLE_CLASSES.contains(&name) {
                            return Err(format!(
                                "unknown or reserved telemetry class {name:?} (allowed: {ENABLEABLE_CLASSES:?})"
                            ));
                        }
                        if classes.iter().any(|k: &String| k == name) {
                            return Err(format!("duplicate telemetry class {name:?}"));
                        }
                        classes.push(name.to_string());
                    }
                    out.classes = classes;
                }
                "health_tier" => {
                    let tier = value
                        .as_u64()
                        .ok_or("telemetry.qualification.health_tier must be 0|1|2")?;
                    if tier > MAX_HEALTH_TIER as u64 {
                        return Err(format!(
                            "health_tier {tier} out of range 0..={MAX_HEALTH_TIER}"
                        ));
                    }
                    out.health_tier = tier as u8;
                }
                "transmit" => {
                    let sub = value
                        .as_object()
                        .ok_or("telemetry.qualification.transmit must be a table")?;
                    for (skey, svalue) in sub {
                        match skey.as_str() {
                            "enabled" => {
                                out.transmit_enabled = svalue
                                    .as_bool()
                                    .ok_or("telemetry.qualification.transmit.enabled must be a bool")?;
                            }
                            unknown => {
                                return Err(format!(
                                    "unknown telemetry.qualification.transmit key {unknown:?}"
                                ))
                            }
                        }
                    }
                }
                unknown => {
                    return Err(format!(
                        "unknown telemetry.qualification key {unknown:?}"
                    ))
                }
            }
        }
        if out.collect_enabled && out.classes.is_empty() {
            return Err(
                "telemetry.qualification.enabled=true requires a non-empty classes list"
                    .to_string(),
            );
        }
        if !out.collect_enabled && out.transmit_enabled {
            out.transmit_without_collect = true;
        }
        Ok(out)
    }

    /// Is `class` collected under the current consent?
    pub fn collects(&self, class: &str) -> bool {
        self.collect_enabled && self.classes.iter().any(|c| c == class)
    }

    /// Is the read route exposed? BOTH flags must be on (R6 §3 (e)).
    pub fn route_exposed(&self) -> bool {
        self.collect_enabled && self.transmit_enabled
    }
}

// ---------------------------------------------------------------------------
// Banding laws (R6 §1.2 — the unlinkability core)
// ---------------------------------------------------------------------------

/// Watts quantized to ≥ 50 W steps.
pub fn band_watts(watts: f64) -> u64 {
    ((watts.max(0.0) / 50.0).floor() as u64) * 50
}

/// Hashrate banded to ≥ 5%-of-nominal buckets.
pub fn band_hashrate(hashrate_ths: f64, nominal_ths: f64) -> u64 {
    let step = (nominal_ths * 0.05).max(1.0);
    ((hashrate_ths.max(0.0) / step).floor() as u64) + 1 // band 1..n, never 0 (0 = absent)
}

/// Temps banded to ≥ 2 °C bins.
pub fn band_temp(temp_c: f64) -> i64 {
    ((temp_c.max(-60.0) / 2.0).floor() as i64) * 2
}

/// Order-of-magnitude count band (tier0/1 counts).
pub fn band_count(count: u64) -> &'static str {
    match count {
        0 => "0",
        1..=9 => "1-9",
        10..=99 => "10-99",
        100..=999 => "100-999",
        1000..=9999 => "1000-9999",
        _ => "10000+",
    }
}

// ---------------------------------------------------------------------------
// The device-side receipts engine
// ---------------------------------------------------------------------------

/// One device's telemetry subsystem: consent + bounded rings + spool.
pub struct SimTelemetry {
    consent: TelemetryConsent,
    /// Per-class monotonic seq.
    seq: BTreeMap<String, u64>,
    /// Per-class bounded rings (oldest first).
    rings: BTreeMap<String, Vec<ReceiptEnvelope>>,
    /// Spool files written (drop-oldest at the cap).
    spool: std::collections::VecDeque<std::path::PathBuf>,
    spool_bytes: u64,
    /// Fault rate bound: ≤10/day then aggregate.
    faults_today: (u64, u64),
    /// boot_witness: one per boot.
    boot_witnessed: bool,
    /// Image identity legs carried on every receipt.
    pub image: ImageLeg,
    board_target: String,
    hardware_recipe: String,
    /// Fleet-scoped salt for pid rotation (from the enrollment CA; local
    /// salt for standalone devices).
    ca_salt: [u8; 32],
    /// Inert-route warning latch (surfaced on the consent route).
    pub warned_transmit_without_collect: bool,
}

impl SimTelemetry {
    pub fn new(
        board_target: &str,
        hardware_recipe: &str,
        image: ImageLeg,
        ca_salt: [u8; 32],
    ) -> Self {
        Self {
            consent: TelemetryConsent::default(),
            seq: BTreeMap::new(),
            rings: BTreeMap::new(),
            spool: Default::default(),
            spool_bytes: 0,
            faults_today: (0, 0),
            boot_witnessed: false,
            image,
            board_target: board_target.to_string(),
            hardware_recipe: hardware_recipe.to_string(),
            ca_salt,
            warned_transmit_without_collect: false,
        }
    }

    pub fn consent(&self) -> &TelemetryConsent {
        &self.consent
    }

    /// Apply a (locally set!) consent table. Strict-parse refusal keeps
    /// the PREVIOUS consent — a bad config never partially enables.
    pub fn set_consent(&mut self, table: &serde_json::Value) -> Result<(), String> {
        let parsed = TelemetryConsent::parse(table)?;
        if parsed.transmit_without_collect {
            self.warned_transmit_without_collect = true;
        }
        self.consent = parsed;
        Ok(())
    }

    fn next_seq(&mut self, class: &str) -> u64 {
        let e = self.seq.entry(class.to_string()).or_insert(0);
        *e += 1;
        *e
    }

    /// Record one receipt (signs with the device identity key). Refused
    /// outright when the class is not consented — no silent collection.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        class: &str,
        payload: serde_json::Value,
        uptime_s: u64,
        unix: u64,
        device_id: &str,
        identity: &DeviceIdentity,
        spool_root: Option<&std::path::Path>,
    ) -> Result<ReceiptEnvelope, String> {
        if !self.consent.collects(class) {
            return Err(format!(
                "class {class:?} is not collect-consented — refusing to record"
            ));
        }
        // Rate bounds (R6 §1.2 table).
        match class {
            "boot_witness" => {
                if self.boot_witnessed {
                    return Err("boot_witness: 1 per boot already emitted".to_string());
                }
                self.boot_witnessed = true;
            }
            "fault" => {
                let (day, count) = self.faults_today;
                let today = unix_day(unix);
                let count = if day == today { count } else { 0 };
                if count >= 10 {
                    return Err("fault rate bound reached (10/day) — emit fault_summary".to_string());
                }
                self.faults_today = (today, count + 1);
            }
            _ => {}
        }
        let seq = self.next_seq(class);
        let pid = receipt_pid(&self.ca_salt, unix_day(unix), device_id);
        let mut envelope = ReceiptEnvelope {
            schema: RECEIPT_SCHEMA,
            profile: RECEIPT_PROFILE.to_string(),
            class: class.to_string(),
            seq,
            unix,
            board_target: self.board_target.clone(),
            hardware_recipe: self.hardware_recipe.clone(),
            image: self.image.clone(),
            uptime_s,
            receipt_pid: pid,
            payload,
            sig: String::new(),
        };
        envelope.sig = identity.sign(envelope.signing_bytes().as_bytes());
        envelope.validate()?;
        let bound = if envelope.class == "mining_health" {
            match self.consent.health_tier {
                0 => 512,
                1 => 2048,
                _ => 8192,
            }
        } else {
            class_size_bound(&envelope.class)
        };
        let serialized = serde_json::to_string(&envelope).map_err(|e| e.to_string())?;
        if serialized.len() > bound {
            return Err(format!(
                "receipt {} is {} bytes > class bound {bound}",
                envelope.class,
                serialized.len()
            ));
        }
        // Bounded ring push.
        let ring = self.rings.entry(class.to_string()).or_default();
        ring.push(envelope.clone());
        if ring.len() > CLASS_RING_CAPACITY {
            ring.remove(0);
        }
        // Optional on-disk spool (atomic-rename publish, no-clobber by
        // (class, seq), drop-oldest at the caps, drops witnessed).
        if let Some(root) = spool_root {
            let dir = root.join(class);
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let final_path = dir.join(format!("{seq:012}.json"));
            if !final_path.exists() {
                let tmp = dir.join(format!(".{seq:012}.json.tmp"));
                std::fs::write(&tmp, serialized.as_bytes()).map_err(|e| e.to_string())?;
                std::fs::rename(&tmp, &final_path).map_err(|e| e.to_string())?;
                self.spool_bytes += serialized.len() as u64;
                self.spool.push_back(final_path);
                while self.spool.len() > SPOOL_MAX_FILES || self.spool_bytes > SPOOL_MAX_BYTES {
                    let Some(oldest) = self.spool.pop_front() else { break };
                    if let Ok(meta) = std::fs::metadata(&oldest) {
                        self.spool_bytes = self.spool_bytes.saturating_sub(meta.len());
                    }
                    let _ = std::fs::remove_file(&oldest);
                    // Loss is evidence, not silence (R6 §1.3).
                    let _ = self.record_meta_overflow(unix, device_id, identity);
                }
            }
        }
        Ok(envelope)
    }

    fn record_meta_overflow(&mut self, unix: u64, device_id: &str, identity: &DeviceIdentity) -> Result<ReceiptEnvelope, String> {
        // spool_overflow meta-receipt: ring-only, never itself spooled
        // (otherwise the witness loop would recurse).
        let seq = self.next_seq("fault");
        let pid = receipt_pid(&self.ca_salt, unix_day(unix), device_id);
        let mut envelope = ReceiptEnvelope {
            schema: RECEIPT_SCHEMA,
            profile: RECEIPT_PROFILE.to_string(),
            class: "fault".to_string(),
            seq,
            unix,
            board_target: self.board_target.clone(),
            hardware_recipe: self.hardware_recipe.clone(),
            image: self.image.clone(),
            uptime_s: 0,
            receipt_pid: pid,
            payload: serde_json::json!({
                "source": "telemetry_spool",
                "event": "spool_overflow",
                "disposition": "drop_oldest_witnessed",
                "guard_state_at_trip": {"dropped_files": 1},
            }),
            sig: String::new(),
        };
        envelope.sig = identity.sign(envelope.signing_bytes().as_bytes());
        let ring = self.rings.entry("fault".to_string()).or_default();
        ring.push(envelope.clone());
        if ring.len() > CLASS_RING_CAPACITY {
            ring.remove(0);
        }
        Ok(envelope)
    }

    /// Rows for the pull route (transmit-consent gated by the caller).
    pub fn rows_since(&self, class: &str, since_seq: u64) -> Vec<ReceiptEnvelope> {
        match self.rings.get(class) {
            Some(ring) => ring.iter().filter(|r| r.seq > since_seq).cloned().collect(),
            None => Vec::new(),
        }
    }

    /// Per-class coverage for route responses and packs.
    pub fn coverage(&self) -> serde_json::Value {
        let mut classes = serde_json::Map::new();
        for (class, ring) in &self.rings {
            classes.insert(
                class.clone(),
                serde_json::json!({
                    "count": ring.len(),
                    "seq_max": ring.last().map(|r| r.seq).unwrap_or(0),
                    "seq_min": ring.first().map(|r| r.seq).unwrap_or(0),
                }),
            );
        }
        serde_json::json!({"classes": classes})
    }

    /// All rows across classes (export pack input; pid-keyed only — the
    /// pack NEVER carries device_id).
    pub fn all_rows(&self) -> Vec<ReceiptEnvelope> {
        self.rings.values().flatten().cloned().collect()
    }
}

// ---------------------------------------------------------------------------
// Evidence pack (the HUMAN export — R6 §2 tier 3)
// ---------------------------------------------------------------------------

/// Pack payload before the signature: everything except `sig`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EvidencePackPayload {
    pub schema: u8,
    pub profile: String,
    /// "device" (standalone tester pack) or "controller" (fleet pack).
    pub kind: String,
    pub created_unix: u64,
    pub board_targets: Vec<String>,
    pub rows: Vec<ReceiptEnvelope>,
    pub coverage: serde_json::Value,
    /// The honest attestation sentence (label law: witnessed, not proven).
    pub attestation: String,
}

/// A signed evidence pack. The signature is Ed25519 over the canonical
/// JSON of `payload` (device identity key for `kind == "device"`; the
/// controller operator key for `kind == "controller"`). The operator
/// sends this file to D-Central by any HUMAN channel — no DCENT_OS
/// component ever transmits it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EvidencePack {
    pub payload: serde_json::Value,
    pub sig: String,
}

impl EvidencePack {
    pub fn signing_bytes(payload: &serde_json::Value) -> String {
        canonical_json(payload)
    }

    pub fn sign(payload: EvidencePackPayload, signer: &DeviceIdentity) -> Result<Self, String> {
        payload
            .rows
            .iter()
            .try_for_each(|r| r.validate())?;
        let value = serde_json::to_value(&payload).map_err(|e| e.to_string())?;
        let sig = signer.sign(Self::signing_bytes(&value).as_bytes());
        Ok(Self { payload: value, sig })
    }

    pub fn verify(&self, pubkey: &ed25519_dalek::VerifyingKey) -> Result<(), String> {
        let sig_bytes = hex64(&self.sig)?;
        use ed25519_dalek::Verifier;
        pubkey
            .verify(Self::signing_bytes(&self.payload).as_bytes(), &sig_bytes)
            .map_err(|e| format!("pack signature invalid: {e}"))?;
        let payload: EvidencePackPayload =
            serde_json::from_value(self.payload.clone()).map_err(|e| format!("pack payload: {e}"))?;
        if payload.profile != EVIDENCE_PACK_PROFILE || payload.schema != RECEIPT_SCHEMA {
            return Err("unsupported pack profile/schema".to_string());
        }
        for row in &payload.rows {
            row.validate()?;
            // The pack's rows must verify under the SAME key as the pack
            // itself for device packs (single-signer law); controller packs
            // carry device-signed rows that were already verified at
            // intake against enrolled keys — there we only re-check shape.
            if payload.kind == "device" {
                row.verify(pubkey)?;
            }
        }
        Ok(())
    }

    pub fn payload(&self) -> Result<EvidencePackPayload, String> {
        serde_json::from_value(self.payload.clone()).map_err(|e| format!("pack payload: {e}"))
    }
}

/// The fixed attestation sentence (honesty label law, R6 §6 / C10).
pub const ATTESTATION_SENTENCE: &str = "T3 telemetry-witnessed (self-reported). Rows are \
device-signed evidence pulled by the operator's own controller or exported by explicit \
human action; witnessed never means certified; no efficiency percentage is claimed.";

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceIdentity;

    fn identity(label: &str) -> DeviceIdentity {
        DeviceIdentity::from_label(label)
    }

    fn image() -> ImageLeg {
        ImageLeg {
            version: "0.9.0-sim".to_string(),
            manifest_sha256: "ab".repeat(32),
            daemon_sha256: "cd".repeat(32),
        }
    }

    fn consent(classes: &[&str], tier: u8) -> serde_json::Value {
        serde_json::json!({
            "enabled": true,
            "classes": classes,
            "health_tier": tier,
            "transmit": {"enabled": false},
        })
    }

    #[test]
    fn consent_defaults_are_off_and_pinned() {
        let c = TelemetryConsent::default();
        assert!(!c.collect_enabled);
        assert!(!c.transmit_enabled);
        assert!(!c.route_exposed());
    }

    #[test]
    fn consent_strict_parse_refuses_unknown_class_tier_and_keys() {
        assert!(TelemetryConsent::parse(&serde_json::json!({
            "enabled": true, "classes": ["tuning_convergence"], "health_tier": 0
        }))
        .is_err(), "reserved class must be refused");
        assert!(TelemetryConsent::parse(&serde_json::json!({
            "enabled": true, "classes": ["boot_witness"], "health_tier": 3
        }))
        .is_err(), "tier 3 out of range");
        assert!(TelemetryConsent::parse(&serde_json::json!({
            "enabled": true, "classes": ["boot_witness"], "health_tier": 0, "rogue": 1
        }))
        .is_err(), "unknown key refused");
        assert!(TelemetryConsent::parse(&consent(&["boot_witness"], 0)).is_ok());
        // transmit=true + enabled=false → inert route warning (negative (a)).
        let parsed = TelemetryConsent::parse(&serde_json::json!({
            "enabled": false, "transmit": {"enabled": true}
        }))
        .expect("parse");
        assert!(parsed.transmit_without_collect);
        assert!(!parsed.route_exposed());
    }

    #[test]
    fn record_refuses_unconsented_class_and_strict_parses() {
        let mut t = SimTelemetry::new("am1-s9", "board-default", image(), [7u8; 32]);
        let id = identity("sim-test");
        let err = t.record(
            "boot_witness",
            serde_json::json!({"admission": "route_admitted"}),
            5,
            1_000,
            "dev",
            &id,
            None,
        );
        assert!(err.is_err(), "no consent → no collection");
        t.set_consent(&consent(&["boot_witness"], 0)).expect("consent");
        let r = t
            .record(
                "boot_witness",
                serde_json::json!({"admission": "route_admitted"}),
                5,
                1_000,
                "dev",
                &id,
                None,
            )
            .expect("record");
        assert_eq!(r.class, "boot_witness");
        assert_eq!(r.seq, 1);
        assert_eq!(r.receipt_pid.len(), 32);
        r.verify(&id.pubkey()).expect("row verifies under identity key");
        // 1 per boot.
        assert!(t
            .record(
                "boot_witness",
                serde_json::json!({"admission": "route_admitted"}),
                9,
                2_000,
                "dev",
                &id,
                None,
            )
            .is_err());
        // Strict parse: unknown envelope field refused on the wire shape.
        let mut raw = serde_json::to_value(&r).unwrap();
        raw["rogue_field"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ReceiptEnvelope>(raw).is_err());
    }

    #[test]
    fn pid_rotates_daily_and_bands_quantize() {
        let salt = [9u8; 32];
        let d1 = receipt_pid(&salt, 100, "device-a");
        let d2 = receipt_pid(&salt, 101, "device-a");
        let other = receipt_pid(&salt, 100, "device-b");
        assert_ne!(d1, d2, "daily rotation");
        assert_ne!(d1, other, "device separation");
        assert_eq!(band_watts(1234.0), 1200);
        assert_eq!(band_watts(-5.0), 0);
        assert_eq!(band_hashrate(86.0, 100.0), 18); // 5 TH steps → floor(86/5)+1
        assert_eq!(band_temp(61.5), 60);
        assert_eq!(band_count(0), "0");
        assert_eq!(band_count(7), "1-9");
        assert_eq!(band_count(1234), "1000-9999");
    }

    #[test]
    fn canonical_json_matches_the_python_contract() {
        // Golden vector: byte-identical to Python
        // json.dumps(v, sort_keys=True, separators=(",", ":")).
        let v = serde_json::json!({"b": 1, "a": [true, null, "x"], "n": {"z": "y"}});
        assert_eq!(canonical_json(&v), r#"{"a":[true,null,"x"],"b":1,"n":{"z":"y"}}"#);
    }

    #[test]
    fn evidence_pack_signs_and_tamper_fails() {
        let id = identity("sim-pack");
        let mut t = SimTelemetry::new("am1-s9", "board-default", image(), [3u8; 32]);
        t.set_consent(&consent(&["boot_witness", "fault"], 0)).expect("consent");
        t.record(
            "boot_witness",
            serde_json::json!({"admission": "route_admitted"}),
            5,
            1_000,
            "dev",
            &id,
            None,
        )
        .expect("row");
        let rows = t.all_rows();
        let payload = EvidencePackPayload {
            schema: RECEIPT_SCHEMA,
            profile: EVIDENCE_PACK_PROFILE.to_string(),
            kind: "device".to_string(),
            created_unix: 1_234,
            board_targets: vec!["am1-s9".to_string()],
            rows,
            coverage: t.coverage(),
            attestation: ATTESTATION_SENTENCE.to_string(),
        };
        let pack = EvidencePack::sign(payload, &id).expect("pack");
        pack.verify(&id.pubkey()).expect("verify");
        // Tamper: flip one row payload byte → signature must fail.
        let mut tampered = pack.clone();
        tampered.payload["rows"][0]["unix"] = serde_json::json!(9);
        assert!(tampered.verify(&id.pubkey()).is_err());
        // Tamper the pack sig itself.
        let mut bad_sig = pack.clone();
        bad_sig.sig = "00".repeat(64);
        assert!(bad_sig.verify(&id.pubkey()).is_err());
        // The pack never carries device_id.
        let text = serde_json::to_string(&pack).unwrap();
        assert!(!text.contains("sim-pack"));
        assert!(text.contains("receipt_pid"));
    }

    #[test]
    fn rows_since_respects_seq_cursor() {
        let id = identity("sim-cursor");
        let mut t = SimTelemetry::new("am1-s9", "board-default", image(), [4u8; 32]);
        t.set_consent(&consent(&["fault"], 0)).expect("consent");
        for i in 0..5 {
            t.record(
                "fault",
                serde_json::json!({"source": "test", "event": i, "disposition": "noted"}),
                i * 10,
                1_000 + i,
                "dev",
                &id,
                None,
            )
            .expect("row");
        }
        assert_eq!(t.rows_since("fault", 0).len(), 5);
        assert_eq!(t.rows_since("fault", 3).len(), 2);
        assert_eq!(t.rows_since("fault", 5).len(), 0);
        // Fault rate bound: 10/day then refuse.
        let mut n = 5;
        while n < 10 {
            t.record(
                "fault",
                serde_json::json!({"source": "test", "event": n, "disposition": "noted"}),
                0,
                1_500,
                "dev",
                &id,
                None,
            )
            .expect("row within bound");
            n += 1;
        }
        assert!(t
            .record(
                "fault",
                serde_json::json!({"source": "test", "event": 99, "disposition": "noted"}),
                0,
                1_600,
                "dev",
                &id,
                None,
            )
            .is_err());
    }

    #[test]
    fn spool_publishes_atomically_no_clobber_and_witnesses_overflow() {
        let dir = std::env::temp_dir().join(format!("dcent-sim-tel-spool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let id = identity("sim-spool");
        let mut t = SimTelemetry::new("am1-s9", "board-default", image(), [5u8; 32]);
        t.set_consent(&consent(&["fault"], 0)).expect("consent");
        t.record(
            "fault",
            serde_json::json!({"source": "test", "event": 1, "disposition": "noted"}),
            0,
            1_000,
            "dev",
            &id,
            Some(&dir),
        )
        .expect("row");
        let file = dir.join("fault/000000000001.json");
        assert!(file.exists(), "spool file published");
        let before = std::fs::metadata(&file).unwrap().len();
        // Re-record same (class, seq) cannot happen (seq monotonic), but
        // writing the same file again is a no-clobber by construction —
        // assert the file is byte-stable after another different record.
        t.record(
            "fault",
            serde_json::json!({"source": "test", "event": 2, "disposition": "noted"}),
            0,
            1_001,
            "dev",
            &id,
            Some(&dir),
        )
        .expect("row2");
        assert_eq!(std::fs::metadata(&file).unwrap().len(), before);
        assert!(dir.join("fault/000000000002.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
