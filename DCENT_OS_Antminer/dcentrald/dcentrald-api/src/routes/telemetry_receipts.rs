//! T3 qualification receipts — daemon device side (R6 design, wave 8 / P4).
//!
//! THE TRANSPORT LAW (controller-PULL, R6 §2 option B): with telemetry
//! fully ON this daemon still makes ZERO unsolicited outbound
//! connections. The routes below are READ-ONLY inbound GETs; the
//! emission path writes LOCAL files only; there is no socket anywhere
//! in this module (no reqwest, no TcpStream — grep-verifiable). Receipts
//! reach D-Central only when the operator pulls
//! `GET /api/telemetry/export-pack` and sends the signed pack by an
//! explicit human act (statement §1 (c) / §2.5).
//!
//! TWO-STEP OPT-IN (C2-F3, NO_TELEMETRY_STATEMENT §2.5 (a)):
//! - Step 1, collect-consent: `[telemetry.qualification] enabled = true`
//!   (+ `classes`, `health_tier`) — writes sealed local receipts only.
//! - Step 2, transmit-consent: `[telemetry.qualification.transmit]
//!   enabled = true` — exposes the read-only receipts route to an
//!   enrolled controller. A separate flag, never a sub-toggle.
//! Both default OFF; both are in the fleet signed-push denylist (the
//! sim/controller copies — consent is a local, audited act).
//!
//! Consent is read from the LIVE config table (`config_cache.snapshot()`,
//! post-write-fresh), so the existing `/api/config` POST + dashboard
//! config surface IS the opt-in flow this wave. A malformed
//! `[telemetry.qualification]` table strict-parse-REFUSES the whole
//! subsystem (unknown class/tier/field → inert + surfaced error, never a
//! partial enable — channel_feed precedent).
//!
//! PRIVACY LAW (R6 §4): the envelope and payload schemas carry ONLY
//! banded integers, fixed enums and public image hashes. There is no
//! field that could carry a pool URL, wallet, worker name, IP, hostname,
//! MAC, serial or per-chip identifier, and the strict
//! `deny_unknown_fields` parse refuses any field that tries to ride
//! along. Rows key on the rotating `receipt_pid` — a durable device
//! identifier never leaves the device through this module.

use std::sync::{Arc, LazyLock, Mutex};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::AppState;

/// Namespace reserved by NO_TELEMETRY_STATEMENT §2.5 (c).
pub const RECEIPT_PROFILE: &str = "dcent.telemetry.receipts/v1";
pub const PULL_PROFILE: &str = "dcent.telemetry.pull/v1";
pub const EVIDENCE_PACK_PROFILE: &str = "dcent.telemetry.evidence-pack/v1";
pub const CONSENT_PROFILE: &str = "dcent.telemetry.consent/v1";
pub const RECEIPT_SCHEMA: u8 = 1;

/// Default on-device spool root (R6 §1.3).
pub const DEFAULT_SPOOL_ROOT: &str = "/data/dcent/telemetry-receipts";

/// Enableable classes (tuning_convergence reserved until its source
/// exists — R6 §1.2/§8).
pub const ENABLEABLE_CLASSES: &[&str] = &[
    "boot_witness",
    "update_transition",
    "mining_health",
    "fault",
];
pub const CLASSES: &[&str] = &[
    "boot_witness",
    "update_transition",
    "mining_health",
    "tuning_convergence",
    "fault",
];
pub const MAX_HEALTH_TIER: u8 = 2;

/// Per-class ring bound + spool caps (R6 §1.3: 8 MiB / 2048 files).
pub const CLASS_RING_CAPACITY: usize = 256;
pub const SPOOL_MAX_FILES: usize = 2048;
pub const SPOOL_MAX_BYTES: u64 = 8 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Canonical JSON — byte-exact with the sim/controller/Python tools
// ---------------------------------------------------------------------------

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
// Envelope (strict mirror — pinned to the sim crate by a host test)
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
    pub fn signing_bytes(&self) -> String {
        let mut v = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let serde_json::Value::Object(ref mut map) = v {
            map.remove("sig");
        }
        canonical_json(&v)
    }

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
        if self.receipt_pid.len() != 32
            || !self.receipt_pid.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err("receipt_pid must be 32 hex chars".to_string());
        }
        if self.payload.as_object().is_none() {
            return Err("payload must be an object".to_string());
        }
        Ok(())
    }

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
        let hi = s
            .as_bytes()
            .get(i * 2)
            .and_then(|b| (*b as char).to_digit(16))
            .ok_or("bad hex")?;
        let lo = s
            .as_bytes()
            .get(i * 2 + 1)
            .and_then(|b| (*b as char).to_digit(16))
            .ok_or("bad hex")?;
        *slot = ((hi as u8) << 4) | lo as u8;
    }
    Ok(())
}

/// The rotating pseudonym `H(salt ‖ day ‖ device_id)` (a4 §5.2): the
/// salt is fleet-scoped from the enrollment CA when the device is
/// enrolled; standalone devices use a locally generated salt that never
/// leaves the spool root.
pub fn receipt_pid(salt: &[u8; 32], day: u64, device_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(day.to_le_bytes());
    h.update(device_id.as_bytes());
    let digest = h.finalize();
    lower_hex(&digest[..16])
}

pub fn unix_day(unix: u64) -> u64 {
    unix / 86_400
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// ---------------------------------------------------------------------------
// Banding laws (R6 §1.2 — the unlinkability core)
// ---------------------------------------------------------------------------

pub fn band_watts(watts: f64) -> u64 {
    ((watts.max(0.0) / 50.0).floor() as u64) * 50
}

pub fn band_hashrate(hashrate_ths: f64, nominal_ths: f64) -> u64 {
    let step = (nominal_ths * 0.05).max(1.0);
    ((hashrate_ths.max(0.0) / step).floor() as u64) + 1
}

pub fn band_temp(temp_c: f64) -> i64 {
    ((temp_c.max(-60.0) / 2.0).floor() as i64) * 2
}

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
// Consent (two-step, default OFF, strict parse)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct TelemetryConsent {
    pub collect_enabled: bool,
    pub classes: Vec<String>,
    pub health_tier: u8,
    pub transmit_enabled: bool,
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
    /// Strict parse of the `[telemetry.qualification]` table (JSON view of
    /// the TOML). ANY unknown key/class/tier refuses the WHOLE subsystem.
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
                        return Err(format!("health_tier {tier} out of range 0..={MAX_HEALTH_TIER}"));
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
                                out.transmit_enabled = svalue.as_bool().ok_or(
                                    "telemetry.qualification.transmit.enabled must be a bool",
                                )?;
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
                    return Err(format!("unknown telemetry.qualification key {unknown:?}"))
                }
            }
        }
        if out.collect_enabled && out.classes.is_empty() {
            return Err(
                "telemetry.qualification.enabled=true requires a non-empty classes list".to_string(),
            );
        }
        if !out.collect_enabled && out.transmit_enabled {
            out.transmit_without_collect = true;
        }
        Ok(out)
    }

    pub fn collects(&self, class: &str) -> bool {
        self.collect_enabled && self.classes.iter().any(|c| c == class)
    }

    pub fn route_exposed(&self) -> bool {
        self.collect_enabled && self.transmit_enabled
    }
}

// ---------------------------------------------------------------------------
// The engine (process-global, chain_history::HISTORY precedent)
// ---------------------------------------------------------------------------

struct Engine {
    consent: TelemetryConsent,
    consent_error: Option<String>,
    seq: std::collections::BTreeMap<String, u64>,
    rings: std::collections::BTreeMap<String, Vec<ReceiptEnvelope>>,
    spool: std::collections::VecDeque<std::path::PathBuf>,
    spool_bytes: u64,
    faults_today: (u64, u64),
    boot_witnessed: bool,
    /// Device receipt signing key — LAZILY materialized (release-hygiene
    /// 2026-10-14, S19-JOURNEY-OUTCOME §4.4/1): `53cc9e035` created it
    /// EAGERLY via a blocking `getrandom` at first `ENGINE` touch, which
    /// stalled the single 1-CPU tokio worker inside watchdog Bringup until
    /// the kernel CRNG initialized (~266 s on the S19 twin) and failed the
    /// run terminally. `None` until the first CONSENTED receipt sign (or a
    /// pubkey route materialization); the whole startup path —
    /// `spawn_sampler`'s immediate first tick included — performs no
    /// CSPRNG acquisition.
    key: Option<SigningKey>,
    salt: [u8; 32],
    image: ImageLeg,
    board_target: String,
    hardware_recipe: String,
    booted_unix: u64,
    last_health_unix: u64,
    warned_transmit_without_collect: bool,
    // ---  / W9-D G4: measured tier-0 window accumulators. ---
    /// Accumulated seconds with live hashrate > 0 inside the current
    /// mining_health window (sampled per tick; only while collect-consent
    /// for the class is on — no measurement without consent).
    window_mining_s: u64,
    /// Banded peak chain temp inside the current window (band only; the
    /// raw value never persists beyond the tick that read it).
    window_temp_peak_band_c: Option<i64>,
    /// Rising crossings of the operator's `[thermal].hot_temp_c` observed
    /// inside the current window (the throttle-driving condition).
    window_throttle_events: u64,
    /// Previous tick's max real chain temp (crossing detection; RAM only).
    window_prev_temp_c: Option<f64>,
    /// True when the previous tick had mining_health collect-consent —
    /// consent transitions restart the window so the first row covers
    /// only consented time.
    health_consent_prev: bool,
    // ---  / W9-D G3: thermal fault observation lifecycle. ---
    /// The currently open thermal fault level (None = no open fault).
    thermal_fault_open: Option<ThermalFaultLevel>,
}

impl Engine {
    fn record(
        &mut self,
        class: &str,
        payload: serde_json::Value,
        uptime_s: u64,
        unix: u64,
        spool_root: &std::path::Path,
    ) -> Result<ReceiptEnvelope, String> {
        if !self.consent.collects(class) {
            return Err(format!(
                "class {class:?} is not collect-consented — refusing to record"
            ));
        }
        // release-hygiene 2026-10-14 (§4.4/1): materialize the receipt key
        // ONLY now — past the consent gate, on the first actual sign need.
        // Consent is default-OFF, so an ordinary boot never reaches this;
        // with consent ON during an entropy drought the refusal below keeps
        // the async worker out of a blocking getrandom (deferred + retried).
        // This sits BEFORE the once-per-boot/rate guards so a deferred
        // boot_witness is not burned by an unmaterialized attempt.
        if self.key.is_none() {
            self.key = Some(materialize_receipt_key(spool_root)?);
        }
        // Stable local device anchor for pid derivation: the receipt KEY's
        // fingerprint (never exported; the pid is what leaves).
        let device_id =
            lower_hex(&Sha256::digest(VerifyingKey::from(self.key.as_ref().expect(
                "receipt key materialized immediately above",
            )).as_bytes()));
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
                    return Err("fault rate bound reached (10/day)".to_string());
                }
                self.faults_today = (today, count + 1);
            }
            _ => {}
        }
        let e = self.seq.entry(class.to_string()).or_insert(0);
        *e += 1;
        let seq = *e;
        let pid = receipt_pid(&self.salt, unix_day(unix), &device_id);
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
        envelope.sig = lower_hex(&self.key.as_ref().expect(
            "receipt key materialized before signing in record()",
        ).sign(envelope.signing_bytes().as_bytes()).to_bytes());
        envelope.validate()?;
        // Size law (schema §2/§2.3). The mining_health per-tier bounds
        // (512/2048/8192) cap the serialized CLASS PAYLOAD: the
        // envelope's fixed public legs (two 64-hex image hashes, the
        // 32-hex pid, the 128-hex Ed25519 sig, key names) alone sum to
        // ~580 bytes, so an ENVELOPE-scoped tier-0 bound was
        // unsatisfiable as landed — every tier-0 row was refused at
        // this gate and silently dropped by the sampler (W9-D G4
        // finding). Payload-scoped, the documented numbers function as
        // real content caps; refusal stays fail-closed (never
        // truncation). The other classes keep envelope bounds — their
        // envelopes fit them.
        let serialized = serde_json::to_string(&envelope).map_err(|e| e.to_string())?;
        let (measured, bound) = if envelope.class == "mining_health" {
            let payload_bytes =
                serde_json::to_string(&envelope.payload).map_err(|e| e.to_string())?;
            let bound = match self.consent.health_tier {
                0 => 512,
                1 => 2048,
                _ => 8192,
            };
            (payload_bytes.len(), bound)
        } else {
            let bound = match envelope.class.as_str() {
                "boot_witness" => 2048,
                "update_transition" => 1024,
                "tuning_convergence" => 1536,
                _ => 1024,
            };
            (serialized.len(), bound)
        };
        if measured > bound {
            return Err(format!(
                "receipt {} content is {measured} bytes > class bound {bound}",
                envelope.class
            ));
        }
        let ring = self.rings.entry(class.to_string()).or_default();
        ring.push(envelope.clone());
        if ring.len() > CLASS_RING_CAPACITY {
            ring.remove(0);
        }
        // Local spool: atomic-rename publish, no-clobber by (class, seq),
        // drop-oldest at the caps with a witnessed meta-receipt.
        let dir = spool_root.join(class);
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
                self.record_meta_overflow(unix, &device_id);
            }
        }
        Ok(envelope)
    }

    /// `spool_overflow` meta-receipt: loss is evidence, not silence.
    fn record_meta_overflow(&mut self, unix: u64, device_id: &str) {
        let e = self.seq.entry("fault".to_string()).or_insert(0);
        *e += 1;
        let seq = *e;
        let pid = receipt_pid(&self.salt, unix_day(unix), &device_id);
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
        envelope.sig = lower_hex(&self.key.as_ref().expect(
            "meta-overflow receipts only sign from inside record() after key materialization",
        ).sign(envelope.signing_bytes().as_bytes()).to_bytes());
        let ring = self.rings.entry("fault".to_string()).or_default();
        ring.push(envelope);
        if ring.len() > CLASS_RING_CAPACITY {
            ring.remove(0);
        }
    }
}

/// Process-global engine. In production the spool root is
/// [`DEFAULT_SPOOL_ROOT`]; host tests redirect it via [`set_test_root`].
static ENGINE: LazyLock<Mutex<Engine>> = LazyLock::new(|| {
    Mutex::new(Engine {
        consent: TelemetryConsent::default(),
        consent_error: None,
        seq: Default::default(),
        rings: Default::default(),
        spool: Default::default(),
        spool_bytes: 0,
        faults_today: (0, 0),
        boot_witnessed: false,
        // release-hygiene 2026-10-14 (§4.4/1): NO CSPRNG acquisition here —
        // the key materializes lazily on the first consented sign (see
        // `Engine::key`). `refresh_consent`/`set_identity` (the sampler's
        // immediate first tick) must never block in a getrandom syscall.
        key: None,
        salt: load_or_create_salt(std::path::Path::new(DEFAULT_SPOOL_ROOT)),
        image: current_image_leg(),
        board_target: "unknown".to_string(),
        hardware_recipe: "board-default".to_string(),
        booted_unix: now_unix(),
        last_health_unix: now_unix(),
        warned_transmit_without_collect: false,
        window_mining_s: 0,
        window_temp_peak_band_c: None,
        window_throttle_events: 0,
        window_prev_temp_c: None,
        health_consent_prev: false,
        thermal_fault_open: None,
    })
});

/// Host-test override for the spool root (production code never calls
/// this; the default root is the /data tree).
#[cfg(test)]
pub(crate) static TEST_ROOT: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

fn spool_root() -> std::path::PathBuf {
    #[cfg(test)]
    if let Some(root) = TEST_ROOT.lock().ok().and_then(|g| g.clone()) {
        return root;
    }
    std::path::PathBuf::from(DEFAULT_SPOOL_ROOT)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_or_create_key(root: &std::path::Path) -> SigningKey {
    let path = root.join("device-receipt-key.ed25519");
    if let Ok(bytes) = std::fs::read(&path) {
        if bytes.len() == 32 {
            if let Ok(mut arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return SigningKey::from_bytes(&arr);
            }
        }
    }
    let mut seed = [0u8; 32];
    if getrandom::getrandom(&mut seed).is_err() {
        // Fallback entropy: never ideal, but a failed RNG must not take
        // the daemon down; receipts remain default-off anyway.
        seed = Sha256::digest(format!("boot:{:?}:{}", path, now_unix())).into();
    }
    let _ = std::fs::create_dir_all(root);
    let tmp = root.join(".device-receipt-key.tmp");
    if std::fs::write(&tmp, seed).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
    SigningKey::from_bytes(&seed)
}

/// `getrandom(2)` flag: return `EAGAIN` instead of blocking while the
/// kernel CRNG is still uninitialized (`linux/random.h` `GRND_NONBLOCK`).
const GRND_NONBLOCK: libc::c_uint = 0x0001;

/// Test seam: force the readiness answer (production never sets it).
#[cfg(test)]
static CRNG_PROBE_FORCE_UNREADY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Nonblocking kernel-CRNG-readiness probe: one byte through `getrandom(2)`
/// with `GRND_NONBLOCK`. Telemetry requires the syscall to return one byte
/// before it creates a receipt key. Password setup has a separate policy
/// for legacy kernels such as the S9's 3.14 Zynq kernel.
///
/// Why a raw syscall: the `getrandom` crate (0.2) exposes no nonblocking
/// entry point, and the readiness question is exactly what decides whether
/// the blocking call may be made from async context at all.
///
/// # Safety
///
/// Raw syscall with a valid 1-byte stack buffer; it only writes that one
/// byte (on success) and touches no other process state. This is the
/// commented-unsafe required by .
fn kernel_crng_ready() -> bool {
    #[cfg(test)]
    if CRNG_PROBE_FORCE_UNREADY.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    nonblocking_kernel_crng_probe().0 == 1
}

/// A positive Linux EAGAIN signal only. Unsupported kernels and other
/// platforms keep their existing setup/OS-randomness behavior.
pub(crate) fn kernel_crng_initializing() -> bool {
    #[cfg(target_os = "linux")]
    {
        let (rc, errno) = nonblocking_kernel_crng_probe();
        kernel_crng_probe_is_initializing(rc, errno)
    }
    #[cfg(not(target_os = "linux"))]
    false
}

#[cfg(target_os = "linux")]
fn kernel_crng_probe_is_initializing(rc: libc::c_long, errno: Option<i32>) -> bool {
    rc == -1 && errno == Some(libc::EAGAIN)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn auth_setup_defers_only_when_the_kernel_reports_initialization() {
    assert!(kernel_crng_probe_is_initializing(-1, Some(libc::EAGAIN)));
    assert!(!kernel_crng_probe_is_initializing(1, None));
    for errno in [libc::ENOSYS, libc::EINTR, libc::EPERM, libc::EINVAL] {
        assert!(!kernel_crng_probe_is_initializing(-1, Some(errno)));
    }
}

/// Shared one-byte nonblocking syscall; preserves the telemetry ready test.
fn nonblocking_kernel_crng_probe() -> (libc::c_long, Option<i32>) {
    let mut byte = 0u8;
    // SAFETY: `&mut byte` is a valid 1-byte stack slot for the syscall
    // duration; length and flags are passed by value.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_getrandom,
            &mut byte as *mut u8,
            1usize,
            GRND_NONBLOCK,
        )
    };
    let errno = if rc == -1 {
        std::io::Error::last_os_error().raw_os_error()
    } else {
        None
    };
    (rc, errno)
}

/// Materialize (create-or-load + cache + persist) the device receipt key on
/// the first signing need. While the kernel CRNG is uninitialized this
/// REFUSES instead of blocking, so the async sampler can never stall the
/// single 1-CPU tokio worker inside watchdog Bringup (release-hygiene
/// 2026-10-14, S19-JOURNEY-OUTCOME §4.4/1 — the deferred receipt is retried
/// on a later 60 s sampler tick and lands once entropy arrives).
fn materialize_receipt_key(root: &std::path::Path) -> Result<SigningKey, String> {
    if !kernel_crng_ready() {
        return Err(
            "kernel CRNG not ready — receipt-key creation deferred (retried on a later tick)"
                .to_string(),
        );
    }
    Ok(load_or_create_key(root))
}

fn load_or_create_salt(root: &std::path::Path) -> [u8; 32] {
    let path = root.join("receipt-ca-salt");
    if let Ok(bytes) = std::fs::read(&path) {
        if bytes.len() == 32 {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return arr;
            }
        }
    }
    // Fleet CA salt when enrolled (future enroll integration); local salt
    // otherwise — it never leaves the device.
    let digest = Sha256::digest(format!("local-salt:{:?}:{}", path, now_unix()));
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&digest);
    let _ = std::fs::create_dir_all(root);
    let tmp = root.join(".receipt-ca-salt.tmp");
    if std::fs::write(&tmp, arr).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
    arr
}

/// The image leg: from the VERIFIED installed runtime image when present
/// (checkable against the public signed feed); otherwise the running
/// binary's own hash + zeros for the manifest (an honest "unknown"
/// 64-hex, never a fabricated manifest claim).
fn current_image_leg() -> ImageLeg {
    let manifest = "0".repeat(64);
    let daemon = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .map(|bytes| lower_hex(&Sha256::digest(&bytes)))
        .unwrap_or_else(|| "0".repeat(64));
    ImageLeg {
        version: env!("CARGO_PKG_VERSION").to_string(),
        manifest_sha256: manifest,
        daemon_sha256: daemon,
    }
}

/// The engine's public verifying key (receipt/pack verification input for
/// the enrolled controller + local tools).
pub fn device_receipt_pubkey_hex() -> String {
    // Empty when the engine lock is poisoned OR the key has not been
    // materialized yet (no consented receipt signed / kernel CRNG not
    // ready) — an honest "no key to show", never a fabricated one.
    ENGINE
        .lock()
        .ok()
        .and_then(|e| e.key.as_ref().map(|key| lower_hex(&VerifyingKey::from(key).to_bytes())))
        .unwrap_or_default()
}

/// Refresh consent from the LIVE config table (strict parse; refusal
/// keeps the previous consent and surfaces the error). Called by the
/// routes and the sampler — never by a fleet push (denylisted).
pub fn refresh_consent(state: &AppState) {
    let table = state.config_cache.snapshot();
    let telemetry = table
        .get("telemetry")
        .cloned()
        .unwrap_or_else(|| toml::Value::Table(Default::default()));
    let json = serde_json::to_value(&telemetry).unwrap_or(serde_json::Value::Null);
    refresh_consent_from_value(&json);
}

/// Pure half of [`refresh_consent`] (host-testable without AppState).
///
/// W9-D3: an ABSENT or EMPTY `[telemetry]` section is "no consent
/// statement" (the default image), not a malformed one — defaults OFF,
/// no surfaced error. Before this, a pristine image answered the consent
/// route with `error: "[telemetry.qualification] must be a table"` and
/// the dashboard pane rendered a bogus error alert for simply never
/// having opted in. Any NON-empty table strict-parses exactly as before
/// (G1/G2 unchanged: unknown keys/classes/tiers still refuse the whole
/// subsystem, consent still defaults OFF).
pub fn refresh_consent_from_value(table: &serde_json::Value) {
    let no_statement = table.as_object().map(|obj| obj.is_empty()).unwrap_or(true);
    let qualification = if no_statement {
        None
    } else {
        Some(table.get("qualification").cloned().unwrap_or(serde_json::Value::Null))
    };
    if let Ok(mut engine) = ENGINE.lock() {
        let Some(qualification) = qualification else {
            engine.consent = TelemetryConsent::default();
            engine.consent_error = None;
            return;
        };
        match TelemetryConsent::parse(&qualification) {
            Ok(mut consent) => {
                if consent.transmit_without_collect {
                    consent.transmit_enabled = false; // inert route (R6 §3 (a))
                    engine.warned_transmit_without_collect = true;
                    tracing::warn!(
                        target: "telemetry_receipts",
                        "transmit-consent set but collect-consent OFF — receipts route stays inert"
                    );
                }
                engine.consent = consent;
                engine.consent_error = None;
            }
            Err(e) => {
                // Strict-parse refusal of the WHOLE subsystem: keep the
                // previous (default-off) consent and surface the reason.
                engine.consent_error = Some(e.clone());
                tracing::warn!(target: "telemetry_receipts", "telemetry config refused: {e}");
            }
        }
    }
}

/// Set the identity legs used on every receipt (called at startup from
/// the daemon once hardware identity is known; tests call directly).
pub fn set_identity(board_target: &str, hardware_recipe: &str, version: &str) {
    if let Ok(mut engine) = ENGINE.lock() {
        engine.board_target = board_target.to_string();
        engine.hardware_recipe = hardware_recipe.to_string();
        engine.image.version = version.to_string();
    }
}

/// Record one receipt (public emission API — daemon call sites).
pub fn record(
    class: &str,
    payload: serde_json::Value,
) -> Result<(), String> {
    let root = spool_root();
    let mut engine = ENGINE.lock().map_err(|_| "engine poisoned")?;
    let unix = now_unix();
    let uptime = unix.saturating_sub(engine.booted_unix);
    // The device anchor (the KEY's fingerprint) is derived INSIDE
    // Engine::record, after the consent gate and lazy key materialization.
    engine.record(class, payload, uptime, unix, &root).map(|_| ())
}

/// The update_transition emission helper (channel_update call sites).
pub fn record_update_transition(
    stage: &str,
    outcome: &str,
    refusal_class: &str,
    refusal_message: &str,
    version_from: &str,
    version_to: &str,
) {
    let mut payload = serde_json::json!({
        "stage": stage,
        "outcome": outcome,
        "route": "sysupgrade_ab",
        "boot_id_bound": false,
    });
    if !refusal_class.is_empty() {
        payload["refusal_class"] = serde_json::json!(refusal_class);
        // Verbatim: the frozen in-channel literals are route-contract
        // field evidence (E4) — our own strings, no operator data.
        payload["refusal_message"] = serde_json::json!(refusal_message);
    }
    if !version_from.is_empty() {
        payload["version_from"] = serde_json::json!(version_from);
    }
    if !version_to.is_empty() {
        payload["version_to"] = serde_json::json!(version_to);
    }
    let _ = record("update_transition", payload);
}

/// The fault emission helper (daemon safety disposition call sites).
/// Callers: the sampler's thermal observation leg (G3, this file) and —
/// the designated wiring points in their owning crates — tune_guard
/// refusals (`dcentrald-autotuner/src/tune_guard.rs`) and teardown
/// budget exhaustion (`dcentrald/src/teardown_budget` paths). Emit from
/// actual fault conditions ONLY: a silent emitter lies with zeros, an
/// over-eager one fabricates safety evidence.
pub fn record_fault(source: &str, event: &str, disposition: &str, guard_counts: u64) {
    let _ = record(
        "fault",
        serde_json::json!({
            "source": source,
            "event": event,
            "disposition": disposition,
            "guard_state_at_trip": {"counts": guard_counts},
        }),
    );
}

/// Consent visibility (route + tests).
pub fn consent_snapshot() -> (TelemetryConsent, Option<String>) {
    ENGINE
        .lock()
        .map(|e| (e.consent.clone(), e.consent_error.clone()))
        .unwrap_or((TelemetryConsent::default(), Some("engine poisoned".into())))
}

/// Rows for the pull route.
pub fn rows_since(class: &str, since_seq: u64) -> Vec<ReceiptEnvelope> {
    ENGINE
        .lock()
        .ok()
        .and_then(|e| {
            e.rings
                .get(class)
                .map(|ring| ring.iter().filter(|r| r.seq > since_seq).cloned().collect())
        })
        .unwrap_or_default()
}

/// Per-class coverage.
pub fn coverage() -> serde_json::Value {
    let mut classes = serde_json::Map::new();
    if let Ok(engine) = ENGINE.lock() {
        for (class, ring) in &engine.rings {
            classes.insert(
                class.clone(),
                serde_json::json!({
                    "count": ring.len(),
                    "seq_max": ring.last().map(|r| r.seq).unwrap_or(0),
                    "seq_min": ring.first().map(|r| r.seq).unwrap_or(0),
                }),
            );
        }
    }
    serde_json::json!({"classes": classes})
}

fn all_rows() -> Vec<ReceiptEnvelope> {
    ENGINE
        .lock()
        .ok()
        .map(|e| e.rings.values().flatten().cloned().collect())
        .unwrap_or_default()
}

fn board_targets() -> Vec<String> {
    all_rows()
        .iter()
        .map(|r| r.board_target.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

// ---------------------------------------------------------------------------
// Sampler (boot_witness + mining_health + fault observation) —
// chain_history::spawn_sampler ownership pattern; read-only watch-channel
// sampling, consent-gated.  / W9-D G3+G4.
// ---------------------------------------------------------------------------

const SAMPLER_INTERVAL_S: u64 = 60;

/// Thermal fault severity levels observed by the sampler (G3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermalFaultLevel {
    /// At/above the operator's `[thermal].hot_temp_c` — the
    /// throttle-driving condition.
    Hot,
    /// At/above the operator's `[thermal].dangerous_temp_c` — the
    /// emergency-shutdown-driving condition.
    Dangerous,
}

/// The thermal thresholds the observation leg compares against. Source of
/// truth is the operator's LIVE `[thermal]` config table — the same table
/// the thermal loop builds its `ThermalProfile` from — so the receipts
/// never invent thresholds the operator did not set. Fallback (table
/// absent) is the crate's `ThermalProfile::default()`, identical to the
/// thermal loop's own fallback.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThermalThresholds {
    pub target_c: f64,
    pub hot_c: f64,
    pub dangerous_c: f64,
}

impl Default for ThermalThresholds {
    fn default() -> Self {
        let p = dcentrald_thermal::profiles::ThermalProfile::default();
        Self {
            target_c: f64::from(p.target_temp_c),
            hot_c: f64::from(p.hot_temp_c),
            dangerous_c: f64::from(p.dangerous_temp_c),
        }
    }
}

impl ThermalThresholds {
    /// Strict-ish parse of the `[thermal]` table (JSON view of the TOML):
    /// `target_temp_c`, `hot_temp_c`, `dangerous_temp_c`. Missing or
    /// non-numeric keys fall back to the profile defaults — the receipts
    /// leg must never be stricter or looser than the loop it observes.
    pub fn from_config_table(table: &serde_json::Value) -> Self {
        let mut out = Self::default();
        let Some(obj) = table.as_object() else {
            return out;
        };
        let num = |key: &str, slot: &mut f64| {
            if let Some(v) = obj.get(key).and_then(|v| v.as_f64()) {
                if v.is_finite() && v > 0.0 && v < 250.0 {
                    *slot = v;
                }
            }
        };
        num("target_temp_c", &mut out.target_c);
        num("hot_temp_c", &mut out.hot_c);
        num("dangerous_temp_c", &mut out.dangerous_c);
        out
    }
}

/// What the thermal observation step wants emitted this tick (G3). Pure
/// function over the observed state — no invention: `None` on every
/// success/steady path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermalStep {
    /// Nothing to emit (in band, holding, or no real reading).
    None,
    /// Open (or escalate) a fault at this level.
    Open(ThermalFaultLevel),
    /// An open fault has cleared: temp back inside the target band.
    Resolved,
}

/// One observation step of the thermal fault lifecycle. Laws:
/// - emits ONLY on a real out-of-band reading (>= hot, >= dangerous);
/// - resolves ONLY when the temp is back below the TARGET band (a wide
///   hysteresis — a dip to hot-1 does not flip-flop a safety row);
/// - never emits on a success path or without a real sensor reading
///   (`temp_c` None: 0.0 means "no temperature at all" on these boards).
pub fn thermal_step(
    open: Option<ThermalFaultLevel>,
    temp_c: Option<f64>,
    th: &ThermalThresholds,
) -> ThermalStep {
    let Some(t) = temp_c else {
        return ThermalStep::None;
    };
    match open {
        None => {
            if t >= th.dangerous_c {
                ThermalStep::Open(ThermalFaultLevel::Dangerous)
            } else if t >= th.hot_c {
                ThermalStep::Open(ThermalFaultLevel::Hot)
            } else {
                ThermalStep::None
            }
        }
        Some(current) => {
            if t < th.target_c {
                ThermalStep::Resolved
            } else if t >= th.dangerous_c && current != ThermalFaultLevel::Dangerous {
                // Escalation hot → dangerous is its own row: the
                // dangerous trip must not hide behind an open hot one.
                ThermalStep::Open(ThermalFaultLevel::Dangerous)
            } else {
                ThermalStep::None
            }
        }
    }
}

/// Max REAL per-chain temp: chains reporting 0.0 carry "no temperature at
/// all" (unpowered board / no sensor + no die proxy) and are excluded —
/// an absent sensor is never evidence of anything.
pub fn max_real_chain_temp_c(miner: &crate::MinerState) -> Option<f64> {
    miner
        .chains
        .iter()
        .map(|c| f64::from(c.temp_c))
        .filter(|t| *t > 0.0)
        .fold(None::<f64>, |acc, t| Some(match acc {
            Some(m) if m >= t => m,
            _ => t,
        }))
}

/// The measured tier-0 payload (G4): every value measured inside the
/// window, every band kept (schema §2.3/§2.5 — order-of-magnitude bands,
/// 2 C temp bins; no fabricated precision). `boots` is measured as "this
/// boot began inside the window" (1) or "no boot inside the window" (0) —
/// the only boot count a single daemon lifetime can honestly witness.
pub fn tier0_window_payload(
    window_s: u64,
    mining_s: u64,
    throttle_events: u64,
    boots: u64,
    temp_peak_band_c: Option<i64>,
) -> serde_json::Value {
    let mining_h = mining_s / 3600;
    serde_json::json!({
        "tier": 0,
        "window_h": (window_s / 3600),
        "boots": boots,
        "mining_uptime_h_band": band_count(mining_h),
        "throttle_events": throttle_events,
        // MinerState carries no hw-error counter yet: honest zero band,
        // never a fabricated count.
        "hw_error_count_band": "0",
        "temp_peak_band": match temp_peak_band_c {
            Some(b) => format!("{b}C"),
            // No real temperature reading was seen inside the window:
            // honest absent, never a fabricated 0C band.
            None => "absent".to_string(),
        },
    })
}

pub fn spawn_sampler(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(std::time::Duration::from_secs(SAMPLER_INTERVAL_S));
        loop {
            interval.tick().await;
            refresh_consent(&state);
            refresh_identity(&state);
            maybe_emit_tick(&state);
        }
    });
}

/// Derive the identity legs from live hardware info (board_target from
/// the control-board identifier; the recipe + version defaults). PSU and
/// miner serials are NEVER read here — NEVER-IN law.
fn refresh_identity(state: &AppState) {
    let hardware = state
        .hardware_info
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let board_target = hardware
        .control_board
        .split_whitespace()
        .last()
        .unwrap_or("unknown")
        .to_string();
    let version = {
        let miner = state.state_rx.borrow().clone();
        if miner.firmware_version.is_empty() {
            env!("CARGO_PKG_VERSION").to_string()
        } else {
            miner.firmware_version.clone()
        }
    };
    set_identity(&board_target, "board-default", &version);
}

fn maybe_emit_tick(state: &AppState) {
    let (consent, _) = consent_snapshot();
    let miner = state.state_rx.borrow().clone();
    let max_temp = max_real_chain_temp_c(&miner);
    let thresholds = {
        let table = state.config_cache.snapshot();
        let thermal = table
            .get("thermal")
            .cloned()
            .unwrap_or_else(|| toml::Value::Table(Default::default()));
        let json = serde_json::to_value(&thermal).unwrap_or(serde_json::Value::Null);
        ThermalThresholds::from_config_table(&json)
    };
    if consent.collects("boot_witness") {
        let phases: Vec<serde_json::Value> = state
            .boot_phase_tracker
            .timeline_snapshot()
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "name": format!("{:?}", entry.phase),
                    "started_ms": entry.started_at_unix_ms,
                    "ended_ms": entry.ended_at_unix_ms.unwrap_or(0),
                })
            })
            .collect();
        let mining = miner.hashrate_ghs > 0.0;
        let payload = serde_json::json!({
            "phases": phases,
            "cooling_admission": if miner.fans.rpm > 0 { "fans_ok" } else { "fans_unverified" },
            "watchdog_first_kick_ms": 0,
            "external_media": {"mode": "none", "maturity_seen": "not_implemented"},
            "ab": {"job_id": null, "boot_verified": false, "physical_hashing_verified": null},
            "admission": if mining { "route_admitted_mining" } else { "route_admitted_idle" },
        });
        let _ = record("boot_witness", payload);
    }
    if consent.collects("mining_health") {
        let unix = now_unix();
        let window_s: u64 = if consent.health_tier == 0 { 86_400 } else { 3_600 };
        // Window measurement + consent-transition restart (G4): a window
        // only ever covers CONSENTED time, and turning the class on
        // begins a fresh window instead of inheriting boot-time state.
        let due = ENGINE
            .lock()
            .map(|e| {
                let mut e = e;
                if !e.health_consent_prev {
                    e.last_health_unix = unix;
                    e.window_mining_s = 0;
                    e.window_temp_peak_band_c = None;
                    e.window_throttle_events = 0;
                    e.window_prev_temp_c = None;
                }
                e.health_consent_prev = true;
                unix.saturating_sub(e.last_health_unix) >= window_s
            })
            .unwrap_or(false);
        if !due {
            accumulate_health_window(miner.hashrate_ghs > 0.0, max_temp, &thresholds);
        } else {
            // Snapshot + reset the window, then emit the measured payload.
            let (mining_s, throttle_events, temp_peak_band_c, booted_in_window) = ENGINE
                .lock()
                .map(|e| {
                    let mut e = e;
                    let out = (
                        e.window_mining_s,
                        e.window_throttle_events,
                        e.window_temp_peak_band_c,
                        unix.saturating_sub(e.booted_unix) <= window_s,
                    );
                    e.last_health_unix = unix;
                    e.window_mining_s = 0;
                    e.window_temp_peak_band_c = None;
                    e.window_throttle_events = 0;
                    // Crossing-detection continuity across the window
                    // boundary (a trip exactly at emission must not be
                    // invisible to the next window).
                    e.window_prev_temp_c = max_temp;
                    out
                })
                .unwrap_or((0, 0, None, false));
            let wall_watts = state.power_rx.borrow().wall_watts.max(0.0);
            let hashrate_ths = miner.hashrate_ghs / 1000.0;
            let nominal = hashrate_ths.max(1.0);
            let payload = match consent.health_tier {
                0 => tier0_window_payload(
                    window_s,
                    mining_s,
                    throttle_events,
                    u64::from(booted_in_window),
                    temp_peak_band_c,
                ),
                1 => serde_json::json!({
                    "tier": 1,
                    "window_h": 1,
                    "watts_band": band_watts(wall_watts),
                    "hashrate_band": band_hashrate(hashrate_ths, nominal),
                    "temp_max_band_c": band_temp(max_temp.unwrap_or(0.0)),
                    "share_accept_band": band_count(miner.accepted),
                    "share_reject_band": band_count(miner.rejected),
                }),
                _ => serde_json::json!({
                    "tier": 2,
                    "window_m": 60,
                    "samples": [
                        {"t_off_s": 0,
                         "watts_band": band_watts(wall_watts),
                         "hashrate_band": band_hashrate(hashrate_ths, nominal),
                         "temp_max_band_c": band_temp(max_temp.unwrap_or(0.0))},
                    ],
                }),
            };
            let _ = record("mining_health", payload);
        }
    } else if let Ok(mut e) = ENGINE.lock() {
        // No mining_health consent: never measure (G4 consent law) — but
        // keep the transition flag current so the next opt-in starts a
        // clean window.
        e.health_consent_prev = false;
    }
    if consent.collects("fault") {
        observe_thermal_fault(max_temp, &thresholds);
    } else if let Ok(mut e) = ENGINE.lock() {
        e.thermal_fault_open = None;
    }
}

/// Accumulate one tick into the tier-0 window (G4). Called on every
/// non-emitting tick while mining_health is consented.
fn accumulate_health_window(mining: bool, max_temp: Option<f64>, th: &ThermalThresholds) {
    if let Ok(mut e) = ENGINE.lock() {
        e.window_mining_s = e.window_mining_s.saturating_add(SAMPLER_INTERVAL_S * u64::from(mining));
        if let Some(t) = max_temp {
            let b = band_temp(t);
            e.window_temp_peak_band_c = Some(e.window_temp_peak_band_c.map_or(b, |p| p.max(b)));
            // Throttle event = a RISING crossing of the operator's hot
            // threshold (the condition that drives the thermal loop's
            // throttle) — counted, never invented.
            if let Some(prev) = e.window_prev_temp_c {
                if prev < th.hot_c && t >= th.hot_c {
                    e.window_throttle_events = e.window_throttle_events.saturating_add(1);
                }
            }
            e.window_prev_temp_c = Some(t);
        }
    }
}

/// The thermal fault observation leg (G3): apply one [`thermal_step`] to
/// the engine and emit the corresponding `fault` row. Emission ONLY on
/// real out-of-band readings; resolution only back inside the target
/// band. The in-repo call sites for tune_guard refusals and teardown
/// budget exhaustion live in `dcentrald-autotuner` / the daemon crate and
/// have their own owners — `record_fault` below is their wiring point.
fn observe_thermal_fault(max_temp: Option<f64>, th: &ThermalThresholds) {
    let open = ENGINE.lock().ok().and_then(|e| e.thermal_fault_open);
    let step = thermal_step(open, max_temp, th);
    if step == ThermalStep::None {
        return;
    }
    let event = match step {
        ThermalStep::Open(ThermalFaultLevel::Hot) => "board_temp_hot",
        ThermalStep::Open(ThermalFaultLevel::Dangerous) => "board_temp_dangerous",
        ThermalStep::Resolved => "board_temp_recovered",
        ThermalStep::None => return,
    };
    let disposition = match step {
        ThermalStep::Open(_) => "open",
        // Contains "resolved" — the rollup's clear marker (schema §2.6).
        ThermalStep::Resolved => "resolved_temp_back_in_target_band",
        ThermalStep::None => return,
    };
    if let Ok(mut e) = ENGINE.lock() {
        e.thermal_fault_open = match step {
            ThermalStep::Open(level) => Some(level),
            ThermalStep::Resolved => None,
            ThermalStep::None => e.thermal_fault_open,
        };
    }
    // Guard counters at trip time (schema §2.6): banded integers only.
    let payload = serde_json::json!({
        "source": "thermal_supervisor",
        "event": event,
        "disposition": disposition,
        "guard_state_at_trip": {
            "temp_band_c": max_temp.map(|t| band_temp(t)).unwrap_or(0),
            "hot_band_c": band_temp(th.hot_c),
            "dangerous_band_c": band_temp(th.dangerous_c),
        },
    });
    let _ = record("fault", payload);
}

// ---------------------------------------------------------------------------
// Evidence pack (device packager — standalone testers, R6 §2 tier 3)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EvidencePackPayload {
    pub schema: u8,
    pub profile: String,
    pub kind: String,
    pub created_unix: u64,
    pub board_targets: Vec<String>,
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

pub const ATTESTATION_SENTENCE: &str = "T3 telemetry-witnessed (self-reported). Rows are \
device-signed evidence pulled by the operator's own controller or exported by explicit \
human action; witnessed never means certified; no efficiency percentage is claimed.";

impl EvidencePack {
    pub fn signing_bytes(payload: &serde_json::Value) -> String {
        canonical_json(payload)
    }

    pub fn sign(payload: EvidencePackPayload, signer: &SigningKey) -> Result<Self, String> {
        payload.rows.iter().try_for_each(|r| r.validate())?;
        let value = serde_json::to_value(&payload).map_err(|e| e.to_string())?;
        let sig = lower_hex(&signer.sign(Self::signing_bytes(&value).as_bytes()).to_bytes());
        Ok(Self { payload: value, sig })
    }

    pub fn verify(&self, pubkey: &VerifyingKey) -> Result<(), String> {
        let mut bytes = [0u8; 64];
        hex_into(&self.sig, &mut bytes)?;
        pubkey
            .verify(Self::signing_bytes(&self.payload).as_bytes(), &Signature::from_bytes(&bytes))
            .map_err(|e| format!("pack signature invalid: {e}"))?;
        let payload: EvidencePackPayload = serde_json::from_value(self.payload.clone())
            .map_err(|e| format!("pack payload: {e}"))?;
        if payload.profile != EVIDENCE_PACK_PROFILE || payload.schema != RECEIPT_SCHEMA {
            return Err("unsupported pack profile/schema".to_string());
        }
        for row in &payload.rows {
            row.validate()?;
            row.verify(pubkey)?; // single-signer law on device packs
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Routes (read-only; inbound GETs only)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ReceiptsQuery {
    class: Option<String>,
    since_seq: Option<u64>,
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/telemetry/consent", get(get_telemetry_consent))
        .route("/api/telemetry/receipts", get(get_telemetry_receipts))
        .route("/api/telemetry/export-pack", get(get_telemetry_export_pack))
}

async fn get_telemetry_consent(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    refresh_consent(&state);
    let (c, error) = consent_snapshot();
    let body = serde_json::json!({
        "profile": CONSENT_PROFILE,
        "schema": 1,
        "collect_enabled": c.collect_enabled,
        "classes": c.classes,
        "health_tier": c.health_tier,
        "transmit_enabled": c.transmit_enabled,
        "route_exposed": c.route_exposed(),
        "error": error.unwrap_or_default(),
        "spool_root": spool_root().display().to_string(),
        // G2 (wave 9 / W9-D): the device receipt PUBLIC key (64 lowercase
        // hex) so a standalone tester can hand the receiver the public
        // half over the API — the private half never leaves the spool
        // root. This route always answers on an image carrying the
        // feature (same probe shape as the fields above); no new
        // authority: a public key verifies, it grants nothing.
        "device_receipt_pubkey": device_receipt_pubkey_hex(),
        "warning": if ENGINE.lock().map(|e| e.warned_transmit_without_collect).unwrap_or(false) {
            "transmit-consent is set but collect-consent is OFF — the receipts route stays inert"
        } else {
            ""
        },
    });
    Json(body).into_response()
}

async fn get_telemetry_receipts(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ReceiptsQuery>,
) -> impl IntoResponse {
    refresh_consent(&state);
    let (consent, _) = consent_snapshot();
    // Route gating (R6 §3 (e) + mission negatives):
    // collect OFF → 404 (unexposed); transmit OFF → 403 (gated).
    if !consent.collect_enabled {
        return not_found();
    }
    if !consent.transmit_enabled {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "transmit-consent is OFF — the receipts route is not exposed (two-step opt-in, step 2 missing)",
                "rejected": true,
            })),
        )
            .into_response();
    }
    let Some(class) = q.class else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "class query parameter required"})),
        )
            .into_response();
    };
    if !CLASSES.contains(&class.as_str()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "unknown class; expected one of boot_witness|update_transition|mining_health|tuning_convergence|fault"
            })),
        )
            .into_response();
    }
    let since = q.since_seq.unwrap_or(0);
    let body = serde_json::json!({
        "profile": PULL_PROFILE,
        "schema": RECEIPT_SCHEMA,
        "device_id": "0".repeat(64),
        "class": class,
        "since_seq": since,
        "rows": rows_since(&class, since),
        "coverage": coverage(),
    });
    Json(body).into_response()
}

async fn get_telemetry_export_pack(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    refresh_consent(&state);
    let (consent, _) = consent_snapshot();
    if !consent.collect_enabled {
        return not_found();
    }
    let payload = EvidencePackPayload {
        schema: RECEIPT_SCHEMA,
        profile: EVIDENCE_PACK_PROFILE.to_string(),
        kind: "device".to_string(),
        created_unix: now_unix(),
        board_targets: board_targets(),
        rows: all_rows(),
        coverage: coverage(),
        attestation: ATTESTATION_SENTENCE.to_string(),
    };
    let key = ENGINE.lock().map(|e| e.key.clone());
    match key {
        Ok(Some(key)) => match EvidencePack::sign(payload, &key) {
            Ok(pack) => Json(pack).into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("pack sign failed: {e}")})),
            )
                .into_response(),
        },
        // release-hygiene 2026-10-14 (§4.4/1): the receipt key is lazily
        // materialized — an unmaterialized key is a readable state, not a
        // server fault. 503 + an honest detail; the controller retries.
        Ok(None) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "receipt key not yet provisioned",
                "detail": "no consented receipt signed yet (or kernel CRNG not ready) — retry later",
            })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "engine poisoned"})),
        )
            .into_response(),
    }
}

fn not_found() -> axum::response::Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({"error": "not found"})),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// The engine is process-global; every test in this module mutates
    /// it. The suite is serialized so reset/consent/observation steps in
    /// one test can never interleave with another's assertions (the
    /// pre-W9-D suite was small enough to get away without this).
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn engine_lock() -> std::sync::MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("dcent-api-tel-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn enable_collect(classes: &[&str], tier: u8, transmit: bool) {
        refresh_consent_from_value(&serde_json::json!({
            "qualification": {
                "enabled": true,
                "classes": classes,
                "health_tier": tier,
                "transmit": {"enabled": transmit},
            }
        }));
    }

    fn reset_engine(root: &std::path::Path) {
        // Route record()'s spool writes at the temp root (TEST_ROOT is
        // the cfg(test) override for DEFAULT_SPOOL_ROOT — without this,
        // tests would write into the real /data tree).
        if let Ok(mut guard) = TEST_ROOT.lock() {
            *guard = Some(root.to_path_buf());
        }
        if let Ok(mut e) = ENGINE.lock() {
            e.consent = TelemetryConsent::default();
            e.consent_error = None;
            e.seq.clear();
            e.rings.clear();
            e.spool.clear();
            e.spool_bytes = 0;
            e.faults_today = (0, 0);
            e.boot_witnessed = false;
            e.booted_unix = now_unix();
            e.last_health_unix = now_unix();
            e.warned_transmit_without_collect = false;
            e.key = Some(load_or_create_key(root));
            e.salt = load_or_create_salt(root);
            e.image = current_image_leg();
            e.board_target = "am1-s9".to_string();
            e.window_mining_s = 0;
            e.window_temp_peak_band_c = None;
            e.window_throttle_events = 0;
            e.window_prev_temp_c = None;
            e.health_consent_prev = false;
            e.thermal_fault_open = None;
        }
    }

    /// release-hygiene 2026-10-14 (S19-JOURNEY-OUTCOME Â§4.4/1), the
    /// twin-proven stall invariant: daemon startup performs NO CSPRNG
    /// acquisition. `53cc9e035` created the receipt key eagerly in the
    /// ENGINE initializer â the sampler's immediate first tick then
    /// blocked the single 1-CPU tokio worker inside watchdog Bringup
    /// until the kernel CRNG initialized (~266 s on the S19 twin).
    /// The first-touch operations (consent refresh + identity, exactly
    /// what the sampler's first tick does) must leave the key
    /// unmaterialized.
    #[test]
    fn startup_engine_touches_perform_no_csrng_acquisition() {
        let _engine = engine_lock();
        let root = temp_root("startup_lazy");
        reset_engine(&root);
        // Simulate a fresh boot: NO key on disk, NONE in memory.
        if let Ok(mut e) = ENGINE.lock() {
            e.key = None;
        }
        let _ = std::fs::remove_dir_all(&root);
        // The sampler's immediate first tick path:
        refresh_consent_from_value(&serde_json::json!({}));
        set_identity("am2-s19", "board-default", "0.10.0-test");
        let key_state = ENGINE.lock().ok().map(|e| e.key.is_none());
        assert_eq!(key_state, Some(true), "first-touch ops must not materialize the key");
        // And no key file appeared on disk either.
        assert!(!root.join("device-receipt-key.ed25519").exists());
        // Shape pin (wave-11 self-match law â needles runtime-concatenated,
        // never literal in this scanned file): the ENGINE initializer
        // itself carries a None key, and the lazy Option shape is pinned.
        let source = include_str!("telemetry_receipts.rs");
        let none_needle: String = ["key: N", "one,"].concat();
        assert!(
            source.contains(&none_needle),
            "ENGINE initializer must initialize the receipt key to None (lazy law)"
        );
        let option_needle: String = ["key: Opt", "ion<SigningKey>"].concat();
        assert!(
            source.contains(&option_needle),
            "Engine.key must stay Option<SigningKey> â reverting to eager materialization reintroduces the Â§4.4/1 stall"
        );
        // Negative pin: the eager 53cc9e035 shape must be gone.
        let eager_needle: String = ["key: load_or_cre", "ate_key("].concat();
        assert!(
            !source.contains(&eager_needle),
            "eager key creation in the ENGINE initializer is the Â§4.4/1 brick â keep it lazy"
        );
    }

    /// Â§4.4/1 continued: with consent ON but the kernel CRNG
    /// uninitialized, a receipt attempt must REFUSE (deferred, retried on
    /// the next sampler tick) â never block the worker, never burn the
    /// once-per-boot boot_witness, never persist a weak fallback key.
    /// Once the CRNG is ready the same attempt materializes the key and
    /// the receipt lands signed.
    #[test]
    fn record_defers_receipt_key_while_kernel_crng_unready() {
        let _engine = engine_lock();
        let root = temp_root("crng_defer");
        reset_engine(&root);
        enable_collect(&["boot_witness"], 0, false);
        if let Ok(mut e) = ENGINE.lock() {
            e.key = None;
            e.boot_witnessed = false;
        }
        let _ = std::fs::remove_dir_all(&root);
        // Force the probe unready (production never sets this seam).
        CRNG_PROBE_FORCE_UNREADY.store(true, std::sync::atomic::Ordering::Relaxed);
        let refused = record(
            "boot_witness",
            serde_json::json!({"admission": "route_admitted_mining"}),
        );
        // Probe restored BEFORE any assert can bail.
        CRNG_PROBE_FORCE_UNREADY.store(false, std::sync::atomic::Ordering::Relaxed);
        let refusal = refused.expect_err("must refuse while CRNG unready");
        assert!(
            refusal.contains("kernel CRNG not ready"),
            "refusal must say why: {refusal}"
        );
        let engine = ENGINE.lock().unwrap();
        assert!(engine.key.is_none(), "no key materialized during the drought");
        assert!(!engine.boot_witnessed, "the 1-per-boot receipt is not burned by a deferred attempt");
        assert!(
            !root.join("device-receipt-key.ed25519").exists(),
            "no weak fallback key persisted during the drought"
        );
        drop(engine);
        // Entropy arrives: the same receipt now materializes + signs.
        record("boot_witness", serde_json::json!({"admission": "route_admitted_mining"}))
            .expect("records once the CRNG is ready");
        assert!(root.join("boot_witness/000000000001.json").exists());
        assert!(ENGINE.lock().unwrap().key.is_some());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn consent_defaults_off_and_strict_parse_refuses_unknowns() {
        let _engine = engine_lock();
        let root = temp_root("consent_defaults");
        reset_engine(&root);
        let (c, err) = consent_snapshot();
        assert!(!c.collect_enabled && !c.transmit_enabled && err.is_none());
        // Unknown class.
        refresh_consent_from_value(&serde_json::json!({
            "qualification": {"enabled": true, "classes": ["tuning_convergence"]}
        }));
        let (c, err) = consent_snapshot();
        assert!(err.is_some(), "reserved class refused");
        assert!(!c.collect_enabled, "subsystem stays inert on refusal");
        // Tier out of range.
        refresh_consent_from_value(&serde_json::json!({
            "qualification": {"enabled": true, "classes": ["boot_witness"], "health_tier": 9}
        }));
        assert!(consent_snapshot().1.is_some());
        // Unknown key.
        refresh_consent_from_value(&serde_json::json!({
            "qualification": {"enabled": true, "classes": ["boot_witness"], "rogue": 1}
        }));
        assert!(consent_snapshot().1.is_some());
        // transmit=true while collect=false latches the route inert
        // (R6 §3 (a); the documented two-step law — previously this
        // block only passed through cross-test interference).
        refresh_consent_from_value(&serde_json::json!({
            "qualification": {"enabled": false, "classes": ["boot_witness"],
                              "transmit": {"enabled": true}}
        }));
        let (c, _) = consent_snapshot();
        assert!(!c.collect_enabled);
        assert!(!c.transmit_enabled, "transmit latched inert without collect");
        assert!(!c.route_exposed());
        // The clean two-step table exposes the route.
        refresh_consent_from_value(&serde_json::json!({
            "qualification": {"enabled": true, "classes": ["boot_witness"],
                              "transmit": {"enabled": true}}
        }));
        let (c, _) = consent_snapshot();
        assert!(c.route_exposed());
    }

    /// W9-D3: an ABSENT or EMPTY `[telemetry]` section is "no consent
    /// statement" — defaults OFF, NO surfaced error. Before this fix a
    /// pristine image (no [telemetry] at all) answered the consent route
    /// with a bogus "[telemetry.qualification] must be a table" error.
    #[test]
    fn absent_telemetry_section_is_no_statement_not_an_error() {
        let _engine = engine_lock();
        let root = temp_root("no_statement");
        reset_engine(&root);
        // Absent section (refresh_consent builds an empty table for it).
        refresh_consent_from_value(&serde_json::json!({}));
        let (c, err) = consent_snapshot();
        assert!(!c.collect_enabled && !c.transmit_enabled && !c.route_exposed());
        assert_eq!(err, None, "no consent statement is not an error");
        // A PRIOR consented state is cleared when the statement disappears
        // (the config table is the truth — never latch stale consent).
        enable_collect(&["boot_witness"], 2, true);
        assert!(consent_snapshot().0.route_exposed());
        refresh_consent_from_value(&serde_json::json!({}));
        let (c, err) = consent_snapshot();
        assert!(!c.collect_enabled && !c.transmit_enabled && !c.route_exposed());
        assert_eq!(err, None);
        // A NON-empty table with no qualification is still malformed.
        refresh_consent_from_value(&serde_json::json!({"sampler": {"interval_s": 1}}));
        let (c, err) = consent_snapshot();
        assert!(!c.collect_enabled, "malformed table keeps the subsystem inert");
        assert!(err.is_some(), "non-empty non-qualification table surfaces its error");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// W9-D3 config-admission round-trip: the EXACT payload the dashboard
    /// consent pane POSTs (TelemetryConsentTab.tsx applyDraft) — admitted
    /// by the config law, persisted as TOML, then read back the way
    /// `refresh_consent` reads it — drives the ENGINE to the SAME consent
    /// `TelemetryConsent::parse` derives (config-admitted == engine
    /// consent, no divergence). The config-side admission half is pinned
    /// in rest/late.rs (`telemetry_admission_*`).
    #[test]
    fn config_admitted_consent_equals_engine_consent_for_the_pane_payload() {
        let _engine = engine_lock();
        let root = temp_root("admission_rt");
        reset_engine(&root);

        // What the config layer persists for the pane's opt-in POST:
        // {telemetry: {qualification: {enabled, classes, health_tier,
        //  transmit: {enabled}}}} — serialized as TOML, then re-read as
        // the JSON view of the [telemetry] table (refresh_consent's exact
        // conversion path).
        let persisted: toml::Table = toml::from_str(
            "[telemetry.qualification]\nenabled = true\n\
             classes = [\"boot_witness\", \"fault\"]\nhealth_tier = 2\n\
             [telemetry.qualification.transmit]\nenabled = true\n",
        )
        .unwrap();
        // The [telemetry] table itself — what refresh_consent hands us after
        // `config_cache.snapshot().get("telemetry")`.
        let telemetry_table = persisted.get("telemetry").cloned().unwrap();
        let json = serde_json::to_value(&telemetry_table).unwrap();
        refresh_consent_from_value(&json);
        let (c, err) = consent_snapshot();
        assert_eq!(err, None, "the admitted payload must parse clean");
        assert!(c.collect_enabled);
        assert_eq!(c.classes, vec!["boot_witness".to_string(), "fault".to_string()]);
        assert_eq!(c.health_tier, 2);
        assert!(c.transmit_enabled);
        assert!(c.route_exposed(), "collect+transmit consented exposes the route");
        // Engine consent == the parser's own derivation (one law).
        let expected = TelemetryConsent::parse(
            &json.get("qualification").cloned().unwrap(),
        )
        .unwrap();
        assert_eq!(c.collect_enabled, expected.collect_enabled);
        assert_eq!(c.classes, expected.classes);
        assert_eq!(c.health_tier, expected.health_tier);
        assert_eq!(c.transmit_enabled, expected.transmit_enabled);

        // The pane's disable-all POST (transmit ABSENT = parser default
        // OFF; the config law REPLACES the section, so no stale transmit).
        let disable_all: toml::Table = toml::from_str(
            "[telemetry.qualification]\nenabled = false\nclasses = []\nhealth_tier = 0\n",
        )
        .unwrap();
        let json = serde_json::to_value(disable_all.get("telemetry").cloned().unwrap()).unwrap();
        refresh_consent_from_value(&json);
        let (c, err) = consent_snapshot();
        assert_eq!(err, None);
        assert!(!c.collect_enabled, "disable-all turns collect off");
        assert!(!c.transmit_enabled, "no stale transmit survives the replace law");
        assert!(!c.route_exposed());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_gates_on_consent_and_signs_verifiably() {
        let _engine = engine_lock();
        let root = temp_root("record");
        reset_engine(&root);
        assert!(record("boot_witness", serde_json::json!({"admission": "route_admitted_mining"})).is_err());
        enable_collect(&["boot_witness"], 0, false);
        // (wave-11 test-debt) surface the refusal string: a one-off 2026-10-13
        // full-suite failure of exactly this assert left no diagnostic because
        // is_ok() hides the Err. No behavior change.
        assert!(
            record("boot_witness", serde_json::json!({"admission": "route_admitted_mining"}))
                .map_err(|e| e.to_string())
                .is_ok(),
            "record(boot_witness) refused: {:?}",
            record("boot_witness", serde_json::json!({"admission": "route_admitted_mining"})).err()
        );
        let rows = rows_since("boot_witness", 0);
        assert_eq!(rows.len(), 1);
        let pubkey = VerifyingKey::from(ENGINE.lock().unwrap().key.as_ref().unwrap());
        rows[0].verify(&pubkey).expect("row verifies under the device receipt key");
        // Spool file published atomically.
        assert!(root.join("boot_witness/000000000001.json").exists());
        // 1-per-boot law.
        assert!(record("boot_witness", serde_json::json!({"admission": "route_admitted_mining"})).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn strict_envelope_parse_rejects_unknown_fields() {
        let _engine = engine_lock();
        let root = temp_root("strict");
        reset_engine(&root);
        enable_collect(&["fault"], 0, false);
        record("fault", serde_json::json!({"source": "t", "event": 1, "disposition": "noted"})).ok();
        let rows = rows_since("fault", 0);
        let raw = serde_json::to_value(&rows[0]).unwrap();
        let mut rogue = raw.clone();
        rogue["rogue_field"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ReceiptEnvelope>(rogue).is_err());
        assert!(serde_json::from_value::<ReceiptEnvelope>(raw).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn export_pack_signs_and_tamper_fails() {
        let _engine = engine_lock();
        let root = temp_root("pack");
        reset_engine(&root);
        enable_collect(&["boot_witness"], 0, false);
        record("boot_witness", serde_json::json!({"admission": "route_admitted_mining"})).ok();
        let payload = EvidencePackPayload {
            schema: RECEIPT_SCHEMA,
            profile: EVIDENCE_PACK_PROFILE.to_string(),
            kind: "device".to_string(),
            created_unix: 1,
            board_targets: board_targets(),
            rows: all_rows(),
            coverage: coverage(),
            attestation: ATTESTATION_SENTENCE.to_string(),
        };
        let key = ENGINE.lock().unwrap().key.clone().unwrap();
        let pack = EvidencePack::sign(payload, &key).expect("pack");
        let vk = VerifyingKey::from(&key);
        pack.verify(&vk).expect("verify");
        let mut tampered = pack.clone();
        tampered.payload["rows"][0]["unix"] = serde_json::json!(9);
        assert!(tampered.verify(&vk).is_err());
        // No device identifier in the pack text (pid-keyed only).
        let text = serde_json::to_string(&pack).unwrap();
        assert!(text.contains("receipt_pid"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn canonical_json_is_the_python_contract() {
        let _engine = engine_lock();
        assert_eq!(
            canonical_json(&serde_json::json!({"b": 1, "a": [true, null, "x"], "n": {"z": "y"}})),
            r#"{"a":[true,null,"x"],"b":1,"n":{"z":"y"}}"#
        );
    }

    #[test]
    fn bands_quantize_per_r6() {
        let _engine = engine_lock();
        assert_eq!(band_watts(1234.0), 1200);
        assert_eq!(band_temp(61.5), 60);
        assert_eq!(band_hashrate(86.0, 100.0), 18);
        assert_eq!(band_count(7), "1-9");
    }

    /// Golden parity with the SIM device grammar: one wire row must parse
    /// identically on both sides with identical canonical signing bytes.
    #[test]
    fn golden_envelope_matches_fleet_sim_grammar() {
        let _engine = engine_lock();
        let sim_row = dcent_fleet_sim::telemetry::ReceiptEnvelope {
            schema: dcent_fleet_sim::telemetry::RECEIPT_SCHEMA,
            profile: dcent_fleet_sim::telemetry::RECEIPT_PROFILE.to_string(),
            class: "boot_witness".to_string(),
            seq: 3,
            unix: 1_700_000_003,
            board_target: "am2-s19jpro".to_string(),
            hardware_recipe: "board-default".to_string(),
            image: dcent_fleet_sim::telemetry::ImageLeg {
                version: "0.9.0".to_string(),
                manifest_sha256: "ab".repeat(32),
                daemon_sha256: "cd".repeat(32),
            },
            uptime_s: 21,
            receipt_pid: "ee".repeat(16),
            payload: serde_json::json!({"admission": "route_admitted_mining"}),
            sig: "00".repeat(64),
        };
        let wire = serde_json::to_value(&sim_row).unwrap();
        let api_side: ReceiptEnvelope =
            serde_json::from_value(wire).expect("sim row parses on the daemon side");
        assert_eq!(api_side.signing_bytes(), sim_row.signing_bytes());
    }

    /// update_transition emission helper carries the verbatim refusal
    /// literal (route-contract field evidence, R6 §1.2).
    #[test]
    fn update_transition_carries_verbatim_refusal() {
        let _engine = engine_lock();
        let root = temp_root("upd");
        reset_engine(&root);
        enable_collect(&["update_transition"], 0, false);
        record_update_transition(
            "refused",
            "refused",
            "route_contract_refusal",
            "exact installed board",
            "0.9.0",
            "1.0.0",
        );
        let rows = rows_since("update_transition", 0);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].payload.get("refusal_message").and_then(|v| v.as_str()),
            Some("exact installed board")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    // -----------------------------------------------------------------
    //  / W9-D — G2 (pubkey surface), G3 (thermal fault leg),
    // G4 (measured tier-0 window).
    // -----------------------------------------------------------------

    /// G2: the device receipt PUBLIC key is exposed, hex-shaped, and
    /// matches the engine's actual verifying key (what a receiver needs
    /// for the single-signer leg). The private half never appears.
    #[test]
    fn device_receipt_pubkey_hex_is_the_public_half() {
        let _engine = engine_lock();
        let root = temp_root("pub");
        reset_engine(&root);
        let hex = device_receipt_pubkey_hex();
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        let vk = VerifyingKey::from(ENGINE.lock().unwrap().key.as_ref().unwrap());
        assert_eq!(hex, lower_hex_for_test(&vk));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn lower_hex_for_test(vk: &VerifyingKey) -> String {
        vk.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// G3: the thermal step never fires in band, opens at hot and at
    /// dangerous, holds through hysteresis, resolves only below target.
    #[test]
    fn thermal_step_opens_holds_and_resolves_honestly() {
        let _engine = engine_lock();
        let th = ThermalThresholds { target_c: 55.0, hot_c: 65.0, dangerous_c: 75.0 };
        // Success paths: in-band, or no real sensor reading → NOTHING.
        assert_eq!(thermal_step(None, Some(54.9), &th), ThermalStep::None);
        assert_eq!(thermal_step(None, None, &th), ThermalStep::None);
        assert_eq!(
            thermal_step(Some(ThermalFaultLevel::Hot), None, &th),
            ThermalStep::None,
            "a lost sensor reading must not fabricate a resolution"
        );
        // Opens at hot, then dangerous (escalation is a separate row).
        assert_eq!(thermal_step(None, Some(65.0), &th), ThermalStep::Open(ThermalFaultLevel::Hot));
        assert_eq!(
            thermal_step(Some(ThermalFaultLevel::Hot), Some(75.0), &th),
            ThermalStep::Open(ThermalFaultLevel::Dangerous)
        );
        // Holds inside the hysteresis band (hot-1 does NOT resolve).
        assert_eq!(
            thermal_step(Some(ThermalFaultLevel::Hot), Some(64.0), &th),
            ThermalStep::None
        );
        // Resolves only back inside the target band.
        assert_eq!(
            thermal_step(Some(ThermalFaultLevel::Dangerous), Some(54.0), &th),
            ThermalStep::Resolved
        );
    }

    /// G3: thresholds come from the operator's live [thermal] table with
    /// the thermal-loop profile as fallback — never invented numbers.
    #[test]
    fn thermal_thresholds_parse_operator_table_and_fallback() {
        let _engine = engine_lock();
        let th = ThermalThresholds::from_config_table(&serde_json::json!({
            "target_temp_c": 60, "hot_temp_c": 70, "dangerous_temp_c": 80
        }));
        assert_eq!(th, ThermalThresholds { target_c: 60.0, hot_c: 70.0, dangerous_c: 80.0 });
        // Absent table → the crate profile defaults (what the loop uses).
        assert_eq!(
            ThermalThresholds::from_config_table(&serde_json::Value::Null),
            ThermalThresholds::default()
        );
        // Garbage keys fall back per-key, never panic.
        let th = ThermalThresholds::from_config_table(&serde_json::json!({
            "hot_temp_c": "not-a-number"
        }));
        assert_eq!(th.hot_c, ThermalThresholds::default().hot_c);
    }

    /// G3 end-to-end through the engine: a real hot reading emits ONE
    /// open fault row that verifies and BLOCKS eligibility semantics
    /// (disposition without "resolved"); recovery emits exactly one
    /// resolved row; a steady in-band run emits NOTHING.
    #[test]
    fn thermal_observation_emits_open_and_resolved_only_on_real_conditions() {
        let _engine = engine_lock();
        let root = temp_root("thermal");
        reset_engine(&root);
        enable_collect(&["fault"], 0, false);
        let th = ThermalThresholds { target_c: 55.0, hot_c: 65.0, dangerous_c: 75.0 };
        // Steady in-band: silence (the anti-over-eager law).
        observe_thermal_fault(Some(60.0), &th);
        assert!(rows_since("fault", 0).is_empty());
        // Real hot reading → one open row.
        observe_thermal_fault(Some(66.0), &th);
        let rows = rows_since("fault", 0);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].payload.get("event").and_then(|v| v.as_str()), Some("board_temp_hot"));
        assert_eq!(rows[0].payload.get("disposition").and_then(|v| v.as_str()), Some("open"));
        assert_eq!(
            rows[0].payload.get("source").and_then(|v| v.as_str()),
            Some("thermal_supervisor")
        );
        let pubkey = VerifyingKey::from(ENGINE.lock().unwrap().key.as_ref().unwrap());
        rows[0].verify(&pubkey).expect("fault row verifies under the device receipt key");
        // Holding inside hysteresis: no duplicate rows.
        observe_thermal_fault(Some(64.0), &th);
        assert_eq!(rows_since("fault", 0).len(), 1);
        // Escalation to dangerous: a second, separate row.
        observe_thermal_fault(Some(76.0), &th);
        let rows = rows_since("fault", 0);
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[1].payload.get("event").and_then(|v| v.as_str()),
            Some("board_temp_dangerous")
        );
        // Recovery below target: one resolved row (clears the count).
        observe_thermal_fault(Some(50.0), &th);
        let rows = rows_since("fault", 0);
        assert_eq!(rows.len(), 3);
        let disposition = rows[2].payload.get("disposition").and_then(|v| v.as_str()).unwrap();
        assert!(disposition.contains("resolved"), "resolution must carry the clear marker");
        // And stays quiet afterwards.
        observe_thermal_fault(Some(50.0), &th);
        assert_eq!(rows_since("fault", 0).len(), 3);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// G3 negative: without fault-class consent nothing is emitted even
    /// at dangerous temperatures (record refuses non-consented classes).
    #[test]
    fn thermal_observation_is_consent_gated() {
        let _engine = engine_lock();
        let root = temp_root("thermal-noconsent");
        reset_engine(&root);
        // Only boot_witness consented — fault class NOT in the list.
        enable_collect(&["boot_witness"], 0, false);
        let th = ThermalThresholds { target_c: 55.0, hot_c: 65.0, dangerous_c: 75.0 };
        observe_thermal_fault(Some(90.0), &th);
        assert!(rows_since("fault", 0).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// G4: the tier-0 payload carries measured, banded window values —
    /// never the old constants (boots:1, "1-9", throttle_events:0).
    #[test]
    fn tier0_payload_is_measured_and_banded() {
        let _engine = engine_lock();
        let p = tier0_window_payload(86_400, 5 * 3600 + 1800, 2, 1, Some(64));
        assert_eq!(p.get("window_h").and_then(|v| v.as_u64()), Some(24));
        assert_eq!(p.get("boots").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(
            p.get("mining_uptime_h_band").and_then(|v| v.as_str()),
            Some("1-9"),
            "5.5 h of measured mining time bands to 1-9"
        );
        assert_eq!(p.get("throttle_events").and_then(|v| v.as_u64()), Some(2));
        assert_eq!(p.get("temp_peak_band").and_then(|v| v.as_str()), Some("64C"));
        assert_eq!(p.get("hw_error_count_band").and_then(|v| v.as_str()), Some("0"));
        // A device up longer than the window reports 0 boots in it.
        let p = tier0_window_payload(86_400, 0, 0, 0, None);
        assert_eq!(p.get("boots").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(
            p.get("temp_peak_band").and_then(|v| v.as_str()),
            Some("absent"),
            "no real reading inside the window renders absent, never a fabricated 0C"
        );
        assert_eq!(
            p.get("mining_uptime_h_band").and_then(|v| v.as_str()),
            Some("0"),
            "zero measured mining hours band to 0"
        );
        // Banding law: 12 h measured → "10-99" (order of magnitude).
        let p = tier0_window_payload(86_400, 12 * 3600, 0, 1, Some(60));
        assert_eq!(p.get("mining_uptime_h_band").and_then(|v| v.as_str()), Some("10-99"));
    }

    /// G4: the window accumulator counts mining seconds, temp-peak bands,
    /// and ONLY rising crossings of the hot threshold.
    #[test]
    fn health_window_accumulator_measures_rising_crossings() {
        let _engine = engine_lock();
        let th = ThermalThresholds { target_c: 55.0, hot_c: 65.0, dangerous_c: 75.0 };
        accumulate_health_window(true, Some(60.0), &th);
        accumulate_health_window(true, Some(70.0), &th); // rising crossing → 1
        accumulate_health_window(false, Some(68.0), &th); // still hot: no new event
        accumulate_health_window(true, Some(64.0), &th); // fell below: no event
        accumulate_health_window(true, Some(66.0), &th); // rises again → 2
        let snapshot = ENGINE.lock().map(|e| {
            (e.window_mining_s, e.window_throttle_events, e.window_temp_peak_band_c)
        }).unwrap();
        assert_eq!(snapshot, (4 * SAMPLER_INTERVAL_S, 2, Some(70)));
    }

    /// G4 privacy: the persisted window state carries bands, not raw
    /// temps, and the emitted row passes the NEVER-IN sweep + the
    /// payload-scoped tier-0 size bound (512 B on the class payload).
    #[test]
    fn tier0_row_is_never_in_clean_and_bound() {
        let _engine = engine_lock();
        let root = temp_root("tier0");
        reset_engine(&root);
        enable_collect(&["mining_health"], 0, false);
        let payload = tier0_window_payload(86_400, 7 * 3600, 1, 1, Some(72));
        record("mining_health", payload).expect("tier-0 row records");
        let rows = rows_since("mining_health", 0);
        assert_eq!(rows.len(), 1);
        rows[0].validate().expect("NEVER-IN sweep + shape pass");
        let payload_bytes = serde_json::to_string(&rows[0].payload).unwrap();
        assert!(payload_bytes.len() <= 512, "tier-0 payload bound: {payload_bytes}");
        // Oversized payload is refused (fail-closed, never truncated).
        let mut fat = tier0_window_payload(86_400, 0, 0, 0, None);
        fat["padding"] = serde_json::json!("x".repeat(600));
        assert!(record("mining_health", fat).is_err(), "oversized payload refused");
        let _ = std::fs::remove_dir_all(&root);
    }
}
