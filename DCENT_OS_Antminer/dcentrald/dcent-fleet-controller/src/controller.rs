//! The [`FleetController`] orchestrator: discovery intake → inventory →
//! status collection → alert evaluation/dispatch, plus signed-push
//! composition and fan-out. Everything outbound goes through the egress
//! guard; everything persisted goes through the inventory.

use crate::alerts::{AlertEngine, AlertEvent, StatusScalars};
use crate::discovery::{Announce, DiscoveryListener};
use crate::egress::{EgressGuard, EgressPurpose};
use crate::envelope::SignedConfigPush;
use crate::error::FleetError;
use crate::httpc;
use crate::inventory::{DeviceRecord, Inventory};
use crate::push::{compose_signed_push, fan_out, PushOutcome};
use crate::sign::OperatorSigner;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Controller-wide configuration.
#[derive(Debug, Clone)]
pub struct ControllerConfig {
    /// JSONL inventory persistence path (None = in-memory only).
    pub inventory_path: Option<PathBuf>,
    /// UDP intake port for announce packets (0 = ephemeral).
    pub intake_port: u16,
    /// Operator alert webhook URL (`http://host:port/path`) — the ONLY
    /// non-device destination the egress guard ever permits.
    pub alert_webhook_url: Option<String>,
}

/// Documented device status envelope profile (must match the sim/daemon).
pub const STATUS_PROFILE: &str = "dcentos.fleet-status/v1";

/// Status projection collected from a device's `GET /api/status` (strict
/// struct — the controller keeps its OWN parse of the documented device
/// envelope; unknown fields refused).
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DeviceStatus {
    pub profile: String,
    pub device_id: String,
    pub model: String,
    pub board_target: String,
    pub hostname: String,
    pub ip: String,
    pub api_port: u16,
    pub hashrate_ths: f64,
    pub watts: f64,
    pub temps_c: Vec<f64>,
    pub version: String,
    pub config_fingerprint: String,
    #[serde(default)]
    pub pool_url: String,
    /// A8 curtailment state as reported by the device
    /// (`active`|`entering_sleep`|`sleeping`|`waking`; pre-A8 devices
    /// omit the field and default to `active`).
    #[serde(default)]
    pub curtailment: String,
}

impl DeviceStatus {
    /// Alert-engine projection.
    pub fn scalars(&self) -> StatusScalars {
        StatusScalars {
            hashrate_ths: self.hashrate_ths,
            power_watts: self.watts,
            max_temp_c: self.temps_c.iter().copied().fold(None::<f64>, |acc, t| {
                Some(match acc {
                    Some(m) if m >= t => m,
                    _ => t,
                })
            }),
        }
    }
}

/// The running controller.
pub struct FleetController {
    inventory: Arc<Mutex<Inventory>>,
    listener: Mutex<Option<DiscoveryListener>>,
    ingest_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    pub egress: Arc<EgressGuard>,
    signer: OperatorSigner,
    pub alerts: AlertEngine,
    /// Latest collected status per device (httpd + rollout inputs).
    pub(crate) statuses: Arc<Mutex<BTreeMap<String, DeviceStatus>>>,
    /// Prometheus counters (httpd render input).
    pub(crate) metrics: Arc<Mutex<crate::httpd::FleetMetrics>>,
    /// Optional two-tier JSONL history (E4 §3.1) behind a mutex: the
    /// controller is shared (`&self` everywhere) and the history appends.
    pub(crate) history: Option<Mutex<crate::history::JsonlHistory>>,
    /// T3 telemetry intake (wave 8 / P4, R6): pid-keyed receipt rows
    /// pulled from consented devices through the egress guard. Shared
    /// with the HTTP surface (`/api/fleet/telemetry`).
    pub(crate) telemetry: Arc<Mutex<crate::telemetry::TelemetryIntake>>,
    /// Enrolled device identity public keys (device_id → 64 hex) — the
    /// receipt verification anchors learned at ENROLLMENT (never from an
    /// announce; spoof law). Kept controller-LOCAL: the pid map and these
    /// keys never enter any export.
    pub(crate) device_identity_keys: Arc<Mutex<BTreeMap<String, String>>>,
}

impl FleetController {
    /// Build + start: binds the discovery intake and spawns the
    /// announce→inventory ingest thread.
    pub fn start(
        config: ControllerConfig,
        signer: OperatorSigner,
        alerts: AlertEngine,
    ) -> Result<Self, FleetError> {
        let inventory = match &config.inventory_path {
            Some(path) => Inventory::load(path)?,
            None => Inventory::in_memory(),
        };
        let inventory = Arc::new(Mutex::new(inventory));

        // The sink's authority is the ONLY non-device destination the
        // guard ever permits (alert webhook = operator-configured). If the
        // operator ALSO passed a webhook URL in config, it must agree with
        // the engine's sink — two disagreeing webhook notions is config rot.
        let sink_url = alerts.sink.url();
        if let Some(url) = &config.alert_webhook_url {
            if url != &sink_url {
                return Err(FleetError::Config(format!(
                    "alert_webhook_url {url:?} disagrees with AlertEngine sink {sink_url:?}"
                )));
            }
        }
        let sink_authority = alerts.sink.authority();
        let egress = Arc::new(EgressGuard::new().with_webhook(&sink_authority));

        let (tx, rx) = mpsc::channel::<Announce>();
        let listener = DiscoveryListener::bind_loopback(config.intake_port, tx)?;

        let inv = Arc::clone(&inventory);
        let ingest_alerts = alerts.clone();
        let ingest_egress = Arc::clone(&egress);
        let ingest = std::thread::Builder::new()
            .name("fleet-announce-ingest".to_string())
            .spawn(move || ingest_loop(inv, rx, ingest_alerts, ingest_egress))?;

        Ok(Self {
            inventory,
            listener: Mutex::new(Some(listener)),
            ingest_thread: Mutex::new(Some(ingest)),
            egress,
            signer,
            alerts,
            statuses: Arc::new(Mutex::new(BTreeMap::new())),
            metrics: Arc::new(Mutex::new(crate::httpd::FleetMetrics::default())),
            history: None,
            telemetry: Arc::new(Mutex::new(crate::telemetry::TelemetryIntake::in_memory())),
            device_identity_keys: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    /// Attach a FILE-PERSISTED telemetry intake rooted at `root`
    /// (writes `telemetry/<receipt_pid>.jsonl` beside `rollouts/`).
    pub fn with_telemetry_root(mut self, root: &std::path::Path) -> Self {
        self.telemetry = Arc::new(Mutex::new(crate::telemetry::TelemetryIntake::rooted(root)));
        self
    }

    /// Attach the two-tier JSONL history (E4 §3.1) — collect_status then
    /// appends snapshots for halt baselines and drift reports.
    pub fn with_history(mut self, root: &std::path::Path) -> Self {
        self.history = Some(Mutex::new(crate::history::JsonlHistory::new(root)));
        self
    }

    /// Start the controller HTTP surface (metrics + fleet REST) on
    /// loopback (ephemeral when `port == 0`). Read-only, no writes.
    pub fn start_httpd(&self, port: u16) -> Result<crate::httpd::FleetHttpd, FleetError> {
        crate::httpd::FleetHttpd::spawn(
            port,
            crate::httpd::HttpState {
                inventory: Arc::clone(&self.inventory),
                statuses: Arc::clone(&self.statuses),
                metrics: Arc::clone(&self.metrics),
                egress: Arc::clone(&self.egress),
                telemetry: Arc::clone(&self.telemetry),
            },
        )
    }

    /// The bound announce intake address (hand this to devices).
    pub fn intake_addr(&self) -> Option<std::net::SocketAddr> {
        self.listener
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|l| l.local_addr))
    }

    fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Snapshot of discovered devices.
    pub fn devices(&self) -> Vec<DeviceRecord> {
        match self.inventory.lock() {
            Ok(g) => g.devices(),
            Err(_) => Vec::new(),
        }
    }

    /// Devices matching a board target ("" = all).
    pub fn select(&self, board_target: &str) -> Vec<DeviceRecord> {
        match self.inventory.lock() {
            Ok(g) => g.select(board_target),
            Err(_) => Vec::new(),
        }
    }

    /// Compose a signed push (C2-F1 denylist gate inside).
    pub fn compose_signed_push(
        &self,
        payload: crate::envelope::ConfigPushPayload,
    ) -> Result<SignedConfigPush, FleetError> {
        compose_signed_push(payload, &self.signer)
    }

    /// Fan a signed push out to the selected devices.
    pub fn push(&self, board_target: &str, envelope: &SignedConfigPush) -> Vec<PushOutcome> {
        let devices = self.select(board_target);
        let outcomes = fan_out(&self.egress, &devices, envelope);
        // Metrics enrichment (E4 §3.2).
        if let Ok(mut m) = self.metrics.lock() {
            for o in &outcomes {
                if let Some(device) = devices.iter().find(|d| d.device_id == o.device_id) {
                    m.count_push(&device.board_target, o.accepted);
                }
            }
            m.enrolled_devices = self
                .devices()
                .iter()
                .filter(|d| d.cert_serial.is_some())
                .count();
        }
        outcomes
    }

    /// Deliver a signed configuration operation at most once, including after restart.
    /// Retain the operation ID and its controller-owned journal for the full retry window.
    /// A missing transport reply remains indeterminate. Repeating the same ID never sends again.
    pub fn push_once(
        &self,
        journal: &std::path::Path,
        operation_id: &str,
        device_id: &str,
        envelope: &SignedConfigPush,
    ) -> Result<crate::push_once::Delivery, FleetError> {
        let device = self.devices().into_iter().find(|device| device.device_id == device_id)
            .ok_or_else(|| FleetError::Inventory("unknown device for config operation".into()))?;
        let bytes = serde_json::to_vec(envelope)?;
        let payload = crate::envelope::verify_signed_push(&bytes, &self.signer.verifier())?;
        if !payload.board_targets.contains(&device.board_target) {
            return Err(FleetError::Verification("config operation does not address the device".into()));
        }
        crate::push_once::deliver(journal, operation_id, &device, envelope, &self.egress)
    }

    /// Record a completed enrollment into the inventory (E4 §1.3 step 6):
    /// stamp the leaf serial + expiry onto the device record and persist.
    /// This is the ONLY path that ever sets the certificate fields — an
    /// announce packet can never self-certify a device (spoof law) — and
    /// the ONLY path that sets `verified = true`. The VALIDATED CSR's
    /// identity pubkey is retained controller-locally as the T3 receipt
    /// verification anchor (never exported). When a durable telemetry
    /// root is attached, the anchor is ALSO persisted to
    /// `<root>/enrollment-anchors.json` (controller-local, public halves
    /// only, 0600) so the receipts CLI — and a controller restart — can
    /// still verify receipts (W9-D G1). Persistence failure is fail-soft:
    /// enrollment succeeds, the miss is logged, and the in-memory anchor
    /// still serves the running process.
    pub fn record_enrollment(
        &self,
        receipt: &crate::enroll::EnrollReceipt,
    ) -> Result<(), FleetError> {
        if let Ok(mut keys) = self.device_identity_keys.lock() {
            keys.insert(
                receipt.device_id.clone(),
                receipt.identity_pubkey_hex.clone(),
            );
        }
        if let Ok(intake) = self.telemetry.lock() {
            if let Some(root) = intake.root() {
                if let Err(e) =
                    crate::telemetry::save_anchor(root, &receipt.device_id, &receipt.identity_pubkey_hex)
                {
                    tracing::warn!(
                        target: "fleet_telemetry",
                        device_id = %receipt.device_id,
                        "enrollment anchor persistence failed (receipts CLI will not see this device): {e}"
                    );
                }
            }
        }
        match self.inventory.lock() {
            Ok(mut inv) => inv.set_cert(
                &receipt.device_id,
                &receipt.cert_serial,
                receipt.cert_expires_unix.max(0) as u64,
            ),
            Err(_) => Err(FleetError::Inventory("inventory lock poisoned".into())),
        }
    }

    /// Seed the in-memory enrollment anchors from controller-local
    /// persisted state (W9-D G1: a controller host that attached
    /// `with_telemetry_root` reloads its anchors at startup; the
    /// `dcent-fleet-receipts` CLI drives the same file). The hex is
    /// VALIDATED by parsing it into a verifying key — a malformed anchor
    /// is a refusal, never a silently-trusted key. This grants nothing:
    /// an anchor verifies receipts, it confers no authority.
    pub fn import_enrollment_anchor(
        &self,
        device_id: &str,
        pubkey_hex: &str,
    ) -> Result<(), FleetError> {
        let mut bytes = [0u8; 32];
        if pubkey_hex.len() != 64 {
            return Err(FleetError::Config(format!(
                "identity key for {device_id} must be 64 hex chars"
            )));
        }
        for (i, slot) in bytes.iter_mut().enumerate() {
            let hi = pubkey_hex.as_bytes().get(i * 2).and_then(|b| (*b as char).to_digit(16));
            let lo = pubkey_hex
                .as_bytes()
                .get(i * 2 + 1)
                .and_then(|b| (*b as char).to_digit(16));
            match (hi, lo) {
                (Some(h), Some(l)) => *slot = ((h as u8) << 4) | l as u8,
                _ => {
                    return Err(FleetError::Config(format!(
                        "identity key for {device_id} is not valid hex"
                    )))
                }
            }
        }
        ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|e| FleetError::OperatorKey(format!("bad identity key: {e}")))?;
        if let Ok(mut keys) = self.device_identity_keys.lock() {
            keys.insert(device_id.to_string(), pubkey_hex.to_string());
        }
        Ok(())
    }

    /// Pull T3 receipts from ONE consented device into the intake (R6 §2
    /// B). Requires the device's ENROLLED identity pubkey — a device with
    /// no retained enrollment anchor is skipped (receipts chain to
    /// controller-CA-enrolled keys; sybil cost law).
    pub fn pull_telemetry(&self, device: &DeviceRecord) -> Result<usize, FleetError> {
        let pubkey_hex = self
            .device_identity_keys
            .lock()
            .ok()
            .and_then(|k| k.get(&device.device_id).cloned())
            .ok_or_else(|| {
                FleetError::Config(format!(
                    "device {} has no enrolled identity key — cannot verify receipts",
                    device.device_id
                ))
            })?;
        let mut bytes = [0u8; 32];
        for (i, slot) in bytes.iter_mut().enumerate() {
            let hi = pubkey_hex.as_bytes().get(i * 2).and_then(|b| (*b as char).to_digit(16)).unwrap_or(0) as u8;
            let lo = pubkey_hex.as_bytes().get(i * 2 + 1).and_then(|b| (*b as char).to_digit(16)).unwrap_or(0) as u8;
            *slot = (hi << 4) | lo;
        }
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|e| FleetError::OperatorKey(format!("bad identity key: {e}")))?;
        let mut intake = self
            .telemetry
            .lock()
            .map_err(|_| FleetError::Inventory("telemetry intake poisoned".into()))?;
        intake.pull_device(&self.egress, device, &vk)
    }

    /// Shared handle to the telemetry intake (the HTTP surface + export
    /// packager read this).
    pub fn telemetry_intake(
        &self,
    ) -> Arc<Mutex<crate::telemetry::TelemetryIntake>> {
        Arc::clone(&self.telemetry)
    }

    /// Shared handle to the controller's Prometheus metrics state — the
    /// same object `/metrics` renders. Hand it to
    /// [`crate::rollout::RolloutEngine::metrics`] so a campaign publishes
    /// `dcent_fleet_rollout_state` as it runs (F7's flag: the dashboard
    /// rollout panel and the Grafana halted-ring alerts now get REAL
    /// data instead of honest-empty).
    pub fn metrics_handle(
        &self,
    ) -> Arc<Mutex<crate::httpd::FleetMetrics>> {
        Arc::clone(&self.metrics)
    }

    /// Collect one device's status (guarded GET). Caches the projection
    /// for the HTTP surface and appends a history snapshot when attached.
    pub fn collect_status(&self, device: &DeviceRecord) -> Result<DeviceStatus, FleetError> {
        let status = self.collect_status_raw(device)?;
        if let Ok(mut cache) = self.statuses.lock() {
            cache.insert(device.device_id.clone(), status.clone());
        }
        if let Some(history) = &self.history {
            let snapshot = crate::history::StatusSnapshot {
                collected_unix: Self::now_unix(),
                hashrate_ths: status.hashrate_ths,
                watts: status.watts,
                max_temp_c: status.scalars().max_temp_c,
                version: status.version.clone(),
            };
            if let Ok(mut h) = history.lock() {
                if let Err(e) = crate::history::HistoryStore::append(
                    &mut *h,
                    &device.device_id,
                    &snapshot,
                ) {
                    tracing::warn!(target: "fleet_history", "append failed: {e}");
                }
            }
        }
        Ok(status)
    }

    fn collect_status_raw(&self, device: &DeviceRecord) -> Result<DeviceStatus, FleetError> {
        let resp = httpc::get(
            &self.egress,
            &device.ip,
            device.api_port,
            "/api/status",
            EgressPurpose::DeviceApi,
        )?;
        if resp.status != 200 {
            return Err(FleetError::DeviceApi {
                addr: device.rest_addr(),
                status: resp.status,
                body: String::from_utf8_lossy(&resp.body).to_string(),
            });
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| FleetError::DeviceApi {
                addr: device.rest_addr(),
                status: 200,
                body: format!("status envelope mismatch: {e}"),
            })
            .and_then(|status: DeviceStatus| {
                if status.profile != STATUS_PROFILE {
                    return Err(FleetError::DeviceApi {
                        addr: device.rest_addr(),
                        status: 200,
                        body: format!(
                            "unknown status profile {:?}; expected {STATUS_PROFILE}",
                            status.profile
                        ),
                    });
                }
                Ok(status)
            })
    }

    /// Collect + evaluate + dispatch for every discovered device.
    /// Fail-soft per device; returns the events that fired.
    pub fn evaluate_alerts(&self) -> Vec<AlertEvent> {
        let mut fired = Vec::new();
        for device in self.devices() {
            match self.collect_status(&device) {
                Ok(status) => {
                    fired.extend(self.alerts.evaluate(
                        &device.device_id,
                        &device.board_target,
                        &status.scalars(),
                    ));
                }
                Err(e) => {
                    tracing::warn!(target: "fleet_alerts", "status collect failed for {}: {e}", device.device_id);
                }
            }
        }
        self.alerts.dispatch_fail_soft(&fired, &self.egress);
        fired
    }

    /// Stop background threads (idempotent; tests call this to clean up).
    pub fn stop(&self) {
        if let Ok(mut g) = self.listener.lock() {
            if let Some(mut l) = g.take() {
                l.stop();
            }
        }
        if let Ok(mut g) = self.ingest_thread.lock() {
            if let Some(t) = g.take() {
                let _ = t.join();
            }
        }
    }
}

impl Drop for FleetController {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Announce→inventory ingest ( / R3 §1.4/§1.5): every packet from
/// EITHER transport (loopback JSON unicast or the feature-gated real mDNS
/// listener) flows through the SAME burst-collapse gate and inventory
/// upsert. An enrolled device whose ip/api_port changed raises the
/// `device_readdressed` alert — fail-soft through the operator webhook,
/// exactly like every other alert.
fn ingest_loop(
    inventory: Arc<Mutex<Inventory>>,
    rx: Receiver<Announce>,
    alerts: AlertEngine,
    egress: Arc<EgressGuard>,
) {
    while let Ok(a) = rx.recv() {
        let now = FleetController::now_unix();
        // Lock scope ends at the record upsert — the inventory mutex is
        // NEVER held across the (blocking, fail-soft) webhook dispatch
        // below: discovery must not stall status reads on sink latency.
        let outcome = match inventory.lock() {
            Ok(mut inv) => inv.record(&a, now),
            Err(_) => return, // poisoned — nothing more we can do
        };
        match outcome {
            Ok(recorded) => {
                if let Some(re) = recorded.readdressed {
                    // An ENROLLED device changed its REST address on
                    // the LAN. Discovery metadata is unauthenticated,
                    // so this is surfaced for operator adjudication —
                    // never auto-trusted, never auto-acted-on. Control
                    // traffic stays HMAC/signature-gated regardless.
                    let event = AlertEvent {
                        rule: "device_readdressed".to_string(),
                        device_id: a.device_id.clone(),
                        board_target: a.board_target.clone(),
                        metric: crate::alerts::Metric::HashrateThs,
                        value: 0.0,
                        threshold: 0.0,
                    };
                    tracing::warn!(
                        target: "fleet_discovery",
                        device_id = %a.device_id,
                        from = %format!("{}:{}", re.old_ip, re.old_api_port),
                        to = %format!("{}:{}", re.new_ip, re.new_api_port),
                        "enrolled device re-addressed — operator adjudication required"
                    );
                    alerts.dispatch_fail_soft(&[event], &egress);
                }
            }
            Err(e) => {
                tracing::warn!(target: "fleet_discovery", "inventory record failed: {e}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_scalars_reduce_max_temp_and_survive_empty_temps() {
        let mk = |temps: Vec<f64>| DeviceStatus {
            profile: STATUS_PROFILE.to_string(),
            device_id: "d".into(),
            model: "S9".into(),
            board_target: "am1-s9".into(),
            hostname: "h".into(),
            ip: "127.0.0.1".into(),
            api_port: 1,
            hashrate_ths: 1.0,
            watts: 2.0,
            temps_c: temps,
            version: "0".into(),
            config_fingerprint: "f".into(),
            pool_url: String::new(),
            curtailment: "active".into(),
        };
        assert_eq!(mk(vec![61.0, 70.5, 58.0]).scalars().max_temp_c, Some(70.5));
        assert_eq!(mk(vec![]).scalars().max_temp_c, None);
    }

    #[test]
    fn status_parse_is_strict_about_unknown_fields() {
        let json = r#"{
            "profile":"dcentos.fleet-status/v1",
            "device_id":"d","model":"S9","board_target":"am1-s9","hostname":"h",
            "ip":"127.0.0.1","api_port":1,"hashrate_ths":1.0,"watts":2.0,
            "temps_c":[60.0],"version":"0","config_fingerprint":"f",
            "pool_url":"", "rogue_field": true
        }"#;
        assert!(serde_json::from_str::<DeviceStatus>(json).is_err());
        let clean = json.replace(", \"rogue_field\": true", "");
        assert!(serde_json::from_str::<DeviceStatus>(&clean).is_ok());
    }
}
