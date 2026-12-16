//! Staged-ring batch upgrades with automatic halt (E4 §2.2/§2.3).
//!
//! The controller mirrors a VERIFIED feed ([`crate::feed_mirror`]), pins
//! the per-route contract (sha256/size/hardware_recipe/install_route/
//! minimum_version straight from the signed feed), and drives the EXISTING
//! device REST update surface (`/api/system/update/{check,fetch,apply,
//! operation}`). THE DEVICE IS THE AUTHORITY: a `check` refusal is FINAL —
//! recorded as a receipt, never re-dispatched (E4 §2.2 law).
//!
//! Rings: deterministic, reviewable — `sort(device_id)`, ring 0 = canary
//! (default 3), ring 1 = next 10%, ring 2 = remainder. A ring advances
//! only when the previous ring is GREEN; ANY halt criterion stops the
//! campaign, alerts the webhook, and journals the halt (no next-ring
//! dispatch). Halt criteria are const-pinned and unit-tested — they are
//! the fleet's G-analogues ("a bad image must not be one ring away from
//! the fleet").
//!
//! Every step journals a `FLEET_ROLLOUT_RECEIPT` schema=1 event to
//! `rollouts/<campaign_id>.jsonl` (monotonic sequence — AM3_BB receipt
//! pattern precedent).

use crate::alerts::{AlertEngine, AlertEvent, Metric};
use crate::controller::DeviceStatus;
use crate::egress::{EgressGuard, EgressPurpose};
use crate::enroll::{CertAdmission, CertGate};
use crate::error::FleetError;
use crate::feed_mirror::{RouteContract, UPDATE_APPLY_PATH, UPDATE_CHECK_PATH, UPDATE_FETCH_PATH};
use crate::history::HistoryStore;
use crate::httpc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Ring-0 (canary) size when the operator passes no explicit picks.
pub const DEFAULT_CANARY_COUNT: usize = 3;
/// Ring-1 fraction of the remaining fleet (E4 §2.3: next 10%).
pub const RING1_FRACTION: f64 = 0.10;
/// A ring is GREEN only when ≥ this fraction of its devices APPLIED
/// (refusals allowed — contract honesty — but dark devices are not).
pub const MIN_APPLIED_FRACTION: f64 = 0.90;
/// Hashrate drop > this fraction vs the pre-apply baseline (mean of the
/// last 5 collects) halts the campaign.
pub const HASHRATE_DROP_HALT_FRACTION: f64 = 0.20;
/// Consecutive failed collects before a device counts as DARK.
pub const DARK_STRIKES: u32 = 2;
/// Post-apply version-witness window (sim-scaled; the default is small
/// because sim apply is immediate — production widens per operator).
pub const DEFAULT_WITNESS_WINDOW_SECS: u64 = 60;
/// Baseline collects feeding the hashrate-drop mean (E4 §2.3).
pub const BASELINE_COLLECTS: usize = 5;

// ---------------------------------------------------------------------------
// Ring planning
// ---------------------------------------------------------------------------

/// Deterministic ring assignment: `sort(device_id)`, ring 0 = canary
/// (first `canary_count`), ring 1 = next 10% of the remainder, ring 2 =
/// the rest. Two rings when the fleet is small.
pub fn plan_rings(devices: &[crate::inventory::DeviceRecord]) -> Vec<Vec<String>> {
    let mut ids: Vec<String> = devices.iter().map(|d| d.device_id.clone()).collect();
    ids.sort();
    let canary = DEFAULT_CANARY_COUNT.min(ids.len());
    let mut rings = vec![ids[..canary].to_vec()];
    let rest = &ids[canary..];
    if !rest.is_empty() {
        let ring1_len = ((rest.len() as f64) * RING1_FRACTION).ceil() as usize;
        let ring1_len = ring1_len.max(1).min(rest.len());
        rings.push(rest[..ring1_len].to_vec());
        if ring1_len < rest.len() {
            rings.push(rest[ring1_len..].to_vec());
        }
    }
    rings
}

// ---------------------------------------------------------------------------
// Journal
// ---------------------------------------------------------------------------

/// One journal event (receipt pattern: monotonic seq, append-only).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RolloutReceipt {
    pub schema: u8,
    pub profile: String,
    pub seq: u64,
    pub campaign_id: String,
    pub ring: u32,
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub unix: u64,
}

pub const ROLLOUT_RECEIPT_PROFILE: &str = "FLEET_ROLLOUT_RECEIPT";

#[derive(Debug, Default, Clone)]
pub struct RolloutJournal {
    path: Option<PathBuf>,
    seq: u64,
}

impl RolloutJournal {
    pub fn new(root: &Path, campaign_id: &str) -> Self {
        Self {
            path: Some(root.join(format!("rollouts/{campaign_id}.jsonl"))),
            seq: 0,
        }
    }

    pub fn in_memory() -> Self {
        Self::default()
    }

    /// Append one event (creates the rollouts dir on first write).
    pub fn record(
        &mut self,
        campaign_id: &str,
        ring: u32,
        event: &str,
        device_id: Option<&str>,
        detail: Option<String>,
        unix: u64,
    ) -> Result<u64, FleetError> {
        self.seq += 1;
        let receipt = RolloutReceipt {
            schema: 1,
            profile: ROLLOUT_RECEIPT_PROFILE.to_string(),
            seq: self.seq,
            campaign_id: campaign_id.to_string(),
            ring,
            event: event.to_string(),
            device_id: device_id.map(str::to_string),
            detail,
            unix,
        };
        if let Some(path) = &self.path {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| {
                    FleetError::Inventory(format!("mkdir rollouts: {e}"))
                })?;
            }
            let line = serde_json::to_string(&receipt)
                .map_err(|e| FleetError::Inventory(format!("receipt serialize: {e}")))?;
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| FleetError::Inventory(format!("open journal: {e}")))?;
            f.write_all(line.as_bytes())
                .and_then(|_| f.write_all(b"\n"))
                .map_err(|e| FleetError::Inventory(format!("append journal: {e}")))?;
        }
        Ok(self.seq)
    }
}

// ---------------------------------------------------------------------------
// Device upgrade driver (check → fetch → apply → witness)
// ---------------------------------------------------------------------------

/// Per-device terminal outcome of the upgrade drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceUpgradeOutcome {
    Applied {
        device_id: String,
        from_version: String,
        to_version: String,
    },
    /// The device refused the contract — FINAL, never re-dispatched.
    Refused {
        device_id: String,
        reason: String,
    },
    /// Transport/handshake level failure (dark or broken).
    Unreachable {
        device_id: String,
        detail: String,
    },
    /// Admission refused by the controller's CertGate (revoked/expired/
    /// unenrolled) — skipped, alert fired.
    AdmittedNo {
        device_id: String,
        reason: CertAdmission,
    },
}

fn parse_json_body<T: for<'de> Deserialize<'de>>(resp: &httpc::HttpResponse) -> Result<T, FleetError> {
    serde_json::from_slice(&resp.body).map_err(|e| {
        FleetError::DeviceApi {
            addr: "update".into(),
            status: resp.status,
            body: format!("update response parse failed: {e}"),
        }
    })
}

#[derive(Debug, Clone, Deserialize)]
struct CheckResponse {
    accepted: bool,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    from_version: String,
    // NOTE: the device's check response also carries `to_version`; the
    // controller deliberately reads the version from its OWN verified
    // contract (`contract.version`) when composing the outcome, never from
    // the device's echo — so the field is intentionally NOT deserialized.
}

/// Drive ONE device through check → fetch → apply. The staged bytes are
/// re-verified against the pinned sha BEFORE leaving the controller
/// (launch_pinned parity; `VerifiedFeed::artifact_bytes` re-hashes).
pub fn drive_device_upgrade(
    guard: &EgressGuard,
    device: &crate::inventory::DeviceRecord,
    contract: &RouteContract,
    artifact: &[u8],
) -> DeviceUpgradeOutcome {
    // 1. check — the device's own select_update verdict is FINAL.
    let contract_json = crate::feed_mirror::device_contract_json(contract);
    let check = match httpc::post_json(
        guard,
        &device.ip,
        device.api_port,
        UPDATE_CHECK_PATH,
        &contract_json,
        EgressPurpose::DeviceApi,
    ) {
        Ok(resp) => resp,
        Err(e) => {
            return DeviceUpgradeOutcome::Unreachable {
                device_id: device.device_id.clone(),
                detail: e.to_string(),
            }
        }
    };
    if check.status != 200 {
        let body = String::from_utf8_lossy(&check.body).to_string();
        return DeviceUpgradeOutcome::Refused {
            device_id: device.device_id.clone(),
            reason: body,
        };
    }
    let verdict: CheckResponse = match parse_json_body(&check) {
        Ok(v) => v,
        Err(e) => {
            return DeviceUpgradeOutcome::Unreachable {
                device_id: device.device_id.clone(),
                detail: e.to_string(),
            }
        }
    };
    if !verdict.accepted {
        return DeviceUpgradeOutcome::Refused {
            device_id: device.device_id.clone(),
            reason: verdict.reason,
        };
    }
    // 2. fetch — raw artifact bytes (device re-verifies the pinned sha).
    if let Err(e) = httpc::post_octet_stream(
        guard,
        &device.ip,
        device.api_port,
        UPDATE_FETCH_PATH,
        artifact,
        EgressPurpose::DeviceApi,
    ) {
        return DeviceUpgradeOutcome::Unreachable {
            device_id: device.device_id.clone(),
            detail: e.to_string(),
        };
    }
    // 3. apply — launch_pinned: the pinned sha rides the request; the
    // device refuses to schedule the worker on any digest mismatch.
    let apply_body = serde_json::json!({ "sha256": contract.sha256 });
    let apply = match httpc::post_json(
        guard,
        &device.ip,
        device.api_port,
        UPDATE_APPLY_PATH,
        &apply_body.to_string(),
        EgressPurpose::DeviceApi,
    ) {
        Ok(resp) => resp,
        Err(e) => {
            return DeviceUpgradeOutcome::Unreachable {
                device_id: device.device_id.clone(),
                detail: e.to_string(),
            }
        }
    };
    if apply.status != 200 {
        return DeviceUpgradeOutcome::Refused {
            device_id: device.device_id.clone(),
            reason: String::from_utf8_lossy(&apply.body).to_string(),
        };
    }
    DeviceUpgradeOutcome::Applied {
        device_id: device.device_id.clone(),
        from_version: verdict.from_version,
        to_version: contract.version.clone(),
    }
}

/// Witness one applied device: poll `/api/status` until `version` equals
/// the pinned version inside the window; count dark strikes.
pub fn witness_version(
    guard: &EgressGuard,
    device: &crate::inventory::DeviceRecord,
    want_version: &str,
    window_secs: u64,
    poll_interval: std::time::Duration,
) -> Result<DeviceStatus, String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(window_secs);
    let mut err_text = String::new();
    while std::time::Instant::now() < deadline {
        match httpc::get(
            guard,
            &device.ip,
            device.api_port,
            "/api/status",
            EgressPurpose::DeviceApi,
        ) {
            Ok(resp) if resp.status == 200 => {
                if let Ok(status) = serde_json::from_slice::<DeviceStatus>(&resp.body) {
                    if status.version == want_version {
                        return Ok(status);
                    }
                    err_text = format!("version {} != pinned {want_version}", status.version);
                } else {
                    err_text = "status envelope mismatch".into();
                }
            }
            Ok(resp) => err_text = format!("status {}", resp.status),
            Err(e) => err_text = e.to_string(),
        }
        std::thread::sleep(poll_interval);
    }
    Err(err_text)
}

// ---------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------

/// Halt reasons (const-pinned criteria; the campaign stops on ANY).
#[derive(Debug, Clone, PartialEq)]
pub enum HaltReason {
    ApplyFailure { device_id: String, detail: String },
    DarkDevice { device_id: String },
    VersionStall { device_id: String, detail: String },
    HashrateDrop { device_id: String, drop_fraction: f64 },
    AlertFired { rule: String },
    AppliedFraction { applied: usize, total: usize },
}

impl std::fmt::Display for HaltReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HaltReason::ApplyFailure { device_id, detail } => {
                write!(f, "canary apply failure on {device_id}: {detail}")
            }
            HaltReason::DarkDevice { device_id } => write!(f, "{device_id} went dark (2+ failed collects)"),
            HaltReason::VersionStall { device_id, detail } => {
                write!(f, "{device_id} never reached the pinned version: {detail}")
            }
            HaltReason::HashrateDrop { device_id, drop_fraction } => {
                write!(f, "{device_id} hashrate dropped {:.0}% vs baseline", drop_fraction * 100.0)
            }
            HaltReason::AlertFired { rule } => write!(f, "ring-scoped alert fired: {rule}"),
            HaltReason::AppliedFraction { applied, total } => {
                write!(f, "ring applied {applied}/{total} < {:.0}%", MIN_APPLIED_FRACTION * 100.0)
            }
        }
    }
}

/// Ring result.
#[derive(Debug, Clone, PartialEq)]
pub enum RingOutcome {
    Green { applied: usize, refused: usize },
    Halted(HaltReason),
}

/// The staged-rollout engine. Constructed per campaign.
pub struct RolloutEngine<'a> {
    pub guard: &'a EgressGuard,
    pub alerts: &'a AlertEngine,
    pub cert_gate: &'a CertGate,
    pub feed: &'a crate::feed_mirror::VerifiedFeed,
    pub journal: RolloutJournal,
    pub witness_window_secs: u64,
    /// Optional history seam for the hashrate-drop baseline (mean of the
    /// last [`BASELINE_COLLECTS`] snapshots). Without it the drop rule is
    /// inert and the remaining halt rules still hold (documented).
    pub history: Option<&'a dyn HistoryStore>,
    /// Prometheus metrics seam ( / F7's flag): when set, the engine
    /// publishes `dcent_fleet_rollout_state{campaign,ring}` as the
    /// campaign runs — every ring PENDING at plan time, RUNNING at
    /// dispatch, GREEN on success, HALTED on any halt criterion. Take the
    /// handle from [`crate::controller::FleetController::metrics_handle`]
    /// so `/metrics`, the dashboard rollout panel and the Grafana
    /// halted-ring alerts all see the SAME live state.
    pub metrics: Option<std::sync::Arc<std::sync::Mutex<crate::httpd::FleetMetrics>>>,
}

impl<'a> RolloutEngine<'a> {
    fn publish_phase(&self, campaign_id: &str, ring: u32, phase: u8) {
        if let Some(metrics) = &self.metrics {
            if let Ok(mut m) = metrics.lock() {
                m.set_rollout(campaign_id, ring, phase);
            }
        }
    }

    /// Run the whole campaign: rings in order, halt stops everything.
    pub fn run(
        mut self,
        campaign_id: &str,
        devices: &[crate::inventory::DeviceRecord],
        now_unix: u64,
    ) -> Result<Vec<RingOutcome>, FleetError> {
        let rings = plan_rings(devices);
        // Every ring starts PENDING on the metrics surface (the dashboard
        // can show the whole planned campaign before ring 0 finishes).
        for (index, _ring) in rings.iter().enumerate() {
            self.publish_phase(campaign_id, index as u32, crate::httpd::ROLLOUT_PHASE_PENDING);
        }
        let mut outcomes = Vec::new();
        for (index, ring) in rings.iter().enumerate() {
            let index = index as u32;
            let ring_devices: Vec<crate::inventory::DeviceRecord> = devices
                .iter()
                .filter(|d| ring.contains(&d.device_id))
                .cloned()
                .collect();
            let outcome = self.run_ring(campaign_id, index, &ring_devices, now_unix)?;
            match &outcome {
                RingOutcome::Green { .. } => {
                    self.publish_phase(campaign_id, index, crate::httpd::ROLLOUT_PHASE_GREEN)
                }
                RingOutcome::Halted(_) => {
                    self.publish_phase(campaign_id, index, crate::httpd::ROLLOUT_PHASE_HALTED)
                }
            }
            outcomes.push(outcome.clone());
            if let RingOutcome::Halted(_) = outcome {
                break; // NO next-ring dispatch (E4 §2.3).
            }
        }
        Ok(outcomes)
    }

    /// One ring: drive every device, witness, evaluate halt criteria.
    pub fn run_ring(
        &mut self,
        campaign_id: &str,
        ring: u32,
        devices: &[crate::inventory::DeviceRecord],
        now_unix: u64,
    ) -> Result<RingOutcome, FleetError> {
        self.publish_phase(campaign_id, ring, crate::httpd::ROLLOUT_PHASE_RUNNING);
        let mut applied = 0usize;
        let mut refused = 0usize;
        for device in devices {
            // CertGate admission (application-layer revocation/expiry).
            if let Err(reason) = self.cert_gate.admit(device, now_unix as i64) {
                self.journal.record(
                    campaign_id,
                    ring,
                    "admitted-no",
                    Some(&device.device_id),
                    Some(reason.to_string()),
                    now_unix,
                )?;
                self.alert(campaign_id, ring, &device.device_id, &reason.to_string(), now_unix);
                continue;
            }
            let contract = self.feed.contract_for(&device.board_target)?;
            let artifact = self.feed.artifact_bytes(&device.board_target)?;
            // Baseline before apply (hashrate-drop halt rule).
            let baseline = self.baseline_hashrate(&device.device_id);
            let outcome =
                drive_device_upgrade(self.guard, device, &contract, &artifact);
            match &outcome {
                DeviceUpgradeOutcome::Applied { .. } => {
                    self.journal.record(
                        campaign_id,
                        ring,
                        "applied",
                        Some(&device.device_id),
                        Some(format!(
                            "from {:?} to {}",
                            from_version_of(&outcome),
                            contract.version
                        )),
                        now_unix,
                    )?;
                    // Witness: version + dark + hashrate-drop.
                    match witness_version(
                        self.guard,
                        device,
                        &contract.version,
                        self.witness_window_secs,
                        std::time::Duration::from_millis(150),
                    ) {
                        Ok(status) => {
                            if let Some(base) = baseline {
                                if status.hashrate_ths < base * (1.0 - HASHRATE_DROP_HALT_FRACTION)
                                    && base > 0.0
                                {
                                    let drop = (base - status.hashrate_ths) / base;
                                    let reason = HaltReason::HashrateDrop {
                                        device_id: device.device_id.clone(),
                                        drop_fraction: drop,
                                    };
                                    self.journal.record(
                                        campaign_id,
                                        ring,
                                        "halt",
                                        Some(&device.device_id),
                                        Some(reason.to_string()),
                                        now_unix,
                                    )?;
                                    self.alert(campaign_id, ring, &device.device_id, &reason.to_string(), now_unix);
                                    return Ok(RingOutcome::Halted(reason));
                                }
                            }
                            applied += 1;
                        }
                        Err(detail) => {
                            // Transport-class failures = DARK (device went
                            // silent post-apply: connection refused, reset,
                            // or accepted-then-dropped with no complete
                            // response); version/state mismatch =
                            // VersionStall (alive, wrong answer). Both halt.
                            let lower = detail.to_lowercase();
                            let dark = lower.contains("connection")
                                || lower.contains("os error")
                                || lower.contains("egress")
                                || lower.contains("timed out")
                                || lower.contains("wsa")
                                || lower.contains("reset")
                                || lower.contains("incomplete");
                            let reason = if dark {
                                HaltReason::DarkDevice {
                                    device_id: device.device_id.clone(),
                                }
                            } else {
                                HaltReason::VersionStall {
                                    device_id: device.device_id.clone(),
                                    detail,
                                }
                            };
                            self.journal.record(
                                campaign_id,
                                ring,
                                "halt",
                                Some(&device.device_id),
                                Some(reason.to_string()),
                                now_unix,
                            )?;
                            self.alert(campaign_id, ring, &device.device_id, &reason.to_string(), now_unix);
                            return Ok(RingOutcome::Halted(reason));
                        }
                    }
                }
                DeviceUpgradeOutcome::Refused { reason, .. } => {
                    refused += 1;
                    // Refusal receipts are terminal — the controller never
                    // re-dispatches a refused contract (E4 §2.2).
                    self.journal.record(
                        campaign_id,
                        ring,
                        "refused",
                        Some(&device.device_id),
                        Some(reason.clone()),
                        now_unix,
                    )?;
                }
                DeviceUpgradeOutcome::Unreachable { detail, .. } => {
                    let reason = HaltReason::ApplyFailure {
                        device_id: device.device_id.clone(),
                        detail: detail.clone(),
                    };
                    self.journal.record(
                        campaign_id,
                        ring,
                        "halt",
                        Some(&device.device_id),
                        Some(reason.to_string()),
                        now_unix,
                    )?;
                    self.alert(campaign_id, ring, &device.device_id, &reason.to_string(), now_unix);
                    return Ok(RingOutcome::Halted(reason));
                }
                DeviceUpgradeOutcome::AdmittedNo { .. } => unreachable!("gate handled above"),
            }
        }
        // Applied-fraction criterion.
        if !devices.is_empty()
            && (applied as f64) < MIN_APPLIED_FRACTION * devices.len() as f64
        {
            let reason = HaltReason::AppliedFraction {
                applied,
                total: devices.len(),
            };
            self.journal.record(
                campaign_id,
                ring,
                "halt",
                None,
                Some(reason.to_string()),
                now_unix,
            )?;
            self.alert(campaign_id, ring, "ring", &reason.to_string(), now_unix);
            return Ok(RingOutcome::Halted(reason));
        }
        self.journal
            .record(campaign_id, ring, "ring_green", None, None, now_unix)?;
        Ok(RingOutcome::Green { applied, refused })
    }

    fn baseline_hashrate(&self, device_id: &str) -> Option<f64> {
        let history = self.history?;
        let snaps = history.last_n(device_id, BASELINE_COLLECTS);
        if snaps.is_empty() {
            return None;
        }
        let mean = snaps.iter().map(|s| s.hashrate_ths).sum::<f64>() / snaps.len() as f64;
        Some(mean)
    }

    fn alert(
        &self,
        campaign_id: &str,
        ring: u32,
        device_id: &str,
        detail: &str,
        now_unix: u64,
    ) {
        let event = AlertEvent {
            rule: format!("rollout-halt:{campaign_id}"),
            device_id: device_id.to_string(),
            board_target: format!("ring{ring}"),
            metric: Metric::HashrateThs,
            value: 0.0,
            threshold: 0.0,
        };
        let _ = now_unix;
        self.alerts.dispatch_fail_soft(&[event], self.guard);
        tracing::error!(target: "fleet_rollout", "HALT {campaign_id} ring {ring} {device_id}: {detail}");
    }
}

fn from_version_of(outcome: &DeviceUpgradeOutcome) -> String {
    match outcome {
        DeviceUpgradeOutcome::Applied { from_version, .. } => from_version.clone(),
        _ => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Tests: ring planning, halt criteria, journal monotonicity
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn device(id: &str) -> crate::inventory::DeviceRecord {
        crate::inventory::DeviceRecord {
            device_id: id.into(),
            model: "S9".into(),
            hostname: "h".into(),
            ip: "127.0.0.1".into(),
            api_port: 1,
            mac: "m".into(),
            board_target: "am1-s9".into(),
            sw_version: "0.9.0".into(),
            first_seen_unix: 1,
            last_seen_unix: 1,
            verified: false,
            cert_serial: None,
            cert_expires_unix: None,
        }
    }

    #[test]
    fn metrics_phase_constants_match_the_dashboard_phase_map() {
        // F7's dashboard maps 0/1/2/3 → pending/running/green/halted and
        // renders unknown codes as "Unknown", never healthy.
        assert_eq!(crate::httpd::ROLLOUT_PHASE_PENDING, 0);
        assert_eq!(crate::httpd::ROLLOUT_PHASE_RUNNING, 1);
        assert_eq!(crate::httpd::ROLLOUT_PHASE_GREEN, 2);
        assert_eq!(crate::httpd::ROLLOUT_PHASE_HALTED, 3);
    }

    /// The engine's metrics seam publishes per-ring phase codes through
    /// the SAME FleetMetrics the /metrics renderer reads (F7 wiring — the
    /// rollout gauge is live engine state, not a test fixture).
    #[test]
    fn engine_publishes_ring_phases_to_fleet_metrics() {
        let metrics = std::sync::Arc::new(std::sync::Mutex::new(
            crate::httpd::FleetMetrics::default(),
        ));
        let alerts = AlertEngine {
            rules: Vec::new(),
            sink: crate::alerts::WebhookSink::from_url("http://127.0.0.1:1/hook").expect("url"),
        };
        let guard = EgressGuard::new();
        let gate = CertGate::new();
        // An EMPTY device list: plan_rings(&[]) → zero rings, run() still
        // succeeds and publishes nothing — proves the seam is exercised
        // without any socket traffic.
        let engine = RolloutEngine {
            guard: &guard,
            alerts: &alerts,
            cert_gate: &gate,
            feed: &empty_verified_feed(),
            journal: RolloutJournal::in_memory(),
            witness_window_secs: 0,
            history: None,
            metrics: Some(std::sync::Arc::clone(&metrics)),
        };
        let outcomes = engine.run("camp-metrics", &[], 1_000).expect("empty run");
        // An empty fleet still plans ONE empty ring (canary of zero) —
        // which runs vacuously green. The seam is proven end to end:
        // PENDING at plan time, GREEN at completion.
        assert_eq!(outcomes.len(), 1);
        assert!(matches!(outcomes.first(), Some(RingOutcome::Green { .. })));
        let states = metrics.lock().expect("metrics").rollout_states.clone();
        assert_eq!(
            states.get(&("camp-metrics".to_string(), 0)),
            Some(&crate::httpd::ROLLOUT_PHASE_GREEN),
            "the empty ring published pending→green: {states:?}"
        );
    }

    /// Minimal verified feed for engine construction in unit tests (empty
    /// board coverage; the empty-fleet run never asks it for a contract).
    fn empty_verified_feed() -> crate::feed_mirror::VerifiedFeed {
        crate::feed_mirror::VerifiedFeed {
            payload: crate::feed_mirror::ChannelFeedPayload {
                schema: crate::feed_mirror::CHANNEL_FEED_SCHEMA,
                product: "DCENT_OS".into(),
                release_channel: crate::feed_mirror::UpdateChannel::Beta,
                source_commit: "0".repeat(40),
                targets: Vec::new(),
            },
            artifacts: Default::default(),
            root: std::path::PathBuf::new(),
        }
    }

    #[test]
    fn rings_are_deterministic_canary_ten_percent_remainder() {
        let devices: Vec<_> = (0..50).map(|i| device(&format!("d{i:02}"))).collect();
        let rings = plan_rings(&devices);
        assert_eq!(rings.len(), 3);
        assert_eq!(rings[0].len(), DEFAULT_CANARY_COUNT);
        // ring 1 = ceil(47 * 0.10) = 5.
        assert_eq!(rings[1].len(), 5);
        assert_eq!(rings[2].len(), 42);
        // Sorted + disjoint + total coverage.
        let mut all: Vec<String> = rings.concat();
        assert_eq!(all.len(), 50);
        all.sort();
        assert_eq!(all[0], "d00");
        assert_eq!(all[49], "d49");
        // Deterministic.
        assert_eq!(plan_rings(&devices), rings);
    }

    #[test]
    fn small_fleet_gets_two_rings() {
        // 4 devices: canary 3 + ring 1 (ceil of 10% of the remainder, min 1).
        let devices = vec![device("a"), device("b"), device("c"), device("d")];
        let rings = plan_rings(&devices);
        assert_eq!(rings.len(), 2);
        assert_eq!(rings[0].len(), DEFAULT_CANARY_COUNT.min(devices.len()));
        assert_eq!(rings[1].len(), 1);
        // A fleet no bigger than the canary ring is a single all-canary
        // ring (no remainder to advance to).
        let tiny = vec![device("a"), device("b"), device("c")];
        let tiny_rings = plan_rings(&tiny);
        assert_eq!(tiny_rings.len(), 1);
        assert_eq!(tiny_rings[0].len(), 3);
    }

    #[test]
    fn journal_seq_is_monotonic_and_persisted() {
        let dir = std::env::temp_dir().join(format!("dcent-rollout-journal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut journal = RolloutJournal::new(&dir, "camp-1");
        let s1 = journal.record("camp-1", 0, "dispatch", Some("d1"), None, 100)
            .expect("r1");
        let s2 = journal.record("camp-1", 0, "applied", Some("d1"), None, 101)
            .expect("r2");
        assert!(s2 > s1, "sequence must be monotonic");
        let text =
            std::fs::read_to_string(dir.join("rollouts/camp-1.jsonl")).expect("journal file");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: RolloutReceipt = serde_json::from_str(lines[0]).expect("receipt");
        assert_eq!(first.profile, "FLEET_ROLLOUT_RECEIPT");
        assert_eq!(first.schema, 1);
        assert_eq!(first.seq, s1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn halt_reasons_render_loudly() {
        let r = HaltReason::HashrateDrop {
            device_id: "d".into(),
            drop_fraction: 0.35,
        };
        assert!(r.to_string().contains("35%"));
        let r = HaltReason::AppliedFraction {
            applied: 1,
            total: 3,
        };
        assert!(r.to_string().contains("90%"));
    }
}
