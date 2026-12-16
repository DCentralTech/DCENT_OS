//! Controller-local HTTP surface (E4 §3.2/§3.4): `GET /metrics`
//! (Prometheus text, toolbox `serve/metrics.py` shape parity) and
//! `GET /api/fleet/{miners,pool-stats}` serving the EXACT dashboard
//! `fleet.ts` contract (PR-048 backend leg; F7 wires the UI side).
//!
//! Inbound-only, loopback-bind, read-only: the fleet API exposes NO
//! writes — all mutations keep riding signed artifacts. Hand-rolled
//! HTTP/1.1 on `std::net` mirroring `dcent-fleet-sim`'s httpd (std-only
//! discipline; the controller carries no HTTP framework).

use crate::controller::DeviceStatus;
use crate::egress::EgressGuard;
use crate::error::FleetError;
use crate::inventory::{DeviceRecord, Inventory};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Last-seen window for `alive` vs `dead` (E4 §3.4).
pub const ALIVE_WINDOW_SECS: u64 = 90;

/// Rollout ring phase codes for `dcent_fleet_rollout_state{campaign,ring}`
/// (F7 dashboard phase map: pending/running/green/halted; unknown codes
/// render "Unknown", never healthy).
pub const ROLLOUT_PHASE_PENDING: u8 = 0;
pub const ROLLOUT_PHASE_RUNNING: u8 = 1;
pub const ROLLOUT_PHASE_GREEN: u8 = 2;
pub const ROLLOUT_PHASE_HALTED: u8 = 3;

// ---------------------------------------------------------------------------
// Shared state the HTTP thread reads (owned by FleetController)
// ---------------------------------------------------------------------------

/// One metric-family point the engine counts.
#[derive(Debug, Default, Clone)]
pub struct FleetMetrics {
    /// `dcent_fleet_push_total{board_target,result}`.
    pub push_total: BTreeMap<(String, String), u64>,
    /// `dcent_fleet_rollout_state{campaign,ring}` → phase code
    /// (0 = pending, 1 = running, 2 = green, 3 = halted).
    pub rollout_states: BTreeMap<(String, u32), u8>,
    /// `dcent_fleet_enrolled_devices` input.
    pub enrolled_devices: usize,
}

impl FleetMetrics {
    pub fn count_push(&mut self, board_target: &str, accepted: bool) {
        let key = (
            board_target.to_string(),
            if accepted { "accepted" } else { "refused" }.to_string(),
        );
        *self.push_total.entry(key).or_default() += 1;
    }

    pub fn set_rollout(&mut self, campaign: &str, ring: u32, phase: u8) {
        self.rollout_states
            .insert((campaign.to_string(), ring), phase);
    }

    pub fn render(&self, egress: &EgressGuard, inventory_len: usize) -> String {
        let mut out = String::new();
        out.push_str("# TYPE dcent_fleet_enrolled_devices gauge\n");
        out.push_str(&format!(
            "dcent_fleet_enrolled_devices {}\n",
            self.enrolled_devices
        ));
        out.push_str("# TYPE dcent_fleet_egress_refused_total counter\n");
        out.push_str(&format!(
            "dcent_fleet_egress_refused_total {}\n",
            egress.forbidden_attempts().len()
        ));
        out.push_str("# TYPE dcent_fleet_known_devices gauge\n");
        out.push_str(&format!("dcent_fleet_known_devices {inventory_len}\n"));
        let mut pushes: BTreeMap<String, u64> = BTreeMap::new();
        for ((board, result), n) in &self.push_total {
            pushes.insert(format!("{board}/{result}"), *n);
        }
        out.push_str("# TYPE dcent_fleet_push_total counter\n");
        for ((board, result), n) in &self.push_total {
            out.push_str(&format!(
                "dcent_fleet_push_total{{board_target=\"{board}\",result=\"{result}\"}} {n}\n"
            ));
        }
        for ((campaign, ring), phase) in &self.rollout_states {
            out.push_str("# TYPE dcent_fleet_rollout_state gauge\n");
            out.push_str(&format!(
                "dcent_fleet_rollout_state{{campaign=\"{campaign}\",ring=\"{ring}\"}} {phase}\n"
            ));
        }
        out
    }
}

/// Everything the HTTP thread needs to answer.
pub struct HttpState {
    pub inventory: Arc<Mutex<Inventory>>,
    /// Latest collected status per device (collect_status cache).
    pub statuses: Arc<Mutex<BTreeMap<String, DeviceStatus>>>,
    pub metrics: Arc<Mutex<FleetMetrics>>,
    pub egress: Arc<EgressGuard>,
    /// T3 telemetry intake (wave 8 / P4): the read-only
    /// `/api/fleet/telemetry` summary renders from this.
    pub telemetry: Arc<Mutex<crate::telemetry::TelemetryIntake>>,
}

// ---------------------------------------------------------------------------
// fleet.ts contract shapes (exact field names; the dashboard validates them)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct FleetMiner {
    pub id: String,
    pub hostname: String,
    pub ip: String,
    pub model: String,
    pub hashrate_ghs: f64,
    pub temp_c: f64,
    /// NOT in DeviceStatus v1 — typed honestly absent (null).
    pub fan_pwm: Option<u32>,
    pub status: &'static str,
    pub last_seen_ms: u64,
    /// Honest nulls until the device envelope extends (PR-048 note).
    pub pool_target_difficulty: Option<f64>,
    pub achieved_difficulty: Option<f64>,
    /// Trust flag ( / R3 §1.5): false until the enrollment ceremony
    /// — an announce grows the "seen, unverified" list, never trust.
    /// Additive field: pre- dashboard clients ignore it safely.
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetResponse {
    pub generated_at_ms: u64,
    pub miners: Vec<FleetMiner>,
    pub source: &'static str,
    pub source_label: String,
    pub demo: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetPoolRollup {
    pub pool_url: String,
    pub miner_count: usize,
    pub connected_miners: usize,
    pub donating_miners: usize,
    pub shares_submitted: u64,
    pub shares_accepted: u64,
    pub shares_rejected: u64,
    pub shares_unresolved: u64,
    pub jobs_received: u64,
    pub average_difficulty: Option<f64>,
    pub acceptance_rate: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetPoolStats {
    pub miner_count: usize,
    pub connected_miners: usize,
    pub stale_miners: usize,
    pub donating_miners: usize,
    pub shares_submitted: u64,
    pub shares_accepted: u64,
    pub shares_rejected: u64,
    pub shares_unresolved: u64,
    pub pending_submit_dropped: u64,
    pub jobs_received: u64,
    pub failover_switches: u64,
    pub acceptance_rate: Option<f64>,
    pub pools: Vec<FleetPoolRollup>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FleetPoolStatsResponse {
    pub schema: String,
    pub status: String,
    pub source: String,
    pub generated_at_s: u64,
    pub stats: FleetPoolStats,
    pub limitations: Vec<String>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn map_miners(
    devices: &[DeviceRecord],
    statuses: &BTreeMap<String, DeviceStatus>,
    now_unix: u64,
) -> Vec<FleetMiner> {
    devices
        .iter()
        .map(|d| {
            let status = statuses.get(&d.device_id);
            let alive = now_unix.saturating_sub(d.last_seen_unix) <= ALIVE_WINDOW_SECS;
            FleetMiner {
                id: d.device_id.clone(),
                hostname: d.hostname.clone(),
                ip: d.ip.clone(),
                model: d.model.clone(),
                hashrate_ghs: status.map(|s| s.hashrate_ths * 1000.0).unwrap_or(0.0),
                temp_c: status
                    .and_then(|s| s.temps_c.iter().copied().fold(None::<f64>, |acc, t| {
                        Some(match acc {
                            Some(m) if m >= t => m,
                            _ => t,
                        })
                    }))
                    .unwrap_or(0.0),
                fan_pwm: None,
                status: if alive { "alive" } else { "dead" },
                last_seen_ms: now_unix.saturating_sub(d.last_seen_unix) * 1000,
                pool_target_difficulty: None,
                achieved_difficulty: None,
                verified: d.verified,
            }
        })
        .collect()
}

pub(crate) fn map_pool_stats(
    devices: &[DeviceRecord],
    statuses: &BTreeMap<String, DeviceStatus>,
) -> FleetPoolStats {
    // Group by the pool URL reported in device status. Share counters stay
    // 0/absent (DeviceStatus v1 has no share telemetry — declared, not
    // faked; E4 §3.4 honesty rule).
    let mut groups: BTreeMap<String, FleetPoolRollup> = BTreeMap::new();
    let mut connected = 0usize;
    let mut unconfigured = 0usize;
    for d in devices {
        let Some(status) = statuses.get(&d.device_id) else {
            continue;
        };
        if status.pool_url.is_empty() {
            unconfigured += 1;
            continue;
        }
        connected += 1;
        let entry = groups.entry(status.pool_url.clone()).or_insert_with(|| {
            FleetPoolRollup {
                pool_url: status.pool_url.clone(),
                miner_count: 0,
                connected_miners: 0,
                donating_miners: 0,
                shares_submitted: 0,
                shares_accepted: 0,
                shares_rejected: 0,
                shares_unresolved: 0,
                jobs_received: 0,
                average_difficulty: None,
                acceptance_rate: None,
            }
        });
        entry.miner_count += 1;
        entry.connected_miners += 1;
    }
    let mut pools: Vec<FleetPoolRollup> = groups.into_values().collect();
    pools.sort_by(|a, b| a.pool_url.cmp(&b.pool_url));
    FleetPoolStats {
        miner_count: devices.len(),
        connected_miners: connected,
        stale_miners: unconfigured,
        donating_miners: 0,
        shares_submitted: 0,
        shares_accepted: 0,
        shares_rejected: 0,
        shares_unresolved: 0,
        pending_submit_dropped: 0,
        jobs_received: 0,
        failover_switches: 0,
        acceptance_rate: None,
        pools,
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// A running controller HTTP listener.
pub struct FleetHttpd {
    pub addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FleetHttpd {
    /// Bind loopback (ephemeral port when `port == 0`) and serve.
    pub fn spawn(port: u16, state: HttpState) -> Result<Self, FleetError> {
        let listener = TcpListener::bind(("127.0.0.1", port))?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("fleet-httpd".to_string())
            .spawn(move || {
                loop {
                    if thread_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            handle(&mut stream, &state);
                        }
                        Err(ref e)
                            if e.kind() == std::io::ErrorKind::WouldBlock =>
                        {
                            std::thread::sleep(std::time::Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            addr,
            stop,
            thread: Some(thread),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for FleetHttpd {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle(stream: &mut TcpStream, state: &HttpState) {
    let path = match read_request_path(stream) {
        Ok(p) => p,
        Err(_) => {
            let _ = write_response(stream, 400, "Bad Request", b"{\"error\":\"bad request\"}");
            return;
        }
    };
    match path.as_str() {
        "/metrics" => {
            let body = render_metrics(state);
            let _ = write_response(stream, 200, "OK", body.as_bytes());
        }
        "/api/fleet/miners" => {
            let body = render_miners(state);
            let _ = write_response(stream, 200, "OK", body.as_bytes());
        }
        "/api/fleet/pool-stats" => {
            let body = render_pool_stats(state);
            let _ = write_response(stream, 200, "OK", body.as_bytes());
        }
        // T3 telemetry summary (wave 8 / P4, R6 §2 tier 2): read-only
        // per-class counts + eligibility render lines. NEVER a write.
        "/api/fleet/telemetry" => {
            let body = render_telemetry(state);
            let _ = write_response(stream, 200, "OK", body.as_bytes());
        }
        _ => {
            let _ = write_response(stream, 404, "Not Found", b"{\"error\":\"not found\"}");
        }
    }
}

/// Read-only `/api/fleet/telemetry` render: the intake summary plus
/// per-SKU eligibility lines with threshold deltas (C10-F4: sub-threshold
/// n renders as INSUFFICIENT, never a percentage).
fn render_telemetry(state: &HttpState) -> String {
    let intake = match state.telemetry.lock() {
        Ok(i) => i,
        Err(_) => return "{\"error\":\"telemetry intake poisoned\"}".into(),
    };
    let mut summary = intake.summary();
    let mut per_sku = serde_json::Map::new();
    let mut skus: Vec<String> = intake
        .rows()
        .iter()
        .map(|r| r.board_target.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    skus.sort();
    for sku in skus {
        let rollup = crate::telemetry::SkuTelemetryRollup::compute(&sku, intake.rows());
        per_sku.insert(
            sku,
            serde_json::json!({
                "distinct_pids": rollup.distinct_pids,
                "distinct_image_versions": rollup.distinct_image_versions,
                "healthy_boots": rollup.healthy_boots,
                "witnessed_mining_boots": rollup.witnessed_mining_boots,
                "unresolved_safety_faults": rollup.unresolved_safety_faults,
                "t3_eligible": rollup.t3_eligible,
                "render_line": rollup.render_line(),
            }),
        );
    }
    if let Some(obj) = summary.as_object_mut() {
        obj.insert("per_sku".to_string(), serde_json::Value::Object(per_sku));
        obj.insert(
            "skips".to_string(),
            serde_json::to_value(intake.skips()).unwrap_or_default(),
        );
    }
    serde_json::to_string(&summary).unwrap_or_else(|_| "{}".into())
}

fn read_request_path(stream: &mut TcpStream) -> Result<String, ()> {
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .map_err(|_| ())?;
    let mut reader = BufReader::new(stream.try_clone().map_err(|_| ())?);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|_| ())?;
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    // Drain the body bound (read-only surface; no meaningful bodies).
    if method != "GET" {
        return Err(());
    }
    Ok(path.to_string())
}

fn write_response(stream: &mut TcpStream, status: u16, reason: &str, body: &[u8]) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn render_metrics(state: &HttpState) -> String {
    let (devices, statuses) = match (state.inventory.lock(), state.statuses.lock()) {
        (Ok(inv), Ok(st)) => (inv.devices(), st.clone()),
        _ => (Vec::new(), BTreeMap::new()),
    };
    let mut out = String::new();
    for d in &devices {
        let up = statuses.get(&d.device_id).is_some();
        out.push_str("# TYPE dcent_fleet_device_up gauge\n");
        out.push_str(&format!(
            "dcent_fleet_device_up{{device_id=\"{}\",board_target=\"{}\"}} {}\n",
            d.device_id,
            d.board_target,
            if up { 1 } else { 0 }
        ));
        // Trust gauge (R3 §1.5): 0 until the enrollment ceremony stamps
        // the record — Grafana boards can alert on unverified growth.
        out.push_str("# TYPE dcent_fleet_device_verified gauge\n");
        out.push_str(&format!(
            "dcent_fleet_device_verified{{device_id=\"{}\",board_target=\"{}\"}} {}\n",
            d.device_id,
            d.board_target,
            if d.verified { 1 } else { 0 }
        ));
        if let Some(s) = statuses.get(&d.device_id) {
            out.push_str("# TYPE dcent_fleet_hashrate_ths gauge\n");
            out.push_str(&format!(
                "dcent_fleet_hashrate_ths{{device_id=\"{}\"}} {}\n",
                d.device_id, s.hashrate_ths
            ));
            out.push_str("# TYPE dcent_fleet_watts gauge\n");
            out.push_str(&format!(
                "dcent_fleet_watts{{device_id=\"{}\"}} {}\n",
                d.device_id, s.watts
            ));
            if let Some(max) = s.temps_c.iter().copied().fold(None::<f64>, |acc, t| {
                Some(match acc {
                    Some(m) if m >= t => m,
                    _ => t,
                })
            }) {
                out.push_str("# TYPE dcent_fleet_max_temp_c gauge\n");
                out.push_str(&format!(
                    "dcent_fleet_max_temp_c{{device_id=\"{}\"}} {max}\n",
                    d.device_id
                ));
            }
        }
    }
    let extra = match state.metrics.lock() {
        Ok(m) => m.render(&state.egress, devices.len()),
        Err(_) => String::new(),
    };
    out.push_str(&extra);
    out
}

fn render_miners(state: &HttpState) -> String {
    let now = now_secs();
    let (devices, statuses) = match (state.inventory.lock(), state.statuses.lock()) {
        (Ok(inv), Ok(st)) => (inv.devices(), st.clone()),
        _ => (Vec::new(), BTreeMap::new()),
    };
    let resp = FleetResponse {
        generated_at_ms: now * 1000,
        miners: map_miners(&devices, &statuses, now),
        source: "api",
        source_label: "dcent-fleet-controller".to_string(),
        demo: false,
    };
    serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into())
}

fn render_pool_stats(state: &HttpState) -> String {
    let now = now_secs();
    let (devices, statuses) = match (state.inventory.lock(), state.statuses.lock()) {
        (Ok(inv), Ok(st)) => (inv.devices(), st.clone()),
        _ => (Vec::new(), BTreeMap::new()),
    };
    let resp = FleetPoolStatsResponse {
        schema: "dcentos.fleet-pool-stats/v1".into(),
        status: "ok".into(),
        source: "dcent-fleet-controller".into(),
        generated_at_s: now,
        stats: map_pool_stats(&devices, &statuses),
        limitations: vec![
            "share counters are 0: DeviceStatus v1 carries no share telemetry".into(),
            "acceptance_rate is null until share telemetry exists".into(),
        ],
    };
    serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_counter_rendering_parity() {
        let mut m = FleetMetrics::default();
        m.count_push("am1-s9", true);
        m.count_push("am1-s9", true);
        m.count_push("am1-s9", false);
        m.set_rollout("camp-1", 0, 2);
        m.enrolled_devices = 3;
        let guard = EgressGuard::new();
        let text = m.render(&guard, 5);
        assert!(text.contains("dcent_fleet_push_total{board_target=\"am1-s9\",result=\"accepted\"} 2"));
        assert!(text.contains("dcent_fleet_push_total{board_target=\"am1-s9\",result=\"refused\"} 1"));
        assert!(text.contains("dcent_fleet_rollout_state{campaign=\"camp-1\",ring=\"0\"} 2"));
        assert!(text.contains("dcent_fleet_enrolled_devices 3"));
        assert!(text.contains("dcent_fleet_egress_refused_total 0"));
    }

    #[test]
    fn miner_mapping_marks_dead_devices_and_zero_temps_honestly() {
        let now = 1_760_000_000u64;
        let dev = |last_seen: u64| DeviceRecord {
            device_id: "d1".into(),
            model: "S9".into(),
            hostname: "h".into(),
            ip: "127.0.0.1".into(),
            api_port: 1,
            mac: "m".into(),
            board_target: "am1-s9".into(),
            sw_version: "0.9".into(),
            first_seen_unix: now - 500,
            last_seen_unix: last_seen,
            verified: false,
            cert_serial: None,
            cert_expires_unix: None,
        };
        let mut statuses = BTreeMap::new();
        let status = crate::controller::DeviceStatus {
            profile: "dcentos.fleet-status/v1".into(),
            device_id: "d1".into(),
            model: "S9".into(),
            board_target: "am1-s9".into(),
            hostname: "h".into(),
            ip: "127.0.0.1".into(),
            api_port: 1,
            hashrate_ths: 13.5,
            watts: 780.0,
            temps_c: vec![61.0, 58.0],
            version: "0.9".into(),
            config_fingerprint: "f".into(),
            pool_url: "stratum+tcp://pool.example:3333".into(),
            curtailment: "active".into(),
        };
        statuses.insert("d1".into(), status);
        // Last seen 500 s before the observation instant → dead (window 90 s).
        let miners = map_miners(std::slice::from_ref(&dev(now - 500)), &statuses, now);
        assert_eq!(miners[0].status, "dead");
        assert_eq!(miners[0].last_seen_ms, 500_000);
        // Freshly seen → alive, values mapped from DeviceStatus.
        let miners = map_miners(std::slice::from_ref(&dev(now - 10)), &statuses, now);
        assert_eq!(miners[0].status, "alive");
        assert_eq!(miners[0].hashrate_ghs, 13500.0);
        assert_eq!(miners[0].temp_c, 61.0);
        assert_eq!(miners[0].fan_pwm, None, "fan_pwm honestly absent");
        // No collected status at all → zero hashrate/temp rendered honestly
        // (0.0, never invented numbers).
        let empty: BTreeMap<String, DeviceStatus> = BTreeMap::new();
        let miners = map_miners(std::slice::from_ref(&dev(now - 10)), &empty, now);
        assert_eq!(miners[0].hashrate_ghs, 0.0);
        assert_eq!(miners[0].temp_c, 0.0);
        assert_eq!(miners[0].status, "alive");
        // Trust law surfaces per-device: unverified rows say so.
        assert!(!miners[0].verified, "announce-only rows are unverified");
    }

    #[test]
    fn pool_stats_group_by_url_and_zero_counters() {
        let now = 1_760_000_000u64;
        let mk = |id: &str, pool: &str| {
            (
                DeviceRecord {
                    device_id: id.into(),
                    model: "S9".into(),
                    hostname: "h".into(),
                    ip: "127.0.0.1".into(),
                    api_port: 1,
                    mac: "m".into(),
                    board_target: "am1-s9".into(),
                    sw_version: "0.9".into(),
                    first_seen_unix: now,
                    last_seen_unix: now,
                    verified: false,
                    cert_serial: None,
                    cert_expires_unix: None,
                },
                pool.to_string(),
            )
        };
        let (a, pa) = mk("a", "stratum+tcp://one:3333");
        let (b, pb) = mk("b", "stratum+tcp://one:3333");
        let (c, pc) = mk("c", "");
        let devices = vec![a, b, c];
        let statuses: BTreeMap<String, DeviceStatus> = [("a", pa), ("b", pb), ("c", pc)]
            .iter()
            .map(|(id, pool)| {
                (
                    id.to_string(),
                    crate::controller::DeviceStatus {
                        profile: "dcentos.fleet-status/v1".into(),
                        device_id: id.to_string(),
                        model: "S9".into(),
                        board_target: "am1-s9".into(),
                        hostname: "h".into(),
                        ip: "127.0.0.1".into(),
                        api_port: 1,
                        hashrate_ths: 1.0,
                        watts: 1.0,
                        temps_c: vec![60.0],
                        version: "0.9".into(),
                        config_fingerprint: "f".into(),
                        pool_url: pool.clone(),
                        curtailment: "active".into(),
                    },
                )
            })
            .collect();
        let stats = map_pool_stats(&devices, &statuses);
        assert_eq!(stats.pools.len(), 1);
        assert_eq!(stats.pools[0].miner_count, 2);
        assert_eq!(stats.connected_miners, 2);
        assert_eq!(stats.stale_miners, 1);
        assert_eq!(stats.shares_submitted, 0, "declared-absent, not faked");
    }
}
