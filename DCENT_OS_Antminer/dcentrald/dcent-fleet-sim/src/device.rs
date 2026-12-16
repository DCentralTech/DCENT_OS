//! Simulated DCENT_OS miner: REST status/metrics/config-apply + UDP
//! announce + Phase B surfaces (pairing-window enrollment, staged
//! upgrades), one `std::thread` accept-loop per device (mission scope:
//! threads + `std::net::TcpListener`; no async runtime in the simulator).
//!
//! Phase B (E4 §1.3/§2.2): each device owns an Ed25519 identity keypair
//! (`device_id = hex(sha256(pubkey))` — the announce identity law), an
//! optional OPEN PAIRING WINDOW (HMAC-gated; the secret is displayed as
//! a Crockford code on the device surface = surfaced through the handle
//! for tests acting as the operator), an enrolled certificate state, and
//! an upgrade machine with the daemon's refusal semantics.

use crate::announce::{AnnouncePacket, ANNOUNCE_PROFILE, ANNOUNCE_SCHEMA};
use crate::envelope::{
    config_fingerprint, parse_operator_pubkey, verify_signed_push, ApplyRejection, PushSemantics,
};
use crate::error::SimError;
use crate::httpd::{read_request, write_response, Request};
use crate::identity::{
    parse_cert, verify_issue_chain, DeviceIdentity, EnrollRejection, EnrolledState, IssueBody,
    PairingWindow, RenewBody, CsrPayload, SignedCsrEnvelope,
    ENROLL_CSR_PROFILE, ENROLL_ISSUE_PROFILE, ENROLL_RENEW_PROFILE,
};
use crate::telemetry::{ImageLeg, SimTelemetry, EVIDENCE_PACK_PROFILE, RECEIPT_SCHEMA};
use crate::upgrade::{parse_contract, UpgradeMachine};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Zero-egress falsification counters (T3 / R6 §3(f), statement §3).
//
// The sim device's ONLY outbound traffic is the UDP announce to the
// controller intake (pre-existing, loopback/LAN by design). Telemetry
// must add NOTHING: the counters below give tests a machine-checkable
// "the device phoned nothing" assertion with telemetry fully ON.
// ---------------------------------------------------------------------------

static OUTBOUND_TCP_DIALS: AtomicU64 = AtomicU64::new(0);
static ANNOUNCE_UDP_SENDS: AtomicU64 = AtomicU64::new(0);

/// Every outbound TCP dial any sim device has attempted (must stay 0).
pub fn outbound_tcp_dials() -> u64 {
    OUTBOUND_TCP_DIALS.load(Ordering::Relaxed)
}

/// Every UDP announce packet any sim device has sent (the ONE permitted
/// class of device-initiated traffic; telemetry must not move it).
pub fn announce_udp_sends() -> u64 {
    ANNOUNCE_UDP_SENDS.load(Ordering::Relaxed)
}

/// Status envelope profile served by `GET /api/status`.
pub const STATUS_PROFILE: &str = "dcentos.fleet-status/v1";

/// `GET /api/status` body — the minimal documented device contract the
/// controller's collector parses (controller keeps its own strict struct).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DeviceStatus {
    pub profile: String,
    pub device_id: String,
    pub model: String,
    pub board_target: String,
    pub hostname: String,
    pub ip: String,
    pub api_port: u16,
    /// Simulated hashrate (TH/s).
    pub hashrate_ths: f64,
    /// Simulated wall power (W).
    pub watts: f64,
    /// Simulated per-chain board temps (°C).
    pub temps_c: Vec<f64>,
    pub version: String,
    /// sha256-derived fingerprint of the RUNNING config (first 16 hex).
    pub config_fingerprint: String,
    /// Pool URL from the running config ("" until a push sets it).
    #[serde(default)]
    pub pool_url: String,
    /// Curtailment state (A8): `active` | `entering_sleep` | `sleeping` |
    /// `waking`. Absent on pre-A8 devices → treated as `active`.
    #[serde(default)]
    pub curtailment: String,
}

/// Per-device spawn configuration.
#[derive(Debug, Clone)]
pub struct SimDeviceConfig {
    pub device_id: String,
    pub model: String,
    pub board_target: String,
    pub hostname: String,
    pub mac: String,
    pub sw_version: String,
    pub hashrate_ths: f64,
    pub watts: f64,
    pub temps_c: Vec<f64>,
    /// Operator public key pinned at construction (v0 stand-in for the
    /// mTLS enrollment ceremony) — 64 lowercase hex chars.
    pub operator_pubkey_hex: String,
    /// Hardware recipe the device reports/validates upgrades against
    /// (daemon `hardware_recipe` parity; default "board-default").
    pub hardware_recipe: String,
    /// A8 curtailment ladder spec (defaults = the production bars:
    /// cut ≤ 5 s → ~25 W, wake ramp ≤ 60 s; tests inject short budgets).
    pub curtail: crate::curtailment::CurtailSpec,
    /// Optional per-device durable-state dir (A8 reboot-persistent sleep
    /// intent: `<dir>/<device_id>.curtail.json`; None = no persistence,
    /// pre-A8 behavior).
    pub state_dir: Option<std::path::PathBuf>,
    /// E4 §2.2 fault injector: after a successful apply the device goes
    /// DARK (stops answering REST) — the halt-rule test trigger.
    pub go_dark_after_apply: bool,
    /// Deterministic identity label (SIM ONLY — a real device keys from
    /// its hardware RNG): the identity keypair derives from this label and
    /// `device_id = hex(sha256(pubkey))`.
    pub identity_label: String,
    /// Where to unicast announce packets (controller intake).
    pub announce_addr: Option<std::net::SocketAddr>,
    pub announce_interval: Duration,
    /// Optional REAL-SHAPE mDNS leg (feature `mdns`,  / R3 §1.6):
    /// multicast the daemon's exact PTR/SRV/TXT/A packet to this group
    /// address (normally 224.0.0.251:5353) alongside the JSON unicast.
    #[cfg(feature = "mdns")]
    pub mdns_announce: Option<std::net::SocketAddr>,
}

impl SimDeviceConfig {
    /// One device from a fleet spec slot index. The identity follows the
    /// announce law `device_id = hex(sha256(pubkey))`, derived from a
    /// deterministic label so fleet specs stay reproducible.
    pub fn from_slot(
        slot: usize,
        model: &str,
        board_target: &str,
        hashrate_ths: f64,
        watts: f64,
        temps_c: Vec<f64>,
        operator_pubkey_hex: &str,
    ) -> Self {
        let identity_label = format!("sim-{board_target}-{slot:02}");
        let identity = DeviceIdentity::from_label(&identity_label);
        Self {
            device_id: identity.device_id,
            model: model.to_string(),
            board_target: board_target.to_string(),
            hostname: format!("miner-sim-{slot:02}"),
            mac: format!("02:00:00:00:{:02x}:{:02x}", (slot >> 8) & 0xff, slot & 0xff),
            sw_version: "0.9.0-sim".to_string(),
            hashrate_ths,
            watts,
            temps_c,
            operator_pubkey_hex: operator_pubkey_hex.to_string(),
            hardware_recipe: "board-default".to_string(),
            curtail: crate::curtailment::CurtailSpec::default(),
            state_dir: None,
            go_dark_after_apply: false,
            identity_label,
            announce_addr: None,
            announce_interval: Duration::from_millis(100),
            #[cfg(feature = "mdns")]
            mdns_announce: None,
        }
    }
}

/// What a whole simulated fleet looks like.
#[derive(Debug, Clone)]
pub struct SimFleetSpec {
    /// Devices to spawn. Board target cycles across the entries.
    pub devices: Vec<SimDeviceConfig>,
}

impl SimFleetSpec {
    /// Default N-device fleet across three board families: am1-s9,
    /// am2-s19, am3-s21. `low_hashrate_slot` (if in range) gets a degraded
    /// hashrate so controller alert rules have something to catch.
    pub fn default_fleet(count: usize, low_hashrate_slot: Option<usize>) -> Self {
        let operator_placeholder = "00".repeat(32);
        let profiles: &[(&str, &str, f64, f64)] = &[
            ("S9", "am1-s9", 13.5, 780.0),
            ("S19", "am2-s19", 86.0, 3250.0),
            ("S21", "am3-s21", 200.0, 3500.0),
        ];
        let devices = (0..count)
            .map(|slot| {
                let (model, board, ths, watts) = profiles
                    .get(slot % profiles.len())
                    .copied()
                    .unwrap_or(("S9", "am1-s9", 13.5, 780.0));
                let ths = if low_hashrate_slot == Some(slot) {
                    ths * 0.05
                } else {
                    ths
                };
                SimDeviceConfig::from_slot(
                    slot,
                    model,
                    board,
                    ths,
                    watts,
                    vec![61.5, 58.25],
                    &operator_placeholder,
                )
            })
            .collect();
        Self { devices }
    }

    /// Pin the operator public key on every device.
    pub fn with_operator_pubkey(mut self, hex: &str) -> Self {
        for d in &mut self.devices {
            d.operator_pubkey_hex = hex.to_string();
        }
        self
    }

    /// Point every device's announce at a controller intake.
    pub fn with_announce_addr(mut self, addr: std::net::SocketAddr) -> Self {
        for d in &mut self.devices {
            d.announce_addr = Some(addr);
        }
        self
    }

    /// ALSO multicast the real-shape mDNS packet to a group address
    /// (feature `mdns`; normally `224.0.0.251:5353`) — alongside the
    /// JSON unicast leg, not replacing it.
    #[cfg(feature = "mdns")]
    pub fn with_mdns_announce_addr(mut self, addr: std::net::SocketAddr) -> Self {
        for d in &mut self.devices {
            d.mdns_announce = Some(addr);
        }
        self
    }

    /// Enable the go-dark-after-apply fault on every device (E4 §2.4
    /// halt-on-anomaly negative).
    pub fn with_go_dark_after_apply(mut self) -> Self {
        for d in &mut self.devices {
            d.go_dark_after_apply = true;
        }
        self
    }

    /// Override the hardware recipe on every device (route-contract
    /// negative inputs).
    pub fn with_hardware_recipe(mut self, recipe: &str) -> Self {
        for d in &mut self.devices {
            d.hardware_recipe = recipe.to_string();
        }
        self
    }

    /// Give every device a durable-state dir (A8 reboot-persistent sleep
    /// intent) under `<state_dir>/`.
    pub fn with_state_dir(mut self, state_dir: &std::path::Path) -> Self {
        for d in &mut self.devices {
            d.state_dir = Some(state_dir.to_path_buf());
        }
        self
    }

    /// Override the curtailment ladder spec on every device (tests inject
    /// short budgets; the drill keeps the production Default bars).
    pub fn with_curtail_spec(mut self, spec: crate::curtailment::CurtailSpec) -> Self {
        for d in &mut self.devices {
            d.curtail = spec;
        }
        self
    }
}

struct DeviceState {
    cfg: SimDeviceConfig,
    identity: DeviceIdentity,
    running_config: BTreeMap<String, serde_json::Value>,
    operator_key: VerifyingKey,
    /// Open pairing window (None outside the ceremony).
    window: Option<PairingWindow>,
    /// Enrolled certificate state (None until issue succeeds).
    enrolled: Option<EnrolledState>,
    upgrade: UpgradeMachine,
    /// Dark devices stop answering REST entirely.
    dark: bool,
    /// T3 qualification receipts (R6): consent-gated, default OFF, and
    /// never an outbound socket — the routes below are inbound GETs only.
    telemetry: SimTelemetry,
    /// A8 curtailment ladder (cut/wake state machine; renders telemetry).
    curtail: crate::curtailment::CurtailModel,
    /// Boot instant for `uptime_s` on receipts.
    booted_unix: u64,
    /// Last mining_health emission instant (tier-window sampler).
    last_health_unix: u64,
}

impl DeviceState {
    fn status(&mut self, port: u16) -> DeviceStatus {
        // A8: hashrate/watts are the curtailment ladder's render (hash
        // cuts first on sleep; power ramps to the ~25 W floor; wake ramps
        // both back to baseline).
        let (cur_ths, cur_watts) = self.curtail.render();
        DeviceStatus {
            profile: STATUS_PROFILE.to_string(),
            device_id: self.cfg.device_id.clone(),
            model: self.cfg.model.clone(),
            board_target: self.cfg.board_target.clone(),
            hostname: self.cfg.hostname.clone(),
            ip: "127.0.0.1".to_string(),
            api_port: port,
            hashrate_ths: cur_ths,
            watts: cur_watts,
            temps_c: self.cfg.temps_c.clone(),
            version: self.upgrade.applied_version.clone(),
            config_fingerprint: config_fingerprint(&self.running_config),
            pool_url: self
                .running_config
                .get("pool_url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            curtailment: self.curtail.state().as_str().to_string(),
        }
    }

    fn apply_signed_push(&mut self, raw: &[u8]) -> Result<ApplyOutcome, ApplyRejection> {
        let payload = verify_signed_push(raw, &self.operator_key, &self.cfg.board_target)?;
        // A8 strict parse FIRST: a malformed curtailment command must
        // refuse the whole push (fail-closed), never partially apply.
        if let Some(value) = payload.config.get(crate::curtailment::FLEET_CURTAIL_KEY) {
            crate::curtailment::parse_command(value).map_err(ApplyRejection::Malformed)?;
        }
        match payload.semantics {
            PushSemantics::Merge => self.running_config.extend(payload.config),
            PushSemantics::Replace => self.running_config = payload.config,
        }
        // A8: drive the curtailment ladder and persist the intent BEFORE
        // reporting success (persistence is load-bearing, best-effort is
        // not acceptable — a failed persist fails the push).
        if let Some(value) = self
            .running_config
            .get(crate::curtailment::FLEET_CURTAIL_KEY)
        {
            let sleep = crate::curtailment::parse_command(value)
                .map_err(ApplyRejection::Malformed)?;
            if let Some(dir) = self.cfg.state_dir.clone() {
                crate::curtailment::persist_intent(&dir, &self.cfg.device_id, sleep)
                    .map_err(|e| ApplyRejection::Malformed(e.to_string()))?;
            }
            self.curtail.command(sleep);
        }
        Ok(ApplyOutcome {
            fingerprint: config_fingerprint(&self.running_config),
            semantics: payload.semantics,
        })
    }

    fn metrics_text(&mut self) -> String {
        // A8: gauges reflect the curtailment ladder render (hashrate cuts
        // first; watts ramp to the floor and back) + the state gauge.
        let (ths, watts) = self.curtail.render();
        let curtail_gauge = self.curtail.state().gauge();
        let max_temp = self
            .cfg
            .temps_c
            .iter()
            .copied()
            .fold(f64::NAN, f64::max)
            .to_string();
        if self.cfg.temps_c.is_empty() {
            return format!(
                "# dcent-fleet-sim metrics (no temp sensors)\n# TYPE dcentos_sim_hashrate_ths gauge\ndcentos_sim_hashrate_ths{{device_id=\"{}\"}} {}\n# TYPE dcentos_sim_power_watts gauge\ndcentos_sim_power_watts{{device_id=\"{}\"}} {}\n# TYPE dcentos_sim_curtailment_state gauge\ndcentos_sim_curtailment_state{{device_id=\"{}\"}} {}\n",
                self.cfg.device_id, ths, self.cfg.device_id, watts, self.cfg.device_id, curtail_gauge
            );
        }
        format!(
            "# TYPE dcentos_sim_hashrate_ths gauge\ndcentos_sim_hashrate_ths{{device_id=\"{}\"}} {}\n# TYPE dcentos_sim_power_watts gauge\ndcentos_sim_power_watts{{device_id=\"{}\"}} {}\n# TYPE dcentos_sim_curtailment_state gauge\ndcentos_sim_curtailment_state{{device_id=\"{}\"}} {}\n# TYPE dcentos_sim_max_temp_c gauge\ndcentos_sim_max_temp_c{{device_id=\"{}\"}} {}\n",
            self.cfg.device_id,
            ths,
            self.cfg.device_id,
            watts,
            self.cfg.device_id,
            curtail_gauge,
            self.cfg.device_id,
            max_temp
        )
    }
}

/// Result of an accepted config apply.
#[derive(Debug, Clone, Serialize)]
struct ApplyOutcome {
    fingerprint: String,
    semantics: PushSemantics,
}

/// A spawned device's handle.
pub struct SimHandle {
    /// The device's REST address (`127.0.0.1:port`).
    pub addr: std::net::SocketAddr,
    pub device_id: String,
    state: Arc<Mutex<DeviceState>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl SimHandle {
    /// Operator action "enter pairing mode" (E4 §1.3 step 1): opens the
    /// 10-minute window and returns the DISPLAYED pairing code (Crockford
    /// base32, 20 chars). The underlying secret never leaves the device.
    pub fn open_pairing_window(&self) -> Result<String, SimError> {
        let now = crate::identity::now_unix();
        let mut state = self
            .state
            .lock()
            .map_err(|_| SimError::Config("state poisoned".into()))?;
        let seed = {
            let digest = Sha256::digest(self.device_id.as_bytes());
            let mut seed = [0u8; 12];
            seed.copy_from_slice(&digest[..12]);
            seed
        };
        let code = {
            let window = PairingWindow::open(now, seed);
            let code = window.display_code().to_string();
            state.window = Some(window);
            code
        };
        Ok(code)
    }

    /// Close the pairing window (operator cancel / expiry probe helper).
    pub fn close_pairing_window(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.window = None;
        }
    }

    /// Enrollment visibility for assertions (cert sha256 hex or "").
    pub fn enrolled_cert_sha256(&self) -> String {
        self.state
            .lock()
            .map(|s| {
                s.enrolled
                    .as_ref()
                    .map(|e| e.cert_sha256.clone())
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    }

    /// Is the pairing window currently open?
    pub fn pairing_window_open(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.window.is_some())
            .unwrap_or(false)
    }

    // -- T3 telemetry consent + emission (LOCAL operator acts only; the
    //    flags are in the signed-push denylist — no fleet push path) --

    /// Operator action: apply the step-1/step-2 consent table (strict
    /// parse; refusal keeps the previous consent — never partial).
    pub fn set_telemetry_consent(&self, table: serde_json::Value) -> Result<(), SimError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SimError::Config("state poisoned".into()))?;
        state.telemetry.set_consent(&table).map_err(SimError::Config)
    }

    /// Consent visibility for assertions + the consent route.
    pub fn telemetry_consent(&self) -> crate::telemetry::TelemetryConsent {
        self.state
            .lock()
            .map(|s| s.telemetry.consent().clone())
            .unwrap_or_default()
    }

    /// Device identity public key (receipt/pack verification input for
    /// the controller + tests).
    pub fn identity_pubkey_hex(&self) -> String {
        self.state
            .lock()
            .map(|s| s.identity.pubkey_hex())
            .unwrap_or_default()
    }

    /// Device id (enrollment join key; NEVER leaves in exports).
    pub fn device_id_ref(&self) -> &str {
        &self.device_id
    }

    /// Test/emission hook: record a fault receipt (rate-bounded).
    pub fn telemetry_record_fault(&self, event: &str, disposition: &str) -> Result<(), SimError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SimError::Config("state poisoned".into()))?;
        let unix = crate::identity::now_unix();
        let uptime = unix.saturating_sub(state.booted_unix);
        let device_id = state.cfg.device_id.clone();
        let identity = state.identity.clone();
        state
            .telemetry
            .record(
                "fault",
                serde_json::json!({
                    "source": "sim",
                    "event": event,
                    "disposition": disposition,
                    "guard_state_at_trip": {"counts": 1},
                }),
                uptime,
                unix,
                &device_id,
                &identity,
                None,
            )
            .map(|_| ())
            .map_err(SimError::Config)
    }

    /// Ask the device threads to stop and join them.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for SimHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A fleet of simulated devices. Dropping it stops every device.
pub struct SimFleet {
    handles: Vec<SimHandle>,
}

impl SimFleet {
    /// Spawn a whole fleet on loopback.
    pub fn spawn(spec: &SimFleetSpec) -> Result<Self, SimError> {
        let mut handles = Vec::with_capacity(spec.devices.len());
        for cfg in &spec.devices {
            handles.push(SimDevice::spawn(cfg.clone())?);
        }
        Ok(Self { handles })
    }

    pub fn handles(&self) -> &[SimHandle] {
        &self.handles
    }

    pub fn len(&self) -> usize {
        self.handles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }
}

/// Spawn one simulated device (REST listener + optional announce loop).
pub struct SimDevice;

impl SimDevice {
    pub fn spawn(cfg: SimDeviceConfig) -> Result<SimHandle, SimError> {
        if cfg.hashrate_ths < 0.0 || cfg.watts < 0.0 {
            return Err(SimError::Config("hashrate/watts must be >= 0".to_string()));
        }
        let operator_key = parse_operator_pubkey(&cfg.operator_pubkey_hex)?;
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let addr = listener.local_addr()?;
        // Best-effort immediate availability for the accept loop.
        listener.set_nonblocking(true)?;

        // Identity derives from the config's deterministic label.
        let identity = DeviceIdentity::from_label(&cfg.identity_label);

        // Extract announce wiring BEFORE cfg moves into the state.
        let announce_target = cfg.announce_addr;
        let announce_interval = cfg.announce_interval;
        let announce_name = format!("sim-announce-{}", cfg.device_id);
        let device_id = cfg.device_id.clone();
        #[cfg(feature = "mdns")]
        let mdns_target = cfg.mdns_announce;

        let upgrade = UpgradeMachine::new(
            &cfg.board_target,
            &cfg.sw_version,
            &cfg.hardware_recipe,
        );
        let go_dark = cfg.go_dark_after_apply;
        let stop = Arc::new(AtomicBool::new(false));
        // T3 receipts: deterministic sim image legs (stable 64-hex so the
        // controller's image-hash checks have a real shape to verify
        // against; disclosed as sim-fabricated, not captured anchors).
        let image = ImageLeg {
            version: cfg.sw_version.clone(),
            manifest_sha256: crate::upgrade::lower_hex(&Sha256::digest(
                format!("sim-manifest:{}", cfg.board_target).as_bytes(),
            )),
            daemon_sha256: crate::upgrade::lower_hex(&Sha256::digest(
                format!("sim-daemon:{}:{}", cfg.board_target, cfg.sw_version).as_bytes(),
            )),
        };
        // Fleet-scoped pid salt. The enrollment CA salt is the production
        // source; the sim derives one deterministically per fleet label so
        // cross-fleet linkage stays computationally blocked in tests too.
        let ca_salt = Sha256::digest(format!("sim-ca-salt:{}", cfg.identity_label).as_bytes());
        let mut ca_salt_arr = [0u8; 32];
        ca_salt_arr.copy_from_slice(&ca_salt);
        let telemetry = SimTelemetry::new(
            &cfg.board_target,
            &cfg.hardware_recipe,
            image,
            ca_salt_arr,
        );
        let booted_unix = crate::identity::now_unix();
        // A8: reboot-persistent curtailment — a persisted sleep intent is
        // applied BEFORE the device serves anything (a curtailed device
        // that reboots comes up still curtailed at the ~25 W floor). A
        // corrupt intent file is a hard boot error (fail-closed), matching
        // the daemon's strict-config posture.
        let curtail_state_dir = cfg.state_dir.clone();
        let curtail_spec = cfg.curtail;
        let curtail = match &curtail_state_dir {
            Some(dir) => match crate::curtailment::load_intent(dir, &cfg.device_id) {
                Ok(Some(true)) => crate::curtailment::CurtailModel::new_sleeping(
                    curtail_spec,
                    cfg.hashrate_ths,
                    cfg.watts,
                ),
                Ok(_) => {
                    crate::curtailment::CurtailModel::new(curtail_spec, cfg.hashrate_ths, cfg.watts)
                }
                Err(e) => {
                    return Err(SimError::Config(format!(
                        "curtailment intent: {e} (refusing to boot with unknown sleep state)"
                    )));
                }
            },
            None => crate::curtailment::CurtailModel::new(curtail_spec, cfg.hashrate_ths, cfg.watts),
        };
        let state = Arc::new(Mutex::new(DeviceState {
            upgrade,
            identity,
            running_config: BTreeMap::new(),
            operator_key,
            window: None,
            enrolled: None,
            dark: false,
            telemetry,
            curtail,
            booted_unix,
            last_health_unix: booted_unix,
            cfg,
        }));
        if go_dark {
            // Wire the fault flag into the machine (checked at apply).
            if let Ok(mut s) = state.lock() {
                s.upgrade.go_dark_after_apply = true;
            }
        }

        let announce_stop = Arc::clone(&stop);
        let announce_state = Arc::clone(&state);
        let announce_port = addr.port();
        // Optional second socket for the real-shape mDNS leg (feature
        // `mdns`): multicast source binds 0.0.0.0:0, loop enabled for
        // same-host controller listeners.
        #[cfg(feature = "mdns")]
        let mdns_sock = mdns_target.and_then(|_| UdpSocket::bind(("0.0.0.0", 0)).ok());
        #[cfg(feature = "mdns")]
        if mdns_sock
            .as_ref()
            .is_some_and(|s| s.set_multicast_loop_v4(true).is_err())
        {
            tracing::warn!(target: "fleet_sim", "mdns multicast loop could not be enabled");
        }
        #[cfg(feature = "mdns")]
        let spawn_announce = announce_target.is_some() || mdns_target.is_some();
        #[cfg(not(feature = "mdns"))]
        let spawn_announce = announce_target.is_some();
        if spawn_announce {
            let sock = UdpSocket::bind(("127.0.0.1", 0))?;
            std::thread::Builder::new()
                .name(announce_name)
                .spawn(move || {
                    loop {
                        if announce_stop.load(Ordering::Relaxed) {
                            break;
                        }
                        // Rebuild the packet each tick so enrollment
                        // visibility (enrolled/cert_sha256) re-announces.
                        if let Ok(s) = announce_state.lock() {
                            let enrolled = s.enrolled.as_ref();
                            let pkt = AnnouncePacket {
                                profile: ANNOUNCE_PROFILE.to_string(),
                                schema: ANNOUNCE_SCHEMA,
                                device_id: s.cfg.device_id.clone(),
                                model: s.cfg.model.clone(),
                                hostname: s.cfg.hostname.clone(),
                                ip: "127.0.0.1".to_string(),
                                api_port: announce_port,
                                mac: s.cfg.mac.clone(),
                                board_target: s.cfg.board_target.clone(),
                                sw_version: s.upgrade.applied_version.clone(),
                                enrolled: enrolled.is_some(),
                                cert_sha256: enrolled
                                    .map(|e| e.cert_sha256.clone())
                                    .unwrap_or_default(),
                            };
                            if let Ok(raw) = pkt.to_bytes() {
                                if let Some(target) = announce_target {
                                    if sock.send_to(&raw, target).is_err() {
                                        // Controller intake not up yet: fail-soft.
                                    } else {
                                        ANNOUNCE_UDP_SENDS.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }

                            // Real-shape mDNS leg (daemon wire parity).
                            #[cfg(feature = "mdns")]
                            if let (Some(group), Some(mdns_sock)) =
                                (mdns_target, mdns_sock.as_ref())
                            {
                                let identity = crate::mdns_announcer::MdnsIdentity {
                                    model: s.cfg.model.clone(),
                                    hostname: s.cfg.hostname.clone(),
                                    ip: "127.0.0.1".to_string(),
                                    mac: s.cfg.mac.clone(),
                                    board_target: s.cfg.board_target.clone(),
                                    sw_version: s.upgrade.applied_version.clone(),
                                    device_id: s.cfg.device_id.clone(),
                                    dcentrald_status: "alive".to_string(),
                                    api_port: announce_port,
                                };
                                let packet =
                                    crate::mdns_announcer::build_mdns_packet(&identity);
                                // Fail-soft: same-host delivery is
                                // OS/adapter-dependent (documented gap).
                                let _ = mdns_sock.send_to(&packet, group);
                            }
                        }
                        std::thread::sleep(announce_interval);
                    }
                })?;
        }

        let accept_stop = Arc::clone(&stop);
        let accept_state = Arc::clone(&state);
        let thread = std::thread::Builder::new()
            .name(format!("sim-rest-{device_id}"))
            .spawn(move || {
                let state = accept_state;
                loop {
                    if accept_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            handle_connection(&mut stream, &state);
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
            })?;

        Ok(SimHandle {
            addr,
            device_id,
            state,
            stop,
            thread: Some(thread),
        })
    }
}

/// Whole-request body bound: config pushes are kilobytes (their own 64 KiB
/// gate still applies at the envelope layer), staged upgrade artifacts are
/// megabytes (their own pinned-sha gate applies at the machine layer).
const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024;

fn handle_connection(stream: &mut std::net::TcpStream, state: &Arc<Mutex<DeviceState>>) {
    let req = match read_request(stream, MAX_REQUEST_BODY_BYTES) {
        Ok(r) => r,
        Err(e) => {
            let body = format!("{{\"error\":\"{e}\"}}");
            let _ = write_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                body.as_bytes(),
            );
            return;
        }
    };
    let mut guard = match state.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    if guard.dark {
        // Dark devices drop the connection without an answer (halt-rule
        // fault: transport-level silence, not an HTTP error).
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return;
    }
    route(stream, &mut guard, req);
}

fn route(stream: &mut std::net::TcpStream, state: &mut DeviceState, req: Request) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/status") => {
            // T3 tick: the sim's "healthy tick" is a served status read —
            // the natural first-tick point for boot_witness + the
            // tier-window mining_health sampler (consent-gated no-ops).
            maybe_emit_telemetry_tick(state);
            match serde_json::to_vec(&state.status(state_rest_port_hint(stream))) {
                Ok(body) => {
                    let _ = write_response(stream, 200, "OK", "application/json", &body);
                }
                Err(e) => {
                    let _ = write_response(
                        stream,
                        500,
                        "Internal Server Error",
                        "application/json",
                        format!("{{\"error\":\"{e}\"}}").as_bytes(),
                    );
                }
            }
        }
        ("GET", "/metrics") => {
            let _ = write_response(
                stream,
                200,
                "OK",
                "text/plain; version=0.0.4",
                state.metrics_text().as_bytes(),
            );
        }
        ("POST", "/api/config/apply") => {
            // Validate EVERYTHING before mutating any state.
            match state.apply_signed_push(&req.body) {
                Ok(outcome) => {
                    let body = serde_json::json!({
                        "applied": true,
                        "semantics": outcome.semantics,
                        "fingerprint": outcome.fingerprint,
                    });
                    let _ = write_response(
                        stream,
                        200,
                        "OK",
                        "application/json",
                        body.to_string().as_bytes(),
                    );
                }
                Err(rej) => {
                    let (status, reason) = match &rej {
                        ApplyRejection::Malformed(_) => (400, "Bad Request"),
                        ApplyRejection::BadSignature(_) => (401, "Unauthorized"),
                        ApplyRejection::ForbiddenSafetyFields(_) => (403, "Forbidden"),
                        ApplyRejection::NotAddressed(_) => (409, "Conflict"),
                    };
                    tracing::warn!(target: "fleet_sim", "{}", rej);
                    let body = serde_json::json!({ "error": rej.to_string(), "rejected": true });
                    let _ = write_response(
                        stream,
                        status,
                        reason,
                        "application/json",
                        body.to_string().as_bytes(),
                    );
                }
            }
        }
        // ------------------------------------------------------------------
        // Phase B: pairing-window enrollment (E4 §1.3)
        // ------------------------------------------------------------------
        ("GET", "/api/enroll/csr") => route_enroll_csr(stream, state, &req),
        ("POST", "/api/enroll/issue") => route_enroll_issue(stream, state, &req),
        ("POST", "/api/enroll/renew") => route_enroll_renew(stream, state, &req),
        // ------------------------------------------------------------------
        // Phase B: staged upgrades (E4 §2.2)
        // ------------------------------------------------------------------
        ("POST", "/api/system/update/check") => {
            match parse_contract(&req.body) {
                Ok(contract) => match state.upgrade.check(&contract) {
                    Ok(ok) => {
                        record_update_transition(
                            state,
                            "check",
                            "accepted",
                            "",
                            "",
                            &ok.to_version,
                        );
                        let body = serde_json::json!({
                            "accepted": true,
                            "reason": "",
                            "from_version": ok.from_version,
                            "to_version": ok.to_version,
                        });
                        let _ = write_response(stream, 200, "OK", "application/json", body.to_string().as_bytes());
                    }
                    Err(refusal) => {
                        // Device refusal is FINAL (route-contract honesty).
                        record_update_transition(
                            state,
                            "refused",
                            "refused",
                            "route_contract_refusal",
                            &refusal.0,
                            &contract.version,
                        );
                        let body = serde_json::json!({
                            "accepted": false,
                            "reason": refusal.0,
                            "error": refusal.0,
                            "rejected": true,
                        });
                        let _ = write_response(stream, 403, "Forbidden", "application/json", body.to_string().as_bytes());
                    }
                },
                Err(e) => {
                    let body = serde_json::json!({ "error": e.to_string(), "accepted": false });
                    let _ = write_response(stream, 400, "Bad Request", "application/json", body.to_string().as_bytes());
                }
            }
        }
        ("POST", "/api/system/update/fetch") => {
            match state.upgrade.fetch(&req.body) {
                Ok(()) => {
                    record_update_transition(state, "fetch", "staged", "", "", "");
                    let _ = write_response(
                        stream,
                        200,
                        "OK",
                        "application/json",
                        b"{\"staged\":true}",
                    );
                }
                Err(reason) => {
                    record_update_transition(state, "fetch", "refused", "sha_pin_mismatch", &reason, "");
                    let body = serde_json::json!({ "error": reason, "staged": false });
                    // sha-pin mismatch: 409 (digest discipline), never staged.
                    let _ = write_response(stream, 409, "Conflict", "application/json", body.to_string().as_bytes());
                }
            }
        }
        ("POST", "/api/system/update/apply") => {
            #[derive(Deserialize)]
            struct ApplyReq {
                sha256: String,
            }
            let parsed: Result<ApplyReq, _> = serde_json::from_slice(&req.body);
            match parsed {
                Ok(apply) => match state.upgrade.apply(&apply.sha256) {
                    Ok(()) => {
                        record_update_transition(state, "apply", "scheduled", "", "", "");
                        if state.upgrade.go_dark_after_apply {
                            // E4 §2.2 fault: applied, then the device goes
                            // DARK — the halt-rule test trigger.
                            state.dark = true;
                        }
                        let _ = write_response(
                            stream,
                            200,
                            "OK",
                            "application/json",
                            b"{\"scheduled\":true}",
                        );
                    }
                    Err(reason) => {
                        record_update_transition(state, "apply", "refused", "sha_pin_mismatch", &reason, "");
                        let body = serde_json::json!({ "error": reason, "scheduled": false });
                        let _ = write_response(
                            stream,
                            409,
                            "Conflict",
                            "application/json",
                            body.to_string().as_bytes(),
                        );
                    }
                },
                Err(e) => {
                    let body = serde_json::json!({ "error": e.to_string() });
                    let _ = write_response(stream, 400, "Bad Request", "application/json", body.to_string().as_bytes());
                }
            }
        }
        ("GET", "/api/system/update/operation") => {
            let body = serde_json::to_vec(&state.upgrade.operation())
                .unwrap_or_else(|_| b"{}".to_vec());
            let _ = write_response(stream, 200, "OK", "application/json", &body);
        }
        // ------------------------------------------------------------------
        // T3 qualification receipts (R6 §2 option B): READ-ONLY, inbound
        // GETs only. The device initiates NOTHING. Unexposed (404) while
        // collect-consent is off; 403 while transmit-consent is off.
        // ------------------------------------------------------------------
        ("GET", "/api/telemetry/consent") => route_telemetry_consent(stream, state),
        ("GET", "/api/telemetry/receipts") => route_telemetry_receipts(stream, state, &req),
        ("GET", "/api/telemetry/export-pack") => route_telemetry_export_pack(stream, state),
        _ => {
            let _ = write_response(
                stream,
                404,
                "Not Found",
                "application/json",
                b"{\"error\":\"not found\"}",
            );
        }
    }
}

/// GET /api/enroll/csr?nonce=... — pairing-HMAC gated CSR envelope.
fn route_enroll_csr(stream: &mut std::net::TcpStream, state: &mut DeviceState, req: &Request) {
    let reject = |stream: &mut std::net::TcpStream, status: u16, reason: &str, kind: &str| {
        let body = serde_json::json!({ "error": reason, "rejected": true, "kind": kind });
        let reason_text = match status {
            403 => "Forbidden",
            400 => "Bad Request",
            _ => "Error",
        };
        let _ = write_response(stream, status, reason_text, "application/json", body.to_string().as_bytes());
    };
    let now = crate::identity::now_unix() as i64;
    let Some(window) = state.window.as_mut() else {
        reject(stream, 403, "no pairing window is open (rejected-unpaired)", "unpaired");
        return;
    };
    let Some(nonce) = req.query_param("nonce") else {
        reject(stream, 400, "nonce query parameter required", "malformed");
        return;
    };
    if nonce.len() != 32 || !nonce.chars().all(|c| c.is_ascii_hexdigit()) {
        reject(stream, 400, "nonce must be 32 hex chars", "malformed");
        return;
    }
    let presented = req.header("X-Dcent-Pairing").unwrap_or_default();
    if window
        .verify_csr_hmac(&nonce, &state.cfg.device_id, &presented, now as u64)
        .is_err()
    {
        tracing::warn!(target: "fleet_sim", "enroll-csr refused: bad HMAC / replay / expired window");
        reject(stream, 403, "pairing HMAC invalid, replayed, or window expired", "unpaired");
        return;
    }
    let payload = CsrPayload {
        schema: 1,
        device_id: state.identity.device_id.clone(),
        model: state.cfg.model.clone(),
        board_target: state.cfg.board_target.clone(),
        mac: state.cfg.mac.clone(),
        pubkey_hex: state.identity.pubkey_hex(),
        ts: now,
        nonce: nonce.clone(),
    };
    let payload_str = serde_json::to_string(&payload).unwrap_or_default();
    let envelope = SignedCsrEnvelope {
        profile: ENROLL_CSR_PROFILE.to_string(),
        signature: state.identity.sign(payload_str.as_bytes()),
        payload: payload_str,
    };
    let body = serde_json::to_vec(&envelope).unwrap_or_else(|_| b"{}".to_vec());
    let _ = write_response(stream, 200, "OK", "application/json", &body);
}

/// POST /api/enroll/issue — whole-body HMAC-protected leaf issuance.
fn route_enroll_issue(stream: &mut std::net::TcpStream, state: &mut DeviceState, req: &Request) {
    match verify_issue_body(state, &req) {
        Ok(enrolled) => {
            state.enrolled = Some(enrolled);
            // Success CLOSES the window (single-use ceremony).
            state.window = None;
            let _ = write_response(
                stream,
                200,
                "OK",
                "application/json",
                b"{\"stored\":true}",
            );
        }
        Err(rej) => {
            let (status, reason) = match &rej {
                EnrollRejection::Unpaired(_) => (403, "Forbidden"),
                EnrollRejection::BadHmac(_) => (401, "Unauthorized"),
                EnrollRejection::NotOurKey(_) => (409, "Conflict"),
                EnrollRejection::ChainRefused(_) => (409, "Conflict"),
                EnrollRejection::Malformed(_) => (400, "Bad Request"),
            };
            tracing::warn!(target: "fleet_sim", "enroll-issue refused: {rej}");
            let body = serde_json::json!({ "error": rej.to_string(), "rejected": true });
            let _ = write_response(stream, status, reason, "application/json", body.to_string().as_bytes());
        }
    }
}

/// POST /api/enroll/renew — identity-key-signed renewal (E4 §1.3 step 7).
/// Continuity proof: the body's `current_serial` must match the stored
/// leaf, and `X-Dcent-Renew-Sig` must be a valid Ed25519 signature by the
/// DEVICE IDENTITY KEY over the exact body bytes.
fn route_enroll_renew(stream: &mut std::net::TcpStream, state: &mut DeviceState, req: &Request) {
    let now = crate::identity::now_unix() as i64;
    let Some(enrolled) = state.enrolled.as_ref() else {
        let body = serde_json::json!({ "error": "device is not enrolled", "rejected": true });
        let _ = write_response(stream, 403, "Forbidden", "application/json", body.to_string().as_bytes());
        return;
    };
    let body: RenewBody = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => {
            let body = serde_json::json!({ "error": format!("malformed renew body: {e}") });
            let _ = write_response(stream, 400, "Bad Request", "application/json", body.to_string().as_bytes());
            return;
        }
    };
    if body.profile != ENROLL_RENEW_PROFILE || body.schema != 1 {
        let body = serde_json::json!({ "error": "unsupported renew profile/schema" });
        let _ = write_response(stream, 400, "Bad Request", "application/json", body.to_string().as_bytes());
        return;
    }
    // Continuity: current serial must match.
    let current_serial = enrolled.leaf_serial_hex().unwrap_or_default();
    if body.current_serial != current_serial {
        let body = serde_json::json!({ "error": "renewal serial does not match the current leaf", "rejected": true });
        let _ = write_response(stream, 409, "Conflict", "application/json", body.to_string().as_bytes());
        return;
    }
    // Identity-key signature over the exact body bytes.
    let sig_hex = req.header("X-Dcent-Renew-Sig").unwrap_or_default();
    let sig = match crate::identity::hex_decode_64(&sig_hex) {
        Ok(s) => s,
        Err(_) => {
            let body = serde_json::json!({ "error": "renewal signature is not 128 hex" });
            let _ = write_response(stream, 401, "Unauthorized", "application/json", body.to_string().as_bytes());
            return;
        }
    };
    use ed25519_dalek::{Signature, Verifier};
    if state
        .identity
        .pubkey()
        .verify(&req.body, &Signature::from_bytes(&sig))
        .is_err()
    {
        let body = serde_json::json!({ "error": "renewal signature invalid under the device identity key", "rejected": true });
        let _ = write_response(stream, 401, "Unauthorized", "application/json", body.to_string().as_bytes());
        return;
    }
    // Same chain discipline as issue.
    let mut issue_equivalent = IssueBody {
        profile: ENROLL_ISSUE_PROFILE.to_string(),
        schema: 1,
        cert_pem: body.cert_pem.clone(),
        chain_pem: body.chain_pem.clone(),
        root_fingerprint: body.root_fingerprint.clone(),
        crl: String::new(),
    };
    issue_equivalent.profile = ENROLL_ISSUE_PROFILE.to_string();
    match store_issue(state, &issue_equivalent, now) {
        Ok(enrolled_new) => {
            state.enrolled = Some(enrolled_new);
            let _ = write_response(stream, 200, "OK", "application/json", b"{\"renewed\":true}");
        }
        Err(rej) => {
            let body = serde_json::json!({ "error": rej.to_string(), "rejected": true });
            let _ = write_response(stream, 409, "Conflict", "application/json", body.to_string().as_bytes());
        }
    }
}

/// Verify an issue body against the open window + the device's own key +
/// the pinned-root chain. Returns the state to store.
fn verify_issue_body(
    state: &mut DeviceState,
    req: &Request,
) -> Result<EnrolledState, EnrollRejection> {
    let now = crate::identity::now_unix() as i64;
    let Some(window) = state.window.as_ref() else {
        return Err(EnrollRejection::Unpaired(
            "no pairing window is open (rejected-unpaired)".into(),
        ));
    };
    let presented = req.header("X-Dcent-Pairing").unwrap_or_default();
    window
        .verify_issue_hmac(&req.body, &presented, now as u64)
        .map_err(|e| {
            if e.contains("HMAC") {
                EnrollRejection::BadHmac(e)
            } else {
                EnrollRejection::Unpaired(e)
            }
        })?;
    let body: IssueBody = serde_json::from_slice(&req.body)
        .map_err(|e| EnrollRejection::Malformed(format!("malformed issue body: {e}")))?;
    if body.profile != ENROLL_ISSUE_PROFILE || body.schema != 1 {
        return Err(EnrollRejection::Malformed(
            "unsupported issue profile/schema".into(),
        ));
    }
    store_issue(state, &body, now)
}

/// The §1.3 step-5 checks: leaf SPKI == own identity key, chain verifies
/// to the PINNED root fingerprint, CRL well-formed + counter monotonic.
fn store_issue(
    state: &DeviceState,
    body: &IssueBody,
    now: i64,
) -> Result<EnrolledState, EnrollRejection> {
    let leaf_der = crate::envelope::pem_decode_cert(&body.cert_pem)
        .map_err(|e| EnrollRejection::Malformed(format!("leaf PEM: {e}")))?;
    let chain = crate::envelope::pem_decode_chain(&body.chain_pem)
        .map_err(|e| EnrollRejection::Malformed(format!("chain PEM: {e}")))?;
    if chain.len() != 2 {
        return Err(EnrollRejection::ChainRefused(
            "chain must carry exactly the intermediate + root".into(),
        ));
    }
    let leaf = parse_cert(&leaf_der).map_err(|e| EnrollRejection::ChainRefused(e))?;
    // SPKI substitution refusal (409): the leaf must be OUR key.
    if leaf.pubkey != state.identity.pubkey() {
        return Err(EnrollRejection::NotOurKey(
            "leaf certificate public key is not this device's identity key".into(),
        ));
    }
    if leaf.subject_cn != state.identity.device_id {
        return Err(EnrollRejection::NotOurKey(
            "leaf CN does not match this device id".into(),
        ));
    }
    // PIN CONTINUITY: once enrolled, the device's stored root fingerprint is
    // the trust anchor — a renew/issue naming a DIFFERENT root is a
    // wrong-CA injection and is refused regardless of the body HMAC's
    // consistency (E4 §1.6 wrong-CA negative).
    if let Some(enrolled) = state.enrolled.as_ref() {
        if enrolled.pinned_root_fingerprint != body.root_fingerprint.to_lowercase() {
            return Err(EnrollRejection::ChainRefused(
                "issue body root fingerprint differs from the device's pinned trust anchor".into(),
            ));
        }
    }
    verify_issue_chain(
        &leaf_der,
        &chain[0],
        &chain[1],
        &body.root_fingerprint,
        now,
    )
    .map_err(EnrollRejection::ChainRefused)?;
    // CRL signature (under the issuing intermediate key, held from the
    // verified chain) + well-formedness + counter monotonicity.
    let intermediate_pubkey = parse_cert(&chain[0])
        .map_err(EnrollRejection::ChainRefused)?
        .pubkey;
    let mut crl_counter = None;
    if !body.crl.is_empty() {
        let payload = crate::envelope::verify_crl_shape(&body.crl, &intermediate_pubkey)
            .map_err(EnrollRejection::ChainRefused)?;
        if let Some(last) = state.enrolled.as_ref().and_then(|e| e.crl_counter) {
            if payload.counter <= last {
                return Err(EnrollRejection::ChainRefused(
                    "CRL counter regression refused".into(),
                ));
            }
        }
        crl_counter = Some(payload.counter);
    }
    let cert_sha256 = {
        let digest = Sha256::digest(&leaf_der);
        crate::upgrade::lower_hex(&digest)
    };
    Ok(EnrolledState {
        leaf_der,
        intermediate_der: chain[0].clone(),
        root_der: chain[1].clone(),
        pinned_root_fingerprint: body.root_fingerprint.to_lowercase(),
        crl_counter,
        cert_sha256,
    })
}

/// The status handler needs the local REST port but owns only the stream;
/// the caller-thread captured port is authoritative, so this hint uses the
/// stream's peer-agnostic local port when available.
fn state_rest_port_hint(stream: &std::net::TcpStream) -> u16 {
    stream.local_addr().map(|a| a.port()).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// T3 telemetry: emission tick + read-only routes (R6 §2 B / §3)
// ---------------------------------------------------------------------------

/// The sim's healthy-tick emission point: boot_witness once per boot (1
/// per boot law) and mining_health on the consented tier window. Consent
/// OFF (default) makes this a no-op — the module records NOTHING until
/// the local operator opts in.
fn maybe_emit_telemetry_tick(state: &mut DeviceState) {
    let unix = crate::identity::now_unix();
    let uptime = unix.saturating_sub(state.booted_unix);
    let device_id = state.cfg.device_id.clone();
    // boot_witness: phases + admission legs (banded/no identifiers).
    if state.telemetry.consent().collects("boot_witness") {
        let phases = serde_json::json!([
            {"name": "boot_psu_init", "ms": 120},
            {"name": "boot_fans_ready", "ms": 480},
            {"name": "mining_admitted", "ms": 2100},
        ]);
        let mining = state.cfg.hashrate_ths > 0.0;
        let payload = serde_json::json!({
            "phases": phases,
            "cooling_admission": "fans_ok",
            "watchdog_first_kick_ms": 3000,
            "external_media": {"mode": "none", "maturity_seen": "not_implemented"},
            "ab": {"job_id": null, "boot_verified": false, "physical_hashing_verified": null},
            "admission": if mining { "route_admitted_mining" } else { "route_admitted_idle" },
        });
        let _ = state.telemetry.record(
            "boot_witness",
            payload,
            uptime,
            unix,
            &device_id,
            &state.identity,
            None,
        );
    }
    // mining_health: tier-window sampler over the sim's live scalars,
    // banded per R6 §1.2 (bands, never identifiers).
    if state.telemetry.consent().collects("mining_health") {
        let tier = state.telemetry.consent().health_tier;
        let window_s: u64 = if tier == 0 { 86_400 } else { 3_600 };
        let due = unix.saturating_sub(state.last_health_unix) >= window_s;
        if due {
            state.last_health_unix = unix;
            let nominal = (state.cfg.hashrate_ths * 10.0).max(1.0);
            let payload = if tier == 0 {
                serde_json::json!({
                    "tier": 0,
                    "window_h": 24,
                    "boots": 1,
                    "mining_uptime_h_band": "1-9",
                    "throttle_events": 0,
                    "hw_error_count_band": "0",
                    "temp_peak_band": format!("{}C", crate::telemetry::band_temp(
                        state.cfg.temps_c.iter().cloned().fold(0.0, f64::max))),
                })
            } else if tier == 1 {
                serde_json::json!({
                    "tier": 1,
                    "window_h": 1,
                    "watts_band": crate::telemetry::band_watts(state.cfg.watts),
                    "hashrate_band": crate::telemetry::band_hashrate(state.cfg.hashrate_ths, nominal),
                    "temp_max_band_c": crate::telemetry::band_temp(
                        state.cfg.temps_c.iter().cloned().fold(0.0, f64::max)),
                    "share_accept_band": "90-100pct",
                    "share_reject_band": "0-1pct",
                })
            } else {
                serde_json::json!({
                    "tier": 2,
                    "window_m": 60,
                    "samples": [
                        {"t_off_s": 0,
                         "watts_band": crate::telemetry::band_watts(state.cfg.watts),
                         "hashrate_band": crate::telemetry::band_hashrate(state.cfg.hashrate_ths, nominal),
                         "temp_max_band_c": crate::telemetry::band_temp(state.cfg.temps_c[0])},
                    ],
                })
            };
            let _ = state.telemetry.record(
                "mining_health",
                payload,
                uptime,
                unix,
                &device_id,
                &state.identity,
                None,
            );
        }
    }
}

/// update_transition receipt (R6 §1.2): stage/outcome + the VERBATIM
/// refusal literal when refused — every failed fleet update becomes
/// route-contract field evidence, not just the successes (E4).
fn record_update_transition(
    state: &mut DeviceState,
    stage: &str,
    outcome: &str,
    refusal_class: &str,
    refusal_message: &str,
    version_to: &str,
) {
    if !state.telemetry.consent().collects("update_transition") {
        return;
    }
    let unix = crate::identity::now_unix();
    let uptime = unix.saturating_sub(state.booted_unix);
    let device_id = state.cfg.device_id.clone();
    let mut payload = serde_json::json!({
        "stage": stage,
        "outcome": outcome,
        "route": "sysupgrade_ab",
        "boot_id_bound": false,
    });
    if !refusal_class.is_empty() {
        payload["refusal_class"] = serde_json::json!(refusal_class);
        payload["refusal_message"] = serde_json::json!(refusal_message);
    }
    if !version_to.is_empty() {
        payload["version_to"] = serde_json::json!(version_to);
        payload["version_from"] = serde_json::json!(state.upgrade.applied_version);
    }
    let _ = state.telemetry.record(
        "update_transition",
        payload,
        uptime,
        unix,
        &device_id,
        &state.identity,
        None,
    );
}

/// GET /api/telemetry/consent — the two-step state, operator-visible.
fn route_telemetry_consent(stream: &mut std::net::TcpStream, state: &mut DeviceState) {
    let c = state.telemetry.consent();
    let body = serde_json::json!({
        "profile": "dcent.telemetry.consent/v1",
        "schema": 1,
        "collect_enabled": c.collect_enabled,
        "classes": c.classes,
        "health_tier": c.health_tier,
        "transmit_enabled": c.transmit_enabled,
        "route_exposed": c.route_exposed(),
        "warning": if state.telemetry.warned_transmit_without_collect {
            "transmit-consent is set but collect-consent is OFF — the receipts route stays inert"
        } else {
            ""
        },
    });
    let _ = write_response(
        stream,
        200,
        "OK",
        "application/json",
        body.to_string().as_bytes(),
    );
}

/// GET /api/telemetry/receipts?class=&since_seq= — READ-ONLY pull route.
/// 404 while collect-consent is OFF (route unexposed — R6 §3 (e)); 403
/// while transmit-consent is OFF (route exists, gated).
fn route_telemetry_receipts(
    stream: &mut std::net::TcpStream,
    state: &mut DeviceState,
    req: &Request,
) {
    if !state.telemetry.consent().collect_enabled {
        let _ = write_response(
            stream,
            404,
            "Not Found",
            "application/json",
            b"{\"error\":\"not found\"}",
        );
        return;
    }
    if !state.telemetry.consent().transmit_enabled {
        let body = serde_json::json!({
            "error": "transmit-consent is OFF — the receipts route is not exposed (two-step opt-in, step 2 missing)",
            "rejected": true,
        });
        let _ = write_response(stream, 403, "Forbidden", "application/json", body.to_string().as_bytes());
        return;
    }
    let class = req.query_param("class").unwrap_or_default();
    if !crate::telemetry::CLASSES.contains(&class.as_str()) {
        let body = serde_json::json!({
            "error": "unknown class; expected one of boot_witness|update_transition|mining_health|tuning_convergence|fault",
        });
        let _ = write_response(stream, 400, "Bad Request", "application/json", body.to_string().as_bytes());
        return;
    }
    let since: u64 = req
        .query_param("since_seq")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let rows = state.telemetry.rows_since(&class, since);
    let body = serde_json::json!({
        "profile": crate::telemetry::PULL_PROFILE,
        "schema": RECEIPT_SCHEMA,
        "device_id": state.cfg.device_id,
        "class": class,
        "since_seq": since,
        "rows": rows,
        "coverage": state.telemetry.coverage(),
    });
    let _ = write_response(stream, 200, "OK", "application/json", body.to_string().as_bytes());
}

/// GET /api/telemetry/export-pack — the HUMAN export path (statement
/// §1 (c)): the operator reads/pulls a device-signed evidence pack by
/// explicit action and sends it to D-Central by any human channel. The
/// device transmits NOTHING. Requires collect-consent only (the operator
/// exporting their own local files is not transmission).
fn route_telemetry_export_pack(stream: &mut std::net::TcpStream, state: &mut DeviceState) {
    if !state.telemetry.consent().collect_enabled {
        let _ = write_response(
            stream,
            404,
            "Not Found",
            "application/json",
            b"{\"error\":\"not found\"}",
        );
        return;
    }
    let payload = crate::telemetry::EvidencePackPayload {
        schema: RECEIPT_SCHEMA,
        profile: EVIDENCE_PACK_PROFILE.to_string(),
        kind: "device".to_string(),
        created_unix: crate::identity::now_unix(),
        board_targets: vec![state.cfg.board_target.clone()],
        rows: state.telemetry.all_rows(),
        coverage: state.telemetry.coverage(),
        attestation: crate::telemetry::ATTESTATION_SENTENCE.to_string(),
    };
    match crate::telemetry::EvidencePack::sign(payload, &state.identity) {
        Ok(pack) => {
            let body = serde_json::to_vec(&pack).unwrap_or_else(|_| b"{}".to_vec());
            let _ = write_response(stream, 200, "OK", "application/json", &body);
        }
        Err(e) => {
            let body = serde_json::json!({ "error": format!("pack sign failed: {e}") });
            let _ = write_response(stream, 500, "Error", "application/json", body.to_string().as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{
        ConfigPushPayload, SignedConfigPush, CONFIG_PUSH_PROFILE, CONFIG_PUSH_SCHEMA,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::io::{Read, Write};
    use std::net::TcpStream;

    fn operator_pair() -> (SigningKey, String) {
        let seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5));
        let sk = SigningKey::from_bytes(&seed);
        let vk = VerifyingKey::from(&sk);
        let mut hex = String::new();
        for b in vk.to_bytes() {
            hex.push_str(&format!("{:02x}", b));
        }
        (sk, hex)
    }

    pub(crate) fn http_call(addr: std::net::SocketAddr, req: &[u8]) -> (u16, String) {
        let mut s = TcpStream::connect(addr).expect("connect sim");
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        s.write_all(req).expect("write");
        let mut buf = String::new();
        s.read_to_string(&mut buf).expect("read");
        let status: u16 = buf
            .split_whitespace()
            .nth(1)
            .and_then(|t| t.parse().ok())
            .unwrap_or(0);
        let body = buf
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    pub(crate) fn spawn_one(pubkey_hex: &str) -> SimHandle {
        let cfg = SimDeviceConfig::from_slot(
            0,
            "S9",
            "am1-s9",
            13.5,
            780.0,
            vec![61.5, 58.25],
            pubkey_hex,
        );
        SimDevice::spawn(cfg).expect("spawn sim device")
    }

    #[test]
    fn status_and_metrics_serve_documented_envelope() {
        let (_sk, pk) = operator_pair();
        let mut dev = spawn_one(&pk);
        let (status, body) = http_call(
            dev.addr,
            b"GET /api/status HTTP/1.1\r\nHost: sim\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 200);
        let parsed: DeviceStatus = serde_json::from_str(&body).expect("status parses");
        assert_eq!(parsed.profile, STATUS_PROFILE);
        assert_eq!(parsed.board_target, "am1-s9");
        assert_eq!(parsed.api_port, dev.addr.port());
        assert_eq!(parsed.config_fingerprint.len(), 16);
        assert_eq!(parsed.version, "0.9.0-sim");

        let (status, metrics) = http_call(
            dev.addr,
            b"GET /metrics HTTP/1.1\r\nHost: sim\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 200);
        assert!(metrics.contains("dcentos_sim_hashrate_ths"), "metrics: {metrics}");
        assert!(metrics.contains("dcentos_sim_power_watts"));
        dev.stop();
    }

    #[test]
    fn accepted_push_changes_running_config_and_fingerprint() {
        let (sk, pk) = operator_pair();
        let mut dev = spawn_one(&pk);
        let payload = ConfigPushPayload {
            schema: CONFIG_PUSH_SCHEMA,
            product: "DCENT_OS".to_string(),
            board_targets: vec!["am1-s9".to_string()],
            semantics: PushSemantics::Merge,
            config: [(
                "pool_url".to_string(),
                serde_json::json!("stratum+tcp://sim.local:3333"),
            )]
            .into_iter()
            .collect(),
        };
        let payload_str = serde_json::to_string(&payload).expect("ser");
        let sig = sk.sign(payload_str.as_bytes());
        let mut sig_hex = String::new();
        for b in sig.to_bytes() {
            sig_hex.push_str(&format!("{:02x}", b));
        }
        let env = SignedConfigPush {
            profile: CONFIG_PUSH_PROFILE.to_string(),
            payload: payload_str,
            signature: sig_hex,
        };
        let body = serde_json::to_string(&env).expect("ser env");
        let req = format!(
            "POST /api/config/apply HTTP/1.1\r\nHost: sim\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let (status, resp) = http_call(dev.addr, req.as_bytes());
        assert_eq!(status, 200, "valid push must be accepted: {resp}");
        assert!(resp.contains("\"applied\":true"));

        let (_, status_body) = http_call(
            dev.addr,
            b"GET /api/status HTTP/1.1\r\nHost: sim\r\nConnection: close\r\n\r\n",
        );
        let parsed: DeviceStatus = serde_json::from_str(&status_body).expect("status");
        assert_eq!(parsed.pool_url, "stratum+tcp://sim.local:3333");
        dev.stop();
    }

    #[test]
    fn enroll_endpoints_refuse_without_an_open_window() {
        let (_sk, pk) = operator_pair();
        let mut dev = spawn_one(&pk);
        let (status, body) = http_call(
            dev.addr,
            b"GET /api/enroll/csr?nonce=aabbccddeeff00112233445566778899 HTTP/1.1\r\nHost: sim\r\nX-Dcent-Pairing: 00\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 403, "rejected-unpaired: {body}");
        assert!(body.contains("rejected-unpaired"));
        let (status, _) = http_call(
            dev.addr,
            b"POST /api/enroll/issue HTTP/1.1\r\nHost: sim\r\nContent-Length: 2\r\nX-Dcent-Pairing: 00\r\nConnection: close\r\n\r\n{}",
        );
        assert_eq!(status, 403);
        dev.stop();
    }

    #[test]
    fn upgrade_endpoints_exist_and_check_refuses_foreign_board() {
        let (_sk, pk) = operator_pair();
        let mut dev = spawn_one(&pk);
        let contract = crate::upgrade::UpdateContract {
            profile: crate::upgrade::UPDATE_CONTRACT_PROFILE.into(),
            schema: crate::upgrade::UPDATE_CONTRACT_SCHEMA,
            board_target: "am3-s21".into(),
            version: "1.0.0".into(),
            minimum_version: "0.9.0".into(),
            artifact_kind: crate::upgrade::ArtifactKind::SysupgradeTar,
            install_route: crate::upgrade::InstallRoute::FirstInstallAndSelfUpdate,
            hardware_recipe: "board-default".into(),
            sha256: "ab".repeat(32),
            url: "https://m/x.tar".into(),
            size: 4,
        };
        let body = serde_json::to_string(&contract).expect("ser");
        let req = format!(
            "POST /api/system/update/check HTTP/1.1\r\nHost: sim\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let (status, resp) = http_call(dev.addr, req.as_bytes());
        assert_eq!(status, 403, "foreign board must be refused: {resp}");
        assert!(resp.contains("exact installed board"));
        let (status, _) = http_call(
            dev.addr,
            b"GET /api/system/update/operation HTTP/1.1\r\nHost: sim\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 200);
        dev.stop();
    }

    #[test]
    fn pairing_window_open_and_close_via_handle() {
        let (_sk, pk) = operator_pair();
        let mut dev = spawn_one(&pk);
        let code = dev.open_pairing_window().expect("code");
        assert_eq!(code.len(), 20);
        assert!(dev.pairing_window_open());
        dev.close_pairing_window();
        assert!(!dev.pairing_window_open());
        dev.stop();
    }
}
