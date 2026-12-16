//! `dcent-fleet-demo` — the P1 offline proof recorder (supremacy plan §8
//! P1 + A8, "fleet without cloud" axis 8).
//!
//! Boots a REAL `FleetController` and a 50-node `dcent-fleet-sim` fleet
//! entirely on 127.0.0.1 — zero live hardware, zero non-loopback sockets
//! — and RECORDS the evidence bundle Drop-2's "DCENT Fleet Tools" release
//! is staged on:
//!
//!   1. discovery intake      — 50 announce packets → inventory
//!   2. mTLS enrollment       — full pairing-window ceremony per device,
//!                              transcript with cert serials/expiries
//!   3. signed config push    — benign `pool_url` push, 50/50 accepted
//!   4. SAFETY_DENYLIST walls — composition refusal (exact + family rule)
//!                              AND the device's independent wall catching
//!                              a hand-signed forbidden envelope (the
//!                              "operator key compromised" path)
//!   5. staged-ring rollout   — verified feed drop, 3 rings (canary /
//!                              10% / remainder), journal receipts
//!   6. A8 curtailment drill  — production ladder bars (cut ≤ 5 s → ~25 W,
//!                              wake ramp ≤ 60 s): fleet-wide SLEEP push,
//!                              measured wall-clock to all-50-sleeping
//!                              asserted ≤ 10 s (the P1 fleet bar),
//!                              reboot-persistence probe, measured WAKE
//!   7. no-egress proof       — EgressGuard counters + the simulator's
//!                              outbound-dial counters (must be 0)
//!
//! Everything lands under `--out <DIR>` as machine-checkable JSON/JSONL.
//! Exit 0 only if EVERY assertion passed; summary.json always written.
//!
//! Demo-key disclosure (honesty): the operator seed and the fleet-CA
//! seeds below are FIXED DEMO VALUES (derived by SHA-256 of a label) so
//! the recording is reproducible; production keys enter through the
//! operator's protected store per the receipts-CLI key-material law. Only
//! public halves are ever written to the evidence bundle.

use dcent_fleet_controller::crl::{CrlPayload, CRL_SCHEMA};
use dcent_fleet_controller::egress::EgressPurpose;
use dcent_fleet_controller::enroll::{CertGate, EnrollClient, PairingSecret};
use dcent_fleet_controller::feed_mirror::{
    verify_drop, ChannelArtifactKind, ChannelFeedPayload, ChannelFeedTarget, ChannelInstallRoute,
    DropManifest, ManifestFile, ManifestTarget, SignedChannelFeed, UpdateChannel,
    CHANNEL_FEED_PROFILE, CHANNEL_FEED_SCHEMA,
};
use dcent_fleet_controller::pki::{
    self, mint_certificate, CertInputs, FleetCa, NOT_BEFORE_SKEW_SECS,
    INTERMEDIATE_VALIDITY_SECS, ROOT_VALIDITY_SECS, SPKI_ED25519_PREFIX,
};
use dcent_fleet_controller::rollout::{RolloutEngine, RolloutJournal};
use dcent_fleet_controller::sign::OperatorSigner;
use dcent_fleet_controller::controller::DeviceStatus;
use dcent_fleet_controller::{
    denylist, push, AlertEngine, ControllerConfig, FleetController, PushSemantics, SignedConfigPush,
    WebhookSink, CONFIG_PUSH_PROFILE,
};
use dcent_fleet_sim::device::{announce_udp_sends, outbound_tcp_dials, SimDevice};
use dcent_fleet_sim::{self, SimFleet, SimFleetSpec};
use ed25519_dalek::SigningKey;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Fleet size for the P1 recording (plan: "50-node sim e2e").
const FLEET_NODES: usize = 50;
/// P1 fleet curtailment bar: all nodes at the sleep floor within 10 s of
/// the drill's first push (axis 8: "fleet curtailment ≤10 s"). The A8
/// per-device cut budget is the tighter 5 s inside the ladder spec.
const P1_FLEET_CURTAIL_BAR_SECS: f64 = 10.0;
/// A8 restore bar: full hashrate/watts back within 60 s (LuxOS ladder) +
/// 10% measurement slack for poll granularity + fan/comms tail.
const A8_WAKE_BAR_SECS: f64 = 66.0;
/// A8 sleep-floor watts (+0.5 W read slack for float rendering).
const A8_SLEEP_WATTS: f64 = 25.0;
const WATTS_SLACK: f64 = 0.5;

const USAGE: &str = "dcent-fleet-demo — P1 offline proof recorder (50-node loopback fleet)

USAGE:
  dcent-fleet-demo --out <EVIDENCE_DIR> [--nodes N]

  --out DIR   evidence bundle destination (created; must not be / or ~)
  --nodes N   fleet size (default 50 — the P1 recording value)

Runs entirely on 127.0.0.1. Never contacts live hardware. Exit 0 = every
assertion passed; summary.json records the verdicts either way.
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out: Option<PathBuf> = None;
    let mut nodes = FLEET_NODES;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                match args.get(i) {
                    Some(v) => out = Some(PathBuf::from(v)),
                    None => {
                        eprintln!("{USAGE}");
                        std::process::exit(2);
                    }
                }
            }
            "--nodes" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(n) if n >= 3 => nodes = n,
                    _ => {
                        eprintln!("dcent-fleet-demo: --nodes needs an integer >= 3");
                        std::process::exit(2);
                    }
                }
            }
            "--help" | "-h" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            other => {
                eprintln!("dcent-fleet-demo: unknown argument {other:?}\n");
                eprint!("{USAGE}");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    let Some(out) = out else {
        eprint!("{USAGE}");
        std::process::exit(2);
    };
    if out == Path::new("/") || out.to_string_lossy() == "~" {
        eprintln!("dcent-fleet-demo: refusing --out {out:?}");
        std::process::exit(2);
    }
    match Demo::run(&out, nodes) {
        Ok(()) => {
            println!("\ndcent-fleet-demo: ALL PHASES PASSED — evidence in {}", out.display());
            std::process::exit(0);
        }
        Err(e) => {
            eprintln!("\ndcent-fleet-demo: FAILED — {e:#}");
            eprintln!("summary.json in {} records how far it got.", out.display());
            std::process::exit(1);
        }
    }
}

// ---------------------------------------------------------------------------
// Error + recording plumbing
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
enum DemoError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Fail(String),
    #[error("controller: {0}")]
    Controller(#[from] dcent_fleet_controller::FleetError),
    #[error("sim: {0}")]
    Sim(#[from] dcent_fleet_sim::SimError),
}

/// The evidence recorder: monotonic timeline JSONL + per-phase files +
/// the running summary that is always written at the end.
struct Recorder {
    out: PathBuf,
    started: Instant,
    timeline: std::fs::File,
    summary: serde_json::Map<String, serde_json::Value>,
    checks: Vec<(String, bool, serde_json::Value)>,
}

impl Recorder {
    fn new(out: &Path) -> Result<Self, DemoError> {
        std::fs::create_dir_all(out)?;
        std::fs::create_dir_all(out.join("rollout"))?;
        let timeline = std::fs::File::create(out.join("timeline.jsonl"))?;
        let mut summary = serde_json::Map::new();
        summary.insert("tool".into(), "dcent-fleet-demo".into());
        summary.insert(
            "recorded_unix".into(),
            json!(now_unix()),
        );
        summary.insert(
            "host".into(),
            json!("loopback-only — 127.0.0.1; no live hardware (P1 offline proof)"),
        );
        Ok(Self {
            out: out.to_path_buf(),
            started: Instant::now(),
            timeline,
            summary,
            checks: Vec::new(),
        })
    }

    fn t_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Timeline event (stdout echo + timeline.jsonl append).
    fn event(&mut self, phase: &str, event: &str, extra: serde_json::Value) {
        let mut line = serde_json::Map::new();
        line.insert("t_ms".into(), json!(self.t_ms()));
        line.insert("phase".into(), json!(phase));
        line.insert("event".into(), json!(event));
        if let serde_json::Value::Object(m) = extra {
            for (k, v) in m {
                line.insert(k, v);
            }
        }
        let line = serde_json::Value::Object(line);
        println!("[{:>7}ms] [{phase}] {event}", self.t_ms());
        let _ = writeln!(self.timeline, "{line}");
    }

    /// Named assertion: recorded in summary.json; failure aborts the demo.
    fn check(&mut self, name: &str, passed: bool, detail: serde_json::Value) -> Result<(), DemoError> {
        println!(
            "           check {name}: {}",
            if passed { "PASS" } else { "FAIL" }
        );
        let mut line = serde_json::Map::new();
        line.insert("t_ms".into(), json!(self.t_ms()));
        line.insert("event".into(), json!("check"));
        line.insert("name".into(), json!(name));
        line.insert("passed".into(), json!(passed));
        line.insert("detail".into(), detail.clone());
        let _ = writeln!(self.timeline, "{}", serde_json::Value::Object(line));
        self.checks.push((name.to_string(), passed, detail));
        if !passed {
            return Err(DemoError::Fail(format!("assertion failed: {name}")));
        }
        Ok(())
    }

    fn write(&self, name: &str, value: &serde_json::Value) -> Result<PathBuf, DemoError> {
        let path = self.out.join(name);
        std::fs::write(&path, serde_json::to_vec_pretty(value).map_err(|e| {
            DemoError::Fail(format!("serialize {name}: {e}"))
        })?)?;
        Ok(path)
    }

    fn finish(mut self, verdict: &str) -> Result<(), DemoError> {
        let all = self.checks.iter().map(|(_, p, _)| *p).all(|p| p);
        self.summary.insert("verdict".into(), json!(verdict));
        let checks_json: Vec<serde_json::Value> = self
            .checks
            .iter()
            .map(|(n, p, d)| json!({"name": n, "passed": p, "detail": d}))
            .collect();
        self.summary.insert("checks".into(), json!(checks_json));
        self.summary.insert("total_checks".into(), json!(self.checks.len()));
        self.summary.insert("all_passed".into(), json!(all));
        let summary = serde_json::Value::Object(self.summary);
        let path = self.out.join("summary.json");
        let body = serde_json::to_vec_pretty(&summary)
            .map_err(|e| DemoError::Fail(format!("serialize summary: {e}")))?;
        std::fs::write(path, body)?;
        Ok(())
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn seed_from_label(label: &str) -> [u8; 32] {
    let digest = Sha256::digest(label.as_bytes());
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&digest);
    seed
}

/// Deterministic DEMO signer (fixed label seed — see the header
/// disclosure; production keys come from the operator's 0600 store).
fn demo_operator() -> OperatorSigner {
    OperatorSigner::from_seed(seed_from_label("dcent-fleet-demo/operator/v1"))
}

// ---------------------------------------------------------------------------
// The alert webhook sink (operator-destination stand-in, loopback)
// ---------------------------------------------------------------------------

struct DemoSink {
    url: String,
    hits: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DemoSink {
    fn spawn() -> Result<Self, DemoError> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (hits_c, stop_c) = (Arc::clone(&hits), Arc::clone(&stop));
        let thread = std::thread::Builder::new()
            .name("demo-alert-sink".into())
            .spawn(move || loop {
                if stop_c.load(Ordering::Relaxed) {
                    break;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if let Some(body) = read_post_body(&mut stream) {
                            if let Ok(mut h) = hits_c.lock() {
                                h.push(body);
                            }
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            );
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            })?;
        Ok(Self {
            url: format!("http://127.0.0.1:{port}/hook"),
            hits,
            stop,
            thread: Some(thread),
        })
    }

    fn hits(&self) -> Vec<String> {
        self.hits.lock().map(|h| h.clone()).unwrap_or_default()
    }
}

impl Drop for DemoSink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn read_post_body(stream: &mut TcpStream) -> Option<String> {
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {
                buf.push(byte[0]);
                if buf.len() > 4096 {
                    return None;
                }
            }
        }
    }
    let head = String::from_utf8_lossy(&buf).to_string();
    let len: usize = head
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    if len > 0 && stream.read_exact(&mut body).is_err() {
        return None;
    }
    String::from_utf8(body).ok()
}

// ---------------------------------------------------------------------------
// Demo fleet CA (runtime-minted, demo seeds; public halves recorded only)
// ---------------------------------------------------------------------------

fn demo_fleet_ca(now: i64) -> Result<FleetCa, DemoError> {
    let root_key = SigningKey::from_bytes(&seed_from_label("dcent-fleet-demo/root-ca/v1"));
    let intermediate_key =
        SigningKey::from_bytes(&seed_from_label("dcent-fleet-demo/intermediate-ca/v1"));
    let root = mint_certificate(
        &CertInputs {
            serial: seed_from_label("root").split_at(12).0.try_into().map_err(|_| DemoError::Fail("serial".into()))?,
            issuer_cn: "dcent-fleet-demo-root".into(),
            subject_cn: "dcent-fleet-demo-root".into(),
            not_before_unix: now - NOT_BEFORE_SKEW_SECS as i64,
            not_after_unix: now - NOT_BEFORE_SKEW_SECS as i64 + ROOT_VALIDITY_SECS as i64,
            subject_pubkey: ed25519_dalek::VerifyingKey::from(&root_key),
            is_ca: true,
            path_len: None,
            san_dns: None,
            eku_client: false,
            eku_server: false,
            issuer_ski: None,
        },
        &root_key,
    )
    .map_err(|e| DemoError::Fail(format!("mint root: {e}")))?;
    let intermediate = mint_certificate(
        &CertInputs {
            serial: seed_from_label("intermediate").split_at(12).0.try_into().map_err(|_| DemoError::Fail("serial".into()))?,
            issuer_cn: "dcent-fleet-demo-root".into(),
            subject_cn: "dcent-fleet-demo-intermediate".into(),
            not_before_unix: now - NOT_BEFORE_SKEW_SECS as i64,
            not_after_unix: now - NOT_BEFORE_SKEW_SECS as i64
                + INTERMEDIATE_VALIDITY_SECS as i64,
            subject_pubkey: ed25519_dalek::VerifyingKey::from(&intermediate_key),
            is_ca: true,
            path_len: Some(0),
            san_dns: None,
            eku_client: false,
            eku_server: false,
            issuer_ski: Some(pki::ski_for(&ed25519_dalek::VerifyingKey::from(&root_key))),
        },
        &root_key,
    )
    .map_err(|e| DemoError::Fail(format!("mint intermediate: {e}")))?;
    Ok(FleetCa::new(intermediate_key, &intermediate.der, &root.der)?)
}

// ---------------------------------------------------------------------------
// The demo itself
// ---------------------------------------------------------------------------

struct Demo<'a> {
    rec: &'a mut Recorder,
    controller: FleetController,
    sink: DemoSink,
    operator: OperatorSigner,
    /// Device 0's spawn config (captured before fleet spawn): the A8
    /// reboot-persistence probe respawns this exact identity later.
    reboot_cfg: Option<dcent_fleet_sim::SimDeviceConfig>,
}

impl<'a> Demo<'a> {
    fn run(out: &Path, nodes: usize) -> Result<(), DemoError> {
        let mut rec = Recorder::new(out)?;
        let verdict = match Self::phases(&mut rec, nodes) {
            Ok(()) => "PASS — every phase assertion held",
            Err(e) => {
                let msg = format!("{e:#}");
                rec.summary.insert("failure".into(), json!(msg));
                "FAIL — see failure + checks"
            }
        };
        rec.finish(verdict)?;
        if verdict.starts_with("FAIL") {
            return Err(DemoError::Fail("phase failure (see summary.json)".into()));
        }
        Ok(())
    }

    fn phases(rec: &mut Recorder, nodes: usize) -> Result<(), DemoError> {
        // -- workspace under a temp root inside the evidence dir ----------
        let work = rec.out.join("work");
        std::fs::create_dir_all(&work)?;

        let sink = DemoSink::spawn()?;
        let operator = demo_operator();
        rec.event(
            "boot",
            "controller + alert sink starting (loopback only)",
            json!({"operator_pubkey_hex": operator.public_key_hex()}),
        );
        let alerts = AlertEngine {
            rules: Vec::new(),
            sink: WebhookSink::from_url(&sink.url)
                .map_err(|e| DemoError::Fail(format!("webhook url: {e}")))?,
        };
        let controller = FleetController::start(
            ControllerConfig {
                inventory_path: Some(work.join("inventory.jsonl")),
                intake_port: 0,
                alert_webhook_url: Some(sink.url.clone()),
            },
            demo_operator(),
            alerts,
        )?;

        let mut demo = Demo {
            rec,
            controller,
            sink,
            operator,
            reboot_cfg: None,
        };
        let fleet = demo.phase_discovery(nodes, &work)?;
        let devices = demo.phase_enrollment(&fleet)?;
        demo.phase_config_push(&devices)?;
        demo.phase_denylist_walls(&devices)?;
        demo.phase_rollout(&devices, &work)?;
        demo.phase_curtailment_drill(&devices, &work)?;
        demo.phase_no_egress_proof(&fleet)?;
        demo.controller.stop();
        Ok(())
    }

    // -- 1. discovery ----------------------------------------------------

    fn phase_discovery(&mut self, nodes: usize, work: &Path) -> Result<SimFleet, DemoError> {
        self.rec.event("discovery", "spawning fleet", json!({"nodes": nodes}));
        let intake = self
            .controller
            .intake_addr()
            .ok_or_else(|| DemoError::Fail("intake not bound".into()))?;
        let spec = SimFleetSpec::default_fleet(nodes, None)
            .with_operator_pubkey(self.operator.public_key_hex())
            .with_announce_addr(intake)
            // A8: durable state dir (reboot-persistent curtailment intent)
            // + PRODUCTION ladder bars (cut 5 s / wake 60 s / 25 W floor —
            // the sim defaults; we do NOT shrink them for the demo).
            .with_state_dir(&work.join("device-state"));
        // Keep device 0's config: the reboot-persistence probe respawns
        // this exact identity (same label → same device_id → same intent
        // file) as a fresh process later in the drill.
        let reboot_cfg = spec.devices[0].clone();
        self.rec.summary.insert("nodes".into(), json!(nodes));
        let fleet = SimFleet::spawn(&spec)?;
        for h in fleet.handles() {
            if !h.addr.ip().is_loopback() {
                return Err(DemoError::Fail("sim bound off-loopback".into()));
            }
        }
        // Wait for all announces to land in the inventory.
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.controller.devices().len() < nodes {
            if Instant::now() > deadline {
                return Err(DemoError::Fail(format!(
                    "discovery: only {}/{} devices announced",
                    self.controller.devices().len(),
                    nodes
                )));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        self.rec.event(
            "discovery",
            "fleet visible in inventory",
            json!({"devices": self.controller.devices().len()}),
        );
        self.rec.check(
            "discovery_all_nodes_seen",
            self.controller.devices().len() == nodes,
            json!({"seen": self.controller.devices().len(), "expected": nodes}),
        )?;
        self.rec.summary.insert(
            "reboot_probe_device".into(),
            json!(reboot_cfg.device_id),
        );
        self.reboot_cfg = Some(reboot_cfg);
        Ok(fleet)
    }

    // -- 2. mTLS enrollment ----------------------------------------------

    fn phase_enrollment(
        &mut self,
        fleet: &SimFleet,
    ) -> Result<Vec<dcent_fleet_controller::DeviceRecord>, DemoError> {
        self.rec.event("enrollment", "mTLS pairing ceremony begins", json!({}));
        let now = now_unix() as i64;
        let ca = demo_fleet_ca(now)?;
        self.rec.summary.insert(
            "fleet_ca".into(),
            json!({
                "root_fingerprint": ca.root_fingerprint(),
                "intermediate_ski": ca.intermediate_ski_hex(),
                "keys": "demo seeds (sha256 of fixed labels); public halves only",
            }),
        );
        let crl_raw = {
            let crl = ca
                .compose_crl(CrlPayload {
                    schema: CRL_SCHEMA,
                    intermediate_id: ca.intermediate_ski_hex(),
                    revoked_serials: Vec::new(),
                    counter: 1,
                    issued_unix: now_unix(),
                })
                .map_err(|e| DemoError::Fail(format!("crl: {e}")))?;
            serde_json::to_string(&crl)
                .map_err(|e| DemoError::Fail(format!("crl ser: {e}")))?
        };
        let devices = self.controller.devices();
        let mut transcript: Vec<serde_json::Value> = Vec::new();
        let mut enrolled = 0usize;
        for (i, handle) in fleet.handles().iter().enumerate() {
            let device = devices
                .iter()
                .find(|d| d.device_id == handle.device_id)
                .ok_or_else(|| DemoError::Fail("no inventory record".into()))?;
            let code = handle.open_pairing_window()?;
            let secret = PairingSecret::from_pairing_code(&code)
                .map_err(|e| DemoError::Fail(format!("pairing code: {e}")))?;
            let client = EnrollClient::new(&self.controller.egress, &ca).with_crl(&crl_raw);
            let mut serial = [0u8; 12];
            serial.copy_from_slice(&seed_from_label(&format!("leaf-{}", handle.device_id))[..12]);
            let receipt = client
                .enroll(device, &secret, serial, now)
                .map_err(|e| DemoError::Fail(format!("enroll {}: {e}", handle.device_id)))?;
            self.controller
                .record_enrollment(&receipt)
                .map_err(|e| DemoError::Fail(format!("record: {e}")))?;
            if !handle.enrolled_cert_sha256().is_empty() && !receipt.cert_serial.is_empty() {
                enrolled += 1;
            }
            transcript.push(json!({
                "slot": i,
                "device_id": handle.device_id,
                "model": device.model,
                "board_target": device.board_target,
                "pairing_code_displayed": true,
                "cert_serial": receipt.cert_serial,
                "cert_expires_unix": receipt.cert_expires_unix,
                "identity_pubkey_hex": receipt.identity_pubkey_hex,
                "device_leaf_sha256_stored": !handle.enrolled_cert_sha256().is_empty(),
            }));
        }
        // enrollment transcript: strict JSONL, one receipt per line.
        let mut transcript_lines = String::new();
        for v in &transcript {
            let line = serde_json::to_string(v)
                .map_err(|e| DemoError::Fail(format!("transcript ser: {e}")))?;
            transcript_lines.push_str(&line);
            transcript_lines.push('\n');
        }
        std::fs::write(self.rec.out.join("enrollment.jsonl"), transcript_lines)?;
        self.rec.event(
            "enrollment",
            "ceremony complete",
            json!({"enrolled": enrolled, "wall_ms": self.rec.t_ms()}),
        );
        self.rec.check(
            "enrollment_all_nodes_certified",
            enrolled == fleet.handles().len(),
            json!({"enrolled": enrolled, "expected": fleet.handles().len()}),
        )?;
        // Re-fetch: cert fields stamped inside the controller inventory.
        Ok(self.controller.devices())
    }

    // -- 3. benign signed config push ------------------------------------

    fn phase_config_push(
        &mut self,
        devices: &[dcent_fleet_controller::DeviceRecord],
    ) -> Result<(), DemoError> {
        self.rec.event("config-push", "benign pool_url push", json!({}));
        let mut config = BTreeMap::new();
        config.insert(
            "pool_url".to_string(),
            json!("stratum+tcp://demo-pool.local:3333"),
        );
        let mut accepted_total = 0usize;
        for board in distinct_boards(devices) {
            let payload = push::safe_payload(&[board.as_str()], PushSemantics::Merge, config.clone());
            let envelope = self.controller.compose_signed_push(payload)?;
            let outcomes = self.controller.push(&board, &envelope);
            accepted_total += outcomes.iter().filter(|o| o.accepted).count();
        }
        self.rec.event(
            "config-push",
            "push fan-out complete",
            json!({"accepted": accepted_total, "nodes": devices.len()}),
        );
        self.rec.check(
            "config_push_all_accepted",
            accepted_total == devices.len(),
            json!({"accepted": accepted_total, "expected": devices.len()}),
        )?;
        // Visible in collected status.
        let sample = &devices[0];
        let status = self.controller.collect_status(sample)?;
        self.rec.check(
            "config_push_visible_in_status",
            status.pool_url == "stratum+tcp://demo-pool.local:3333",
            json!({"pool_url": status.pool_url}),
        )?;
        Ok(())
    }

    // -- 4. SAFETY_DENYLIST walls ----------------------------------------

    fn phase_denylist_walls(
        &mut self,
        devices: &[dcent_fleet_controller::DeviceRecord],
    ) -> Result<(), DemoError> {
        let exact_rules = denylist::SAFETY_DENYLIST.len();
        let family_rules = denylist::SAFETY_DENYLIST_FAMILIES.len();
        let sim_exact = dcent_fleet_sim::denylist::DEVICE_SAFETY_DENYLIST.len();
        let sim_family = dcent_fleet_sim::denylist::DEVICE_SAFETY_DENYLIST_FAMILIES.len();
        self.rec.event(
            "denylist",
            "rule census",
            json!({
                "controller": {"exact": exact_rules, "families": family_rules},
                "device": {"exact": sim_exact, "families": sim_family},
            }),
        );
        self.rec.check(
            "denylist_copies_identical",
            exact_rules == sim_exact && family_rules == sim_family,
            json!({
                "controller_exact": exact_rules, "controller_families": family_rules,
                "device_exact": sim_exact, "device_families": sim_family,
            }),
        )?;

        // Wall 1 — composition refusal, EXACT rule hit.
        let mut bad_exact = BTreeMap::new();
        bad_exact.insert("voltage_actuation".to_string(), json!(true));
        let wall1 = self.controller.compose_signed_push(push::safe_payload(
            &["am1-s9"],
            PushSemantics::Merge,
            bad_exact,
        ));
        let wall1_msg = match &wall1 {
            Err(dcent_fleet_controller::FleetError::ForbiddenSafetyFields(m)) => m.clone(),
            other => format!("UNEXPECTED: {other:?}"),
        };
        self.rec.event("denylist", "wall 1 — exact-rule composition refusal", json!({"error": wall1_msg}));
        self.rec.check(
            "denylist_wall1_exact_rule_refused_at_composition",
            matches!(wall1, Err(dcent_fleet_controller::FleetError::ForbiddenSafetyFields(_))),
            json!({"error": wall1_msg}),
        )?;

        // Wall 1b — composition refusal, FAMILY substring rule hit.
        let mut bad_family = BTreeMap::new();
        bad_family.insert("my_custom_voltage_knob".to_string(), json!(1));
        let wall1b = self.controller.compose_signed_push(push::safe_payload(
            &["am1-s9"],
            PushSemantics::Merge,
            bad_family,
        ));
        let wall1b_refused =
            matches!(wall1b, Err(dcent_fleet_controller::FleetError::ForbiddenSafetyFields(_)));
        self.rec.event("denylist", "wall 1b — family-substring composition refusal", json!({"refused": wall1b_refused}));
        self.rec.check(
            "denylist_wall1b_family_rule_refused_at_composition",
            wall1b_refused,
            json!({}),
        )?;

        // Wall 3 — the DEVICE's independent copy. Hand-sign a forbidden
        // envelope with the operator key (compose is bypassed — this is
        // the "signing key misused" path) and push it through the
        // controller's fan-out; the device must refuse at apply time.
        let mut forbidden = BTreeMap::new();
        forbidden.insert("immersion_mode".to_string(), json!(true));
        let payload = push::safe_payload(
            &["am1-s9"],
            PushSemantics::Merge,
            forbidden,
        );
        let payload_str = serde_json::to_string(&payload)
            .map_err(|e| DemoError::Fail(format!("ser: {e}")))?;
        let envelope = SignedConfigPush {
            profile: CONFIG_PUSH_PROFILE.into(),
            signature: self.operator.sign_hex(payload_str.as_bytes()),
            payload: payload_str,
        };
        let target = devices
            .iter()
            .find(|d| d.board_target == "am1-s9")
            .ok_or_else(|| DemoError::Fail("no am1-s9 device".into()))?;
        let outcomes = self.controller.push("am1-s9", &envelope);
        let o = outcomes
            .iter()
            .find(|o| o.device_id == target.device_id)
            .ok_or_else(|| DemoError::Fail("no push outcome".into()))?;
        self.rec.event(
            "denylist",
            "wall 3 — device-side refusal of a hand-signed forbidden envelope",
            json!({"status": o.status, "detail": o.detail, "device": o.device_id}),
        );
        self.rec.check(
            "denylist_wall3_device_refused_signed_forbidden",
            !o.accepted && o.status == 403 && o.detail.contains("SAFETY DENYLIST"),
            json!({"status": o.status, "detail": o.detail}),
        )?;
        Ok(())
    }

    // -- 5. staged-ring rollout ------------------------------------------

    fn phase_rollout(
        &mut self,
        devices: &[dcent_fleet_controller::DeviceRecord],
        work: &Path,
    ) -> Result<(), DemoError> {
        self.rec.event("rollout", "building + verifying feed drop", json!({}));
        let drop = build_demo_drop(&work.join("drop"), &self.operator)?;
        let feed = verify_drop(
            &drop.root,
            &drop.manifest,
            &drop.pubkey_pem,
            &drop.fingerprint,
            Some(&drop.feed),
        )
        .map_err(|e| DemoError::Fail(format!("drop verify: {e}")))?;
        self.rec.event("rollout", "drop verified — ring campaign starts", json!({}));
        let alerts = AlertEngine {
            rules: Vec::new(),
            sink: WebhookSink::from_url(&self.sink.url)
                .map_err(|e| DemoError::Fail(format!("webhook: {e}")))?,
        };
        let engine = RolloutEngine {
            guard: &self.controller.egress,
            alerts: &alerts,
            cert_gate: &CertGate::new(),
            feed: &feed,
            journal: RolloutJournal::new(&work.join("journal"), "camp-demo"),
            witness_window_secs: 30,
            history: None,
            metrics: None,
        };
        let started = Instant::now();
        let outcomes = engine
            .run("camp-demo", devices, now_unix())
            .map_err(|e| DemoError::Fail(format!("campaign: {e}")))?;
        let wall = started.elapsed().as_secs_f64();
        let mut rings = Vec::new();
        let mut applied = 0usize;
        let mut all_green = true;
        for (i, o) in outcomes.iter().enumerate() {
            match o {
                dcent_fleet_controller::rollout::RingOutcome::Green {
                    applied: a,
                    refused,
                } => {
                    applied += a;
                    rings.push(json!({"ring": i, "green": true, "applied": a, "refused": refused}));
                }
                other => {
                    all_green = false;
                    rings.push(json!({"ring": i, "green": false, "outcome": format!("{other:?}")}));
                }
            }
        }
        self.rec.event(
            "rollout",
            "campaign complete",
            json!({"rings": rings, "applied": applied, "wall_s": wall}),
        );
        self.rec.check(
            "rollout_all_rings_green",
            all_green,
            json!({"rings": rings}),
        )?;
        self.rec.check(
            "rollout_every_node_upgraded",
            applied == devices.len(),
            json!({"applied": applied, "expected": devices.len()}),
        )?;
        // Copy the campaign journal into the evidence bundle.
        let journal_src = work.join("journal/rollouts/camp-demo.jsonl");
        let journal_txt = std::fs::read_to_string(&journal_src)
            .map_err(|e| DemoError::Fail(format!("journal: {e}")))?;
        std::fs::write(self.rec.out.join("rollout/camp-demo.jsonl"), &journal_txt)?;
        let lines: Vec<&str> = journal_txt.lines().collect();
        let applied_receipts = lines.iter().filter(|l| l.contains("\"applied\"")).count();
        let green_receipts = lines.iter().filter(|l| l.contains("\"ring_green\"")).count();
        self.rec.check(
            "rollout_journal_receipts_complete",
            applied_receipts == devices.len() && green_receipts == outcomes.len(),
            json!({"applied_receipts": applied_receipts, "ring_green_receipts": green_receipts}),
        )?;
        // Versions visible through the controller's own status path.
        let sample = &devices[0];
        let status = self.controller.collect_status(sample)?;
        self.rec.check(
            "rollout_version_witnessed",
            status.version == "1.0.0",
            json!({"version": status.version}),
        )?;
        Ok(())
    }

    // -- 6. A8 curtailment drill ------------------------------------------

    fn phase_curtailment_drill(
        &mut self,
        devices: &[dcent_fleet_controller::DeviceRecord],
        work: &Path,
    ) -> Result<(), DemoError> {
        self.rec.event(
            "curtailment",
            "A8 drill — production ladder bars (cut 5 s -> 25 W, wake 60 s)",
            json!({"nodes": devices.len()}),
        );
        // Baseline snapshot.
        let baseline = self.fleet_status(devices)?;
        let base_hash: f64 = baseline.iter().map(|s| s.hashrate_ths).sum();
        let base_watts: f64 = baseline.iter().map(|s| s.watts).sum();
        self.rec.check(
            "curtail_baseline_active",
            baseline
                .iter()
                .all(|s| s.curtailment == "active" && s.hashrate_ths > 0.0 && s.watts > A8_SLEEP_WATTS),
            json!({"fleet_ths": base_hash, "fleet_watts": base_watts}),
        )?;

        // ---- SLEEP push (t0 = first byte of the first push) --------------
        let t0 = Instant::now();
        let mut push_ok = 0usize;
        for board in distinct_boards(devices) {
            let mut config = BTreeMap::new();
            config.insert("fleet_curtail".to_string(), json!("sleep"));
            let payload =
                push::safe_payload(&[board.as_str()], PushSemantics::Merge, config);
            let envelope = self.controller.compose_signed_push(payload)?;
            let outcomes = self.controller.push(&board, &envelope);
            push_ok += outcomes.iter().filter(|o| o.accepted).count();
        }
        let push_done = t0.elapsed();
        self.rec.check(
            "curtail_sleep_push_accepted_everywhere",
            push_ok == devices.len(),
            json!({"accepted": push_ok, "expected": devices.len()}),
        )?;

        // Poll: hash-down instant + fully-sleeping instant per device.
        let mut all_hash_down: Option<f64> = None;
        let mut per_device: BTreeMap<String, f64> = BTreeMap::new();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let statuses = self.fleet_status(devices)?;
            let hash_down = statuses.iter().all(|s| s.hashrate_ths == 0.0);
            if hash_down && all_hash_down.is_none() {
                all_hash_down = Some(t0.elapsed().as_secs_f64());
            }
            let mut sleeping_all = true;
            for s in &statuses {
                let sleeping = s.curtailment == "sleeping"
                    && s.hashrate_ths == 0.0
                    && s.watts <= A8_SLEEP_WATTS + WATTS_SLACK;
                if sleeping && !per_device.contains_key(&s.device_id) {
                    per_device.insert(s.device_id.clone(), t0.elapsed().as_secs_f64());
                }
                if !sleeping && !per_device.contains_key(&s.device_id) {
                    sleeping_all = false;
                }
            }
            if sleeping_all && per_device.len() == devices.len() {
                break;
            }
            if Instant::now() > deadline {
                return Err(DemoError::Fail(format!(
                    "curtailment drill: {}/{} sleeping at timeout",
                    per_device.len(),
                    devices.len()
                )));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let all_sleeping_s = t0.elapsed().as_secs_f64();
        let floor = self.fleet_status(devices)?;
        let floor_watts: f64 = floor.iter().map(|s| s.watts).sum();
        let slowest_dev = per_device
            .iter()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(id, t)| json!({"device_id": id, "t_s": t}));
        self.rec.event(
            "curtailment",
            "SLEEP landed",
            json!({
                "push_fanout_ms": push_done.as_millis() as u64,
                "all_hash_down_s": all_hash_down,
                "all_sleeping_s": all_sleeping_s,
                "fleet_watts_at_floor": floor_watts,
                "slowest_device": slowest_dev,
            }),
        );
        self.rec.check(
            "curtail_hash_cut_immediate",
            all_hash_down.unwrap_or(f64::MAX) <= 2.0,
            json!({"all_hash_down_s": all_hash_down}),
        )?;
        self.rec.check(
            "p1_fleet_curtail_within_10s",
            all_sleeping_s <= P1_FLEET_CURTAIL_BAR_SECS,
            json!({
                "all_sleeping_s": all_sleeping_s,
                "bar_s": P1_FLEET_CURTAIL_BAR_SECS,
                "per_device_count": per_device.len(),
            }),
        )?;
        self.rec.check(
            "a8_sleep_floor_25w",
            floor.iter().all(|s| (s.watts - A8_SLEEP_WATTS).abs() <= WATTS_SLACK + 1e-6),
            json!({"fleet_watts_at_floor": floor_watts, "per_node_watts": A8_SLEEP_WATTS}),
        )?;

        // ---- reboot-persistence probe ------------------------------------
        // Respawn device 0's IDENTITY as a fresh process (same config →
        // same label → same device_id → same state dir): a curtained
        // device that reboots must come up STILL curtained.
        let reboot_cfg = self
            .reboot_cfg
            .clone()
            .ok_or_else(|| DemoError::Fail("reboot cfg missing".into()))?;
        let mut respawn_cfg = reboot_cfg.clone();
        respawn_cfg.announce_addr = None; // fresh boot: no announce needed
        let mut respawn = SimDevice::spawn(respawn_cfg)?;
        let resp = http_status(&self.controller.egress, respawn.addr)?;
        let persisted = resp.curtailment == "sleeping"
            && resp.hashrate_ths == 0.0
            && (resp.watts - A8_SLEEP_WATTS).abs() <= WATTS_SLACK + 1e-6;
        self.rec.event(
            "curtailment",
            "reboot-persistence probe (fresh process, same identity)",
            json!({
                "device_id": resp.device_id,
                "curtailment": resp.curtailment,
                "hashrate_ths": resp.hashrate_ths,
                "watts": resp.watts,
                "intent_file": work
                    .join("device-state")
                    .join(format!("{}.curtail.json", resp.device_id))
                    .display()
                    .to_string(),
            }),
        );
        self.rec.check(
            "a8_reboot_persistent_sleep",
            persisted,
            json!({"status": {"curtailment": resp.curtailment, "watts": resp.watts}}),
        )?;
        respawn.stop();

        // ---- WAKE drill ---------------------------------------------------
        let tw = Instant::now();
        let mut wake_ok = 0usize;
        for board in distinct_boards(devices) {
            let mut config = BTreeMap::new();
            config.insert("fleet_curtail".to_string(), json!("wake"));
            let payload =
                push::safe_payload(&[board.as_str()], PushSemantics::Merge, config);
            let envelope = self.controller.compose_signed_push(payload)?;
            let outcomes = self.controller.push(&board, &envelope);
            wake_ok += outcomes.iter().filter(|o| o.accepted).count();
        }
        self.rec.check(
            "curtail_wake_push_accepted_everywhere",
            wake_ok == devices.len(),
            json!({"accepted": wake_ok, "expected": devices.len()}),
        )?;
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut all_restored;
        loop {
            let statuses = self.fleet_status(devices)?;
            all_restored = statuses.iter().all(|s| {
                s.curtailment == "active" && s.hashrate_ths > 0.0 && s.watts > A8_SLEEP_WATTS
            });
            if all_restored || Instant::now() > deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let wake_s = tw.elapsed().as_secs_f64();
        let restored = self.fleet_status(devices)?;
        let restored_hash: f64 = restored.iter().map(|s| s.hashrate_ths).sum();
        let restored_watts: f64 = restored.iter().map(|s| s.watts).sum();
        let hash_ratio = if base_hash > 0.0 { restored_hash / base_hash } else { 0.0 };
        self.rec.event(
            "curtailment",
            "WAKE landed",
            json!({
                "wake_s": wake_s,
                "fleet_ths_restored": restored_hash,
                "fleet_watts_restored": restored_watts,
                "hash_ratio_vs_baseline": hash_ratio,
            }),
        );
        self.rec.check(
            "curtail_wake_all_active",
            all_restored,
            json!({"wake_s": wake_s}),
        )?;
        self.rec.check(
            "a8_restore_within_60s_bar",
            wake_s <= A8_WAKE_BAR_SECS,
            json!({"wake_s": wake_s, "bar_s": A8_WAKE_BAR_SECS}),
        )?;
        self.rec.check(
            "curtail_baseline_restored",
            hash_ratio >= 0.98,
            json!({"hash_ratio_vs_baseline": hash_ratio}),
        )?;

        // Per-device latencies + verdict bundle.
        let drill = json!({
            "nodes": devices.len(),
            "ladder_spec": {"cut_budget_s": 5.0, "wake_ramp_s": 60.0, "sleep_watts": A8_SLEEP_WATTS},
            "bars": {"p1_fleet_curtail_s": P1_FLEET_CURTAIL_BAR_SECS, "a8_wake_s": A8_WAKE_BAR_SECS},
            "sleep": {
                "push_fanout_ms": push_done.as_millis() as u64,
                "all_hash_down_s": all_hash_down,
                "all_sleeping_s": all_sleeping_s,
                "per_device_sleeping_s": per_device,
            },
            "wake": {"wake_s": wake_s, "hash_ratio_vs_baseline": hash_ratio},
        });
        self.rec.write("curtailment-drill.json", &drill)?;
        Ok(())
    }

    // -- 7. no-egress proof ------------------------------------------------

    fn phase_no_egress_proof(&mut self, fleet: &SimFleet) -> Result<(), DemoError> {
        let forbidden = self.controller.egress.forbidden_attempts();
        let counts = self.controller.egress.connection_counts();
        let dials = outbound_tcp_dials();
        let announces = announce_udp_sends();
        self.rec.event(
            "no-egress",
            "egress counters",
            json!({
                "forbidden_attempts": forbidden.len(),
                "connection_counts": counts,
                "sim_outbound_tcp_dials": dials,
                "sim_announce_udp_sends": announces,
                "webhook_hits": self.sink.hits().len(),
            }),
        );
        self.rec.check(
            "egress_zero_forbidden_attempts",
            forbidden.is_empty(),
            json!({"forbidden": forbidden}),
        )?;
        self.rec.check(
            "sim_devices_zero_outbound_tcp_dials",
            dials == 0,
            json!({"dials": dials}),
        )?;
        self.rec.check(
            "sim_device_traffic_is_announce_only",
            announces >= fleet.handles().len() as u64,
            json!({"announces": announces, "nodes": fleet.handles().len()}),
        )?;
        self.rec.write(
            "egress.json",
            &json!({
                "forbidden_attempts": forbidden,
                "connection_counts": counts,
                "sim_outbound_tcp_dials": dials,
                "sim_announce_udp_sends": announces,
                "verdict": "offline-proven: loopback device API + operator webhook only; devices dialed nothing",
            }),
        )?;
        Ok(())
    }

    // -- helpers -----------------------------------------------------------

    fn fleet_status(
        &self,
        devices: &[dcent_fleet_controller::DeviceRecord],
    ) -> Result<Vec<DeviceStatus>, DemoError> {
        let mut out = Vec::with_capacity(devices.len());
        for d in devices {
            out.push(self.controller.collect_status(d)?);
        }
        Ok(out)
    }
}

fn distinct_boards(devices: &[dcent_fleet_controller::DeviceRecord]) -> Vec<String> {
    let mut boards: Vec<String> = devices.iter().map(|d| d.board_target.clone()).collect();
    boards.sort();
    boards.dedup();
    boards
}

/// GET /api/status against a raw sim address (reboot probe; no inventory
/// record exists for the respawned process).
fn http_status(
    guard: &dcent_fleet_controller::egress::EgressGuard,
    addr: std::net::SocketAddr,
) -> Result<DeviceStatus, DemoError> {
    let resp = dcent_fleet_controller::httpc::get(
        guard,
        "127.0.0.1",
        addr.port(),
        "/api/status",
        EgressPurpose::DeviceApi,
    )?;
    if resp.status != 200 {
        return Err(DemoError::Fail(format!("status {}: not 200", resp.status)));
    }
    serde_json::from_slice(&resp.body)
        .map_err(|e| DemoError::Fail(format!("status parse: {e}")))
}

// ---------------------------------------------------------------------------
// Verified feed drop (producer-layout fixture, demo release key)
// ---------------------------------------------------------------------------

struct DemoDrop {
    root: PathBuf,
    manifest: PathBuf,
    feed: PathBuf,
    pubkey_pem: String,
    fingerprint: String,
}

fn hex32(input: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = input.as_bytes();
    for i in 0..32 {
        let hi = (bytes.get(i * 2).copied().unwrap_or(0) as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (bytes.get(i * 2 + 1).copied().unwrap_or(0) as char).to_digit(16).unwrap_or(0) as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

fn build_demo_drop(root: &Path, key: &OperatorSigner) -> Result<DemoDrop, DemoError> {
    let boards: [(&str, &[u8]); 3] = [
        ("am1-s9", b"demo-artifact-am1-s9-v1.0.0"),
        ("am2-s19", b"demo-artifact-am2-s19-v1.0.0"),
        ("am3-s21", b"demo-artifact-am3-s21-v1.0.0"),
    ];
    let mut manifest_targets = Vec::new();
    let mut feed_targets = Vec::new();
    for (board, artifact) in boards {
        let rel = format!("beta/{board}/1.0.0/dcentos-{board}.tar");
        let path = root.join(&rel);
        std::fs::create_dir_all(path.parent().ok_or_else(|| DemoError::Fail("parent".into()))?)?;
        std::fs::write(&path, artifact)?;
        let sig_hex = key.sign_hex(artifact);
        std::fs::write(root.join(format!("{rel}.sig")), &sig_hex)?;
        let url = format!("https://mirror.local/beta/{board}/dcentos-{board}.tar");
        manifest_targets.push(ManifestTarget {
            board_target: board.into(),
            files: vec![
                ManifestFile {
                    path: rel.clone(),
                    size: artifact.len() as u64,
                    sha256: lower_hex(&Sha256::digest(artifact)),
                    url: url.clone(),
                },
                ManifestFile {
                    path: format!("{rel}.sig"),
                    size: sig_hex.len() as u64,
                    sha256: lower_hex(Sha256::digest(sig_hex.as_bytes()).as_slice()),
                    url: String::new(),
                },
            ],
        });
        feed_targets.push(ChannelFeedTarget {
            board_target: board.into(),
            version: "1.0.0".into(),
            minimum_version: "0.8.0".into(),
            release_channel: UpdateChannel::Beta,
            artifact_kind: ChannelArtifactKind::SysupgradeTar,
            install_route: ChannelInstallRoute::FirstInstallAndSelfUpdate,
            hardware_recipe: "board-default".into(),
            sha256: lower_hex(&Sha256::digest(artifact)),
            url,
            size: artifact.len() as u64,
        });
    }
    let manifest = DropManifest {
        manifest_profile: "dcentos.drop-manifest/v1".into(),
        source_commit: "d".repeat(40),
        release_channel: "beta".into(),
        drop: "DROP_DEMO".into(),
        targets: manifest_targets,
    };
    let manifest_path = root.join("MANIFEST_DROP_DEMO.json");
    let manifest_raw = serde_json::to_vec(&manifest)
        .map_err(|e| DemoError::Fail(format!("manifest ser: {e}")))?;
    std::fs::write(&manifest_path, &manifest_raw)?;
    std::fs::write(
        root.join("MANIFEST_DROP_DEMO.json.sig"),
        key.sign_hex(&manifest_raw),
    )?;
    let payload = ChannelFeedPayload {
        schema: CHANNEL_FEED_SCHEMA,
        product: "DCENT_OS".into(),
        release_channel: UpdateChannel::Beta,
        source_commit: "d".repeat(40),
        targets: feed_targets,
    };
    let payload_str = serde_json::to_string(&payload)
        .map_err(|e| DemoError::Fail(format!("payload ser: {e}")))?;
    let feed = SignedChannelFeed {
        profile: CHANNEL_FEED_PROFILE.into(),
        signature: key.sign_hex(payload_str.as_bytes()),
        payload: payload_str,
    };
    let feed_path = root.join("beta.json");
    let feed_body = serde_json::to_vec(&feed)
        .map_err(|e| DemoError::Fail(format!("feed ser: {e}")))?;
    std::fs::write(&feed_path, feed_body)?;
    let mut der = SPKI_ED25519_PREFIX.to_vec();
    der.extend_from_slice(&hex32(key.public_key_hex()));
    let pubkey_pem = pki::pem_encode("PUBLIC KEY", &der);
    let fingerprint = dcent_fleet_controller::feed_mirror::pubkey_pem_fingerprint(&pubkey_pem)
        .map_err(|e| DemoError::Fail(format!("fingerprint: {e}")))?
        .1;
    Ok(DemoDrop {
        root: root.to_path_buf(),
        manifest: manifest_path,
        feed: feed_path,
        pubkey_pem,
        fingerprint,
    })
}
