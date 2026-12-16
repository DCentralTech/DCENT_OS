//! `dcent-fleet-receipts` — the operator CLI for the T3 qualification
//! receipts program (W9-D G1, wrapping the controller library calls the
//! R6 §2 design named).
//!
//! Commands:
//!   pull    — pull receipts from every anchored device in the inventory
//!             into the durable pid-keyed intake (`TelemetryIntake::pull_device`,
//!             the same call `FleetController::pull_telemetry` drives,
//!             controller.rs) through the EgressGuard DeviceApi choke
//!             point (loopback / operator subnet; internet never dialed).
//!   export  — export + SIGN the controller evidence pack
//!             (`EvidencePack::export`) for the given SKUs (empty = all).
//!   pubkey  — print the operator key's PUBLIC half (64 hex) from a seed
//!             file, so the receiver can verify packs.
//!   anchors — list the controller-local enrollment anchors.
//!
//! Key-material law: the operator seed enters ONLY via `--operator-key`
//! (a file holding 64 hex chars, from the operator's protected store);
//! it is read, used, and never printed. Device keys are PUBLIC halves.
//! Exports are pid-keyed and carry no device identifier (envelope law).
//!
//! Exit codes: 0 ok · 1 refusal/error · 2 usage.

use dcent_fleet_controller::egress::EgressGuard;
use dcent_fleet_controller::inventory::Inventory;
use dcent_fleet_controller::sign::OperatorSigner;
use dcent_fleet_controller::telemetry::{load_anchors, EvidencePack, TelemetryIntake};
use std::collections::BTreeMap;
use std::path::PathBuf;

const USAGE: &str = "dcent-fleet-receipts — operator CLI for T3 qualification receipts

USAGE:
  dcent-fleet-receipts pull --root <DIR> [--inventory <PATH>] [--subnet <CIDR>] [--device <ID>]...
  dcent-fleet-receipts export --root <DIR> --operator-key <SEED-FILE> [--sku <SKU>]... [--out <FILE>]
  dcent-fleet-receipts pubkey --operator-key <SEED-FILE>
  dcent-fleet-receipts anchors --root <DIR>

  --root            controller state root (holds telemetry/, enrollment-anchors.json,
                    and by default inventory.jsonl)
  --inventory PATH  inventory JSONL (default <root>/inventory.jsonl)
  --subnet CIDR     widen the DeviceApi egress guard to an operator-owned subnet
                    (default: loopback only — the EgressGuard posture is unchanged)
  --device ID       pull only these device ids (repeatable)
  --operator-key F  file holding the 32-byte operator seed as 64 hex chars (0600,
                    from your protected store). NEVER printed; only its public half is.
  --sku SKU         board targets to include in the export (repeatable; empty = all)
  --out FILE        evidence pack destination (default <root>/evidence-pack.json)

The pull and the export are LOCAL operator acts. Nothing here transmits
anything anywhere: sending a pack to D-Central is your explicit human act.
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args));
}

fn run(args: &[String]) -> i32 {
    let Some(command) = args.first() else {
        eprint!("{USAGE}");
        return 2;
    };
    let rest = &args[1..];
    match command.as_str() {
        "pull" => cmd_pull(rest),
        "export" => cmd_export(rest),
        "pubkey" => cmd_pubkey(rest),
        "anchors" => cmd_anchors(rest),
        "--help" | "-h" | "help" => {
            print!("{USAGE}");
            0
        }
        other => {
            eprintln!("dcent-fleet-receipts: unknown command {other:?}\n");
            eprint!("{USAGE}");
            2
        }
    }
}

/// Minimal flag parser: `--flag value` pairs + repeatable flags. No
/// external crates (the controller stays dependency-lean).
fn parse_flags(rest: &[String], repeatable: &[&str]) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut i = 0usize;
    while i < rest.len() {
        let tok = rest[i].as_str();
        if !tok.starts_with("--") {
            return Err(format!("unexpected positional argument {tok:?}"));
        }
        let (key, inline_value) = match tok.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (tok.to_string(), None),
        };
        let value = match inline_value {
            Some(v) => v,
            None => {
                i += 1;
                match rest.get(i) {
                    Some(v) => v.clone(),
                    None => return Err(format!("{key} requires a value")),
                }
            }
        };
        if !repeatable.contains(&key.as_str()) && out.contains_key(&key) {
            return Err(format!("{key} given more than once"));
        }
        out.entry(key).or_default().push(value);
        i += 1;
    }
    Ok(out)
}

fn one<'a>(flags: &'a BTreeMap<String, Vec<String>>, key: &str) -> Option<&'a str> {
    flags.get(key).and_then(|v| v.first()).map(String::as_str)
}

fn required<'a>(
    flags: &'a BTreeMap<String, Vec<String>>,
    key: &str,
) -> Result<&'a str, String> {
    one(flags, key).ok_or_else(|| format!("missing required flag {key}"))
}

/// Resolve `--root`: a MISSING flag is a usage error (exit 2); a root
/// that does not exist is a runtime error (exit 1).
fn root_dir(flags: &BTreeMap<String, Vec<String>>) -> Result<PathBuf, (i32, String)> {
    let raw = one(flags, "--root").ok_or_else(|| (2, "missing required flag --root".to_string()))?;
    let root = PathBuf::from(raw);
    if !root.is_dir() {
        return Err((
            1,
            format!(
                "controller root {} does not exist (expected telemetry/ + enrollment-anchors.json)",
                root.display()
            ),
        ));
    }
    Ok(root)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Read the operator seed (64 hex chars, trimmed) from a 0600 file in
/// the protected store. The seed is never printed, logged, or echoed.
fn read_operator_seed(path: &str) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let hex = text.trim();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "{path} does not hold a 32-byte seed as 64 hex chars (found {} chars)",
            hex.len()
        ));
    }
    let mut seed = [0u8; 32];
    for (i, slot) in seed.iter_mut().enumerate() {
        let hi = (hex.as_bytes()[i * 2] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (hex.as_bytes()[i * 2 + 1] as char).to_digit(16).unwrap_or(0) as u8;
        *slot = (hi << 4) | lo;
    }
    Ok(seed)
}

fn parse_pubkey_hex(hex: &str) -> Result<ed25519_dalek::VerifyingKey, String> {
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("anchor is not 64 hex chars: {hex:.8}…"));
    }
    let mut bytes = [0u8; 32];
    for (i, slot) in bytes.iter_mut().enumerate() {
        let hi = (hex.as_bytes()[i * 2] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (hex.as_bytes()[i * 2 + 1] as char).to_digit(16).unwrap_or(0) as u8;
        *slot = (hi << 4) | lo;
    }
    ed25519_dalek::VerifyingKey::from_bytes(&bytes)
        .map_err(|e| format!("invalid verifying key: {e}"))
}

fn cmd_pull(rest: &[String]) -> i32 {
    let flags = match parse_flags(rest, &["--device"]) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("dcent-fleet-receipts pull: {e}\n");
            eprint!("{USAGE}");
            return 2;
        }
    };
    let root = match root_dir(&flags) {
        Ok(r) => r,
        Err((code, e)) => {
            eprintln!("dcent-fleet-receipts pull: {e}");
            return code;
        }
    };
    let inventory_path = match one(&flags, "--inventory") {
        Some(p) => PathBuf::from(p),
        None => root.join("inventory.jsonl"),
    };
    let inventory = match Inventory::load(&inventory_path) {
        Ok(inv) => inv,
        Err(e) => {
            eprintln!("dcent-fleet-receipts pull: inventory load failed: {e}");
            return 1;
        }
    };
    let anchors = match load_anchors(&root) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("dcent-fleet-receipts pull: {e}");
            return 1;
        }
    };
    let mut guard = EgressGuard::new();
    if let Some(cidr) = one(&flags, "--subnet") {
        match guard.with_device_subnet(cidr) {
            Ok(g) => guard = g,
            Err(e) => {
                eprintln!("dcent-fleet-receipts pull: --subnet {cidr} refused: {e}");
                return 1;
            }
        }
    }
    let filter: Vec<String> = flags.get("--device").cloned().unwrap_or_default();
    let mut intake = TelemetryIntake::rooted(&root);
    match intake.reload_journal() {
        Ok(n) => println!("intake journal replayed: {n} row(s)"),
        Err(e) => {
            eprintln!("dcent-fleet-receipts pull: journal replay refused: {e}");
            return 1;
        }
    }
    let devices = inventory.devices();
    if devices.is_empty() {
        println!("inventory {} holds no devices", inventory_path.display());
    }
    let mut failures = 0u32;
    let mut pulled = 0u32;
    for device in &devices {
        if !filter.is_empty() && !filter.contains(&device.device_id) {
            continue;
        }
        let Some(anchor) = anchors.get(&device.device_id) else {
            println!(
                "skip {}: no enrolled identity anchor (receipts chain to enrolled keys)",
                device.device_id
            );
            continue;
        };
        let vk = match parse_pubkey_hex(anchor) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("device {}: {e}", device.device_id);
                failures += 1;
                continue;
            }
        };
        match intake.pull_device(&guard, device, &vk) {
            Ok(n) => {
                pulled += 1;
                println!("pulled {}: {n} new row(s) accepted", device.device_id);
            }
            Err(e) => {
                eprintln!("device {} pull failed: {e}", device.device_id);
                failures += 1;
            }
        }
    }
    for skip in intake.skips() {
        println!("skip note — {}: {}", skip.device_id, skip.reason);
    }
    let rejections = intake.rejections().len();
    println!(
        "devices pulled: {pulled}; intake rejections: {rejections}; durable journal: {}",
        root.join("telemetry").display()
    );
    if rejections > 0 {
        println!(
            "note: a non-zero rejection count means replay-forgery suspects or same-day \
             restart regressions — investigate before exporting"
        );
    }
    if failures > 0 {
        1
    } else {
        0
    }
}

fn cmd_export(rest: &[String]) -> i32 {
    let flags = match parse_flags(rest, &["--sku"]) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("dcent-fleet-receipts export: {e}\n");
            eprint!("{USAGE}");
            return 2;
        }
    };
    let root = match root_dir(&flags) {
        Ok(r) => r,
        Err((code, e)) => {
            eprintln!("dcent-fleet-receipts export: {e}");
            return code;
        }
    };
    let key_path = match required(&flags, "--operator-key") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("dcent-fleet-receipts export: {e}");
            return 2;
        }
    };
    let seed = match read_operator_seed(key_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dcent-fleet-receipts export: {e}");
            return 1;
        }
    };
    let signer = OperatorSigner::from_seed(seed);
    let mut intake = TelemetryIntake::rooted(&root);
    match intake.reload_journal() {
        Ok(n) => println!("intake journal replayed: {n} row(s)"),
        Err(e) => {
            eprintln!("dcent-fleet-receipts export: journal replay refused: {e}");
            return 1;
        }
    }
    let skus: Vec<String> = flags.get("--sku").cloned().unwrap_or_default();
    let pack = match EvidencePack::export(&intake, &skus, now_unix(), &signer) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("dcent-fleet-receipts export: refused: {e}");
            return 1;
        }
    };
    let out_path = match one(&flags, "--out") {
        Some(p) => PathBuf::from(p),
        None => root.join("evidence-pack.json"),
    };
    let body = match serde_json::to_string_pretty(&pack) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("dcent-fleet-receipts export: serialize failed: {e}");
            return 1;
        }
    };
    if let Err(e) = std::fs::write(&out_path, body.as_bytes()) {
        eprintln!("dcent-fleet-receipts export: write {}: {e}", out_path.display());
        return 1;
    }
    let payload = match pack.payload() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("dcent-fleet-receipts export: {e}");
            return 1;
        }
    };
    println!("evidence pack written: {}", out_path.display());
    println!("  kind: {}, rows: {}", payload.kind, payload.rows.len());
    println!(
        "  board targets: {}",
        if payload.board_targets.is_empty() {
            "(all)".to_string()
        } else {
            payload.board_targets.join(", ")
        }
    );
    println!("operator PUBLIC key (safe to share; the receiver needs it):");
    println!("  {}", signer.public_key_hex());
    println!(
        "self-check before sending: py -3 tools/trust/verify_evidence_pack.py --pack {} --pubkey <file-with-the-hex-above>",
        out_path.display()
    );
    println!("sending the pack anywhere is your explicit human act — no DCENT_OS component transmits it.");
    0
}

fn cmd_pubkey(rest: &[String]) -> i32 {
    let flags = match parse_flags(rest, &[]) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("dcent-fleet-receipts pubkey: {e}\n");
            eprint!("{USAGE}");
            return 2;
        }
    };
    let key_path = match required(&flags, "--operator-key") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("dcent-fleet-receipts pubkey: {e}");
            return 2;
        }
    };
    let seed = match read_operator_seed(key_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dcent-fleet-receipts pubkey: {e}");
            return 1;
        }
    };
    let signer = OperatorSigner::from_seed(seed);
    println!("{}", signer.public_key_hex());
    0
}

fn cmd_anchors(rest: &[String]) -> i32 {
    let flags = match parse_flags(rest, &[]) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("dcent-fleet-receipts anchors: {e}\n");
            eprint!("{USAGE}");
            return 2;
        }
    };
    let root = match root_dir(&flags) {
        Ok(r) => r,
        Err((code, e)) => {
            eprintln!("dcent-fleet-receipts anchors: {e}");
            return code;
        }
    };
    let anchors = match load_anchors(&root) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("dcent-fleet-receipts anchors: {e}");
            return 1;
        }
    };
    if anchors.is_empty() {
        println!(
            "no enrollment anchors under {} (devices enroll through the controller ceremony)",
            root.display()
        );
        return 0;
    }
    for (device_id, hex) in &anchors {
        // Validation is the point: a malformed anchor must fail loudly.
        match parse_pubkey_hex(hex) {
            Ok(_) => println!("{device_id}  {hex}"),
            Err(e) => {
                eprintln!("{device_id}  INVALID: {e}");
                return 1;
            }
        }
    }
    0
}
