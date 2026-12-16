//! Device inventory with JSONL file persistence.
//!
//! v0 uses JSONL deliberately (mission scope: NO new external deps — no
//! rusqlite). Each line is one `DeviceRecord` JSON object; the file is
//! append-only and the in-memory map is the upsert view. Phase B swaps the
//! store for SQLite (wave1/a4 §3.1) behind this same type.

use crate::error::FleetError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

/// Burst-collapse coalesce window ( / R3 §1.4). The announcer bursts
/// 5 identical packets per trigger (periodic 60 s + button); an unchanged
/// identity re-announced INSIDE this window updates the in-memory
/// `last_seen_unix` only — NO JSONL append. One append per device per
/// window steady-state instead of one per packet.
pub const ANNOUNCE_COALESCE_WINDOW_SECS: u64 = 30;

/// What `Inventory::record` did with one announce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordOutcome {
    /// Was a JSONL line appended (first sighting, identity change, or
    /// stale beyond the coalesce window)?
    pub persisted: bool,
    /// Set ONLY when an ENROLLED device changed its ip/api_port — the
    /// `device_readdressed` alert input (unannounced re-addressing of a
    /// trusted device is operator-adjudicated, never automatic).
    pub readdressed: Option<Readdress>,
}

/// An enrolled device's REST address change, detected at announce time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readdress {
    pub old_ip: String,
    pub old_api_port: u16,
    pub new_ip: String,
    pub new_api_port: u16,
}

/// One discovered device. Strict struct: unknown fields refused on load so
/// a foreign file cannot smuggle state into the controller. The two
/// certificate fields are OPTIONAL (serde-default): old JSONL files stay
/// loadable (absence-tolerant) and pre-enrollment devices simply have none
/// (E4 §1.3 step 6). `verified` is the  trust law: announcements
/// are UNAUTHENTICATED — it defaults false and is set true ONLY by the
/// enrollment choke point (`set_cert`), never by an announce.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceRecord {
    pub device_id: String,
    pub model: String,
    pub hostname: String,
    pub ip: String,
    pub api_port: u16,
    pub mac: String,
    pub board_target: String,
    pub sw_version: String,
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
    /// Trust flag: false until the E4 pairing ceremony completes. Announce
    /// packets can NEVER set this (single choke-point law; spoof negative
    /// in tests). Surfaced as `verified` in `/api/fleet/miners` and as the
    /// `dcent_fleet_device_verified` Prometheus gauge.
    #[serde(default)]
    pub verified: bool,
    /// Enrollment leaf serial (lowercase hex) once the ceremony completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_serial: Option<String>,
    /// Leaf notAfter (unix) — CertGate expiry input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_expires_unix: Option<u64>,
}

impl DeviceRecord {
    /// `ip:port` REST address of the device.
    pub fn rest_addr(&self) -> String {
        format!("{}:{}", self.ip, self.api_port)
    }
}

/// In-memory inventory with optional JSONL persistence.
#[derive(Debug, Default)]
pub struct Inventory {
    devices: BTreeMap<String, DeviceRecord>,
    path: Option<PathBuf>,
}

impl Inventory {
    /// Empty, in-memory-only inventory.
    pub fn in_memory() -> Self {
        Self::default()
    }

    /// Load from a JSONL file (missing file = empty inventory; malformed
    /// line = hard error — never silently drop fleet state).
    pub fn load(path: &Path) -> Result<Self, FleetError> {
        let mut inv = Self {
            devices: BTreeMap::new(),
            path: Some(path.to_path_buf()),
        };
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(inv),
            Err(e) => {
                return Err(FleetError::Inventory(format!(
                    "open {}: {e}",
                    path.display()
                )))
            }
        };
        for (lineno, line) in BufReader::new(file).lines().enumerate() {
            let line = line.map_err(|e| {
                FleetError::Inventory(format!("read {} line {}: {e}", path.display(), lineno + 1))
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let record: DeviceRecord = serde_json::from_str(trimmed).map_err(|e| {
                FleetError::Inventory(format!(
                    "{} line {}: malformed record: {e}",
                    path.display(),
                    lineno + 1
                ))
            })?;
            inv.devices.insert(record.device_id.clone(), record);
        }
        // Provisional-key collapse (R3 §1.5): after the last-line-per-key
        // upsert, drop any `mdns-<mac>` shadow row whose MAC also has a
        // real (certified or identity-announced) row — the enrolled-path
        // identity wins, the shadow dies at reload.
        inv.collapse_provisional_shadows();
        Ok(inv)
    }

    /// Remove provisional `mdns-<mac>` keys whose MAC is also carried by a
    /// non-provisional record.
    fn collapse_provisional_shadows(&mut self) {
        let real_macs: std::collections::BTreeSet<String> = self
            .devices
            .values()
            .filter(|d| !crate::mdns::is_provisional_device_id(&d.device_id))
            .map(|d| d.mac.to_ascii_lowercase())
            .collect();
        if real_macs.is_empty() {
            return;
        }
        self.devices.retain(|id, rec| {
            !(crate::mdns::is_provisional_device_id(id)
                && real_macs.contains(&rec.mac.to_ascii_lowercase()))
        });
    }

    /// Upsert a device from an announcement with burst-collapse
    /// coalescing (R3 §1.4). Persists one JSONL line when: (a) the device
    /// is new, (b) any identity field changed, or (c) the previous
    /// sighting is older than [`ANNOUNCE_COALESCE_WINDOW_SECS`]; identical
    /// burst packets inside the window bump the in-memory `last_seen_unix`
    /// only. First sighting fixes `first_seen_unix`. `verified` is never
    /// written here (announce is unauthenticated — `set_cert` only).
    pub fn record(
        &mut self,
        announce: &crate::discovery::Announce,
        now_unix: u64,
    ) -> Result<RecordOutcome, FleetError> {
        let mut readdressed = None;
        let persist = match self.devices.get_mut(&announce.device_id) {
            Some(existing) => {
                let identity_changed = existing.ip != announce.ip
                    || existing.api_port != announce.api_port
                    || existing.sw_version != announce.sw_version
                    || existing.hostname != announce.hostname
                    || existing.model != announce.model
                    || existing.mac != announce.mac
                    || existing.board_target != announce.board_target;
                let stale =
                    now_unix.saturating_sub(existing.last_seen_unix) > ANNOUNCE_COALESCE_WINDOW_SECS;
                if !identity_changed && !stale {
                    // Burst-collapse: identical re-announce inside the
                    // window — freshness only, NO persistence.
                    existing.last_seen_unix = now_unix;
                    return Ok(RecordOutcome {
                        persisted: false,
                        readdressed: None,
                    });
                }
                // Re-address detection: an ENROLLED device changing its
                // REST address is an operator-adjudicated event.
                if existing.cert_serial.is_some()
                    && (existing.ip != announce.ip || existing.api_port != announce.api_port)
                {
                    readdressed = Some(Readdress {
                        old_ip: existing.ip.clone(),
                        old_api_port: existing.api_port,
                        new_ip: announce.ip.clone(),
                        new_api_port: announce.api_port,
                    });
                }
                existing.last_seen_unix = now_unix;
                existing.ip = announce.ip.clone();
                existing.api_port = announce.api_port;
                existing.sw_version = announce.sw_version.clone();
                existing.hostname = announce.hostname.clone();
                existing.model = announce.model.clone();
                existing.mac = announce.mac.clone();
                existing.board_target = announce.board_target.clone();
                // `verified` deliberately untouched: an announce can never
                // flip trust in either direction.
                true
            }
            None => {
                let r = DeviceRecord {
                    device_id: announce.device_id.clone(),
                    model: announce.model.clone(),
                    hostname: announce.hostname.clone(),
                    ip: announce.ip.clone(),
                    api_port: announce.api_port,
                    mac: announce.mac.clone(),
                    board_target: announce.board_target.clone(),
                    sw_version: announce.sw_version.clone(),
                    first_seen_unix: now_unix,
                    last_seen_unix: now_unix,
                    verified: false,
                    cert_serial: None,
                    cert_expires_unix: None,
                };
                self.devices.insert(announce.device_id.clone(), r);
                true
            }
        };

        // Provisional-key merge (R3 §1.5): a real (non-provisional)
        // announce supersedes any `mdns-<mac>` shadow record of the SAME
        // physical device — the enrolled-path identity wins.
        if !crate::mdns::is_provisional_device_id(&announce.device_id) {
            let mac = announce.mac.to_ascii_lowercase();
            self.devices.retain(|id, rec| {
                !(crate::mdns::is_provisional_device_id(id)
                    && rec.mac.to_ascii_lowercase() == mac)
            });
        }

        if persist {
            if let Some(record) = self.devices.get(&announce.device_id) {
                if let Some(path) = &self.path {
                    let line = serde_json::to_string(record)
                        .map_err(|e| FleetError::Inventory(format!("serialize record: {e}")))?;
                    append_line(path, &line)?;
                }
            }
        }
        Ok(RecordOutcome {
            persisted: persist,
            readdressed,
        })
    }

    /// All devices, ordered by device_id.
    pub fn devices(&self) -> Vec<DeviceRecord> {
        self.devices.values().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.devices.len()
    }

    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    /// Devices matching a board target (empty board = all).
    pub fn select(&self, board_target: &str) -> Vec<DeviceRecord> {
        self.devices
            .values()
            .filter(|d| board_target.is_empty() || d.board_target == board_target)
            .cloned()
            .collect()
    }

    pub fn get(&self, device_id: &str) -> Option<&DeviceRecord> {
        self.devices.get(device_id)
    }

    /// Record a completed enrollment (E4 §1.3 step 6): stamp the leaf
    /// serial + expiry onto the device and persist the upsert line. This
    /// and ONLY this sets `verified = true` — the single choke point the
    /// spoof law depends on (an announce can never self-certify).
    pub fn set_cert(
        &mut self,
        device_id: &str,
        cert_serial: &str,
        cert_expires_unix: u64,
    ) -> Result<(), FleetError> {
        let record = match self.devices.get_mut(device_id) {
            Some(r) => {
                r.cert_serial = Some(cert_serial.to_string());
                r.cert_expires_unix = Some(cert_expires_unix);
                r.verified = true;
                r.clone()
            }
            None => {
                return Err(FleetError::Inventory(format!(
                    "cannot enroll unknown device {device_id}"
                )))
            }
        };
        // Enrollment retires any provisional mDNS shadow of the same MAC:
        // the certified identity is the truth, the mdns-<mac> row is not.
        let mac = record.mac.to_ascii_lowercase();
        self.devices.retain(|id, rec| {
            !(crate::mdns::is_provisional_device_id(id)
                && rec.mac.to_ascii_lowercase() == mac
                && id != &record.device_id)
        });
        if let Some(path) = &self.path {
            let line = serde_json::to_string(&record)
                .map_err(|e| FleetError::Inventory(format!("serialize record: {e}")))?;
            append_line(path, &line)?;
        }
        Ok(())
    }
}

fn append_line(path: &Path, line: &str) -> Result<(), FleetError> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| FleetError::Inventory(format!("open append {}: {e}", path.display())))?;
    file.write_all(line.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .map_err(|e| FleetError::Inventory(format!("append {}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{Announce, ANNOUNCE_PROFILE, ANNOUNCE_SCHEMA};

    fn announce(id: &str, board: &str, port: u16) -> Announce {
        Announce {
            profile: ANNOUNCE_PROFILE.to_string(),
            schema: ANNOUNCE_SCHEMA,
            device_id: id.to_string(),
            model: "S9".to_string(),
            hostname: "miner".to_string(),
            ip: "127.0.0.1".to_string(),
            api_port: port,
            mac: "02:00:00:00:00:01".to_string(),
            board_target: board.to_string(),
            sw_version: "0.9.0".to_string(),
            enrolled: false,
            cert_sha256: String::new(),
        }
    }

    fn record(inv: &mut Inventory, id: &str, board: &str) {
        inv.record(&announce(id, board, 41000), 1000)
            .expect("record");
    }

    /// Burst-collapse law (R3 §1.4): 5 identical announces inside the
    /// window → exactly ONE JSONL line, in-memory last_seen keeps moving.
    #[test]
    fn identical_burst_collapses_to_one_jsonl_line() {
        let dir = std::env::temp_dir().join(format!("dcent-fleet-burst-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("burst.jsonl");
        let _ = std::fs::remove_file(&path);
        let mut inv = Inventory::load(&path).expect("load");
        let pkt = announce("sim-a", "am1-s9", 41000);
        // The announcer's real burst shape: 5 packets, 200 ms apart.
        let first = inv.record(&pkt, 1000).expect("record");
        assert!(first.persisted, "first sighting always persists");
        for tick in 1..5u64 {
            let again = inv
                .record(&announce("sim-a", "am1-s9", 41000), 1000 + tick)
                .expect("record");
            assert!(!again.persisted, "burst packet {tick} must coalesce");
            assert!(again.readdressed.is_none());
        }
        assert_eq!(inv.len(), 1);
        assert_eq!(inv.get("sim-a").expect("present").last_seen_unix, 1004);
        let text = std::fs::read_to_string(&path).expect("file");
        assert_eq!(text.lines().count(), 1, "burst of 5 → exactly 1 line");
        // Beyond the coalesce window (measured from the LAST coalesced
        // sighting, not the first) the announce persists again.
        let last_seen = inv.get("sim-a").expect("present").last_seen_unix;
        let stale = inv
            .record(&announce("sim-a", "am1-s9", 41000), last_seen + ANNOUNCE_COALESCE_WINDOW_SECS + 1)
            .expect("record");
        assert!(stale.persisted, "stale re-announce persists");
        let text = std::fs::read_to_string(&path).expect("file");
        assert_eq!(text.lines().count(), 2);
        let _ = std::fs::remove_file(&path);
    }

    /// Identity change (ip/port/sw_version) breaks the coalesce; only an
    /// ENROLLED device's address change raises the re-address signal.
    #[test]
    fn identity_change_persists_and_readdress_fires_only_for_enrolled() {
        let mut inv = Inventory::in_memory();
        record(&mut inv, "sim-a", "am1-s9");
        // Unenrolled device moves address: persisted, NO readdress alert.
        let moved = inv
            .record(&announce("sim-a", "am1-s9", 42222), 1001)
            .expect("record");
        assert!(moved.persisted);
        assert!(moved.readdressed.is_none(), "unverified moves are silent");
        // Enroll, then move again: readdress fires.
        inv.set_cert("sim-a", "0a0b", 1_800_000_000).expect("cert");
        let enrolled_move = inv
            .record(&announce("sim-a", "am1-s9", 43333), 1002)
            .expect("record");
        let re = enrolled_move.readdressed.expect("enrolled readdress fires");
        assert_eq!(re.old_api_port, 42222);
        assert_eq!(re.new_api_port, 43333);
        // A version bump alone is NOT a re-address.
        let mut upgraded = announce("sim-a", "am1-s9", 43333);
        upgraded.sw_version = "1.0.0".to_string();
        let version_only = inv.record(&upgraded, 1003).expect("record");
        assert!(version_only.persisted);
        assert!(version_only.readdressed.is_none());
    }

    /// Trust law: verified is false from announce, true only via set_cert,
    /// and an announce can never flip it back.
    #[test]
    fn verified_flips_only_at_the_enrollment_choke_point() {
        let mut inv = Inventory::in_memory();
        let mut spoofed = announce("sim-a", "am1-s9", 41000);
        spoofed.enrolled = true; // unauthenticated hint — must be ignored
        spoofed.cert_sha256 = "ab".repeat(32);
        inv.record(&spoofed, 1000).expect("record");
        assert!(!inv.get("sim-a").expect("row").verified, "announce never verifies");
        assert!(inv.get("sim-a").expect("row").cert_serial.is_none());
        inv.set_cert("sim-a", "0a0b", 1_800_000_000).expect("cert");
        assert!(inv.get("sim-a").expect("row").verified);
        // Post-enrollment announces keep the verified flag intact.
        inv.record(&spoofed, 1001).expect("record");
        assert!(inv.get("sim-a").expect("row").verified);
    }

    /// Provisional merge law: a real device_id announce (or enrollment)
    /// retires the mdns-<mac> shadow row of the same physical device, at
    /// record time AND at reload collapse.
    #[test]
    fn provisional_shadow_retired_by_real_identity() {
        let dir = std::env::temp_dir().join(format!("dcent-fleet-prov-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("prov.jsonl");
        let _ = std::fs::remove_file(&path);
        let mut inv = Inventory::load(&path).expect("load");
        // Pre-identity mDNS sighting → provisional key.
        let mut shadow = announce("ignored-key", "am1-s9", 41000);
        shadow.device_id = crate::mdns::provisional_device_id(&shadow.mac);
        inv.record(&shadow, 1000).expect("shadow");
        assert!(inv
            .get(&crate::mdns::provisional_device_id(&shadow.mac))
            .is_some());
        // Same MAC, real identity arrives → shadow retired.
        inv.record(&announce("sim-real-id", "am1-s9", 41000), 1001)
            .expect("real");
        assert_eq!(inv.len(), 1, "shadow row must be gone");
        assert!(inv.get("sim-real-id").is_some());
        // Reload collapse: a file holding BOTH rows collapses too.
        let mut with_shadow = announce("sim-real-id", "am1-s9", 41000);
        with_shadow.mac = shadow.mac.clone();
        let mut lines = Vec::new();
        lines.push(serde_json::to_string(&shadow_in_file(&shadow)).expect("ser"));
        lines.push(
            serde_json::to_string(&shadow_in_file(&with_shadow)).expect("ser"),
        );
        std::fs::write(&path, lines.join("\n") + "\n").expect("write");
        let reloaded = Inventory::load(&path).expect("reload");
        assert_eq!(reloaded.len(), 1);
        assert!(reloaded.get("sim-real-id").is_some());
        let _ = std::fs::remove_file(&path);
    }

    /// Build a storable DeviceRecord from an announce (test helper).
    fn shadow_in_file(a: &crate::discovery::Announce) -> DeviceRecord {
        DeviceRecord {
            device_id: a.device_id.clone(),
            model: a.model.clone(),
            hostname: a.hostname.clone(),
            ip: a.ip.clone(),
            api_port: a.api_port,
            mac: a.mac.clone(),
            board_target: a.board_target.clone(),
            sw_version: a.sw_version.clone(),
            first_seen_unix: 1,
            last_seen_unix: 1,
            verified: false,
            cert_serial: None,
            cert_expires_unix: None,
        }
    }

    #[test]
    fn jsonl_round_trip_preserves_every_device() {
        let dir = std::env::temp_dir().join(format!("dcent-fleet-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("inventory.jsonl");
        let _ = std::fs::remove_file(&path);

        {
            let mut inv = Inventory::load(&path).expect("load fresh");
            assert!(inv.is_empty());
            record(&mut inv, "sim-a", "am1-s9");
            record(&mut inv, "sim-b", "am2-s19");
            record(&mut inv, "sim-c", "am3-s21");
            assert_eq!(inv.len(), 3);
        }
        let reloaded = Inventory::load(&path).expect("reload");
        assert_eq!(reloaded.len(), 3);
        assert_eq!(
            reloaded.get("sim-b").map(|d| d.board_target.as_str()),
            Some("am2-s19")
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn re_announcing_updates_last_seen_and_persists_upsert() {
        let dir = std::env::temp_dir().join(format!("dcent-fleet-upsert-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("inv.jsonl");
        let _ = std::fs::remove_file(&path);
        let mut inv = Inventory::load(&path).expect("load");
        record(&mut inv, "sim-a", "am1-s9");
        inv.record(&announce("sim-a", "am1-s9", 41111), 2000)
            .expect("upsert");
        assert_eq!(inv.len(), 1);
        let d = inv.get("sim-a").expect("present");
        assert_eq!(d.api_port, 41111);
        assert_eq!(d.first_seen_unix, 1000);
        assert_eq!(d.last_seen_unix, 2000);
        let reloaded = Inventory::load(&path).expect("reload");
        let d2 = reloaded.get("sim-a").expect("present after reload");
        // Reload collapses to the LAST line for a device id.
        assert_eq!(d2.api_port, 41111);
        assert_eq!(d2.last_seen_unix, 2000);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn malformed_inventory_line_is_a_hard_error() {
        let dir = std::env::temp_dir().join(format!("dcent-fleet-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("bad.jsonl");
        std::fs::write(&path, "{\"device_id\": \"x\"}\nnot-json\n").expect("write");
        assert!(Inventory::load(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn select_filters_by_board_target() {
        let mut inv = Inventory::in_memory();
        record(&mut inv, "sim-a", "am1-s9");
        record(&mut inv, "sim-b", "am2-s19");
        assert_eq!(inv.select("am1-s9").len(), 1);
        assert_eq!(inv.select("").len(), 2);
        assert_eq!(inv.select("am3-s21").len(), 0);
    }

    #[test]
    fn cert_fields_round_trip_and_old_files_stay_loadable() {
        let dir = std::env::temp_dir().join(format!("dcent-fleet-cert-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("cert.jsonl");
        let _ = std::fs::remove_file(&path);
        {
            let mut inv = Inventory::load(&path).expect("load");
            record(&mut inv, "sim-a", "am1-s9");
            inv.set_cert("sim-a", "0a0b0c", 1_800_000_000)
                .expect("set cert");
        }
        let reloaded = Inventory::load(&path).expect("reload");
        let d = reloaded.get("sim-a").expect("present");
        assert_eq!(d.cert_serial.as_deref(), Some("0a0b0c"));
        assert_eq!(d.cert_expires_unix, Some(1_800_000_000));
        // A PRE-Phase-B file (no cert fields) still loads.
        let old = dir.join("old.jsonl");
        std::fs::write(
            &old,
            concat!(
                "{\"device_id\":\"x\",\"model\":\"S9\",\"hostname\":\"h\",\"ip\":\"127.0.0.1\",",
                "\"api_port\":1,\"mac\":\"m\",\"board_target\":\"am1-s9\",\"sw_version\":\"0.9\",",
                "\"first_seen_unix\":1,\"last_seen_unix\":1}\n"
            ),
        )
        .expect("write");
        let legacy = Inventory::load(&old).expect("legacy loads");
        assert!(legacy.get("x").expect("x").cert_serial.is_none());
        // Unknown fields are still refused (strictness preserved).
        let rogue = dir.join("rogue.jsonl");
        std::fs::write(
            &rogue,
            concat!(
                "{\"device_id\":\"x\",\"model\":\"S9\",\"hostname\":\"h\",\"ip\":\"127.0.0.1\",",
                "\"api_port\":1,\"mac\":\"m\",\"board_target\":\"am1-s9\",\"sw_version\":\"0.9\",",
                "\"first_seen_unix\":1,\"last_seen_unix\":1,\"rogue\":true}\n"
            ),
        )
        .expect("write");
        assert!(Inventory::load(&rogue).is_err());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::remove_file(&rogue);
    }
}
