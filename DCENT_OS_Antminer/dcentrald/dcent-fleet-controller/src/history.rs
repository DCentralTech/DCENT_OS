//! Two-tier JSONL history behind the existing `Inventory` (E4 §3.1, D1).
//!
//! `rusqlite` is NOT in `dcentrald/Cargo.lock` and the no-new-deps rule is
//! law, so Phase B ships a two-tier JSONL store: `inventory.jsonl` stays
//! the current-state authority (unchanged), and per-device status
//! snapshots append to `history/<device_id>/<YYYYMMDD>.jsonl` — daily
//! rotation, drop-oldest retention (default 14 files), per-file size cap
//! with a HARD refusal past it (fail loud, never silent truncation).
//! Long-horizon metric history belongs in Prometheus, not an embedded
//! RDBMS; this tier exists for halt-rule baselines (mean of last 5
//! collects) and drift reports.
//!
//! [`HistoryStore`] is the trait seam: a SQLite impl can later land behind
//! it with zero call-site churn IF the orchestrator ever admits rusqlite.

use crate::error::FleetError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// One collected status snapshot (the history projection of
/// `DeviceStatus` — scalars + version only; the full envelope stays live).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StatusSnapshot {
    pub collected_unix: u64,
    pub hashrate_ths: f64,
    pub watts: f64,
    /// Max board temp (None when the device reports no sensors).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_temp_c: Option<f64>,
    pub version: String,
}

/// The history seam (append + reads). Implemented by [`JsonlHistory`].
pub trait HistoryStore: Send {
    fn append(&mut self, device_id: &str, snapshot: &StatusSnapshot) -> Result<(), FleetError>;
    fn last_n(&self, device_id: &str, n: usize) -> Vec<StatusSnapshot>;
    fn window(&self, device_id: &str, since_unix: u64) -> Vec<StatusSnapshot>;
}

/// Default retention (days/files).
pub const DEFAULT_KEEP_FILES: usize = 14;
/// Default per-file cap — past it the store FAILS LOUD (never truncates
/// history silently; E4 §3.1).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Two-tier JSONL history impl.
#[derive(Debug, Clone)]
pub struct JsonlHistory {
    root: PathBuf,
    pub keep_files: usize,
    pub max_file_bytes: u64,
}

impl JsonlHistory {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            keep_files: DEFAULT_KEEP_FILES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }

    fn device_dir(&self, device_id: &str) -> PathBuf {
        // device_id is sha256-hex from the announce identity law; sanitize
        // defensively anyway (path traversal must be impossible).
        let safe: String = device_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        self.root.join(safe)
    }

    fn day_files(&self, device_id: &str) -> Vec<PathBuf> {
        let dir = self.device_dir(device_id);
        let mut files: Vec<PathBuf> = match std::fs::read_dir(&dir) {
            Ok(rd) => rd
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|x| x == "jsonl")
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        files.sort(); // YYYYMMDD names sort chronologically.
        files
    }

    fn rotate(&self, device_id: &str) -> Result<(), FleetError> {
        let files = self.day_files(device_id);
        if files.len() > self.keep_files {
            let drop_n = files.len() - self.keep_files;
            for path in files.iter().take(drop_n) {
                std::fs::remove_file(path).map_err(|e| {
                    FleetError::Inventory(format!("rotation remove {}: {e}", path.display()))
                })?;
            }
        }
        Ok(())
    }
}

// Expose the civil-date helper for day buckets without making pki's
// private fn public: small local copy (UTC-only, days granularity).
fn civil_from_unix_pub(unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, 0, 0, 0)
}

fn day_string(days: i64) -> String {
    let (y, m, d, _, _, _) = civil_from_unix_pub(days * 86_400);
    format!("{y:04}{m:02}{d:02}")
}

impl HistoryStore for JsonlHistory {
    fn append(&mut self, device_id: &str, snapshot: &StatusSnapshot) -> Result<(), FleetError> {
        let dir = self.device_dir(device_id);
        std::fs::create_dir_all(&dir)
            .map_err(|e| FleetError::Inventory(format!("mkdir {}: {e}", dir.display())))?;
        let bucket = day_string((snapshot.collected_unix / 86_400) as i64);
        let file = dir.join(format!("{bucket}.jsonl"));
        let line = serde_json::to_string(snapshot)
            .map_err(|e| FleetError::Inventory(format!("snapshot serialize: {e}")))?;
        // Refuse when THIS append would grow the file past the cap (and
        // when it is already at/over it) — fail loud, never truncate.
        if let Ok(meta) = std::fs::metadata(&file) {
            let prospective =
                meta.len() + line.as_bytes().len() as u64 + 1; // + newline
            if prospective > self.max_file_bytes {
                return Err(FleetError::Inventory(format!(
                    "history file {} would pass the {}-byte cap — refusing to grow (fail loud, never silent truncation)",
                    file.display(),
                    self.max_file_bytes
                )));
            }
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&file)
            .map_err(|e| FleetError::Inventory(format!("open {}: {e}", file.display())))?;
        use std::io::Write;
        f.write_all(line.as_bytes())
            .and_then(|_| f.write_all(b"\n"))
            .map_err(|e| FleetError::Inventory(format!("append {}: {e}", file.display())))?;
        self.rotate(device_id)
    }

    fn last_n(&self, device_id: &str, n: usize) -> Vec<StatusSnapshot> {
        let mut out: Vec<StatusSnapshot> = Vec::new();
        for path in self.day_files(device_id).iter().rev() {
            if let Ok(text) = std::fs::read_to_string(path) {
                for line in text.lines().rev() {
                    if out.len() >= n {
                        return out;
                    }
                    if let Ok(snap) = serde_json::from_str::<StatusSnapshot>(line) {
                        out.push(snap);
                    }
                }
            }
        }
        out
    }

    fn window(&self, device_id: &str, since_unix: u64) -> Vec<StatusSnapshot> {
        let mut out: Vec<StatusSnapshot> = Vec::new();
        for path in self.day_files(device_id) {
            if let Ok(text) = std::fs::read_to_string(path) {
                for line in text.lines() {
                    if let Ok(snap) = serde_json::from_str::<StatusSnapshot>(line) {
                        if snap.collected_unix >= since_unix {
                            out.push(snap);
                        }
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(unix: u64, ths: f64) -> StatusSnapshot {
        StatusSnapshot {
            collected_unix: unix,
            hashrate_ths: ths,
            watts: 700.0,
            max_temp_c: Some(60.0),
            version: "0.9.0".into(),
        }
    }

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dcent-hist-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn day_start(n_days_ago: u64) -> u64 {
        let today = 1_760_000_000u64 / 86_400;
        (today - n_days_ago) * 86_400 + 100
    }

    #[test]
    fn appends_land_in_day_buckets_and_read_back() {
        let root = temp_root("basic");
        let mut store = JsonlHistory::new(&root);
        store.append("dev1", &snap(day_start(0), 13.5)).expect("a1");
        store.append("dev1", &snap(day_start(0) + 500, 13.6)).expect("a2");
        store.append("dev1", &snap(day_start(2), 13.0)).expect("a3");
        let last2 = store.last_n("dev1", 2);
        assert_eq!(last2.len(), 2);
        // Most-recent-first.
        assert_eq!(last2[0].collected_unix, day_start(0) + 500);
        let win = store.window("dev1", day_start(1));
        assert_eq!(win.len(), 2, "only the two recent-day snapshots");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rotation_drops_oldest_beyond_keep_files() {
        let root = temp_root("rotate");
        let mut store = JsonlHistory::new(&root);
        store.keep_files = 3;
        for ago in 0..6u64 {
            store.append("dev", &snap(day_start(ago), 1.0)).expect("append");
        }
        let files = store.day_files("dev");
        assert_eq!(files.len(), 3, "drop-oldest keeps exactly keep_files");
        let last = store.last_n("dev", 10);
        assert_eq!(last.len(), 3);
        // The OLDEST bucket content is gone.
        assert!(!last.iter().any(|s| s.collected_unix == day_start(5)));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn file_cap_fails_loud_instead_of_truncating() {
        let root = temp_root("cap");
        let mut store = JsonlHistory::new(&root);
        store.max_file_bytes = 120; // deliberately tiny
        store.append("dev", &snap(day_start(0), 1.0)).expect("first fits");
        let second = store.append("dev", &snap(day_start(0) + 50, 2.0));
        assert!(second.is_err(), "cap must refuse loudly, not truncate");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn device_id_is_sanitized_against_path_traversal() {
        let root = temp_root("safe");
        let mut store = JsonlHistory::new(&root);
        store
            .append("../../etc/evil", &snap(day_start(0), 1.0))
            .expect("append");
        assert!(root.join("etcevil").is_dir(), "path separators stripped");
        assert!(!root.join("../../etc/evil").exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
