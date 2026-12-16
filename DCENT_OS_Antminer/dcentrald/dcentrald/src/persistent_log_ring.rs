//! Persistent bounded log ring for dcentrald.
//!
//! The runtime logger can tee formatted tracing output into two fixed-size
//! files. This preserves recent logs across daemon restarts without unbounded
//! growth. The default directory is tmpfs-oriented to avoid write amplification
//! on miner flash; set `DCENTOS_LOG_RING_DIR` to opt into a persistent path.
//!
//! Ring and cursor descriptors stay open. A two-slot, checksummed cursor journal
//! commits each append without a JSON serialization or directory mutation on
//! the logging path. The old JSON cursor is imported on first use and retained
//! as a clean-close checkpoint. Writes are unbuffered so a process crash does
//! not discard the most recent records. Like the original implementation this
//! is not an fsync-per-record, power-loss durability guarantee.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, PathBuf};
use std::sync::{Arc, Mutex};

pub const LOG_RING_DIR_ENV: &str = "DCENTOS_LOG_RING_DIR";
pub const LOG_RING_DISABLE_ENV: &str = "DCENTOS_LOG_RING_DISABLE";
pub const DEFAULT_LOG_RING_FILE_COUNT: usize = 2;
pub const DEFAULT_LOG_RING_FILE_SIZE_BYTES: u64 = 5 * 1024 * 1024;
const CURSOR_FILE: &str = "dcentrald-log-ring.cursor.json";
const CURSOR_JOURNAL_FILE: &str = "dcentrald-log-ring.cursor.bin";
const CURSOR_JOURNAL_MAGIC: &[u8; 8] = b"DCLGR001";
const CURSOR_JOURNAL_FIELDS: usize = 6;
const CURSOR_JOURNAL_CHECKSUM_BYTES: usize = 32;

#[derive(Debug, Clone)]
pub struct LogRingConfig {
    pub dir: PathBuf,
    pub file_count: usize,
    pub file_size_bytes: u64,
}

impl LogRingConfig {
    pub fn default_runtime() -> Self {
        Self {
            dir: default_log_ring_dir(),
            file_count: DEFAULT_LOG_RING_FILE_COUNT,
            file_size_bytes: DEFAULT_LOG_RING_FILE_SIZE_BYTES,
        }
    }

    fn ring_path(&self, index: usize) -> PathBuf {
        self.dir.join(format!("dcentrald-log-ring{index}.log"))
    }

    fn cursor_path(&self) -> PathBuf {
        self.dir.join(CURSOR_FILE)
    }

    fn journal_path(&self) -> PathBuf {
        self.dir.join(CURSOR_JOURNAL_FILE)
    }

    fn journal_slot_bytes(&self) -> Result<usize> {
        self.file_count
            .checked_add(CURSOR_JOURNAL_FIELDS)
            .and_then(|fields| fields.checked_mul(8))
            .and_then(|bytes| bytes.checked_add(CURSOR_JOURNAL_CHECKSUM_BYTES))
            .context("log ring cursor journal size overflow")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LogRingCursor {
    active_index: usize,
    offsets: Vec<u64>,
    sequence: u64,
}

impl LogRingCursor {
    fn fresh(file_count: usize) -> Self {
        Self {
            active_index: 0,
            offsets: vec![0; file_count],
            sequence: 0,
        }
    }

    fn sanitize(mut self, file_count: usize, file_size_bytes: u64) -> Self {
        if file_count == 0 {
            return Self::fresh(1);
        }
        if self.active_index >= file_count {
            self.active_index = 0;
        }
        self.offsets.resize(file_count, 0);
        self.offsets.truncate(file_count);
        for offset in &mut self.offsets {
            *offset = (*offset).min(file_size_bytes);
        }
        self
    }
}

#[derive(Debug)]
pub struct PersistentLogRing {
    config: LogRingConfig,
    cursor: LogRingCursor,
    files: Vec<File>,
    journal: File,
    journal_generation: u64,
    journal_buffer: Vec<u8>,
}

impl PersistentLogRing {
    pub fn open_default() -> Result<Self> {
        Self::open(LogRingConfig::default_runtime())
    }

    pub fn open(config: LogRingConfig) -> Result<Self> {
        anyhow::ensure!(
            config.file_count > 0,
            "log ring file_count must be non-zero"
        );
        anyhow::ensure!(
            config.file_size_bytes > 0,
            "log ring file_size_bytes must be non-zero"
        );

        fs::create_dir_all(&config.dir)
            .with_context(|| format!("creating log ring dir {}", config.dir.display()))?;

        let mut files = Vec::with_capacity(config.file_count);
        for index in 0..config.file_count {
            let path = config.ring_path(index);
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .truncate(false)
                .write(true)
                .open(&path)
                .with_context(|| format!("opening log ring file {}", path.display()))?;
            file.set_len(config.file_size_bytes)
                .with_context(|| format!("preallocating log ring file {}", path.display()))?;
            files.push(file);
        }

        let slot_bytes = config.journal_slot_bytes()?;
        let journal = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(config.journal_path())
            .context("opening log ring cursor journal")?;
        let journal_len = journal.metadata()?.len();
        let recovered = read_journal(&journal, &config, slot_bytes);
        // JSON is a migration source only. Once the journal exists, an old
        // checkpoint may name overwritten bytes; never resurrect it after
        // journal corruption or a configuration change.
        let (cursor, journal_generation) = recovered.unwrap_or_else(|| {
            let cursor = if journal_len == 0 {
                read_cursor(&config)
                    .map(|cursor| cursor.sanitize(config.file_count, config.file_size_bytes))
            } else {
                None
            };
            (
                cursor.unwrap_or_else(|| LogRingCursor::fresh(config.file_count)),
                0,
            )
        });
        journal.set_len(
            (slot_bytes as u64)
                .checked_mul(2)
                .context("journal size overflow")?,
        )?;
        let mut ring = Self {
            config,
            cursor,
            files,
            journal,
            journal_generation,
            journal_buffer: Vec::with_capacity(slot_bytes),
        };
        ring.persist_cursor()?;
        ring.persist_legacy_cursor()?;
        Ok(ring)
    }

    pub fn append_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }

        let payload = if bytes.len() as u64 > self.config.file_size_bytes {
            &bytes[(bytes.len() - self.config.file_size_bytes as usize)..]
        } else {
            bytes
        };

        if self.cursor.offsets[self.cursor.active_index] + payload.len() as u64
            > self.config.file_size_bytes
        {
            self.advance_file()?;
        }

        let offset = self.cursor.offsets[self.cursor.active_index];
        write_at(&self.files[self.cursor.active_index], payload, offset)
            .context("writing retained log ring file")?;

        let previous_sequence = self.cursor.sequence;
        self.cursor.offsets[self.cursor.active_index] = offset + payload.len() as u64;
        self.cursor.sequence = self.cursor.sequence.saturating_add(1);
        if let Err(error) = self.persist_cursor() {
            // A failed cursor commit must not make unwitnessed data visible to
            // a later read or move the next write beyond the committed offset.
            self.cursor.offsets[self.cursor.active_index] = offset;
            self.cursor.sequence = previous_sequence;
            return Err(error);
        }
        Ok(())
    }

    pub fn read_recent_lossy(&self, max_bytes: usize) -> Result<Vec<u8>> {
        if max_bytes == 0 {
            return Ok(Vec::new());
        }

        let mut output = Vec::new();
        for index in self.chronological_indices() {
            let len = self.cursor.offsets[index] as usize;
            if len == 0 {
                continue;
            }
            let mut buf = vec![0; len];
            read_at(&self.files[index], &mut buf, 0).context("reading retained log ring file")?;
            output.extend(buf);
            if output.len() > max_bytes {
                let drain = output.len() - max_bytes;
                output.drain(0..drain);
            }
        }
        Ok(output)
    }

    pub fn file_paths(&self) -> Vec<PathBuf> {
        (0..self.config.file_count)
            .map(|index| self.config.ring_path(index))
            .collect()
    }

    fn advance_file(&mut self) -> Result<()> {
        let previous_index = self.cursor.active_index;
        self.cursor.active_index = (self.cursor.active_index + 1) % self.config.file_count;
        let previous_offset = self.cursor.offsets[self.cursor.active_index];
        self.cursor.offsets[self.cursor.active_index] = 0;
        // Invalidate the reused file BEFORE overwriting it. If the process
        // dies during the next data/cursor write, recovery can fall back to
        // this complete journal slot without exposing stale lengths over
        // partially overwritten records.
        if let Err(error) = self.persist_cursor() {
            self.cursor.offsets[self.cursor.active_index] = previous_offset;
            self.cursor.active_index = previous_index;
            return Err(error);
        }
        Ok(())
    }

    fn chronological_indices(&self) -> Vec<usize> {
        let mut indices = Vec::with_capacity(self.config.file_count);
        for step in 1..=self.config.file_count {
            indices.push((self.cursor.active_index + step) % self.config.file_count);
        }
        indices
    }

    fn persist_cursor(&mut self) -> Result<()> {
        let generation = self.journal_generation.wrapping_add(1);
        self.journal_buffer.clear();
        self.journal_buffer.extend_from_slice(CURSOR_JOURNAL_MAGIC);
        for value in [
            self.config.file_count as u64,
            self.config.file_size_bytes,
            generation,
            self.cursor.sequence,
            self.cursor.active_index as u64,
        ] {
            self.journal_buffer.extend_from_slice(&value.to_le_bytes());
        }
        for offset in &self.cursor.offsets {
            self.journal_buffer.extend_from_slice(&offset.to_le_bytes());
        }
        let checksum = Sha256::digest(&self.journal_buffer);
        self.journal_buffer.extend_from_slice(&checksum);
        let offset = (generation % 2) * self.journal_buffer.len() as u64;
        write_at(&self.journal, &self.journal_buffer, offset)
            .context("committing log ring cursor journal")?;
        self.journal_generation = generation;
        Ok(())
    }

    fn persist_legacy_cursor(&self) -> Result<()> {
        let path = self.config.cursor_path();
        let temp = path.with_extension("json.tmp");
        let body = serde_json::to_vec(&self.cursor).context("serializing log ring cursor")?;
        fs::write(&temp, body).with_context(|| format!("writing {}", temp.display()))?;
        // rename replaces atomically on Unix. Removing the old cursor first
        // creates an unnecessary crash window (and a syscall per checkpoint).
        #[cfg(not(unix))]
        let _ = fs::remove_file(&path);
        fs::rename(&temp, &path)
            .with_context(|| format!("committing log ring cursor {}", path.display()))?;
        Ok(())
    }
}

impl Drop for PersistentLogRing {
    fn drop(&mut self) {
        // Best effort for older readers/downgrades. Journal recovery does not
        // depend on Drop: production aborts and SIGKILL bypass destructors.
        let _ = self.persist_legacy_cursor();
    }
}

fn write_at(file: &File, bytes: &[u8], offset: u64) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(bytes, offset)
    }
    #[cfg(not(unix))]
    {
        let mut file = file;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(bytes)
    }
}

fn read_at(file: &File, bytes: &mut [u8], offset: u64) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(bytes, offset)
    }
    #[cfg(not(unix))]
    {
        let mut file = file;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(bytes)
    }
}

fn read_journal(
    file: &File,
    config: &LogRingConfig,
    slot_bytes: usize,
) -> Option<(LogRingCursor, u64)> {
    let mut newest: Option<(LogRingCursor, u64)> = None;
    let mut bytes = vec![0; slot_bytes];
    for slot in 0..2 {
        if read_at(file, &mut bytes, slot * slot_bytes as u64).is_err() {
            continue;
        }
        let body_len = slot_bytes - CURSOR_JOURNAL_CHECKSUM_BYTES;
        if &bytes[..8] != CURSOR_JOURNAL_MAGIC
            || Sha256::digest(&bytes[..body_len]).as_slice() != &bytes[body_len..]
        {
            continue;
        }
        let field = |index: usize| -> u64 {
            let start = index * 8;
            // Slot size is computed from at least one ring file; every fixed
            // field and offset below is inside the checksum-validated body.
            let mut value = [0; 8];
            value.copy_from_slice(&bytes[start..start + 8]);
            u64::from_le_bytes(value)
        };
        let generation = field(3);
        if field(1) != config.file_count as u64
            || field(2) != config.file_size_bytes
            || field(5) >= config.file_count as u64
        {
            continue;
        }
        let offsets = (0..config.file_count)
            .map(|index| field(CURSOR_JOURNAL_FIELDS + index))
            .collect::<Vec<_>>();
        if offsets
            .iter()
            .any(|offset| *offset > config.file_size_bytes)
        {
            continue;
        }
        // RFC-1982-style serial arithmetic keeps two adjacent generations
        // ordered even when the journal counter wraps at u64::MAX.
        if newest.as_ref().is_none_or(|(_, previous)| {
            generation != *previous && generation.wrapping_sub(*previous) < (1 << 63)
        }) {
            newest = Some((
                LogRingCursor {
                    active_index: field(5) as usize,
                    offsets,
                    sequence: field(4),
                },
                generation,
            ));
        }
    }
    newest
}

pub fn default_log_ring_dir() -> PathBuf {
    default_log_ring_dir_for_policy(
        crate::runtime_policy::ephemeral_runtime_enabled(),
        std::env::var_os(LOG_RING_DIR_ENV).map(PathBuf::from),
    )
}

fn default_log_ring_dir_for_policy(ephemeral: bool, configured: Option<PathBuf>) -> PathBuf {
    if ephemeral {
        // A temporary hardware-acceptance process must never inherit a
        // persistent log destination from the stock daemon's environment.
        // Keep an explicitly configured path only when it remains beneath the
        // daemon-owned tmpfs namespace; otherwise force the canonical tmpfs
        // ring. This mirrors the audit/metrics persistence policy.
        return configured
            .filter(|path| {
                path.starts_with("/tmp/dcent")
                    && path.components().all(|component| {
                        !matches!(component, Component::ParentDir | Component::CurDir)
                    })
            })
            .unwrap_or_else(|| PathBuf::from("/tmp/dcent/log"));
    }
    configured.unwrap_or_else(|| PathBuf::from("/tmp/dcent/log"))
}

pub fn log_ring_disabled_by_env() -> bool {
    std::env::var(LOG_RING_DISABLE_ENV)
        .map(|value| {
            matches!(
                value.as_str(),
                "1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON"
            )
        })
        .unwrap_or(false)
}

fn read_cursor(config: &LogRingConfig) -> Option<LogRingCursor> {
    let body = fs::read(config.cursor_path()).ok()?;
    serde_json::from_slice(&body).ok()
}

#[derive(Clone)]
pub struct RingTeeMakeWriter {
    ring: Arc<Mutex<PersistentLogRing>>,
}

impl RingTeeMakeWriter {
    pub fn new(ring: PersistentLogRing) -> Self {
        Self {
            ring: Arc::new(Mutex::new(ring)),
        }
    }
}

pub struct RingTeeWriter {
    ring: Arc<Mutex<PersistentLogRing>>,
    stdout: std::io::Stdout,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RingTeeMakeWriter {
    type Writer = RingTeeWriter;

    fn make_writer(&'a self) -> Self::Writer {
        RingTeeWriter {
            ring: self.ring.clone(),
            stdout: std::io::stdout(),
        }
    }
}

impl Write for RingTeeWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stdout.write_all(buf)?;
        if let Ok(mut ring) = self.ring.lock() {
            let _ = ring.append_bytes(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stdout.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        dir.push(format!("dcentos-{name}-{unique}"));
        dir
    }

    fn test_config(name: &str, size: u64) -> LogRingConfig {
        LogRingConfig {
            dir: temp_dir(name),
            file_count: 2,
            file_size_bytes: size,
        }
    }

    #[test]
    fn ephemeral_policy_cannot_inherit_a_persistent_log_ring_override() {
        assert_eq!(
            default_log_ring_dir_for_policy(true, Some(PathBuf::from("/data/dcent/log")),),
            PathBuf::from("/tmp/dcent/log")
        );
        assert_eq!(
            default_log_ring_dir_for_policy(true, Some(PathBuf::from("/etc/dcentos/log")),),
            PathBuf::from("/tmp/dcent/log")
        );
    }

    #[test]
    fn ephemeral_policy_allows_only_the_owned_tmpfs_namespace() {
        assert_eq!(
            default_log_ring_dir_for_policy(true, Some(PathBuf::from("/tmp/dcent/track1-log")),),
            PathBuf::from("/tmp/dcent/track1-log")
        );
        assert_eq!(
            default_log_ring_dir_for_policy(true, Some(PathBuf::from("/tmp/dcentrald-lookalike")),),
            PathBuf::from("/tmp/dcent/log")
        );
        assert_eq!(
            default_log_ring_dir_for_policy(
                true,
                Some(PathBuf::from("/tmp/dcent/../../data/dcent/log")),
            ),
            PathBuf::from("/tmp/dcent/log")
        );
    }

    #[test]
    fn installed_runtime_preserves_an_explicit_log_ring_override() {
        assert_eq!(
            default_log_ring_dir_for_policy(false, Some(PathBuf::from("/data/dcent/log")),),
            PathBuf::from("/data/dcent/log")
        );
    }

    #[test]
    fn log_ring_preallocates_fixed_size_files() {
        let config = test_config("prealloc", 128);
        let ring = PersistentLogRing::open(config.clone()).unwrap();

        for path in ring.file_paths() {
            assert_eq!(fs::metadata(path).unwrap().len(), 128);
        }
        assert!(config.cursor_path().exists());
    }

    #[test]
    fn log_ring_wraps_without_file_growth() {
        let config = test_config("wrap", 32);
        let mut ring = PersistentLogRing::open(config.clone()).unwrap();

        ring.append_bytes(b"first-line\n").unwrap();
        ring.append_bytes(b"second-line-with-more-bytes\n").unwrap();
        ring.append_bytes(b"third-line\n").unwrap();

        for path in ring.file_paths() {
            assert_eq!(fs::metadata(path).unwrap().len(), 32);
        }

        let recent = String::from_utf8_lossy(&ring.read_recent_lossy(128).unwrap()).to_string();
        assert!(recent.contains("second-line") || recent.contains("third-line"));
        assert!(recent.contains("third-line"));
    }

    #[test]
    fn log_ring_keeps_tail_of_oversized_record() {
        let config = test_config("oversized", 16);
        let mut ring = PersistentLogRing::open(config).unwrap();

        ring.append_bytes(b"0123456789abcdefTAIL").unwrap();

        let recent = ring.read_recent_lossy(64).unwrap();
        assert_eq!(String::from_utf8_lossy(&recent), "456789abcdefTAIL");
    }

    #[test]
    fn log_ring_restores_cursor_after_reopen() {
        let config = test_config("reopen", 64);
        {
            let mut ring = PersistentLogRing::open(config.clone()).unwrap();
            ring.append_bytes(b"before\n").unwrap();
        }

        let mut reopened = PersistentLogRing::open(config).unwrap();
        reopened.append_bytes(b"after\n").unwrap();
        let recent = String::from_utf8_lossy(&reopened.read_recent_lossy(64).unwrap()).to_string();
        assert!(recent.contains("before"));
        assert!(recent.contains("after"));
    }

    #[test]
    fn log_ring_migrates_legacy_json_and_checkpoints_on_close() {
        let config = test_config("legacy-cursor", 64);
        fs::create_dir_all(&config.dir).unwrap();
        fs::write(config.ring_path(0), b"legacy\n").unwrap();
        let legacy = LogRingCursor {
            active_index: 0,
            offsets: vec![7, 0],
            sequence: 12,
        };
        fs::write(config.cursor_path(), serde_json::to_vec(&legacy).unwrap()).unwrap();
        {
            let mut ring = PersistentLogRing::open(config.clone()).unwrap();
            assert_eq!(ring.read_recent_lossy(64).unwrap(), b"legacy\n");
            ring.append_bytes(b"new\n").unwrap();
            // JSON is no longer serialized/replaced on the append path.
            assert_eq!(read_cursor(&config).unwrap().sequence, 12);
            assert_eq!(ring.cursor.sequence, 13);
        }
        assert_eq!(read_cursor(&config).unwrap().sequence, 13);
        let reopened = PersistentLogRing::open(config).unwrap();
        assert_eq!(reopened.read_recent_lossy(64).unwrap(), b"legacy\nnew\n");
    }

    #[test]
    fn log_ring_process_death_writer() {
        let Some(dir) = std::env::var_os("DCENT_LOG_RING_PROCESS_DEATH_DIR") else {
            return;
        };
        let mut ring = PersistentLogRing::open(LogRingConfig {
            dir: PathBuf::from(dir),
            file_count: 2,
            file_size_bytes: 64,
        })
        .unwrap();
        ring.append_bytes(b"committed before process death\n")
            .unwrap();
        // Deliberately bypass Drop, matching SIGKILL/abort with no in-flight
        // syscall. The parent must recover from the journal, not clean close.
        std::process::exit(0);
    }

    #[test]
    fn log_ring_recovers_every_completed_append_without_drop() {
        let config = test_config("process-death", 64);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("log_ring_process_death_writer")
            .arg("--nocapture")
            .env("DCENT_LOG_RING_PROCESS_DEATH_DIR", &config.dir)
            .status()
            .unwrap();
        assert!(status.success());
        // The last JSON checkpoint predates the append: journal precedence is
        // essential, including when the legacy cursor is still well formed.
        assert_eq!(read_cursor(&config).unwrap().sequence, 0);
        let ring = PersistentLogRing::open(config).unwrap();
        assert_eq!(ring.cursor.sequence, 1);
        assert_eq!(
            ring.read_recent_lossy(64).unwrap(),
            b"committed before process death\n"
        );
    }

    fn corrupt_journal_slot(config: &LogRingConfig, generation: u64) {
        let file = OpenOptions::new()
            .write(true)
            .open(config.journal_path())
            .unwrap();
        let offset = (generation % 2) * config.journal_slot_bytes().unwrap() as u64;
        write_at(
            &file,
            b"TORN",
            offset + config.journal_slot_bytes().unwrap() as u64 - 4,
        )
        .unwrap();
    }

    #[test]
    fn log_ring_torn_cursor_recovers_previous_slot_instead_of_stale_json() {
        let config = test_config("torn-cursor", 64);
        let generation = {
            let mut ring = PersistentLogRing::open(config.clone()).unwrap();
            ring.append_bytes(b"first\n").unwrap();
            ring.append_bytes(b"second\n").unwrap();
            ring.journal_generation
        };
        assert_eq!(read_cursor(&config).unwrap().sequence, 2);
        corrupt_journal_slot(&config, generation);
        let ring = PersistentLogRing::open(config).unwrap();
        assert_eq!(ring.cursor.sequence, 1);
        assert_eq!(ring.read_recent_lossy(64).unwrap(), b"first\n");
    }

    #[test]
    fn log_ring_torn_rotation_never_exposes_old_length_over_reused_data() {
        let config = test_config("torn-rotation", 8);
        let generation = {
            let mut ring = PersistentLogRing::open(config.clone()).unwrap();
            ring.append_bytes(b"12345678").unwrap();
            ring.append_bytes(b"abcdefgh").unwrap();
            ring.append_bytes(b"NEW").unwrap();
            ring.journal_generation
        };
        corrupt_journal_slot(&config, generation);
        let mut ring = PersistentLogRing::open(config).unwrap();
        // The previous complete slot is the pre-overwrite invalidation: the
        // recycled file is empty in metadata, not "NEW45678" from old bytes.
        assert_eq!(ring.read_recent_lossy(64).unwrap(), b"abcdefgh");
        ring.append_bytes(b"retry").unwrap();
        assert_eq!(ring.read_recent_lossy(64).unwrap(), b"abcdefghretry");
    }

    #[test]
    fn log_ring_corrupt_journal_does_not_resurrect_legacy_checkpoint() {
        let config = test_config("corrupt-journal", 64);
        {
            let mut ring = PersistentLogRing::open(config.clone()).unwrap();
            ring.append_bytes(b"old checkpoint\n").unwrap();
        }
        assert_eq!(read_cursor(&config).unwrap().sequence, 1);
        corrupt_journal_slot(&config, 0);
        corrupt_journal_slot(&config, 1);
        let ring = PersistentLogRing::open(config).unwrap();
        assert!(ring.read_recent_lossy(64).unwrap().is_empty());
    }

    #[test]
    fn log_ring_cursor_failure_does_not_advance_or_skip_uncommitted_bytes() {
        let config = test_config("cursor-failure", 64);
        let mut ring = PersistentLogRing::open(config.clone()).unwrap();
        ring.append_bytes(b"before\n").unwrap();
        let generation = ring.journal_generation;
        ring.journal = File::open(config.journal_path()).unwrap();
        assert!(ring.append_bytes(b"uncommitted\n").is_err());
        assert_eq!(ring.journal_generation, generation);
        assert_eq!(ring.cursor.sequence, 1);
        assert_eq!(ring.read_recent_lossy(64).unwrap(), b"before\n");
        ring.journal = OpenOptions::new()
            .write(true)
            .open(config.journal_path())
            .unwrap();
        ring.append_bytes(b"after\n").unwrap();
        assert_eq!(ring.read_recent_lossy(64).unwrap(), b"before\nafter\n");
        drop(ring);
        let ring = PersistentLogRing::open(config).unwrap();
        assert_eq!(ring.read_recent_lossy(64).unwrap(), b"before\nafter\n");
    }

    #[test]
    fn log_ring_rotation_failure_preserves_committed_file() {
        let config = test_config("rotation-failure", 8);
        let mut ring = PersistentLogRing::open(config.clone()).unwrap();
        ring.append_bytes(b"12345678").unwrap();
        ring.journal = File::open(config.journal_path()).unwrap();
        assert!(ring.append_bytes(b"abcdefgh").is_err());
        assert_eq!(ring.cursor.active_index, 0);
        assert_eq!(ring.read_recent_lossy(64).unwrap(), b"12345678");
        assert_eq!(fs::read(config.ring_path(1)).unwrap(), vec![0; 8]);
    }

    #[test]
    fn log_ring_data_write_failure_keeps_cursor_and_allows_retry() {
        let config = test_config("data-failure", 64);
        let mut ring = PersistentLogRing::open(config.clone()).unwrap();
        ring.append_bytes(b"before\n").unwrap();
        ring.files[0] = File::open(config.ring_path(0)).unwrap();
        assert!(ring.append_bytes(b"uncommitted\n").is_err());
        assert_eq!(ring.cursor.sequence, 1);
        ring.files[0] = OpenOptions::new()
            .read(true)
            .write(true)
            .open(config.ring_path(0))
            .unwrap();
        ring.append_bytes(b"after\n").unwrap();
        assert_eq!(ring.read_recent_lossy(64).unwrap(), b"before\nafter\n");
    }

    #[test]
    fn log_ring_journal_generation_wrap_and_storage_remain_bounded() {
        let config = test_config("generation-wrap", 8);
        {
            let mut ring = PersistentLogRing::open(config.clone()).unwrap();
            ring.journal_generation = u64::MAX - 1;
            ring.persist_cursor().unwrap();
            ring.append_bytes(b"last").unwrap();
            assert_eq!(ring.journal_generation, 0);
        }
        let mut ring = PersistentLogRing::open(config.clone()).unwrap();
        assert_eq!(ring.read_recent_lossy(64).unwrap(), b"last");
        for _ in 0..1000 {
            ring.append_bytes(b"next").unwrap();
        }
        assert_eq!(
            fs::metadata(config.journal_path()).unwrap().len(),
            2 * config.journal_slot_bytes().unwrap() as u64
        );
        for file in ring.file_paths() {
            assert_eq!(fs::metadata(file).unwrap().len(), 8);
        }
    }

    #[test]
    fn log_ring_journal_reopens_non_default_file_counts_in_chronological_order() {
        for file_count in [1, 3, 5] {
            let mut config = test_config("file-count", 8);
            config.file_count = file_count;
            {
                let mut ring = PersistentLogRing::open(config.clone()).unwrap();
                for value in 0u8..20 {
                    ring.append_bytes(&[value; 8]).unwrap();
                }
            }
            let ring = PersistentLogRing::open(config).unwrap();
            let expected = ((20 - file_count as u8)..20)
                .flat_map(|value| [value; 8])
                .collect::<Vec<_>>();
            assert_eq!(ring.read_recent_lossy(128).unwrap(), expected);
        }
    }

    #[test]
    fn log_ring_journal_configuration_mismatch_discards_stale_offsets() {
        let mut config = test_config("configuration-change", 64);
        {
            let mut ring = PersistentLogRing::open(config.clone()).unwrap();
            ring.append_bytes(b"older larger file\n").unwrap();
        }
        // Both old journal records are checksum-valid but belong to a
        // different layout. The old JSON also names a length beyond the new
        // file size; it must not be reused as a post-migration fallback.
        config.file_size_bytes = 8;
        let mut ring = PersistentLogRing::open(config).unwrap();
        assert!(ring.read_recent_lossy(64).unwrap().is_empty());
        ring.append_bytes(b"new").unwrap();
        assert_eq!(ring.read_recent_lossy(64).unwrap(), b"new");
    }
}
