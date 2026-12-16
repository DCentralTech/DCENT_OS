//! Block BB cold admission while a pool write has an uncertain outcome.
//! The config writer may publish a rename and still return a directory sync
//! error. A visible pool alone therefore cannot retire the initial idle owner.
use std::fs::{self, File};
use std::io;
use std::path::Path;

const PENDING: &str = ".dcentrald-bb-pool-save-pending";

/// Call under the config writer lock. The pending marker contains no pool data.
pub(super) fn commit(
    config_path: &Path,
    write_selection: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let parent = config_path.parent().ok_or("BB config has no parent")?;
    let directory = File::open(parent).map_err(|e| format!("Open BB config directory: {e}"))?;
    let marker = parent.join(PENDING);
    crate::atomic_io::atomic_write(&marker, b"pending\n")
        .map_err(|e| format!("Persist BB pool save marker: {e}"))?;
    write_selection()?;
    fs::remove_file(&marker).map_err(|e| format!("Retire BB pool save marker: {e}"))?;
    // At this point the pool and its intent are durable. If committing the
    // unlink fails, the reader must sync the directory before admitting a
    // fresh owner. A reappearing marker on reboot requires a deliberate retry.
    if let Err(error) = directory.sync_all() {
        tracing::warn!(%error, "BB pool persisted. Cold admission awaits directory sync");
    }
    Ok(())
}

/// The final caller holds the same config writer lock across this check and
/// exec. An unreadable directory or an outstanding write keeps the owner idle.
pub(super) fn ready(config_path: &Path) -> bool {
    let Some(parent) = config_path.parent() else {
        return false;
    };
    let marker = parent.join(PENDING);
    let absent = || {
        matches!(
            fs::symlink_metadata(&marker),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        )
    };
    absent()
        && File::open(parent)
            .and_then(|directory| directory.sync_all())
            .is_ok()
        && absent()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn b3_bb_visible_pool_after_directory_sync_failure_stays_pending_until_retry() {
        use std::os::unix::fs::OpenOptionsExt;

        let root = std::env::temp_dir().join(format!("b3-pool-sync-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let config = root.join("dcentrald.toml");
        let selection = b"[pool]\nworker='fixture'\nowner_selected=true\n";
        let failed = commit(&config, || {
            assert!(!ready(&config));
            let staging = root.join("staging");
            crate::atomic_io::atomic_write(&staging, selection).unwrap();
            fs::rename(staging, &config).unwrap();
            // O_PATH can identify a directory but cannot fsync it. Exercise
            // a real failed syscall after a visible rename on ordinary files.
            let path_only = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
                .open(&root)
                .unwrap();
            path_only.sync_all().map_err(|e| e.to_string())
        });
        assert!(failed.is_err());
        assert_eq!(fs::read(&config).unwrap(), selection);
        assert_eq!(fs::read(root.join(PENDING)).unwrap(), b"pending\n");
        assert!(!ready(&config));
        commit(&config, || {
            assert!(!ready(&config));
            crate::atomic_io::atomic_write(&config, selection).map_err(|e| e.to_string())
        })
        .unwrap();
        assert!(ready(&config));
        assert_eq!(fs::read(&config).unwrap(), selection);
        println!("B3_POOL_POST_RENAME visible_config=true failed_sync=true cold_admission=false retry_durable=true");
        fs::remove_dir_all(root).unwrap();
    }
}
