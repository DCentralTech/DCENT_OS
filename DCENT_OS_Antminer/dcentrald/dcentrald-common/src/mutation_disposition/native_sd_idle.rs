//! Exact-child initial-idle closeout for signed native S19j SD media.
//!
//! This proves only that the bound child did not enter hardware ownership.
//! It never proves physical rail state or resolves another session's journal.
//! The daemon supplies a separately verified signed profile and actual media
//! custody digest. This module remains no-HAL, no-device-I/O and runtime-free.

use super::*;
use sha2::{Digest, Sha256};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Write};

pub const OWNER_PATH: &str = "/data/dcent/dcentrald-native-sd-idle-owner-v1";
pub const RECEIPT_PATH: &str = "/data/dcent/dcentrald-native-sd-idle-closeout-v1";
const OWNER_PREFIX: &str = "DCENT_NATIVE_SD_IDLE_OWNER_V1";
const RECEIPT_PREFIX: &str = "DCENT_NATIVE_SD_CHILD_NEVER_STARTED_V1";
const STOP_PREFIX: &str = "DCENT_NATIVE_SD_CHILD_STOPPED_V1";
pub const STOP_DIRECTORY: &str = "/run/dcentos/native-sd-idle-closeouts";
const CRASH_PATH: &str = "/data/dcent/dcentrald-hardware-session.crash-latched";
const INITIAL: &str = "initial-idle";
const HANDOFF: &str = "activation-handoff";
const RETIRED: &str = "listeners-retired";

/// No Clone or public fields: ordinary software/watchdog closeout cannot be
/// converted into this initial-idle owner's one-shot publication authority.
#[derive(Debug)]
pub struct NativeSdIdleRun {
    record: Record,
    owner_identity: String,
}

/// The original live idle process alone holds this capability. It is lost on
/// successful exec, so a fresh image cannot roll back the durable handoff.
#[derive(Debug)]
pub struct NativeSdIdleHandoff {
    record: Record,
    owner_identity: String,
}

#[derive(Debug, PartialEq, Eq)]
struct Record {
    run: SoftwareCloseoutRun,
    profile: String,
    custody: String,
    phase: String,
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Record {
    fn encode(&self, prefix: &str, owner_identity: Option<&str>) -> Result<Vec<u8>, String> {
        if self.run.board != "am2-s19j"
            || !hex(&self.profile)
            || !hex(&self.custody)
            || !matches!(self.phase.as_str(), INITIAL | HANDOFF | RETIRED)
            || owner_identity.is_some_and(|identity| !hex(identity))
        {
            return Err("invalid native SD child closeout binding".into());
        }
        let base = self.run.encode()?;
        let suffix = owner_identity
            .map(|identity| format!("|{identity}"))
            .unwrap_or_default();
        let bytes = format!(
            "{prefix}|{}|{}|{}|{}{suffix}\n",
            self.phase,
            base.trim_end_matches('\n'),
            self.profile,
            self.custody
        )
        .into_bytes();
        if bytes.len() > SOFTWARE_CLOSEOUT_MAX {
            return Err("native SD child record exceeds bound".into());
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8], prefix: &str, receipt: bool) -> Result<(Self, Option<String>), String> {
        let source = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
        let fields: Vec<_> = source
            .strip_suffix('\n')
            .ok_or("missing native SD child record terminator")?
            .split('|')
            .collect();
        if fields.len() != if receipt { 14 } else { 13 } || fields[0] != prefix {
            return Err("foreign native SD child record schema".into());
        }
        let run = SoftwareCloseoutRun::decode(format!("{}\n", fields[2..11].join("|")).as_bytes())?;
        let record = Self {
            run,
            phase: fields[1].into(),
            profile: fields[11].into(),
            custody: fields[12].into(),
        };
        let identity = receipt.then(|| fields[13].to_string());
        if record.encode(prefix, identity.as_deref())? != bytes {
            return Err("noncanonical native SD child record".into());
        }
        Ok((record, identity))
    }
}

#[derive(Clone, Copy)]
struct Protection {
    uid: u32,
    gid: u32,
}
const ROOT: Protection = Protection { uid: 0, gid: 0 };

fn identity(metadata: &Metadata) -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(digest(
            format!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                metadata.dev(),
                metadata.ino(),
                metadata.mode(),
                metadata.nlink(),
                metadata.uid(),
                metadata.gid(),
                metadata.len(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec()
            )
            .as_bytes(),
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        Err("native SD child records require Unix".into())
    }
}

fn strict_read(path: &Path, protection: Protection) -> Result<(Vec<u8>, String), String> {
    let before = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !before.is_file() || before.len() == 0 || before.len() > SOFTWARE_CLOSEOUT_MAX as u64 {
        return Err("bounded direct native SD child record required".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.uid() != protection.uid
            || before.gid() != protection.gid
            || before.mode() & 0o7777 != 0o600
            || before.nlink() != 1
        {
            return Err("private unique root-owned native SD child record required".into());
        }
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(closeout_open_flags());
    }
    let mut file = options.open(path).map_err(|error| error.to_string())?;
    let opened = file.metadata().map_err(|error| error.to_string())?;
    let custody = identity(&before)?;
    if identity(&opened)? != custody {
        return Err("native SD child record changed while opening".into());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(SOFTWARE_CLOSEOUT_MAX as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 != opened.len()
        || identity(&file.metadata().map_err(|error| error.to_string())?)? != custody
        || identity(&std::fs::symlink_metadata(path).map_err(|error| error.to_string())?)?
            != custody
    {
        return Err("native SD child record changed while reading".into());
    }
    Ok((bytes, custody))
}

fn new_record(path: &Path, bytes: &[u8]) -> Result<String, String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(closeout_open_flags());
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("exclusive native SD child claim refused: {error}"))?;
    file.write_all(bytes).map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())?;
    File::open(path.parent().ok_or("missing child record parent")?)
        .and_then(|parent| parent.sync_all())
        .map_err(|error| error.to_string())?;
    identity(&file.metadata().map_err(|error| error.to_string())?)
}

fn absent(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(format!(
            "existing or unreadable state forbids native SD child clearance: {}",
            path.display()
        )),
    }
}

fn guard_state_with_ordinary_receipt(ordinary_present: bool) -> Result<(), String> {
    protected_closeout_directory(Path::new("/data/dcent"), 0)?;
    absent(Path::new(SOFTWARE_CLOSEOUT_JOURNAL))?;
    absent(Path::new(CRASH_PATH))?;
    if !ordinary_present {
        absent(Path::new(SOFTWARE_CLOSEOUT_PATH))?;
    }
    Ok(())
}

fn guard_state() -> Result<(), String> {
    guard_state_with_ordinary_receipt(false)
}

fn current_record(profile: &str, custody: &str) -> Result<Record, String> {
    guard_state()?;
    let run = capture_software_closeout_run("am2-s19j")?;
    let record = Record {
        run,
        profile: profile.into(),
        custody: custody.into(),
        phase: INITIAL.into(),
    };
    record.encode(OWNER_PREFIX, None)?;
    Ok(record)
}

/// A fresh self-exec image may retain only its exact activation handoff.
/// Another process/boot/token or an initial-idle claim cannot be adopted as
/// hardware-start permission. Presence of a stop intent refuses before any
/// hardware construction, including a SIGTERM that raced the old idle exec.
pub fn validate_current_handoff_if_present(profile: &str, custody: &str) -> Result<bool, String> {
    match std::fs::symlink_metadata(OWNER_PATH) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.to_string()),
        Ok(_) => {}
    }
    let expected = current_record(profile, custody)?;
    let (raw, _) = strict_read(Path::new(OWNER_PATH), ROOT)?;
    let (record, _) = Record::decode(&raw, OWNER_PREFIX, false)?;
    check_binding(&record, &expected.run, profile, custody, HANDOFF)?;
    absent(Path::new("/var/run/dcentrald.expected_exit.pid"))?;
    Ok(true)
}

/// Caller has verified the compiled-key signed media profile and actual same-
/// boot storage context before hardware construction. A preexisting owner is
/// never reclaimed, including after self-exec or another process/boot.
pub fn capture(profile: &str, custody: &str) -> Result<NativeSdIdleRun, String> {
    let record = current_record(profile, custody)?;
    absent(Path::new(RECEIPT_PATH))?;
    let owner_identity = new_record(Path::new(OWNER_PATH), &record.encode(OWNER_PREFIX, None)?)?;
    Ok(NativeSdIdleRun {
        record,
        owner_identity,
    })
}

fn validate_live_record_at(
    record: &Record,
    owner_identity: &str,
    phase: &str,
    current_custody: &str,
    current_run: &SoftwareCloseoutRun,
    owner_path: &Path,
    protection: Protection,
) -> Result<(), String> {
    if record.custody != current_custody || record.phase != phase || record.run != *current_run {
        return Err("native SD initial-idle child/context changed".into());
    }
    let (raw, identity) = strict_read(owner_path, protection)?;
    if identity != owner_identity || raw != record.encode(OWNER_PREFIX, None)? {
        return Err("exclusive native SD initial-idle claim changed".into());
    }
    Ok(())
}

fn validate_live_record(
    record: &Record,
    owner_identity: &str,
    phase: &str,
    current_custody: &str,
) -> Result<(), String> {
    guard_state()?;
    validate_live_record_at(
        record,
        owner_identity,
        phase,
        current_custody,
        &SoftwareCloseoutRun::current()?,
        Path::new(OWNER_PATH),
        ROOT,
    )
}

fn store_phase(
    mut record: Record,
    phase: &str,
    path: &Path,
    protection: Protection,
) -> Result<(Record, String), String> {
    record.phase = phase.into();
    atomic_write(
        path,
        record.encode(OWNER_PREFIX, None)?,
        AtomicWriteOptions::state_file(SOFTWARE_CLOSEOUT_MAX),
    )
    .map_err(|error| error.to_string())?;
    let (_, identity) = strict_read(path, protection)?;
    Ok((record, identity))
}

/// Only the move-only initial-idle owner, after both API listeners were retired,
/// may call this publisher. The app's distinct retired-listener proof is required
/// by its private wrapper. Ordinary V1 closeout never receives this owner.
pub fn persist_child_never_started(
    owner: NativeSdIdleRun,
    current_custody: &str,
) -> Result<(), String> {
    validate_live_record(
        &owner.record,
        &owner.owner_identity,
        INITIAL,
        current_custody,
    )?;
    let mut record = owner.record;
    record.phase = RETIRED.into();
    new_record(
        Path::new(RECEIPT_PATH),
        &record.encode(RECEIPT_PREFIX, Some(&owner.owner_identity))?,
    )?;
    Ok(())
}

/// Durable before self-exec. Only this original live process receives the
/// move-only attempt capability; successful exec destroys it. No new image can
/// remint authority from the on-disk activation-handoff record.
pub fn mark_activation_handoff(
    owner: NativeSdIdleRun,
    current_custody: &str,
) -> Result<NativeSdIdleHandoff, String> {
    validate_live_record(
        &owner.record,
        &owner.owner_identity,
        INITIAL,
        current_custody,
    )?;
    let (record, owner_identity) = store_phase(owner.record, HANDOFF, Path::new(OWNER_PATH), ROOT)?;
    Ok(NativeSdIdleHandoff {
        record,
        owner_identity,
    })
}

/// Called only when this original idle process did NOT execute a replacement,
/// or exec returned an explicit failure. The opaque attempt cannot survive a
/// successful exec. This restores continuing child custody, not stale-owner
/// reclamation, hardware disposition or another process's restart permission.
pub fn restore_unexecuted_handoff(
    attempt: NativeSdIdleHandoff,
    current_custody: &str,
) -> Result<NativeSdIdleRun, String> {
    validate_live_record(
        &attempt.record,
        &attempt.owner_identity,
        HANDOFF,
        current_custody,
    )?;
    let (record, owner_identity) =
        store_phase(attempt.record, INITIAL, Path::new(OWNER_PATH), ROOT)?;
    Ok(NativeSdIdleRun {
        record,
        owner_identity,
    })
}

fn expected_run(
    pid: u32,
    start: u64,
    boot: &str,
    session: &str,
) -> Result<SoftwareCloseoutRun, String> {
    let mut run = SoftwareCloseoutRun::current()?;
    if run.board != "am2-s19j"
        || run.boot != boot
        || run.session != session
        || pid == 0
        || start == 0
    {
        return Err("foreign native SD supervisor request".into());
    }
    run.pid = pid;
    run.start_ticks = start;
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(stat) if process_start_ticks(&stat)? != start => {}
        Ok(_) => return Err("native SD child still exists".into()),
        Err(error) => return Err(format!("native SD child death unproven: {error}")),
    }
    Ok(run)
}

fn supervisor_lock(session: &str) -> Result<(), String> {
    let directory = Path::new("/data/dcent/.dcentrald-session-latch.lock");
    let metadata = std::fs::symlink_metadata(directory).map_err(|error| error.to_string())?;
    if !metadata.is_dir() {
        return Err("native SD consumer requires real supervisor lock".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != 0 || metadata.gid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err("native SD supervisor lock is not protected".into());
        }
    }
    let (token, _) = strict_read(&directory.join("admission-token"), ROOT)?;
    if token != format!("{session}\n").as_bytes() {
        return Err("native SD supervisor lock token differs".into());
    }
    Ok(())
}

fn check_binding(
    record: &Record,
    expected: &SoftwareCloseoutRun,
    profile: &str,
    custody: &str,
    phase: &str,
) -> Result<(), String> {
    if record.run != *expected
        || record.profile != profile
        || record.custody != custody
        || record.phase != phase
    {
        return Err("stale or foreign native SD child binding/phase".into());
    }
    Ok(())
}

/// Cheap classification only, never restart/rail authority. Invalid, foreign
/// or activated records fail before a caller spends time on ELF/media hashes;
/// ordinary hardware-owner exits therefore retain immediate emergency cutoff.
/// The complete consumer below independently repeats identity and media checks.
pub fn preflight(pid: u32, start: u64, boot: &str, session: &str) -> Result<(), String> {
    guard_state()?;
    supervisor_lock(session)?;
    let (owner_raw, owner_identity) = strict_read(Path::new(OWNER_PATH), ROOT)?;
    let (owner, _) = Record::decode(&owner_raw, OWNER_PREFIX, false)?;
    let (receipt_raw, _) = strict_read(Path::new(RECEIPT_PATH), ROOT)?;
    let (receipt, captured_identity) = Record::decode(&receipt_raw, RECEIPT_PREFIX, true)?;
    let mut expected_receipt = Record::decode(&owner_raw, OWNER_PREFIX, false)?.0;
    expected_receipt.phase = RETIRED.into();
    if owner.phase != INITIAL
        || receipt != expected_receipt
        || captured_identity.as_deref() != Some(owner_identity.as_str())
        || owner.run.pid != pid
        || owner.run.start_ticks != start
        || owner.run.boot != boot
        || owner.run.session != session
    {
        return Err("native SD child preflight does not match the exact initial-idle owner".into());
    }
    let current_boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|error| error.to_string())?;
    let read_identity = |path: &str| -> Result<String, String> {
        String::from_utf8(checked_closeout_read(Path::new(path), false, 0)?)
            .map(|value| value.trim().to_string())
            .map_err(|error| error.to_string())
    };
    if current_boot.trim() != boot
        || read_identity("/etc/dcentos/board_target")? != "am2-s19j"
        || read_identity("/etc/dcentos-version")? != owner.run.image
        || software_closeout_slot()? != owner.run.slot
    {
        return Err("native SD child preflight belongs to another boot/image/root".into());
    }
    let marker = checked_closeout_read(Path::new(SOFTWARE_CLOSEOUT_SESSION), true, 0)?;
    let (marker_boot, marker_image, marker_session) = closeout_marker_identity(&marker)?;
    if marker_boot != boot || marker_image != owner.run.image || marker_session != session {
        return Err("native SD child preflight has a foreign unresolved marker".into());
    }
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(stat) if process_start_ticks(&stat)? != start => Ok(()),
        _ => Err("native SD child death is not proven during preflight".into()),
    }
}

/// Supervisor holds its session lock and has observed an exact requested zero
/// exit. Caller independently re-verifies signed media/current same-boot custody.
/// This removes only this child's new records; no physical SafeOff is claimed.
pub fn consume(
    pid: u32,
    start: u64,
    boot: &str,
    session: &str,
    profile: &str,
    custody: &str,
) -> Result<(), String> {
    guard_state()?;
    let expected = expected_run(pid, start, boot, session)?;
    supervisor_lock(session)?;
    let (owner_raw, owner_identity) = strict_read(Path::new(OWNER_PATH), ROOT)?;
    let (owner, _) = Record::decode(&owner_raw, OWNER_PREFIX, false)?;
    check_binding(&owner, &expected, profile, custody, INITIAL)?;
    let (receipt_raw, _) = strict_read(Path::new(RECEIPT_PATH), ROOT)?;
    let (receipt, captured_identity) = Record::decode(&receipt_raw, RECEIPT_PREFIX, true)?;
    check_binding(&receipt, &expected, profile, custody, RETIRED)?;
    if captured_identity.as_deref() != Some(owner_identity.as_str()) {
        return Err("native SD owner inode custody changed".into());
    }
    guard_state()?;
    // The stop caller needs positive bound software evidence after this
    // supervisor removes its unresolved marker. Keying acknowledgments by the
    // exact old session prevents an interrupted stop from blocking a NEW token.
    stop_directory(true)?;
    let stopped = stop_path(pid, start, boot, session)?;
    new_record(
        &stopped,
        &receipt.encode(STOP_PREFIX, captured_identity.as_deref())?,
    )?;
    remove_file(RECEIPT_PATH).map_err(|error| error.to_string())?;
    remove_file(OWNER_PATH).map_err(|error| error.to_string())?;
    Ok(())
}

fn stop_path(pid: u32, start: u64, boot: &str, session: &str) -> Result<PathBuf, String> {
    let token = |value: &str, maximum: usize| {
        !value.is_empty()
            && value.len() <= maximum
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    };
    if pid == 0 || start == 0 || !token(boot, 64) || !token(session, 128) {
        return Err("invalid native SD stop acknowledgment identity".into());
    }
    // Every component is bounded and excludes separators. The shell stop
    // helper can cheaply test the exact path before invoking any validator;
    // an empty directory never delays ordinary hardware emergency handling.
    Ok(Path::new(STOP_DIRECTORY).join(format!("{boot}.{pid}.{start}.{session}")))
}

fn stop_directory(create: bool) -> Result<(), String> {
    let parent = Path::new("/run/dcentos");
    let metadata = std::fs::symlink_metadata(parent).map_err(|error| error.to_string())?;
    if !metadata.is_dir() {
        return Err("native SD stop parent is not a real directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != 0 || metadata.gid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err("unprotected native SD stop parent".into());
        }
    }
    let directory = Path::new(STOP_DIRECTORY);
    if create {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(directory) {
            Ok(()) => File::open(parent)
                .and_then(|file| file.sync_all())
                .map_err(|error| error.to_string())?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    protected_closeout_directory(directory, 0)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(directory).map_err(|error| error.to_string())?;
        if metadata.gid() != 0 || metadata.mode() & 0o7777 != 0o700 {
            return Err("private native SD stop directory required".into());
        }
    }
    Ok(())
}

fn stopped_state() -> Result<(), String> {
    guard_state()?;
    absent(Path::new(SOFTWARE_CLOSEOUT_SESSION))?;
    absent(Path::new(OWNER_PATH))?;
    absent(Path::new(RECEIPT_PATH))?;
    Ok(())
}

fn stopped_binding(
    pid: u32,
    start: u64,
    boot: &str,
    session: &str,
) -> Result<(Record, PathBuf), String> {
    stopped_state()?;
    supervisor_lock(session)?;
    stop_directory(false)?;
    let path = stop_path(pid, start, boot, session)?;
    let (raw, _) = strict_read(&path, ROOT)?;
    let (record, _) = Record::decode(&raw, STOP_PREFIX, true)?;
    if record.phase != RETIRED
        || record.run.pid != pid
        || record.run.start_ticks != start
        || record.run.boot != boot
        || record.run.session != session
    {
        return Err("foreign native SD stopped-child acknowledgment".into());
    }
    let current_boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|error| error.to_string())?;
    let read_identity = |path: &str| -> Result<String, String> {
        String::from_utf8(checked_closeout_read(Path::new(path), false, 0)?)
            .map(|value| value.trim().to_string())
            .map_err(|error| error.to_string())
    };
    if current_boot.trim() != boot
        || read_identity("/etc/dcentos/board_target")? != "am2-s19j"
        || read_identity("/etc/dcentos-version")? != record.run.image
        || software_closeout_slot()? != record.run.slot
    {
        return Err("stopped-child acknowledgment belongs to another boot/image/root".into());
    }
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(stat) if process_start_ticks(&stat)? != start => {}
        _ => return Err("stopped-child acknowledgment owner death is unproven".into()),
    }
    Ok((record, path))
}

/// Cheap typed classification before the caller's full signature/media checks.
/// The session lock is owned by the dedicated shell stop-consumer transaction.
pub fn preflight_stopped(pid: u32, start: u64, boot: &str, session: &str) -> Result<(), String> {
    stopped_binding(pid, start, boot, session).map(|_| ())
}

/// Consume exactly once only after the supervisor durably cleared this child.
/// No owner/unresolved/crash/mutation record is erased by this stop consumer.
pub fn consume_stopped(
    pid: u32,
    start: u64,
    boot: &str,
    session: &str,
    profile: &str,
    custody: &str,
) -> Result<(), String> {
    let (record, path) = stopped_binding(pid, start, boot, session)?;
    if record.profile != profile
        || record.custody != custody
        || record.run.executable_hash != running_executable_hash()?
    {
        return Err("stopped-child acknowledgment signed image/media binding differs".into());
    }
    stopped_state()?;
    supervisor_lock(session)?;
    remove_file(&path).map_err(|error| error.to_string())?;
    Ok(())
}

/// Parent calls this only while holding a freshly validated ordinary V1
/// receipt. There is no standalone public/CLI retirement capability. The
/// supervisor's existing V1 path additionally requires successful SafeOff.
pub(super) fn retire_after_validated_v1(
    expected: &SoftwareCloseoutRun,
    profile: &str,
    custody: &str,
) -> Result<(), String> {
    guard_state_with_ordinary_receipt(true)?;
    absent(Path::new(RECEIPT_PATH))?;
    supervisor_lock(&expected.session)?;
    let (raw, _) = strict_read(Path::new(OWNER_PATH), ROOT)?;
    let (record, _) = Record::decode(&raw, OWNER_PREFIX, false)?;
    check_binding(&record, expected, profile, custody, HANDOFF)?;
    remove_file(OWNER_PATH).map_err(|error| error.to_string())?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        root: PathBuf,
        protection: Protection,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "native-sd-child-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            let m = std::fs::metadata(&root).unwrap();
            Self {
                root,
                protection: Protection {
                    uid: m.uid(),
                    gid: m.gid(),
                },
            }
        }
        fn path(&self) -> PathBuf {
            self.root.join("record")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    fn run() -> SoftwareCloseoutRun {
        SoftwareCloseoutRun {
            boot: "boot-a".into(),
            pid: 42,
            start_ticks: 300,
            board: "am2-s19j".into(),
            image: "0.10.0".into(),
            executable_hash: "ab".repeat(32),
            slot: "179:2:/:squashfs:/dev/root".into(),
            session: "boot-a.17".into(),
        }
    }
    fn record() -> Record {
        Record {
            run: run(),
            profile: "cd".repeat(32),
            custody: "ef".repeat(32),
            phase: INITIAL.into(),
        }
    }

    #[test]
    fn new_receipt_and_ordinary_v1_are_not_interchangeable() {
        let r = record();
        let ordinary = r.run.encode().unwrap();
        assert!(Record::decode(ordinary.as_bytes(), RECEIPT_PREFIX, true).is_err());
        let raw = r.encode(OWNER_PREFIX, None).unwrap();
        assert_eq!(Record::decode(&raw, OWNER_PREFIX, false).unwrap().0, r);
        assert!(Record::decode(&raw, RECEIPT_PREFIX, true).is_err());
        let mut closed = record();
        closed.phase = RETIRED.into();
        let receipt = closed
            .encode(RECEIPT_PREFIX, Some(&"12".repeat(32)))
            .unwrap();
        assert!(SoftwareCloseoutRun::decode(&receipt).is_err());
        assert!(Record::decode(&receipt, OWNER_PREFIX, false).is_err());
        assert_eq!(
            Record::decode(&receipt, RECEIPT_PREFIX, true)
                .unwrap()
                .0
                .phase,
            RETIRED
        );
    }

    #[test]
    fn canonical_schema_and_exact_child_media_fields_are_required() {
        let base = record();
        let raw = base.encode(OWNER_PREFIX, None).unwrap();
        for altered in [
            raw[..raw.len() - 1].to_vec(),
            [raw.as_slice(), b"extra\n"].concat(),
            String::from_utf8(raw.clone())
                .unwrap()
                .replace("|42|", "|042|")
                .into_bytes(),
            String::from_utf8(raw.clone())
                .unwrap()
                .replace("initial-idle", "unknown")
                .into_bytes(),
        ] {
            assert!(Record::decode(&altered, OWNER_PREFIX, false).is_err());
        }
        for field in 0..9 {
            let mut r = record();
            match field {
                0 => r.run.boot.push('x'),
                1 => r.run.pid += 1,
                2 => r.run.start_ticks += 1,
                3 => r.run.image.push('x'),
                4 => r.run.executable_hash = "11".repeat(32),
                5 => r.run.session.push('x'),
                6 => r.run.slot.push('x'),
                7 => r.profile = "22".repeat(32),
                _ => r.custody = "33".repeat(32),
            }
            assert!(check_binding(&r, &base.run, &base.profile, &base.custody, INITIAL).is_err());
        }
        let mut handoff = record();
        handoff.phase = HANDOFF.into();
        assert!(check_binding(&handoff, &base.run, &base.profile, &base.custody, INITIAL).is_err());
        assert!(check_binding(&base, &base.run, &base.profile, &base.custody, HANDOFF).is_err());
        assert!(check_binding(&handoff, &base.run, &base.profile, &base.custody, HANDOFF).is_ok());
    }

    #[test]
    fn exclusive_claim_never_reclaims_stale_or_replaced_owner() {
        let f = Fixture::new();
        let raw = record().encode(OWNER_PREFIX, None).unwrap();
        let identity = new_record(&f.path(), &raw).unwrap();
        assert!(new_record(&f.path(), &raw).is_err());
        assert_eq!(
            strict_read(&f.path(), f.protection).unwrap(),
            (raw.clone(), identity.clone())
        );
        let replacement = f.root.join("replacement");
        new_record(&replacement, &raw).unwrap();
        std::fs::rename(&replacement, f.path()).unwrap();
        assert_ne!(strict_read(&f.path(), f.protection).unwrap().1, identity);
    }

    #[test]
    fn symlink_hardlink_modes_and_nonregular_records_refuse() {
        let f = Fixture::new();
        let raw = record().encode(OWNER_PREFIX, None).unwrap();
        let other = f.root.join("other");
        new_record(&other, &raw).unwrap();
        symlink(&other, f.path()).unwrap();
        assert!(strict_read(&f.path(), f.protection).is_err());
        std::fs::remove_file(f.path()).unwrap();
        std::fs::hard_link(&other, f.path()).unwrap();
        assert!(strict_read(&f.path(), f.protection).is_err());
        std::fs::remove_file(f.path()).unwrap();
        std::fs::rename(&other, f.path()).unwrap();
        std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(strict_read(&f.path(), f.protection).is_err());
        std::fs::remove_file(f.path()).unwrap();
        std::fs::create_dir(f.path()).unwrap();
        assert!(strict_read(&f.path(), f.protection).is_err());
    }

    #[test]
    fn handoff_and_cancel_are_bound_to_same_live_owner_and_inode() {
        let f = Fixture::new();
        let initial = record();
        let raw = initial.encode(OWNER_PREFIX, None).unwrap();
        let initial_identity = new_record(&f.path(), &raw).unwrap();
        validate_live_record_at(
            &initial,
            &initial_identity,
            INITIAL,
            &initial.custody,
            &run(),
            &f.path(),
            f.protection,
        )
        .unwrap();
        let (handoff, handoff_identity) =
            store_phase(initial, HANDOFF, &f.path(), f.protection).unwrap();
        assert!(
            new_record(&f.path(), &raw).is_err(),
            "a fresh image must not reclaim handoff"
        );
        assert!(validate_live_record_at(
            &handoff,
            &handoff_identity,
            INITIAL,
            &handoff.custody,
            &run(),
            &f.path(),
            f.protection
        )
        .is_err());
        let mut foreign = run();
        foreign.pid += 1;
        assert!(validate_live_record_at(
            &handoff,
            &handoff_identity,
            HANDOFF,
            &handoff.custody,
            &foreign,
            &f.path(),
            f.protection
        )
        .is_err());
        assert!(validate_live_record_at(
            &handoff,
            &handoff_identity,
            HANDOFF,
            &"00".repeat(32),
            &run(),
            &f.path(),
            f.protection
        )
        .is_err());
        validate_live_record_at(
            &handoff,
            &handoff_identity,
            HANDOFF,
            &handoff.custody,
            &run(),
            &f.path(),
            f.protection,
        )
        .unwrap();
        let (restored, restored_identity) =
            store_phase(handoff, INITIAL, &f.path(), f.protection).unwrap();
        validate_live_record_at(
            &restored,
            &restored_identity,
            INITIAL,
            &restored.custody,
            &run(),
            &f.path(),
            f.protection,
        )
        .unwrap();
        assert_ne!(initial_identity, restored_identity);
        let replacement = f.root.join("replacement");
        new_record(&replacement, &restored.encode(OWNER_PREFIX, None).unwrap()).unwrap();
        std::fs::rename(replacement, f.path()).unwrap();
        assert!(validate_live_record_at(
            &restored,
            &restored_identity,
            INITIAL,
            &restored.custody,
            &run(),
            &f.path(),
            f.protection
        )
        .is_err());
    }

    /// This exact production flag helper is also executed as a real ARM test
    /// ELF under isolated QEMU; no MTD, block device or hardware is opened.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_symbolic_flags_keep_regular_reads_and_refuse_symlink_open() {
        use std::os::unix::fs::OpenOptionsExt;
        let fixture = Fixture::new();
        let raw = record().encode(OWNER_PREFIX, None).unwrap();
        new_record(&fixture.path(), &raw).unwrap();
        assert_eq!(
            strict_read(&fixture.path(), fixture.protection).unwrap().0,
            raw
        );
        assert_eq!(
            checked_closeout_read(&fixture.path(), true, fixture.protection.uid).unwrap(),
            raw
        );
        let flags = closeout_open_flags();
        assert_eq!(flags & libc::O_NOFOLLOW, libc::O_NOFOLLOW);
        assert_eq!(flags & libc::O_NONBLOCK, libc::O_NONBLOCK);
        assert_eq!(flags & libc::O_CLOEXEC, libc::O_CLOEXEC);
        let link = fixture.root.join("link");
        symlink(fixture.path(), &link).unwrap();
        let error = OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(&link)
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
        assert!(strict_read(&link, fixture.protection).is_err());
        assert!(checked_closeout_read(&link, true, fixture.protection.uid).is_err());
        assert!(new_record(&link, b"must not replace target\n").is_err());
        assert_eq!(std::fs::read(fixture.path()).unwrap(), raw);
        let absent_target = fixture.root.join("must-stay-absent");
        let dangling = fixture.root.join("dangling");
        symlink(&absent_target, &dangling).unwrap();
        assert!(new_record(&dangling, b"must not follow link\n").is_err());
        assert!(!absent_target.exists());
    }

    #[test]
    fn stopped_acknowledgment_is_distinct_session_keyed_and_not_replayable() {
        let f = Fixture::new();
        let mut r = record();
        r.phase = RETIRED.into();
        let raw = r.encode(STOP_PREFIX, Some(&"12".repeat(32))).unwrap();
        assert!(Record::decode(&raw, RECEIPT_PREFIX, true).is_err());
        assert!(Record::decode(&raw, OWNER_PREFIX, false).is_err());
        assert!(SoftwareCloseoutRun::decode(&raw).is_err());
        assert_eq!(Record::decode(&raw, STOP_PREFIX, true).unwrap().0, r);
        new_record(&f.path(), &raw).unwrap();
        strict_read(&f.path(), f.protection).unwrap();
        remove_file(f.path()).unwrap();
        assert!(strict_read(&f.path(), f.protection).is_err());
        let first = stop_path(42, 300, "boot-a", "boot-a.17").unwrap();
        assert_ne!(first, stop_path(42, 301, "boot-a", "boot-a.17").unwrap());
        assert_ne!(first, stop_path(42, 300, "boot-b", "boot-a.17").unwrap());
        assert_ne!(first, stop_path(42, 300, "boot-a", "boot-a.18").unwrap());
        for token in ["../outside", "/absolute", "bad token", "bad|token", ""] {
            assert!(stop_path(42, 300, "boot-a", token).is_err());
        }
    }

    /// Actual production common APIs in private mount/PID/network namespaces.
    /// This tests record retirement, never signed-media or physical SafeOff.
    #[cfg(target_os = "linux")]
    #[test]
    fn validated_activated_v1_retires_handoff_for_a_new_supervisor_token() {
        const NAME: &str = "mutation_disposition::native_sd_idle::tests::validated_activated_v1_retires_handoff_for_a_new_supervisor_token";
        let profile = "12".repeat(32);
        let custody = "34".repeat(32);
        let phase = std::env::var("DCENT_NATIVE_IDLE_PROTOCOL_PHASE").unwrap_or_default();
        if matches!(phase.as_str(), "worker" | "driver") {
            // Refuse fixed /data access if someone accidentally exports the
            // fixture phase outside our private mount/PID namespace.
            assert_eq!(
                std::fs::read_link("/proc/1/exe").unwrap(),
                PathBuf::from("/fixture/test")
            );
            assert_eq!(
                std::env::current_exe().unwrap(),
                PathBuf::from("/fixture/test")
            );
            let parent_mount: u64 = std::env::var("DCENT_NATIVE_IDLE_PARENT_MOUNT")
                .unwrap()
                .parse()
                .unwrap();
            assert_ne!(
                std::fs::metadata("/proc/self/ns/mnt").unwrap().ino(),
                parent_mount
            );
            for node in ["/dev/mem", "/dev/uio0", "/dev/i2c-0"] {
                assert!(!Path::new(node).exists());
            }
        }
        if phase == "worker" {
            let ordinary = capture_software_closeout_run("am2-s19j").unwrap();
            let owner = capture(&profile, &custody).unwrap();
            let _handoff = mark_activation_handoff(owner, &custody).unwrap();
            assert!(capture(&profile, &custody).is_err());
            persist_orderly_software_closeout(ordinary, &[]).unwrap();
            return;
        }
        if phase == "driver" {
            assert_eq!(std::process::id(), 1, "private PID namespace required");
            assert!(!Path::new("/dev/mem").exists());
            assert!(!Path::new("/dev/uio0").exists());
            assert!(!Path::new("/dev/i2c-0").exists());
            let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
            let boot = boot.trim();
            let write_private = |path: &str, text: &str| {
                let _ = std::fs::remove_file(path);
                new_record(Path::new(path), text.as_bytes()).unwrap();
            };
            let marker = |token: &str| {
                format!("schema=1\nstate=unresolved\nboot_id={boot}\nimage_version=0.10.0\nsession_token={token}\n")
            };
            write_private(SOFTWARE_CLOSEOUT_SESSION, &marker("old-session"));
            std::fs::create_dir("/data/dcent/.dcentrald-session-latch.lock").unwrap();
            std::fs::set_permissions(
                "/data/dcent/.dcentrald-session-latch.lock",
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
            let token_path = "/data/dcent/.dcentrald-session-latch.lock/admission-token";
            write_private(token_path, "old-session\n");
            let status = std::process::Command::new("/proc/self/exe")
                .args(["--exact", NAME, "--test-threads=1", "--nocapture"])
                .env("DCENT_NATIVE_IDLE_PROTOCOL_PHASE", "worker")
                .status()
                .unwrap();
            assert!(status.success());
            let owner = std::fs::read(OWNER_PATH).unwrap();
            let (record, _) = Record::decode(&owner, OWNER_PREFIX, false).unwrap();
            let run = record.run;
            let ordinary = std::fs::read(SOFTWARE_CLOSEOUT_PATH).unwrap();
            assert!(
                preflight(run.pid, run.start_ticks, boot, "old-session").is_err(),
                "activated V1 cannot masquerade as never-started"
            );
            let wrong_custody = "56".repeat(32);
            for case in [
                "bad-v1",
                "foreign-token",
                "wrong-custody",
                "journal",
                "foreign-crash",
            ] {
                if case == "bad-v1" {
                    write_private(SOFTWARE_CLOSEOUT_PATH, "foreign-v1\n");
                }
                if case == "journal" {
                    write_private(SOFTWARE_CLOSEOUT_JOURNAL, "other-process-hardware-owner\n");
                }
                if case == "foreign-crash" {
                    write_private(CRASH_PATH, "previous-boot-hardware-uncertainty\n");
                }
                let result = consume_orderly_software_closeout_for_native_sd(
                    run.pid,
                    run.start_ticks,
                    boot,
                    if case == "foreign-token" {
                        "other-session"
                    } else {
                        "old-session"
                    },
                    &profile,
                    if case == "wrong-custody" {
                        &wrong_custody
                    } else {
                        &custody
                    },
                );
                assert!(result.is_err(), "{case}");
                assert_eq!(std::fs::read(OWNER_PATH).unwrap(), owner, "{case}");
                if case == "journal" {
                    assert_eq!(
                        std::fs::read_to_string(SOFTWARE_CLOSEOUT_JOURNAL).unwrap(),
                        "other-process-hardware-owner\n"
                    );
                    std::fs::remove_file(SOFTWARE_CLOSEOUT_JOURNAL).unwrap();
                }
                if case == "foreign-crash" {
                    assert_eq!(
                        std::fs::read_to_string(CRASH_PATH).unwrap(),
                        "previous-boot-hardware-uncertainty\n"
                    );
                    std::fs::remove_file(CRASH_PATH).unwrap();
                }
                if case == "bad-v1" {
                    write_private(
                        SOFTWARE_CLOSEOUT_PATH,
                        std::str::from_utf8(&ordinary).unwrap(),
                    );
                }
            }
            consume_orderly_software_closeout_for_native_sd(
                run.pid,
                run.start_ticks,
                boot,
                "old-session",
                &profile,
                &custody,
            )
            .unwrap();
            assert!(!Path::new(OWNER_PATH).exists());
            assert!(!Path::new(SOFTWARE_CLOSEOUT_PATH).exists());
            assert!(
                Path::new(SOFTWARE_CLOSEOUT_SESSION).exists(),
                "consumer cannot clear unresolved marker"
            );
            write_private(SOFTWARE_CLOSEOUT_SESSION, &marker("new-session"));
            write_private(token_path, "new-session\n");
            let fresh = capture(&profile, &custody).unwrap();
            assert_eq!(fresh.record.run.session, "new-session");
            assert_ne!(fresh.record.run.pid, run.pid);
            assert_eq!(fresh.record.phase, INITIAL);
            return;
        }
        let fixture = Fixture::new();
        for relative in ["data/dcent", "etc/dcentos"] {
            let path = fixture.root.join(relative);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        for (name, value) in [
            ("etc/dcentos/board_target", "am2-s19j\n"),
            ("etc/dcentos-version", "0.10.0\n"),
        ] {
            let path = fixture.root.join(name);
            std::fs::write(&path, value).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let output = File::create(fixture.root.join("output")).unwrap();
        let errors = output.try_clone().unwrap();
        // Strip only a disposable copy. Large host debug sections are not
        // runtime code and would otherwise dominate repeated real ELF hashes.
        let executable = fixture.root.join("protocol-test");
        std::fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
        let stripped = std::process::Command::new("timeout")
            .args(["30", "strip", "--strip-debug"])
            .arg(&executable)
            .output()
            .unwrap();
        assert!(
            stripped.status.success(),
            "{}",
            String::from_utf8_lossy(&stripped.stderr)
        );
        let mut child = std::process::Command::new("bwrap")
            .args([
                "--unshare-all",
                "--uid",
                "0",
                "--gid",
                "0",
                "--as-pid-1",
                "--die-with-parent",
                "--new-session",
                "--ro-bind",
                "/usr",
                "/usr",
                "--ro-bind",
                "/lib",
                "/lib",
                "--ro-bind",
                "/lib64",
                "/lib64",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--dir",
                "/fixture",
                "--ro-bind",
            ])
            .arg(executable)
            .arg("/fixture/test")
            .arg("--bind")
            .arg(fixture.root.join("data"))
            .arg("/data")
            .arg("--ro-bind")
            .arg(fixture.root.join("etc"))
            .arg("/etc")
            .args([
                "/fixture/test",
                "--exact",
                NAME,
                "--test-threads=1",
                "--nocapture",
            ])
            .env("DCENT_NATIVE_IDLE_PROTOCOL_PHASE", "driver")
            .env(
                "DCENT_NATIVE_IDLE_PARENT_MOUNT",
                std::fs::metadata("/proc/self/ns/mnt")
                    .unwrap()
                    .ino()
                    .to_string(),
            )
            .stdout(output)
            .stderr(errors)
            .spawn()
            .unwrap();
        // Repeated production ELF digests dominate on hosts without SHA
        // extensions. Keep a finite cleanup bound with room for CI load.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(240);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "private actual protocol failed: {}",
                    std::fs::read_to_string(fixture.root.join("output")).unwrap()
                );
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("private protocol exceeded bounded deadline");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[test]
    fn foreign_state_is_never_treated_as_absent() {
        let f = Fixture::new();
        assert!(absent(&f.path()).is_ok());
        symlink(f.root.join("missing"), f.path()).unwrap();
        assert!(absent(&f.path()).is_err());
        std::fs::remove_file(f.path()).unwrap();
        new_record(&f.path(), b"foreign-boot-hardware-owner\n").unwrap();
        assert!(absent(&f.path()).is_err());
        assert!(Record::decode(
            &strict_read(&f.path(), f.protection).unwrap().0,
            OWNER_PREFIX,
            false
        )
        .is_err());
    }
}
