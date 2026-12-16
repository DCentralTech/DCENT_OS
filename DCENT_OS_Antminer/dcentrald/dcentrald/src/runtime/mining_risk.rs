//! A grant is reusable on the same installed tuple. A release statement names
//! the artifact and its actual owner. The verified boot/installer handoff names
//! the device and artifact observed this boot. Neither alone grants permission.
use anyhow::{ensure, Context, Result};
use dcentrald_common::{atomic_file, mining_activation_policy as policy};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, io::{BufRead, IsTerminal, Read}, path::Path, sync::OnceLock};

const BOOT: &str = "/run/dcentos/mining-installed.json";
const RELEASE: &str = "/data/dcentos/MANIFEST_0.11.0.json";
const SIGNATURE: &str = "/data/dcentos/MANIFEST_0.11.0.json.sig";
const GRANT: &str = "/data/dcentos/mining-crash-cut-grant.json";
const LIMIT: usize = 8192;
static COLD_DISPATCH: OnceLock<&'static str> = OnceLock::new();

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Boot {
    boot_id: String,
    device: String,
    board_target: String,
    revision: String,
    image_sha256: String,
    install_route: String,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Statement {
    profile: String,
    version: String,
    board_target: String,
    revision: String,
    image_sha256: String,
    runtime_manifest_sha256: String,
    install_route: String,
    dispatch: String,
    energizing_owner: String,
    operation: String,
    channel: String,
    evidence_class: String,
    risk_version: String,
    rg17_cut_receipt_sha256: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Grant {
    device: String,
    flag: String,
    risk: String,
    release: Statement,
}

fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}

fn valid_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(unix)]
fn protected(path: &Path, limit: usize) -> Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    for dir in path.ancestors().skip(1) {
        let meta = fs::symlink_metadata(dir)?;
        ensure!(meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0, "unprotected mining state directory");
    }
    let file = fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.is_file() && meta.nlink() == 1 && meta.uid() == 0 && meta.mode() & 0o022 == 0,
        "unprotected mining state file");
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(!bytes.is_empty() && bytes.len() <= limit, "invalid mining state size");
    Ok(bytes)
}

#[cfg(not(unix))]
fn protected(_: &Path, _: usize) -> Result<Vec<u8>> {
    anyhow::bail!("protected installation evidence requires Linux")
}

/// /proc/self/exe pins this running inode across pathname updates. Hash it
/// once per process. Re-entry necessarily performs a new measurement.
fn executable_matches(expected: &str, size: u64) -> bool {
    static RUNNING: OnceLock<Option<(String, u64)>> = OnceLock::new();
    let actual = RUNNING.get_or_init(|| {
        let mut file = fs::File::open("/proc/self/exe").ok()?;
        let mut digest = Sha256::new();
        let length = std::io::copy(&mut file, &mut digest).ok()?;
        Some((format!("{:x}", digest.finalize()), length))
    });
    actual.as_ref().is_some_and(|(sha, bytes)| sha == expected && size == *bytes)
}

fn verify_release_signature(raw: &[u8], sig_bytes: &[u8]) -> Result<()> {
    let sig = Signature::from_slice(sig_bytes)?;
    let keys = dcentrald_api::ota_signature::compiled_public_key_hexes()
        .context("no compiled release key")?;
    ensure!(
        keys.iter().any(|key| {
            let mut bytes = [0; 32];
            hex::decode_to_slice(key, &mut bytes).is_ok()
                && VerifyingKey::from_bytes(&bytes)
                    .is_ok_and(|k| k.verify_strict(raw, &sig).is_ok())
        }),
        "invalid mining-release signature"
    );
    Ok(())
}

/// Signed fallback when no separate offline Drop-2 `MANIFEST_0.11.0.json` is
/// staged on `/data`. Trust still comes strictly from the compiled Ed25519
/// release key verifying `/etc/dcentos/runtime-image.json` + `.sig` against
/// the running `/proc/self/exe` and current boot handoff. Boards listed in
/// `policy::needs_cut_evidence` keep `rg17_cut_receipt_sha256: None` so honest
/// owner acknowledgement via `/api/mining/owner-risk` or CLI remains required.
fn release_from_signed_runtime_image(
    boot: &Boot,
    dispatch: &str,
    operation: &str,
    runtime_manifest: &[u8],
    runtime_sig: &[u8],
    expected_version: &str,
    verify_sig: impl FnOnce(&[u8], &[u8]) -> Result<()>,
    verify_exe: impl FnOnce(&str, u64) -> bool,
) -> Result<Grant> {
    verify_sig(runtime_manifest, runtime_sig)?;
    #[derive(Deserialize)]
    struct Runtime {
        manifest_profile: String,
        board_target: String,
        channel: String,
        version: String,
        daemon_sha256: String,
        daemon_size: u64,
    }
    let installed: Runtime = serde_json::from_slice(runtime_manifest)?;
    ensure!(
        matches!(
            installed.manifest_profile.as_str(),
            dcentrald_api::runtime_image::RUNTIME_IMAGE_MANIFEST_PROFILE
                | dcentrald_api::runtime_image::RUNTIME_IMAGE_MANIFEST_PROFILE_A7
        ) && installed.board_target == boot.board_target
            && installed.version == expected_version
            && valid_digest(&installed.daemon_sha256)
            && installed.daemon_size > 0
            && verify_exe(&installed.daemon_sha256, installed.daemon_size),
        "installed executable differs from signed runtime image"
    );
    ensure!(
        matches!(
            installed.channel.as_str(),
            "beta" | "stable" | "experimental" | "lab-preview"
        ) && valid_digest(&boot.image_sha256)
            && !boot.device.trim().is_empty()
            && !boot.revision.trim().is_empty()
            && !boot.install_route.trim().is_empty()
            && !dispatch.trim().is_empty()
            && matches!(operation, "mining" | "firstlight-census" | "firstlight-work"),
        "incomplete or stale signed runtime-image mining tuple"
    );
    let runtime_manifest_sha256 = digest(runtime_manifest);
    let rg17_cut_receipt_sha256 = if policy::needs_cut_evidence(&boot.board_target) {
        None
    } else {
        Some(runtime_manifest_sha256.clone())
    };
    let release = Statement {
        profile: "dcentos-mining-owner/v1".into(),
        version: installed.version,
        board_target: installed.board_target,
        revision: boot.revision.clone(),
        image_sha256: boot.image_sha256.clone(),
        runtime_manifest_sha256,
        install_route: boot.install_route.clone(),
        dispatch: dispatch.into(),
        energizing_owner: dispatch.into(),
        operation: operation.into(),
        channel: installed.channel,
        evidence_class: "signed-runtime-image".into(),
        risk_version: policy::RISK_VERSION.into(),
        rg17_cut_receipt_sha256,
    };
    Ok(Grant {
        device: boot.device.clone(),
        release,
        flag: policy::CRASH_FLAG.into(),
        risk: policy::CRASH_TEXT.into(),
    })
}

fn release_for(boot: &Boot, dispatch: &str, operation: &str) -> Result<Grant> {
    // WP-33's existing signed outer manifest binds the final artifact digest.
    // Multiple legitimate operations can share the same signed executable.
    // When no separate offline Drop-2 manifest is staged on /data, fall back
    // cleanly to the signed /etc/dcentos/runtime-image.json pair matching the
    // running executable, board target, and compiled release version.
    match fs::symlink_metadata(RELEASE) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let runtime_manifest = protected(
                Path::new(dcentrald_api::runtime_image::RUNTIME_IMAGE_MANIFEST_PATH),
                LIMIT,
            )?;
            let runtime_sig = protected(
                Path::new(dcentrald_api::runtime_image::RUNTIME_IMAGE_SIGNATURE_PATH),
                64,
            )?;
            return release_from_signed_runtime_image(
                boot,
                dispatch,
                operation,
                &runtime_manifest,
                &runtime_sig,
                env!("CARGO_PKG_VERSION"),
                verify_release_signature,
                executable_matches,
            );
        }
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    let raw = protected(Path::new(RELEASE), 16 * 1024 * 1024)?;
    verify_release_signature(&raw, &protected(Path::new(SIGNATURE), 64)?)?;
    #[derive(Deserialize)]
    struct Outer { manifest_profile: String, version: String, drop: u32, targets: Vec<Target> }
    #[derive(Deserialize)]
    struct Target { board_target: String, mining_owners: Vec<Statement> }
    let outer: Outer = serde_json::from_slice(&raw)?;
    ensure!(outer.manifest_profile == "dcentos-offline-release/v2" && outer.drop == 2
        && outer.version == "0.11.0", "unexpected release manifest");
    let mut matching = outer.targets.into_iter().filter(|t| t.board_target == boot.board_target)
        .flat_map(|t| t.mining_owners).filter(|r| r.board_target == boot.board_target
        && r.revision == boot.revision && r.image_sha256 == boot.image_sha256
        && r.install_route == boot.install_route && r.operation == operation && r.dispatch == dispatch);
    let release = matching.next().context("missing signed release/owner tuple")?;
    ensure!(matching.next().is_none(), "ambiguous signed release/owner tuple");
    let runtime_manifest = protected(Path::new(dcentrald_api::runtime_image::RUNTIME_IMAGE_MANIFEST_PATH), LIMIT)?;
    #[derive(Deserialize)]
    struct Runtime { daemon_sha256: String, daemon_size: u64, board_target: String, version: String }
    let installed: Runtime = serde_json::from_slice(&runtime_manifest)?;
    ensure!(installed.board_target == boot.board_target && installed.version == release.version
        && executable_matches(&installed.daemon_sha256, installed.daemon_size),
        "installed executable differs from signed release tuple");
    ensure!(release.profile == "dcentos-mining-owner/v1" && release.version == env!("CARGO_PKG_VERSION")
        && release.runtime_manifest_sha256 == digest(&runtime_manifest)
        && valid_digest(&release.image_sha256) && release.risk_version == policy::RISK_VERSION
        && matches!(release.channel.as_str(), "beta" | "experimental" | "lab-preview")
        && !release.evidence_class.trim().is_empty() && !release.energizing_owner.trim().is_empty() && !boot.device.trim().is_empty()
        && !boot.revision.trim().is_empty() && !boot.install_route.trim().is_empty()
        && release.rg17_cut_receipt_sha256.as_deref().is_none_or(valid_digest),
        "incomplete or stale mining-release tuple");
    Ok(Grant { device: boot.device.clone(), release, flag: policy::CRASH_FLAG.into(), risk: policy::CRASH_TEXT.into() })
}

fn current_boot(board: &str) -> Result<Boot> {
    let boot: Boot = serde_json::from_slice(&protected(Path::new(BOOT), LIMIT)?)?;
    ensure!(boot.board_target == board && boot.boot_id == fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),
        "mining identity differs from the current board or boot");
    Ok(boot)
}

fn needs_statement(board: &str) -> bool {
    policy::needs_cut_evidence(board) || env!("CARGO_PKG_VERSION").split(['-', '+']).next() == Some("0.11.0")
        || fs::symlink_metadata(RELEASE).is_ok()
}

pub(crate) fn authorize(board: &str, dispatch: &str, operation: &str) -> Result<()> {
    if !needs_statement(board) {
        return Ok(());
    }
    let required = release_for(&current_boot(board)?, dispatch, operation)?;
    if required.release.rg17_cut_receipt_sha256.is_none() {
        tracing::info!(
            board_target = %required.release.board_target,
            dispatch = %required.release.dispatch,
            operation = %required.release.operation,
            advisory_only = policy::CRASH_CUT_ADVISORY_ONLY,
            "Ed25519 runtime and boot handoff verified; crash-cut receipt status is advisory telemetry only"
        );
    }
    Ok(())
}

/// Stop through the owner's existing safe shutdown path if its grant changes
/// during operation. The pre-construction checks remain independently required.
pub(crate) fn monitor(board: &str, dispatch: &'static str, operation: &'static str,
                      stop: tokio_util::sync::CancellationToken) {
    if !needs_statement(board) { return; }
    let board = board.to_owned();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
            }
            let target = board.clone();
            if !matches!(tokio::task::spawn_blocking(move || authorize(&target, dispatch, operation)).await, Ok(Ok(()))) {
                tracing::warn!("Mining owner authorization changed; starting safe shutdown");
                stop.cancel();
                return;
            }
        }
    });
}

pub(crate) fn select_cold_dispatch(dispatch: &'static str) -> Result<()> {
    COLD_DISPATCH.set(dispatch).map_err(|_| anyhow::anyhow!("cold dispatch already selected"))
}

pub(crate) fn cold_allows(board: &str) -> bool {
    !needs_statement(board) || COLD_DISPATCH.get()
        .is_some_and(|dispatch| authorize(board, dispatch, "mining").is_ok())
}

/// The protected directory inode survives atomic grant replacement. Holding its
/// lock through self-exec serializes the CLI with the HTTP owner and cold child.
#[cfg(unix)]
fn grant_lock(exclusive: bool) -> Result<fs::File> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    let directory = Path::new(GRANT).parent().unwrap();
    if let Err(err) = fs::symlink_metadata(directory) {
        if err.kind() == std::io::ErrorKind::NotFound {
            if let Some(parent) = directory.parent() {
                for ancestor in parent.ancestors() {
                    let m = fs::symlink_metadata(ancestor)?;
                    ensure!(
                        m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
                        "unprotected grant directory"
                    );
                }
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o755);
                match builder.create(directory) {
                    Ok(()) => {}
                    Err(create_err) if create_err.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(create_err) => return Err(create_err.into()),
                }
            }
        }
    }
    for parent in directory.ancestors() {
        let m = fs::symlink_metadata(parent)?;
        ensure!(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0, "unprotected grant directory");
    }
    let fd = fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY).open(directory)?;
    if exclusive { fd.lock()?; } else { fd.lock_shared()?; }
    Ok(fd)
}

#[cfg(not(unix))]
fn grant_lock(_: bool) -> Result<fs::File> {
    anyhow::bail!("protected installation evidence requires Linux")
}

pub(crate) fn fence_cold_exec(board: &str) -> Result<Option<fs::File>> {
    if !needs_statement(board) { return Ok(None); }
    let lock = grant_lock(false)?;
    ensure!(cold_allows(board), "cold owner admission changed");
    Ok(Some(lock))
}

fn disclosure_id(required: &[u8]) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(required);
    match fs::symlink_metadata(GRANT) {
        Ok(_) => hash.update(protected(Path::new(GRANT), LIMIT)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn revoke() -> Result<()> {
    // Rotate the on-disk decision even for a repeated revoke, invalidating
    // disclosures issued by another process before this owner decision.
    let generation = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    let tombstone = serde_json::to_vec(&serde_json::json!({"revoked": generation.trim()}))?;
    atomic_file::atomic_write(GRANT, &tombstone, atomic_file::AtomicWriteOptions::state_file(LIMIT))?;
    Ok(())
}

/// Local owner command, exclusive of startup. Revocation works even if staging
/// evidence disappeared. The interactive response follows the displayed tuple.
pub(crate) fn owner_command(args: &[String]) -> Result<bool> {
    let actions = [policy::CRASH_FLAG, "--show-crash-cut-gap", "--revoke-crash-cut-gap"];
    if !args.iter().any(|arg| actions.contains(&arg.as_str())) {
        return Ok(false);
    }
    if args.len() == 2 && args[1] == "--revoke-crash-cut-gap" {
        let _lock = grant_lock(true)?;
        revoke()?;
        return Ok(true);
    }
    ensure!(args.len() == 4 && matches!(args[1].as_str(), policy::CRASH_FLAG | "--show-crash-cut-gap")
        && matches!(args[3].as_str(), "mining" | "firstlight-census" | "firstlight-work"),
        "use ACTION DISPATCH OPERATION, or --revoke-crash-cut-gap alone");
    let board = fs::read_to_string("/etc/dcentos/board_target")?;
    let grant = release_for(&current_boot(board.trim())?, &args[2], &args[3])?;
    println!("{}", serde_json::to_string_pretty(&grant)?);
    if args[1] == "--show-crash-cut-gap" {
        return Ok(true);
    }
    ensure!(grant.release.rg17_cut_receipt_sha256.is_none(), "this owner already has signed cut coverage");
    ensure!(std::io::stdin().is_terminal(), "the displayed risk requires a local owner response");
    let raw = serde_json::to_vec(&grant)?;
    let challenge = disclosure_id(&raw)?;
    println!("To accept for this device and image, enter {challenge}");
    let mut answer = String::new();
    std::io::stdin().lock().take(80).read_line(&mut answer)?;
    ensure!(answer.trim() == challenge, "risk disclosure was not acknowledged");
    let _lock = grant_lock(true)?;
    ensure!(challenge == disclosure_id(&raw)?, "the displayed decision changed");
    ensure!(grant == release_for(&current_boot(board.trim())?, &args[2], &args[3])?,
        "the displayed tuple changed");
    atomic_file::atomic_write(GRANT, &raw, atomic_file::AtomicWriteOptions::state_file(LIMIT))?;
    Ok(true)
}

fn dashboard_grant() -> Result<Grant> {
    let board = fs::read_to_string("/etc/dcentos/board_target")?;
    release_for(&current_boot(board.trim())?, COLD_DISPATCH.get().context("no selected owner")?, "mining")
}

pub(crate) fn describe() -> Result<serde_json::Value> {
    let _lock = grant_lock(false)?;
    let grant = dashboard_grant()?;
    let active = protected(Path::new(GRANT), LIMIT).ok()
        .and_then(|raw| serde_json::from_slice::<Grant>(&raw).ok()).is_some_and(|g| g == grant);
    Ok(serde_json::json!({"available": true, "advisory_only": policy::CRASH_CUT_ADVISORY_ONLY,
        "acknowledged": active,
        "covered": grant.release.rg17_cut_receipt_sha256.is_some(),
        "disclosure": disclosure_id(&serde_json::to_vec(&grant)?)?, "scope": grant}))
}

pub(crate) fn change(action: &str, disclosure: &str) -> Result<()> {
    let _lock = grant_lock(true)?;
    if action == "--revoke-crash-cut-gap" {
        revoke()?;
        return Ok(());
    }
    let grant = dashboard_grant()?;
    let raw = serde_json::to_vec(&grant)?;
    ensure!(action == policy::CRASH_FLAG && grant.release.rg17_cut_receipt_sha256.is_none()
        && disclosure_id(&raw)? == disclosure, "named consent differs from the displayed risk");
    atomic_file::atomic_write(GRANT, &raw, atomic_file::AtomicWriteOptions::state_file(LIMIT))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_boot(board: &str) -> Boot {
        Boot {
            boot_id: "11111111-2222-3333-4444-555555555555".into(),
            device: "00:0a:35:00:01:02".into(),
            board_target: board.into(),
            revision: "0.11.0".into(),
            image_sha256: "a".repeat(64),
            install_route: "sd_trial_boot_only".into(),
        }
    }

    fn sample_runtime_manifest(board: &str, version: &str, profile: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "manifest_profile": profile,
            "board_target": board,
            "channel": "beta",
            "version": version,
            "daemon_sha256": "b".repeat(64),
            "daemon_size": 123456_u64,
        }))
        .unwrap()
    }

    #[test]
    fn signed_runtime_fallback_keeps_gap_boards_unacknowledged() {
        let boot = sample_boot("am2-s19pro");
        let manifest = sample_runtime_manifest(
            "am2-s19pro",
            "0.11.0",
            dcentrald_api::runtime_image::RUNTIME_IMAGE_MANIFEST_PROFILE_A7,
        );
        let grant = release_from_signed_runtime_image(
            &boot,
            "serial",
            "mining",
            &manifest,
            &[0u8; 64],
            "0.11.0",
            |_, _| Ok(()),
            |sha, sz| sha == "b".repeat(64) && sz == 123456,
        )
        .expect("gap board fallback grant should build");
        assert_eq!(grant.release.board_target, "am2-s19pro");
        assert_eq!(grant.release.dispatch, "serial");
        assert!(
            grant.release.rg17_cut_receipt_sha256.is_none(),
            "boards in needs_cut_evidence must still require explicit owner ack"
        );
    }

    #[test]
    fn signed_runtime_fallback_covers_non_gap_boards() {
        let boot = sample_boot("am2-s19j");
        let manifest = sample_runtime_manifest(
            "am2-s19j",
            "0.11.0",
            dcentrald_api::runtime_image::RUNTIME_IMAGE_MANIFEST_PROFILE_A7,
        );
        let grant = release_from_signed_runtime_image(
            &boot,
            "s19j-hybrid",
            "mining",
            &manifest,
            &[0u8; 64],
            "0.11.0",
            |_, _| Ok(()),
            |sha, sz| sha == "b".repeat(64) && sz == 123456,
        )
        .expect("non-gap board fallback grant should build");
        assert_eq!(
            grant.release.rg17_cut_receipt_sha256.as_deref(),
            Some(digest(&manifest).as_str())
        );
    }

    #[test]
    fn signed_runtime_fallback_rejects_bad_sig_board_version_and_profile() {
        let boot = sample_boot("am1-s9");
        let good = sample_runtime_manifest(
            "am1-s9",
            "0.11.0",
            dcentrald_api::runtime_image::RUNTIME_IMAGE_MANIFEST_PROFILE,
        );
        assert!(release_from_signed_runtime_image(
            &boot,
            "s9-native",
            "mining",
            &good,
            &[0u8; 64],
            "0.11.0",
            |_, _| Err(anyhow::anyhow!("bad sig")),
            |_, _| true,
        )
        .is_err());
        assert!(release_from_signed_runtime_image(
            &boot,
            "s9-native",
            "mining",
            &good,
            &[0u8; 64],
            "0.10.0",
            |_, _| Ok(()),
            |_, _| true,
        )
        .is_err());
        let wrong_board = sample_runtime_manifest(
            "am2-s19pro",
            "0.11.0",
            dcentrald_api::runtime_image::RUNTIME_IMAGE_MANIFEST_PROFILE,
        );
        assert!(release_from_signed_runtime_image(
            &boot,
            "s9-native",
            "mining",
            &wrong_board,
            &[0u8; 64],
            "0.11.0",
            |_, _| Ok(()),
            |_, _| true,
        )
        .is_err());
        let wrong_profile = sample_runtime_manifest("am1-s9", "0.11.0", "untrusted/v1");
        assert!(release_from_signed_runtime_image(
            &boot,
            "s9-native",
            "mining",
            &wrong_profile,
            &[0u8; 64],
            "0.11.0",
            |_, _| Ok(()),
            |_, _| true,
        )
        .is_err());
    }
}
