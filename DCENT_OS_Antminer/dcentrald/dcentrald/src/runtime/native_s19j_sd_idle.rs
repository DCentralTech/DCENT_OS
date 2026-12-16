//! Signed native-SD initial idle: exact-child software custody, never rail proof.
//!
//! This observes the existing Python storage owner's actual mounts. It neither
//! mounts/repairs media nor opens any mining/fan/power transport. Only this
//! initial hardware-free process can publish the separate closeout protocol.

use std::collections::BTreeSet;
use std::fs::{File, Metadata, OpenOptions};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use dcentrald_api::runtime_image::{verify_installed_runtime_image, VerifiedRuntimeImage};
use dcentrald_common::mutation_disposition::native_sd_idle::{
    self, NativeSdIdleHandoff, NativeSdIdleRun,
};
use dcentrald_common::runtime_hardware_recipe::HardwareRecipeProfile;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::config::{Am2BootOrigin, DcentraldConfig};

const PROFILE: &str = "/etc/dcentos/native-zynq-sd.json";
const READY: &str = "/run/dcentos/native-zynq-sd-ready";
const OBSERVER_BUDGET: Duration = Duration::from_secs(10);
// Exact media constants come from native_zynq_sd.current_release.profile and
// the existing native-zynq-sd-storage.py owner, not electrical hardware facts.
const DATA_UUID: &str = "5c545027-08ad-5926-b99f-5a74571ef98d";

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Profile {
    schema: String,
    board_target: String,
    board_family: String,
    platform: String,
    root_source: String,
    root_fstype: String,
    data_device: String,
    data_uuid: String,
    data_bytes: u64,
    data_label: String,
    data_start_sector: u64,
}

impl Profile {
    fn exact(&self) -> bool {
        self.schema == "dcentos.native_zynq_sd_storage.v1"
            && self.board_target == "am2-s19j"
            && self.board_family == "am2"
            && self.platform == "zynq-bm3-am2"
            && self.root_source == "/dev/mmcblk0p2"
            && self.root_fstype == "squashfs"
            && self.data_device == "/dev/mmcblk0p3"
            && self.data_uuid == DATA_UUID
            && self.data_bytes == 64 * 1024 * 1024
            && self.data_label == "DCENT_SD_DATA"
            && self.data_start_sector == 296960
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Mount {
    id: String,
    parent: String,
    device: String,
    root: String,
    path: String,
    options: BTreeSet<String>,
    filesystem: String,
    source: String,
    super_options: BTreeSet<String>,
}

fn mounts(source: &str) -> Result<Vec<Mount>> {
    let mut rows = Vec::new();
    for line in source.lines() {
        let (left, right) = line
            .split_once(" - ")
            .context("malformed kernel mountinfo")?;
        let fields: Vec<_> = left.split_whitespace().collect();
        let tail: Vec<_> = right.split_whitespace().collect();
        anyhow::ensure!(
            fields.len() >= 6 && tail.len() == 3,
            "ambiguous kernel mountinfo fields"
        );
        for index in [0, 1] {
            anyhow::ensure!(
                !fields[index].is_empty() && fields[index].bytes().all(|b| b.is_ascii_digit()),
                "invalid mount identity"
            );
        }
        device(fields[2])?;
        rows.push(Mount {
            id: fields[0].into(),
            parent: fields[1].into(),
            device: fields[2].into(),
            root: fields[3].into(),
            path: fields[4].into(),
            options: fields[5].split(',').map(String::from).collect(),
            filesystem: tail[0].into(),
            source: tail[1].into(),
            super_options: tail[2].split(',').map(String::from).collect(),
        });
    }
    Ok(rows)
}

fn one_mount<'a>(rows: &'a [Mount], path: &str) -> Result<&'a Mount> {
    let selected: Vec<_> = rows.iter().filter(|row| row.path == path).collect();
    anyhow::ensure!(selected.len() == 1, "exactly one {path} mount required");
    Ok(selected[0])
}

fn device(source: &str) -> Result<(u32, u32)> {
    let (major, minor) = source
        .split_once(':')
        .context("kernel device identity missing")?;
    anyhow::ensure!(
        !major.is_empty()
            && !minor.is_empty()
            && major
                .bytes()
                .chain(minor.bytes())
                .all(|b| b.is_ascii_digit()),
        "invalid kernel device identity"
    );
    Ok((major.parse()?, minor.parse()?))
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn metadata_identity(metadata: &Metadata) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(format!(
            "{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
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
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        anyhow::bail!("native SD observation requires Unix")
    }
}

fn protected_file(path: &str, maximum: u64, mode: u32) -> Result<(Vec<u8>, String)> {
    let path = Path::new(path);
    let before = std::fs::symlink_metadata(path)?;
    anyhow::ensure!(
        before.is_file() && before.len() > 0 && before.len() <= maximum,
        "bounded direct native SD file required: {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        anyhow::ensure!(
            before.uid() == 0
                && before.gid() == 0
                && before.nlink() == 1
                && before.mode() & 0o7777 == mode,
            "protected unique native SD file required: {}",
            path.display()
        );
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let mut file = options.open(path)?;
    let identity = metadata_identity(&before)?;
    anyhow::ensure!(
        metadata_identity(&file.metadata()?)? == identity,
        "native SD file changed while opening"
    );
    let mut raw = Vec::new();
    (&mut file).take(maximum + 1).read_to_end(&mut raw)?;
    anyhow::ensure!(
        raw.len() as u64 == before.len()
            && metadata_identity(&file.metadata()?)? == identity
            && metadata_identity(&std::fs::symlink_metadata(path)?)? == identity,
        "native SD file changed while reading"
    );
    Ok((raw, identity))
}

fn kernel_text(path: &str, maximum: u64) -> Result<String> {
    let file = File::open(path)?;
    let mut raw = Vec::new();
    file.take(maximum + 1).read_to_end(&mut raw)?;
    anyhow::ensure!(
        !raw.is_empty() && raw.len() as u64 <= maximum,
        "bounded kernel observation required: {path}"
    );
    Ok(String::from_utf8(raw)?)
}

fn absent(path: &str) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => anyhow::bail!(
            "existing or unreadable foreign custody marker refuses native initial idle: {path}"
        ),
    }
}

#[cfg(target_os = "linux")]
fn data_superblock(expected_device: &str) -> Result<Vec<u8>> {
    use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
    let path = Path::new("/dev/mmcblk0p3");
    let before = std::fs::symlink_metadata(path)?;
    let expected = device(expected_device)?;
    anyhow::ensure!(
        before.file_type().is_block_device()
            && before.uid() == 0
            && before.mode() & 0o007 == 0
            && (libc::major(before.rdev()), libc::minor(before.rdev())) == expected,
        "exact protected native SD data block node required"
    );
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let opened = file.metadata()?;
    anyhow::ensure!(
        opened.dev() == before.dev()
            && opened.ino() == before.ino()
            && opened.rdev() == before.rdev(),
        "native SD block node changed while opening"
    );
    let mut raw = vec![0; 1024];
    file.read_exact_at(&mut raw, 1024)?;
    let after = std::fs::symlink_metadata(path)?;
    anyhow::ensure!(
        after.dev() == before.dev() && after.ino() == before.ino() && after.rdev() == before.rdev(),
        "native SD block node changed while reading"
    );
    Ok(raw)
}
#[cfg(not(target_os = "linux"))]
fn data_superblock(_: &str) -> Result<Vec<u8>> {
    anyhow::bail!("native SD data observation requires Linux")
}

fn uuid(bytes: &[u8]) -> Result<String> {
    anyhow::ensure!(bytes.len() == 16, "exact UUID byte count required");
    let mut text = String::new();
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text.push_str(&format!("{byte:02x}"));
    }
    Ok(text)
}

#[derive(Debug)]
struct Observed {
    profile: Vec<u8>,
    profile_identity: String,
    boot: String,
    ready: Vec<u8>,
    cmdline: String,
    mountinfo: String,
    identities: Vec<String>,
    sd_type: String,
    cid: String,
    root_dev: String,
    data_dev: String,
    root_start: String,
    root_sectors: String,
    data_start: String,
    data_sectors: String,
    superblock: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    digest: String,
}

fn validate(observed: Observed, signed_profile: &str) -> Result<Snapshot> {
    anyhow::ensure!(
        hash(&observed.profile) == signed_profile,
        "signed native SD profile digest differs"
    );
    let profile: Profile = serde_json::from_slice(&observed.profile)?;
    anyhow::ensure!(
        profile.exact(),
        "exact signed S19j native SD profile required"
    );
    anyhow::ensure!(
        observed.identities == ["am2-s19j\n", "am2\n", "zynq-bm3-am2\n"],
        "immutable native SD identity differs"
    );
    let boot = observed.boot.trim();
    anyhow::ensure!(
        boot.len() == 36
            && boot
                .bytes()
                .enumerate()
                .all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                }),
        "canonical current boot identity required"
    );
    anyhow::ensure!(
        observed.ready == format!("{boot}\n").as_bytes(),
        "native SD ready receipt belongs to another boot"
    );
    for (name, wanted) in [("root", "/dev/mmcblk0p2"), ("rootfstype", "squashfs")] {
        let found: Vec<_> = observed
            .cmdline
            .split_whitespace()
            .filter_map(|arg| arg.strip_prefix(&format!("{name}=")))
            .collect();
        anyhow::ensure!(found == [wanted], "exact native SD kernel {name} required");
    }
    let flags: Vec<_> = observed
        .cmdline
        .split_whitespace()
        .filter(|arg| matches!(*arg, "ro" | "rw"))
        .collect();
    anyhow::ensure!(
        flags == ["ro"],
        "explicit unambiguous read-only native root required"
    );
    anyhow::ensure!(
        observed.sd_type.trim() == "SD"
            && observed.cid.trim().len() == 32
            && observed.cid.trim().bytes().all(|b| b.is_ascii_hexdigit()),
        "actual SD card class/CID required"
    );
    let root_dev = observed.root_dev.trim();
    let data_dev = observed.data_dev.trim();
    device(root_dev)?;
    device(data_dev)?;
    anyhow::ensure!(
        root_dev != data_dev
            && observed.root_start.trim() == "198656"
            && observed.root_sectors.trim() == "98304"
            && observed.data_start.trim() == "296960"
            && observed.data_sectors.trim() == "131072",
        "exact separate native root/data geometry required"
    );
    let rows = mounts(&observed.mountinfo)?;
    let root = one_mount(&rows, "/")?;
    let data = one_mount(&rows, "/data")?;
    anyhow::ensure!(
        root.device == root_dev
            && root.root == "/"
            && root.filesystem == "squashfs"
            && root.options.contains("ro")
            && !root.options.contains("rw")
            && root.super_options.contains("ro")
            && !root.super_options.contains("rw"),
        "actual native root mount differs"
    );
    anyhow::ensure!(
        data.device == data_dev
            && data.root == "/"
            && data.filesystem == "ext4"
            && data.source == "/dev/mmcblk0p3"
            && ["rw", "nosuid", "nodev"]
                .iter()
                .all(|name| data.options.contains(*name))
            && !data.options.contains("ro")
            && data.super_options.contains("rw")
            && !data.super_options.contains("ro"),
        "actual native SD data mount differs"
    );
    let sb = &observed.superblock;
    anyhow::ensure!(sb.len() == 1024, "exact native ext4 superblock required");
    let le16 = |offset| u16::from_le_bytes([sb[offset], sb[offset + 1]]);
    let le32 =
        |offset| u32::from_le_bytes([sb[offset], sb[offset + 1], sb[offset + 2], sb[offset + 3]]);
    anyhow::ensure!(
        le16(56) == 0xef53
            && le32(24) == 2
            && le32(4) == 16384
            && uuid(&sb[104..120])? == DATA_UUID
            && &sb[120..133] == b"DCENT_SD_DATA"
            && sb[133..136].iter().all(|b| *b == 0),
        "actual native SD data filesystem identity differs"
    );
    // Journal recovery may be set while mounted; no mutable free-space/time
    // field enters custody, so ordinary API/config writes cannot invalidate it.
    anyhow::ensure!(
        le32(92) == 4 && le32(96) & !4 == 0x42 && le32(100) == 0x43,
        "unexpected native ext4 feature generation"
    );
    let custody = format!(
        "{}|{}|{}|{:?}|{:?}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        signed_profile,
        observed.profile_identity,
        boot,
        root,
        data,
        observed.cid.trim(),
        root_dev,
        data_dev,
        observed.root_start.trim(),
        observed.root_sectors.trim(),
        observed.data_start.trim(),
        observed.data_sectors.trim(),
        profile.data_uuid,
        profile.data_label
    );
    Ok(Snapshot {
        digest: hash(custody.as_bytes()),
    })
}

fn read_observation() -> Result<Observed> {
    for path in [
        "/etc/dcentos/external-media-ephemeral-root",
        "/etc/dcentos/xil25_unit_identity",
    ] {
        absent(path)?;
    }
    let (profile, profile_identity) = protected_file(PROFILE, 16384, 0o644)?;
    let (ready, _) = protected_file(READY, 64, 0o600)?;
    let root_dev = kernel_text("/sys/class/block/mmcblk0p2/dev", 64)?;
    let data_dev = kernel_text("/sys/class/block/mmcblk0p3/dev", 64)?;
    let observed = Observed {
        profile,
        profile_identity,
        ready,
        root_dev,
        data_dev: data_dev.clone(),
        boot: kernel_text("/proc/sys/kernel/random/boot_id", 64)?,
        cmdline: kernel_text("/proc/cmdline", 16384)?,
        mountinfo: kernel_text("/proc/self/mountinfo", 128 * 1024)?,
        identities: [
            "/etc/dcentos/board_target",
            "/etc/dcentos/board_family",
            "/etc/dcentos/platform",
        ]
        .into_iter()
        .map(|path| {
            protected_file(path, 128, 0o644).and_then(|(bytes, _)| Ok(String::from_utf8(bytes)?))
        })
        .collect::<Result<_>>()?,
        sd_type: kernel_text("/sys/class/block/mmcblk0/device/type", 64)?,
        cid: kernel_text("/sys/class/block/mmcblk0/device/cid", 64)?,
        root_start: kernel_text("/sys/class/block/mmcblk0p2/start", 64)?,
        root_sectors: kernel_text("/sys/class/block/mmcblk0p2/size", 64)?,
        data_start: kernel_text("/sys/class/block/mmcblk0p3/start", 64)?,
        data_sectors: kernel_text("/sys/class/block/mmcblk0p3/size", 64)?,
        superblock: data_superblock(data_dev.trim())?,
    };
    Ok(observed)
}

fn observe(signed_profile: &str) -> Result<Snapshot> {
    let before = validate(read_observation()?, signed_profile)?;
    let after = validate(read_observation()?, signed_profile)?;
    anyhow::ensure!(
        before == after,
        "native SD media custody changed during observation"
    );
    Ok(after)
}

async fn observe_bounded(profile: String) -> Result<Snapshot> {
    tokio::time::timeout(
        OBSERVER_BUDGET,
        tokio::task::spawn_blocking(move || observe(&profile)),
    )
    .await
    .context("native SD read-only observation deadline exceeded")?
    .context("native SD observation worker failed")?
}

/// Private fields bind signed image, actual same-boot storage and the one-shot
/// initial-idle claim. This authority never admits mining or measures rails.
#[derive(Debug)]
pub(crate) struct Admission {
    image: VerifiedRuntimeImage,
    snapshot: Snapshot,
    child: Option<NativeSdIdleRun>,
    activation_handoff: Option<NativeSdIdleHandoff>,
}

fn eligible(
    config: &DcentraldConfig,
    config_path: &str,
    native_route: bool,
    inherited: bool,
    ephemeral: bool,
) -> bool {
    native_route
        && !inherited
        && !ephemeral
        && !config.mining_start_enabled()
        && !config.mining.passthrough
        && config.mining.am2_boot_origin == Some(Am2BootOrigin::NativeCold)
        && matches!(config_path, "/etc/dcentrald.toml" | "/data/dcentrald.toml")
}

pub(crate) async fn admit(
    target: &str,
    config: &DcentraldConfig,
    config_path: &str,
    native_route: bool,
    inherited: bool,
    ephemeral: bool,
) -> Result<Option<Admission>> {
    if target != "am2-s19j" {
        return Ok(None);
    }
    // Presence selects verification only; it grants no authority. Normal NAND
    // has no profile and follows its existing path without new verification.
    match tokio::fs::symlink_metadata(PROFILE).await {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let image = verify_installed_runtime_image(target, env!("CARGO_PKG_VERSION"))
        .await
        .map_err(anyhow::Error::msg)?;
    if image.native_sd_profile_sha256().is_none() {
        return Ok(None);
    }
    anyhow::ensure!(
        image.hardware_recipe() == HardwareRecipeProfile::BoardDefault,
        "native initial idle refuses inherited .25 recipe"
    );
    let profile = image
        .native_sd_profile_sha256()
        .context("signed native SD profile missing")?
        .to_string();
    let snapshot = observe_bounded(profile.clone()).await?;
    let handoff_profile = profile.clone();
    let handoff_custody = snapshot.digest.clone();
    tokio::time::timeout(
        OBSERVER_BUDGET,
        tokio::task::spawn_blocking(move || {
            native_sd_idle::validate_current_handoff_if_present(&handoff_profile, &handoff_custody)
        }),
    )
    .await
    .context("native SD activation-custody observation deadline exceeded")??
    .map_err(anyhow::Error::msg)?;
    if !eligible(config, config_path, native_route, inherited, ephemeral) {
        return Ok(None);
    }
    let custody = snapshot.digest.clone();
    let child = tokio::time::timeout(
        OBSERVER_BUDGET,
        tokio::task::spawn_blocking(move || native_sd_idle::capture(&profile, &custody)),
    )
    .await
    .context("native idle exclusive claim deadline exceeded")?
    .context("native idle claim worker failed")?
    .map_err(anyhow::Error::msg)?;
    Ok(Some(Admission {
        image,
        snapshot,
        child: Some(child),
        activation_handoff: None,
    }))
}

impl Admission {
    async fn current_custody(&self) -> Result<String> {
        let observed = observe_bounded(
            self.image
                .native_sd_profile_sha256()
                .context("native profile binding lost")?
                .to_string(),
        )
        .await?;
        anyhow::ensure!(
            observed == self.snapshot,
            "native initial-idle media custody changed"
        );
        Ok(observed.digest)
    }
    pub(crate) async fn before_activation(&mut self) -> Result<()> {
        anyhow::ensure!(
            self.activation_handoff.is_none(),
            "native idle activation attempt already held"
        );
        let custody = self.current_custody().await?;
        let child = self
            .child
            .take()
            .context("native initial-idle owner disappeared")?;
        let attempt = tokio::time::timeout(
            OBSERVER_BUDGET,
            tokio::task::spawn_blocking(move || {
                native_sd_idle::mark_activation_handoff(child, &custody)
            }),
        )
        .await
        .context("native idle activation publication deadline exceeded")??
        .map_err(anyhow::Error::msg)?;
        self.activation_handoff = Some(attempt);
        Ok(())
    }
    pub(crate) async fn cancel_unexecuted_activation(&mut self) -> Result<()> {
        let custody = self.current_custody().await?;
        let attempt = self
            .activation_handoff
            .take()
            .context("native activation capability disappeared")?;
        let child = tokio::time::timeout(
            OBSERVER_BUDGET,
            tokio::task::spawn_blocking(move || {
                native_sd_idle::restore_unexecuted_handoff(attempt, &custody)
            }),
        )
        .await
        .context("native idle activation cancellation deadline exceeded")??
        .map_err(anyhow::Error::msg)?;
        self.child = Some(child);
        Ok(())
    }
    async fn publish(
        mut self,
        _retired: super::cold_activation::RetiredInitialIdleApi,
    ) -> Result<()> {
        anyhow::ensure!(
            self.activation_handoff.is_none(),
            "activation handoff cannot publish child-never-started closeout"
        );
        let custody = self.current_custody().await?;
        let child = self
            .child
            .take()
            .context("native initial-idle owner disappeared")?;
        tokio::task::spawn_blocking(move || {
            native_sd_idle::persist_child_never_started(child, &custody)
        })
        .await?
        .map_err(anyhow::Error::msg)?;
        tracing::info!("Recorded exact native SD child-never-started closeout; physical rail state remains unmeasured");
        Ok(())
    }
}

pub(crate) async fn run(
    config: DcentraldConfig,
    mut admission: Admission,
    shutdown: CancellationToken,
) -> Result<()> {
    let retired = super::cold_activation::run_initial_idle_owner(
        config,
        "am2-s19j",
        shutdown,
        Some(&mut admission),
    )
    .await?;
    admission.publish(retired).await
}

/// Fixed no-hardware consumer context, independently reverified after child
/// death. Used by the distinct idle consumer and activated V1 retirement.
pub(crate) async fn consumer_context() -> Result<(String, String)> {
    let image = verify_installed_runtime_image("am2-s19j", env!("CARGO_PKG_VERSION"))
        .await
        .map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        image.hardware_recipe() == HardwareRecipeProfile::BoardDefault,
        "native idle consumer recipe differs"
    );
    let profile = image
        .native_sd_profile_sha256()
        .context("signed native SD profile missing")?
        .to_string();
    let snapshot = observe_bounded(profile.clone()).await?;
    Ok((profile, snapshot.digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn observed() -> Observed {
        let profile = serde_json::json!({"schema":"dcentos.native_zynq_sd_storage.v1","board_target":"am2-s19j",
            "board_family":"am2","platform":"zynq-bm3-am2","root_source":"/dev/mmcblk0p2","root_fstype":"squashfs",
            "data_device":"/dev/mmcblk0p3","data_uuid":DATA_UUID,"data_bytes":67108864,"data_label":"DCENT_SD_DATA","data_start_sector":296960});
        let mut sb = vec![0u8; 1024];
        for (offset, value) in [(4, 16384u32), (24, 2), (92, 4), (96, 0x46), (100, 0x43)] {
            sb[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        sb[56..58].copy_from_slice(&0xef53u16.to_le_bytes());
        let hex = DATA_UUID.replace('-', "");
        for i in 0..16 {
            sb[104 + i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        sb[120..133].copy_from_slice(b"DCENT_SD_DATA");
        let boot = "11111111-2222-4333-8444-555555555555\n".to_string();
        Observed {profile:serde_json::to_vec(&profile).unwrap(),profile_identity:"protected-profile-inode".into(),
            boot:boot.clone(),ready:boot.into_bytes(),cmdline:"console=ttyPS0,115200 root=/dev/mmcblk0p2 rootfstype=squashfs ro rootwait".into(),
            mountinfo:"21 1 179:2 / / ro,relatime - squashfs /dev/root ro\n25 21 179:3 / /data rw,nosuid,nodev,relatime - ext4 /dev/mmcblk0p3 rw,data=ordered\n".into(),
            identities:vec!["am2-s19j\n".into(),"am2\n".into(),"zynq-bm3-am2\n".into()],sd_type:"SD\n".into(),cid:"0123456789abcdef0123456789abcdef\n".into(),
            root_dev:"179:2\n".into(),data_dev:"179:3\n".into(),root_start:"198656\n".into(),root_sectors:"98304\n".into(),
            data_start:"296960\n".into(),data_sectors:"131072\n".into(),superblock:sb}
    }
    fn checked(observed: Observed) -> Result<Snapshot> {
        let signed = hash(&observed.profile);
        validate(observed, &signed)
    }
    #[test]
    fn exact_context_accepts_api_writes_without_promoting_physical_state() {
        let base = checked(observed()).unwrap();
        let mut changed = observed();
        changed.superblock[12..16].copy_from_slice(&10u32.to_le_bytes());
        changed.superblock[48..52].copy_from_slice(&500u32.to_le_bytes());
        changed.superblock[96..100].copy_from_slice(&0x42u32.to_le_bytes());
        assert_eq!(base, checked(changed).unwrap());
    }
    #[test]
    fn unsigned_or_foreign_profile_types_and_fields_refuse() {
        let input = observed();
        assert!(validate(input, &"00".repeat(32)).is_err());
        for (key, value) in [
            ("board_target", serde_json::json!("am2-s19pro")),
            ("data_start_sector", serde_json::json!(true)),
            (
                "data_uuid",
                serde_json::json!("00000000-0000-0000-0000-000000000000"),
            ),
            ("data_bytes", serde_json::json!(1024)),
        ] {
            let mut input = observed();
            let mut p: serde_json::Value = serde_json::from_slice(&input.profile).unwrap();
            p[key] = value;
            input.profile = serde_json::to_vec(&p).unwrap();
            assert!(checked(input).is_err(), "{key}");
        }
        let mut input = observed();
        input.profile = b"{\"schema\":\"one\",\"schema\":\"two\"}".to_vec();
        assert!(checked(input).is_err());
    }
    #[test]
    fn foreign_boot_root_card_geometry_and_filesystem_refuse() {
        for case in 0..15 {
            let mut input = observed();
            match case {
                0 => input.ready = b"foreign-boot\n".to_vec(),
                1 => input.boot = "not-a-boot-id\n".into(),
                2 => input.identities[0] = "am2-s19pro\n".into(),
                3 => input.sd_type = "MMC\n".into(),
                4 => input.cid = "missing".into(),
                5 => input.root_start = "1".into(),
                6 => input.root_sectors = "1".into(),
                7 => input.data_start = "1".into(),
                8 => input.data_sectors = "1".into(),
                9 => input.data_dev = input.root_dev.clone(),
                10 => input.superblock[104] ^= 1,
                11 => input.superblock[120] ^= 1,
                12 => input.superblock[56] = 0,
                13 => input.superblock[5] = 0,
                _ => input.superblock[100] |= 0x80,
            }
            assert!(checked(input).is_err(), "case {case}");
        }
        for command in [
            "root=/dev/mmcblk0p2 root=/dev/mmcblk0p2 rootfstype=squashfs ro",
            "root=/dev/mmcblk0p2 rootfstype=squashfs ro rw",
            "root=/dev/ubi0 rootfstype=squashfs ro",
            "root=/dev/mmcblk0p2 rootfstype=ext4 ro",
            "root=/dev/mmcblk0p2 rootfstype=squashfs",
        ] {
            let mut input = observed();
            input.cmdline = command.into();
            assert!(checked(input).is_err());
        }
    }
    #[test]
    fn actual_mount_identity_is_required_and_custody_changes_are_visible() {
        for (from, to) in [
            ("/ / ro,", "/ / rw,"),
            ("/data rw,nosuid,nodev,", "/data ro,nosuid,nodev,"),
            ("- ext4 /dev/mmcblk0p3", "- ext4 /dev/sda3"),
            ("179:3 / /data", "179:4 / /data"),
            ("rw,nosuid,nodev,", "rw,nodev,"),
        ] {
            let mut input = observed();
            input.mountinfo = input.mountinfo.replace(from, to);
            assert!(checked(input).is_err(), "{from}");
        }
        let mut input = observed();
        input
            .mountinfo
            .push_str("26 21 179:3 / /data rw,nosuid,nodev - ext4 /dev/mmcblk0p3 rw\n");
        assert!(checked(input).is_err());
        let base = checked(observed()).unwrap();
        for case in 0..3 {
            let mut input = observed();
            match case {
                0 => input.mountinfo = input.mountinfo.replace("25 21", "30 21"),
                1 => input.profile_identity.push('x'),
                _ => input.cid = "fedcba9876543210fedcba9876543210\n".into(),
            }
            assert_ne!(base, checked(input).unwrap());
        }
    }
    #[test]
    fn inherited_ephemeral_alternate_routes_and_enabled_config_are_not_initial_idle() {
        let mut config = DcentraldConfig::management_only_default();
        config.mining.passthrough = false;
        config.mining.am2_boot_origin = Some(Am2BootOrigin::NativeCold);
        assert!(eligible(&config, "/etc/dcentrald.toml", true, false, false));
        for (path, route, inherited, ephemeral) in [
            ("/tmp/config", true, false, false),
            ("/etc/dcentrald.toml", false, false, false),
            ("/etc/dcentrald.toml", true, true, false),
            ("/etc/dcentrald.toml", true, false, true),
        ] {
            assert!(!eligible(&config, path, route, inherited, ephemeral));
        }
        config.mining.am2_boot_origin = Some(Am2BootOrigin::InheritedHandoff);
        assert!(!eligible(
            &config,
            "/etc/dcentrald.toml",
            true,
            false,
            false
        ));
        config.mining.am2_boot_origin = Some(Am2BootOrigin::NativeCold);
        config.mining.passthrough = true;
        assert!(!eligible(
            &config,
            "/etc/dcentrald.toml",
            true,
            false,
            false
        ));
        config.mining.passthrough = false;
        config.mining.enabled = true;
        config.pool.url = "stratum+tcp://127.0.0.1:3333".into();
        config.pool.worker = "TEST.native".into();
        assert!(!eligible(
            &config,
            "/etc/dcentrald.toml",
            true,
            false,
            false
        ));
    }
}
