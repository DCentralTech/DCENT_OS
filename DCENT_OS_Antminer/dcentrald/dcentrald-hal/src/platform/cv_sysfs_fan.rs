//! Explicit-profile CV sysfs cooling backend and its read-only diagnostic.
//!
//! Scope: selected S19k-Pro CV/BHB56 stock active fan configuration. Root's
//! 2026-10-29 static bmminer REA gives 100000ns output period, percent duty and
//! period-ns capture with two pulses/revolution, rounded down to 10 RPM.
//! Provider resources/compatible are the existing cv1835_pwm_discovery.py
//! declarations. Neither profile selection nor these checks prove physical
//! board identity, airflow, kernel capture latency or mining admission.
//!
//! Class aliases may resolve within the caller's sysfs root. Directory and
//! leaf FDs remain owned; alias/endpoint replacement revokes observations.
//! No export, period/enable write, GPIO, MMIO or controller detection occurs.
//! Existing CV retirement and full-mining gates are deliberately unchanged.
use super::amlogic::amlogic_pwm_percent_to_duty_ns;
use super::{FanAccess, FanCommandReceipt};
use crate::{HalError, Result};
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const CV_FAN_PERIOD_100US_NS: u32 = 100_000;
pub const CV_FAN_PERIOD_1MS_NS: u32 = 1_000_000;
const PERIOD_NS: u32 = CV_FAN_PERIOD_100US_NS;
const OUTPUT_RESOURCE: u64 = 0x0306_2000;
const CAPTURE_RESOURCE: u64 = 0x0306_3000;
const SAMPLE_MAX_AGE: Duration = Duration::from_secs(2);
const ATTRIBUTE_LIMIT: u64 = 128;

/// Held stock PWM output periods evidenced on CV1835:
/// - `Active100Us` (`100_000 ns`): bmminer active fan REA period.
/// - `StockS371Ms` (`1_000_000 ns`): S37bitmainer_setup init script period.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CvFanPeriodNs {
    Active100Us,
    StockS371Ms,
}

impl CvFanPeriodNs {
    pub const fn as_ns(self) -> u32 {
        match self {
            Self::Active100Us => CV_FAN_PERIOD_100US_NS,
            Self::StockS371Ms => CV_FAN_PERIOD_1MS_NS,
        }
    }

    pub const fn diagnostic_scope(self) -> &'static str {
        match self {
            Self::Active100Us => "declared-s19kpro-cv-bhb56-active100us",
            Self::StockS371Ms => "declared-cv1835-s37-1000us",
        }
    }
}

fn error(message: impl Into<String>) -> HalError { HalError::Fan(message.into()) }
fn io_error(label: &str, value: std::io::Error) -> HalError { error(format!("CV fan {label}: {value}")) }

#[derive(Clone, Copy, Debug)]
pub enum CvFanPwmPolicy {
    Home,
    /// Caller must bind this ceiling to the existing explicit higher-mode
    /// operator policy; this enum grants no hardware or installation authority.
    ExplicitHigherMode { ceiling: u8 },
}
impl CvFanPwmPolicy {
    fn ceiling(self) -> Result<u8> {
        match self {
            Self::Home => Ok(crate::fan::PWM_SAFETY_MAX),
            Self::ExplicitHigherMode { ceiling } if ceiling > crate::fan::PWM_SAFETY_MAX && ceiling <= 100 => Ok(ceiling),
            _ => Err(error("explicit higher-mode ceiling must be31..100")),
        }
    }
}

/// Declared scope, not a physical identity/admission receipt. No default map.
#[derive(Clone, Debug)]
pub struct CvFanProfile {
    root: PathBuf,
    output_provider: PathBuf,
    capture_provider: PathBuf,
    fan_to_capture: [u8; 4],
    ceiling: u8,
    period: CvFanPeriodNs,
}
impl CvFanProfile {
    pub fn s19kpro_cv_bhb56(
        root: PathBuf, output_provider: PathBuf, capture_provider: PathBuf,
        fan_to_capture: [u8; 4], policy: CvFanPwmPolicy,
    ) -> Result<Self> {
        Self::with_period(
            root,
            output_provider,
            capture_provider,
            fan_to_capture,
            policy,
            CvFanPeriodNs::Active100Us,
        )
    }

    /// Construct an explicit CV1835 fan profile with either the bmminer active
    /// `100_000 ns` period or the S37 init `1_000_000 ns` period, while
    /// strictly preserving the Home PWM-30 cap and no-silent-retiming contract.
    pub fn with_period(
        root: PathBuf,
        output_provider: PathBuf,
        capture_provider: PathBuf,
        fan_to_capture: [u8; 4],
        policy: CvFanPwmPolicy,
        period: CvFanPeriodNs,
    ) -> Result<Self> {
        if !root.is_absolute() { return Err(error("selected sysfs root must be absolute")); }
        for path in [&output_provider, &capture_provider] {
            if path.as_os_str().is_empty() || path.components().any(|part| !matches!(part, Component::Normal(_))) {
                return Err(error("provider paths must be explicit relative paths"));
            }
        }
        let mut used = [false; 4];
        for &channel in &fan_to_capture {
            let item = used.get_mut(channel as usize).ok_or_else(|| error("capture map channel is outside0..3"))?;
            if *item { return Err(error("capture map must be a complete explicit permutation")); }
            *item = true;
        }
        Ok(Self { root, output_provider, capture_provider, fan_to_capture, ceiling: policy.ceiling()?, period })
    }

    pub const fn period_ns(&self) -> u32 {
        self.period.as_ns()
    }

    pub const fn ceiling(&self) -> u8 {
        self.ceiling
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity { device: u64, inode: u64, mode: u32, uid: u32, gid: u32 }
fn identity(meta: &fs::Metadata) -> Identity {
    Identity { device: meta.dev(), inode: meta.ino(), mode: meta.mode(), uid: meta.uid(), gid: meta.gid() }
}
struct Directory { selected: PathBuf, resolved: PathBuf, file: File, identity: Identity }
impl Directory {
    fn open(root: &Path, selected: PathBuf) -> Result<Self> {
        let resolved = selected.canonicalize().map_err(|e| io_error("directory resolution", e))?;
        if !resolved.starts_with(root) { return Err(error("provider alias escapes selected sysfs root")); }
        let file = OpenOptions::new().read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW).open(&resolved)
            .map_err(|e| io_error("directory open", e))?;
        let meta = file.metadata().map_err(|e| io_error("directory metadata", e))?;
        if !meta.is_dir() { return Err(error("fan endpoint parent is not a directory")); }
        let result = Self { selected, resolved, file, identity: identity(&meta) };
        result.verify()?;
        Ok(result)
    }
    fn verify(&self) -> Result<()> {
        let resolved = self.selected.canonicalize().map_err(|e| io_error("alias rejoin", e))?;
        let held = self.file.metadata().map_err(|e| io_error("held directory metadata", e))?;
        let named = fs::symlink_metadata(&self.resolved).map_err(|e| io_error("named directory metadata", e))?;
        if resolved != self.resolved || !held.is_dir() || !named.is_dir()
            || identity(&held) != self.identity || identity(&named) != self.identity {
            return Err(error("fan provider or endpoint directory changed"));
        }
        Ok(())
    }
}
struct Attribute { name: &'static str, file: File, identity: Identity }
impl Attribute {
    fn open(directory: &Directory, name: &'static str) -> Result<Self> {
        directory.verify()?;
        let name_c = std::ffi::CString::new(name).map_err(|_| error("invalid fixed attribute name"))?;
        // SAFETY: the owned directory FD is live; fixed CString remains live
        // throughout openat. NOFOLLOW excludes a substituted leaf symlink.
        let fd = unsafe { libc::openat(directory.file.as_raw_fd(), name_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK) };
        if fd < 0 { return Err(io_error("attribute open", std::io::Error::last_os_error())); }
        // SAFETY: openat returned a new uniquely owned FD; File closes it.
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata().map_err(|e| io_error("attribute metadata", e))?;
        if !meta.is_file() || meta.nlink() != 1 { return Err(error("fan attribute must be a single-link regular file")); }
        let result = Self { name, file, identity: identity(&meta) };
        result.verify(directory)?;
        Ok(result)
    }
    fn verify(&self, directory: &Directory) -> Result<()> {
        directory.verify()?;
        let held = self.file.metadata().map_err(|e| io_error("held attribute metadata", e))?;
        let named = fs::symlink_metadata(directory.resolved.join(self.name)).map_err(|e| io_error("named attribute metadata", e))?;
        if !held.is_file() || !named.is_file() || held.nlink() != 1 || named.nlink() != 1
            || identity(&held) != self.identity || identity(&named) != self.identity {
            return Err(error("fan attribute endpoint changed"));
        }
        Ok(())
    }
    fn read(&mut self, directory: &Directory) -> Result<Vec<u8>> {
        self.verify(directory)?;
        self.file.seek(SeekFrom::Start(0)).map_err(|e| io_error("attribute seek", e))?;
        let mut bytes = Vec::new();
        (&mut self.file).take(ATTRIBUTE_LIMIT + 1).read_to_end(&mut bytes).map_err(|e| io_error("attribute read", e))?;
        if bytes.len() as u64 > ATTRIBUTE_LIMIT { return Err(error("fan attribute exceeds bounded response size")); }
        self.verify(directory)?;
        Ok(bytes)
    }
    fn write(&mut self, directory: &Directory, value: &str) -> Result<()> {
        self.verify(directory)?;
        // Reopen the retained inode, never a newly resolved sysfs name. Ordinary
        // files get normal truncation, while sysfs gets its usual store write.
        // The retained File lives throughout this call under the owner mutex.
        let mut writer = OpenOptions::new().write(true).truncate(true)
            .open(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
            .map_err(|e| io_error("held duty writer open", e))?;
        let meta = writer.metadata().map_err(|e| io_error("duty writer identity", e))?;
        if identity(&meta) != self.identity || !meta.is_file() || meta.nlink() != 1 {
            return Err(error("duty writer did not reopen the retained attribute"));
        }
        writer.write_all(value.as_bytes()).map_err(|e| io_error("duty write", e))?;
        self.verify(directory)
    }
}
fn unsigned(bytes: &[u8]) -> Result<u64> {
    if !bytes.is_ascii() { return Err(error("fan scalar is not ASCII decimal")); }
    let text = std::str::from_utf8(bytes).map_err(|_| error("fan scalar is not ASCII decimal"))?.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) { return Err(error("fan scalar is not unsigned decimal")); }
    text.parse().map_err(|_| error("fan scalar exceeds u64"))
}
fn capture_rpm(bytes: &[u8]) -> Result<u32> {
    if !bytes.is_ascii() { return Err(error("capture is not ASCII")); }
    let text = std::str::from_utf8(bytes).map_err(|_| error("capture is not ASCII"))?;
    let fields: Vec<_> = text.split_ascii_whitespace().collect();
    if fields.is_empty() || fields.len() > 2 { return Err(error("capture needs a bounded period field")); }
    for field in &fields { unsigned(field.as_bytes())?; }
    let period = unsigned(fields[0].as_bytes())?;
    if period == 0 { return Err(error("capture period is zero, not a stopped-fan measurement")); }
    // Equivalent to60e9/(2*period), without overflowing2*period.
    let rpm = (30_000_000_000u64 / period) / 10 * 10;
    u32::try_from(rpm).map_err(|_| error("capture RPM exceeds the fan interface range"))
}
struct Provider { directory: Directory, dt: Directory, bus: Directory, address_cells: Attribute, size_cells: Attribute, npwm: Attribute, compatible: Attribute, reg: Attribute, resource: u64 }
impl Provider {
    fn open(root: &Path, selected: PathBuf, resource: u64) -> Result<Self> {
        let directory = Directory::open(root, selected)?;
        let dt = Directory::open(root, directory.selected.join("device/of_node"))?;
        let parent = dt.resolved.parent().ok_or_else(|| error("DT provider has no parent"))?.to_path_buf();
        let bus = Directory::open(root, parent)?;
        let address_cells = Attribute::open(&bus, "#address-cells")?;
        let size_cells = Attribute::open(&bus, "#size-cells")?;
        let npwm = Attribute::open(&directory, "npwm")?;
        let compatible = Attribute::open(&dt, "compatible")?;
        let reg = Attribute::open(&dt, "reg")?;
        let mut value = Self { directory, dt, bus, address_cells, size_cells, npwm, compatible, reg, resource };
        value.verify()?;
        Ok(value)
    }
    fn verify(&mut self) -> Result<()> {
        self.directory.verify()?;
        self.dt.verify()?;
        for cells in [&mut self.address_cells, &mut self.size_cells] {
            if cells.read(&self.bus)? != 2u32.to_be_bytes() { return Err(error("CV PWM requires the evidenced two-address/two-size cell DT layout")); }
        }
        if unsigned(&self.npwm.read(&self.directory)?)? != 4 { return Err(error("CV fan provider needs exactly four channels")); }
        let compatible = self.compatible.read(&self.dt)?;
        if !compatible.ends_with(&[0]) || !compatible.split(|b| *b == 0).any(|v| v == b"cvitek,cvi-pwm") {
            return Err(error("fan provider compatible does not match explicit CV profile"));
        }
        let reg = self.reg.read(&self.dt)?;
        if reg.len() != 16 { return Err(error("CV fan provider resource needs one64-bit address/size pair")); }
        let address = u64::from_be_bytes(reg[..8].try_into().map_err(|_| error("bad provider address"))?);
        let size = u64::from_be_bytes(reg[8..].try_into().map_err(|_| error("bad provider size"))?);
        if address != self.resource || size != 4096 { return Err(error("CV fan provider resource differs from the selected profile")); }
        Ok(())
    }
}
struct Output { directory: Directory, period: Attribute, duty: Attribute, enable: Attribute, expected_period_ns: u32 }
impl Output {
    fn open(root: &Path, path: PathBuf, expected_period_ns: u32) -> Result<Self> {
        let directory = Directory::open(root, path)?;
        let period = Attribute::open(&directory, "period")?;
        let duty = Attribute::open(&directory, "duty_cycle")?;
        let enable = Attribute::open(&directory, "enable")?;
        Ok(Self { directory, period, duty, enable, expected_period_ns })
    }
    fn state(&mut self) -> Result<(u64, u64)> {
        let period = unsigned(&self.period.read(&self.directory)?)?;
        let duty = unsigned(&self.duty.read(&self.directory)?)?;
        let enable = unsigned(&self.enable.read(&self.directory)?)?;
        if period != u64::from(self.expected_period_ns) || enable != 1 || duty > period {
            return Err(error(format!(
                "CV fan requires already enabled {}ns outputs; no hidden retiming",
                self.expected_period_ns
            )));
        }
        Ok((period, duty))
    }
}
struct Capture { directory: Directory, attribute: Attribute }
struct Io { root: Directory, providers: [Provider; 2], outputs: [Output; 2], captures: Vec<Capture>, period_ns: u32 }
impl Io {
    fn verify(&mut self) -> Result<()> {
        self.root.verify()?;
        for provider in &mut self.providers { provider.verify()?; }
        for output in &self.outputs {
            output.directory.verify()?;
            output.period.verify(&output.directory)?;
            output.duty.verify(&output.directory)?;
            output.enable.verify(&output.directory)?;
        }
        for capture in &self.captures { capture.attribute.verify(&capture.directory)?; }
        Ok(())
    }
    fn pwm(&mut self) -> Result<u8> {
        let (_, first) = self.outputs[0].state()?;
        let (_, second) = self.outputs[1].state()?;
        if first != second { return Err(error("CV fan output channels disagree")); }
        Ok(((first * 100) / u64::from(self.period_ns)) as u8)
    }
}
trait DutyWriter: Send + Sync {
    fn write(&self, attribute: &mut Attribute, directory: &Directory, value: &str) -> Result<()>;
}
struct FileDutyWriter;
impl DutyWriter for FileDutyWriter {
    fn write(&self, attribute: &mut Attribute, directory: &Directory, value: &str) -> Result<()> { attribute.write(directory, value) }
}

/// Complete FanAccess implementation. Its constructor has a real read-only
/// diagnostic consumer below; it is not wired to CV hardware/mining detection.
pub struct CvSysfsFan {
    io: Mutex<Io>,
    writer: Box<dyn DutyWriter>,
    ceiling: u8,
    period: CvFanPeriodNs,
    started: Instant,
    last_sample_ns: AtomicU64,
    revoked: AtomicBool,
    first_error: Mutex<Option<String>>,
}
impl CvSysfsFan {
    pub fn open(profile: CvFanProfile) -> Result<Self> { Self::open_with_writer(profile, Box::new(FileDutyWriter)) }
    pub const fn period(&self) -> CvFanPeriodNs { self.period }
    pub const fn ceiling(&self) -> u8 { self.ceiling }
    fn open_with_writer(profile: CvFanProfile, writer: Box<dyn DutyWriter>) -> Result<Self> {
        let period_ns = profile.period.as_ns();
        let root = profile.root.canonicalize().map_err(|e| io_error("sysfs root", e))?;
        let root_directory = Directory::open(&root, profile.root.clone())?;
        let output_path = root.join(&profile.output_provider);
        let capture_path = root.join(&profile.capture_provider);
        let providers = [Provider::open(&root, output_path.clone(), OUTPUT_RESOURCE)?, Provider::open(&root, capture_path.clone(), CAPTURE_RESOURCE)?];
        let outputs = [
            Output::open(&root, output_path.join("pwm0"), period_ns)?,
            Output::open(&root, output_path.join("pwm1"), period_ns)?,
        ];
        let mut captures = Vec::with_capacity(4);
        for channel in profile.fan_to_capture {
            let directory = Directory::open(&root, capture_path.join(format!("pwm{channel}")))?;
            let attribute = Attribute::open(&directory, "capture")?;
            captures.push(Capture { directory, attribute });
        }
        let value = Self { io: Mutex::new(Io { root: root_directory, providers, outputs, captures, period_ns }), writer, ceiling: profile.ceiling,
            period: profile.period,
            started: Instant::now(), last_sample_ns: AtomicU64::new(0), revoked: AtomicBool::new(false), first_error: Mutex::new(None) };
        value.current_pwm()?;
        value.sample_tach()?;
        Ok(value)
    }
    fn revoke(&self, message: &str) {
        if !self.revoked.swap(true, Ordering::AcqRel) {
            if let Ok(mut first) = self.first_error.lock() { *first = Some(message.to_owned()); }
        }
    }
    fn operation<T>(&self, operation: impl FnOnce(&mut Io) -> Result<T>) -> Result<T> {
        let mut io = match self.io.lock() {
            Ok(io) => io,
            Err(_) => { self.revoke("CV fan owner mutex poisoned"); return Err(error("CV fan owner mutex poisoned")); }
        };
        let result: Result<T> = (|| {
            io.verify()?;
            let value = operation(&mut io)?;
            io.verify()?;
            Ok(value)
        })();
        // Publish evidence loss before releasing the I/O serialization lock;
        // another sampler cannot run in a known-failure/unpublished gap.
        if let Err(ref failure) = result { self.revoke(&failure.to_string()); }
        result
    }
    fn current_pwm(&self) -> Result<u8> { self.operation(|io| io.pwm()) }
    fn sample_tach(&self) -> Result<Vec<(u8, u32)>> {
        if self.revoked.load(Ordering::Acquire) { return Err(error("CV fan evidence is revoked; reacquire an independently checked owner")); }
        let started = Instant::now();
        let stamp = match u64::try_from(self.started.elapsed().as_nanos()) {
            Ok(stamp) => stamp.max(1),
            Err(_) => { self.revoke("CV fan monotonic sample clock exceeded u64"); return Err(error("CV fan monotonic sample clock exceeded u64")); }
        };
        let result = self.operation(|io| {
            io.pwm()?;
            let mut readings = Vec::with_capacity(4);
            for (fan, capture) in io.captures.iter_mut().enumerate() {
                readings.push((fan as u8, capture_rpm(&capture.attribute.read(&capture.directory)?)?));
            }
            Ok(readings)
        });
        match result {
            Ok(readings) if started.elapsed() <= SAMPLE_MAX_AGE => {
                if self.revoked.load(Ordering::Acquire) { return Err(error("CV fan evidence revoked during sample")); }
                self.last_sample_ns.store(stamp, Ordering::Release);
                Ok(readings)
            }
            Ok(_) => { self.revoke("CV fan complete capture window exceeded freshness budget"); Err(error("CV fan capture window expired")) }
            Err(failure) => Err(failure),
        }
    }
}
impl FanAccess for CvSysfsFan {
    fn set_speed(&self, pwm: u8) {
        if let Err(failure) = self.set_speed_checked(pwm) { tracing::error!(%failure, "CV fan compatibility command failed"); }
    }
    fn set_speed_checked(&self, pwm: u8) -> Result<FanCommandReceipt> {
        let applied = pwm.min(self.ceiling).min(100);
        let duty = amlogic_pwm_percent_to_duty_ns(applied, self.period.as_ns());
        self.operation(|io| {
            for output in &mut io.outputs { output.state()?; }
            for output in &mut io.outputs { self.writer.write(&mut output.duty, &output.directory, &format!("{duty}\n"))?; }
            for output in &mut io.outputs {
                let (_, observed) = output.state()?;
                if observed != u64::from(duty) { return Err(error("CV fan duty readback differs from the checked command")); }
            }
            FanCommandReceipt::from_matching_readback(applied, io.pwm()?)
        })
    }
    fn get_rpm(&self) -> u32 { self.get_per_fan_rpm().iter().map(|(_, rpm)| *rpm).min().unwrap_or(0) }
    fn get_speed_pwm(&self) -> u8 {
        self.current_pwm().unwrap_or_else(|failure| { tracing::error!(%failure, "CV fan PWM unavailable"); 0 })
    }
    fn get_per_fan_rpm(&self) -> Vec<(u8, u32)> {
        self.sample_tach().unwrap_or_else(|failure| { tracing::warn!(%failure, "CV fan tach unavailable"); Vec::new() })
    }
    fn fan_count(&self) -> u8 { 4 }
    fn tach_available(&self) -> bool {
        if self.revoked.load(Ordering::Acquire) { return false; }
        let stamp = self.last_sample_ns.load(Ordering::Acquire);
        let elapsed = self.started.elapsed().as_nanos();
        if stamp == 0 || elapsed.saturating_sub(u128::from(stamp)) > SAMPLE_MAX_AGE.as_nanos() {
            self.revoke("CV fan capture sample became stale");
            return false;
        }
        !self.revoked.load(Ordering::Acquire)
    }
}

#[derive(Debug, Serialize)]
pub struct CvFanDiagnostic {
    pub profile_scope: &'static str,
    pub pwm_percent: u8,
    pub fan_count: u8,
    pub tach_available: bool,
    pub readings: Vec<(u8, u32)>,
    pub unavailable_reason: Option<String>,
    pub physical_board_identity_proven: bool,
    pub hardware_boot_or_mining_qualified: bool,
    pub pwm_command_performed: bool,
}
/// Actual diagnostic consumer used by the executable example and fixtures.
/// Reads only: no export, period, enable or duty write is attempted. Kernel
/// capture latency/measurement side effects remain driver-specific/unqualified.
pub fn read_cv_fan_diagnostic(owner: &CvSysfsFan) -> Result<CvFanDiagnostic> {
    let pwm_percent = owner.current_pwm()?;
    let fan: &dyn FanAccess = owner;
    let readings = fan.get_per_fan_rpm();
    let tach_available = fan.tach_available();
    let unavailable_reason = owner.first_error.lock().ok().and_then(|reason| reason.clone());
    Ok(CvFanDiagnostic { profile_scope: owner.period.diagnostic_scope(), pwm_percent,
        fan_count: fan.fan_count(), tach_available, readings: if tach_available { readings } else { Vec::new() }, unavailable_reason,
        physical_board_identity_proven: false, hardware_boot_or_mining_qualified: false, pwm_command_performed: false })
}

#[cfg(test)]
#[path = "cv_sysfs_fan_tests.rs"]
mod tests;

#[cfg(test)]
mod period_reconciliation_tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::AtomicUsize;
    use std::time::{SystemTime, UNIX_EPOCH};

    static PERIOD_NEXT: AtomicUsize = AtomicUsize::new(0);

    fn create_period_fixture(period_ns: u32, duty_ns: u32) -> PathBuf {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!(
            "dcent-cv-fan-period-{}-{unique}-{}",
            std::process::id(),
            PERIOD_NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let tree = root.join("firmware/devicetree/base");
        fs::create_dir_all(&tree).unwrap();
        fs::write(tree.join("#address-cells"), 2u32.to_be_bytes()).unwrap();
        fs::write(tree.join("#size-cells"), 2u32.to_be_bytes()).unwrap();
        fs::create_dir_all(root.join("class/pwm")).unwrap();
        for (name, chip, address) in [
            ("output", "pwmchip8", OUTPUT_RESOURCE),
            ("capture", "pwmchip12", CAPTURE_RESOURCE),
        ] {
            let provider = root.join("devices").join(name);
            let node = tree.join(format!("pwm@{address:x}"));
            fs::create_dir_all(provider.join("device")).unwrap();
            fs::create_dir(&node).unwrap();
            fs::write(node.join("compatible"), b"cvitek,cvi-pwm\0").unwrap();
            let mut reg = address.to_be_bytes().to_vec();
            reg.extend(4096u64.to_be_bytes());
            fs::write(node.join("reg"), reg).unwrap();
            fs::write(provider.join("npwm"), b"4\n").unwrap();
            symlink(&node, provider.join("device/of_node")).unwrap();
            symlink(Path::new("../../devices").join(name), root.join("class/pwm").join(chip)).unwrap();
        }
        for channel in 0..2 {
            let path = root.join(format!("devices/output/pwm{channel}"));
            fs::create_dir(&path).unwrap();
            fs::write(path.join("period"), format!("{period_ns}\n")).unwrap();
            fs::write(path.join("duty_cycle"), format!("{duty_ns}\n")).unwrap();
            fs::write(path.join("enable"), b"1\n").unwrap();
        }
        for channel in 0..4 {
            let path = root.join(format!("devices/capture/pwm{channel}"));
            fs::create_dir(&path).unwrap();
            fs::write(path.join("capture"), b"6000000 100\n").unwrap();
        }
        root
    }

    #[test]
    fn s37_1ms_period_enforces_home_pwm30_cap_and_refuses_cross_period_mismatch() {
        let root_1ms = create_period_fixture(CV_FAN_PERIOD_1MS_NS, 300_000);
        let profile_1ms = CvFanProfile::with_period(
            root_1ms.clone(),
            "class/pwm/pwmchip8".into(),
            "class/pwm/pwmchip12".into(),
            [0, 1, 2, 3],
            CvFanPwmPolicy::Home,
            CvFanPeriodNs::StockS371Ms,
        )
        .unwrap();
        assert_eq!(profile_1ms.period_ns(), 1_000_000);
        assert_eq!(profile_1ms.ceiling(), 30);

        let owner = CvSysfsFan::open(profile_1ms).unwrap();
        let receipt = owner.set_speed_checked(85).unwrap();
        assert_eq!(receipt.requested_pwm(), 30);
        assert_eq!(receipt.observed_pwm(), 30);
        assert_eq!(
            fs::read(root_1ms.join("devices/output/pwm0/duty_cycle")).unwrap(),
            b"300000\n"
        );
        let report = read_cv_fan_diagnostic(&owner).unwrap();
        assert_eq!(report.profile_scope, "declared-cv1835-s37-1000us");
        assert_eq!(report.pwm_percent, 30);

        // 100us profile must refuse the 1ms fixture (no silent retiming).
        let mismatched = CvFanProfile::s19kpro_cv_bhb56(
            root_1ms.clone(),
            "class/pwm/pwmchip8".into(),
            "class/pwm/pwmchip12".into(),
            [0, 1, 2, 3],
            CvFanPwmPolicy::Home,
        )
        .unwrap();
        assert!(CvSysfsFan::open(mismatched).is_err());

        // 1ms profile must refuse a 100us fixture.
        let root_100us = create_period_fixture(CV_FAN_PERIOD_100US_NS, 30_000);
        let mismatched_s37 = CvFanProfile::with_period(
            root_100us.clone(),
            "class/pwm/pwmchip8".into(),
            "class/pwm/pwmchip12".into(),
            [0, 1, 2, 3],
            CvFanPwmPolicy::Home,
            CvFanPeriodNs::StockS371Ms,
        )
        .unwrap();
        assert!(CvSysfsFan::open(mismatched_s37).is_err());

        let _ = fs::remove_dir_all(root_1ms);
        let _ = fs::remove_dir_all(root_100us);
    }
}
