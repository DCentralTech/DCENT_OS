// SPDX-License-Identifier: GPL-3.0-only
//! Sophgo CV1835 dynamic Device-Tree I2C adapter discovery and guarded PSU/PIC
//! routing.
//!
//! Hard invariants:
//! - NEVER guess hardcoded `/dev/i2c-N` bus indices. Resolve Linux `/dev/i2c-N`
//!   adapters dynamically from `/sys/class/i2c-adapter/i2c-N` `of_node` against
//!   the exact held stock DTB DesignWare I2C controller bases
//!   (`0x0400_0000`, `0x0402_0000`, `0x0403_0000`, `0x0404_0000`), and fail
//!   closed cleanly if unprobed or missing.
//! - Route EVERY I2C operation through [`super::safety_guard::check_i2c_operation`]
//!   (WP-25/RG-40 zero pre-identity I2C probes, EEPROM `0x50..=0x57` write-deny).
//! - Enforce subtype-exact controller profiles:
//!   * `CVCtrl_BHB42XXX` -> PIC1704 at `0x20` (with `fw=0x86`, short-form, and
//!     RESET refusals via [`super::safety_guard::check_pic1704_operation`]) +
//!     APW12 PSU at `0x10`.
//!   * `CVCtrl_BHB56XXX` -> APW12/APW17 PSU at `0x10` (NoPic / no PIC1704).
//!   * `CVCtrl_BHB6870X` -> APW11 PSU at `0x10` (T21).
//!   * `CVCtrl_H6HB70701` -> APW11 Hydro PSU at `0x10` + PCA9548A `0x70..=0x72`
//!     -> TMP451 `0x4C` (S21+ Hydro).

use super::safety_guard::{
    check_i2c_operation, check_pic1704_operation, I2cGuardError, PicOperation, EEPROM_ADDR_FIRST,
    EEPROM_ADDR_LAST,
};
use crate::{HalError, Result};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Held stock DTB `snps,designware-i2c` controller register bases
/// (`fdt_cv1835_miner_emmc.dtb`, SHA-256 `5b62a37d`).
pub const CV1835_DTB_I2C_BASES: [u64; 4] = [0x0400_0000, 0x0402_0000, 0x0403_0000, 0x0404_0000];
pub const CV1835_DTB_I2C_REG_SIZE: u64 = 0x1000;
pub const CV1835_I2C_COMPATIBLE: &[u8] = b"snps,designware-i2c";

pub const CV1835_PIC1704_ADDR: u8 = 0x20;
pub const CV1835_PSU_ADDR: u8 = 0x10;
pub const CV1835_HYDRO_MUX_FIRST_ADDR: u8 = 0x70;
pub const CV1835_HYDRO_TMP451_ADDR: u8 = 0x4C;

/// Linux `I2C_SLAVE` ioctl (0x0703, safe non-forcing variant).
const I2C_SLAVE_IOCTL: libc::c_ulong = 0x0703;

fn i2c_err(bus: u8, addr: u8, detail: impl Into<String>) -> HalError {
    HalError::I2c {
        bus,
        addr,
        detail: detail.into(),
    }
}

fn i2c_refused(bus: u8, addr: u8, detail: impl Into<String>) -> HalError {
    HalError::I2cEndpointRefused {
        bus,
        addr,
        detail: detail.into(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CvI2cAdapterBinding {
    pub bus_index: u8,
    pub dev_path: PathBuf,
    pub of_node_path: PathBuf,
    pub reg_base: u64,
    pub reg_size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CvPsuKind {
    Apw12,
    Apw12OrApw17,
    Apw11Air,
    Apw11Hydro,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CvSubtypePowerProfile {
    Bhb42xxxPic1704,
    Bhb56xxxNoPic,
    Bhb6870xT21,
    H6hb70701Hydro,
}

impl CvSubtypePowerProfile {
    /// Classify from an exact observed `/etc/subtype` string. Never guesses or
    /// inherits across hashboard families.
    pub fn from_subtype(subtype: &str) -> Result<Self> {
        match subtype.trim() {
            "CVCtrl_BHB42XXX" => Ok(Self::Bhb42xxxPic1704),
            "CVCtrl_BHB56XXX" => Ok(Self::Bhb56xxxNoPic),
            "CVCtrl_BHB6870X" => Ok(Self::Bhb6870xT21),
            "CVCtrl_H6HB70701" => Ok(Self::H6hb70701Hydro),
            other => Err(i2c_refused(
                0xFF,
                0,
                format!(
                    "CV1835 unknown /etc/subtype {other:?}; refusing to inherit power/I2C profile"
                ),
            )),
        }
    }

    pub const fn subtype_name(self) -> &'static str {
        match self {
            Self::Bhb42xxxPic1704 => "CVCtrl_BHB42XXX",
            Self::Bhb56xxxNoPic => "CVCtrl_BHB56XXX",
            Self::Bhb6870xT21 => "CVCtrl_BHB6870X",
            Self::H6hb70701Hydro => "CVCtrl_H6HB70701",
        }
    }

    pub const fn pic1704_addr(self) -> Option<u8> {
        match self {
            Self::Bhb42xxxPic1704 => Some(CV1835_PIC1704_ADDR),
            Self::Bhb56xxxNoPic | Self::Bhb6870xT21 | Self::H6hb70701Hydro => None,
        }
    }

    pub const fn psu_addr(self) -> u8 {
        CV1835_PSU_ADDR
    }

    pub const fn psu_kind(self) -> CvPsuKind {
        match self {
            Self::Bhb42xxxPic1704 => CvPsuKind::Apw12,
            Self::Bhb56xxxNoPic => CvPsuKind::Apw12OrApw17,
            Self::Bhb6870xT21 => CvPsuKind::Apw11Air,
            Self::H6hb70701Hydro => CvPsuKind::Apw11Hydro,
        }
    }
}

fn dt_status_is_enabled(of_node: &Path) -> Result<bool> {
    match fs::read(of_node.join("status")) {
        Ok(bytes) => {
            let trimmed = bytes.split(|&b| b == 0).next().unwrap_or(&[]);
            Ok(trimmed == b"okay" || trimmed == b"ok")
        }
        // In Device Tree, an absent `status` property means "okay" (matches
        // held stock `fdt_cv1835_miner_emmc.dtb` `/i2c@04000000..04040000`).
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(i2c_err(
            0xFF,
            0,
            format!("failed to read DT status for {}: {e}", of_node.display()),
        )),
    }
}

fn resolve_nearest_of_node(sysfs_root: &Path, start: &Path) -> Result<Option<PathBuf>> {
    let devices_root = fs::canonicalize(sysfs_root.join("devices")).ok();
    let mut candidates = Vec::new();
    candidates.push(start.join("device"));
    candidates.push(start.to_path_buf());
    for ancestor in start.ancestors().skip(1) {
        if let Some(ref dev_root) = devices_root {
            if !ancestor.starts_with(dev_root) {
                break;
            }
        } else if !ancestor.starts_with(sysfs_root) {
            break;
        }
        candidates.push(ancestor.to_path_buf());
    }
    for dir in candidates {
        let link = dir.join("of_node");
        match fs::symlink_metadata(&link) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(i2c_err(
                    0xFF,
                    0,
                    format!("failed inspecting DT of_node {}: {e}", link.display()),
                ));
            }
            Ok(_) => {
                let resolved = fs::canonicalize(&link).map_err(|_| {
                    i2c_err(0xFF, 0, format!("dangling DT of_node binding at {}", link.display()))
                })?;
                if !resolved.starts_with(sysfs_root) {
                    return Err(i2c_refused(
                        0xFF,
                        0,
                        format!("DT of_node {} escapes sysfs root", link.display()),
                    ));
                }
                return Ok(Some(resolved));
            }
        }
    }
    Ok(None)
}

/// Discover CV1835 DesignWare I2C adapters dynamically from Linux sysfs DT
/// `of_node` bindings (`i2c@04000000..04040000`). Never guesses hardcoded bus
/// numbers and fails closed cleanly if zero valid adapters are probed.
pub fn discover_cv1835_i2c_adapters(
    sysfs_root: &Path,
    dev_root: &Path,
) -> Result<Vec<CvI2cAdapterBinding>> {
    let canonical_sys = fs::canonicalize(sysfs_root).map_err(|e| {
        i2c_err(
            0xFF,
            0,
            format!(
                "CV1835 I2C discovery sysfs root {} unreadable: {e}",
                sysfs_root.display()
            ),
        )
    })?;
    let adapter_class = canonical_sys.join("class/i2c-adapter");
    let entries = fs::read_dir(&adapter_class).map_err(|e| {
        i2c_err(
            0xFF,
            0,
            format!(
                "CV1835 I2C adapter class {} unavailable (fail-closed; no hardcoded /dev/i2c-N guess): {e}",
                adapter_class.display()
            ),
        )
    })?;

    let mut bindings = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            i2c_err(0xFF, 0, format!("CV1835 I2C adapter class enumeration failed: {e}"))
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(bus_str) = name_str.strip_prefix("i2c-") else {
            continue;
        };
        let Ok(bus_index) = bus_str.parse::<u8>() else {
            continue;
        };

        let resolved_adapter = fs::canonicalize(entry.path()).map_err(|e| {
            i2c_err(
                bus_index,
                0,
                format!(
                    "CV1835 I2C adapter {} failed canonicalization: {e}",
                    entry.path().display()
                ),
            )
        })?;
        if !resolved_adapter.starts_with(&canonical_sys) {
            return Err(i2c_refused(
                bus_index,
                0,
                format!("CV1835 I2C adapter {} escapes sysfs root", name_str),
            ));
        }

        let Some(of_node) = resolve_nearest_of_node(&canonical_sys, &resolved_adapter)? else {
            continue;
        };
        let compatible = fs::read(of_node.join("compatible")).unwrap_or_default();
        if !compatible
            .split(|&b| b == 0)
            .any(|c| c == CV1835_I2C_COMPATIBLE)
        {
            continue;
        }
        if !dt_status_is_enabled(&of_node)? {
            continue;
        }
        let reg = fs::read(of_node.join("reg")).map_err(|e| {
            i2c_err(
                bus_index,
                0,
                format!(
                    "CV1835 I2C DT node {} missing reg property: {e}",
                    of_node.display()
                ),
            )
        })?;
        if reg.len() != 16 {
            return Err(i2c_err(
                bus_index,
                0,
                format!(
                    "CV1835 I2C DT node {} has invalid reg length {} (expected 16 bytes for 2+2 cells)",
                    of_node.display(),
                    reg.len()
                ),
            ));
        }
        let reg_base = u64::from_be_bytes(reg[0..8].try_into().expect("8-byte slice"));
        let reg_size = u64::from_be_bytes(reg[8..16].try_into().expect("8-byte slice"));
        if !CV1835_DTB_I2C_BASES.contains(&reg_base) || reg_size != CV1835_DTB_I2C_REG_SIZE {
            continue;
        }

        let dev_path = dev_root.join(format!("i2c-{bus_index}"));
        if !dev_path.exists() {
            return Err(i2c_err(
                bus_index,
                0,
                format!(
                    "CV1835 DT-bound I2C controller 0x{reg_base:08X} -> i2c-{bus_index} has no device node at {}",
                    dev_path.display()
                ),
            ));
        }

        if bindings
            .iter()
            .any(|existing: &CvI2cAdapterBinding| existing.reg_base == reg_base)
        {
            return Err(i2c_err(
                bus_index,
                0,
                format!(
                    "duplicate DT I2C adapter binding for controller base 0x{reg_base:08X}"
                ),
            ));
        }

        bindings.push(CvI2cAdapterBinding {
            bus_index,
            dev_path,
            of_node_path: of_node,
            reg_base,
            reg_size,
        });
    }

    if bindings.is_empty() {
        return Err(i2c_err(
            0xFF,
            0,
            "no CV1835 snps,designware-i2c adapters probed under DT i2c@04000000..04040000 (fail-closed; no hardcoded /dev/i2c-N)",
        ));
    }

    bindings.sort_by_key(|b| (b.reg_base, b.bus_index));
    Ok(bindings)
}

/// Resolve one specific CV1835 I2C controller base (`0x0400_0000..0x0404_0000`)
/// from dynamically discovered DT bindings, failing closed if absent.
pub fn resolve_adapter_for_base<'a>(
    bindings: &'a [CvI2cAdapterBinding],
    reg_base: u64,
) -> Result<&'a CvI2cAdapterBinding> {
    if !CV1835_DTB_I2C_BASES.contains(&reg_base) {
        return Err(i2c_refused(
            0xFF,
            0,
            format!("0x{reg_base:08X} is not a held CV1835 DTB I2C controller base"),
        ));
    }
    bindings
        .iter()
        .find(|b| b.reg_base == reg_base)
        .ok_or_else(|| {
            i2c_err(
                0xFF,
                0,
                format!(
                    "CV1835 I2C controller 0x{reg_base:08X} is not probed in Linux DT/sysfs (refusing bus guess)"
                ),
            )
        })
}

/// Low-level I2C transfer seam behind [`CvGuardedI2c`].
pub trait CvI2cTransport: Send + Sync {
    fn raw_read(&self, addr_7bit: u8, buf: &mut [u8]) -> Result<usize>;
    fn raw_write(&self, addr_7bit: u8, data: &[u8]) -> Result<usize>;
    /// Strictly bounded read-only EEPROM prefix read (1-byte register offset
    /// select followed by read; never sends write payload bytes).
    fn raw_read_eeprom_at(&self, addr_7bit: u8, offset: u8, buf: &mut [u8]) -> Result<usize>;
}

/// Real Linux `/dev/i2c-<N>` transport bound to a DT-verified adapter.
pub struct LinuxCvI2cTransport {
    bus_index: u8,
    dev_path: PathBuf,
}

impl LinuxCvI2cTransport {
    pub fn from_binding(binding: &CvI2cAdapterBinding) -> Self {
        Self {
            bus_index: binding.bus_index,
            dev_path: binding.dev_path.clone(),
        }
    }

    fn open_for_slave(&self, addr_7bit: u8) -> Result<std::fs::File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.dev_path)
            .map_err(|e| {
                i2c_err(
                    self.bus_index,
                    addr_7bit,
                    format!("CV1835 open {} failed: {e}", self.dev_path.display()),
                )
            })?;
        #[cfg(target_env = "musl")]
        let req = I2C_SLAVE_IOCTL as libc::c_int;
        #[cfg(not(target_env = "musl"))]
        let req = I2C_SLAVE_IOCTL;
        // SAFETY: `file` is a live owned descriptor; I2C_SLAVE takes an integer address.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), req, libc::c_ulong::from(addr_7bit)) };
        if rc < 0 {
            return Err(i2c_err(
                self.bus_index,
                addr_7bit,
                format!(
                    "CV1835 I2C_SLAVE(0x{addr_7bit:02X}) on {} failed: {}",
                    self.dev_path.display(),
                    std::io::Error::last_os_error()
                ),
            ));
        }
        Ok(file)
    }
}

impl CvI2cTransport for LinuxCvI2cTransport {
    fn raw_read(&self, addr_7bit: u8, buf: &mut [u8]) -> Result<usize> {
        let mut file = self.open_for_slave(addr_7bit)?;
        file.read(buf).map_err(|e| {
            i2c_err(
                self.bus_index,
                addr_7bit,
                format!("CV1835 I2C read on {} failed: {e}", self.dev_path.display()),
            )
        })
    }

    fn raw_write(&self, addr_7bit: u8, data: &[u8]) -> Result<usize> {
        let mut file = self.open_for_slave(addr_7bit)?;
        file.write(data).map_err(|e| {
            i2c_err(
                self.bus_index,
                addr_7bit,
                format!("CV1835 I2C write on {} failed: {e}", self.dev_path.display()),
            )
        })
    }

    fn raw_read_eeprom_at(&self, addr_7bit: u8, offset: u8, buf: &mut [u8]) -> Result<usize> {
        let mut file = self.open_for_slave(addr_7bit)?;
        file.write_all(&[offset]).map_err(|e| {
            i2c_err(
                self.bus_index,
                addr_7bit,
                format!("CV1835 EEPROM read pointer @{offset:#04x} failed: {e}"),
            )
        })?;
        file.read(buf).map_err(|e| {
            i2c_err(
                self.bus_index,
                addr_7bit,
                format!("CV1835 EEPROM read @{offset:#04x} failed: {e}"),
            )
        })
    }
}

fn guard_err(bus: u8, addr: u8, err: I2cGuardError) -> HalError {
    i2c_refused(bus, addr, format!("CV1835 I2C safety guard denied operation: {err:?}"))
}

/// Guarded CV1835 I2C & PSU/PIC bus owner.
/// Every transfer passes through [`check_i2c_operation`] before touching the
/// underlying transport.
pub struct CvGuardedI2c<T: CvI2cTransport> {
    binding: CvI2cAdapterBinding,
    profile: Option<CvSubtypePowerProfile>,
    transport: T,
}

impl<T: CvI2cTransport> CvGuardedI2c<T> {
    /// Create a pre-identity guarded bus (blocks ALL I2C probes until exact
    /// subtype classification is bound via [`Self::bind_classified_subtype`]).
    pub fn new_unclassified(binding: CvI2cAdapterBinding, transport: T) -> Self {
        Self {
            binding,
            profile: None,
            transport,
        }
    }

    /// Create an already-classified guarded bus for one verified subtype.
    pub fn new_classified(
        binding: CvI2cAdapterBinding,
        profile: CvSubtypePowerProfile,
        transport: T,
    ) -> Self {
        Self {
            binding,
            profile: Some(profile),
            transport,
        }
    }

    pub fn binding(&self) -> &CvI2cAdapterBinding {
        &self.binding
    }

    pub fn profile(&self) -> Option<CvSubtypePowerProfile> {
        self.profile
    }

    pub fn is_identity_classified(&self) -> bool {
        self.profile.is_some()
    }

    /// Bind an exact classified `/etc/subtype` profile once identity is known.
    pub fn bind_classified_subtype(&mut self, subtype: &str) -> Result<CvSubtypePowerProfile> {
        let profile = CvSubtypePowerProfile::from_subtype(subtype)?;
        self.profile = Some(profile);
        Ok(profile)
    }

    pub fn read(&self, addr_7bit: u8, buf: &mut [u8]) -> Result<usize> {
        check_i2c_operation(self.is_identity_classified(), false, addr_7bit)
            .map_err(|e| guard_err(self.binding.bus_index, addr_7bit, e))?;
        self.transport.raw_read(addr_7bit, buf)
    }

    /// Guarded write. Unconditionally refuses pre-identity probes AND any write
    /// to EEPROM `0x50..=0x57`.
    pub fn write(&self, addr_7bit: u8, data: &[u8]) -> Result<usize> {
        check_i2c_operation(self.is_identity_classified(), true, addr_7bit)
            .map_err(|e| guard_err(self.binding.bus_index, addr_7bit, e))?;
        self.transport.raw_write(addr_7bit, data)
    }

    /// Read-only hashboard EEPROM access (`0x50..=0x57`, strictly after
    /// identity classification, bounded to <= 256 bytes).
    pub fn read_eeprom_readonly(&self, addr_7bit: u8, offset: u8, buf: &mut [u8]) -> Result<usize> {
        if !(EEPROM_ADDR_FIRST..=EEPROM_ADDR_LAST).contains(&addr_7bit) {
            return Err(i2c_refused(
                self.binding.bus_index,
                addr_7bit,
                format!("address 0x{addr_7bit:02X} is outside EEPROM range 0x50..=0x57"),
            ));
        }
        if buf.is_empty() || buf.len() > 256 {
            return Err(i2c_refused(
                self.binding.bus_index,
                addr_7bit,
                "EEPROM read length must be in 1..=256 bytes",
            ));
        }
        check_i2c_operation(self.is_identity_classified(), false, addr_7bit)
            .map_err(|e| guard_err(self.binding.bus_index, addr_7bit, e))?;
        self.transport.raw_read_eeprom_at(addr_7bit, offset, buf)
    }

    /// Guarded PIC1704 transaction at `0x20` (`CVCtrl_BHB42XXX` ONLY).
    /// Refuses `fw=0x86` voltage writes, short-form voltage setpoints, RESET,
    /// and any call on non-PIC subtypes (`BHB56XXX`, `BHB6870X`, `H6HB70701`).
    pub fn pic1704_transfer(
        &self,
        fw_version: u8,
        op: PicOperation,
        tx: &[u8],
        rx: &mut [u8],
    ) -> Result<usize> {
        let Some(profile) = self.profile else {
            return Err(guard_err(
                self.binding.bus_index,
                CV1835_PIC1704_ADDR,
                I2cGuardError::PreIdentityProbeDenied(CV1835_PIC1704_ADDR),
            ));
        };
        let Some(pic_addr) = profile.pic1704_addr() else {
            return Err(i2c_refused(
                self.binding.bus_index,
                CV1835_PIC1704_ADDR,
                format!(
                    "CV1835 subtype {} does not own a PIC1704 controller at 0x20",
                    profile.subtype_name()
                ),
            ));
        };
        check_pic1704_operation(fw_version, op)
            .map_err(|e| guard_err(self.binding.bus_index, pic_addr, e))?;
        let is_write = matches!(
            op,
            PicOperation::SetVoltage | PicOperation::ShortFormSetVoltage | PicOperation::Reset
        );
        check_i2c_operation(true, is_write, pic_addr)
            .map_err(|e| guard_err(self.binding.bus_index, pic_addr, e))?;
        if !tx.is_empty() {
            self.transport.raw_write(pic_addr, tx)?;
        }
        if rx.is_empty() {
            Ok(0)
        } else {
            self.transport.raw_read(pic_addr, rx)
        }
    }

    /// Guarded PSU command at `0x10` (APW12 for `BHB42XXX`, APW12/APW17 for
    /// `BHB56XXX`, APW11 for `BHB6870X` and `H6HB70701` hydro).
    pub fn psu_command(&self, tx: &[u8], rx: &mut [u8]) -> Result<(CvPsuKind, usize)> {
        let Some(profile) = self.profile else {
            return Err(guard_err(
                self.binding.bus_index,
                CV1835_PSU_ADDR,
                I2cGuardError::PreIdentityProbeDenied(CV1835_PSU_ADDR),
            ));
        };
        let addr = profile.psu_addr();
        check_i2c_operation(true, !tx.is_empty(), addr)
            .map_err(|e| guard_err(self.binding.bus_index, addr, e))?;
        if !tx.is_empty() {
            self.transport.raw_write(addr, tx)?;
        }
        let read_n = if rx.is_empty() {
            0
        } else {
            self.transport.raw_read(addr, rx)?
        };
        Ok((profile.psu_kind(), read_n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    struct ScratchSysfs {
        root: PathBuf,
        sys: PathBuf,
        dev: PathBuf,
    }
    impl ScratchSysfs {
        fn new() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "cv1835-i2c-test-{}-{n}",
                std::process::id()
            ));
            let sys = root.join("sys");
            let dev = root.join("dev");
            fs::create_dir_all(sys.join("class/i2c-adapter")).unwrap();
            fs::create_dir_all(sys.join("firmware/devicetree/base")).unwrap();
            fs::create_dir_all(&dev).unwrap();
            Self { root, sys, dev }
        }

        fn add_adapter(
            &self,
            bus_index: u8,
            node_name: &str,
            compatible: &[u8],
            reg_base: u64,
            status: Option<&[u8]>,
            create_dev_node: bool,
        ) {
            let dt_node = self.sys.join("firmware/devicetree/base").join(node_name);
            fs::create_dir_all(&dt_node).unwrap();
            fs::write(dt_node.join("compatible"), compatible).unwrap();
            let reg = [
                reg_base.to_be_bytes(),
                CV1835_DTB_I2C_REG_SIZE.to_be_bytes(),
            ]
            .concat();
            fs::write(dt_node.join("reg"), reg).unwrap();
            if let Some(st) = status {
                fs::write(dt_node.join("status"), st).unwrap();
            }
            let platform_dev = self
                .sys
                .join("devices/platform")
                .join(format!("{reg_base:08x}.i2c"));
            let adapter_dir = platform_dev.join(format!("i2c-{bus_index}"));
            fs::create_dir_all(&adapter_dir).unwrap();
            symlink(&dt_node, platform_dev.join("of_node")).unwrap();
            symlink(
                &adapter_dir,
                self.sys
                    .join("class/i2c-adapter")
                    .join(format!("i2c-{bus_index}")),
            )
            .unwrap();
            if create_dev_node {
                fs::write(self.dev.join(format!("i2c-{bus_index}")), b"").unwrap();
            }
        }
    }
    impl Drop for ScratchSysfs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[derive(Default)]
    struct MockI2cTransport {
        events: Mutex<Vec<(&'static str, u8, Vec<u8>)>>,
    }
    impl CvI2cTransport for MockI2cTransport {
        fn raw_read(&self, addr_7bit: u8, buf: &mut [u8]) -> Result<usize> {
            buf.fill(0xA5);
            self.events
                .lock()
                .unwrap()
                .push(("read", addr_7bit, buf.to_vec()));
            Ok(buf.len())
        }
        fn raw_write(&self, addr_7bit: u8, data: &[u8]) -> Result<usize> {
            self.events
                .lock()
                .unwrap()
                .push(("write", addr_7bit, data.to_vec()));
            Ok(data.len())
        }
        fn raw_read_eeprom_at(&self, addr_7bit: u8, offset: u8, buf: &mut [u8]) -> Result<usize> {
            buf.fill(0x5A);
            self.events
                .lock()
                .unwrap()
                .push(("eeprom_read", addr_7bit, vec![offset]));
            Ok(buf.len())
        }
    }

    #[test]
    fn dynamic_dt_i2c_discovery_resolves_non_hardcoded_bus_indices_and_fails_closed() {
        let scratch = ScratchSysfs::new();
        // Empty adapter directory fails closed (never guesses /dev/i2c-0).
        assert!(discover_cv1835_i2c_adapters(&scratch.sys, &scratch.dev).is_err());

        // Populate non-zero bus indices (3 and 7) + one disabled + one non-CV controller.
        scratch.add_adapter(3, "i2c@04000000", b"snps,designware-i2c\0", 0x0400_0000, None, true);
        scratch.add_adapter(
            7,
            "i2c@04040000",
            b"snps,designware-i2c\0",
            0x0404_0000,
            Some(b"okay\0"),
            true,
        );
        scratch.add_adapter(
            2,
            "i2c@04020000",
            b"snps,designware-i2c\0",
            0x0402_0000,
            Some(b"disabled\0"),
            true,
        );
        scratch.add_adapter(
            0,
            "i2c@0500d000",
            b"snps,designware-i2c\0",
            0x0500_D000,
            None,
            true,
        );

        let found = discover_cv1835_i2c_adapters(&scratch.sys, &scratch.dev).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].reg_base, 0x0400_0000);
        assert_eq!(found[0].bus_index, 3);
        assert_eq!(found[1].reg_base, 0x0404_0000);
        assert_eq!(found[1].bus_index, 7);

        // Resolving unprobed/disabled controller fails closed.
        assert!(resolve_adapter_for_base(&found, 0x0402_0000).is_err());
        assert!(resolve_adapter_for_base(&found, 0x0403_0000).is_err());
        assert!(resolve_adapter_for_base(&found, 0x0500_D000).is_err());
        assert_eq!(resolve_adapter_for_base(&found, 0x0400_0000).unwrap().bus_index, 3);

        // Missing /dev/i2c-N node fails closed cleanly.
        let missing_dev = ScratchSysfs::new();
        missing_dev.add_adapter(4, "i2c@04000000", b"snps,designware-i2c\0", 0x0400_0000, None, false);
        assert!(discover_cv1835_i2c_adapters(&missing_dev.sys, &missing_dev.dev).is_err());
    }

    #[test]
    fn guarded_i2c_enforces_pre_identity_veto_eeprom_write_deny_and_subtype_routing() {
        let binding = CvI2cAdapterBinding {
            bus_index: 3,
            dev_path: PathBuf::from("/dev/i2c-3"),
            of_node_path: PathBuf::from("/sys/firmware/devicetree/base/i2c@04000000"),
            reg_base: 0x0400_0000,
            reg_size: 0x1000,
        };
        let mut bus = CvGuardedI2c::new_unclassified(binding.clone(), MockI2cTransport::default());
        let mut buf = [0u8; 4];

        // Pre-identity probes MUST fail with ZERO underlying transfers.
        for addr in [0x10u8, 0x20, 0x48, 0x50, 0x55, 0x57] {
            assert!(bus.read(addr, &mut buf).is_err());
            assert!(bus.write(addr, &[0x01]).is_err());
        }
        assert!(bus.pic1704_transfer(0x85, PicOperation::ReadVersion, &[1], &mut buf).is_err());
        assert!(bus.psu_command(&[1], &mut buf).is_err());
        assert!(bus.transport.events.lock().unwrap().is_empty());

        // Unknown subtype refuses classification.
        assert!(bus.bind_classified_subtype("CVCtrl_UNKNOWN").is_err());

        // Classify BHB42XXX -> PIC1704@0x20 + APW12@0x10.
        assert_eq!(
            bus.bind_classified_subtype("CVCtrl_BHB42XXX").unwrap(),
            CvSubtypePowerProfile::Bhb42xxxPic1704
        );
        // Every EEPROM 0x50..=0x57 write MUST be denied with zero backend writes.
        for addr in EEPROM_ADDR_FIRST..=EEPROM_ADDR_LAST {
            assert!(bus.write(addr, &[0x00, 0xFF]).is_err());
        }
        assert!(bus.transport.events.lock().unwrap().is_empty());
        // Read-only EEPROM read succeeds after classification.
        assert_eq!(bus.read_eeprom_readonly(0x50, 0, &mut buf).unwrap(), 4);

        // PIC1704 fw=0x86 voltage write, short-form, and reset MUST be refused.
        assert!(bus.pic1704_transfer(0x86, PicOperation::SetVoltage, &[1], &mut []).is_err());
        assert!(bus.pic1704_transfer(0x85, PicOperation::ShortFormSetVoltage, &[1], &mut []).is_err());
        assert!(bus.pic1704_transfer(0x85, PicOperation::Reset, &[1], &mut []).is_err());
        // Valid PIC1704 read/set (non-0x86) succeeds.
        assert_eq!(
            bus.pic1704_transfer(0x85, PicOperation::SetVoltage, &[0x55, 0xAA], &mut buf).unwrap(),
            4
        );

        // BHB56XXX -> APW12/APW17@0x10, NO PIC1704!
        let bhb56 = CvGuardedI2c::new_classified(
            binding.clone(),
            CvSubtypePowerProfile::Bhb56xxxNoPic,
            MockI2cTransport::default(),
        );
        assert!(bhb56.pic1704_transfer(0x85, PicOperation::ReadVersion, &[1], &mut buf).is_err());
        let (kind, n) = bhb56.psu_command(&[0x55, 0xAA, 0x04, 0x02], &mut buf).unwrap();
        assert_eq!((kind, n), (CvPsuKind::Apw12OrApw17, 4));

        // BHB6870X -> APW11Air@0x10; H6HB70701 -> APW11Hydro@0x10.
        let t21 = CvGuardedI2c::new_classified(
            binding.clone(),
            CvSubtypePowerProfile::Bhb6870xT21,
            MockI2cTransport::default(),
        );
        assert_eq!(t21.psu_command(&[0x01], &mut buf).unwrap().0, CvPsuKind::Apw11Air);
        let hydro = CvGuardedI2c::new_classified(
            binding,
            CvSubtypePowerProfile::H6hb70701Hydro,
            MockI2cTransport::default(),
        );
        assert_eq!(hydro.psu_command(&[0x01], &mut buf).unwrap().0, CvPsuKind::Apw11Hydro);
    }
}
