// SPDX-License-Identifier: GPL-3.0-only
//! Sophgo CV1835 sysfs `/sys/class/gpio` owner and S37 pinmux allowlist guard.
//!
//! Only the 9 verified S37bitmainer_setup GPIO pins (`412`, `427`, `429`, `431`,
//! `433`, `434`, `435`, `459`, `461`) and the 23+4 verified S37 pinctrl writes
//! inside `pinctrl@3001000` (`0x0300_1000..0x0300_2000`) are admitted.
//!
//! Hard brick-prevention bans enforced unconditionally:
//! - `0x0300_5D00` and `0x0300_5D04` (`cvidaemon` UDP `run_reboot` registers)
//! - `0x0500_D000..=0x0501_FFFF` (contradicted dev-kit UART MMIO range)
//! - `0x43C0_0000..=0x43CF_FFFF` (contradicted Zynq FPGA register range; CV1835 has no FPGA)

use crate::platform::GpioAccess;
use crate::{HalError, Result};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Complete set of GPIOs exported by held stock `S37bitmainer_setup` builds
/// (`b09fcd17` / `5ef8441d`). No other GPIO number may be touched without new
/// bench/held-byte witness.
pub const S37_VERIFIED_GPIOS: [u32; 9] = [412, 427, 429, 431, 433, 434, 435, 459, 461];

/// Hash-board power-enable line (`CVCtrl_BHB42XXX` verified; BHB56XXX/BHB6870X
/// rail-cut readback remains bench-gated via explicit subtype confirmation).
pub const GPIO_PWR_EN: u32 = 412;

/// Per-chain ASIC reset lines (`chain 0..=3`, active-low per `s19j_init.c`:
/// `0` = reset asserted, `1` = released/running).
pub const GPIO_ASIC_RST: [u32; 4] = [427, 429, 431, 433];

/// Status LED lines exported by S37 (`434` = red, `435` = green).
pub const GPIO_LED_RED: u32 = 434;
pub const GPIO_LED_GREEN: u32 = 435;

/// Bit-bang/mux I2C lines exported by S37 (`459` = SCL, `461` = SDA).
pub const GPIO_I2C_SCL: u32 = 459;
pub const GPIO_I2C_SDA: u32 = 461;

/// Physical register window of `pinctrl@3001000` (`cvitek,pinctrl-cv1835`).
pub const PINCTRL_BASE: u32 = 0x0300_1000;
pub const PINCTRL_END_EXCLUSIVE: u32 = 0x0300_2000;

/// Explicitly banned brick-vector register addresses/windows.
pub const BANNED_CVIDAEMON_REBOOT_ADDRS: [u32; 2] = [0x0300_5D00, 0x0300_5D04];
pub const BANNED_DEVKIT_UART_MMAP_START: u32 = 0x0500_D000;
pub const BANNED_DEVKIT_UART_MMAP_END: u32 = 0x0501_FFFF;
pub const BANNED_FPGA_REG_START: u32 = 0x43C0_0000;
pub const BANNED_FPGA_REG_END: u32 = 0x43CF_FFFF;

/// Exact 23 S37 initialization pinmux writes inside `pinctrl@3001000`.
/// Excludes `cvidaemon`'s `0x0300_5D00/04` reboot writes permanently.
pub const S37_PINMUX_WRITES_23: [(u32, u32); 23] = [
    (0x0300_118C, 0x03),
    (0x0300_1198, 0x03),
    (0x0300_11B0, 0x03),
    (0x0300_106C, 0x07),
    (0x0300_105C, 0x07),
    (0x0300_11B8, 0x00),
    (0x0300_119C, 0x00),
    (0x0300_11A4, 0x00),
    (0x0300_11B4, 0x00),
    (0x0300_10D8, 0x00),
    (0x0300_10EC, 0x00),
    (0x0300_10C4, 0x00),
    (0x0300_10D4, 0x00),
    (0x0300_1188, 0x05),
    (0x0300_1190, 0x05),
    (0x0300_10CC, 0x07),
    (0x0300_10DC, 0x07),
    (0x0300_10E4, 0x01),
    (0x0300_10D0, 0x01),
    (0x0300_10A8, 0x02),
    (0x0300_10AC, 0x02),
    (0x0300_10B0, 0x02),
    (0x0300_10B4, 0x02),
];

/// Exact 4 S37 Schmitt-trigger pad writes inside `pinctrl@3001000`.
pub const S37_SCHMITT_WRITES_4: [(u32, u32); 4] = [
    (0x0300_1910, 0x320),
    (0x0300_1914, 0x320),
    (0x0300_1918, 0x320),
    (0x0300_191C, 0x320),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinmuxGuardError {
    RebootRegisterBanned(u32),
    ContradictedUartMmapBanned(u32),
    ContradictedFpgaRegisterBanned(u32),
    OutsideS37Allowlist { addr: u32, value: u32 },
}

impl std::fmt::Display for PinmuxGuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RebootRegisterBanned(addr) => write!(
                f,
                "CV1835 pinmux refuses banned cvidaemon reboot register 0x{addr:08X}"
            ),
            Self::ContradictedUartMmapBanned(addr) => write!(
                f,
                "CV1835 pinmux refuses contradicted dev-kit UART mmap address 0x{addr:08X}"
            ),
            Self::ContradictedFpgaRegisterBanned(addr) => write!(
                f,
                "CV1835 pinmux refuses contradicted FPGA register address 0x{addr:08X}"
            ),
            Self::OutsideS37Allowlist { addr, value } => write!(
                f,
                "CV1835 pinmux write 0x{addr:08X}=0x{value:08X} is outside the verified S37 allowlist"
            ),
        }
    }
}

impl std::error::Error for PinmuxGuardError {}

/// Validate a single CV1835 pinmux write against both explicit brick-vector
/// bans and the exact S37 (`23` pinmux + `4` Schmitt) allowlist.
pub fn validate_s37_pinmux_write(addr: u32, value: u32) -> std::result::Result<(), PinmuxGuardError> {
    if BANNED_CVIDAEMON_REBOOT_ADDRS.contains(&addr) {
        return Err(PinmuxGuardError::RebootRegisterBanned(addr));
    }
    if (BANNED_DEVKIT_UART_MMAP_START..=BANNED_DEVKIT_UART_MMAP_END).contains(&addr) {
        return Err(PinmuxGuardError::ContradictedUartMmapBanned(addr));
    }
    if (BANNED_FPGA_REG_START..=BANNED_FPGA_REG_END).contains(&addr) {
        return Err(PinmuxGuardError::ContradictedFpgaRegisterBanned(addr));
    }
    if addr < PINCTRL_BASE || addr >= PINCTRL_END_EXCLUSIVE {
        return Err(PinmuxGuardError::OutsideS37Allowlist { addr, value });
    }
    if S37_PINMUX_WRITES_23.contains(&(addr, value))
        || S37_SCHMITT_WRITES_4.contains(&(addr, value))
    {
        return Ok(());
    }
    Err(PinmuxGuardError::OutsideS37Allowlist { addr, value })
}

/// Validate an entire pinmux write sequence before any register access occurs.
pub fn validate_s37_pinmux_plan(writes: &[(u32, u32)]) -> std::result::Result<(), PinmuxGuardError> {
    for &(addr, value) in writes {
        validate_s37_pinmux_write(addr, value)?;
    }
    Ok(())
}

/// Canonical verified S37 pinmux replay sequence (23 pinmux writes, optionally
/// followed by the 4 Schmitt-trigger writes).
pub fn canonical_s37_pinmux_plan(include_schmitt: bool) -> Vec<(u32, u32)> {
    let mut plan = Vec::with_capacity(if include_schmitt { 27 } else { 23 });
    plan.extend_from_slice(&S37_PINMUX_WRITES_23);
    if include_schmitt {
        plan.extend_from_slice(&S37_SCHMITT_WRITES_4);
    }
    plan
}

/// Sink abstraction for verified S37 pinmux replay (enables deterministic host
/// verification without touching `/dev/mem`).
pub trait PinmuxSink {
    fn write_u32(&mut self, addr: u32, value: u32) -> io::Result<()>;
}

/// Pre-validate every entry in `writes` (all-or-nothing), then replay through `sink`.
pub fn replay_s37_pinmux(writes: &[(u32, u32)], sink: &mut impl PinmuxSink) -> Result<usize> {
    validate_s37_pinmux_plan(writes).map_err(|e| HalError::Gpio(e.to_string()))?;
    for &(addr, value) in writes {
        sink.write_u32(addr, value)
            .map_err(|e| HalError::Gpio(format!("CV1835 pinmux 0x{addr:08X} write failed: {e}")))?;
    }
    Ok(writes.len())
}

/// Return true iff `pin` is in the verified S37 export set.
pub const fn is_verified_s37_gpio(pin: u32) -> bool {
    matches!(pin, 412 | 427 | 429 | 431 | 433 | 434 | 435 | 459 | 461)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpioDirection {
    Out,
    In,
}

impl GpioDirection {
    const fn as_sysfs(self) -> &'static str {
        match self {
            Self::Out => "out",
            Self::In => "in",
        }
    }
}

/// Sysfs `/sys/class/gpio` owner restricted strictly to the 9 verified S37 pins.
#[derive(Debug, Clone)]
pub struct Cv1835SysfsGpio {
    sysfs_root: PathBuf,
    rail_cut_gpio_confirmed: bool,
}

impl Cv1835SysfsGpio {
    /// Construct an owner against the live Linux `/sys` root.
    /// `rail_cut_gpio_confirmed` must remain `false` for subtypes whose
    /// physical rail-cut GPIO readback has not yet been bench-witnessed.
    pub fn system(rail_cut_gpio_confirmed: bool) -> Result<Self> {
        Self::with_sysfs_root(PathBuf::from("/sys"), rail_cut_gpio_confirmed)
    }

    pub fn with_sysfs_root(sysfs_root: PathBuf, rail_cut_gpio_confirmed: bool) -> Result<Self> {
        if !sysfs_root.is_absolute() {
            return Err(HalError::Gpio(
                "CV1835 GPIO sysfs root must be an absolute path".into(),
            ));
        }
        Ok(Self {
            sysfs_root,
            rail_cut_gpio_confirmed,
        })
    }

    pub const fn rail_cut_gpio_confirmed(&self) -> bool {
        self.rail_cut_gpio_confirmed
    }

    fn require_verified_pin(pin: u32) -> Result<()> {
        if !is_verified_s37_gpio(pin) {
            return Err(HalError::Gpio(format!(
                "CV1835 GPIO {pin} is outside the verified S37 pin set {S37_VERIFIED_GPIOS:?}"
            )));
        }
        Ok(())
    }

    fn gpio_class_dir(&self) -> PathBuf {
        self.sysfs_root.join("class/gpio")
    }

    fn gpio_pin_dir(&self, pin: u32) -> PathBuf {
        self.gpio_class_dir().join(format!("gpio{pin}"))
    }

    fn write_sysfs_attr(path: &Path, content: &str) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| HalError::Gpio(format!("CV1835 GPIO open {} failed: {e}", path.display())))?;
        file.write_all(content.as_bytes())
            .map_err(|e| HalError::Gpio(format!("CV1835 GPIO write {} failed: {e}", path.display())))
    }

    fn read_sysfs_attr(path: &Path) -> Result<String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| HalError::Gpio(format!("CV1835 GPIO stat {} failed: {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(HalError::Gpio(format!(
                "CV1835 GPIO attribute {} must not be a symlink",
                path.display()
            )));
        }
        fs::read_to_string(path)
            .map_err(|e| HalError::Gpio(format!("CV1835 GPIO read {} failed: {e}", path.display())))
    }

    /// Export one verified S37 pin if its `gpio<N>` directory is not yet present.
    pub fn ensure_exported(&self, pin: u32) -> Result<()> {
        Self::require_verified_pin(pin)?;
        if self.gpio_pin_dir(pin).is_dir() {
            return Ok(());
        }
        let export = self.gpio_class_dir().join("export");
        Self::write_sysfs_attr(&export, &format!("{pin}\n"))
    }

    /// Configure direction for one verified S37 pin (`direction=out` matches S37).
    pub fn set_direction(&self, pin: u32, dir: GpioDirection) -> Result<()> {
        Self::require_verified_pin(pin)?;
        let path = self.gpio_pin_dir(pin).join("direction");
        Self::write_sysfs_attr(&path, &format!("{}\n", dir.as_sysfs()))
    }

    /// Read current digital level (`0` -> `false`, `1` -> `true`) of a verified S37 pin.
    pub fn read_pin(&self, pin: u32) -> Result<bool> {
        Self::require_verified_pin(pin)?;
        let raw = Self::read_sysfs_attr(&self.gpio_pin_dir(pin).join("value"))?;
        match raw.trim() {
            "0" => Ok(false),
            "1" => Ok(true),
            other => Err(HalError::Gpio(format!(
                "CV1835 GPIO {pin} returned unexpected value {other:?}"
            ))),
        }
    }

    /// Write a digital level to a verified S37 pin and verify readback matches.
    pub fn write_pin_verified(&self, pin: u32, high: bool) -> Result<()> {
        Self::require_verified_pin(pin)?;
        let path = self.gpio_pin_dir(pin).join("value");
        let text = if high { "1\n" } else { "0\n" };
        Self::write_sysfs_attr(&path, text)?;
        let observed = self.read_pin(pin)?;
        if observed != high {
            return Err(HalError::Gpio(format!(
                "CV1835 GPIO {pin} readback mismatch: requested {high}, observed {observed}"
            )));
        }
        Ok(())
    }

    /// Drive `GPIO_PWR_EN` (412) with readback verification. Enabling power is
    /// refused unless `rail_cut_gpio_confirmed` is explicitly true; disabling
    /// (safe-off, `enable = false`) is always permitted on verified `GPIO_PWR_EN`.
    pub fn set_power_enable_verified(&self, enable: bool) -> Result<()> {
        if enable && !self.rail_cut_gpio_confirmed {
            return Err(HalError::Gpio(
                "CV1835 rail-cut GPIO readback is unconfirmed for this subtype; refusing power enable".into(),
            ));
        }
        self.write_pin_verified(GPIO_PWR_EN, enable)
    }

    /// Assert (`assert_reset = true` -> write `0`) or release (`false` -> write `1`)
    /// reset on chain `0..=3` with readback verification.
    pub fn set_chain_reset_verified(&self, chain: u8, assert_reset: bool) -> Result<()> {
        let Some(&pin) = GPIO_ASIC_RST.get(usize::from(chain)) else {
            return Err(HalError::Gpio(format!(
                "CV1835 chain index {chain} out of range 0..=3"
            )));
        };
        // Per s19j_init.c active-low reset law: 0 = reset asserted, 1 = running.
        self.write_pin_verified(pin, !assert_reset)
    }
}

impl GpioAccess for Cv1835SysfsGpio {
    fn read_plug_detect(&self) -> [bool; 3] {
        // S37 exports only output pins; no plug-detect input GPIOs are verified
        // on CV1835 without bench witness. Fail closed to [false; 3].
        [false; 3]
    }

    fn set_board_reset(&self, chain: u8, assert_reset: bool) {
        if let Err(err) = self.set_chain_reset_verified(chain, assert_reset) {
            tracing::error!(chain, assert_reset, %err, "CV1835 chain reset GPIO write failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempSysfs(PathBuf);
    impl TempSysfs {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "cv1835-gpio-test-{}-{id}",
                std::process::id()
            ));
            let gpio = root.join("class/gpio");
            fs::create_dir_all(&gpio).unwrap();
            fs::write(gpio.join("export"), b"").unwrap();
            for pin in S37_VERIFIED_GPIOS {
                let pdir = gpio.join(format!("gpio{pin}"));
                fs::create_dir_all(&pdir).unwrap();
                fs::write(pdir.join("direction"), b"out\n").unwrap();
                fs::write(pdir.join("value"), b"0\n").unwrap();
            }
            Self(root)
        }
    }
    impl Drop for TempSysfs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct RecordingSink {
        writes: Vec<(u32, u32)>,
    }
    impl PinmuxSink for RecordingSink {
        fn write_u32(&mut self, addr: u32, value: u32) -> io::Result<()> {
            self.writes.push((addr, value));
            Ok(())
        }
    }

    #[test]
    fn s37_pinmux_plan_admits_verified_23_and_4_schmitt_and_bans_brick_vectors() {
        let mut sink = RecordingSink { writes: Vec::new() };
        let plan = canonical_s37_pinmux_plan(true);
        assert_eq!(plan.len(), 27);
        assert_eq!(replay_s37_pinmux(&plan, &mut sink).unwrap(), 27);
        assert_eq!(sink.writes, plan);

        // Banned cvidaemon UDP reboot registers MUST fail closed.
        for addr in BANNED_CVIDAEMON_REBOOT_ADDRS {
            assert_eq!(
                validate_s37_pinmux_write(addr, 0x4D47_4E35),
                Err(PinmuxGuardError::RebootRegisterBanned(addr))
            );
        }
        // Contradicted dev-kit UART mmap 0x0500D000..0x0501FFFF MUST fail closed.
        for addr in [0x0500_D000u32, 0x0500_E000, 0x0500_F000, 0x0501_0000] {
            assert_eq!(
                validate_s37_pinmux_write(addr, 0),
                Err(PinmuxGuardError::ContradictedUartMmapBanned(addr))
            );
        }
        // Contradicted FPGA 0x43C0xxxx registers MUST fail closed.
        for addr in [0x43C0_0000u32, 0x43C0_0020, 0x43C0_0088] {
            assert_eq!(
                validate_s37_pinmux_write(addr, 0),
                Err(PinmuxGuardError::ContradictedFpgaRegisterBanned(addr))
            );
        }
        // Unverified value on a valid pinctrl address MUST fail closed.
        assert_eq!(
            validate_s37_pinmux_write(0x0300_118C, 0xFF),
            Err(PinmuxGuardError::OutsideS37Allowlist {
                addr: 0x0300_118C,
                value: 0xFF
            })
        );
        // All-or-nothing: a bad tail entry must prevent ALL earlier writes.
        let mut bad_plan = vec![S37_PINMUX_WRITES_23[0], (0x0300_5D00, 0x4D47_4E35)];
        let mut sink2 = RecordingSink { writes: Vec::new() };
        assert!(replay_s37_pinmux(&bad_plan, &mut sink2).is_err());
        assert!(sink2.writes.is_empty());
        bad_plan[1] = (0x0500_D000, 0x01);
        assert!(replay_s37_pinmux(&bad_plan, &mut sink2).is_err());
        assert!(sink2.writes.is_empty());
    }

    #[test]
    fn sysfs_gpio_owner_restricts_to_s37_pins_and_enforces_rail_cut_gate() {
        let sys = TempSysfs::new();
        let unconfirmed = Cv1835SysfsGpio::with_sysfs_root(sys.0.clone(), false).unwrap();

        // All 9 verified S37 pins work with readback.
        for pin in S37_VERIFIED_GPIOS {
            unconfirmed.ensure_exported(pin).unwrap();
            unconfirmed.set_direction(pin, GpioDirection::Out).unwrap();
            unconfirmed.write_pin_verified(pin, true).unwrap();
            assert!(unconfirmed.read_pin(pin).unwrap());
            unconfirmed.write_pin_verified(pin, false).unwrap();
            assert!(!unconfirmed.read_pin(pin).unwrap());
        }

        // Unverified pins (Amlogic 437, Zynq 907, unexported 447/406) MUST fail closed.
        for foreign in [0u32, 406, 437, 447, 907, 999] {
            assert!(unconfirmed.ensure_exported(foreign).is_err());
            assert!(unconfirmed.read_pin(foreign).is_err());
            assert!(unconfirmed.write_pin_verified(foreign, false).is_err());
        }

        // Chain reset follows active-low convention (assert=0, release=1).
        unconfirmed.set_chain_reset_verified(0, true).unwrap();
        assert!(!unconfirmed.read_pin(427).unwrap());
        unconfirmed.set_chain_reset_verified(0, false).unwrap();
        assert!(unconfirmed.read_pin(427).unwrap());
        assert!(unconfirmed.set_chain_reset_verified(4, true).is_err());

        // Power enable refuses when rail_cut_gpio_confirmed=false; safe-off allowed.
        assert!(unconfirmed.set_power_enable_verified(true).is_err());
        unconfirmed.set_power_enable_verified(false).unwrap();

        let confirmed = Cv1835SysfsGpio::with_sysfs_root(sys.0.clone(), true).unwrap();
        confirmed.set_power_enable_verified(true).unwrap();
        assert!(confirmed.read_pin(GPIO_PWR_EN).unwrap());
        confirmed.set_power_enable_verified(false).unwrap();
        assert!(!confirmed.read_pin(GPIO_PWR_EN).unwrap());

        // Plug detect fails closed on unconfirmed inputs.
        assert_eq!(confirmed.read_plug_detect(), [false; 3]);
    }
}
