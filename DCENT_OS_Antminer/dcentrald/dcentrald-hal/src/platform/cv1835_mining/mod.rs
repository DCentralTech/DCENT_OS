// SPDX-License-Identifier: GPL-3.0-only
//! Concrete kernel-ABI Sophgo CV1835 HAL (`Cv1835Platform`).
//!
//! Gated strictly by:
//! 1. Exact held stock FDT (`fdt_cv1835_miner_emmc.dtb`, SHA-256 `5b62a37d`) +
//!    CV1835 child DT compatibles (`cvitek,cv1835-clk`, `cvitek,pinctrl-cv1835`,
//!    `cvitek,cv1835-emmc`).
//! 2. Absence of competing stock `uart_trans` kernel relay module.
//! 3. Exact selector/rail safety admission via [`safety_guard`] and dynamic
//!    DT `of_node` I2C adapter discovery via [`i2c_psu`] (zero hardcoded bus
//!    guesses; `Platform::open_i2c` fails closed so raw unguarded writes can
//!    never bypass EEPROM `0x50..=0x57` write-deny).
//! 4. Permanent retirement of contradicted brick vectors (`0x0500D000` devmem
//!    UART, `0x43C0xxxx` fake FPGA, `0x03005D00/04` reboot regs, `fip.bin`/
//!    `gpt.img`/`mmcblk0p1` overwrites).

pub mod gpio;
pub mod i2c_psu;
pub mod safety_guard;
pub mod supervisor;
pub mod tty;

use self::gpio::Cv1835SysfsGpio;
use self::i2c_psu::{
    discover_cv1835_i2c_adapters, resolve_adapter_for_base, CvGuardedI2c, CvI2cAdapterBinding,
    CvSubtypePowerProfile, LinuxCvI2cTransport,
};
use self::safety_guard::{
    audit_bm1362_write_stream, evaluate_selector_admission, HardwareAdmissionInput,
    SelectorAdmissionDecision,
};
use self::supervisor::{Cv1835SupervisorCustody, CvBenchConfirmationFlags, CvPrePowerFence};
use self::tty::{check_dtb, no_relay, CvBaud, OpenTty};
use crate::i2c::I2cBus;
use crate::platform::cv1835_retirement::cv1835_child_identity;
use crate::platform::cv_sysfs_fan::{CvFanProfile, CvSysfsFan};
use crate::platform::{
    BoardType, ChainAccess, FanAccess, GpioAccess, Platform, VoltageControllerKind,
};
use crate::serial::cv_tty_readback::CvChain;
use crate::{HalError, Result};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Maximum chain UART count declared by the stock DTB (`ttyS1..ttyS4`).
pub const CV1835_MAX_CHAINS: u8 = 4;

/// Configuration for constructing [`Cv1835Platform`].
#[derive(Clone, Debug)]
pub struct Cv1835PlatformConfig {
    pub sysfs_root: PathBuf,
    pub dev_root: PathBuf,
    pub board_target: String,
    pub subtype: String,
    pub chain_count: u8,
    pub enforce_bm1362_a6_guard: bool,
    pub fan_profile: Option<CvFanProfile>,
    pub bench_flags: CvBenchConfirmationFlags,
    pub off_limit_mv: u32,
}

impl Cv1835PlatformConfig {
    /// Fail-closed default configuration for a live Linux CV1835 host.
    pub fn for_system(
        board_target: impl Into<String>,
        subtype: impl Into<String>,
        chain_count: u8,
        enforce_bm1362_a6_guard: bool,
    ) -> Self {
        Self {
            sysfs_root: PathBuf::from("/sys"),
            dev_root: PathBuf::from("/dev"),
            board_target: board_target.into(),
            subtype: subtype.into(),
            chain_count,
            enforce_bm1362_a6_guard,
            fan_profile: None,
            bench_flags: CvBenchConfirmationFlags::default(),
            off_limit_mv: 100,
        }
    }
}

/// Kernel `/dev/ttyS1..4` chain transport enforcing BM1362 A6 (`0x2C`/`0x34`)
/// command-stream audit and live [`CvPrePowerFence`] revalidation.
pub struct Cv1835ChainAccess {
    tty: Mutex<OpenTty>,
    fence: CvPrePowerFence,
    enforce_bm1362_a6_guard: bool,
}

impl Cv1835ChainAccess {
    fn open(
        slot: CvChain,
        fence: CvPrePowerFence,
        enforce_bm1362_a6_guard: bool,
    ) -> Result<Self> {
        let open = OpenTty::open(slot, &fence)
            .map_err(|e| HalError::Platform(format!("CV1835 open {:?} failed: {e}", slot)))?;
        Ok(Self {
            tty: Mutex::new(open),
            fence,
            enforce_bm1362_a6_guard,
        })
    }

    /// Audit an 11-byte BM1362 register write command before wire transmission.
    fn audit_command_if_required(&self, data: &[u8]) -> Result<()> {
        if !self.enforce_bm1362_a6_guard {
            return Ok(());
        }
        // Only register write frames (0x41 / 0x51, len 11) are checked by the
        // BM1362 A6 0x2C/0x34 write prohibition; read/chain-inactive frames pass.
        if data.len() == 11 && data[0] == 0x55 && data[1] == 0xAA && (data[2] == 0x41 || data[2] == 0x51) {
            audit_bm1362_write_stream(&[data]).map_err(|v| {
                HalError::Platform(format!(
                    "CV1835 BM1362 A6 guard refused forbidden UART write frame: {v:?}"
                ))
            })?;
        }
        Ok(())
    }
}

impl ChainAccess for Cv1835ChainAccess {
    fn send_command(&self, data: &[u8]) -> Result<()> {
        self.audit_command_if_required(data)?;
        let mut tty = self
            .tty
            .lock()
            .map_err(|_| HalError::Platform("CV1835 chain tty mutex poisoned".into()))?;
        tty.write_all_checked(&self.fence, data)
            .map_err(|e| HalError::Platform(format!("CV1835 send_command failed: {e}")))
    }

    fn read_response(&self, buf: &mut [u8]) -> Result<usize> {
        let mut tty = self
            .tty
            .lock()
            .map_err(|_| HalError::Platform("CV1835 chain tty mutex poisoned".into()))?;
        tty.read_checked(&self.fence, buf)
            .map_err(|e| HalError::Platform(format!("CV1835 read_response failed: {e}")))
    }

    fn send_work(&self, data: &[u8]) -> Result<()> {
        let mut tty = self
            .tty
            .lock()
            .map_err(|_| HalError::Platform("CV1835 chain tty mutex poisoned".into()))?;
        tty.write_all_checked(&self.fence, data)
            .map_err(|e| HalError::Platform(format!("CV1835 send_work failed: {e}")))
    }

    fn read_nonce(&self, buf: &mut [u8]) -> Result<usize> {
        let mut tty = self
            .tty
            .lock()
            .map_err(|_| HalError::Platform("CV1835 chain tty mutex poisoned".into()))?;
        tty.read_checked(&self.fence, buf)
            .map_err(|e| HalError::Platform(format!("CV1835 read_nonce failed: {e}")))
    }

    fn set_baud(&self, baud: u32) -> Result<()> {
        let cv_baud = match baud {
            115_200 => CvBaud::Enumeration115200,
            937_500 => CvBaud::Stock937500,
            3_125_000 => CvBaud::Requested3125000,
            other => {
                return Err(HalError::Platform(format!(
                    "CV1835 refuses unsupported baud rate {other} (allowed: 115200, 937500, 3125000)"
                )));
            }
        };
        let tty = self
            .tty
            .lock()
            .map_err(|_| HalError::Platform("CV1835 chain tty mutex poisoned".into()))?;
        tty.configure_baud(cv_baud, &self.fence)
            .map(|_| ())
            .map_err(|e| HalError::Platform(format!("CV1835 set_baud({baud}) failed: {e}")))
    }

    fn wait_for_nonce(&self) -> Result<()> {
        std::thread::sleep(std::time::Duration::from_millis(2));
        Ok(())
    }
}

/// Concrete Sophgo CV1835 platform owner gated by exact stock FDT (`5b62a37d`),
/// CV1835 DT child identities, absence of stock `uart_trans`, subtype power
/// profile classification, and safe rail admission.
pub struct Cv1835Platform {
    config: Cv1835PlatformConfig,
    power_profile: CvSubtypePowerProfile,
    admission: SelectorAdmissionDecision,
    i2c_bindings: Vec<CvI2cAdapterBinding>,
    supervisor: Mutex<Cv1835SupervisorCustody>,
}

impl Cv1835Platform {
    /// Verify stock FDT (`5b62a37d`) + CV1835 child DT nodes + no `uart_trans`
    /// under `sysfs_root`.
    pub fn verify_host_fdt_and_abi(sysfs_root: &Path) -> Result<()> {
        check_dtb(sysfs_root).map_err(|e| {
            HalError::Platform(format!(
                "CV1835 FDT gate failed (requires exact stock fdt_cv1835_miner_emmc 5b62a37d): {e}"
            ))
        })?;
        let dt_base = sysfs_root.join("firmware/devicetree/base");
        if !cv1835_child_identity(&dt_base) {
            return Err(HalError::Platform(
                "CV1835 DT child compatibles (cvitek,cv1835-clk/pinctrl/emmc) missing".into(),
            ));
        }
        no_relay(sysfs_root).map_err(|e| {
            HalError::Platform(format!(
                "CV1835 kernel-ABI gate requires stock uart_trans to be unloaded: {e}"
            ))
        })?;
        Ok(())
    }

    /// Construct [`Cv1835Platform`] after verifying exact FDT, subtype, rail
    /// admission, and dynamic DT I2C bindings.
    pub fn new(
        config: Cv1835PlatformConfig,
        admission_input: HardwareAdmissionInput<'_>,
    ) -> Result<Self> {
        if config.chain_count == 0 || config.chain_count > CV1835_MAX_CHAINS {
            return Err(HalError::Platform(format!(
                "CV1835 chain_count {} outside 1..={CV1835_MAX_CHAINS}",
                config.chain_count
            )));
        }
        if admission_input.board_target != config.board_target {
            return Err(HalError::Platform(
                "CV1835 admission board_target differs from platform config".into(),
            ));
        }
        Self::verify_host_fdt_and_abi(&config.sysfs_root)?;
        let power_profile = CvSubtypePowerProfile::from_subtype(&config.subtype)?;
        let admission = evaluate_selector_admission(admission_input);
        let i2c_bindings = discover_cv1835_i2c_adapters(&config.sysfs_root, &config.dev_root)?;
        let supervisor = Cv1835SupervisorCustody::new(
            config.sysfs_root.clone(),
            config.off_limit_mv,
            config.bench_flags,
        )?;
        Ok(Self {
            config,
            power_profile,
            admission,
            i2c_bindings,
            supervisor: Mutex::new(supervisor),
        })
    }

    pub fn board_target(&self) -> &str {
        &self.config.board_target
    }

    pub const fn power_profile(&self) -> CvSubtypePowerProfile {
        self.power_profile
    }

    pub const fn admission(&self) -> SelectorAdmissionDecision {
        self.admission
    }

    pub fn i2c_bindings(&self) -> &[CvI2cAdapterBinding] {
        &self.i2c_bindings
    }

    /// Open a guarded I2C bus by exact DT physical controller base
    /// (`0x0400_0000..0x0404_0000`), never by guessed bus index.
    pub fn open_guarded_i2c(&self, reg_base: u64) -> Result<CvGuardedI2c<LinuxCvI2cTransport>> {
        let binding = resolve_adapter_for_base(&self.i2c_bindings, reg_base)?;
        let transport = LinuxCvI2cTransport::from_binding(binding);
        Ok(CvGuardedI2c::new_classified(
            binding.clone(),
            self.power_profile,
            transport,
        ))
    }

    pub fn pre_power_fence(&self) -> Result<CvPrePowerFence> {
        let sup = self
            .supervisor
            .lock()
            .map_err(|_| HalError::Platform("CV1835 supervisor mutex poisoned".into()))?;
        Ok(sup.pre_power_fence())
    }

    fn chain_slot(chain_id: u8) -> Result<CvChain> {
        match chain_id {
            0 => Ok(CvChain::Chain0),
            1 => Ok(CvChain::Chain1),
            2 => Ok(CvChain::Chain2),
            3 => Ok(CvChain::Chain3),
            other => Err(HalError::Platform(format!(
                "CV1835 chain_id {other} outside 0..=3"
            ))),
        }
    }
}

impl Platform for Cv1835Platform {
    fn board_type(&self) -> BoardType {
        BoardType::CVitek
    }

    fn chain_count(&self) -> u8 {
        self.config.chain_count
    }

    fn open_chain(&self, chain_id: u8) -> Result<Box<dyn ChainAccess>> {
        if chain_id >= self.config.chain_count {
            return Err(HalError::Platform(format!(
                "CV1835 chain_id {chain_id} >= configured chain_count {}",
                self.config.chain_count
            )));
        }
        let slot = Self::chain_slot(chain_id)?;
        let fence = self.pre_power_fence()?;
        let chain = Cv1835ChainAccess::open(slot, fence, self.config.enforce_bm1362_a6_guard)?;
        Ok(Box::new(chain))
    }

    fn open_i2c(&self, bus: u8) -> Result<I2cBus> {
        // Per Platform::open_i2c contract: raw I2cBus exposes unguarded writes
        // and hardcoded bus numbering. Callers MUST use `open_guarded_i2c(reg_base)`.
        Err(HalError::I2cEndpointRefused {
            bus,
            addr: 0,
            detail: "CV1835 refuses raw open_i2c(bus): use Cv1835Platform::open_guarded_i2c(reg_base) for DT-resolved, EEPROM-write-denied I2C".into(),
        })
    }

    fn open_fan(&self) -> Result<Box<dyn FanAccess>> {
        let profile = self.config.fan_profile.clone().ok_or_else(|| {
            HalError::Fan(
                "CV1835 open_fan requires an explicit CvFanProfile (no implicit capture map)".into(),
            )
        })?;
        let fan = CvSysfsFan::open(profile)?;
        Ok(Box::new(fan))
    }

    fn open_gpio(&self) -> Result<Box<dyn GpioAccess>> {
        let gpio = Cv1835SysfsGpio::with_sysfs_root(
            self.config.sysfs_root.clone(),
            self.config.bench_flags.rail_cut_readback_confirmed,
        )?;
        Ok(Box::new(gpio))
    }

    fn voltage_controller(&self) -> VoltageControllerKind {
        match self.power_profile {
            CvSubtypePowerProfile::Bhb42xxxPic1704 => VoltageControllerKind::Pic1704,
            CvSubtypePowerProfile::Bhb56xxxNoPic
            | CvSubtypePowerProfile::Bhb6870xT21
            | CvSubtypePowerProfile::H6hb70701Hydro => VoltageControllerKind::NoPic,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::cv_sysfs_fan::{CvFanPeriodNs, CvFanPwmPolicy};
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    const HELD_FDT: &[u8] = include_bytes!(
        "../../../../../br2_external_dcentos/board/cvitek/r16-stock-evidence/fixtures/fdt_cv1835_miner_emmc.dtb"
    );

    struct MockCvHost {
        root: PathBuf,
        sys: PathBuf,
        dev: PathBuf,
    }

    impl MockCvHost {
        fn new() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "cv1835-platform-test-{}-{n}",
                std::process::id()
            ));
            let sys = root.join("sys");
            let dev = root.join("dev");
            let dt = sys.join("firmware/devicetree/base");
            fs::create_dir_all(sys.join("module")).unwrap();
            fs::create_dir_all(sys.join("class/i2c-adapter")).unwrap();
            fs::create_dir_all(sys.join("class/gpio")).unwrap();
            fs::create_dir_all(&dt).unwrap();
            fs::create_dir_all(&dev).unwrap();

            // Exact held stock FDT 5b62a37d + required child node compatibles.
            fs::write(sys.join("firmware/fdt"), HELD_FDT).unwrap();
            fs::create_dir_all(dt.join("clock-controller")).unwrap();
            fs::write(dt.join("clock-controller/compatible"), b"cvitek,cv1835-clk\0").unwrap();
            fs::create_dir_all(dt.join("pinctrl@3001000")).unwrap();
            fs::write(dt.join("pinctrl@3001000/compatible"), b"cvitek,pinctrl-cv1835\0").unwrap();
            fs::create_dir_all(dt.join("cv-emmc@4300000")).unwrap();
            fs::write(dt.join("cv-emmc@4300000/compatible"), b"cvitek,cv1835-emmc\0").unwrap();

            // Dynamically probed DesignWare I2C adapter at bus 5 -> i2c@04000000.
            let i2c_dt = dt.join("i2c@04000000");
            fs::create_dir_all(&i2c_dt).unwrap();
            fs::write(i2c_dt.join("compatible"), b"snps,designware-i2c\0").unwrap();
            fs::write(
                i2c_dt.join("reg"),
                [0x0400_0000u64.to_be_bytes(), 0x1000u64.to_be_bytes()].concat(),
            )
            .unwrap();
            let plat_i2c = sys.join("devices/platform/04000000.i2c");
            let adap = plat_i2c.join("i2c-5");
            fs::create_dir_all(&adap).unwrap();
            symlink(&i2c_dt, plat_i2c.join("of_node")).unwrap();
            symlink(&adap, sys.join("class/i2c-adapter/i2c-5")).unwrap();
            fs::write(dev.join("i2c-5"), b"").unwrap();

            // Fan PWM fixture at 1_000_000 ns (S37 period).
            fs::write(dt.join("#address-cells"), 2u32.to_be_bytes()).unwrap();
            fs::write(dt.join("#size-cells"), 2u32.to_be_bytes()).unwrap();
            fs::create_dir_all(sys.join("class/pwm")).unwrap();
            for (name, chip, addr) in [
                ("output", "pwmchip8", 0x0306_2000u64),
                ("capture", "pwmchip12", 0x0306_3000u64),
            ] {
                let provider = sys.join("devices").join(name);
                let node = dt.join(format!("pwm@{addr:x}"));
                fs::create_dir_all(provider.join("device")).unwrap();
                fs::create_dir_all(&node).unwrap();
                fs::write(node.join("compatible"), b"cvitek,cvi-pwm\0").unwrap();
                fs::write(node.join("reg"), [addr.to_be_bytes(), 4096u64.to_be_bytes()].concat())
                    .unwrap();
                fs::write(provider.join("npwm"), b"4\n").unwrap();
                symlink(&node, provider.join("device/of_node")).unwrap();
                symlink(Path::new("../../devices").join(name), sys.join("class/pwm").join(chip))
                    .unwrap();
            }
            for ch in 0..2 {
                let p = sys.join(format!("devices/output/pwm{ch}"));
                fs::create_dir_all(&p).unwrap();
                fs::write(p.join("period"), b"1000000\n").unwrap();
                fs::write(p.join("duty_cycle"), b"300000\n").unwrap();
                fs::write(p.join("enable"), b"1\n").unwrap();
            }
            for ch in 0..4 {
                let p = sys.join(format!("devices/capture/pwm{ch}"));
                fs::create_dir_all(&p).unwrap();
                fs::write(p.join("capture"), b"6000000 100\n").unwrap();
            }

            Self { root, sys, dev }
        }
    }

    impl Drop for MockCvHost {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn cv1835_platform_requires_exact_fdt_no_relay_and_denies_raw_i2c() {
        let host = MockCvHost::new();
        let fan_profile = CvFanProfile::with_period(
            host.sys.clone(),
            "class/pwm/pwmchip8".into(),
            "class/pwm/pwmchip12".into(),
            [0, 1, 2, 3],
            CvFanPwmPolicy::Home,
            CvFanPeriodNs::StockS371Ms,
        )
        .unwrap();

        let cfg = Cv1835PlatformConfig {
            sysfs_root: host.sys.clone(),
            dev_root: host.dev.clone(),
            board_target: "cv1835-s19jpro-bhb42601".into(),
            subtype: "CVCtrl_BHB42XXX".into(),
            chain_count: 3,
            enforce_bm1362_a6_guard: true,
            fan_profile: Some(fan_profile),
            bench_flags: CvBenchConfirmationFlags::default(),
            off_limit_mv: 100,
        };
        let admission_in = HardwareAdmissionInput {
            board_target: "cv1835-s19jpro-bhb42601",
            loader_field_authorized: false,
            independent_rail_off_readback: false,
            wp16_release_abort_receipt: false,
            wp23_three_shares_with_roll: false,
            a6_zero_0x2c_and_0x34: true,
            eeprom_write_deny_verified: true,
        };

        let platform = Cv1835Platform::new(cfg.clone(), admission_in).unwrap();
        assert_eq!(platform.board_type(), BoardType::CVitek);
        assert_eq!(platform.chain_count(), 3);
        assert_eq!(platform.voltage_controller(), VoltageControllerKind::Pic1704);
        assert!(platform.admission().is_exact_m1_selector);
        assert!(!platform.admission().energize_allowed);

        // Raw open_i2c MUST fail closed; guarded I2C resolves bus 5 dynamically.
        assert!(platform.open_i2c(0).is_err());
        let guarded = platform.open_guarded_i2c(0x0400_0000).unwrap();
        assert_eq!(guarded.binding().bus_index, 5);
        assert!(platform.open_guarded_i2c(0x0402_0000).is_err());

        // Fan opens cleanly at 1ms period with Home PWM-30 cap.
        let fan = platform.open_fan().unwrap();
        assert_eq!(fan.set_speed_checked(99).unwrap().observed_pwm(), 30);

        // GPIO owner opens cleanly.
        let gpio = platform.open_gpio().unwrap();
        assert_eq!(gpio.read_plug_detect(), [false; 3]);

        // Loading uart_trans must fail host verification.
        fs::create_dir_all(host.sys.join("module/uart_trans")).unwrap();
        assert!(Cv1835Platform::new(cfg.clone(), admission_in).is_err());
        fs::remove_dir(host.sys.join("module/uart_trans")).unwrap();

        // Wrong FDT bytes must fail host verification.
        fs::write(host.sys.join("firmware/fdt"), b"not-the-5b62a37d-fdt").unwrap();
        assert!(Cv1835Platform::new(cfg, admission_in).is_err());
    }
}
