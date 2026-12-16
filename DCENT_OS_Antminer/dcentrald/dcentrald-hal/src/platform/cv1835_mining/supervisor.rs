// SPDX-License-Identifier: GPL-3.0-only
//! Concrete CV1835 `SupervisorCustody` owning kernel TTY descriptors (`tty.rs`),
//! `CvSysfsFan` (`cv_sysfs_fan.rs`), durable `CustodyLatchState` (`safety_guard.rs`),
//! and Linux `/dev/watchdog` (`snps,dw-wdt@0x03010000`).

use super::safety_guard::{
    CustodyError, CustodyLatchState, RailSample, SelectorAdmissionDecision,
};
use super::tty::{no_relay, CvTtys, OpenTty, SupervisorCustody};
use crate::platform::cv_sysfs_fan::{CvFanProfile, CvSysfsFan};
use crate::platform::{FanAccess, FanCommandReceipt};
use crate::watchdog::Watchdog;
use crate::{HalError, Result};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Held stock DTB watchdog node (`fdt_cv1835_miner_emmc.dtb`, SHA-256 `5b62a37d`).
pub const CV1835_WDT_NODE_REL: &str = "firmware/devicetree/base/cv-wd@0x3010000";
pub const CV1835_WDT_COMPATIBLE: &[u8] = b"snps,dw-wdt";
pub const CV1835_WDT_REG_BASE: u64 = 0x0301_0000;
pub const CV1835_WDT_REG_SIZE: u64 = 0x1000;

/// Explicit bench-confirmation gates for CV1835 physical bring-up.
/// Every flag defaults to `false` (fail-closed) until verified by live probe.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CvBenchConfirmationFlags {
    /// Dynamic `/dev/i2c-N` bus index resolved & probed on target silicon.
    pub i2c_bus_resolved: bool,
    /// `pwmchip12` sysfs tach `capture` filename verified on target kernel.
    pub tach_capture_confirmed: bool,
    /// Independent rail-cut GPIO/monitor readback confirmed for this subtype.
    pub rail_cut_readback_confirmed: bool,
}

/// Verify the held stock `snps,dw-wdt@0x03010000` Device Tree binding under
/// `sysfs_root` (no `/dev/mem` writes; never touches `0x03005D00/04`).
pub fn verify_dw_wdt_dt_binding(sysfs_root: &Path) -> Result<()> {
    let node = sysfs_root.join(CV1835_WDT_NODE_REL);
    let compatible = fs::read(node.join("compatible")).map_err(|e| {
        HalError::Watchdog(format!(
            "CV1835 dw-wdt DT node {} missing compatible: {e}",
            node.display()
        ))
    })?;
    if !compatible
        .split(|&b| b == 0)
        .any(|c| c == CV1835_WDT_COMPATIBLE)
    {
        return Err(HalError::Watchdog(
            "CV1835 watchdog DT compatible does not match snps,dw-wdt".into(),
        ));
    }
    if let Ok(status) = fs::read(node.join("status")) {
        let trimmed = status.split(|&b| b == 0).next().unwrap_or(&[]);
        if trimmed != b"okay" && trimmed != b"ok" {
            return Err(HalError::Watchdog(
                "CV1835 dw-wdt DT node is disabled".into(),
            ));
        }
    }
    let reg = fs::read(node.join("reg")).map_err(|e| {
        HalError::Watchdog(format!(
            "CV1835 dw-wdt DT node {} missing reg: {e}",
            node.display()
        ))
    })?;
    let expected = [
        CV1835_WDT_REG_BASE.to_be_bytes(),
        CV1835_WDT_REG_SIZE.to_be_bytes(),
    ]
    .concat();
    if reg != expected {
        return Err(HalError::Watchdog(
            "CV1835 dw-wdt DT reg mismatch (expected 0x03010000/0x1000)".into(),
        ));
    }
    Ok(())
}

/// Lightweight shareable pre-power fence handle implementing [`SupervisorCustody`]
/// so [`OpenTty`] / [`CvTtys`] can re-verify fence + latch + `uart_trans`
/// absence on every descriptor open, baud change, and I/O operation.
#[derive(Clone)]
pub struct CvPrePowerFence {
    sysfs_root: PathBuf,
    fence_active: Arc<AtomicBool>,
    latch: Arc<Mutex<CustodyLatchState>>,
}

impl CvPrePowerFence {
    pub fn new(
        sysfs_root: PathBuf,
        fence_active: Arc<AtomicBool>,
        latch: Arc<Mutex<CustodyLatchState>>,
    ) -> Self {
        Self {
            sysfs_root,
            fence_active,
            latch,
        }
    }
}

impl SupervisorCustody for CvPrePowerFence {
    fn check_pre_power_fence(&self) -> io::Result<()> {
        if !self.fence_active.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "CV1835 pre-power supervisor fence is inactive",
            ));
        }
        let latch = self.latch.lock().map_err(|_| {
            io::Error::other("CV1835 custody latch mutex poisoned")
        })?;
        if latch.is_latched() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "CV1835 custody latch quarantined after unconfirmed power cut",
            ));
        }
        if !latch.energized_slots().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "CV1835 electrical power is still armed; pre-power fence violated",
            ));
        }
        drop(latch);
        no_relay(&self.sysfs_root)
    }
}

/// Concrete CV1835 supervisor custody owner composing:
/// - `OpenTty` / `CvTtys` (kernel `/dev/ttyS1..4` with FDT + exclusivity checks)
/// - `CvSysfsFan` (reconciled `100_000 ns` / `1_000_000 ns` period + Home PWM-30 cap)
/// - `CustodyLatchState` (failed-cut quarantine + cut-before-fan ordering)
/// - Linux `/dev/watchdog` (`snps,dw-wdt@0x03010000`)
pub struct Cv1835SupervisorCustody {
    sysfs_root: PathBuf,
    fence_active: Arc<AtomicBool>,
    latch: Arc<Mutex<CustodyLatchState>>,
    ttys: Option<CvTtys<CvPrePowerFence>>,
    direct_ttys: Vec<OpenTty>,
    fan: Option<CvSysfsFan>,
    watchdog: Option<Watchdog>,
    bench_flags: CvBenchConfirmationFlags,
}

impl Cv1835SupervisorCustody {
    pub fn new(
        sysfs_root: PathBuf,
        off_limit_mv: u32,
        bench_flags: CvBenchConfirmationFlags,
    ) -> Result<Self> {
        if !sysfs_root.is_absolute() {
            return Err(HalError::Platform(
                "CV1835 supervisor sysfs_root must be an absolute path".into(),
            ));
        }
        Ok(Self {
            sysfs_root,
            fence_active: Arc::new(AtomicBool::new(true)),
            latch: Arc::new(Mutex::new(CustodyLatchState::new(off_limit_mv))),
            ttys: None,
            direct_ttys: Vec::new(),
            fan: None,
            watchdog: None,
            bench_flags,
        })
    }

    pub fn pre_power_fence(&self) -> CvPrePowerFence {
        CvPrePowerFence::new(
            self.sysfs_root.clone(),
            Arc::clone(&self.fence_active),
            Arc::clone(&self.latch),
        )
    }

    pub const fn bench_flags(&self) -> CvBenchConfirmationFlags {
        self.bench_flags
    }

    pub fn attach_ttys(&mut self, ttys: CvTtys<CvPrePowerFence>) -> Result<()> {
        self.check_not_latched()?;
        self.ttys = Some(ttys);
        Ok(())
    }

    pub fn attach_open_tty(&mut self, tty: OpenTty) -> Result<()> {
        self.check_not_latched()?;
        self.direct_ttys.push(tty);
        Ok(())
    }

    pub fn attach_fan_profile(&mut self, profile: CvFanProfile) -> Result<()> {
        let fan = CvSysfsFan::open(profile)?;
        self.fan = Some(fan);
        Ok(())
    }

    pub fn attach_fan(&mut self, fan: CvSysfsFan) {
        self.fan = Some(fan);
    }

    /// Verify `snps,dw-wdt` DT binding and open `/dev/watchdog`.
    pub fn arm_watchdog(&mut self, timeout_secs: u32) -> Result<u32> {
        verify_dw_wdt_dt_binding(&self.sysfs_root)?;
        let wd = Watchdog::open()?;
        let effective = wd.set_timeout(timeout_secs)?;
        self.watchdog = Some(wd);
        Ok(effective)
    }

    pub fn kick_watchdog(&self) -> Result<()> {
        match &self.watchdog {
            Some(wd) => wd.kick(),
            None => Err(HalError::Watchdog(
                "CV1835 watchdog is not armed under supervisor custody".into(),
            )),
        }
    }

    pub fn is_latched(&self) -> bool {
        self.latch.lock().map(|l| l.is_latched()).unwrap_or(true)
    }

    pub fn can_dispatch_work(&self) -> bool {
        self.latch
            .lock()
            .map(|l| l.can_dispatch_work())
            .unwrap_or(false)
    }

    fn check_not_latched(&self) -> Result<()> {
        if self.is_latched() {
            return Err(HalError::Platform(
                "CV1835 custody latch active after unconfirmed power cut".into(),
            ));
        }
        Ok(())
    }

    /// Energize hashboard slots only when BOTH selector admission AND explicit
    /// rail-cut bench confirmation hold and custody is unlatched.
    pub fn energize_slots(
        &mut self,
        slots: &[u8],
        admission: &SelectorAdmissionDecision,
    ) -> Result<()> {
        if !self.bench_flags.rail_cut_readback_confirmed {
            return Err(HalError::Platform(
                "CV1835 rail-cut readback is bench-unconfirmed; refusing hashboard energization"
                    .into(),
            ));
        }
        let mut latch = self
            .latch
            .lock()
            .map_err(|_| HalError::Platform("CV1835 custody latch mutex poisoned".into()))?;
        latch
            .energize_slots(slots, admission)
            .map_err(|e| HalError::Platform(format!("CV1835 energize denied: {e:?}")))
    }

    /// Enforce Home PWM-30 cap and cut-before-fan ordering FIRST through
    /// `CustodyLatchState`, then apply to owned `CvSysfsFan` if attached.
    pub fn set_home_fan_pwm(&mut self, percent: u8) -> Result<Option<FanCommandReceipt>> {
        {
            let mut latch = self
                .latch
                .lock()
                .map_err(|_| HalError::Fan("CV1835 custody latch mutex poisoned".into()))?;
            latch
                .set_home_fan_pwm(percent)
                .map_err(|e| match e {
                    CustodyError::FanPwmExceedsHomeCap(p) => HalError::Fan(format!(
                        "CV1835 Home PWM-30 cap exceeded: requested {p}%"
                    )),
                    CustodyError::FanBeforeConfirmedCutoff => HalError::Fan(
                        "CV1835 cut-before-fan violated: rails not confirmed off".into(),
                    ),
                    other => HalError::Fan(format!("CV1835 fan command refused: {other:?}")),
                })?;
        }
        match &self.fan {
            Some(fan) => fan.set_speed_checked(percent).map(Some),
            None => Ok(None),
        }
    }

    /// Fence work dispatch and require positive independent `RailMonitor`
    /// shutdown readback on every energized slot. Any failure latches custody.
    pub fn fence_and_confirm_off(&mut self, samples: &[RailSample]) -> Result<()> {
        let mut latch = self
            .latch
            .lock()
            .map_err(|_| HalError::Platform("CV1835 custody latch mutex poisoned".into()))?;
        latch
            .fence_and_confirm_off(samples)
            .map_err(|e| HalError::Platform(format!("CV1835 power cutoff unconfirmed: {e:?}")))
    }

    /// Release supervisor custody strictly after confirmed cutoff, dropping all
    /// owned TTY descriptors BEFORE lowering the external pre-power fence.
    pub fn release_custody(mut self) -> Result<()> {
        {
            let latch = self
                .latch
                .lock()
                .map_err(|_| HalError::Platform("CV1835 custody latch mutex poisoned".into()))?;
            latch
                .release_custody()
                .map_err(|e| HalError::Platform(format!("CV1835 custody release refused: {e:?}")))?;
        }
        // Drop TTY descriptors strictly before releasing the fence.
        self.direct_ttys.clear();
        self.ttys = None;
        if let Some(ref mut wd) = self.watchdog {
            wd.try_close_magic()?;
        }
        self.watchdog = None;
        self.fence_active.store(false, Ordering::Release);
        Ok(())
    }
}

impl SupervisorCustody for Cv1835SupervisorCustody {
    fn check_pre_power_fence(&self) -> io::Result<()> {
        self.pre_power_fence().check_pre_power_fence()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::safety_guard::ReadbackSource;
    use crate::platform::cv_sysfs_fan::{
        CvFanPeriodNs, CvFanPwmPolicy, CV_FAN_PERIOD_1MS_NS,
    };
    use std::os::unix::fs::symlink;
    use std::sync::atomic::AtomicU64;

    struct ScratchSupervisorSys {
        root: PathBuf,
    }
    impl ScratchSupervisorSys {
        fn new() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "cv1835-supervisor-test-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(root.join("module")).unwrap();
            let dt = root.join("firmware/devicetree/base");
            fs::create_dir_all(&dt).unwrap();
            fs::write(dt.join("#address-cells"), 2u32.to_be_bytes()).unwrap();
            fs::write(dt.join("#size-cells"), 2u32.to_be_bytes()).unwrap();

            // Watchdog DT node matching held stock DTB 5b62a37d.
            let wdt = root.join(CV1835_WDT_NODE_REL);
            fs::create_dir_all(&wdt).unwrap();
            fs::write(wdt.join("compatible"), b"snps,dw-wdt\0").unwrap();
            fs::write(
                wdt.join("reg"),
                [
                    CV1835_WDT_REG_BASE.to_be_bytes(),
                    CV1835_WDT_REG_SIZE.to_be_bytes(),
                ]
                .concat(),
            )
            .unwrap();

            // PWM output + capture fixture at S37 1_000_000 ns period.
            fs::create_dir_all(root.join("class/pwm")).unwrap();
            for (name, chip, addr) in [
                ("output", "pwmchip8", 0x0306_2000u64),
                ("capture", "pwmchip12", 0x0306_3000u64),
            ] {
                let provider = root.join("devices").join(name);
                let node = dt.join(format!("pwm@{addr:x}"));
                fs::create_dir_all(provider.join("device")).unwrap();
                fs::create_dir_all(&node).unwrap();
                fs::write(node.join("compatible"), b"cvitek,cvi-pwm\0").unwrap();
                fs::write(
                    node.join("reg"),
                    [addr.to_be_bytes(), 4096u64.to_be_bytes()].concat(),
                )
                .unwrap();
                fs::write(provider.join("npwm"), b"4\n").unwrap();
                symlink(&node, provider.join("device/of_node")).unwrap();
                symlink(
                    Path::new("../../devices").join(name),
                    root.join("class/pwm").join(chip),
                )
                .unwrap();
            }
            for ch in 0..2 {
                let p = root.join(format!("devices/output/pwm{ch}"));
                fs::create_dir_all(&p).unwrap();
                fs::write(p.join("period"), format!("{CV_FAN_PERIOD_1MS_NS}\n")).unwrap();
                fs::write(p.join("duty_cycle"), b"300000\n").unwrap();
                fs::write(p.join("enable"), b"1\n").unwrap();
            }
            for ch in 0..4 {
                let p = root.join(format!("devices/capture/pwm{ch}"));
                fs::create_dir_all(&p).unwrap();
                fs::write(p.join("capture"), b"6000000 100\n").unwrap();
            }
            Self { root }
        }
    }
    impl Drop for ScratchSupervisorSys {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn supervisor_custody_enforces_wdt_dt_home_pwm30_latch_and_bench_flags() {
        let sys = ScratchSupervisorSys::new();
        verify_dw_wdt_dt_binding(&sys.root).unwrap();

        // Default bench flags keep energization fail-closed even with model admission.
        let mut unconfirmed =
            Cv1835SupervisorCustody::new(sys.root.clone(), 100, CvBenchConfirmationFlags::default())
                .unwrap();
        let admitted = SelectorAdmissionDecision {
            energize_allowed: true,
            is_exact_m1_selector: true,
        };
        assert!(unconfirmed.energize_slots(&[0], &admitted).is_err());

        // Pre-power fence passes while disarmed and uart_trans absent.
        unconfirmed.check_pre_power_fence().unwrap();

        // Confirmed bench flags + S37 1ms fan attached.
        let mut sup = Cv1835SupervisorCustody::new(
            sys.root.clone(),
            100,
            CvBenchConfirmationFlags {
                i2c_bus_resolved: true,
                tach_capture_confirmed: true,
                rail_cut_readback_confirmed: true,
            },
        )
        .unwrap();
        let fan_profile = CvFanProfile::with_period(
            sys.root.clone(),
            "class/pwm/pwmchip8".into(),
            "class/pwm/pwmchip12".into(),
            [0, 1, 2, 3],
            CvFanPwmPolicy::Home,
            CvFanPeriodNs::StockS371Ms,
        )
        .unwrap();
        sup.attach_fan_profile(fan_profile).unwrap();

        // Home PWM-30 cap rejects 31% before touching sysfs.
        assert!(sup.set_home_fan_pwm(31).is_err());
        let receipt = sup.set_home_fan_pwm(25).unwrap().unwrap();
        assert_eq!(receipt.observed_pwm(), 25);

        // Energize slots -> pre-power fence now refuses (power is armed!).
        sup.energize_slots(&[0, 1], &admitted).unwrap();
        assert!(sup.can_dispatch_work());
        assert!(sup.check_pre_power_fence().is_err());

        // Failed cut latches custody and blocks fan PWM changes + pre-power fence.
        let stuck = [
            RailSample {
                slot: 0,
                mv: Some(6800),
                fresh: true,
                source: ReadbackSource::RailMonitor,
                sample_tick: 1,
            },
            RailSample {
                slot: 1,
                mv: Some(15),
                fresh: true,
                source: ReadbackSource::RailMonitor,
                sample_tick: 1,
            },
        ];
        assert!(sup.fence_and_confirm_off(&stuck).is_err());
        assert!(sup.is_latched());
        assert!(sup.set_home_fan_pwm(20).is_err());
        assert!(sup.check_pre_power_fence().is_err());

        // Positive independent rail-monitor readback clears latch.
        let off = [
            RailSample {
                slot: 0,
                mv: Some(10),
                fresh: true,
                source: ReadbackSource::RailMonitor,
                sample_tick: 2,
            },
            RailSample {
                slot: 1,
                mv: Some(15),
                fresh: true,
                source: ReadbackSource::RailMonitor,
                sample_tick: 2,
            },
        ];
        sup.fence_and_confirm_off(&off).unwrap();
        assert!(!sup.is_latched());
        assert_eq!(sup.set_home_fan_pwm(30).unwrap().unwrap().observed_pwm(), 30);

        // If stock uart_trans appears, pre-power fence refuses immediately.
        fs::create_dir_all(sys.root.join("module/uart_trans")).unwrap();
        assert!(sup.check_pre_power_fence().is_err());
        fs::remove_dir(sys.root.join("module/uart_trans")).unwrap();

        sup.release_custody().unwrap();

        // Corrupting watchdog DT compatible fails verification.
        fs::write(sys.root.join(CV1835_WDT_NODE_REL).join("compatible"), b"other,wdt\0").unwrap();
        assert!(verify_dw_wdt_dt_binding(&sys.root).is_err());
    }
}
