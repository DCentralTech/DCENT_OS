// SPDX-License-Identifier: GPL-3.0-or-later
//
// sysfs PWM (`/sys/class/pwm/pwmchipN/`) for K230 Linux fan control.
// Stub for Phase 1 — Nano 3 / 3S use 3 axial fans per
//  §1, but the
// pwmchip number / channel mapping is not yet known. Real implementation
// lands in next plan after live unit probing.
//
// FAIL-CLOSED (Wave 6 R4a): a missing `/sys/class/pwm` tree returns `Err`,
// never an empty `Ok`. Absent fan-control sysfs must never read as "no PWM
// chips, everything fine" — a caller planning fan control has to see the
// failure, not silently proceed fanless.

use std::path::{Path, PathBuf};

use crate::HalError;

const PWM_ROOT: &str = "/sys/class/pwm";

/// Unconditional Home/Quiet fan PWM ceiling (30% == 300 duty_x10).
pub const PWM_HOME_MAX_DUTY_PCT: u8 = 30;
/// Unrestricted Standard/High fan PWM ceiling (100%).
pub const PWM_STANDARD_MAX_DUTY_PCT: u8 = 100;
/// Default 25 kHz PWM period in nanoseconds (40,000 ns).
pub const DEFAULT_PWM_PERIOD_NS: u64 = 40_000;

/// Active acoustic/thermal PWM profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FanPwmProfile {
    /// Home / Quiet mode: strictly clamped to 30% duty max.
    HomeQuiet,
    /// Standard / Performance mode: allows up to 100% duty.
    Standard,
}

impl FanPwmProfile {
    pub const fn max_duty_pct(self) -> u8 {
        match self {
            Self::HomeQuiet => PWM_HOME_MAX_DUTY_PCT,
            Self::Standard => PWM_STANDARD_MAX_DUTY_PCT,
        }
    }

    pub const fn clamp_duty_pct(self, requested_pct: u8) -> u8 {
        let cap = self.max_duty_pct();
        if requested_pct > cap {
            cap
        } else {
            requested_pct
        }
    }
}

/// Real Linux sysfs PWM driver (`/sys/class/pwm/pwmchipN/pwmM/`) enforcing
/// profile duty caps and verifying duty readback.
#[derive(Debug, Clone)]
pub struct SysfsPwmChannel {
    root: PathBuf,
    chip: u32,
    channel: u32,
    period_ns: u64,
    profile: FanPwmProfile,
}

impl SysfsPwmChannel {
    pub fn new(chip: u32, channel: u32, period_ns: u64, profile: FanPwmProfile) -> Result<Self, HalError> {
        Self::new_at(PathBuf::from(PWM_ROOT), chip, channel, period_ns, profile)
    }

    pub fn new_at(
        root: PathBuf,
        chip: u32,
        channel: u32,
        period_ns: u64,
        profile: FanPwmProfile,
    ) -> Result<Self, HalError> {
        if period_ns == 0 {
            return Err(HalError::InvalidArgument("PWM period_ns must be nonzero".into()));
        }
        Ok(Self {
            root,
            chip,
            channel,
            period_ns,
            profile,
        })
    }

    pub fn chip_dir(&self) -> PathBuf {
        self.root.join(format!("pwmchip{}", self.chip))
    }

    pub fn pwm_dir(&self) -> PathBuf {
        self.chip_dir().join(format!("pwm{}", self.channel))
    }

    pub fn profile(&self) -> FanPwmProfile {
        self.profile
    }

    pub fn set_profile(&mut self, profile: FanPwmProfile) {
        self.profile = profile;
    }

    /// Export `pwm<channel>` under `pwmchip<chip>` if not already exported.
    pub fn export(&self) -> Result<(), HalError> {
        let chip_dir = self.chip_dir();
        if !chip_dir.is_dir() {
            return Err(HalError::SysfsMissing(chip_dir.display().to_string()));
        }
        let pwm_dir = self.pwm_dir();
        if pwm_dir.is_dir() {
            return Ok(());
        }
        let export_path = chip_dir.join("export");
        std::fs::write(&export_path, format!("{}\n", self.channel))?;
        Ok(())
    }

    /// Program `period` and verify readback.
    pub fn configure_period(&self) -> Result<(), HalError> {
        let pwm_dir = self.pwm_dir();
        if !pwm_dir.is_dir() {
            return Err(HalError::SysfsMissing(pwm_dir.display().to_string()));
        }
        let period_path = pwm_dir.join("period");
        std::fs::write(&period_path, format!("{}\n", self.period_ns))?;
        let readback = std::fs::read_to_string(&period_path)?
            .trim()
            .parse::<u64>()
            .map_err(|e| HalError::SensorFault(format!("PWM period readback parse error: {e}")))?;
        if readback != self.period_ns {
            return Err(HalError::SensorFault(format!(
                "PWM period readback mismatch: wrote {}, read {readback}",
                self.period_ns
            )));
        }
        Ok(())
    }

    /// Clamp `requested_pct` through `self.profile`, write `duty_cycle` and
    /// `enable=1`, verify readback, and return the effective applied percentage.
    pub fn set_duty_pct(&self, requested_pct: u8) -> Result<u8, HalError> {
        let pwm_dir = self.pwm_dir();
        if !pwm_dir.is_dir() {
            return Err(HalError::SysfsMissing(pwm_dir.display().to_string()));
        }
        let clamped = self.profile.clamp_duty_pct(requested_pct);
        let duty_ns = (self.period_ns.saturating_mul(u64::from(clamped))) / 100;
        let duty_path = pwm_dir.join("duty_cycle");
        std::fs::write(&duty_path, format!("{duty_ns}\n"))?;
        let readback = std::fs::read_to_string(&duty_path)?
            .trim()
            .parse::<u64>()
            .map_err(|e| HalError::SensorFault(format!("PWM duty readback parse error: {e}")))?;
        if readback != duty_ns {
            return Err(HalError::SensorFault(format!(
                "PWM duty readback mismatch: wrote {duty_ns}, read {readback}"
            )));
        }
        std::fs::write(pwm_dir.join("enable"), "1\n")?;
        Ok(clamped)
    }

    /// Disable the PWM output (`enable=0`).
    pub fn disable(&self) -> Result<(), HalError> {
        let pwm_dir = self.pwm_dir();
        if !pwm_dir.is_dir() {
            return Err(HalError::SysfsMissing(pwm_dir.display().to_string()));
        }
        std::fs::write(pwm_dir.join("enable"), "0\n")?;
        Ok(())
    }
}

/// List `/sys/class/pwm/pwmchip*` chips present on the host.
///
/// Errors:
/// - `HalError::SysfsMissing` when `/sys/class/pwm` does not exist.
/// - `HalError::Io` on any other error opening the pwm root.
///
/// An existing-but-empty pwm class still returns `Ok(vec![])`; callers that
/// need fan authority must treat an empty list as "no PWM available" too.
pub fn list_chips() -> Result<Vec<String>, HalError> {
    list_chips_at(Path::new(PWM_ROOT))
}

/// Testable core of [`list_chips`] with an explicit pwm class root.
pub fn list_chips_at(root: &Path) -> Result<Vec<String>, HalError> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(root) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(HalError::SysfsMissing(root.display().to_string()));
        }
        Err(e) => return Err(HalError::Io(e)),
    };
    for e in entries.flatten() {
        if let Some(name) = e.file_name().to_str() {
            if name.starts_with("pwmchip") {
                out.push(format!("{}/{}", root.display(), name));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::list_chips_at;
    use crate::HalError;

    #[test]
    fn missing_pwm_root_is_an_error_not_an_empty_ok() {
        let dir = std::env::temp_dir().join(format!(
            "dcentaxe-nano3s-hal-pwm-missing-{}",
            std::process::id()
        ));
        // Deliberately never created.
        let err = list_chips_at(&dir).expect_err("missing sysfs must be Err");
        match err {
            HalError::SysfsMissing(p) => assert!(p.contains("dcentaxe-nano3s-hal-pwm-missing")),
            other => panic!("expected SysfsMissing, got: {other:?}"),
        }
    }

    #[test]
    fn present_pwm_root_lists_pwmchips_only() {
        let dir = std::env::temp_dir().join(format!(
            "dcentaxe-nano3s-hal-pwm-present-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(dir.join("pwmchip0")).unwrap();
        std::fs::create_dir_all(dir.join("not-a-pwmchip")).unwrap();

        let chips = list_chips_at(&dir).unwrap();
        assert_eq!(chips.len(), 1);
        assert!(chips[0].ends_with("pwmchip0"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sysfs_pwm_channel_enforces_home_cap_and_verifies_readback() {
        use super::{FanPwmProfile, SysfsPwmChannel, DEFAULT_PWM_PERIOD_NS, PWM_HOME_MAX_DUTY_PCT};

        let dir = std::env::temp_dir().join(format!(
            "dcentaxe-nano3s-hal-pwm-ctl-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let pwm0 = dir.join("pwmchip0").join("pwm0");
        std::fs::create_dir_all(&pwm0).unwrap();

        let mut ch = SysfsPwmChannel::new_at(
            dir.clone(),
            0,
            0,
            DEFAULT_PWM_PERIOD_NS,
            FanPwmProfile::HomeQuiet,
        )
        .unwrap();
        ch.configure_period().unwrap();
        assert_eq!(
            std::fs::read_to_string(pwm0.join("period")).unwrap().trim(),
            "40000"
        );

        // Requesting 90% in HomeQuiet MUST clamp to 30% (12000 ns).
        let applied = ch.set_duty_pct(90).unwrap();
        assert_eq!(applied, PWM_HOME_MAX_DUTY_PCT);
        assert_eq!(
            std::fs::read_to_string(pwm0.join("duty_cycle")).unwrap().trim(),
            "12000"
        );
        assert_eq!(
            std::fs::read_to_string(pwm0.join("enable")).unwrap().trim(),
            "1"
        );

        // Switching to Standard allows 100% (40000 ns).
        ch.set_profile(FanPwmProfile::Standard);
        assert_eq!(ch.set_duty_pct(100).unwrap(), 100);
        assert_eq!(
            std::fs::read_to_string(pwm0.join("duty_cycle")).unwrap().trim(),
            "40000"
        );

        ch.disable().unwrap();
        assert_eq!(
            std::fs::read_to_string(pwm0.join("enable")).unwrap().trim(),
            "0"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
