// SPDX-License-Identifier: GPL-3.0-or-later
//
// K230 Linux `/dev/timer5` fan tachometer pulse-counter driver.
//
// Matches the K230 timer pulse-capture interface used on Avalon Nano 3 / 3S:
// arms the timer counter with ioctl `0x4004_5420` and reads an 8-byte LE pulse
// count over the sample window (`count * 30` RPM for 2 pulses/rev over 1000 ms).

use crate::HalError;

/// Default K230 Linux tachometer timer device node.
pub const TIMER5_DEVICE: &str = "/dev/timer5";
/// K230 timer start/arm ioctl number (`_IOW('T', 0x20, u32)`).
pub const K230_TIMER_IOCTL_START: u64 = 0x4004_5420;
/// Standard 4-wire PC/blower fan tach output: 2 pulses per revolution.
pub const DEFAULT_PULSES_PER_REV: u64 = 2;

/// Decode an 8-byte little-endian pulse count read from `/dev/timer5`.
pub fn decode_tach_pulse_count(raw: &[u8; 8]) -> u64 {
    u64::from_le_bytes(*raw)
}

/// Convert `pulses` observed over `window_ms` milliseconds at `pulses_per_rev`
/// into revolutions per minute (RPM). Fails closed on zero window or zero PPR.
pub fn pulses_to_rpm(pulses: u64, window_ms: u64, pulses_per_rev: u64) -> Result<u32, HalError> {
    if window_ms == 0 || pulses_per_rev == 0 {
        return Err(HalError::InvalidArgument(
            "tachometer window_ms and pulses_per_rev must be nonzero".into(),
        ));
    }
    let numerator = pulses.saturating_mul(60_000);
    let denom = window_ms.saturating_mul(pulses_per_rev);
    Ok(u32::try_from(numerator / denom).unwrap_or(u32::MAX))
}

/// Injectable fan tachometer reader trait.
pub trait TachReader {
    fn read_rpm(&mut self) -> Result<u32, HalError>;
}

/// Real Linux `/dev/timer5` tachometer driver.
#[cfg(unix)]
#[derive(Debug)]
pub struct LinuxTimer5Tach {
    file: std::fs::File,
    window_ms: u64,
    pulses_per_rev: u64,
}

#[cfg(unix)]
impl LinuxTimer5Tach {
    pub fn open_default(window_ms: u64) -> Result<Self, HalError> {
        Self::open(TIMER5_DEVICE, window_ms, DEFAULT_PULSES_PER_REV)
    }

    pub fn open(dev_path: &str, window_ms: u64, pulses_per_rev: u64) -> Result<Self, HalError> {
        if window_ms == 0 || pulses_per_rev == 0 {
            return Err(HalError::InvalidArgument(
                "timer5 window_ms and pulses_per_rev must be nonzero".into(),
            ));
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dev_path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    HalError::SysfsMissing(dev_path.to_string())
                } else {
                    HalError::Io(e)
                }
            })?;
        let mut tach = Self {
            file,
            window_ms,
            pulses_per_rev,
        };
        tach.arm_counter()?;
        Ok(tach)
    }

    /// Arm the hardware timer pulse counter via ioctl `0x4004_5420`.
    pub fn arm_counter(&mut self) -> Result<(), HalError> {
        use std::os::fd::AsRawFd;
        let window_us: u32 = u32::try_from(self.window_ms.saturating_mul(1000)).unwrap_or(u32::MAX);
        // SAFETY: `self.file` is a valid open `/dev/timer5` fd and `window_us` is a valid u32 pointer.
        #[allow(clippy::unnecessary_cast)]
        let rc = unsafe {
            libc::ioctl(
                self.file.as_raw_fd(),
                K230_TIMER_IOCTL_START as _,
                &window_us as *const u32,
            )
        };
        if rc < 0 {
            return Err(HalError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }
}

#[cfg(unix)]
impl TachReader for LinuxTimer5Tach {
    fn read_rpm(&mut self) -> Result<u32, HalError> {
        use std::io::Read;
        let mut raw = [0u8; 8];
        self.file.read_exact(&mut raw)?;
        let pulses = decode_tach_pulse_count(&raw);
        pulses_to_rpm(pulses, self.window_ms, self.pulses_per_rev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timer5_pulse_count_and_rpm_conversion_are_exact() {
        let raw = 100u64.to_le_bytes();
        let pulses = decode_tach_pulse_count(&raw);
        assert_eq!(pulses, 100);
        // 100 pulses in 1000 ms @ 2 PPR == 100 * 30 == 3000 RPM.
        assert_eq!(pulses_to_rpm(pulses, 1000, DEFAULT_PULSES_PER_REV).unwrap(), 3000);
        assert_eq!(pulses_to_rpm(0, 1000, DEFAULT_PULSES_PER_REV).unwrap(), 0);
        assert!(pulses_to_rpm(100, 0, 2).is_err());
        assert!(pulses_to_rpm(100, 1000, 0).is_err());
    }
}
