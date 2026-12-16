// SPDX-License-Identifier: GPL-3.0-or-later
//
// Linux `/dev/watchdog` hardware watchdog driver for K230.
//
// Safety rule: NEVER writes magic-close `'V'` on Drop or fault so an
// unhandled crash or wedged loop ALWAYS triggers hardware watchdog expiry.
// Magic-close is exposed ONLY through explicit `disarm_clean_shutdown()`.

use crate::HalError;

/// Default Linux hardware watchdog device node.
pub const DEFAULT_WATCHDOG_DEVICE: &str = "/dev/watchdog";
/// Minimum supported watchdog timeout (seconds).
pub const MIN_WDT_TIMEOUT_SECS: u32 = 1;
/// Maximum supported watchdog timeout (seconds).
pub const MAX_WDT_TIMEOUT_SECS: u32 = 300;

/// Injectable hardware watchdog trait for loop supervision & host tests.
pub trait HardwareWatchdog {
    fn set_timeout_secs(&mut self, timeout_secs: u32) -> Result<u32, HalError>;
    fn ping(&mut self) -> Result<(), HalError>;
    fn disarm_clean_shutdown(&mut self) -> Result<(), HalError>;
}

/// Validate requested watchdog timeout bounds.
pub fn validate_timeout_secs(timeout_secs: u32) -> Result<u32, HalError> {
    if !(MIN_WDT_TIMEOUT_SECS..=MAX_WDT_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(HalError::InvalidArgument(format!(
            "watchdog timeout {timeout_secs}s outside {MIN_WDT_TIMEOUT_SECS}..={MAX_WDT_TIMEOUT_SECS}s"
        )));
    }
    Ok(timeout_secs)
}

/// Real Linux `/dev/watchdog` character device driver.
#[cfg(unix)]
#[derive(Debug)]
pub struct LinuxWatchdog {
    file: std::fs::File,
    timeout_secs: u32,
}

#[cfg(unix)]
impl LinuxWatchdog {
    /// `<linux/watchdog.h>`: `WDIOC_KEEPALIVE = _IOR('W', 5, int)`
    const WDIOC_KEEPALIVE: libc::c_ulong = 0x8004_5705;
    /// `<linux/watchdog.h>`: `WDIOC_SETTIMEOUT = _IOWR('W', 6, int)`
    const WDIOC_SETTIMEOUT: libc::c_ulong = 0xC004_5706;

    pub fn open_default(timeout_secs: u32) -> Result<Self, HalError> {
        Self::open(DEFAULT_WATCHDOG_DEVICE, timeout_secs)
    }

    pub fn open(dev_path: &str, timeout_secs: u32) -> Result<Self, HalError> {
        let valid_secs = validate_timeout_secs(timeout_secs)?;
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
        let mut wd = Self {
            file,
            timeout_secs: valid_secs,
        };
        wd.set_timeout_secs(valid_secs)?;
        Ok(wd)
    }

    pub fn timeout_secs(&self) -> u32 {
        self.timeout_secs
    }
}

#[cfg(unix)]
impl HardwareWatchdog for LinuxWatchdog {
    fn set_timeout_secs(&mut self, timeout_secs: u32) -> Result<u32, HalError> {
        use std::os::fd::AsRawFd;
        let valid = validate_timeout_secs(timeout_secs)?;
        let mut arg = valid as libc::c_int;
        // SAFETY: `self.file` is an open `/dev/watchdog` fd and `arg` is a valid c_int pointer.
        #[allow(clippy::unnecessary_cast)]
        let rc = unsafe {
            libc::ioctl(
                self.file.as_raw_fd(),
                Self::WDIOC_SETTIMEOUT as _,
                &mut arg as *mut libc::c_int,
            )
        };
        if rc < 0 {
            return Err(HalError::Io(std::io::Error::last_os_error()));
        }
        self.timeout_secs = u32::try_from(arg).unwrap_or(valid);
        Ok(self.timeout_secs)
    }

    fn ping(&mut self) -> Result<(), HalError> {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        let mut dummy: libc::c_int = 0;
        // SAFETY: `self.file` is an open `/dev/watchdog` fd.
        #[allow(clippy::unnecessary_cast)]
        let rc = unsafe {
            libc::ioctl(
                self.file.as_raw_fd(),
                Self::WDIOC_KEEPALIVE as _,
                &mut dummy as *mut libc::c_int,
            )
        };
        if rc < 0 {
            // Fallback to standard single-byte keepalive write.
            self.file.write_all(b"\0")?;
        }
        Ok(())
    }

    fn disarm_clean_shutdown(&mut self) -> Result<(), HalError> {
        use std::io::Write;
        // Magic-close `'V'` is ONLY written on deliberate clean operator shutdown.
        self.file.write_all(b"V")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockWatchdog {
        timeout: u32,
        pings: u32,
        disarmed: bool,
    }
    impl HardwareWatchdog for MockWatchdog {
        fn set_timeout_secs(&mut self, timeout_secs: u32) -> Result<u32, HalError> {
            let t = validate_timeout_secs(timeout_secs)?;
            self.timeout = t;
            Ok(t)
        }
        fn ping(&mut self) -> Result<(), HalError> {
            self.pings += 1;
            Ok(())
        }
        fn disarm_clean_shutdown(&mut self) -> Result<(), HalError> {
            self.disarmed = true;
            Ok(())
        }
    }

    #[test]
    fn watchdog_validates_timeout_and_tracks_keepalives() {
        let mut wd = MockWatchdog::default();
        assert!(wd.set_timeout_secs(0).is_err());
        assert!(wd.set_timeout_secs(301).is_err());
        assert_eq!(wd.set_timeout_secs(30).unwrap(), 30);
        wd.ping().unwrap();
        wd.ping().unwrap();
        assert_eq!(wd.pings, 2);
        assert!(!wd.disarmed);
        wd.disarm_clean_shutdown().unwrap();
        assert!(wd.disarmed);
    }
}
