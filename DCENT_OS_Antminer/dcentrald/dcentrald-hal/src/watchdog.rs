//! Hardware watchdog driver.
//!
//! Wraps the Linux /dev/watchdog interface without writing SoC registers.
//! The watchdog reboots the system if not "kicked" within the configured
//! timeout period. This ensures the miner recovers from daemon crashes.
//!
//! CONFIG_WATCHDOG_NOWAYOUT is NOT set on the S9 kernel, meaning the
//! watchdog CAN be stopped (by closing the fd after writing "V"). This is
//! driver-specific: the held CV1835 driver instead leaves a kernel feeding
//! timer after magic close with nowayout=false. A completed write is not
//! portable evidence that the hardware watchdog was disabled.

use std::fs;

use crate::{HalError, Result};

/// Default watchdog device path.
pub const WATCHDOG_DEV: &str = "/dev/watchdog";

/// Linux magic-close marker; release behavior depends on driver and nowayout.
pub const WATCHDOG_MAGIC_CLOSE: u8 = b'V';

#[cfg(target_env = "musl")]
type WatchdogIoctlRequest = libc::c_int;

#[cfg(not(target_env = "musl"))]
type WatchdogIoctlRequest = libc::c_ulong;

fn watchdog_ioctl_request(req: libc::c_ulong) -> WatchdogIoctlRequest {
    req as WatchdogIoctlRequest
}

fn timeout_argument(seconds: u32) -> Result<libc::c_int> {
    match libc::c_int::try_from(seconds) {
        Ok(seconds) if seconds > 0 => Ok(seconds),
        _ => Err(HalError::Watchdog(format!(
            "watchdog timeout must be in 1..={}, got {seconds}",
            libc::c_int::MAX
        ))),
    }
}

fn effective_timeout(seconds: libc::c_int) -> Result<u32> {
    if seconds <= 0 {
        return Err(HalError::Watchdog(format!(
            "kernel returned invalid watchdog timeout {seconds}"
        )));
    }
    Ok(seconds as u32)
}

fn require_complete_byte(written: usize, operation: &str) -> Result<()> {
    if written != 1 {
        return Err(HalError::Watchdog(format!(
            "{operation} short write: expected 1 byte, wrote {written}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::WATCHDOG_MAGIC_CLOSE;

    const SOURCE: &str = include_str!("watchdog.rs");

    fn source_after(marker: &str) -> &'static str {
        let start = SOURCE
            .rfind(marker)
            .expect("watchdog source marker missing");
        &SOURCE[start..]
    }

    #[test]
    fn watchdog_magic_close_byte_is_v() {
        assert_eq!(
            WATCHDOG_MAGIC_CLOSE, b'V',
            "Linux watchdog magic-close must write ASCII 'V' before close"
        );
    }

    #[test]
    fn try_close_magic_is_the_only_magic_close_path() {
        let production = source_after("/// Hardware watchdog wrapper.");
        let close_body = source_after("pub fn try_close_magic(&mut self)");
        let drop_body = source_after("impl Drop for Watchdog");

        assert!(
            !production.contains("pub fn close_magic("),
            "a consuming magic-close API would implicitly close the armed fd on write failure"
        );

        assert!(
            close_body.contains("nix::unistd::write(&self.file, &[WATCHDOG_MAGIC_CLOSE])"),
            "try_close_magic must write WATCHDOG_MAGIC_CLOSE before issuing success"
        );
        assert!(
            close_body.contains("if written != 1"),
            "try_close_magic must require one complete magic-close byte before issuing a receipt"
        );
        assert!(
            !drop_body.contains("WATCHDOG_MAGIC_CLOSE")
                && !drop_body.contains("close_magic(")
                && !drop_body.contains("nix::unistd::write("),
            "Watchdog::Drop must remain fail-closed: dropping without an explicit \
             close_magic leaves /dev/watchdog armed so a crashed daemon reboots"
        );
        assert!(
            drop_body.contains("WITHOUT magic close"),
            "Watchdog::Drop must keep an explicit warning that the watchdog remains armed"
        );
        assert!(
            close_body.contains("self.magic_close_completed = true")
                && drop_body.contains("if self.magic_close_completed")
                && drop_body.contains("return;"),
            "a successful explicit magic close must not emit the fail-closed Drop warning"
        );
    }

    #[test]
    fn timeout_uses_positive_signed_linux_ioctl_range() {
        assert!(super::timeout_argument(0).is_err());
        assert_eq!(super::timeout_argument(1).unwrap(), 1);
        assert_eq!(super::timeout_argument(i32::MAX as u32).unwrap(), i32::MAX);
        assert!(super::timeout_argument(i32::MAX as u32 + 1).is_err());
        assert!(super::timeout_argument(u32::MAX).is_err());
        assert!(super::effective_timeout(-1).is_err());
        assert!(super::effective_timeout(0).is_err());
        assert_eq!(super::effective_timeout(32).unwrap(), 32);
    }

    #[test]
    fn keepalive_requires_one_complete_byte() {
        assert!(super::require_complete_byte(0, "kick").is_err());
        assert!(super::require_complete_byte(1, "kick").is_ok());
        assert!(super::require_complete_byte(2, "kick").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn owned_pipe_observes_feed_then_one_way_magic_close() {
        use std::io::Read;
        let (read, write) = nix::unistd::pipe().unwrap();
        let mut read = std::fs::File::from(read);
        let mut watchdog = super::Watchdog {
            file: std::fs::File::from(write),
            magic_close_completed: false,
        };
        watchdog.kick().unwrap();
        let mut byte = [0xff];
        read.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [0]);
        watchdog.try_close_magic().unwrap();
        read.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [WATCHDOG_MAGIC_CLOSE]);
        // A further ordinary byte would cancel the held CV driver's magic
        // close flag. Prevent success-after-close from hiding that transition.
        assert!(watchdog.kick().is_err());
        assert!(watchdog.set_timeout(30).is_err());
        drop(watchdog);
        assert_eq!(read.read(&mut byte).unwrap(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn invalid_timeout_is_rejected_before_ioctl_on_owned_pipe() {
        let (_read, write) = nix::unistd::pipe().unwrap();
        let mut watchdog = super::Watchdog {
            file: std::fs::File::from(write),
            magic_close_completed: false,
        };
        for timeout in [0, i32::MAX as u32 + 1, u32::MAX] {
            let error = watchdog.set_timeout(timeout).unwrap_err().to_string();
            assert!(error.contains("timeout must be"), "{error}");
        }
        watchdog.try_close_magic().unwrap();
    }
}

/// Hardware watchdog wrapper.
pub struct Watchdog {
    /// Owned file handle for /dev/watchdog.
    file: fs::File,
    magic_close_completed: bool,
}

impl Watchdog {
    /// Open the watchdog device.
    ///
    /// Opening can immediately arm the watchdog or take over an already
    /// running timer. Never call this method merely to inspect its status.
    pub fn open() -> Result<Self> {
        let file = fs::OpenOptions::new()
            .write(true)
            .open(WATCHDOG_DEV)
            .map_err(|e| HalError::DeviceOpen {
                path: WATCHDOG_DEV.to_string(),
                source: e,
            })?;

        tracing::info!("Watchdog opened — hardware timer may be active");

        Ok(Self {
            file,
            magic_close_completed: false,
        })
    }

    /// Kick (pet) the watchdog to reset the countdown timer.
    ///
    /// Must be called at regular intervals (typically every 5 seconds)
    /// to prevent a system reboot.
    pub fn kick(&self) -> Result<()> {
        self.require_open_lifecycle()?;
        let written = nix::unistd::write(&self.file, &[0])
            .map_err(|e| HalError::Watchdog(format!("kick failed: {}", e)))?;
        require_complete_byte(written, "kick")
    }

    /// Set the watchdog timeout in seconds.
    ///
    /// Uses the standard Linux WDIOC_SETTIMEOUT ioctl to configure how long
    /// the watchdog waits before rebooting if not kicked.
    /// BUG FIX (2026-04-11): timeout_s was parsed from config but never applied.
    #[cfg(unix)]
    pub fn set_timeout(&self, seconds: u32) -> Result<u32> {
        use std::os::fd::AsRawFd;
        // WDIOC_SETTIMEOUT = _IOWR('W', 6, int) = 0xC0045706
        const WDIOC_SETTIMEOUT: libc::c_ulong = 0xC004_5706u32 as libc::c_ulong;
        self.require_open_lifecycle()?;
        let mut secs = timeout_argument(seconds)?;
        // SAFETY: the owned descriptor remains live and secs is a writable
        // Linux int for the full synchronous ioctl call. No pointer escapes.
        let ret = unsafe {
            libc::ioctl(
                self.file.as_raw_fd(),
                watchdog_ioctl_request(WDIOC_SETTIMEOUT),
                &mut secs,
            )
        };
        if ret < 0 {
            return Err(HalError::Watchdog(format!(
                "WDIOC_SETTIMEOUT({}) ioctl failed: {}",
                seconds,
                std::io::Error::last_os_error(),
            )));
        }
        let effective = effective_timeout(secs)?;
        tracing::info!(
            requested = seconds,
            actual = secs,
            "Watchdog timeout set to {}s",
            secs
        );
        Ok(effective)
    }

    fn require_open_lifecycle(&self) -> Result<()> {
        if self.magic_close_completed {
            return Err(HalError::Watchdog(
                "watchdog magic-close write already completed; no further feeds or timeout changes are allowed".into(),
            ));
        }
        Ok(())
    }

    /// Attempt the watchdog magic-close write without surrendering ownership.
    ///
    /// On error the caller must retain this device: dropping an armed watchdog
    /// descriptor is not a portable fail-closed guarantee across Linux drivers.
    pub fn try_close_magic(&mut self) -> Result<()> {
        let written = nix::unistd::write(&self.file, &[WATCHDOG_MAGIC_CLOSE])
            .map_err(|e| HalError::Watchdog(format!("magic close failed: {}", e)))?;
        if written != 1 {
            return Err(HalError::Watchdog(format!(
                "magic close short write: expected 1 byte, wrote {written}"
            )));
        }
        self.magic_close_completed = true;
        tracing::info!(
            "Watchdog magic-close byte write completed; kernel timer state remains unmeasured"
        );
        Ok(())
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        if self.magic_close_completed {
            return;
        }
        // WARNING: Dropping without writing "V" requests the driver's
        // unexpected-close behavior. Exact reset behavior is driver-specific;
        // the safety owner must not infer a stable state from descriptor drop.
        tracing::warn!(
            "Watchdog dropped WITHOUT magic close — driver reset disposition remains unresolved"
        );
    }
}
