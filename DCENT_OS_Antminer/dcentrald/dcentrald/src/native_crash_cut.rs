// SPDX-License-Identifier: GPL-3.0-or-later
//! Emergency GPIO authority for one native owner and one daemon invocation.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::OnceLock;

use crate::runtime::watchdog_feed_gate::WatchdogFeedStopSignal;
use anyhow::{ensure, Context, Result};

struct RawOff {
    direction: File,
    command: &'static [u8],
    feed: WatchdogFeedStopSignal,
}

impl RawOff {
    fn write(&self) -> bool {
        // A positional write needs no shared seek cursor, including when two
        // threads panic together. "high"/"low" on direction sets the RAW level.
        for _ in 0..4 {
            match self.direction.write_at(self.command, 0) {
                Ok(n) => return n == self.command.len(),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        false
    }
}

pub(crate) struct NativeCrashCut {
    off: OnceLock<RawOff>,
    armed: AtomicBool,
    terminal: AtomicBool,
    writing: AtomicBool,
}

impl NativeCrashCut {
    pub(crate) const fn new() -> Self {
        Self {
            off: OnceLock::new(),
            armed: AtomicBool::new(false),
            terminal: AtomicBool::new(false),
            writing: AtomicBool::new(false),
        }
    }

    /// Called after the admitted owner has prepared direction and checked OFF.
    /// The descriptor stays owned through process exit, including after disarm:
    /// a hook already in progress can never write to a recycled descriptor.
    pub(crate) fn arm(&self, pin: &Path, high: bool, feed: WatchdogFeedStopSignal) -> Result<()> {
        ensure!(
            std::fs::read_to_string(pin.join("active_low"))?.trim() == "0",
            "GPIO907 crash custody requires raw readback"
        );
        let expected = if high { "1" } else { "0" };
        ensure!(
            std::fs::read_to_string(pin.join("value"))?.trim() == expected,
            "GPIO907 must be OFF before arming"
        );
        let direction = OpenOptions::new().write(true).open(pin.join("direction"))?;
        let off = RawOff {
            direction,
            feed,
            command: if high { b"high" } else { b"low" },
        };
        // Exercise the very same positional write the abort hook will use.
        // An openable but unusable descriptor must refuse startup before ON.
        ensure!(
            off.write(),
            "retained GPIO907 OFF write failed during admission"
        );
        ensure!(
            std::fs::read_to_string(pin.join("value"))?.trim() == expected,
            "retained GPIO907 OFF readback mismatch"
        );
        ensure!(
            self.off.set(off).is_ok(),
            "native crash custody already claimed"
        );
        self.armed.store(true, SeqCst);
        self.require_live()
    }

    pub(crate) fn require_live(&self) -> Result<()> {
        ensure!(
            self.armed.load(SeqCst) && !self.terminal.load(SeqCst),
            "native energization fenced"
        );
        Ok(())
    }

    pub(crate) fn fence(&self) {
        self.terminal.store(true, SeqCst);
    }

    pub(crate) fn disarm_after_closeout(&self) {
        self.armed.store(false, SeqCst);
    }

    /// Publish just the final mutating syscall. Path lookup, formatting and
    /// readback are outside this window. A racing writer also reissues OFF.
    pub(crate) fn while_energizing(&self, write: impl FnOnce() -> Result<()>) -> Result<()> {
        let off = self.off.get().context("missing native crash custody")?;
        ensure!(
            !self.writing.swap(true, SeqCst),
            "concurrent native ON writers"
        );
        let result = self.require_live().and_then(|()| write());
        if self.terminal.load(SeqCst) {
            off.write();
        }
        self.writing.store(false, SeqCst);
        result.and_then(|()| self.require_live())
    }

    /// Atomic initial direction avoids a transient ON when selecting output.
    /// Every write capable of powering a rail or releasing reset is fenced.
    pub(crate) fn drive_checked(&self, pin: &Path, high: bool, energizing: bool) -> Result<()> {
        let direction: &[u8] = if high { b"high" } else { b"low" };
        let value = if high { "1" } else { "0" };
        for (attr, bytes) in [("direction", direction), ("value", value.as_bytes())] {
            let path = pin.join(attr);
            if energizing {
                self.require_live()?;
                let mut writer = OpenOptions::new().write(true).truncate(true).open(&path)?;
                self.while_energizing(|| {
                    ensure!(
                        writer.write(bytes)? == bytes.len(),
                        "short native GPIO write"
                    );
                    Ok(())
                })?;
            } else {
                std::fs::write(path, bytes)?;
            }
        }
        ensure!(
            std::fs::read_to_string(pin.join("value"))?.trim() == value,
            "native GPIO readback mismatch"
        );
        Ok(())
    }

    pub(crate) fn panic_cut(&self) {
        // Also fence a normal thread racing publication before its first ON.
        self.fence();
        if !self.armed.load(SeqCst) {
            return;
        }
        if let Some(off) = self.off.get() {
            off.feed.close_terminal_lock_free();
            // Force OFF immediately. If an admitted syscall was in flight,
            // force OFF again after its retirement (or the bounded wait).
            let in_flight = self.writing.load(SeqCst);
            let first_ok = off.write();
            if in_flight || !first_ok {
                for _ in 0..128 {
                    if !self.writing.load(SeqCst) {
                        break;
                    }
                    std::thread::yield_now();
                }
                off.write();
            }
        }
    }
}
