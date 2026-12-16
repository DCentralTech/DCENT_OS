//! Linux-start, STOP-only GPIO907 ownership for the exact stock Hydro route.
//!
//! Stock8f584fa9:362d4 ->1cb8c ->479e8 ->46784, literal715e9='1'.
//! This constructor needs no FPGA map/load receipt, ASIC census or factory page.
//! Current U-Boot loadb precedes Linux; no pre-U-Boot cutoff is claimed.
//! Controller checks follow native s19_bm1398_native_mining.rs's existing
//! require_bm1398_power_controller_at; air dispatch/polarity recipes stay separate.
//! A GPIO command/readback is software OFF evidence, not measured rail isolation.

use super::{controller, private_text, StockHydroPicOwner, TARGET};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BootBinding {
    boot_id: String,
    target: String,
}
impl BootBinding {
    pub(super) fn system() -> Result<Self, String> {
        Self::checked(
            private_text("/proc/sys/kernel/random/boot_id")?,
            private_text("/etc/dcentos/board_target")?,
        )
    }
    fn checked(boot: String, target: String) -> Result<Self, String> {
        let boot = boot.trim();
        if boot.len() != 36
            || !boot.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
            || target.trim() != TARGET
        {
            return Err("STOP owner needs this boot's protected exact Hydro target".into());
        }
        Ok(Self {
            boot_id: boot.to_owned(),
            target: target.trim().to_owned(),
        })
    }
    pub(super) fn boot_id(&self) -> &str {
        &self.boot_id
    }
    pub(super) fn target(&self) -> &str {
        &self.target
    }
}

// Kept private and fixed to GPIO907. The public system constructor accepts no
// path, GPIO number, active level, model string, write bytes or backend.
trait StopGpio: Send {
    fn high_and_readback(&mut self) -> Result<(), String>;
}
struct NativeStopGpio {
    direction: File,
    value: File,
    active_low: File,
}
fn open_attribute(path: &Path, read: bool, write: bool) -> Result<File, String> {
    OpenOptions::new()
        .read(read)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}
fn write_once(file: &mut File, bytes: &[u8]) -> Result<(), String> {
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let written = file.write(bytes).map_err(|e| e.to_string())?;
    if written != bytes.len() {
        return Err("STOP GPIO attribute write was short; OFF remains unconfirmed".into());
    }
    Ok(())
}
fn read_bit(file: &mut File) -> Result<u8, String> {
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut text = String::new();
    Read::by_ref(file)
        .take(16)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    match text.trim() {
        "0" => Ok(0),
        "1" => Ok(1),
        _ => Err("STOP GPIO attribute is not a raw bit".into()),
    }
}

/// Same observed PS bank/DT law as the existing native BM1398 controller check.
/// This does not select an air mining route or infer polarity from a chip ID.
fn require_controller(root: &Path) -> Result<(), String> {
    let mut owners = 0;
    for entry in std::fs::read_dir(root).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.file_name().to_string_lossy().starts_with("gpiochip") {
            continue;
        }
        let path = entry.path();
        let number = |name: &str| -> Result<u32, String> {
            std::fs::read_to_string(path.join(name))
                .map_err(|e| e.to_string())?
                .trim()
                .parse::<u32>()
                .map_err(|e| e.to_string())
        };
        let (base, count) = (number("base")?, number("ngpio")?);
        if base <= 907 && 907_u32.saturating_sub(base) < count {
            owners += 1;
            if (base, count) != (906, 118) {
                return Err("Hydro STOP GPIO907 controller allocation differs from PS bank".into());
            }
            let node = path.join("device/of_node");
            if !std::fs::read(node.join("compatible"))
                .map_err(|e| e.to_string())?
                .split(|&b| b == 0)
                .any(|s| s == b"xlnx,zynq-gpio-1.0")
                || std::fs::read(node.join("reg")).map_err(|e| e.to_string())?
                    != [0xe0, 0, 0xa0, 0, 0, 0, 0x10, 0]
            {
                return Err(
                    "Hydro STOP GPIO907 observed controller is not e000a000 Zynq PS".into(),
                );
            }
        }
    }
    if owners != 1 {
        return Err("Hydro STOP GPIO907 needs exactly one observed PS controller".into());
    }
    Ok(())
}
impl NativeStopGpio {
    fn open_at(root: &Path) -> Result<Self, String> {
        require_controller(root)?;
        let pin = root.join("gpio907");
        if !pin.exists() {
            write_once(
                &mut open_attribute(&root.join("export"), false, true)?,
                b"907",
            )?;
        }
        let mut active_low = open_attribute(&pin.join("active_low"), true, false)?;
        if read_bit(&mut active_low)? != 0 {
            return Err("Hydro STOP GPIO907 must expose raw active_low=0 levels".into());
        }
        Ok(Self {
            direction: open_attribute(&pin.join("direction"), false, true)?,
            value: open_attribute(&pin.join("value"), true, true)?,
            active_low,
        })
    }
}
impl StopGpio for NativeStopGpio {
    fn high_and_readback(&mut self) -> Result<(), String> {
        if read_bit(&mut self.active_low)? != 0 {
            return Err("Hydro STOP raw GPIO polarity changed; OFF remains unconfirmed".into());
        }
        // One atomic direction/HIGH write avoids an output-low transient.
        // No restore-to-inherited-state or LOW operation exists in this owner.
        write_once(&mut self.direction, b"high")?;
        write_once(&mut self.value, b"1")?;
        if read_bit(&mut self.value)? != 1 {
            return Err("Hydro STOP GPIO907 HIGH readback failed; OFF remains unconfirmed".into());
        }
        Ok(())
    }
}

/// Independent Linux GPIO cutoff, obtainable before a stock FPGA map exists.
/// Share the returned Arc with bootstrap and the safety owner. This owns no ON
/// method and never restores an inherited level when dropped.
pub struct StockHydroStopOwner {
    boot: BootBinding,
    gpio: Mutex<Box<dyn StopGpio>>,
    identity: Arc<()>,
    terminal: AtomicBool,
    bound: OnceLock<Arc<StockHydroPicOwner>>,
}
/// Only an actual successful HIGH write/readback can create this receipt.
/// It proves a software GPIO OFF command, not a measured physical rail cut.
#[derive(Clone, Debug)]
pub struct StockHydroGpioOffReceipt {
    issuer: Arc<()>,
    acquired_at: Instant,
    terminal: bool,
}
impl StockHydroGpioOffReceipt {
    pub fn acquired_at(&self) -> Instant {
        self.acquired_at
    }
    pub fn is_terminal(&self) -> bool {
        self.terminal
    }
    pub fn belongs_to(&self, owner: &StockHydroStopOwner) -> bool {
        Arc::ptr_eq(&self.issuer, &owner.identity)
    }
}
impl StockHydroStopOwner {
    /// No FPGA receipt/device/map, ASIC census, EEPROM page or calibration is
    /// read here. Protected installed target is selected software identity;
    /// observed GPIO controller/raw polarity/readback are separate facts.
    pub fn acquire_system() -> Result<(Arc<Self>, StockHydroGpioOffReceipt), String> {
        let boot = BootBinding::system()?;
        let io = NativeStopGpio::open_at(Path::new("/sys/class/gpio"))?;
        Self::acquire(boot, Box::new(io))
    }
    fn acquire(
        boot: BootBinding,
        io: Box<dyn StopGpio>,
    ) -> Result<(Arc<Self>, StockHydroGpioOffReceipt), String> {
        let owner = Arc::new(Self {
            boot,
            gpio: Mutex::new(io),
            identity: Arc::new(()),
            terminal: AtomicBool::new(false),
            bound: OnceLock::new(),
        });
        let receipt = owner.assert_off()?;
        Ok((owner, receipt))
    }
    pub fn terminal(&self) -> bool {
        self.terminal.load(Ordering::SeqCst)
    }
    fn assert_off(&self) -> Result<StockHydroGpioOffReceipt, String> {
        // A poisoned prior STOP operation must not prevent a monotonic OFF
        // retry. Its old failure never becomes a receipt without new readback.
        let mut gpio = self.gpio.lock().unwrap_or_else(|p| p.into_inner());
        gpio.high_and_readback()?;
        Ok(StockHydroGpioOffReceipt {
            issuer: self.identity.clone(),
            acquired_at: Instant::now(),
            terminal: self.terminal(),
        })
    }
    pub fn terminal_stop(&self) -> Result<StockHydroGpioOffReceipt, String> {
        self.terminal.store(true, Ordering::SeqCst);
        if let Some(owner) = self.bound.get() {
            owner.latch_terminal();
        }
        // Neither binding nor this GPIO mutex is the IIC/query lane. An
        // unresolved PIC parser or blocked management lane cannot gate OFF.
        self.assert_off()
    }
    /// Join the actual private current-boot management owner after mapping.
    /// No caller model strings, replacement mapper or generic PIC service.
    pub fn bind_management(
        self: &Arc<Self>,
        management: Arc<StockHydroPicOwner>,
    ) -> Result<JoinedStockHydroStopOwner, String> {
        if management.boot.as_ref() != Some(&self.boot) {
            return Err("Hydro STOP/management must share the actual validated boot/target".into());
        }
        if controller(management.registers.as_ref())? != management.observation {
            return Err("Hydro STOP join observed a changed retained management population".into());
        }
        // Native reads above validate this process's retained raw fabric lease.
        // Once bound, a different live/raw owner can never use this cutoff as
        // its identity. A new replacement lifecycle acquires its own OFF first.
        let _ = self.bound.set(management.clone());
        if !self
            .bound
            .get()
            .is_some_and(|bound| Arc::ptr_eq(bound, &management))
        {
            return Err("Hydro STOP is already bound to another management owner".into());
        }
        if self.terminal() {
            management.latch_terminal();
        }
        Ok(JoinedStockHydroStopOwner {
            stop: self.clone(),
            management,
        })
    }
}

/// Retains the original management Arc/map/lease beside its independent STOP.
#[derive(Clone)]
pub struct JoinedStockHydroStopOwner {
    stop: Arc<StockHydroStopOwner>,
    management: Arc<StockHydroPicOwner>,
}
impl JoinedStockHydroStopOwner {
    pub fn management(&self) -> &Arc<StockHydroPicOwner> {
        &self.management
    }
    pub fn terminal_stop(&self) -> Result<StockHydroGpioOffReceipt, String> {
        self.stop.terminal_stop()
    }
    pub fn terminal(&self) -> bool {
        self.stop.terminal() || self.management.terminal()
    }
}

#[cfg(test)]
#[path = "stock_s19_hydro_stop_tests.rs"]
mod tests;

#[path = "stock_s19_hydro_reset.rs"]
mod reset;
pub(super) use reset::lock_reset;
pub use reset::StockHydroResetObservation;
