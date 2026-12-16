// SPDX-License-Identifier: GPL-3.0-or-later
//! Native BM1398 mining (NBP1901, NBS1902, NBT1903, BHB28611, BHB28701, and BHB28501).
//! Per-bin profiles live in the `platform` submodule. Stock controller/
//! sensor dialects and modern FPGA transport evidence are retained in
//! campaign evidence/r07. No stock process is launched. One worker owns
//! PIC/APW/temperature I/O for the entire run.

use crate::native_crash_cut::NativeCrashCut;
use crate::native_router_stall::RouterStall;
use anyhow::{anyhow, bail, ensure, Context, Result};
use dcentrald_common::runtime_hardware_recipe::{PowerControlPolarity, RuntimeHardwareRecipe};
use dcentrald_common::s19_bm1398_runtime::{executor::*, Bm1398FpgaMidstateMode};
use dcentrald_hal::chain_backend::Bm1397PlusChainBackend;
use dcentrald_hal::fan::{Am2FanModePolicy, FanController, FanVariant};
use dcentrald_hal::fpga_chain::FpgaChain;
use dcentrald_hal::i2c::I2cServiceHandle;
#[cfg(test)]
use dcentrald_hal::i2c::I2cTransactionStep;
use dcentrald_hal::platform::am2_bm1398::fpga::{validate_fabric, Bm1398FpgaWorkConfig};
#[cfg(test)]
use dcentrald_hal::platform::am2_bm1398::nbp1901_temperature_steps as temperature_steps;
use dcentrald_hal::platform::am2_bm1398::{
    Am2Bm1398BoardKind, Am2Bm1398ChainIo, Am2Bm1398Custody, Am2Bm1398Io, Nbp1901PicService,
};
use dcentrald_hal::platform::HardwareMutationGateOwner;
use dcentrald_stratum::types::{JobTemplate, StratumState, StratumStatus, ValidShare};
use dcentrald_stratum::work::{MiningWork, WorkBuilder};
use dcentrald_stratum::WorkBuildError;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::config::DcentraldConfig;
#[path = "s19_bm1398_fabric_identity.rs"]
mod fabric_identity;
#[path = "s19_bm1398_platform.rs"]
pub(crate) mod platform;
use crate::runtime::safety_watchdog::{
    Bm1398WatchdogShutdownManifest, SafetyLiveness, SafetyWatchdogOwner, WatchdogDisarmPermit,
};
use crate::runtime::teardown_budget::{TeardownBudgetView, TeardownDisarmAuthority, TeardownStage};

#[derive(Debug)]
struct TerminalSafeOffError {
    source: anyhow::Error,
    _receipt: crate::runtime::safety_watchdog::WatchdogCloseoutReceipt,
}
impl std::fmt::Display for TerminalSafeOffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.source)
    }
}
impl std::error::Error for TerminalSafeOffError {}
pub(crate) fn is_terminal_safe_off_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<TerminalSafeOffError>().is_some())
}

/// Only this module can construct physical/actor completion evidence.
pub(crate) struct Bm1398SafeOffEvidence {
    budget: TeardownBudgetView,
    gpio_off: bool,
    all_pic_off: bool,
    actors_joined: bool,
}
impl Bm1398SafeOffEvidence {
    pub(crate) fn completed(&self) -> bool {
        self.gpio_off && self.all_pic_off && self.actors_joined
    }
    pub(crate) fn same_teardown_budget(&self, authority: &TeardownDisarmAuthority) -> bool {
        self.budget.same_budget(authority)
    }
}

/// JoinHandles detach on drop. Keep every API/router actor in an aborting
/// owner even when startup returns early or the enclosing future is cancelled.
struct OwnedActors {
    shutdown: CancellationToken,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}
impl OwnedActors {
    async fn stop_and_join(&mut self) -> bool {
        self.shutdown.cancel();
        for task in &self.tasks {
            task.abort();
        }
        let mut joined = true;
        for task in &mut self.tasks {
            joined &= tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .is_ok();
        }
        joined
    }
}
impl Drop for OwnedActors {
    fn drop(&mut self) {
        self.shutdown.cancel();
        for task in &self.tasks {
            task.abort();
        }
    }
}

static CRASH_CUT: NativeCrashCut = NativeCrashCut::new();

pub(crate) fn panic_teardown() {
    CRASH_CUT.panic_cut();
}

fn ensure_gpio_exported_at(root: &std::path::Path, gpio: u32) -> Result<()> {
    let pin = root.join(format!("gpio{gpio}"));
    let value = pin.join("value");
    if value.exists() {
        return Ok(());
    }
    if !pin.exists() {
        let export = root.join("export");
        if let Err(err) = std::fs::write(&export, gpio.to_string()) {
            if !pin.exists() {
                return Err(err).with_context(|| {
                    format!("failed to export GPIO{gpio} via {}", export.display())
                });
            }
        }
    }
    for _ in 0..25 {
        if value.exists() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    ensure!(
        value.exists(),
        "GPIO{gpio} did not expose {} after export",
        value.display()
    );
    Ok(())
}

fn gpio_read_at(root: &std::path::Path, gpio: u32) -> Result<bool> {
    ensure_gpio_exported_at(root, gpio)?;
    match std::fs::read_to_string(root.join(format!("gpio{gpio}/value")))?.trim() {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => bail!("GPIO{gpio} invalid input"),
    }
}

fn gpio_read(gpio: u32) -> Result<bool> {
    gpio_read_at(std::path::Path::new("/sys/class/gpio"), gpio)
}

fn bm1398_mode_cooling_cap_pwm(mode_active: &str, configured_max_pwm: u8) -> u8 {
    let ceiling = match mode_active.trim().to_ascii_lowercase().as_str() {
        "standard" | "advanced" | "industrial" | "hacker" | "performance" | "balanced"
        | "mining" => dcentrald_hal::fan::PWM_INDUSTRIAL_MAX,
        // Fail closed: empty, home/quiet/silent/heater/heating, and any unknown mode
        // stay strictly capped at Home PWM-30 (`PWM_SAFETY_MAX`).
        _ => dcentrald_hal::fan::PWM_SAFETY_MAX,
    };
    configured_max_pwm.min(ceiling)
}

/// Retain the exact admitted wiring for this owner. A BM1398 chip identity
/// cannot establish the controller's electrical polarity.
#[derive(Debug)]
struct Bm1398PowerControl {
    polarity: PowerControlPolarity,
}

impl Bm1398PowerControl {
    fn capture(board_target: &str, recipe: Option<&RuntimeHardwareRecipe>) -> Result<Self> {
        let recipe = recipe.context("BM1398 power control requires an admitted hardware recipe")?;
        ensure!(
            recipe.board_target() == board_target,
            "BM1398 power control recipe belongs to another board target"
        );
        let polarity = recipe
            .gpio907_polarity()
            .context("BM1398 GPIO907 polarity is unproved for the exact hardware recipe")?;
        Ok(Self { polarity })
    }

    fn set_hash_power_at(
        &self,
        root: &std::path::Path,
        enabled: bool,
        cut: &NativeCrashCut,
    ) -> Result<()> {
        require_bm1398_power_controller_at(root)?;
        let pin = root.join("gpio907");
        if !pin.exists() {
            std::fs::write(root.join("export"), "907")?;
        }
        ensure!(
            std::fs::read_to_string(pin.join("active_low"))?.trim() == "0",
            "BM1398 GPIO907 must expose raw levels (active_low=0)"
        );
        let off = self.polarity.off_level();
        cut.drive_checked(&pin, if enabled { !off } else { off }, enabled)
    }

    fn set_hash_power(&self, enabled: bool) -> Result<()> {
        self.set_hash_power_at(std::path::Path::new("/sys/class/gpio"), enabled, &CRASH_CUT)
    }

    fn cut_power_checked(&self) -> Result<()> {
        self.set_hash_power(false)
    }

    fn require_off_level(&self, observed: bool) -> Result<()> {
        ensure!(
            observed == self.polarity.off_level(),
            "BM1398 power remains on"
        );
        Ok(())
    }
}

/// GPIO907 is PS bank line1 only with this exact observed Linux allocation.
/// A sibling controller or another kernel's numbering must never be driven.
fn require_bm1398_power_controller_at(root: &std::path::Path) -> Result<()> {
    let mut owners = 0;
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with("gpiochip") {
            continue;
        }
        let path = entry.path();
        let base: u32 = std::fs::read_to_string(path.join("base"))?.trim().parse()?;
        let count: u32 = std::fs::read_to_string(path.join("ngpio"))?
            .trim()
            .parse()?;
        if base <= 907 && 907_u32.saturating_sub(base) < count {
            owners += 1;
            ensure!(
                base == 906 && count == 118,
                "BM1398 GPIO907 controller allocation differs from the stock PS bank"
            );
            let node = path.join("device/of_node");
            let compatible = std::fs::read(node.join("compatible"))?;
            ensure!(
                compatible
                    .split(|&b| b == 0)
                    .any(|s| s == b"xlnx,zynq-gpio-1.0"),
                "BM1398 GPIO907 is not the Zynq PS controller"
            );
            ensure!(
                std::fs::read(node.join("reg"))? == [0xe0, 0, 0xa0, 0, 0, 0, 0x10, 0],
                "BM1398 GPIO907 controller address differs from e000a000"
            );
        }
    }
    ensure!(
        owners == 1,
        "BM1398 GPIO907 requires exactly one observed PS bank owner"
    );
    Ok(())
}

fn uio_number(name: &str) -> Result<u8> {
    let mut matches = vec![];
    for entry in std::fs::read_dir("/sys/class/uio")? {
        let entry = entry?;
        if std::fs::read_to_string(entry.path().join("name"))?.trim() == name {
            matches.push(
                entry
                    .file_name()
                    .to_str()
                    .context("UIO name")?
                    .strip_prefix("uio")
                    .context("UIO index")?
                    .parse::<u8>()?,
            );
        }
    }
    ensure!(
        matches.len() == 1,
        "required unique UIO role {name} not found"
    );
    Ok(matches[0])
}

/// Commands and responses use the same FIFO opened by the runtime. Work
/// ownership remains in the executor; no second handle or raw serial driver.
struct CommandBackend {
    fifo: Arc<FpgaChain>,
    conversation: Mutex<()>,
}
impl CommandBackend {
    fn command(&self, bytes: &[u8]) -> dcentrald_hal::Result<()> {
        let _lock = self
            .conversation
            .lock()
            .map_err(|_| hal_error("command lock poisoned"))?;
        for chunk in bytes.chunks(4) {
            let mut word = [0; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            self.fifo.write_cmd(u32::from_le_bytes(word));
        }
        Ok(())
    }
    fn write_register(
        &self,
        address: Option<u8>,
        register: u8,
        value: u32,
    ) -> dcentrald_hal::Result<()> {
        let data = value.to_be_bytes();
        self.command(&[
            if address.is_some() { 0x41 } else { 0x51 },
            9,
            address.unwrap_or(0),
            register,
            data[0],
            data[1],
            data[2],
            data[3],
        ])
    }
}
fn hal_error(message: &str) -> dcentrald_hal::HalError {
    dcentrald_hal::HalError::Platform(message.into())
}
impl Bm1397PlusChainBackend for CommandBackend {
    #[cfg(feature = "sim-hal")]
    fn sim_owns_fpga(&self, fifo: &FpgaChain) -> bool {
        std::ptr::eq(self.fifo.as_ref(), fifo)
            && fifo.sim_chain_observer().is_ok()
            && [fifo.common.raw_fd(), fifo.cmd.raw_fd(), fifo.work_rx.raw_fd(), fifo.work_tx.raw_fd()]
                .iter().all(|fd| *fd == -1)
    }

    fn set_baud_rate(&self, baud: u32) -> dcentrald_hal::Result<()> {
        let divisor = match baud {
            115_200 => 108,
            dcentrald_common::s19_bm1398_runtime::BM1398_RUNTIME_WORK_BAUD => 7,
            _ => return Err(hal_error("unsupported BM1398 retained carrier baud")),
        };
        // The held modern setter uses100MHz/(8*(divisor+1)), independently
        // of the S9-only200MHz/16 helper. The exact donor and observed100MHz
        // FCLK are retained by FabricIdentity. Divisor7 is exact;108 keeps
        // the stock startup tolerance at115200.
        self.fifo.set_baud(divisor);
        if self.fifo.read_baud() != divisor {
            return Err(hal_error("NBP1901 baud readback mismatch"));
        }
        Ok(())
    }
    fn set_response_body_len(&self, length: usize) -> dcentrald_hal::Result<()> {
        if length != 7 {
            return Err(hal_error("BM1398 requires seven-byte body"));
        }
        Ok(())
    }
    fn send_get_address_bm1397plus(&self) -> dcentrald_hal::Result<()> {
        self.command(&[0x52, 5, 0, 0])
    }
    fn send_chain_inactive_bm1397plus(&self) -> dcentrald_hal::Result<()> {
        self.command(&[0x53, 5, 0, 0])
    }
    fn send_set_address_bm1397plus(&self, address: u8) -> dcentrald_hal::Result<()> {
        self.command(&[0x40, 5, address, 0])
    }
    fn send_write_reg_broadcast_bm1397plus(
        &self,
        reg: u8,
        value: u32,
    ) -> dcentrald_hal::Result<()> {
        self.write_register(None, reg, value)
    }
    fn send_write_reg_bm1397plus(
        &self,
        addr: u8,
        reg: u8,
        value: u32,
    ) -> dcentrald_hal::Result<()> {
        self.write_register(Some(addr), reg, value)
    }
    fn send_read_reg_bm1397plus(&self, addr: u8, reg: u8) -> dcentrald_hal::Result<()> {
        self.command(&[0x42, 5, addr, reg])
    }
    fn read_response_frame(&self, out: &mut [u8], timeout_ms: u64) -> dcentrald_hal::Result<usize> {
        if out.len() < 7 {
            return Err(hal_error("short BM1398 response buffer"));
        }
        let _lock = self
            .conversation
            .lock()
            .map_err(|_| hal_error("response lock poisoned"))?;
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.min(30_000));
        loop {
            if let Some(first) = self.fifo.read_cmd_response() {
                let second_deadline = Instant::now() + Duration::from_millis(20);
                let second = loop {
                    if let Some(value) = self.fifo.read_cmd_response() {
                        break value;
                    }
                    if Instant::now() >= second_deadline {
                        return Err(hal_error("partial BM1398 FIFO response"));
                    }
                    std::thread::sleep(Duration::from_micros(100));
                };
                out[..4].copy_from_slice(&first.to_le_bytes());
                out[4..7].copy_from_slice(&second.to_le_bytes()[..3]);
                return Ok(7);
            }
            if Instant::now() >= deadline {
                return Ok(0);
            }
            std::thread::sleep(Duration::from_micros(100));
        }
    }
    fn read_all_responses(&self, timeout_ms: u64) -> dcentrald_hal::Result<Vec<Vec<u8>>> {
        let end = Instant::now() + Duration::from_millis(timeout_ms.min(30_000));
        let mut result = vec![];
        while Instant::now() < end {
            let mut body = [0; 7];
            if self.read_response_frame(&mut body, 1)? == 7 {
                result.push(body.to_vec());
            }
            if result.len() > 114 {
                return Err(hal_error("BM1398 response count exceeded geometry"));
            }
        }
        Ok(result)
    }
    fn send_work_frame(&self, _: &[u8]) -> dcentrald_hal::Result<()> {
        Err(hal_error("work belongs to native executor"))
    }
    fn poll_nonce_frame(&self, _: &mut [u8], _: u64) -> dcentrald_hal::Result<usize> {
        Err(hal_error("nonce belongs to native executor"))
    }
    fn chain_id(&self) -> u8 {
        self.fifo.chain_id
    }
    fn transport_label(&self) -> &'static str {
        "fpga-fifo-uio"
    }
}

fn decode_temperature(bytes: &[u8]) -> Result<f32> {
    ensure!(
        bytes.len() == 9 && bytes[..5] == [0x3b, 1, 7, 0x3c, 1],
        "NBP1901 PIC temperature acknowledgement mismatch"
    );
    let sum: u16 = bytes[2..7].iter().map(|v| u16::from(*v)).sum();
    ensure!(
        bytes[7..] == sum.to_be_bytes(),
        "NBP1901 PIC temperature checksum mismatch"
    );
    // LM75A is signed two's-complement, MSB first, 0.5 C in bit7.
    let raw = i16::from_be_bytes([bytes[5], bytes[6]]);
    ensure!(raw & 0x7f == 0, "NBP1901 LM75 reserved bits set");
    let value = f32::from(raw) / 256.0;
    ensure!(
        (-20.0..=125.0).contains(&value),
        "NBP1901 implausible temperature"
    );
    Ok(value)
}

struct ThermalSnapshot {
    sampled: Option<Instant>,
    maxima: BTreeMap<u8, f32>,
}
struct Custody {
    power_control: Bm1398PowerControl,
    i2c: I2cServiceHandle,
    pic: Nbp1901PicService,
    fabric: Mutex<fabric_identity::FabricIdentity>,
    board_control: dcentrald_hal::board_control::BoardControl,
    fan: Mutex<FanController>,
    slots: Vec<u8>,
    terminal: Mutex<bool>,
    thermal: tokio::sync::Mutex<ThermalSnapshot>,
    liveness: SafetyLiveness,
    shutdown: CancellationToken,
    pwm: u8,
    cutoff_c: f32,
    /// Bin label used in custody diagnostics ("NBP1901"/"NBS1902"/"NBT1903").
    /// The custody actions themselves are identical across the am2 BM1398
    /// family: every stock topol.conf row binds the same PIC1704 @ 0x20 +
    /// 4x LM75A, AWP12/APW12 @ 0x10 gpio 907 and four-fan C52 topology.
    label: &'static str,
}
impl Custody {
    async fn sample_health(&self) -> Result<()> {
        CRASH_CUT.require_live()?;
        self.fabric
            .lock()
            .map_err(|_| anyhow!("fabric observation lock poisoned"))?
            .verify_unchanged()?;
        ensure!(
            !self.shutdown.is_cancelled(),
            "{} shutdown requested",
            self.label
        );
        ensure!(
            !*self
                .terminal
                .lock()
                .map_err(|_| anyhow!("power lock poisoned"))?,
            "{} terminal power cut",
            self.label
        );
        {
            ensure!(
                self.board_control.read_control_board_mode() & 0x1ff == 0x134,
                "{} stock board mode or two-PWM fan selection changed",
                self.label
            );
            let fan = self.fan.lock().map_err(|_| anyhow!("fan lock poisoned"))?;
            ensure!(
                fan.get_speed_pwm_channels() == (self.pwm, self.pwm),
                "{} PWM readback changed",
                self.label
            );
            ensure!(
                fan.get_tach_snapshot().all_required_channels_moving(),
                "{} fan stopped",
                self.label
            );
        }
        let mut thermal = self.thermal.lock().await;
        if thermal
            .sampled
            .is_some_and(|at| at.elapsed() < Duration::from_secs(1))
        {
            return Ok(());
        }
        let mut maxima = BTreeMap::new();
        for &slot in &self.slots {
            let mut maximum = -20.0_f32;
            for sensor in 0x48..=0x4b {
                let bytes = self
                    .pic
                    .read_temperature(slot, sensor)
                    .await
                    .map_err(anyhow::Error::msg)?;
                let value = decode_temperature(&bytes)?;
                ensure!(
                    value < self.cutoff_c,
                    "{} slot {slot} thermal cutoff: {value} C",
                    self.label
                );
                maximum = maximum.max(value);
            }
            maxima.insert(slot, maximum);
        }
        thermal.maxima = maxima;
        thermal.sampled = Some(Instant::now());
        self.liveness.mark_progress();
        Ok(())
    }
}
impl Am2Bm1398Custody for Custody {
    async fn start(&self, slots: &[u8]) -> std::result::Result<(), String> {
        async {
            ensure!(slots == self.slots, "{} custody slot mismatch", self.label);
            self.power_control.cut_power_checked()?;
            // Held modern runtime 0x2f6d40 checks board-control+0 bit8 then
            // ORs +4 bit8. Its error calls this UART mode switching; do not
            // invent a direct-UART/FIFO polarity from that string. Reproduce
            // the actual stock mutation. C52 low-byte selection is separately
            // established by the retained May21 AM2 four-fan capture.
            ensure!(
                self.board_control.read_board_id().0 & 0x100 != 0,
                "{} fabric lacks stock board UART-mode capability",
                self.label
            );
            self.board_control.enable_c52_fan_mode()?;
            self.board_control.set_control_board_mode_bit8()?;
            {
                let mut fan = self.fan.lock().map_err(|_| anyhow!("fan lock poisoned"))?;
                fan.set_speed(self.pwm);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            // Query and confirm the thermal bridge dialect before using 3b/3c.
            for &slot in slots {
                let bytes = self
                    .pic
                    .read_version(slot)
                    .await
                    .map_err(anyhow::Error::msg)?;
                ensure!(
                    bytes == [5, 0x17, 0x89, 0, 0xa5],
                    "{} thermal bridge requires PIC89",
                    self.label
                );
            }
            self.sample_health().await
        }
        .await
        .map_err(|e| format!("{e:#}"))
    }
    async fn check_health(&self) -> std::result::Result<(), String> {
        self.sample_health().await.map_err(|e| format!("{e:#}"))
    }
    async fn hash_power(&self, enabled: bool) -> std::result::Result<(), String> {
        let terminal = self.terminal.lock().map_err(|_| "power lock poisoned")?;
        if enabled && *terminal {
            return Err(format!("{} energization permanently fenced", self.label));
        }
        self.power_control
            .set_hash_power(enabled)
            .map_err(|e| format!("{e:#}"))
    }
    async fn terminal_power_off(&self) -> std::result::Result<(), String> {
        let mut terminal = self.terminal.lock().map_err(|_| "power lock poisoned")?;
        *terminal = true;
        CRASH_CUT.fence();
        let cutoff = self.power_control.cut_power_checked();
        self.i2c.latch_terminal_safe_off();
        cutoff.map_err(|e| format!("{e:#}"))
    }
    async fn chain_reset(&self, slot: u8, asserted: bool) -> std::result::Result<(), String> {
        if !self.slots.contains(&slot) {
            return Err("reset slot not owned".into());
        }
        let terminal = self.terminal.lock().map_err(|_| "power lock poisoned")?;
        if !asserted && *terminal {
            return Err("reset release after terminal cutoff".into());
        }
        let gpio = dcentrald_hal::board_control::AM2_RESET_GPIOS[usize::from(slot)];
        let sysfs_root = std::path::Path::new("/sys/class/gpio");
        ensure_gpio_exported_at(sysfs_root, gpio).map_err(|e| format!("{e:#}"))?;
        let pin = sysfs_root.join(format!("gpio{gpio}"));
        CRASH_CUT.drive_checked(&pin, !asserted, !asserted).map_err(|e| format!("{e:#}"))
    }
    async fn stop(&self) -> std::result::Result<(), String> {
        self.power_control
            .require_off_level(gpio_read(907).map_err(|e| format!("{e:#}"))?)
            .map_err(|e| format!("{}: {e:#}", self.label))?;
        Ok(()) // fan remains at its confirmed cooling duty after rail cutoff
    }
}

struct WorkLedger {
    slots: Vec<Option<MiningWork>>,
    next: u16,
    seen: HashSet<(u16, u32, u32)>,
    tickets: u64,
    recent: VecDeque<Instant>,
    // Starts at the first committed work and restarts on each verified ticket.
    // FIFO read pauses advance the origin without changing real ticket timestamps.
    ticket_silence_since: Option<Instant>,
    codec: Bm1398FpgaWorkConfig,
}
impl WorkLedger {
    fn new(codec: Bm1398FpgaWorkConfig) -> Self {
        Self {
            slots: vec![None; codec.host_work_id_slots() as usize],
            next: 0,
            seen: HashSet::new(),
            tickets: 0,
            recent: VecDeque::new(),
            ticket_silence_since: None,
            codec,
        }
    }
    fn invalidate(&mut self) {
        self.slots.fill(None);
        self.seen.clear();
        self.ticket_silence_since = None;
    }
    fn prepare(&mut self, work: &MiningWork) -> Result<Vec<u32>> {
        let count = 1_usize << self.codec.midstate_log2();
        // WorkBuilder may produce eight host midstates; the four-midstate
        // FIFO deliberately consumes the corresponding first four versions.
        ensure!(
            !work.midstates.is_empty() && work.midstates.len() <= 8,
            "BM1398 work midstate count"
        );
        let midstates: Vec<[u8; 32]> = (0..count)
            .map(|i| work.midstates[if i < work.midstates.len() { i } else { 0 }])
            .collect();
        self.slots[usize::from(self.next)] = None;
        self.codec
            .encode_work(self.next, work.nbits, work.ntime, work.merkle4, &midstates)
            .map_err(anyhow::Error::msg)
    }
    fn commit(&mut self, work: MiningWork) {
        self.seen.retain(|(id, _, _)| *id != self.next);
        self.slots[usize::from(self.next)] = Some(work);
        self.next = ((u32::from(self.next) + 1) % self.codec.host_work_id_slots()) as u16;
        self.ticket_silence_since.get_or_insert_with(Instant::now);
    }
    fn validate(&mut self, raw: (u32, u32), worker: &str) -> Result<Option<ValidShare>> {
        let extended = ((raw.1 >> 8) & 0xffff) as u16;
        let index = (extended & ((1 << self.codec.midstate_log2()) - 1)) as u8;
        let slot = extended >> self.codec.midstate_log2();
        let Some(Some(work)) = self.slots.get(usize::from(slot)) else {
            return Ok(None);
        };
        let midstate = if usize::from(index) < work.midstates.len() {
            usize::from(index)
        } else {
            0
        };
        let mut version = work.version;
        for _ in 0..midstate {
            let bits = dcentrald_stratum::work::increment_bitmask_pub(
                version & work.version_mask,
                work.version_mask,
            );
            version = (version & !work.version_mask) | bits;
        }
        let header = dcentrald_stratum::v1::job::build_block_header(
            version,
            &work.prev_block_hash,
            &work.merkle_root,
            work.ntime,
            work.nbits,
            raw.0,
        );
        let [ticket, pool] = dcentrald_stratum::work::validate_full_header_targets(
            &header,
            [
                &dcentrald_stratum::work::difficulty_to_target(BM1398_NATIVE_TICKET_DIFFICULTY),
                &work.share_target,
            ],
        );
        // Different FPGA solution slots can carry the same submitted header.
        if (!ticket && !pool) || !self.seen.insert((slot, version, raw.0)) {
            return Ok(None);
        }
        if ticket {
            let now = Instant::now();
            self.tickets += 1;
            self.ticket_silence_since = Some(now);
            self.recent.push_back(now);
        }
        if !pool {
            return Ok(None);
        }
        Ok(Some(ValidShare {
            work_generation: work.work_generation,
            pool_target_difficulty: work.pool_target_difficulty,
            worker_name: worker.into(),
            job_id: work.job_id.clone(),
            extranonce2: work.extranonce2.clone(),
            ntime: format!("{:08x}", work.ntime),
            nonce: format!("{:08x}", raw.0),
            version_bits: dcentrald_stratum::work::bip310_version_bits(version, work.version_mask),
            version,
            achieved_difficulty: None,
        }))
    }
}

const BM1398_NATIVE_TICKET_DIFFICULTY: f64 =
    dcentrald_common::ticket_mask::BM1398_DEFAULT_TICKET_DIFFICULTY as f64;

fn bm1398_ticket_hashrate_ghs(tickets: u64, elapsed_s: f64) -> f64 {
    tickets as f64 * BM1398_NATIVE_TICKET_DIFFICULTY * 4.294967296 / elapsed_s
}

fn update_ticket_watchdog_pause(
    paused_at: &mut Option<Instant>,
    fifo_reads_paused: bool,
    now: Instant,
    ledgers: &mut BTreeMap<u8, WorkLedger>,
) {
    if fifo_reads_paused {
        paused_at.get_or_insert(now);
    } else if let Some(started_at) = paused_at.take() {
        let paused_for = now.duration_since(started_at);
        for ledger in ledgers.values_mut() {
            if let Some(since) = &mut ledger.ticket_silence_since {
                *since += paused_for;
            }
        }
    }
}

/// Watchdog route label per family member (diagnostic identity only; the
/// route scope itself is the generic BM1398 claim).
fn platform_route(platform: platform::Bm1398Platform) -> &'static str {
    match platform {
        platform::Bm1398Platform::S19Pro => "nbp1901-native",
        platform::Bm1398Platform::S19Classic => "nbs1902-native",
        platform::Bm1398Platform::T19 => "nbt1903-native",
        platform::Bm1398Platform::S19a => "bhb28611-native",
        platform::Bm1398Platform::S19Plus => "bhb28701-native",
        platform::Bm1398Platform::S19aPro => "bhb28501-native",
    }
}

/// Stock topol.conf board name used in custody diagnostics.
fn platform_stock_name(platform: platform::Bm1398Platform) -> &'static str {
    match platform {
        platform::Bm1398Platform::S19Pro => "NBP1901",
        platform::Bm1398Platform::S19Classic => "NBS1902",
        platform::Bm1398Platform::T19 => "NBT1903",
        platform::Bm1398Platform::S19a => "BHB28611",
        platform::Bm1398Platform::S19Plus => "BHB28701",
        platform::Bm1398Platform::S19aPro => "BHB28501",
    }
}

fn selected_native_slots(present: [bool; 4]) -> Result<Vec<u8>> {
    // The retained PIC/EEPROM owner supports slots0..2. Stock chain_num=4
    // names software capacity, not permission to ignore an extra board or
    // invent a fourth electrical owner.
    ensure!(
        !present[3],
        "BM1398 fourth connector is populated but has no retained electrical owner"
    );
    let slots: Vec<_> = present[..3]
        .iter()
        .enumerate()
        .filter_map(|(slot, &present)| present.then_some(slot as u8))
        .collect();
    ensure!(!slots.is_empty(), "BM1398 reports no connected hashboards");
    Ok(slots)
}

pub(crate) async fn run(
    config: DcentraldConfig,
    shutdown: CancellationToken,
    state_tx: Option<watch::Sender<dcentrald_api::MinerState>>,
    admission: crate::SerialRuntimeDispatchAdmission,
) -> Result<()> {
    // Exact am2-s19pro/am2-s19/am2-t19/am2-s19a board target
    // with exact BM1398 dispatch identity, resolved to one bin profile. The
    // per-bin guards below (board_target file, factory/EEPROM join, stock
    // ladder, fabric identity) carry the hardware-identity burden.
    let platform =
        platform::Bm1398Platform::from_admission(admission.board_target(), admission.identity())
            .map_err(anyhow::Error::msg)?;
    // Refuse unknown polarity and a conflicting GPIO controller before GPIO,
    // I2C, UIO or fan construction. The recipe contains parameters only;
    // signed dispatch admission and physical EEPROM identity remain required.
    let power_control = Bm1398PowerControl::capture(
        platform.board_target(),
        dcentrald_common::runtime_hardware_recipe::installed(),
    )?;
    require_bm1398_power_controller_at(std::path::Path::new("/sys/class/gpio"))?;
    let software_closeout_run =
        dcentrald_common::mutation_disposition::capture_software_closeout_run(
            platform.board_target(),
        );
    let route = platform_route(platform);
    tracing::info!(%platform, %route, "BM1398 native family runtime admitted");
    ensure!(
        std::fs::read_to_string("/etc/dcentos/board_target")?.trim() == platform.board_target(),
        "{platform} image identity changed"
    );
    let (frequency_mhz, voltage_cv) = platform
        .resolve_operating_point(config.mining.frequency_mhz, config.mining.voltage_mv)
        .map_err(anyhow::Error::msg)?;
    let pwm = bm1398_mode_cooling_cap_pwm(&config.mode.active, config.thermal.fan_max_pwm);
    ensure!(pwm > 0, "{platform} requires cooling duty");
    let i2c = dcentrald_hal::i2c::spawn_i2c_service_no_register_touch_with_denylist(
        0,
        (0x50..=0x57).collect(),
    )?;
    let mut present = [false; 4];
    for (slot, value) in present.iter_mut().enumerate() {
        *value = gpio_read(dcentrald_hal::board_control::AM2_PLUG_DETECT_GPIOS[slot])?;
    }
    let slots = selected_native_slots(present)?;
    let mut handles = BTreeMap::new();
    let mut transport = BTreeMap::new();
    // Retained command-owner clones for the gated (default-OFF) die-temp
    // poll: the SAME Arcs the runtime transport holds, so the backend's
    // conversation lock stays the single serializer for every register
    // operation on each chain FIFO.
    let mut die_temp_commands: BTreeMap<u8, Arc<dyn Bm1397PlusChainBackend>> = BTreeMap::new();
    let mut fabric_identity = fabric_identity::FabricIdentity::open()?;
    for &slot in &slots {
        let physical = slot + 1;
        let base = uio_number(&format!("chain{physical}-common"))?;
        for (offset, role) in [(1, "cmd-rx"), (2, "work-rx"), (3, "work-tx")] {
            ensure!(
                uio_number(&format!("chain{physical}-{role}"))? == base + offset,
                "{platform} UIO group mismatch"
            );
        }
        let fifo = Arc::new(FpgaChain::open(slot, base)?);
        let fabric = validate_fabric(&fifo).map_err(anyhow::Error::msg)?;
        fabric_identity.observe_build(fabric.build_timestamp)?;
        tracing::info!(slot, ?platform, ?fabric, "observed FIFO fabric");
        handles.insert(slot, fifo.clone());
        let commands: Arc<CommandBackend> = Arc::new(CommandBackend {
            fifo: fifo.clone(),
            conversation: Mutex::new(()),
        });
        die_temp_commands.insert(slot, Arc::clone(&commands) as Arc<dyn Bm1397PlusChainBackend>);
        transport.insert(
            slot,
            Am2Bm1398ChainIo {
                commands,
                fifo,
            },
        );
    }
    let (fan_discovery, mut fan) =
        FanController::open_discovered_with_mode_policy(Am2FanModePolicy::Preserve)?;
    ensure!(
        fan_discovery.variant == FanVariant::Am2Uio16,
        "{platform} requires AM2 fan ABI"
    );
    fan.set_profile_cap(pwm);
    let mutation_owner = HardwareMutationGateOwner::new_pending();
    let state_tx = state_tx.unwrap_or_else(|| {
        watch::channel(dcentrald_api::MinerState::empty(
            dcentrald_api::OperatingMode::Standard,
        ))
        .0
    });
    let api_shutdown = shutdown.child_token();
    let api = crate::runtime::api::spawn_proxy_mode_api_with_state_and_hardware_mutation_gate(
        config.clone(),
        dcentrald_api::RuntimeHealthMode::Native,
        None,
        Some(state_tx.subscribe()),
        mutation_owner.gate(),
        api_shutdown.clone(),
    )
    .await?;
    let mut actors = OwnedActors {
        shutdown: api_shutdown,
        tasks: vec![api.0, api.1],
    };
    let liveness = SafetyLiveness::default();
    let pic = Nbp1901PicService::new(i2c.clone()).map_err(anyhow::Error::msg)?;
    let board_kind = match platform {
        platform::Bm1398Platform::S19Pro => Am2Bm1398BoardKind::Nbp1901,
        platform::Bm1398Platform::S19Classic => Am2Bm1398BoardKind::Nbs1902,
        platform::Bm1398Platform::T19 => Am2Bm1398BoardKind::Nbt1903,
        platform::Bm1398Platform::S19a => Am2Bm1398BoardKind::Bhb28611,
        platform::Bm1398Platform::S19Plus => Am2Bm1398BoardKind::Bhb28701,
        platform::Bm1398Platform::S19aPro => Am2Bm1398BoardKind::Bhb28501,
    };
    let custody = Arc::new(Custody {
        power_control,
        i2c: i2c.clone(),
        pic: pic.clone(),
        fabric: Mutex::new(fabric_identity),
        board_control: dcentrald_hal::board_control::BoardControl::open(uio_number(
            "board-control",
        )?)?,
        fan: Mutex::new(fan),
        slots: slots.clone(),
        terminal: Mutex::new(false),
        thermal: tokio::sync::Mutex::new(ThermalSnapshot {
            sampled: None,
            maxima: BTreeMap::new(),
        }),
        liveness: liveness.clone(),
        shutdown: shutdown.clone(),
        pwm,
        cutoff_c: f32::from(config.thermal.dangerous_temp_c.min(80)),
        label: platform_stock_name(platform),
    });
    let enumeration = dcentrald_common::serial_chain_proof::PacedEnumerationPolicy::new(
        Duration::from_millis(5),
        Duration::from_millis(10),
        Duration::from_millis(2000),
        1,
    )
    .map_err(anyhow::Error::msg)?;
    let runtime_config = Bm1398RuntimeConfig {
        plan: platform.desk_plan(enumeration, Bm1398FpgaMidstateMode::Four),
        active_chains: slots.clone(),
        frequency_mhz,
        voltage_cv,
    };
    let codec =
        Bm1398FpgaWorkConfig::new(Bm1398FpgaMidstateMode::Four, runtime_config.work_interval())
            .map_err(anyhow::Error::msg)?;
    let io = Am2Bm1398Io::from_system_for_board(pic, transport, custody.clone(), board_kind)
        .await
        .map_err(anyhow::Error::msg)?;
    let mut runtime = Bm1398Runtime::new(platform.board_target(), runtime_config, io)
        .map_err(anyhow::Error::msg)?;
    let (mut watchdog, armed) = SafetyWatchdogOwner::start_before_energizing(
        &config.watchdog,
        Duration::from_secs(180),
        Duration::from_secs(2),
        liveness.clone(),
    )
    .await?;
    armed.require_armed(route)?;
    let route_scope = watchdog.claim_bm1398_route_scope()?;
    // The firstlight census checkpoint (S19-journey §4.1, drop-2 must-ride):
    // census-only runs stop after publishing the measured census from the
    // executor's certified coverage — no pool, no work pipeline. The bounded
    // work request still runs the ordinary mining loop and publishes its
    // receipt at the loop's closeout.
    let census_only = crate::firstlight_census::requested();
    let start = async {
        custody.power_control.cut_power_checked()?;
        CRASH_CUT.arm(
            std::path::Path::new("/sys/class/gpio/gpio907"),
            custody.power_control.polarity.off_level(),
            watchdog.feed_stop_signal(),
        )?;
        start_bounded_by_firstlight(&mut runtime).await
    }
    .await;
    let result = match start {
        Ok(()) if census_only => publish_bm1398_census(&runtime, platform.board_target()),
        Ok(()) => match watchdog.enter_mining().await {
            Ok(()) => {
                mining_loop(
                    &config,
                    &shutdown,
                    &state_tx,
                    platform.board_target(),
                    &custody,
                    &handles,
                    &mut runtime,
                    codec,
                    frequency_mhz,
                    voltage_cv,
                    platform.chips_per_chain(),
                    &mut actors,
                    die_temp_commands,
                    platform.address_interval(),
                )
                .await
            }
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    // Budget publication and physical cut precede all asynchronous cleanup.
    let teardown_request = watchdog.request_teardown_budget();
    let cutoff_started = Instant::now();
    let gpio_off = custody.terminal_power_off().await.is_ok();
    let cutoff_finished = Instant::now();
    let fabric = i2c.latch_terminal_safe_off();
    let stopped = runtime.shutdown().await;
    let all_pic_off = stopped.is_ok();
    for fifo in handles.values() {
        fifo.flush_work_tx();
        fifo.flush_work_rx();
    }
    let actors_joined = actors.stop_and_join().await;
    let cleanup = async {
        let (budget, teardown_admission) = teardown_request?.into_parts();
        let view = budget.view();
        watchdog
            .observe_teardown_admission(teardown_admission, &view)
            .await
            .map_err(anyhow::Error::msg)?;
        view.require_completed_at(TeardownStage::CutoffStart, cutoff_started)?;
        view.require_completed_at(TeardownStage::CutoffComplete, cutoff_finished)?;
        let api_drain =
            mutation_owner.close_and_drain_until(view.deadline(TeardownStage::CleanupComplete))?;
        let api_commit = match mutation_owner.revoke_commit_fence().try_wait() {
            dcentrald_hal::platform::HardwareMutationCommitFenceTryWait::Fenced(receipt) => receipt,
            _ => bail!("NBP1901 API final commit did not quiesce"),
        };
        view.require_completed_at(TeardownStage::CleanupComplete, Instant::now())?;
        let safe_off = Bm1398SafeOffEvidence {
            budget: view,
            gpio_off,
            all_pic_off,
            actors_joined,
        };
        let authority = budget.begin_disarm_at(Instant::now())?;
        WatchdogDisarmPermit::from_bm1398_manifest(Bm1398WatchdogShutdownManifest::new(
            route_scope,
            api_drain,
            api_commit,
            fabric,
            safe_off,
            authority,
        ))
    }
    .await;
    match cleanup {
        Ok(permit) => {
            let receipt = watchdog
                .disarm_and_join(permit, Duration::from_secs(2))
                .await?;
            CRASH_CUT.disarm_after_closeout();
            match result {
                Ok(()) => crate::daemon::publish_orderly_software_closeout(
                    software_closeout_run,
                    &receipt,
                ),
                Err(source) => Err(anyhow::Error::new(TerminalSafeOffError {
                    source,
                    _receipt: receipt,
                })),
            }
        }
        Err(error) => {
            let _ = watchdog
                .suppress_feeds_terminally(format!("{route} shutdown incomplete: {error:#}"))
                .await;
            Err(
                crate::runtime::safety_watchdog::watchdog_reset_pending_error(
                    route,
                    format!("{error:#}"),
                ),
            )
        }
    }
}

/// The firstlight deadline bounds the entire hardware march (the S17/daemon
/// precedent). Cancellation still flows through this owner's checked
/// teardown: the cutoff/watchdog closeout below executes even when the bound
/// fires mid-march.
async fn start_bounded_by_firstlight(
    runtime: &mut Bm1398Runtime<Am2Bm1398Io<Custody>>,
) -> Result<()> {
    if !crate::firstlight_census::operation_requested() {
        return runtime.start().await.map_err(anyhow::Error::new);
    }
    let remaining = crate::firstlight_census::initialization_remaining()?;
    match tokio::time::timeout(remaining, runtime.start()).await {
        Ok(result) => result.map_err(anyhow::Error::new),
        Err(_) => bail!("BM1398 firstlight exceeded its absolute init deadline"),
    }
}

/// The measured census rows for this run: the executor's certified coverage
/// with the exact BM1398 chip id. Every row comes from this run's fresh,
/// CRC-checked GetAddress window joined against the exact expected address
/// plan (`ReadChipAddresses` + `certify_chain`); the configured geometry is
/// never published as a measurement.
fn census_rows<T: Bm1398RuntimeIo>(runtime: &Bm1398Runtime<T>) -> Result<Vec<(u8, u16, u16)>> {
    runtime
        .certified_coverage()
        .into_iter()
        .map(|(chain, chips)| Ok((chain, 0x1398, chips)))
        .collect()
}

/// Publish the measured census before any pool/work pipeline exists.
fn publish_bm1398_census<T: Bm1398RuntimeIo>(
    runtime: &Bm1398Runtime<T>,
    board_target: &str,
) -> Result<()> {
    census_rows(runtime).and_then(|rows| crate::firstlight_census::publish(board_target, &rows))
}

fn clear_committed_work(
    handles: &BTreeMap<u8, Arc<FpgaChain>>,
    ledgers: &mut BTreeMap<u8, WorkLedger>,
    pending_share: &mut Option<ValidShare>,
) {
    *pending_share = None;
    for (&slot, ledger) in ledgers {
        handles[&slot].flush_work_tx();
        handles[&slot].flush_work_rx();
        ledger.invalidate();
    }
}

/// Positive authorization can follow a job already admitted locally.
/// Connecting, disconnection and denial still revoke local work custody.
fn apply_pool_work_status(
    status: StratumState,
    job: &mut Option<JobTemplate>,
    clear: impl FnOnce(),
) {
    if !matches!(
        status,
        StratumState::Mining | StratumState::Donating | StratumState::Authorized
    ) {
        *job = None;
        clear();
    }
}

fn accept_pool_template(
    builder: &mut WorkBuilder,
    next: JobTemplate,
    clear: impl FnOnce(),
) -> Option<JobTemplate> {
    if next.clean_jobs {
        clear();
    }
    if next.is_flush_only() {
        return None;
    }
    builder.set_version_mask(next.version_mask);
    Some(next)
}

fn handle_work_build_error(error: WorkBuildError, clear: impl FnOnce()) {
    if matches!(error, WorkBuildError::SupersededV1WorkGeneration { .. }) {
        // The V1 allocator can rotate before the replacement reaches job_rx.
        // Wait for its clean flag before retiring any committed work.
        tracing::debug!(%error, "BM1398 V1 template superseded; waiting for the next pool template");
    } else {
        tracing::warn!(%error, "BM1398 V1 work domain unavailable; pausing dispatch until a fresh generation arrives");
        clear();
    }
}

/// Commit attribution only after the retained transport accepted the entire
/// frame. Replays exercise this same owner boundary as the hardware loop.
async fn dispatch_work<I: Bm1398RuntimeIo>(
    ledger: &mut WorkLedger,
    runtime: &mut Bm1398Runtime<I>,
    slot: u8,
    work: MiningWork,
) -> Result<()> {
    let words = ledger.prepare(&work)?;
    runtime.submit_work(slot, &words).await?;
    ledger.commit(work);
    Ok(())
}

fn publish_nonce(
    ledger: &mut WorkLedger,
    raw: (u32, u32),
    worker: &str,
    shares: &tokio::sync::mpsc::Sender<ValidShare>,
) -> Result<Option<ValidShare>> {
    use tokio::sync::mpsc::error::TrySendError;

    let Some(share) = ledger.validate(raw, worker)? else {
        return Ok(None);
    };
    match shares.try_send(share) {
        Ok(()) => Ok(None),
        Err(TrySendError::Full(share)) => Ok(Some(share)),
        Err(error @ TrySendError::Closed(_)) => {
            Err(error).context("BM1398 share queue unavailable")
        }
    }
}

// ---------------------------------------------------------------------------
// GATED, DEFAULT-OFF, READ-ONLY per-chip die-temperature readback (BM1398
// lane — T1/W4 follow-up 1, the sibling of the BM1362 hybrid poll
// (`s19j_hybrid_mining.rs`) and the BM1368/BM1370 modern-native poll
// (`serial_mining.rs`), adapted to THIS runtime's FPGA-FIFO transport).
//
// `DCENT_AM2_BM1398_CHIP_TEMP_READBACK=1` opts in (AM2 = the Zynq platform
// generation this whole runtime serves — am2-s19/-s19pro/-t19/-s19a/
// -s19plus — matching the am2 BM1362 gate). Without it nothing below is
// constructed: no interval arm fires, no store entry exists, and the mining
// loop is byte-identical to before. The poll is nonce-safe BY CONSTRUCTION
// here: register traffic travels the FPGA COMMAND FIFO while nonces arrive
// on the separate per-chain WORK FIFO (`poll_nonce` reads `fifo.read_nonce`),
// so the conversation physically cannot eat a share — and it runs inside
// THIS mining loop's select arm (the FIFO owner task), serialized with work
// dispatch rather than racing it from a second task. Each tick performs ONE
// bounded conversation per chain (deadline-bounded; first tick also issues
// the VNish-pinned three-write sensor enable broadcast via
// `dcentrald_hal::bm13xx_die_temp::enable_die_temp_sensor_bm1398`), then
// correlated unicast reads of data register 0xB4 through the proven
// `dcentrald_asic::register_transaction::read_register` machinery (Body7
// FIFO layout — the same correlated, CRC-checked read the runtime itself
// uses for MiscControl readbacks). Read misses and cleared data-ready flags
// are skipped, never fabricated; fresh decodes publish to the HAL
// die-temp store (per-chain, staleness-gated) and the state-publish arm
// consumes them. No PLL, voltage, or work write is ever issued. The wire
// conversation blocks a worker for at most the per-chain budget (~550 ms
// first tick, ~400 ms after), once per cadence (default 15 s); nonces buffer
// in the hardware work FIFO meanwhile.
// Implemented + desk-tested; live validation remains required.
// ---------------------------------------------------------------------------

/// Opt-in env for the BM1398 die-temp poll (default OFF).
const AM2_BM1398_CHIP_TEMP_READBACK_ENV: &str = "DCENT_AM2_BM1398_CHIP_TEMP_READBACK";
/// Poll cadence (seconds); default 15, clamped 5..=300.
const AM2_BM1398_CHIP_TEMP_INTERVAL_S_ENV: &str = "DCENT_AM2_BM1398_CHIP_TEMP_INTERVAL_S";
/// Chips read per tick per chain (rotating); default 32.
const AM2_BM1398_CHIP_TEMP_WINDOW_ENV: &str = "DCENT_AM2_BM1398_CHIP_TEMP_CHIPS_PER_TICK";
/// Publisher label stamped into the HAL die-temp store.
const AM2_BM1398_CHIP_TEMP_SOURCE: &str = "am2_native_bm1398_die_temp_gated_poll";
/// Extra first-tick budget: the VNish enable is three writes 10 ms apart.
const BM1398_DIE_TEMP_ENABLE_BUDGET_MS: u64 = 150;
/// Whole-conversation budget per chain per tick (ms).
const BM1398_DIE_TEMP_CONVERSATION_BUDGET_MS: u64 = 400;
/// Per-chip correlated-read deadline (ms).
const BM1398_DIE_TEMP_PER_CHIP_MS: u64 = 40;

/// HP-01 (2026-11-03) two-tier ticket fuse — DEGRADE tier. A slot with no
/// verified ticket for this long is logged degraded and keeps hashing
/// (per-slot isolation: one quiet board no longer kills the whole runtime,
/// the pre-HP-01 60 s loop-fatal `ensure!`). Dispatch to the quiet slot
/// pauses naturally once its work FIFO fills (`can_enqueue`).
const BM1398_TICKET_DEGRADE_S: u64 = 60;
/// HP-01 two-tier ticket fuse — UNIT-WIDE last resort. Only sustained
/// ticket silence on EVERY slot for this long fails the loop: 120 s is
/// stock Bitmain's own fatal bar for its softest condition (no pool job —
/// `driver-btm-soc.c:7456-7466`, the `Bitmain_SOC` engine lineage in the
/// exact S19 binaries). While any slot still verifies tickets the unit
/// runs degraded rather than dead.
const BM1398_TICKET_UNIT_FATAL_S: u64 = 120;

fn check_ticket_silence(
    ledgers: &BTreeMap<u8, WorkLedger>,
    degraded_slots: &mut BTreeSet<u8>,
    observation_now: Instant,
    label: &str,
) -> Result<()> {
    let mut shortest_silence: Option<Duration> = None;
    for (&slot, ledger) in ledgers {
        let Some(since) = ledger.ticket_silence_since else {
            continue;
        };
        let silence = observation_now.duration_since(since);
        if silence > Duration::from_secs(BM1398_TICKET_DEGRADE_S) {
            if degraded_slots.insert(slot) {
                tracing::warn!(slot, age_s = silence.as_secs(), "{label} slot has no verified tickets; degraded tier (dispatch continues; unit-wide tier is the last resort)");
            }
        } else if degraded_slots.remove(&slot) {
            tracing::info!(slot, "{label} slot resumed verified tickets; leaving degraded tier");
        }
        shortest_silence = Some(shortest_silence.map_or(silence, |previous| previous.min(silence)));
    }
    if let Some(silence) = shortest_silence {
        ensure!(
            silence < Duration::from_secs(BM1398_TICKET_UNIT_FATAL_S),
            "{label} no verified tickets on any slot for {}s",
            BM1398_TICKET_UNIT_FATAL_S
        );
    }
    Ok(())
}

fn am2_bm1398_env_flag(name: &str) -> bool {
    dcentrald_common::lab_env::var(name)
        .map(|v| {
            matches!(
                v.as_str(),
                "1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON"
            )
        })
        .unwrap_or(false)
}

fn am2_bm1398_env_u64(name: &str, default: u64) -> u64 {
    dcentrald_common::lab_env::var(name)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

fn am2_bm1398_die_temp_interval_s() -> u64 {
    am2_bm1398_env_u64(AM2_BM1398_CHIP_TEMP_INTERVAL_S_ENV, 15).clamp(5, 300)
}

fn am2_bm1398_die_temp_window_chips(chip_count: usize) -> usize {
    (am2_bm1398_env_u64(AM2_BM1398_CHIP_TEMP_WINDOW_ENV, 32) as usize)
        .clamp(1, chip_count.max(1))
}

/// `RegisterConversationIo` over one retained BM1398 FIFO command owner: the
/// same correlated, CRC-checked unicast read machinery (`read_register`)
/// both UART die-temp lanes use, here landing each step on the FPGA command
/// FIFO through the backend's own conversation lock. Nonces never travel
/// this FIFO (they arrive on the separate per-chain work FIFO), so retention
/// is a documented drop — the poll cannot eat a share.
struct FifoCommandRegisterIo<'a> {
    backend: &'a dyn Bm1397PlusChainBackend,
    cancelled: &'a CancellationToken,
}

impl dcentrald_asic::register_transaction::RegisterConversationIo
    for FifoCommandRegisterIo<'_>
{
    fn cancelled(&self) -> bool {
        self.cancelled.is_cancelled()
    }

    fn poll(
        &mut self,
        deadline: Instant,
    ) -> std::result::Result<
        Option<Vec<u8>>,
        dcentrald_asic::register_transaction::RegisterTransactionError,
    > {
        use dcentrald_asic::register_transaction::RegisterTransactionError;
        if self.cancelled() {
            return Err(RegisterTransactionError::Cancelled);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(RegisterTransactionError::Deadline);
        }
        let timeout_ms = (remaining.as_millis() as u64).max(1).min(2);
        let mut body = [0u8; 7];
        // Bounded blocking step (internally 100-us polls); the caller runs
        // the whole conversation on a blocking worker.
        match self
            .backend
            .read_response_frame(&mut body, timeout_ms)
        {
            Ok(7) => Ok(Some(body.to_vec())),
            Ok(_) => Ok(None),
            Err(_) => Err(RegisterTransactionError::Transport),
        }
    }

    fn send_read(
        &mut self,
        chip: u8,
        register: u8,
        _deadline: Instant,
    ) -> std::result::Result<
        (),
        dcentrald_asic::register_transaction::RegisterTransactionError,
    > {
        self.backend
            .send_read_reg_bm1397plus(chip, register)
            .map_err(|_| dcentrald_asic::register_transaction::RegisterTransactionError::Transport)
    }

    fn retain_nonce(
        &mut self,
        _body: Vec<u8>,
    ) -> std::result::Result<
        (),
        dcentrald_asic::register_transaction::RegisterTransactionError,
    > {
        // Job-flagged frames on the COMMAND-response FIFO are misrouted
        // traffic, not shares (real nonces arrive on the work FIFO); drop
        // them so the poll never stalls on them.
        Ok(())
    }
}

/// The bounded per-chain wire conversation (blocking; runs on a worker):
/// first tick only, the evidence-pinned VNish enable broadcast; then the
/// rotating window of correlated unicast data-register reads. Returns the
/// usable `(dense slot, °C)` readings and whether the enable completed.
fn bm1398_die_temp_window_conversation(
    backend: Arc<dyn Bm1397PlusChainBackend>,
    spec: &'static dcentrald_hal::bm13xx_die_temp::Bm13xxDieTempSpec,
    enabling: bool,
    window: Vec<(u8, usize)>,
    shutdown: &CancellationToken,
    budget_ms: u64,
) -> (Vec<(usize, f32)>, bool) {
    use dcentrald_asic::register_transaction::{
        read_register, RegisterResponseLayout, RegisterTransactionError,
    };
    let deadline = Instant::now() + Duration::from_millis(budget_ms);
    let mut readings: Vec<(usize, f32)> = Vec::with_capacity(window.len());
    let mut enable_ok = !enabling;
    if enabling {
        match dcentrald_hal::bm13xx_die_temp::enable_die_temp_sensor_bm1398(
            backend.as_ref(),
            spec,
        ) {
            Ok(true) => enable_ok = true,
            Ok(false) => {
                tracing::warn!(
                    "BM1398 die-temp enable refused: the HAL row is not the pinned BM1398 row \
                     (no reads this tick; mining unaffected)"
                );
                return (readings, false);
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    "BM1398 die-temp enable conversation failed (no reads this tick; mining unaffected)"
                );
                return (readings, false);
            }
        }
    }
    for &(chip_addr, slot_index) in &window {
        if shutdown.is_cancelled() || Instant::now() >= deadline {
            break;
        }
        let sub_deadline = std::cmp::min(
            deadline,
            Instant::now() + Duration::from_millis(BM1398_DIE_TEMP_PER_CHIP_MS),
        );
        let mut io = FifoCommandRegisterIo {
            backend: backend.as_ref(),
            cancelled: shutdown,
        };
        match read_register(
            &mut io,
            RegisterResponseLayout::Body7,
            chip_addr,
            spec.data_reg,
            sub_deadline,
        ) {
            Ok(reply) => {
                // Factory-jig decode: valid = bit 31 of the BE32 value,
                // temp = (u16)value * 0.171342 - 299.5144, plus the
                // luxminer 200 C sanity bound (HAL).
                if let Some(temp_c) =
                    dcentrald_api_types::bm1368_temperature::bm1368_decode_synopsys_temp_c(
                        reply.value,
                    )
                    .filter(|t| {
                        *t < dcentrald_hal::bm13xx_die_temp::DIE_TEMP_PLAUSIBLE_MAX_C
                    })
                {
                    readings.push((slot_index, temp_c));
                }
            }
            Err(RegisterTransactionError::Deadline) => break,
            Err(_) => continue,
        }
    }
    (readings, enable_ok)
}

/// One chain's rotating die-temp view (wire targets + freshness slots).
struct Bm1398DieTempChainSlot {
    /// Physical chain slot (the HAL die-temp store key).
    slot: u8,
    /// The retained FIFO command owner (shared Arc with the runtime).
    backend: Arc<dyn Bm1397PlusChainBackend>,
    /// (wire chip address, dense slot index) pairs, enumeration order.
    targets: Vec<(u8, usize)>,
    /// Next rotation start into `targets`.
    rotation: usize,
    /// Last usable reading per chip + when it was taken.
    slots: Vec<Option<(f32, Instant)>>,
}

/// Gated rotating per-chip die-temp poller for the native BM1398 runtime.
/// Pure state plus one bounded conversation per chain per tick; no I/O
/// outside [`Self::tick`].
struct Bm1398DieTempPoller {
    spec: &'static dcentrald_hal::bm13xx_die_temp::Bm13xxDieTempSpec,
    chains: Vec<Bm1398DieTempChainSlot>,
    /// Chips read per tick per chain (rotating).
    window: usize,
    /// Poll cadence.
    interval: Duration,
    /// Per-slot freshness horizon (sweep time + one interval of slack).
    slot_ttl: Duration,
    /// Whether the (evidence-pinned) sensor enable completed; shared with
    /// the exit guard so teardown only runs when an enable actually did.
    enable_applied: Arc<std::sync::atomic::AtomicBool>,
    /// Last tick instant; `None` never occurs after construction (the first
    /// conversation waits one full interval after arm — chain-settle law).
    last_tick: Option<Instant>,
}

impl Bm1398DieTempPoller {
    fn new(
        chains: &[(u8, Arc<dyn Bm1397PlusChainBackend>)],
        chip_count: u16,
        address_interval: u8,
        interval_s: u64,
        window: usize,
    ) -> Option<Self> {
        let spec = dcentrald_hal::bm13xx_die_temp::die_temp_spec(
            dcentrald_common::AsicProtocolIdentity::Bm1398,
        )?;
        // The modern-native law: a data register alone cannot arm a poll on a
        // native runtime — nothing could ever have enabled the sensor.
        if spec.ctrl_reg.is_none() {
            return None;
        }
        let targets: Vec<(u8, usize)> = (0..usize::from(chip_count))
            .filter_map(|index| {
                let addr = index.checked_mul(address_interval as usize)?;
                u8::try_from(addr).ok().map(|addr| (addr, index))
            })
            .collect();
        let sweep_ticks = usize::from(chip_count).div_ceil(window.max(1));
        let slot_ttl = Duration::from_secs(sweep_ticks as u64 * interval_s + interval_s);
        let chain_slots = chains
            .iter()
            .map(|&(slot, ref backend)| Bm1398DieTempChainSlot {
                slot,
                backend: Arc::clone(backend),
                targets: targets.clone(),
                rotation: 0,
                slots: vec![None; usize::from(chip_count)],
            })
            .collect();
        Some(Self {
            spec,
            chains: chain_slots,
            window,
            interval: Duration::from_secs(interval_s),
            slot_ttl,
            enable_applied: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            last_tick: Some(Instant::now()),
        })
    }

    /// `true` once one full cadence has elapsed since the last (or arming)
    /// tick. Pure clock check.
    fn tick_due(&self, shutdown: &CancellationToken) -> bool {
        !shutdown.is_cancelled()
            && self
                .last_tick
                .is_some_and(|tick| tick.elapsed() >= self.interval)
    }

    /// The rotating window for `chain` this tick (and the rotation advance).
    fn take_window(&mut self, chain: usize) -> Vec<(u8, usize)> {
        let window = self.window.min(self.chains[chain].targets.len());
        let rotation = self.chains[chain].rotation % self.chains[chain].targets.len();
        self.chains[chain].rotation = self.chains[chain]
            .rotation
            .wrapping_add(self.window);
        (0..window)
            .map(|i| {
                self.chains[chain].targets
                    [(rotation + i) % self.chains[chain].targets.len()]
            })
            .collect()
    }

    /// Record one tick's decoded readings (pure state).
    fn record_readings(&mut self, chain: usize, readings: &[(usize, f32)], now: Instant) {
        for &(slot_index, temp_c) in readings {
            if let Some(slot) = self.chains[chain].slots.get_mut(slot_index) {
                *slot = Some((temp_c, now));
            }
        }
    }

    /// Keep the original chip acquisition deadline when projecting status.
    fn fresh_chain_die_readings(&self, slot: u8, now: Instant) -> Option<Vec<f32>> {
        let chain = self.chains.iter().find(|chain| chain.slot == slot)?;
        let max_age = self.slot_ttl.min(dcentrald_hal::bm13xx_die_temp::DIE_TEMP_STALE_TIMEOUT);
        Some(
            dcentrald_hal::bm13xx_die_temp::fresh_die_temperatures(&chain.slots, max_age, now)
                .flatten()
                .collect(),
        )
    }

    fn publish_chain(&self, chain: usize) {
        let chain = &self.chains[chain];
        dcentrald_hal::bm13xx_die_temp::publish_chain_die_temp_readings(
            chain.slot,
            self.spec,
            &chain.slots,
            self.slot_ttl,
            AM2_BM1398_CHIP_TEMP_SOURCE,
        );
    }

    /// One gated tick over every chain: state advance on this task, the
    /// bounded wire conversation on a blocking worker (this module's
    /// precedent for FIFO register I/O). Returns the total usable readings.
    async fn tick(&mut self, shutdown: &CancellationToken) -> usize {
        if shutdown.is_cancelled() {
            return 0;
        }
        self.last_tick = Some(Instant::now());
        let enabling = !self.enable_applied.load(std::sync::atomic::Ordering::Acquire);
        let mut total = 0usize;
        for chain in 0..self.chains.len() {
            if self.chains[chain].targets.is_empty() || shutdown.is_cancelled() {
                continue;
            }
            let window = self.take_window(chain);
            let backend = Arc::clone(&self.chains[chain].backend);
            let spec = self.spec;
            let token = shutdown.clone();
            let budget_ms = BM1398_DIE_TEMP_CONVERSATION_BUDGET_MS
                + u64::from(enabling) * BM1398_DIE_TEMP_ENABLE_BUDGET_MS;
            let acquisition_started = Instant::now();
            let conversation = tokio::task::spawn_blocking(move || {
                bm1398_die_temp_window_conversation(backend, spec, enabling, window, &token, budget_ms)
            })
            .await;
            match conversation {
                Ok((readings, enable_ok)) => {
                    if enabling && enable_ok {
                        self.enable_applied
                            .store(true, std::sync::atomic::Ordering::Release);
                    }
                    self.record_readings(chain, &readings, acquisition_started);
                    total = total.saturating_add(readings.len());
                    self.publish_chain(chain);
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        chain_id = self.chains[chain].slot,
                        "BM1398 die-temp poll conversation task failed (read-only; mining unaffected)"
                    );
                }
            }
        }
        total
    }
}

/// One-time arm decision: reads the family gate ONCE (through the shared
/// `dcentrald_common::lab_env` boundary, so a non-lab build is always OFF),
/// then applies the HAL evidence law via [`Bm1398DieTempPoller::new`].
fn arm_bm1398_die_temp_poll(
    chains: &BTreeMap<u8, Arc<dyn Bm1397PlusChainBackend>>,
    chip_count: u16,
    address_interval: u8,
) -> Option<Bm1398DieTempPoller> {
    if !am2_bm1398_env_flag(AM2_BM1398_CHIP_TEMP_READBACK_ENV) {
        return None;
    }
    let interval_s = am2_bm1398_die_temp_interval_s();
    let window = am2_bm1398_die_temp_window_chips(usize::from(chip_count));
    let selected: Vec<(u8, Arc<dyn Bm1397PlusChainBackend>)> = chains
        .iter()
        .map(|(&slot, backend)| (slot, Arc::clone(backend)))
        .collect();
    let poller =
        Bm1398DieTempPoller::new(&selected, chip_count, address_interval, interval_s, window)?;
    tracing::info!(
        chains = ?selected.iter().map(|(slot, _)| slot).collect::<Vec<_>>(),
        chip_count,
        address_interval,
        interval_s,
        window,
        evidence = poller.spec.evidence,
        "BM1398 per-chip die-temp poll ENABLED (opted in) — ONE bounded FIFO conversation per \
         chain per tick (evidence-pinned VNish enable on the first tick, correlated 0xB4 reads, \
         nonces physically on the separate work FIFO); feeds the HAL die-temp store \
         (implemented, desk-tested — live validation still required)"
    );
    Some(poller)
}

/// Exit guard: `ts_pd` teardown on EVERY loop-exit path (only when the
/// enable actually completed), then clear this runtime's published
/// snapshots. Staleness would expire them anyway; this makes the removal
/// immediate, explicit, and impossible to forget — the sibling lanes'
/// `DieTempStoreClearOnDrop` law.
struct Bm1398DieTempTeardownOnDrop {
    chains: Vec<(u8, Arc<dyn Bm1397PlusChainBackend>)>,
    enable_applied: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for Bm1398DieTempTeardownOnDrop {
    fn drop(&mut self) {
        if self
            .enable_applied
            .load(std::sync::atomic::Ordering::Acquire)
        {
            let spec = dcentrald_hal::bm13xx_die_temp::die_temp_spec(
                dcentrald_common::AsicProtocolIdentity::Bm1398,
            );
            for (slot, backend) in &self.chains {
                let powered_down = spec
                    .map(|spec| {
                        dcentrald_hal::bm13xx_die_temp::power_down_die_temp_sensor_bm1398(
                            backend.as_ref(),
                            spec,
                        )
                    })
                    .map(|result| result.unwrap_or(false))
                    .unwrap_or(false);
                if !powered_down {
                    tracing::warn!(
                        slot,
                        "BM1398 die-temp ts_pd teardown did not complete (sensor stays powered; no safety impact)"
                    );
                }
            }
        }
        for (slot, _) in &self.chains {
            dcentrald_hal::bm13xx_die_temp::clear_chain_die_temps(*slot);
        }
    }
}

/// The state-publish temperature law for one chain (T1/W4 follow-up 1):
/// a fresh die-temp feed from THIS lane's gated poll publishes the measured
/// chain maximum with the die-sensor source; an absent, stale, or empty
/// feed keeps the proven board-sensor maximum and source exactly as before
/// (never fabricated — the T2 law).
fn bm1398_chain_published_temp(
    board_sensor_max_c: f32,
    die_feed: Option<Vec<f32>>,
) -> (f32, &'static str) {
    match die_feed {
        Some(temps) if !temps.is_empty() => (
            temps.iter().copied().fold(f32::NEG_INFINITY, f32::max),
            dcentrald_api::ChainTempSource::ASIC_DIE_SENSOR,
        ),
        _ => (board_sensor_max_c, dcentrald_api::ChainTempSource::BOARD_SENSOR),
    }
}

#[allow(clippy::too_many_arguments)]
async fn mining_loop(
    config: &DcentraldConfig,
    shutdown: &CancellationToken,
    state: &watch::Sender<dcentrald_api::MinerState>,
    board_target: &'static str,
    custody: &Arc<Custody>,
    handles: &BTreeMap<u8, Arc<FpgaChain>>,
    runtime: &mut Bm1398Runtime<Am2Bm1398Io<Custody>>,
    codec: Bm1398FpgaWorkConfig,
    frequency: u16,
    voltage: u16,
    chips: u16,
    actors: &mut OwnedActors,
    die_temp_commands: BTreeMap<u8, Arc<dyn Bm1397PlusChainBackend>>,
    address_interval: u8,
) -> Result<()> {
    let label = custody.label;
    // GATED, DEFAULT-OFF die-temp poll (T1/W4 follow-up 1, BM1398 lane):
    // arm ONCE from the environment; gate off leaves this loop
    // byte-identical (no interval arm admits, no store entry exists).
    let mut die_temp_poll =
        arm_bm1398_die_temp_poll(&die_temp_commands, chips, address_interval);
    let _die_temp_teardown = Bm1398DieTempTeardownOnDrop {
        chains: die_temp_commands
            .iter()
            .map(|(&slot, backend)| (slot, Arc::clone(backend)))
            .collect(),
        enable_applied: die_temp_poll
            .as_ref()
            .map(|poller| Arc::clone(&poller.enable_applied))
            .unwrap_or_default(),
    };
    let mut die_temp_interval = tokio::time::interval(
        die_temp_poll
            .as_ref()
            .map(|poller| poller.interval)
            .unwrap_or(Duration::from_secs(15)),
    );
    die_temp_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // interval.tick() completes immediately once; the poller's own
    // tick_due gate holds the first conversation one full interval after
    // arm (the chain-settle law shared with the sibling lanes).
    let (job_tx, mut job_rx) = tokio::sync::mpsc::channel::<JobTemplate>(16);
    let (share_tx, share_rx) = tokio::sync::mpsc::channel::<ValidShare>(128);
    let (status_tx, mut status_rx) = tokio::sync::mpsc::channel::<StratumStatus>(128);
    let pool_config = crate::config::build_stratum_config_with_enumerated_chips(
        config,
        crate::config::stratum_donation_config(&config.donation),
        config.mining.version_rolling,
        false,
        Some(handles.len() as u32 * u32::from(chips)),
    );
    let worker = pool_config.pool1.worker.clone();
    actors.tasks.push(tokio::spawn(
        dcentrald_stratum::StratumRouter::new(pool_config).run(job_tx, share_rx, status_tx),
    ));
    let mut ledgers: BTreeMap<u8, WorkLedger> = handles
        .keys()
        .map(|&slot| (slot, WorkLedger::new(codec)))
        .collect();
    // At most one validated share can wait outside the bounded Stratum queue.
    let mut pending_share = None;
    // Clear inherited FIFO bytes before admitting even a non-clean first job.
    clear_committed_work(handles, &mut ledgers, &mut pending_share);
    let mut builder = WorkBuilder::new();
    let mut job: Option<JobTemplate> = None;
    let mut poll = tokio::time::interval(Duration::from_millis(2));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut publish = tokio::time::interval(Duration::from_secs(2));
    publish.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // HP-01: slots currently in the ticket-fuse DEGRADE tier (logged once
    // per transition; cleared on resume — hysteresis).
    let mut degraded_slots = BTreeSet::new();
    let started = Instant::now();
    let mut accepted = 0_u64;
    let mut rejected = 0_u64;
    let mut stall = RouterStall::new(Duration::from_secs(BM1398_TICKET_UNIT_FATAL_S));
    let mut ticket_watchdog_paused_at = None;
    loop {
        // A superseded builder clears the cached template while retaining the
        // commitments. Keep those RX entries until the replacement's clean
        // flag is known. Startup and disconnect still poll the empty ledger
        // through the inline health gate.
        let work_handoff_pending = job.is_none()
            && ledgers.values().any(|ledger| ledger.ticket_silence_since.is_some());
        let fifo_reads_paused = work_handoff_pending || pending_share.is_some();
        CRASH_CUT.require_live()?;
        stall.observe(
            pending_share.is_some(),
            work_handoff_pending,
            tokio::time::Instant::now(),
        );
        update_ticket_watchdog_pause(
            &mut ticket_watchdog_paused_at,
            fifo_reads_paused,
            Instant::now(),
            &mut ledgers,
        );
        tokio::select! {
            biased;
            _ = stall.expired() => bail!("{label} Stratum router stalled with committed work"),
            _=shutdown.cancelled()=>{
                // The bounded-work receipt (firstlight-work closeout): the
                // elapsed ticket hashrate, this loop's own share accounting
                // and the custody-owned thermal/fan telemetry. No-op in every
                // ordinary run (publish_work refuses without a work request).
                let elapsed=started.elapsed().as_secs_f64().max(1.0);
                let maxima:Vec<f32>=custody.thermal.lock().await.maxima.values().copied().collect();
                crate::firstlight_census::publish_work(
                    board_target,accepted,rejected,
                    ledgers.values().map(|l|bm1398_ticket_hashrate_ghs(l.tickets,elapsed)).sum(),
                    started.elapsed().as_secs(),&maxima,custody.pwm,
                )?;
                return Ok(());
            },
            status=status_rx.recv()=>match status {
                Some(StratumStatus::ShareAccepted{..})=>{accepted+=1;state.send_modify(|s|s.accepted+=1);},
                Some(StratumStatus::ShareRejected{..})=>{rejected+=1;state.send_modify(|s|s.rejected+=1);},
                Some(StratumStatus::DifficultyChanged(d))=>state.send_modify(|s|s.pool.difficulty=d),
                Some(StratumStatus::StateChanged(status))=>{
                    state.send_modify(|s|s.pool.status=format!("{status:?}").to_lowercase());
                    apply_pool_work_status(status, &mut job, || {
                        stall.clear();
                        clear_committed_work(handles, &mut ledgers, &mut pending_share);
                    });
                },
                Some(status)=>tracing::debug!(?status,"{label} pool status"),
                None=>bail!("{label} Stratum status task exited"),
            },
            next=job_rx.recv()=>{
                let next=next.with_context(||format!("{label} Stratum job task exited"))?;
                job=accept_pool_template(&mut builder, next, || {
                    stall.clear();
                    clear_committed_work(handles, &mut ledgers, &mut pending_share);
                });
            },
            _=poll.tick(),if !fifo_reads_paused=>{
                stall.clear();
                'chains: for (&slot,ledger) in &mut ledgers {
                    for _ in 0..128 {
                        let Some(raw)=runtime.transport().poll_nonce(slot).await.map_err(anyhow::Error::msg)? else{break};
                        if let Some(deferred)=publish_nonce(ledger,raw,&worker,&share_tx)?{
                            pending_share=Some(deferred);
                            break 'chains;
                        }
                    }
                    if job.is_some()&&codec.can_enqueue(&handles[&slot]).map_err(anyhow::Error::msg)?{
                        // A pool re-notify can rotate the V1 work domain while
                        // this arm is suspended inside dispatch_work's await
                        // (health checks + FIFO writes); the still-cached
                        // template is then superseded. That is a benign stale
                        // cache, not a fault: pause dispatch until the next
                        // template establishes whether old work is still valid.
                        // exactly the retained S19j hybrid precedent
                        // ("pausing dispatch until a fresh generation
                        // arrives", s19j_hybrid_mining.rs) — never a fatal
                        // `?` that kills the whole mining loop under an
                        // ordinary job refresh. Twin evidence: the s19-journey
                        // work2 run died at its FIRST pool re-notify
                        // (session-work2.log, "V1 work generation ... was
                        // superseded by active generation").
                        let built=builder.next_work(job.as_ref().expect("checked Some"));
                        match built {
                            Ok(work)=>dispatch_work(ledger,runtime,slot,work).await?,
                            Err(error)=>{
                                job=None;
                                handle_work_build_error(error, || {
                                    stall.clear();
                                    clear_committed_work(handles, &mut ledgers, &mut pending_share);
                                });
                                break;
                            }
                        }
                    }
                }
            },
            _=publish.tick()=>{
                // HP-01 (2026-11-03): the publish-tick health sample is graded
                // through the adapter's shared consecutive-failure ladder — a
                // single transient observation (one I2C NACK, one flapping
                // tach sample) logs + counts and never kills this loop, while
                // a ladder Cut (measured thermal cutoff immediately, or
                // failure sustained past its stock-justified window) returns
                // Err and the teardown's checked terminal power cut fires.
                runtime.transport().supervised_health_check().await.map_err(anyhow::Error::msg)?;
                let maxima=custody.thermal.lock().await.maxima.clone();
                let fan=custody.fan.lock().map_err(|_|anyhow!("fan lock poisoned"))?.get_tach_snapshot();
                let elapsed=started.elapsed().as_secs_f64().max(1.0);
                let now=Instant::now();
                // HP-01 two-tier ticket fuse (was: one quiet slot failed the
                // whole loop at 60 s). Tier 1 — a slot with no verified
                // ticket for BM1398_TICKET_DEGRADE_S is logged DEGRADED and
                // keeps hashing (per-slot isolation; the work FIFO's own
                // capacity gate pauses dispatch if the board died). Tier 2 —
                // sustained silence on EVERY slot for
                // BM1398_TICKET_UNIT_FATAL_S (stock's own fatal bar:
                // driver-btm-soc.c:7456-7466 logs fatal only after
                // diff.tv_sec > 120) is the last resort and fails the loop.
                for ledger in ledgers.values_mut() {
                    while ledger.recent.front().is_some_and(|at| now.duration_since(*at) > Duration::from_secs(5)) {
                        ledger.recent.pop_front();
                    }
                }
                if job.is_some() {
                    check_ticket_silence(
                        &ledgers,
                        &mut degraded_slots,
                        ticket_watchdog_paused_at.unwrap_or(now),
                        label,
                    )?;
                }
                state.send_modify(|s|{
                    s.uptime_s=started.elapsed().as_secs();
                    s.hashrate_ghs=ledgers.values().map(|l|bm1398_ticket_hashrate_ghs(l.tickets,elapsed)).sum();
                    s.hashrate_5s_ghs=ledgers.values().map(|l|bm1398_ticket_hashrate_ghs(l.recent.len() as u64,elapsed.min(5.0))).sum();
                    s.chains=ledgers.iter().map(|(&slot,l)|{
                        // Recheck each chip's original acquisition age for this
                        // physical slot on every status update. When no die
                        // readings remain, publish the current board reading.
                        let (temp_c,temp_source)=bm1398_chain_published_temp(
                            maxima[&slot],
                            die_temp_poll.as_ref()
                                .and_then(|poller| poller.fresh_chain_die_readings(slot, now)),
                        );
                        dcentrald_api::ChainState{id:(slot as u8)+1,chips:chips as u8,frequency_mhz:frequency,
                        voltage_mv:voltage*10,temp_c,temp_source:Some(temp_source.into()),
                        hashrate_ghs:bm1398_ticket_hashrate_ghs(l.tickets,elapsed),errors:0,status:if job.is_some(){"mining"}else{"waiting_for_pool"}.into()}}).collect();
                    s.fans.pwm=custody.pwm;s.fans.rpm=fan.rpm_by_physical_fan.first().copied().flatten().unwrap_or(0);
                    s.fans.per_fan=fan.rpm_by_physical_fan.iter().enumerate().map(|(i,rpm)|dcentrald_api::PerFanReading{id:i as u8,rpm:rpm.unwrap_or(0),pwm_percent:custody.pwm}).collect();
                });
            },
            _=die_temp_interval.tick(),if die_temp_poll.is_some()=>{
                // Gated (default OFF) read-only die-temp poll tick: ONE
                // bounded FIFO conversation per chain, inside THIS owner
                // task (serialized with work dispatch; nonces live on the
                // separate work FIFO and are never eaten).
                if let Some(poller)=die_temp_poll.as_mut(){
                    if poller.tick_due(shutdown){
                        let read=poller.tick(shutdown).await;
                        tracing::debug!(read,"BM1398 die-temp poll tick complete (read-only telemetry)");
                    }
                }
            },
            // Capacity waits outside the FIFO poll so status and thermal
            // work continue while the one retained share waits.
            permit=share_tx.reserve(),if pending_share.is_some()=>{
                permit.context("BM1398 share queue unavailable")?
                    .send(pending_share.take().expect("guarded BM1398 pending share"));
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "sim-hal")]
    include!("s19_bm1398_adapter_pool_tests.rs");
    use dcentrald_common::{serial_chain_proof::PacedEnumerationPolicy, TransportOp};

    #[test]
    fn superseded_work_generation_pauses_dispatch_instead_of_killing_the_loop() {
        // s19-journey lane (wave 11) shape pin: a pool re-notify rotating the
        // V1 work domain while the poll arm is suspended inside
        // dispatch_work's await makes the still-cached template superseded.
        // That benign stale cache must pause dispatch (the retained S19j
        // hybrid precedent), never propagate fatally through the mining
        // loop. Twin evidence: the release-image daemon died at its FIRST
        // pool re-notify (session-work2.log, "V1 work generation ... was
        // superseded by active generation ... closed with checked
        // power/fabric/watchdog evidence").
        let source = include_str!("s19_bm1398_native_mining.rs");
        assert!(
            source.contains(
                "BM1398 V1 work domain unavailable; pausing dispatch until a fresh generation arrives"
            ),
            "the superseded-generation pause is missing again"
        );
        // The needle is concatenated at runtime so this pin's own literal
        // can never satisfy/trip the include_str! scan of this file.
        assert!(
            !source.contains(&["let work=builder.next_work(template)", "?;"].concat()),
            "the fatal `?` on next_work is back"
        );
    }

    #[test]
    fn hp01_graded_health_ladder_and_two_tier_ticket_fuse_are_wired() {
        // HP-01 (2026-11-03, hash-parity round 2) source-contract pins. Every
        // needle is split so this test's own literals can never satisfy the
        // include_str! scan (the wave-11 self-match law).
        let source = include_str!("s19_bm1398_native_mining.rs");
        // The publish tick must observe health through the adapter's graded
        // ladder, never a raw fatal custody sample.
        let graded_publish = [
            "runtime.transport().supervised_health_",
            "check().await.map_err(anyhow::Error::msg)?",
        ]
        .concat();
        assert!(
            source.contains(&graded_publish),
            "the publish-tick health sample must be graded through the adapter ladder"
        );
        // The pre-HP-01 raw fatal sample in the publish arm is gone.
        let raw_sample = ["custody.sample_", "health().await?;"].concat();
        assert!(
            !source.contains(&raw_sample),
            "a raw loop-fatal custody sample is back on the publish path"
        );
        // The per-slot 60 s fuse is now the DEGRADE tier with a unit-wide
        // 120 s last resort (stock parity: driver-btm-soc.c:7456-7466).
        let degrade_tier = ["const BM1398_TICKET_DEGRADE_", "S: u64 = 60;"].concat();
        assert!(
            source.contains(&degrade_tier),
            "the per-slot degrade tier constant must stay pinned"
        );
        let unit_tier = ["const BM1398_TICKET_UNIT_FATAL_", "S: u64 = 120;"].concat();
        assert!(
            source.contains(&unit_tier),
            "the unit-wide last-resort tier constant must stay pinned"
        );
        let old_fatal_fuse = ["has no verified tickets for", "60s\""].concat();
        assert!(
            !source.contains(&old_fatal_fuse),
            "the loop-fatal per-slot 60 s fuse is back"
        );
    }

    #[test]
    fn firstlight_census_checkpoint_and_bounded_work_receipt_are_wired() {
        // s19-census lane (wave 12) shape pins, S19-journey §4.1: the census
        // short path, the measured-census publish and the bounded-work
        // closeout receipt exist in THIS owner. Every needle is concatenated
        // at runtime so this pin's own literals can never satisfy the
        // include_str! scan of this file (the wave-11 self-match law).
        let source = include_str!("s19_bm1398_native_mining.rs");
        let census_only = ["let census_only = crate::firstlight_census::req", "uested();"].concat();
        assert!(
            source.contains(&census_only),
            "the census-only short path is missing"
        );
        let publish_call = ["crate::firstlight_census::pub", "lish(board_target, &rows)"].concat();
        assert!(
            source.contains(&publish_call),
            "the measured-census publish call is missing"
        );
        let work_receipt = ["crate::firstlight_census::publish_", "work("].concat();
        assert!(
            source.contains(&work_receipt),
            "the bounded-work receipt is missing from the mining-loop closeout"
        );
        // Negative pin: the census rows must never fall back to the
        // CONFIGURED geometry — only certified coverage publishes.
        let configured_geometry = ["platform", ".chips_per_chain(), 0x1398"].concat();
        assert!(
            !source.contains(&configured_geometry),
            "the census must publish certified coverage, never the configured geometry"
        );
    }

    #[tokio::test]
    async fn firstlight_census_rows_come_from_certified_coverage_not_config() {
        // The measured census IS the executor's ReadChipAddresses +
        // certify_chain coverage join: empty before start, exactly the
        // certified per-chain counts after the march, for every family bin.
        // Synthetic hardware replies (owner_replay); no silicon claim.
        for platform in platform::Bm1398Platform::ALL {
            let mut runtime = owner_replay(platform);
            assert!(
                census_rows(&runtime).unwrap().is_empty(),
                "{platform}: coverage must not exist before the march"
            );
            runtime.start().await.unwrap();
            let expected: Vec<(u8, u16, u16)> = (0..3_u8)
                .map(|chain| (chain, 0x1398, platform.chips_per_chain()))
                .collect();
            assert_eq!(census_rows(&runtime).unwrap(), expected, "{platform}");
        }
    }

    #[test]
    fn connector_census_never_silently_ignores_an_unowned_board() {
        for mask in 0_u8..16 {
            let present = std::array::from_fn(|slot| mask & (1 << slot) != 0);
            let selected = selected_native_slots(present);
            assert_eq!(selected.is_ok(), mask != 0 && mask & 8 == 0);
            if let Ok(slots) = selected {
                assert_eq!(slots.len(), mask.count_ones() as usize);
                assert!(slots.iter().all(|&slot| present[usize::from(slot)]));
            }
        }
    }

    #[test]
    fn every_native_baked_default_is_idle_first_and_uses_its_own_stock_point() {
        use platform::Bm1398Platform as P;
        for (platform, raw) in [
            (
                P::S19Pro,
                include_str!("../../configs/dcentrald_s19pro_am2_baked_default.toml"),
            ),
            (
                P::S19Classic,
                include_str!("../../configs/dcentrald_s19_am2_baked_default.toml"),
            ),
            (
                P::T19,
                include_str!("../../configs/dcentrald_t19_am2_baked_default.toml"),
            ),
            (
                P::S19a,
                include_str!("../../configs/dcentrald_s19a_am2_baked_default.toml"),
            ),
            (
                P::S19Plus,
                include_str!("../../configs/dcentrald_s19plus_am2_baked_default.toml"),
            ),
        ] {
            let config: DcentraldConfig = toml::from_str(raw).unwrap();
            config.validate().unwrap();
            assert!(
                config.mining.enabled,
                "A7 ships mining.enabled = true while blank pool keeps the image idle"
            );
            assert!(!config.has_configured_pool());
            assert!(!config.mining_start_enabled());
            assert!(!config.autotuner.enabled);
            assert!(!config.hash_on_disconnect.enabled);
            assert_eq!(config.mining.serial_chip_type.as_deref(), Some("BM1398"));
            assert_eq!(
                config.mining.serial_chip_count,
                Some(platform.chips_per_chain() as u8)
            );
            assert_eq!(
                platform
                    .resolve_operating_point(config.mining.frequency_mhz, config.mining.voltage_mv)
                    .unwrap(),
                platform.default_operating_point()
            );
            assert!(config.thermal.fan_max_pwm > 0 && config.thermal.fan_max_pwm <= 30);
            assert!(config.watchdog.enabled);
            assert!(config.thermal.supervisor.enabled);
        }
    }

    struct OwnerReplayIo {
        model: dcentrald_common::s19_bm1398_runtime::Bm1398HybridModel,
        observed_names: Mutex<Vec<Option<String>>>,
        events: Vec<Bm1398RuntimeAction>,
        fail_work: std::sync::atomic::AtomicBool,
        misc_control: BTreeMap<u8, u32>,
        fail_register_read: std::sync::atomic::AtomicUsize,
        register_reads: usize,
    }

    impl Bm1398RuntimeIo for OwnerReplayIo {
        async fn execute(
            &mut self,
            action: &Bm1398RuntimeAction,
        ) -> std::result::Result<Bm1398RuntimeReply, String> {
            self.events.push(action.clone());
            use Bm1398RuntimeAction as A;
            use Bm1398RuntimeReply as R;
            match action {
                A::VerifyFactoryIdentity { chain } => Ok(R::FactoryIdentity {
                    stock_board_name: self.observed_names.lock().unwrap()[usize::from(*chain)]
                        .clone(),
                    serial: format!("synthetic-slot-{chain}"),
                }),
                A::ReadChipAddresses { .. } => Ok(R::ChipAddresses(
                    (0..self.model.chips_per_chain())
                        .map(|chip| (chip as u8 * self.model.address_interval(), 0x1398))
                        .collect(),
                )),
                A::ReadMiscControl { chain } => {
                    self.register_reads += 1;
                    if self
                        .fail_register_read
                        .load(std::sync::atomic::Ordering::Relaxed)
                        == self.register_reads
                    {
                        return Ok(R::Complete); // Missing or malformed register response.
                    }
                    Ok(R::RegisterValue(
                        *self.misc_control.get(chain).unwrap_or(&0x0000_7a31),
                    ))
                }
                A::Asic {
                    chain,
                    operation: TransportOp::SendWriteRegBroadcastBm1397Plus { reg: 0x18, value },
                } => {
                    self.misc_control.insert(*chain, *value);
                    Ok(R::Complete)
                }
                A::I2c(exchange) => {
                    let bytes = match exchange.endpoint {
                        Bm1398FramedEndpoint::Pic { .. } => match exchange.request[3] {
                            0x17 => vec![5, 0x17, 0x89, 0, 0xa5],
                            0x15 => vec![0x15, 1],
                            0x16 => vec![6, 0x16, 1, 0, 0, 0],
                            _ => return Err("unexpected PIC request".into()),
                        },
                        Bm1398FramedEndpoint::Apw12 => {
                            let command = exchange.request[3];
                            let value = if command == 2 { 0x71 } else { 0 };
                            let checksum = 6_u16 + u16::from(command) + u16::from(value);
                            vec![
                                0x55,
                                0xaa,
                                6,
                                command,
                                value,
                                0,
                                checksum as u8,
                                (checksum >> 8) as u8,
                            ]
                        }
                    };
                    Ok(R::Bytes(bytes))
                }
                A::Work { .. } if self.fail_work.load(std::sync::atomic::Ordering::Relaxed) => {
                    Err("injected whole-frame transport failure".into())
                }
                _ => Ok(R::Complete),
            }
        }
    }

    fn owner_replay(platform: platform::Bm1398Platform) -> Bm1398Runtime<OwnerReplayIo> {
        let (frequency_mhz, voltage_cv) = platform.default_operating_point();
        let model = platform.model();
        let plan = platform.desk_plan(
            PacedEnumerationPolicy::new(
                Duration::from_millis(1),
                Duration::from_millis(1),
                Duration::from_millis(10),
                2,
            )
            .unwrap(),
            Bm1398FpgaMidstateMode::Four,
        );
        Bm1398Runtime::new(
            platform.board_target(),
            Bm1398RuntimeConfig {
                plan,
                active_chains: vec![0, 1, 2],
                frequency_mhz,
                voltage_cv,
            },
            OwnerReplayIo {
                model,
                observed_names: Mutex::new(vec![Some(model.stock_board_names()[0].into()); 3]),
                events: vec![],
                fail_work: std::sync::atomic::AtomicBool::new(false),
                misc_control: BTreeMap::new(),
                fail_register_read: std::sync::atomic::AtomicUsize::new(0),
                register_reads: 0,
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn every_stock_profile_runs_actual_work_nonce_and_submit_owners() {
        // Synthetic hardware replies, independently-known Bitcoin genesis
        // nonce. No claim that these are physical EEPROM or wire captures.
        for platform in platform::Bm1398Platform::ALL {
            let mut runtime = owner_replay(platform);
            runtime.start().await.unwrap();
            let mut ledger = ledger();
            let (shares, mut received) = tokio::sync::mpsc::channel(4);
            dispatch_work(&mut ledger, &mut runtime, 0, genesis_work())
                .await
                .unwrap();
            publish_nonce(&mut ledger, (2083236893, 0), "owner.worker", &shares).unwrap();
            let share = received.try_recv().unwrap();
            assert_eq!(share.worker_name, "owner.worker");
            assert_eq!(share.nonce, "7c2bac1d");
            assert_eq!(share.job_id, "nbp1901-genesis");
            publish_nonce(&mut ledger, (2083236893, 0), "owner.worker", &shares).unwrap();
            assert!(received.try_recv().is_err(), "duplicates never resubmit");
            let trace = &runtime.transport().events;
            for chain in 0..3 {
                let baud = trace
                    .iter()
                    .position(|action| {
                        matches!(action, Bm1398RuntimeAction::Asic {
                    chain: slot, operation: TransportOp::SetBaudRate { baud: 1_562_500 }
                } if *slot == chain)
                    })
                    .unwrap();
                assert_eq!(trace[baud - 1], Bm1398RuntimeAction::DelayMs(50));
                assert!(
                    trace[..baud - 2].iter().any(|action| matches!(action,
                        Bm1398RuntimeAction::ConfigureWork { chain: slot, .. } if *slot == chain
                    )),
                    "carrier setup must precede the ASIC/host baud transition"
                );
                assert!(!trace[baud + 1..].iter().any(|action| matches!(action,
                    Bm1398RuntimeAction::ConfigureWork { chain: slot, .. } if *slot == chain
                )));
                assert_eq!(
                    trace[baud - 2],
                    Bm1398RuntimeAction::Asic {
                        chain,
                        operation: TransportOp::SendWriteRegBroadcastBm1397Plus {
                            reg: 0x18,
                            value: 0x6131
                        },
                    }
                );
                assert_eq!(
                    trace[baud + 1],
                    Bm1398RuntimeAction::ReadMiscControl { chain }
                );
            }
            assert_eq!(
                trace
                    .iter()
                    .filter(|a| matches!(
                        a,
                        Bm1398RuntimeAction::Asic {
                            operation: TransportOp::SendSetAddressBm1397Plus { .. },
                            ..
                        }
                    ))
                    .count(),
                usize::from(platform.chips_per_chain()) * 3
            );
            assert!(trace.iter().any(
                |a| matches!(a, Bm1398RuntimeAction::Work { words, .. } if words.len() == 36)
            ));
            let stopped_at = runtime.transport().events.len();
            runtime.shutdown().await.unwrap();
            assert_eq!(
                runtime.transport().events[stopped_at],
                Bm1398RuntimeAction::TerminalPowerOff
            );
        }
    }

    #[tokio::test]
    async fn failed_baud_observation_or_readback_cuts_power_before_work() {
        for platform in platform::Bm1398Platform::ALL {
            for failed_read in 1..=6 {
                let mut runtime = owner_replay(platform);
                runtime
                    .transport()
                    .fail_register_read
                    .store(failed_read, std::sync::atomic::Ordering::Relaxed);
                assert!(runtime.start().await.is_err());
                let trace = &runtime.transport().events;
                assert!(trace
                    .iter()
                    .any(|a| matches!(a, Bm1398RuntimeAction::TerminalPowerOff)));
                assert!(!trace
                    .iter()
                    .any(|a| matches!(a, Bm1398RuntimeAction::Work { .. })));
                let cut = trace
                    .iter()
                    .position(|a| matches!(a, Bm1398RuntimeAction::TerminalPowerOff))
                    .unwrap();
                assert!(trace[cut + 1..]
                    .iter()
                    .all(|a| !matches!(a, Bm1398RuntimeAction::HashPower { enabled: true })));
            }
        }
    }

    #[tokio::test]
    async fn mixed_and_unnamed_identity_refuse_before_any_energization() {
        for platform in platform::Bm1398Platform::ALL {
            let mut wrong_names = vec![None, Some("BHB42601")];
            wrong_names.extend(
                platform::Bm1398Platform::ALL
                    .into_iter()
                    .filter(|sibling| *sibling != platform)
                    .map(|sibling| Some(sibling.stock_board_names()[0])),
            );
            for name in wrong_names {
                for bad_slot in 0..3 {
                    let mut runtime = owner_replay(platform);
                    runtime.transport().observed_names.lock().unwrap()[bad_slot] =
                        name.map(str::to_owned);
                    assert!(runtime.start().await.is_err());
                    assert!(!runtime.transport().events.iter().any(|a| matches!(a,
                        Bm1398RuntimeAction::HashPower { enabled: true }
                    ) || matches!(a, Bm1398RuntimeAction::I2c(e)
                        if (e.endpoint == Bm1398FramedEndpoint::Apw12 && e.request[3] == 0x83)
                        || (e.endpoint != Bm1398FramedEndpoint::Apw12 && e.request[3] == 0x15 && e.request[4] == 1)
                    )), "{platform} slot {bad_slot} must refuse before rail/PIC enable");
                }
            }
        }
    }

    #[tokio::test]
    async fn failed_work_write_and_invalidated_job_cannot_publish_a_share() {
        let mut runtime = owner_replay(platform::Bm1398Platform::S19a);
        runtime.start().await.unwrap();
        runtime
            .transport()
            .fail_work
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let mut ledger = ledger();
        assert!(dispatch_work(&mut ledger, &mut runtime, 0, genesis_work())
            .await
            .is_err());
        let (shares, mut received) = tokio::sync::mpsc::channel(4);
        publish_nonce(&mut ledger, (2083236893, 0), "owner.worker", &shares).unwrap();
        assert!(received.try_recv().is_err());
        assert_eq!(ledger.next, 0);
        ledger.invalidate();
        publish_nonce(&mut ledger, (2083236893, 0), "owner.worker", &shares).unwrap();
        assert!(received.try_recv().is_err());
    }

    #[test]
    fn bm1398_power_refuses_missing_unknown_and_sibling_recipes() {
        use dcentrald_common::runtime_hardware_recipe::HardwareRecipeProfile;
        assert!(Bm1398PowerControl::capture("am2-s19pro", None).is_err());
        let recipe = RuntimeHardwareRecipe::resolve(
            dcentrald_common::BoardDesc::lookup("am2-s19pro").unwrap(),
            "Zynq am2",
            "serial",
            HardwareRecipeProfile::BoardDefault,
        )
        .unwrap();
        assert_eq!(
            Bm1398PowerControl::capture("am2-s19pro", Some(&recipe))
                .unwrap()
                .polarity,
            PowerControlPolarity::ActiveLow
        );
        let unknown = RuntimeHardwareRecipe::resolve(
            dcentrald_common::BoardDesc::lookup("am2-s19j").unwrap(),
            "Zynq am2",
            "serial",
            HardwareRecipeProfile::BoardDefault,
        )
        .unwrap();
        assert!(Bm1398PowerControl::capture("am2-s19j", Some(&unknown))
            .unwrap_err()
            .to_string()
            .contains("polarity is unproved"));
        let sibling = RuntimeHardwareRecipe::resolve(
            dcentrald_common::BoardDesc::lookup("am2-s17p").unwrap(),
            "Zynq am2",
            "s17-hybrid",
            HardwareRecipeProfile::BoardDefault,
        )
        .unwrap();
        assert!(sibling.gpio907_polarity().is_some());
        assert!(Bm1398PowerControl::capture("am2-s19pro", Some(&sibling))
            .unwrap_err()
            .to_string()
            .contains("another board target"));
    }

    #[tokio::test]
    async fn native_bm1398_refuses_unproved_power_before_system_hardware_access() {
        let board = dcentrald_common::BoardDesc::lookup("am2-s19pro").unwrap();
        let identity = dcentrald_common::AsicProtocolIdentity::Bm1398;
        let admission = crate::SerialRuntimeDispatchAdmission {
            board_target: board.board_target,
            asic_protocol: board.admit_asic_protocol(Some(identity), identity).unwrap(),
        };
        let config = toml::from_str(include_str!(
            "../../configs/dcentrald_s19pro_am2_baked_default.toml"
        ))
        .unwrap();
        let error = run(config, CancellationToken::new(), None, admission)
            .await
            .unwrap_err();
        assert!(error.to_string().starts_with("BM1398 "), "{error:#}");
        assert!(
            error.to_string().contains("recipe") || error.to_string().contains("polarity"),
            "startup must refuse the recipe before reading image markers or opening hardware: {error:#}"
        );
    }

    #[test]
    fn retained_gpio_polarity_controls_power_and_off_readback() {
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let root = Scratch(std::env::temp_dir().join(format!(
            "dcent-bm1398-polarity-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
        )));
        std::fs::create_dir(&root.0).unwrap();
        let pin = root.0.join("gpio907");
        std::fs::create_dir(&pin).unwrap();
        std::fs::write(pin.join("active_low"), "0").unwrap();
        let chip = root.0.join("gpiochip906");
        let node = chip.join("device/of_node");
        std::fs::create_dir_all(&node).unwrap();
        std::fs::write(chip.join("base"), "906").unwrap();
        std::fs::write(chip.join("ngpio"), "118").unwrap();
        std::fs::write(node.join("compatible"), b"xlnx,zynq-gpio-1.0\0").unwrap();
        std::fs::write(node.join("reg"), [0xe0, 0, 0xa0, 0, 0, 0, 0x10, 0]).unwrap();
        // Synthetic wiring exercises both electrical conventions through the
        // actual owner writer; it does not assign either to a production row.
        for (polarity, off_value, on_value) in [
            (PowerControlPolarity::ActiveLow, "1", "0"),
            (PowerControlPolarity::ActiveHigh, "0", "1"),
        ] {
            let power = Bm1398PowerControl { polarity };
            let feed = crate::runtime::watchdog_feed_gate::WatchdogFeedGateOwner::new();
            let cut = NativeCrashCut::new();
            power.set_hash_power_at(&root.0, false, &cut).unwrap();
            cut.arm(&pin, polarity.off_level(), feed.stop_signal()).unwrap();
            for enabled in [false, true, false] {
                power.set_hash_power_at(&root.0, enabled, &cut).unwrap();
                let expected = if enabled { on_value } else { off_value };
                let observed = std::fs::read_to_string(pin.join("value")).unwrap();
                assert_eq!(observed, expected);
                assert_eq!(
                    std::fs::read_to_string(pin.join("direction")).unwrap(),
                    if expected == "1" { "high" } else { "low" }
                );
                assert_eq!(power.require_off_level(observed == "1").is_ok(), !enabled);
            }
            // Fail the value write after direction has already driven ON.
            // A failed enable must leave the pre-published cut armed.
            std::fs::remove_file(pin.join("value")).unwrap();
            std::fs::create_dir(pin.join("value")).unwrap();
            assert!(power.set_hash_power_at(&root.0, true, &cut).is_err());
            assert_eq!(
                std::fs::read_to_string(pin.join("direction")).unwrap(),
                if on_value == "1" { "high" } else { "low" },
            );
            // Sysfs consumes a command. An empty fixture records its exact bytes.
            std::fs::write(pin.join("direction"), b"").unwrap();
            cut.panic_cut();
            assert_eq!(
                std::fs::read_to_string(pin.join("direction")).unwrap(),
                if off_value == "1" { "high" } else { "low" },
            );
            assert!(power.set_hash_power_at(&root.0, true, &cut).is_err());
            assert!(feed.is_terminally_closed());
            std::fs::remove_dir(pin.join("value")).unwrap();
        }
        let power = Bm1398PowerControl {
            polarity: PowerControlPolarity::ActiveLow,
        };
        let feed = crate::runtime::watchdog_feed_gate::WatchdogFeedGateOwner::new();
        let cut = NativeCrashCut::new();
        power.set_hash_power_at(&root.0, false, &cut).unwrap();
        cut.arm(&pin, power.polarity.off_level(), feed.stop_signal()).unwrap();
        for (file, wrong) in [
            (chip.join("base"), b"905".to_vec()),
            (chip.join("ngpio"), b"117".to_vec()),
            (node.join("compatible"), b"xlnx,xps-gpio-1.00.a\0".to_vec()),
            (node.join("reg"), vec![0x41, 0x21, 0, 0, 0, 0, 0x10, 0]),
            (pin.join("active_low"), b"1".to_vec()),
        ] {
            let saved = std::fs::read(&file).unwrap();
            std::fs::write(&file, wrong).unwrap();
            std::fs::write(pin.join("value"), "undriven").unwrap();
            std::fs::write(pin.join("direction"), "in").unwrap();
            assert!(power.set_hash_power_at(&root.0, true, &cut).is_err());
            assert_eq!(
                std::fs::read_to_string(pin.join("value")).unwrap(),
                "undriven"
            );
            assert_eq!(
                std::fs::read_to_string(pin.join("direction")).unwrap(),
                "in"
            );
            std::fs::write(file, saved).unwrap();
        }
        power.set_hash_power_at(&root.0, false, &cut).unwrap();
        cut.fence();
        cut.disarm_after_closeout();
        std::fs::write(pin.join("direction"), "retired").unwrap();
        cut.panic_cut();
        assert_eq!(std::fs::read_to_string(pin.join("direction")).unwrap(), "retired");
        assert!(!feed.is_terminally_closed());
    }

    /// Recording FIFO command owner for the gated die-temp poll tests:
    /// answers unicast register reads with correlated, CRC-correct Body7
    /// die-temp replies (raw 1894 -> 25.007347 °C, the pinned constants KAT)
    /// and records every broadcast write / read request.
    struct FakeDieTempBackend {
        broadcast_writes: std::sync::Mutex<Vec<(u8, u32)>>,
        read_requests: std::sync::Mutex<Vec<(u8, u8)>>,
        last_read: std::sync::Mutex<Option<(u8, u8)>>,
    }

    impl Default for FakeDieTempBackend {
        fn default() -> Self {
            Self {
                broadcast_writes: std::sync::Mutex::new(Vec::new()),
                read_requests: std::sync::Mutex::new(Vec::new()),
                last_read: std::sync::Mutex::new(None),
            }
        }
    }

    impl Bm1397PlusChainBackend for FakeDieTempBackend {
        fn set_baud_rate(&self, _: u32) -> dcentrald_hal::Result<()> {
            Ok(())
        }
        fn set_response_body_len(&self, _: usize) -> dcentrald_hal::Result<()> {
            Ok(())
        }
        fn send_get_address_bm1397plus(&self) -> dcentrald_hal::Result<()> {
            Ok(())
        }
        fn send_chain_inactive_bm1397plus(&self) -> dcentrald_hal::Result<()> {
            Ok(())
        }
        fn send_set_address_bm1397plus(&self, _: u8) -> dcentrald_hal::Result<()> {
            Ok(())
        }
        fn send_write_reg_broadcast_bm1397plus(
            &self,
            reg: u8,
            value: u32,
        ) -> dcentrald_hal::Result<()> {
            self.broadcast_writes
                .lock()
                .unwrap()
                .push((reg, value));
            Ok(())
        }
        fn send_write_reg_bm1397plus(
            &self,
            _: u8,
            _: u8,
            _: u32,
        ) -> dcentrald_hal::Result<()> {
            Ok(())
        }
        fn send_read_reg_bm1397plus(&self, chip: u8, reg: u8) -> dcentrald_hal::Result<()> {
            self.read_requests.lock().unwrap().push((chip, reg));
            *self.last_read.lock().unwrap() = Some((chip, reg));
            Ok(())
        }
        fn read_response_frame(
            &self,
            out: &mut [u8],
            _timeout_ms: u64,
        ) -> dcentrald_hal::Result<usize> {
            // One correlated reply per read request (the proven BM1398 FIFO
            // Body7 grammar: value BE32 | asic | reg | command-response CRC5).
            let request = self.last_read.lock().unwrap().take();
            let Some((chip, reg)) = request else {
                return Ok(0);
            };
            let value = 0x8000_0766_u32; // valid bit 31 set, raw u16 1894
            let mut body = [
                (value >> 24) as u8,
                (value >> 16) as u8,
                (value >> 8) as u8,
                value as u8,
                chip,
                reg,
                0_u8,
            ];
            body[6] =
                dcentrald_common::s19k_bm1366_uart_rx::command_response_crc5(&body[..6]);
            out[..7].copy_from_slice(&body);
            Ok(7)
        }
        fn read_all_responses(&self, _: u64) -> dcentrald_hal::Result<Vec<Vec<u8>>> {
            Ok(Vec::new())
        }
        fn send_work_frame(&self, _: &[u8]) -> dcentrald_hal::Result<()> {
            Ok(())
        }
        fn poll_nonce_frame(&self, _: &mut [u8], _: u64) -> dcentrald_hal::Result<usize> {
            Ok(0)
        }
        fn chain_id(&self) -> u8 {
            0
        }
        fn transport_label(&self) -> &'static str {
            "fake-die-temp-test-backend"
        }
    }

    #[test]
    fn bm1398_die_temp_poll_is_gated_default_off() {
        std::env::remove_var(AM2_BM1398_CHIP_TEMP_READBACK_ENV);
        std::env::remove_var(AM2_BM1398_CHIP_TEMP_INTERVAL_S_ENV);
        std::env::remove_var(AM2_BM1398_CHIP_TEMP_WINDOW_ENV);
        assert!(!am2_bm1398_env_flag(AM2_BM1398_CHIP_TEMP_READBACK_ENV));
        assert_eq!(am2_bm1398_die_temp_interval_s(), 15);
        assert_eq!(am2_bm1398_die_temp_window_chips(76), 32);
        // Gate closed: nothing is constructed, populated command map or not.
        let mut chains: BTreeMap<u8, Arc<dyn Bm1397PlusChainBackend>> = BTreeMap::new();
        chains.insert(
            0,
            Arc::new(FakeDieTempBackend::default()) as Arc<dyn Bm1397PlusChainBackend>,
        );
        assert!(arm_bm1398_die_temp_poll(&chains, 76, 3).is_none());
        // Publish law without a feed (the T2 mirror): board sensor, source
        // unchanged — never fabricated.
        let (temp_c, source) = bm1398_chain_published_temp(41.5, None);
        assert_eq!(
            (temp_c, source),
            (41.5, dcentrald_api::ChainTempSource::BOARD_SENSOR)
        );
        let (temp_c, source) = bm1398_chain_published_temp(41.5, Some(Vec::new()));
        assert_eq!(
            (temp_c, source),
            (41.5, dcentrald_api::ChainTempSource::BOARD_SENSOR)
        );
    }

    #[test]
    fn bm1398_die_temp_poller_rotation_and_freshness_are_pure_state() {
        let backend: Arc<dyn Bm1397PlusChainBackend> = Arc::new(FakeDieTempBackend::default());
        let chain = 0xA1;
        let mut poller =
            Bm1398DieTempPoller::new(&[(chain, Arc::clone(&backend))], 6, 2, 2, 2).unwrap();
        assert_eq!(poller.chains[0].slot, chain);
        // Just armed: the first conversation waits one full interval.
        assert!(!poller.tick_due(&CancellationToken::new()));
        // Rotating window over wire addresses (interval 2).
        assert_eq!(poller.take_window(0), vec![(0, 0), (2, 1)]);
        assert_eq!(poller.take_window(0), vec![(4, 2), (6, 3)]);
        assert_eq!(poller.take_window(0), vec![(8, 4), (10, 5)]);
        assert_eq!(poller.take_window(0), vec![(0, 0), (2, 1)]); // wrapped
        // Freshness: recorded slots usable; a stale entry reads absent.
        poller.record_readings(0, &[(0, 30.0), (5, 55.5)], Instant::now());
        let ancient = Instant::now()
            .checked_sub(Duration::from_secs(600))
            .expect("monotonic clock rewind");
        poller.record_readings(0, &[(1, 33.0)], ancient);
        poller.publish_chain(0);
        let snapshot = dcentrald_hal::bm13xx_die_temp::chain_die_temps(chain, Duration::from_secs(60))
            .expect("two current chip readings");
        dcentrald_hal::bm13xx_die_temp::clear_chain_die_temps(chain);
        let temps = snapshot.chip_temps_c;
        assert_eq!(snapshot.usable_readings, 2);
        assert_eq!(temps[0], Some(30.0));
        assert!(temps[1..5].iter().all(|temp| temp.is_none()));
        assert_eq!(temps[5], Some(55.5));
    }

    #[test]
    fn bm1398_status_uses_individual_die_acquisition_deadlines() {
        let backend: Arc<dyn Bm1397PlusChainBackend> = Arc::new(FakeDieTempBackend::default());
        let slot = 7;
        let mut poller = Bm1398DieTempPoller::new(&[(slot, backend)], 76, 2, 15, 32).unwrap();
        let first = Instant::now();
        poller.record_readings(0, &[(0, 85.0)], first);
        poller.record_readings(0, &[(1, 55.5)], first + Duration::from_secs(50));
        let select = |seconds| {
            bm1398_chain_published_temp(
                41.5,
                poller.fresh_chain_die_readings(slot, first + Duration::from_secs(seconds)),
            )
        };
        assert_eq!(select(49), (85.0, dcentrald_api::ChainTempSource::ASIC_DIE_SENSOR));
        assert_eq!(select(60), (85.0, dcentrald_api::ChainTempSource::ASIC_DIE_SENSOR));
        assert_eq!(select(61), (55.5, dcentrald_api::ChainTempSource::ASIC_DIE_SENSOR));
        assert_eq!(select(110), (55.5, dcentrald_api::ChainTempSource::ASIC_DIE_SENSOR));
        assert_eq!(select(111), (41.5, dcentrald_api::ChainTempSource::BOARD_SENSOR));
        assert!(poller.fresh_chain_die_readings(8, first).is_none());
    }

    #[test]
    fn bm1398_die_temp_conversation_reads_decodes_publishes_and_tears_down() {
        let backend: Arc<FakeDieTempBackend> = Arc::new(FakeDieTempBackend::default());
        let spec = dcentrald_hal::bm13xx_die_temp::die_temp_spec(
            dcentrald_common::AsicProtocolIdentity::Bm1398,
        )
        .unwrap();
        // Gate-on bounded conversation: VNish enable first, then correlated
        // unicast 0xB4 reads for the rotating window.
        let window = vec![(0_u8, 0_usize), (6_u8, 3_usize)];
        let (readings, enabled) = bm1398_die_temp_window_conversation(
            Arc::clone(&backend) as Arc<dyn Bm1397PlusChainBackend>,
            spec,
            true,
            window,
            &CancellationToken::new(),
            BM1398_DIE_TEMP_CONVERSATION_BUDGET_MS + BM1398_DIE_TEMP_ENABLE_BUDGET_MS,
        );
        assert!(enabled);
        assert_eq!(readings, vec![(0, 25.007347), (3, 25.007347)]);
        // Enable frames byte-exact: three broadcast 0xB0 writes, VNish words.
        assert_eq!(
            backend.broadcast_writes.lock().unwrap().as_slice(),
            &[(0xB0, 0x0002_0000), (0xB0, 0x0102_0000), (0xB0, 0x0F02_0000)]
        );
        // Reads were UNICAST requests for the data register at the window
        // addresses (the correlated-read discipline shared with the sibling
        // lanes; the broadcast frame stays the evidence KAT).
        assert_eq!(
            backend.read_requests.lock().unwrap().as_slice(),
            &[(0, 0xB4), (6, 0xB4)]
        );
        // Publication: the poller's dense vector reaches the HAL store under
        // this lane's source label, and the state-publish law consumes it.
        dcentrald_hal::bm13xx_die_temp::publish_chain_die_temps(
            0x5E,
            spec,
            vec![Some(25.007347), None, None, Some(25.007347)],
            2,
            AM2_BM1398_CHIP_TEMP_SOURCE,
        );
        let snapshot = dcentrald_hal::bm13xx_die_temp::chain_die_temps(
            0x5E,
            dcentrald_hal::bm13xx_die_temp::DIE_TEMP_STALE_TIMEOUT,
        )
        .expect("fresh snapshot");
        assert_eq!(snapshot.source, AM2_BM1398_CHIP_TEMP_SOURCE);
        assert_eq!(snapshot.measured(), vec![25.007347, 25.007347]);
        let (temp_c, source) = bm1398_chain_published_temp(41.5, Some(snapshot.measured()));
        assert_eq!(
            (temp_c, source),
            (25.007347, dcentrald_api::ChainTempSource::ASIC_DIE_SENSOR)
        );
        dcentrald_hal::bm13xx_die_temp::clear_chain_die_temps(0x5E);
        // Teardown executor: the ts_pd word to the same register.
        assert!(dcentrald_hal::bm13xx_die_temp::power_down_die_temp_sensor_bm1398(
            backend.as_ref(),
            spec
        )
        .unwrap());
        assert_eq!(
            backend.broadcast_writes.lock().unwrap().last(),
            Some(&(0xB0, 0x8000_0000))
        );
    }

    #[test]
    fn bm1398_die_temp_teardown_guard_powers_down_and_clears_the_store() {
        let spec = dcentrald_hal::bm13xx_die_temp::die_temp_spec(
            dcentrald_common::AsicProtocolIdentity::Bm1398,
        )
        .unwrap();
        let backend: Arc<FakeDieTempBackend> = Arc::new(FakeDieTempBackend::default());
        dcentrald_hal::bm13xx_die_temp::publish_chain_die_temps(
            0x5F,
            spec,
            vec![Some(40.0)],
            1,
            AM2_BM1398_CHIP_TEMP_SOURCE,
        );
        assert!(dcentrald_hal::bm13xx_die_temp::chain_die_temps(
            0x5F,
            dcentrald_hal::bm13xx_die_temp::DIE_TEMP_STALE_TIMEOUT
        )
        .is_some());
        {
            let _guard = Bm1398DieTempTeardownOnDrop {
                chains: vec![(
                    0x5F,
                    Arc::clone(&backend) as Arc<dyn Bm1397PlusChainBackend>,
                )],
                enable_applied: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            };
        }
        assert_eq!(
            backend.broadcast_writes.lock().unwrap().as_slice(),
            &[(0xB0, 0x8000_0000)]
        );
        assert!(dcentrald_hal::bm13xx_die_temp::chain_die_temps(
            0x5F,
            dcentrald_hal::bm13xx_die_temp::DIE_TEMP_STALE_TIMEOUT
        )
        .is_none());
        // Enable never applied: NO teardown write (nothing was enabled), but
        // the published store entry still clears.
        let backend2: Arc<FakeDieTempBackend> = Arc::new(FakeDieTempBackend::default());
        dcentrald_hal::bm13xx_die_temp::publish_chain_die_temps(
            0x5F,
            spec,
            vec![Some(40.0)],
            1,
            AM2_BM1398_CHIP_TEMP_SOURCE,
        );
        {
            let _guard = Bm1398DieTempTeardownOnDrop {
                chains: vec![(
                    0x5F,
                    Arc::clone(&backend2) as Arc<dyn Bm1397PlusChainBackend>,
                )],
                enable_applied: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            };
        }
        assert!(backend2.broadcast_writes.lock().unwrap().is_empty());
        assert!(dcentrald_hal::bm13xx_die_temp::chain_die_temps(
            0x5F,
            dcentrald_hal::bm13xx_die_temp::DIE_TEMP_STALE_TIMEOUT
        )
        .is_none());
    }

    #[test]
    fn die_temp_poll_wiring_is_gated_and_owned_by_the_mining_loop() {
        // Shape pins (needles concatenated at runtime so this test's own
        // literals can never satisfy the include_str! scan — the wave-11
        // self-match law): the gated arm, the arm-once call, the teardown
        // guard and the store-consuming publish law all live in THIS
        // runtime's owner.
        let source = include_str!("s19_bm1398_native_mining.rs");
        let gate = ["DCENT_AM2_", "BM1398_CHIP_TEMP_READBACK"].concat();
        assert!(
            source.contains(&gate),
            "the BM1398 die-temp gate env name changed or vanished"
        );
        let arm = ["arm_bm1398_die_temp_", "poll(&die_temp_commands"].concat();
        assert!(
            source.contains(&arm),
            "the arm-once call is missing from the mining-loop prologue"
        );
        let guard = ["Bm1398DieTempTeardownOnDrop", " {"].concat();
        assert!(
            source.contains(&guard),
            "the teardown-on-exit guard is missing"
        );
        let owned_read = ["poller.fresh_chain_die_readings(", "slot, now)"].concat();
        assert!(
            source.contains(&owned_read),
            "the status projection must use the original chip acquisition deadlines"
        );
    }

    fn genesis_work() -> MiningWork {
        let merkle = [
            0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2, 0x7a, 0xc7, 0x2c, 0x3e, 0x67, 0x76,
            0x8f, 0x61, 0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32, 0x3a, 0x9f, 0xb8, 0xaa,
            0x4b, 0x1e, 0x5e, 0x4a,
        ];
        let header = dcentrald_stratum::v1::job::build_block_header(
            1, &[0; 32], &merkle, 1231006505, 0x1d00ffff, 2083236893,
        );
        MiningWork {
            work_generation: dcentrald_stratum::work_domain::WorkGeneration { session: 1, job: 1 },
            pool_target_difficulty: 1.0,
            midstates: vec![dcentrald_stratum::work::compute_midstate_from_prefix(
                &header[..64].try_into().unwrap(),
            )],
            merkle4: merkle[28..].try_into().unwrap(),
            ntime: 1231006505,
            nbits: 0x1d00ffff,
            job_id: "nbp1901-genesis".into(),
            extranonce2: "00000000".into(),
            version: 1,
            version_mask: 0,
            share_target: dcentrald_stratum::work::difficulty_to_target(1.0),
            merkle_root: merkle,
            prev_block_hash: [0; 32],
        }
    }
    fn ledger() -> WorkLedger {
        WorkLedger::new(
            Bm1398FpgaWorkConfig::new(Bm1398FpgaMidstateMode::Four, Duration::from_millis(4))
                .unwrap(),
        )
    }

    fn pool_template(genesis: &MiningWork, generation: u64, clean_jobs: bool) -> JobTemplate {
        JobTemplate {
            work_generation: dcentrald_stratum::WorkGeneration {
                session: 1,
                job: generation,
            },
            v1_work_domain: None,
            job_id: if generation == 1 { "genesis" } else { "next" }.into(),
            prev_block_hash: genesis.prev_block_hash,
            coinbase1: vec![],
            coinbase2: vec![],
            merkle_branches: vec![],
            version: genesis.version,
            nbits: genesis.nbits,
            ntime: genesis.ntime,
            clean_jobs,
            share_target: genesis.share_target,
            extranonce1: vec![],
            extranonce2_size: 0,
            version_mask: genesis.version_mask,
            merkle_root: genesis.merkle_root,
            pool_difficulty: genesis.pool_target_difficulty,
        }
    }

    #[test]
    fn authorized_pool_status_preserves_admitted_work_and_authority_loss_retires_it() {
        let genesis = genesis_work();
        for status in [
            StratumState::AuthFailed,
            StratumState::Connecting,
            StratumState::Disconnected,
        ] {
            let mut ledger = ledger();
            ledger.prepare(&genesis).unwrap();
            ledger.commit(genesis.clone());
            let mut job = Some(pool_template(&genesis, 1, false));

            apply_pool_work_status(StratumState::Mining, &mut job, || ledger.invalidate());
            apply_pool_work_status(StratumState::Authorized, &mut job, || ledger.invalidate());
            assert_eq!(job.as_ref().unwrap().job_id, "genesis");
            let (shares, mut received) = tokio::sync::mpsc::channel(1);
            publish_nonce(&mut ledger, (2083236893, 0), "owner.worker", &shares).unwrap();
            assert_eq!(received.try_recv().unwrap().job_id, genesis.job_id);

            apply_pool_work_status(status, &mut job, || ledger.invalidate());
            assert!(job.is_none());
            apply_pool_work_status(StratumState::Authorized, &mut job, || ledger.invalidate());
            assert!(job.is_none(), "authorization must not revive retired work");
            publish_nonce(&mut ledger, (2083236893, 0), "owner.worker", &shares).unwrap();
            assert!(received.try_recv().is_err());
        }
    }

    #[test]
    fn non_clean_pool_template_preserves_prior_work_for_actual_share_publication() {
        let genesis = genesis_work();
        let mut builder = WorkBuilder::new();
        let mut ledger = ledger();
        let previous = pool_template(&genesis, 1, true);
        let work = builder.next_work(&previous).unwrap();
        ledger.prepare(&work).unwrap();
        ledger.commit(work);

        let mut next = pool_template(&genesis, 2, false);
        next.ntime += 1;
        let current = accept_pool_template(&mut builder, next, || ledger.invalidate()).unwrap();
        let new_work = builder.next_work(&current).unwrap();
        assert_eq!(new_work.job_id, "next");
        assert_eq!(new_work.ntime, genesis.ntime + 1);
        ledger.prepare(&new_work).unwrap();
        ledger.commit(new_work);

        let (shares, mut received) = tokio::sync::mpsc::channel(1);
        publish_nonce(&mut ledger, (2083236893, 0), "owner.worker", &shares).unwrap();
        let old_share = received.try_recv().expect("same-tip work is still payable");
        assert_eq!(old_share.work_generation, previous.work_generation);
        assert_eq!(old_share.job_id, previous.job_id);
        assert_eq!(ledger.tickets, 1);
    }

    #[test]
    fn clean_pool_template_retires_old_work_but_keeps_new_template() {
        let genesis = genesis_work();
        let mut builder = WorkBuilder::new();
        let mut ledger = ledger();
        ledger.prepare(&genesis).unwrap();
        ledger.commit(genesis.clone());

        let next = pool_template(&genesis, 2, true);
        let current = accept_pool_template(&mut builder, next, || ledger.invalidate()).unwrap();
        assert_eq!(current.job_id, "next");
        let (shares, mut received) = tokio::sync::mpsc::channel(1);
        publish_nonce(&mut ledger, (2083236893, 0), "owner.worker", &shares).unwrap();
        assert!(received.try_recv().is_err());
        assert_eq!(ledger.tickets, 0);
    }

    #[test]
    fn flush_only_pool_control_retires_old_work_and_does_not_offer_a_job() {
        let genesis = genesis_work();
        let mut builder = WorkBuilder::new();
        let mut ledger = ledger();
        ledger.prepare(&genesis).unwrap();
        ledger.commit(genesis.clone());

        let mut flush = pool_template(&genesis, 2, true);
        flush.job_id.clear();
        flush.merkle_root = [0; 32];
        assert!(flush.is_flush_only());
        let current = accept_pool_template(&mut builder, flush, || ledger.invalidate());
        assert!(current.is_none(), "control must not enter WorkBuilder");
        let (shares, mut received) = tokio::sync::mpsc::channel(1);
        publish_nonce(&mut ledger, (2083236893, 0), "owner.worker", &shares).unwrap();
        assert!(received.try_recv().is_err());
    }

    #[test]
    fn superseded_builder_preserves_fifo_until_pool_specifies_cleanliness() {
        let genesis = genesis_work();
        let mut ledger = ledger();
        ledger.prepare(&genesis).unwrap();
        ledger.commit(genesis.clone());

        let previous = pool_template(&genesis, 1, false);
        let next = pool_template(&genesis, 2, false);
        let superseded = WorkBuildError::SupersededV1WorkGeneration {
            requested: previous.work_generation,
            active: next.work_generation,
        };
        handle_work_build_error(superseded, || ledger.invalidate());
        let (shares, mut received) = tokio::sync::mpsc::channel(1);
        publish_nonce(&mut ledger, (2083236893, 0), "owner.worker", &shares).unwrap();
        assert_eq!(received.try_recv().unwrap().job_id, genesis.job_id);

        handle_work_build_error(
            WorkBuildError::MissingV1WorkDomain(previous.work_generation),
            || ledger.invalidate(),
        );
        assert!(ledger.slots.iter().all(Option::is_none));
    }

    #[test]
    fn native_bm1398_work_to_independent_nonce_and_exact_share() {
        let mut ledger = ledger();
        // Exercise the part of the real FPGA ID space rejected by the former
        // eight-bit decoder, with an independent Bitcoin winning nonce.
        ledger.next = 0x1234;
        let work = genesis_work();
        let words = ledger.prepare(&work).unwrap();
        assert_eq!(words.len(), 36);
        assert_eq!(&words[..4], &[0x48d0, 0x1d00ffff, 0x495fab29, 0x4a5e1e4b]);
        assert_eq!(
            &words[4..12],
            &[
                0x4719f91b, 0x96b18736, 0x4f0103c8, 0xc3c8d8e9, 0x1e59caa8, 0x90ccac7d, 0x6358bff0,
                0xbc909a33
            ]
        );
        for midstate in words[4..].chunks_exact(8) {
            assert_eq!(midstate, &words[4..12], "one version fills four FIFO slots");
        }
        ledger.commit(work);
        let raw = (2083236893, 0x48d0 << 8);
        let (shares, mut received) = tokio::sync::mpsc::channel(4);
        publish_nonce(&mut ledger, raw, "tester.nbp1901", &shares).unwrap();
        let share = received.try_recv().unwrap();
        assert_eq!(share.nonce, "7c2bac1d");
        assert_eq!(share.ntime, "495fab29");
        assert_eq!(share.job_id, "nbp1901-genesis");
        assert_eq!(share.worker_name, "tester.nbp1901");
        assert_eq!(ledger.tickets, 1);
        for solution_index in 0..4 {
            let alias = (raw.0, (0x48d0 | solution_index) << 8);
            publish_nonce(&mut ledger, alias, "tester.nbp1901", &shares).unwrap();
            assert!(received.try_recv().is_err(), "duplicate header in solution index {solution_index}");
            assert_eq!(ledger.tickets, 1, "same header must not earn a second ticket");
        }
        let mut ticket_only = genesis_work();
        ticket_only.share_target = [0; 32];
        ledger.commit(ticket_only);
        publish_nonce(&mut ledger, (raw.0, 0x48d4 << 8), "tester.nbp1901", &shares).unwrap();
        assert!(
            received.try_recv().is_err(),
            "ticket-only return must leave the share queue empty"
        );
        assert_eq!(ledger.tickets, 2);

        let mut pool_only = genesis_work();
        pool_only.share_target = [0xff; 32];
        ledger.commit(pool_only);
        publish_nonce(&mut ledger, (1, 0x48d8 << 8), "tester.nbp1901", &shares).unwrap();
        assert_eq!(received.try_recv().unwrap().nonce, "00000001");
        assert_eq!(
            ledger.tickets, 2,
            "the permissive pool target is independent"
        );

        ledger.invalidate();
        assert!(ledger.validate(raw, "tester.nbp1901").unwrap().is_none());
    }

    #[tokio::test]
    async fn native_bm1398_full_share_queue_preserves_validated_share_until_capacity_returns() {
        let genesis = genesis_work();
        let mut work = ledger();
        work.prepare(&genesis).unwrap();
        work.commit(genesis.clone());
        let mut filling_work = ledger();
        filling_work.prepare(&genesis).unwrap();
        filling_work.commit(genesis.clone());
        let (shares, mut receiver) = tokio::sync::mpsc::channel(1);
        assert!(
            publish_nonce(&mut filling_work, (2083236893, 0), "queued.worker", &shares)
                .unwrap()
                .is_none()
        );
        let pending = publish_nonce(&mut work, (2083236893, 0), "deferred.worker", &shares)
            .unwrap()
            .expect("the validated share must be kept while the queue is full");
        assert_eq!(work.tickets, 1);
        assert_eq!(work.seen.len(), 1);
        assert_eq!(pending.job_id, genesis.job_id);
        assert_eq!(pending.work_generation, genesis.work_generation);
        assert_eq!(pending.nonce, "7c2bac1d");

        assert_eq!(receiver.try_recv().unwrap().worker_name, "queued.worker");
        shares.reserve().await.unwrap().send(pending);
        assert_eq!(receiver.try_recv().unwrap().worker_name, "deferred.worker");
        assert!(
            publish_nonce(&mut work, (2083236893, 0), "deferred.worker", &shares)
                .unwrap()
                .is_none()
        );
        assert!(receiver.try_recv().is_err());

        let mut work = ledger();
        work.prepare(&genesis).unwrap();
        work.commit(genesis);
        drop(receiver);
        assert_eq!(
            publish_nonce(&mut work, (2083236893, 0), "closed.worker", &shares)
                .unwrap_err()
                .to_string(),
            "BM1398 share queue unavailable"
        );
    }

    #[tokio::test]
    async fn native_bm1398_ticket_watchdog_excludes_fifo_read_pauses() {
        let genesis = genesis_work();
        let (shares, mut receiver) = tokio::sync::mpsc::channel(1);
        let mut work = ledger();
        work.prepare(&genesis).unwrap();
        work.commit(genesis.clone());
        publish_nonce(&mut work, (2083236893, 0), "first.worker", &shares).unwrap();

        let mut deferred_work = ledger();
        deferred_work.prepare(&genesis).unwrap();
        deferred_work.commit(genesis);
        let pending = publish_nonce(&mut deferred_work, (2083236893, 0), "next.worker", &shares)
            .unwrap()
            .expect("queue is full");
        // The chain's ticket clock can pause. The router's wall deadline cannot.
        // Inject monotonic instants rather than waiting out either board's budget.
        for seconds in [60, BM1398_TICKET_UNIT_FATAL_S] {
            let budget = Duration::from_secs(seconds);
            let now = tokio::time::Instant::now();
            let mut recovered = RouterStall::new(budget);
            recovered.observe(true, false, now - budget / 2);
            assert!(!tokio::select! {
                biased; _ = recovered.expired() => true, _ = std::future::ready(()) => false
            });
            recovered.clear();
            assert!(!tokio::select! {
                biased; _ = recovered.expired() => true, _ = std::future::ready(()) => false
            });

            let mut stalled = RouterStall::new(budget);
            stalled.observe(true, false, now - budget);
            // A ready status message and a switch from share to template wait
            // must not delay expiration at the original absolute deadline.
            stalled.observe(false, true, now);
            assert!(tokio::select! {
                biased; _ = stalled.expired() => true, _ = std::future::ready(()) => false
            });
            stalled.observe(false, false, now); // template available, RX still unpolled
            assert!(tokio::select! {
                biased; _ = stalled.expired() => true, _ = std::future::ready(()) => false
            });
            stalled.clear(); // actual RX poll or revocation
            assert!(!tokio::select! {
                biased; _ = stalled.expired() => true, _ = std::future::ready(()) => false
            });
        }
        let ticket_at = deferred_work.recent[0];
        work.ticket_silence_since = Some(ticket_at - Duration::from_secs(1));
        let mut ledgers = BTreeMap::from([(0, work), (1, deferred_work)]);
        let mut degraded_slots = BTreeSet::new();
        let mut paused_at = None;
        let pause_started = ticket_at + Duration::from_secs(20);
        let resumed_at = ticket_at + Duration::from_secs(200);
        update_ticket_watchdog_pause(&mut paused_at, true, pause_started, &mut ledgers);
        update_ticket_watchdog_pause(&mut paused_at, true, resumed_at, &mut ledgers);
        check_ticket_silence(
            &ledgers,
            &mut degraded_slots,
            paused_at.unwrap_or(resumed_at),
            "test",
        )
        .expect("pool backpressure must not trip the hardware watchdog");
        assert!(degraded_slots.is_empty());

        assert_eq!(receiver.try_recv().unwrap().worker_name, "first.worker");
        shares.reserve().await.unwrap().send(pending);
        assert_eq!(receiver.try_recv().unwrap().worker_name, "next.worker");
        update_ticket_watchdog_pause(&mut paused_at, false, resumed_at, &mut ledgers);
        assert!(paused_at.is_none());
        assert_eq!(ledgers[&1].recent[0], ticket_at);
        check_ticket_silence(&ledgers, &mut degraded_slots, resumed_at, "test").unwrap();
        assert!(degraded_slots.is_empty());
        check_ticket_silence(
            &ledgers,
            &mut degraded_slots,
            resumed_at + Duration::from_secs(41),
            "test",
        )
        .unwrap();
        assert_eq!(degraded_slots, BTreeSet::from([0, 1]));
        assert!(
            check_ticket_silence(
                &ledgers,
                &mut degraded_slots,
                resumed_at + Duration::from_secs(99),
                "test",
            )
            .is_ok(),
            "the newer slot still has less than 120 s of observed silence"
        );
        assert_eq!(
            check_ticket_silence(
                &ledgers,
                &mut degraded_slots,
                resumed_at + Duration::from_secs(100),
                "test",
            )
            .unwrap_err()
            .to_string(),
            "test no verified tickets on any slot for 120s",
        );
    }

    #[test]
    fn failed_physical_write_never_commits_old_work_or_accepts_invalid_nonce() {
        let mut ledger = ledger();
        let work = genesis_work();
        ledger.prepare(&work).unwrap();
        ledger.commit(work.clone());
        assert!(ledger.validate((0, 0), "tester").unwrap().is_none());
        ledger.next = 0;
        ledger.prepare(&work).unwrap(); // transport fails: caller never commits
        assert!(ledger
            .validate((2083236893, 0), "tester")
            .unwrap()
            .is_none());
    }

    #[test]
    fn eight_builder_midstates_use_four_prefix_and_bip310_masked_bits() {
        let mut ledger = ledger();
        let mut work = genesis_work();
        work.version = 0x2001;
        work.version_mask = 0x2000;
        work.share_target = [0xff; 32];
        work.midstates = [0x2001, 1]
            .into_iter()
            .cycle()
            .take(8)
            .map(|version| {
                let header = dcentrald_stratum::v1::job::build_block_header(
                    version, &work.prev_block_hash, &work.merkle_root, work.ntime, work.nbits, 0,
                );
                dcentrald_stratum::work::compute_midstate_from_prefix(&header[..64].try_into().unwrap())
            })
            .collect();
        let words = ledger.prepare(&work).unwrap();
        assert_eq!(words.len(), 36);
        assert_eq!(&words[4..20], &words[20..36]);
        assert_ne!(&words[4..12], &words[12..20]);
        ledger.commit(work);
        let share = ledger.validate((2083236893, 0), "tester").unwrap().unwrap();
        assert_eq!(share.version_bits.as_deref(), Some("00002000"));
        assert_eq!(share.version, 0x2001);
        let share = ledger.validate((2083236893, 1 << 8), "tester").unwrap().unwrap();
        assert_eq!(share.version_bits.as_deref(), Some("00000000"));
        assert_eq!(share.version, 1);
        for solution_index in [2, 3] {
            assert!(ledger.validate((2083236893, solution_index << 8), "tester").unwrap().is_none());
        }
    }

    #[test]
    fn stock_pic_thermal_plan_and_signed_temperature_are_independent_of_factory_bus() {
        let steps = temperature_steps(0x48).unwrap();
        assert!(
            matches!(&steps[0],I2cTransactionStep::WriteByteByByte(v) if v==&[0x55,0xaa,6,0x3b,0x48,0,0,0x89])
        );
        assert!(
            matches!(&steps[5],I2cTransactionStep::WriteByteByByte(v) if v==&[0x55,0xaa,6,0x3c,0x48,2,0,0x8c])
        );
        let mut bytes = vec![0x3b, 1, 7, 0x3c, 1, 0x19, 0x80, 0, 0];
        let sum: u16 = bytes[2..7].iter().map(|v| u16::from(*v)).sum();
        bytes[7..].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(decode_temperature(&bytes).unwrap(), 25.5);
        bytes[5] = 0xf6;
        bytes[6] = 0x80;
        let sum: u16 = bytes[2..7].iter().map(|v| u16::from(*v)).sum();
        bytes[7..].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(decode_temperature(&bytes).unwrap(), -9.5);
        bytes[8] ^= 1;
        assert!(decode_temperature(&bytes).is_err());
        assert!(temperature_steps(0x50).is_err());
    }

    #[test]
    fn native_bm1398_separates_pool_share_from_programmed_ticket() {
        // Independent Bitcoin block-1 header (tests/f04_share_oracle.rs:74):
        // display hash 00000000839a8e68... meets difficulty-1 pool target,
        // but does NOT meet the programmed BM1398 difficulty-256 ticket target.
        let mut prev_block_hash = [0u8; 32];
        prev_block_hash.copy_from_slice(
            &hex::decode("6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000")
                .unwrap(),
        );
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(
            &hex::decode("982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e")
                .unwrap(),
        );
        let mut block1 = genesis_work();
        block1.job_id = "wp22-block1".into();
        block1.version = 1;
        block1.prev_block_hash = prev_block_hash;
        block1.merkle_root = merkle_root;
        block1.ntime = 0x4966_bc61;
        block1.nbits = 0x1d00_ffff;
        block1.share_target = dcentrald_stratum::work::difficulty_to_target(1.0);
        let header_prefix = dcentrald_stratum::v1::job::build_block_header(
            block1.version,
            &block1.prev_block_hash,
            &block1.merkle_root,
            block1.ntime,
            block1.nbits,
            0,
        );
        block1.midstates = vec![dcentrald_stratum::work::compute_midstate_from_prefix(
            &header_prefix[..64].try_into().unwrap(),
        )];

        let mut ledger = ledger();
        ledger.prepare(&block1).unwrap();
        ledger.commit(block1);
        let block1_nonce: u32 = 0x9962_e301;
        let share = ledger
            .validate((block1_nonce, 0), "tester.wp22")
            .unwrap()
            .expect("block-1 header must earn a D1 pool share");
        assert_eq!(share.job_id, "wp22-block1");
        assert_eq!(
            ledger.tickets, 0,
            "block-1 header meets D1 pool target but MUST earn zero D256 tickets"
        );

        // Genesis meets D256: earns 1 ticket once across duplicate slot aliases.
        let genesis = genesis_work();
        let slot = ledger.next;
        ledger.prepare(&genesis).unwrap();
        ledger.commit(genesis);
        let raw_genesis = (2083236893_u32, (u32::from(slot) << 2) << 8);
        assert!(ledger.validate(raw_genesis, "tester.wp22").unwrap().is_some());
        assert_eq!(ledger.tickets, 1);
        for alias_idx in 0u32..4 {
            let alias = (2083236893_u32, ((u32::from(slot) << 2) | alias_idx) << 8);
            assert!(ledger.validate(alias, "tester.wp22").unwrap().is_none());
            assert_eq!(ledger.tickets, 1);
        }

        // Ticket-derived rate accounting: 1 D256 ticket/sec == 1099.511627776 GH/s.
        let rate = bm1398_ticket_hashrate_ghs(1, 1.0);
        assert!(
            (rate - 1099.511627776).abs() < 1e-9,
            "expected 1099.511627776 GH/s for 1 D256 ticket/s, got {rate}"
        );
    }

    #[test]
    fn gpio_read_lazily_exports_missing_plug_detect_pin_and_mode_cooling_cap_separates_home_vs_standard() {
        let dir = std::env::temp_dir().join(format!(
            "dcent-bm1398-gpio-export-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("gpio902")).unwrap();
        std::fs::write(dir.join("gpio902/value"), "1\n").unwrap();
        assert!(gpio_read_at(&dir, 902).unwrap());

        // Missing gpio903 writes to `export` and fails cleanly when no kernel creates gpio903/value.
        assert!(gpio_read_at(&dir, 903).is_err());
        assert_eq!(std::fs::read_to_string(dir.join("export")).unwrap(), "903");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(bm1398_mode_cooling_cap_pwm("home", 80), 30);
        assert_eq!(bm1398_mode_cooling_cap_pwm("quiet", 80), 30);
        assert_eq!(bm1398_mode_cooling_cap_pwm("heating", 80), 30);
        assert_eq!(bm1398_mode_cooling_cap_pwm("unknown_mode", 80), 30);
        assert_eq!(bm1398_mode_cooling_cap_pwm("", 80), 30);
        assert_eq!(bm1398_mode_cooling_cap_pwm("standard", 30), 30);
        assert_eq!(bm1398_mode_cooling_cap_pwm("standard", 70), 70);
        assert_eq!(bm1398_mode_cooling_cap_pwm("hacker", 100), 80);
    }

    #[tokio::test]
    async fn s19apro_bhb28501_native_route_and_replay_enforces_exact_100chip_identity() {
        let p = platform::Bm1398Platform::S19aPro;
        assert_eq!(platform_route(p), "bhb28501-native");
        assert_eq!(platform_stock_name(p), "BHB28501");
        assert_eq!(
            Am2Bm1398BoardKind::from_board_target(p.board_target()).unwrap(),
            Am2Bm1398BoardKind::Bhb28501
        );

        let enumeration = dcentrald_common::serial_chain_proof::PacedEnumerationPolicy::new(
            Duration::from_millis(1),
            Duration::from_millis(1),
            Duration::from_millis(50),
            1,
        )
        .unwrap();
        let (freq, volt_cv) = p.resolve_operating_point(0, 0).unwrap();
        let cfg = Bm1398RuntimeConfig {
            plan: p.desk_plan(enumeration, Bm1398FpgaMidstateMode::Four),
            active_chains: vec![0, 1, 2],
            frequency_mhz: freq,
            voltage_cv: volt_cv,
        };
        let io = OwnerReplayIo {
            model: p.model(),
            observed_names: Mutex::new(vec![
                Some("BHB28501".into()),
                Some("BHB28501".into()),
                Some("BHB28501".into()),
            ]),
            events: Vec::new(),
            fail_work: std::sync::atomic::AtomicBool::new(false),
            misc_control: BTreeMap::new(),
            fail_register_read: std::sync::atomic::AtomicUsize::new(0),
            register_reads: 0,
        };
        let mut runtime = Bm1398Runtime::new("am2-s19apro", cfg.clone(), io).unwrap();
        runtime.start().await.unwrap();
        assert_eq!(runtime.state(), Bm1398RuntimeState::Ready);
        runtime.shutdown().await.unwrap();

        // Cross-SKU refusal: a BHB28611 (72-chip S19a) board must NOT pass S19a Pro identity join.
        let wrong_io = OwnerReplayIo {
            model: p.model(),
            observed_names: Mutex::new(vec![
                Some("BHB28611".into()),
                Some("BHB28501".into()),
                Some("BHB28501".into()),
            ]),
            events: Vec::new(),
            fail_work: std::sync::atomic::AtomicBool::new(false),
            misc_control: BTreeMap::new(),
            fail_register_read: std::sync::atomic::AtomicUsize::new(0),
            register_reads: 0,
        };
        let mut wrong_rt = Bm1398Runtime::new("am2-s19apro", cfg, wrong_io).unwrap();
        assert!(
            wrong_rt.start().await.is_err(),
            "BHB28611 (S19a) EEPROM must be refused by am2-s19apro (BHB28501) native startup"
        );
    }
}
