//! Exact S19 Hydro stock-FPGA PIC observations, before mining/power admission.
//!
//! Source: held production bmminer SHA8f584fa9..., REA functions4b97c,
//! 4c5c0,4da28,511b8,513ac,50ee8,50f44,45408 and water getters1879c/18800.
//! The boot
//! producer uses the exact stock-compatible system_bm configuration.
//!
//! This owner maps the stock management portal once. It exposes only fixed
//! LM75A48/49, fixed complete EEPROM-page reads and the separate fixed ASIC
//! response collector, fixed read-only PSU metadata and PIC AN6 voltage
//! observations. The joined independent GPIO-OFF owner can additionally
//! change one populated chain's reset bit while keeping GPIO907 HIGH. No
//! PIC-version, power, flash or generic write capability exists. PIC-local observations are not physical
//! inlet/outlet assignments. NCT218, ASIC, pump and interlock inputs are separate.

use crate::i2c::I2cRawFabricLease;
use dcentrald_fabric_lease::topology::STOCK_S9_FPGA_IIC;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::sync::atomic::{AtomicBool, Ordering};
use dcentrald_common::hydro_cooling_feedback::CoolingSourceRevoker;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::{Duration, Instant};

const TARGET: &str = "am2-s19-hydro";
const BOARD: &str = "HHB28601";
const PROFILE: &str = "s19-hydro-stock";
const BITSTREAM: &str = "927a635c212dfa5b37e0103435eb325cf6a3fc45f1da30b58fb600e6c0c3f89e";
const MAP_BYTES: usize = 0x2000;
const POLLS: usize = 601;
const SENSORS: [u8; 2] = [0x48, 0x49];

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BootReceipt {
    schema: u8,
    boot_id: String,
    board_target: String,
    census_row: String,
    expected_board_name: String,
    fabric_profile: String,
    bitstream_sha256: String,
    load_completed: bool,
    prog_done: u8,
    observed_fclk0_hz: u64,
}

fn validate_boot(receipt: &BootReceipt, boot: &str, target: &str) -> Result<(), String> {
    if receipt.schema != 1
        || receipt.boot_id != boot.trim()
        || boot.trim().len() != 36
        || !boot
            .trim()
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-')
        || target.trim() != TARGET
        || receipt.board_target != TARGET
        || receipt.census_row != TARGET
        || receipt.expected_board_name != BOARD
        || receipt.fabric_profile != PROFILE
        || receipt.bitstream_sha256 != BITSTREAM
        || !receipt.load_completed
        || receipt.prog_done != 1
        || receipt.observed_fclk0_hz == 0
    {
        return Err(
            "S19 Hydro management needs this boot's exact stock-fabric load observation".into(),
        );
    }
    Ok(())
}

fn private_text(path: &str) -> Result<String, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    let info = file.metadata().map_err(|e| e.to_string())?;
    if !info.is_file() || info.uid() != 0 || info.mode() & 0o022 != 0 || info.len() > 4096 {
        return Err(format!("{path}: unsafe or oversized identity"));
    }
    let mut text = String::new();
    file.by_ref()
        .take(4097)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if text.len() > 4096 {
        return Err("S19 Hydro identity grew during read".into());
    }
    Ok(text)
}

trait Registers: Send + Sync {
    fn read(&self, offset: u32) -> Result<u32, String>;
    fn write(&self, offset: u32, word: u32) -> Result<(), String>;
}

struct NativeRegisters {
    pointer: usize,
    _file: File,
    lease: I2cRawFabricLease,
}
// SAFETY: Arc retains mapping/lease lifetime; all compound management I/O
// uses its retained lane, accesses are aligned/bounded/volatile, no raw pointer escapes.
unsafe impl Send for NativeRegisters {}
// SAFETY: IIC and response lanes serialize their respective disjoint portals.
unsafe impl Sync for NativeRegisters {}

impl NativeRegisters {
    fn open() -> Result<Self, String> {
        // Share the existing flat-stock portal exclusion used by S15/T15,
        // while keeping its S9/S15 encoding and model issuers separate.
        let lease =
            I2cRawFabricLease::reserve_bitbang(STOCK_S9_FPGA_IIC).map_err(|e| e.to_string())?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_SYNC | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/dev/axi_fpga_dev")
            .map_err(|e| e.to_string())?;
        if !file
            .metadata()
            .map_err(|e| e.to_string())?
            .file_type()
            .is_char_device()
        {
            return Err("S19 Hydro stock portal is not a character device".into());
        }
        // SAFETY: stock kernel mmap ABI, file offset0 and page-rounded
        // register window. File and lease are retained until the final Arc.
        let pointer = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                MAP_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if pointer == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(Self {
            pointer: pointer as usize,
            _file: file,
            lease,
        })
    }
}
impl Drop for NativeRegisters {
    fn drop(&mut self) {
        // SAFETY: this unique mapping is unmapped only after its last Arc.
        unsafe {
            libc::munmap(self.pointer as *mut libc::c_void, MAP_BYTES);
        }
    }
}
impl Registers for NativeRegisters {
    fn read(&self, offset: u32) -> Result<u32, String> {
        self.lease
            .validate_current_process()
            .map_err(|e| e.to_string())?;
        if !matches!(offset, 0 | 8 | 0x10 | 0x14 | 0x18 | 0x30 | 0x34) {
            return Err("S19 Hydro read outside fixed management registers".into());
        }
        // SAFETY: aligned fixed register inside the retained mapped window.
        Ok(unsafe { std::ptr::read_volatile((self.pointer + offset as usize) as *const u32) })
    }
    fn write(&self, offset: u32, word: u32) -> Result<(), String> {
        self.lease
            .validate_current_process()
            .map_err(|e| e.to_string())?;
        if !matches!(offset, 0x30 | 0x34) {
            return Err("S19 Hydro write outside fixed management portal".into());
        }
        // SAFETY: aligned fixed register inside the retained mapping. Private
        // fixed queries use0x30; joined GPIO-OFF reset RMW uses only0x34.
        unsafe {
            std::ptr::write_volatile((self.pointer + offset as usize) as *mut u32, word);
        }
        std::sync::atomic::fence(Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterTable {
    FlatV9,
    GroupedT9,
}
impl RegisterTable {
    fn from_plug(word: u32) -> Self {
        if word & 0x8000_0000 == 0 {
            Self::FlatV9
        } else {
            Self::GroupedT9
        }
    }
    pub fn iic_offset(self) -> u32 {
        match self {
            Self::FlatV9 => 0x30,
            Self::GroupedT9 => 0x34,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerObservation {
    version: u32,
    plug_word: u32,
    table: RegisterTable,
    chains: Vec<u8>,
}
impl ControllerObservation {
    pub fn version(&self) -> u32 {
        self.version
    }
    pub fn plug_word(&self) -> u32 {
        self.plug_word
    }
    pub fn table(&self) -> RegisterTable {
        self.table
    }
    pub fn chains(&self) -> &[u8] {
        &self.chains
    }
}

fn controller(registers: &dyn Registers) -> Result<ControllerObservation, String> {
    let version = registers.read(0)?;
    let plug_word = registers.read(8)?;
    if version == 0
        || version == u32::MAX
        || registers.read(0)? != version
        || registers.read(8)? != plug_word
    {
        return Err("S19 Hydro stock ABI/plug observations are absent or changed".into());
    }
    let table = RegisterTable::from_plug(plug_word);
    if table != RegisterTable::FlatV9 {
        // Held legacy T9 grouping remaps subchains; it is not a four-bit
        // flat cohort. Report its real table without inventing a route join.
        return Err(
            "S19 Hydro flat population cannot be issued from legacy grouped-T9 plug data".into(),
        );
    }
    if plug_word & 0xffff != plug_word & 0x0f {
        return Err("S19 Hydro plug census contains a chain outside stock capacity0..3".into());
    }
    let chains: Vec<_> = (0..4)
        .filter(|chain| plug_word & (1 << chain) != 0)
        .collect();
    if chains.is_empty() {
        return Err("S19 Hydro has no observed populated chain".into());
    }
    Ok(ControllerObservation {
        version,
        plug_word,
        table,
        chains,
    })
}

fn portal_word(chain: u8, data: Option<u8>) -> u32 {
    let descriptor = 0x40 | (u32::from(chain) << 1);
    ((descriptor >> 4) << 20)
        | ((descriptor & 0x0e) << 15)
        | data.map(u32::from).unwrap_or(0x0208_0000)
}

trait Delay: Send + Sync {
    fn pause(&self, duration: Duration, deadline: Instant) -> Result<(), String>;
}
struct RealDelay;
impl Delay for RealDelay {
    fn pause(&self, duration: Duration, deadline: Instant) -> Result<(), String> {
        let until = Instant::now()
            .checked_add(duration)
            .ok_or("Hydro delay overflow")?;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err("S19 Hydro management deadline elapsed".into());
            }
            if now >= until {
                return Ok(());
            }
            std::thread::sleep((until - now).min(Duration::from_millis(1)));
        }
    }
}

/// A timestamp belongs to this worker's actual new read, never consumer poll time.
#[derive(Clone, Debug)]
pub struct PicSample {
    chain: u8,
    sensor: u8,
    raw_temperature: [u8; 2],
    acquired_at: Instant,
}
impl PicSample {
    pub fn chain(&self) -> u8 {
        self.chain
    }
    pub fn sensor(&self) -> u8 {
        self.sensor
    }
    pub fn raw_temperature(&self) -> [u8; 2] {
        self.raw_temperature
    }
    pub fn acquired_at(&self) -> Instant {
        self.acquired_at
    }
    /// Exact LM75A integer high byte; no NCT218/TMP451 codec is inferred.
    pub fn integer_celsius(&self) -> i16 {
        i16::from(self.raw_temperature[0] as i8)
    }
}
#[derive(Clone, Debug)]
pub struct PicAttempt {
    chain: u8,
    sensor: u8,
    started_at: Option<Instant>,
    selector_reply: Vec<u8>,
    reply: Vec<u8>,
    sample: Option<PicSample>,
    error: Option<String>,
}
impl PicAttempt {
    pub fn chain(&self) -> u8 {
        self.chain
    }
    pub fn sensor(&self) -> u8 {
        self.sensor
    }
    pub fn started_at(&self) -> Option<Instant> {
        self.started_at
    }
    pub fn selector_reply(&self) -> &[u8] {
        &self.selector_reply
    }
    pub fn reply(&self) -> &[u8] {
        &self.reply
    }
    pub fn sample(&self) -> Option<&PicSample> {
        self.sample.as_ref()
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}
#[derive(Clone, Debug)]
pub struct PicPass {
    issuer: Arc<()>,
    attempts: Vec<PicAttempt>,
}
impl PicPass {
    pub fn attempts(&self) -> &[PicAttempt] {
        &self.attempts
    }
    pub fn same_owner(&self, owner: &StockHydroPicOwner) -> bool {
        Arc::ptr_eq(&self.issuer, &owner.identity)
    }
    /// Stock getters max/min-reduce all PIC sensors on all selected chains.
    /// The conservative age is the oldest actual contributing acquisition.
    pub fn extrema(
        &self,
        owner: &StockHydroPicOwner,
        now: Instant,
        max_age: Duration,
    ) -> Result<PicExtrema, String> {
        if owner.terminal()
            || !self.same_owner(owner)
            || self.attempts.len() != owner.observation.chains.len() * 2
        {
            return Err("S19 Hydro PIC pass belongs to another owner/population".into());
        }
        let mut samples = Vec::new();
        for &chain in &owner.observation.chains {
            for sensor in SENSORS {
                let mut matching = self
                    .attempts
                    .iter()
                    .filter(|a| a.chain == chain && a.sensor == sensor);
                let sample = matching
                    .next()
                    .and_then(|a| a.sample.as_ref())
                    .ok_or("S19 Hydro PIC pass is incomplete")?;
                if matching.next().is_some()
                    || sample.chain != chain
                    || sample.sensor != sensor
                    || sample.acquired_at > now
                    || now.duration_since(sample.acquired_at) > max_age
                {
                    return Err("S19 Hydro PIC acquisition is duplicate, future or expired".into());
                }
                samples.push(sample);
            }
        }
        Ok(PicExtrema {
            minimum_c: samples
                .iter()
                .map(|s| s.integer_celsius())
                .min()
                .ok_or("empty Hydro PIC pass")?,
            maximum_c: samples
                .iter()
                .map(|s| s.integer_celsius())
                .max()
                .ok_or("empty Hydro PIC pass")?,
            acquired_at: samples
                .iter()
                .map(|s| s.acquired_at)
                .min()
                .ok_or("empty Hydro PIC pass")?,
        })
    }
}
#[derive(Clone, Copy, Debug)]
pub struct PicExtrema {
    pub minimum_c: i16,
    pub maximum_c: i16,
    pub acquired_at: Instant,
}

// Bounded unit-observation gate only; no callback or hook exists in firmware.
#[cfg(test)]
struct TerminalTransitionTest {
    reached: std::sync::mpsc::SyncSender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

/// One owned stock management mapping. This grants no ASIC, power or cooling permit.
pub struct StockHydroPicOwner {
    registers: Arc<dyn Registers>,
    delay: Arc<dyn Delay>,
    observation: ControllerObservation,
    identity: Arc<()>,
    lane: Mutex<()>,
    response_lane: Mutex<()>,
    reset_lane: Mutex<()>,
    response_claimed: AtomicBool,
    terminal: AtomicBool,
    // Only weak, fixed atomic deny handles; never callbacks or device work.
    source_revokers: Mutex<Vec<CoolingSourceRevoker>>,
    #[cfg(test)]
    terminal_transition_test: Mutex<Option<TerminalTransitionTest>>,
    quarantined: AtomicBool,
    // Set only after actual protected current-boot receipt/target validation.
    // Private recording backends never mint a production boot binding.
    boot: Option<stop::BootBinding>,
}

struct Cancellation {
    owner: Arc<StockHydroPicOwner>,
    complete: bool,
}
impl Drop for Cancellation {
    fn drop(&mut self) {
        if !self.complete {
            self.owner.latch_terminal();
        }
    }
}
struct Query {
    owner: Arc<StockHydroPicOwner>,
    complete: bool,
}
impl Drop for Query {
    fn drop(&mut self) {
        if !self.complete {
            self.owner.quarantine();
        }
    }
}

impl StockHydroPicOwner {
    /// Consume the actual boot-produced stock profile, then observe the same
    /// retained mapping's ABI/plug cohort before any fixed PIC query exists.
    pub async fn open(deadline: Instant) -> Result<Arc<Self>, String> {
        tokio::task::spawn_blocking(move || {
            if Instant::now() >= deadline {
                return Err("S19 Hydro open deadline elapsed".into());
            }
            let receipt: BootReceipt =
                serde_json::from_str(&private_text("/run/dcentos/hydro-s19-stock-fabric.json")?)
                    .map_err(|e| e.to_string())?;
            let boot = stop::BootBinding::system()?;
            validate_boot(&receipt, boot.boot_id(), boot.target())?;
            let registers = Arc::new(NativeRegisters::open()?);
            let mut owner = Self::observe(registers, Arc::new(RealDelay))?;
            Arc::get_mut(&mut owner)
                .ok_or("new stock Hydro owner unexpectedly shared")?
                .boot = Some(boot);
            Ok(owner)
        })
        .await
        .map_err(|e| format!("S19 Hydro mapping worker: {e}"))?
    }

    fn observe(registers: Arc<dyn Registers>, delay: Arc<dyn Delay>) -> Result<Arc<Self>, String> {
        let observation = controller(registers.as_ref())?;
        Ok(Arc::new(Self {
            registers,
            delay,
            observation,
            identity: Arc::new(()),
            lane: Mutex::new(()),
            response_lane: Mutex::new(()),
            reset_lane: Mutex::new(()),
            response_claimed: AtomicBool::new(false),
            terminal: AtomicBool::new(false),
            source_revokers: Mutex::new(Vec::new()),
            #[cfg(test)]
            terminal_transition_test: Mutex::new(None),
            quarantined: AtomicBool::new(false),
            boot: None,
        }))
    }
    pub fn observation(&self) -> &ControllerObservation {
        &self.observation
    }
    /// Attach the same deny-only evaluator handle to this actual mapping's
    /// lifetime as well as its publication feed. The short registry lock is
    /// independent of IIC, RX, reset, GPIO and mailbox locks. Callers release
    /// it before acquiring any publication lock.
    fn bind_source_revoker(&self, revoker: CoolingSourceRevoker) -> Result<(), String> {
        let mut bound = self.source_revokers.lock()
            .map_err(|_| "S19 Hydro source lifecycle registry poisoned")?;
        if !revoker.revoke() {
            return Err("S19 Hydro cooling evaluator already dropped".into());
        }
        if self.terminal() {
            return Err("S19 Hydro management owner is terminal".into());
        }
        bound.retain(CoolingSourceRevoker::is_live);
        if !bound.iter().any(|old| old.same_source(&revoker)) {
            bound.push(revoker);
        }
        Ok(())
    }
    pub fn latch_terminal(&self) {
        let mut bound = self.source_revokers.lock().unwrap_or_else(|p| p.into_inner());
        // Registration and terminal publication share this one lock. Thus a
        // registration either precedes this invalidation or observes terminal;
        // none can be missed between observing active and storing its handle.
        // Publish terminal FIRST: an evaluator which captures a newer source
        // revision during revocation must not copy a cached pass while active.
        // Pre-terminal copies are then invalidated before this call returns.
        self.terminal.store(true, Ordering::SeqCst);
        bound.retain(CoolingSourceRevoker::revoke);
        #[cfg(test)]
        if let Some(phase) = self.terminal_transition_test.lock()
            .unwrap_or_else(|p| p.into_inner()).take()
        {
            // Fixed channels, bounded wait, unit builds only. The production
            // registry never invokes a callback or waits on another device.
            let _ = phase.reached.try_send(());
            let _ = phase.release.recv_timeout(Duration::from_secs(2));
        }
    }
    pub fn terminal(&self) -> bool {
        self.terminal.load(Ordering::SeqCst)
    }

    fn quarantine(self: &Arc<Self>) {
        self.latch_terminal();
        if !self.quarantined.swap(true, Ordering::SeqCst) {
            // An unresolved partial query keeps the real mapping and its
            // cross-process lease. Caller drop is not successful bus cleanup.
            static RETAINED: OnceLock<Mutex<Vec<Arc<StockHydroPicOwner>>>> = OnceLock::new();
            RETAINED
                .get_or_init(|| Mutex::new(Vec::new()))
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(self.clone());
        }
    }
    fn lock(&self, deadline: Instant) -> Result<MutexGuard<'_, ()>, String> {
        loop {
            if Instant::now() >= deadline {
                return Err("S19 Hydro management lane deadline elapsed".into());
            }
            match self.lane.try_lock() {
                Ok(lane) => return Ok(lane),
                Err(TryLockError::Poisoned(_)) => {
                    return Err("S19 Hydro management lane poisoned".into())
                }
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }
    fn active(&self, deadline: Instant) -> Result<(), String> {
        if self.terminal() || Instant::now() >= deadline {
            Err("S19 Hydro source is terminal or expired".into())
        } else {
            Ok(())
        }
    }
    fn pause(&self, milliseconds: u64, deadline: Instant) -> Result<(), String> {
        self.delay
            .pause(Duration::from_millis(milliseconds), deadline)
    }
    fn byte(
        &self,
        chain: u8,
        data: Option<u8>,
        deadline: Instant,
        attempted: &mut bool,
    ) -> Result<u8, String> {
        self.command_tracked(portal_word(chain, data), deadline, attempted)
    }
    fn command(&self, word: u32, deadline: Instant) -> Result<u8, String> {
        let mut attempted_write = false;
        self.command_tracked(word, deadline, &mut attempted_write)
    }
    // This records an ATTEMPT before invoking the backend. An Err returned by
    // write cannot prove the hardware saw nothing; readiness reads can.
    fn command_tracked(
        &self,
        word: u32,
        deadline: Instant,
        attempted_write: &mut bool,
    ) -> Result<u8, String> {
        let offset = self.observation.table.iic_offset();
        for _ in 0..POLLS {
            if Instant::now() >= deadline {
                return Err("S19 Hydro IIC ready deadline elapsed".into());
            }
            if self.registers.read(offset)? & 0x8000_0000 != 0 {
                // The ready read itself can return after its deadline. Never
                // issue a first or subsequent wire command after that bound.
                if Instant::now() >= deadline {
                    return Err("S19 Hydro IIC ready read exceeded write deadline".into());
                }
                *attempted_write = true;
                self.registers.write(offset, word)?;
                for _ in 0..POLLS {
                    if Instant::now() >= deadline {
                        return Err("S19 Hydro IIC completion deadline elapsed".into());
                    }
                    let word = self.registers.read(offset)?;
                    if word >> 30 == 2 {
                        return Ok(word as u8);
                    }
                    self.pause(5, deadline)?;
                }
                return Err("S19 Hydro IIC completion did not reach exact10 status".into());
            }
            self.pause(5, deadline)?;
        }
        Err("S19 Hydro IIC never became ready".into())
    }
    fn write_frame(
        &self,
        chain: u8,
        bytes: &[u8],
        deadline: Instant,
        attempted: &mut bool,
    ) -> Result<(), String> {
        for &byte in bytes {
            self.byte(chain, Some(byte), deadline, attempted)?;
        }
        self.pause(10, deadline)
    }
    fn read_frame(
        &self,
        chain: u8,
        bytes: &mut Vec<u8>,
        length: usize,
        deadline: Instant,
        attempted: &mut bool,
    ) -> Result<(), String> {
        for _ in 0..length {
            bytes.push(self.byte(chain, None, deadline, attempted)?);
        }
        self.pause(10, deadline)
    }

    fn query(self: &Arc<Self>, attempt: &mut PicAttempt, deadline: Instant) -> Result<(), String> {
        self.active(deadline)?;
        // Once admitted, finish this fixed read-only pair within its original
        // deadline even if the awaiting task is cancelled. No subsequent pair
        // may start after the terminal latch. A partial pair retains quarantine.
        attempt.started_at = Some(Instant::now());
        let mut query = Query {
            owner: self.clone(),
            complete: false,
        };
        let mut attempted_write = false;
        let result: Result<(), String> = (|| {
            let sum = 6_u16 + 0x3b + u16::from(attempt.sensor);
            self.write_frame(
                attempt.chain,
                &[
                    0x55,
                    0xaa,
                    6,
                    0x3b,
                    attempt.sensor,
                    0,
                    (sum >> 8) as u8,
                    sum as u8,
                ],
                deadline,
                &mut attempted_write,
            )?;
            self.pause(10, deadline)?;
            self.read_frame(
                attempt.chain,
                &mut attempt.selector_reply,
                2,
                deadline,
                &mut attempted_write,
            )?;
            if attempt.selector_reply != [0x3b, 1] {
                return Err("S19 Hydro PIC selector ACK is invalid".into());
            }
            self.pause(10, deadline)?;
            let sum = 6_u16 + 0x3c + u16::from(attempt.sensor) + 2;
            self.write_frame(
                attempt.chain,
                &[
                    0x55,
                    0xaa,
                    6,
                    0x3c,
                    attempt.sensor,
                    2,
                    (sum >> 8) as u8,
                    sum as u8,
                ],
                deadline,
                &mut attempted_write,
            )?;
            self.pause(10, deadline)?;
            let acquired_at = Instant::now();
            self.read_frame(
                attempt.chain,
                &mut attempt.reply,
                7,
                deadline,
                &mut attempted_write,
            )?;
            let reply = &attempt.reply;
            let sum: u16 = reply[..5].iter().map(|&b| u16::from(b)).sum();
            if reply[..3] != [7, 0x3c, 1] || reply[5..] != sum.to_be_bytes() {
                return Err("S19 Hydro PIC temperature header/checksum is invalid".into());
            }
            // Exact length without a valid ACK/header/checksum might be stale
            // residue with an unknown tail. Only the complete validated pair
            // establishes this query's known parser boundary.
            attempt.sample = Some(PicSample {
                chain: attempt.chain,
                sensor: attempt.sensor,
                raw_temperature: [reply[3], reply[4]],
                acquired_at,
            });
            Ok(())
        })();
        // Definite pre-wire failure has no remote parser tail. Any backend
        // write call remains uncertain until the whole pair validates.
        query.complete = result.is_ok() || !attempted_write;
        result
    }

    /// All observed chains and both exact PIC-local LM75 slots. Missing/failed
    /// channels remain absent; returned raw prefixes never become measurements.
    pub async fn acquire(self: &Arc<Self>, deadline: Instant) -> Result<PicPass, String> {
        let mut cancellation = Cancellation {
            owner: self.clone(),
            complete: false,
        };
        let owner = self.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _lane = owner.lock(deadline)?;
            owner.active(deadline)?;
            let observed = controller(owner.registers.as_ref()).map_err(|error| {
                owner.latch_terminal();
                error
            })?;
            if observed != owner.observation {
                owner.latch_terminal();
                return Err("S19 Hydro stock ABI/plug cohort changed after construction".into());
            }
            let mut pass = PicPass {
                issuer: owner.identity.clone(),
                attempts: owner
                    .observation
                    .chains
                    .iter()
                    .flat_map(|&chain| {
                        SENSORS.map(|sensor| PicAttempt {
                            chain,
                            sensor,
                            started_at: None,
                            selector_reply: Vec::new(),
                            reply: Vec::new(),
                            sample: None,
                            error: None,
                        })
                    })
                    .collect(),
            };
            for attempt in &mut pass.attempts {
                if let Err(error) = owner.query(attempt, deadline) {
                    attempt.error = Some(error);
                    owner.latch_terminal();
                    break;
                }
            }
            Ok(pass)
        })
        .await
        .map_err(|e| format!("S19 Hydro acquisition worker: {e}"))?;
        cancellation.complete = true;
        result
    }

    /// Latch first, then join the management lane. This proves software drain
    /// only; an unresolved query retains quarantine and never releases its lease.
    pub async fn drain(self: &Arc<Self>, deadline: Instant) -> Result<(), String> {
        self.latch_terminal();
        let owner = self.clone();
        tokio::task::spawn_blocking(move || {
            let _lane = owner.lock(deadline)?;
            let _response_lane = owner.lock_responses(deadline)?;
            let _reset_lane = stop::lock_reset(&owner, deadline)?;
            if owner.quarantined.load(Ordering::SeqCst) {
                Err("S19 Hydro unresolved query retains its management lease".into())
            } else {
                Ok(())
            }
        })
        .await
        .map_err(|e| format!("S19 Hydro drain worker: {e}"))?
    }
}

#[path = "stock_s19_hydro_observations.rs"]
mod observations;
pub use observations::{
    EepromAttempt, EepromPass, FactoryPageObservation, FactoryPass, PicFeed, PicObservation,
};

#[path = "stock_s19_hydro_asic_commands.rs"]
mod asic_commands;
pub use asic_commands::{
    PreparedStockSensorCommand, SensorChannel, StockSensorCommand, StockSensorCommandKind,
    StockSensorModel,
};

#[path = "stock_s19_hydro_stop.rs"]
mod stop;
pub use stop::{
    JoinedStockHydroStopOwner, StockHydroGpioOffReceipt, StockHydroResetObservation,
    StockHydroStopOwner,
};

#[path = "stock_s19_hydro_psu.rs"]
mod psu;
pub use psu::{decode_stock_psu_version, StockPsuChecksumDialect};

#[path = "stock_s19_hydro_psu_worker.rs"]
mod psu_worker;
pub use psu_worker::{StockPsuVersionAttempt, StockPsuVersionObservation, StockPsuVersionPass};

#[path = "stock_s19_hydro_psu_calibration.rs"]
mod psu_calibration;
pub use psu_calibration::{
    decode_stock_psu_calibration, stock_psu_legacy_nominal_volts, StockPsuCalibrationAttempt,
    StockPsuCalibrationCrcError, StockPsuCalibrationFrame, StockPsuCalibrationObservation,
    StockPsuCalibrationPass, StockPsuCalibrationPayload, StockPsuCalibrationPoint,
    StockPsuLegacyCalibrationPoint,
};

#[path = "stock_s19_hydro_pic_an6.rs"]
mod pic_an6;
pub use pic_an6::{
    StockPicAn6Attempt, StockPicAn6Minimum, StockPicAn6Observation, StockPicAn6Pass,
};

#[path = "stock_s19_hydro_responses.rs"]
mod responses;
pub use responses::{
    decode_stock_response, StockAutomaticTemperatureFields, StockRegisterResponse,
    StockResponseBatch, StockResponsePayload, StockResponseReceiver, StockResponseRecord,
};

#[cfg(test)]
#[path = "stock_s19_hydro_management_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "stock_s19_hydro_query_lifecycle_tests.rs"]
mod query_lifecycle_tests;

#[path = "stock_s19_hydro_prepower.rs"]
mod prepower;
pub use prepower::{
    StockHydroPrepowerEnd, StockHydroPrepowerEvent, StockHydroPrepowerObservation,
    StockHydroPrepowerReport, StockHydroPrepowerSampler,
};
