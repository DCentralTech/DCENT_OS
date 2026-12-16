//! Held AM3 production GPIO PSU profiles for S19k and S21 families.
//!
//! Evidence: campaign evidence/r13/production-psu.md and retained AArch64
//! bytes, SHA256 64e120df8c8011aa5199c87ebbd30276766ec3c746d597ab67a6119cf1c3cbe1.
//! Provider 0x8640ac: SDA477/SCL476, timing argument333; version 0x8c24c8: address0x10.
//! All access stays behind one mutex and physical-fabric lease. Async callers
//! use spawn_blocking; cancellation cannot drop a transaction's retained owner.
//!
//! VNish cgminer 1.2.7 cross-check (2026-11-05, lane S21-PSU-DIALECT follow-up
//! D-3): the s21-air build `cgminer` SHA256
//! 38a5e354ee9cc6d323c82796c8721d0b3ccddd5416caefbe5c7b2108111a5730 decodes the
//! same `55 AA LEN CMD payload ck` PSU framing at I2C 0x10 (register mode via
//! literal reg0x11, direct mode fallback, sender retry x3). Its DAC-law switch
//! (dispatch `version-0x22` at 0xecff0, jump table 0xed040, versions 0x22..0xc2)
//! sends 0xc1 AND 0xc2 to one firmware-split arm at 0xed450 (fw word <=3:
//! 1275-85*V; >3: 1083.75-70.833333*V — the exact ModernApw171215 laws), and
//! version 106 (0x6a) to its own arm at 0xed4d8 (N = 1133.0 - 70.83*V, shared
//! with key 97). The identify-time known-version predicate at 0xef9ac (table
//! 0xefa00) admits {34,65,66,67,97,98,100,101,102,105,106,113..120,193,194}
//! and refuses everything else with -1.

use crate::i2c::I2cRawFabricLease;
use crate::{HalError, Result};
use dcentrald_fabric_lease::topology::AM3_PSU_GPIO;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, TryLockError};
use std::time::{Duration, Instant};

pub use super::s21_variant_profiles as variant_profiles;

const ADDRESS: u8 = 0x10;
const MAX_REPLY: usize = 32;
const RESPONSE_WAIT: Duration = Duration::from_millis(350);
/// DCENT scheduling policy, below the held profile's enabled 20-second
/// duration. We do not claim that profile field proves an exact timeout.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);

fn protocol_error(detail: impl Into<String>) -> HalError {
    HalError::I2c {
        bus: 1,
        addr: ADDRESS,
        detail: format!("AM3 GPIO PSU: {}", detail.into()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    RegisterByteSum,
    DirectWordSum,
}

impl Mode {
    fn checksum(self, bytes: &[u8]) -> Result<u16> {
        match self {
            Self::RegisterByteSum => Ok(bytes
                .iter()
                .fold(0u16, |sum, byte| sum.wrapping_add(*byte as u16))),
            Self::DirectWordSum if bytes.len() % 2 == 0 => {
                Ok(bytes.chunks_exact(2).fold(0u16, |sum, word| {
                    sum.wrapping_add(u16::from_le_bytes([word[0], word[1]]))
                }))
            }
            Self::DirectWordSum => Err(protocol_error("word-checksum frame has odd length")),
        }
    }

    fn frame(self, command: u8, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() > MAX_REPLY - 4 {
            return Err(protocol_error("oversized frame"));
        }
        let mut frame = vec![0x55, 0xaa, (payload.len() + 4) as u8, command];
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&self.checksum(&frame[2..])?.to_le_bytes());
        Ok(frame)
    }

    fn parse(self, command: u8, frame: &[u8]) -> Result<Vec<u8>> {
        if frame.len() < 6
            || frame[..2] != [0x55, 0xaa]
            || frame[2] as usize + 2 != frame.len()
            || frame[3] != command
        {
            return Err(protocol_error(
                "response preamble, length or command mismatch",
            ));
        }
        let end = frame.len() - 2;
        let observed = u16::from_le_bytes([frame[end], frame[end + 1]]);
        if self.checksum(&frame[2..end])? != observed {
            return Err(protocol_error("response checksum mismatch"));
        }
        Ok(frame[4..end].to_vec())
    }
}

trait PsuWire: Send {
    fn write(&mut self, bytes: &[u8]) -> Result<()>;
    fn read_byte(&mut self) -> Result<u8>;
    fn wait(&mut self, duration: Duration) -> Result<()>;
}

/// Hardware-version scope selected by the admitted native carrier. A model
/// name never substitutes for the subsequent version query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductionProfile {
    /// Independent .78 production constructor0x829ed4, versions75..77.
    S19kApw121215,
    /// Modern production constructor0x84e964, versions75..77.
    S21Apw121215,
    /// Exact classic BHB42601/21/41 uses the same AM3 registry key3 PSU
    /// provider8640ac and measured selector86d430. Admit only the retained
    /// APW12 production constructor84e964 (versions75..77).
    ClassicApw121215,
    /// Modern production constructor0x84eaf8, versionc1 only. This protocol
    /// profile is not itself an admission for an unjoined BM1370 carrier.
    /// Version 0xc2 (194) joins 0xc1 on 2026-11-05: VNish cgminer 1.2.7
    /// (sha 38a5e354...) sends BOTH keys to the same firmware-split arm
    /// (switch arm 0xed450) and its identify predicate (0xef9ac table
    /// 0xefa00) admits both — a miner-runtime protocol trace, satisfying
    /// the R14 boundary that a factory-jig key list alone is not admission.
    ModernApw171215,
    /// Pro/XP production factory discovers the PSU independently of the
    /// hashboard model. Only the two traced modern rail families are selected.
    ModernProXpAuto,
    /// Traced immersion PSU arm for S21 Imm (`amlogic-s21imm` / `am3-s21-imm`)
    /// and S21 XP Imm (`amlogic-s21xpimm` / `am3-s21xp-imm`) ONLY.
    /// VNish cgminer 1.2.7 (sha 38a5e354...) DAC switch arm 0xed4d8:
    /// version 106 (0x6a) encodes N = 1133.0 - 70.83*V (arm shared with key
    /// 97), converted by one vcvt.s32.f64. The law's zero crossing (1133/70.83
    /// = 15.996 V) and full-scale point (12.398 V) match the VNish DB's
    /// 12.4-16.0 V immersion rails (S21 Imm / S21 XP Imm, sole key [106];
    /// jig: APW121417a/b class, v2-proto set {98,100,101,102,106}).
    /// Air carriers keep refusing 106; use [`Self::for_immersion_target`] to
    /// bind strictly to exact immersion targets.
    ImmersionApw121417,
    /// Stock-declared T21 APW11A voltage owner (`T21_APW11A_VERSION_KEYS` at
    /// I2C `0x10`) delegating DAC encoding to `psu_apw11_hydro::T21Apw11aVoltageOwner`.
    T21Apw11a,
}

impl ProductionProfile {
    /// Bind [`Self::ImmersionApw121417`] strictly for exact Amlogic immersion
    /// targets (`amlogic-s21imm`, `amlogic-s21xpimm`, `am3-s21-imm`, `am3-s21xp-imm`).
    /// Every air-cooled or hydro target returns `None` (fail closed).
    pub const fn for_immersion_target(board_target: &str) -> Option<Self> {
        match board_target.as_bytes() {
            b"amlogic-s21imm" | b"amlogic-s21xpimm" | b"am3-s21-imm" | b"am3-s21xp-imm" => {
                Some(Self::ImmersionApw121417)
            }
            _ => None,
        }
    }

    pub fn select(self, version: u16) -> Option<Self> {
        match self {
            // Traced 12-15V APW121215 air-PSU version keys (S21-PSU-TRACE-IMPLEMENTATION.md
            // §1.1): cgminer switch arm 0xed360 shares {0x71, 0x72, 0x75, 0x77} and
            // arm 0xed444 shares {0x74, 0x76}. High-voltage 17.3V APW12 keys (0x73,
            // 0x78), APW11 hydro keys (0x64..=0x66), and immersion key 0x6a stay
            // strictly refused on air carriers.
            Self::S19kApw121215 | Self::S21Apw121215 | Self::ClassicApw121215
                if matches!(version, 0x71 | 0x72 | 0x74 | 0x75..=0x77) =>
            {
                Some(self)
            }
            Self::ModernApw171215 if matches!(version, 0xc1 | 0xc2) => Some(self),
            Self::ModernProXpAuto => match version {
                0x71 | 0x72 | 0x74 | 0x75..=0x77 => Some(Self::S21Apw121215),
                0xc1 | 0xc2 => Some(Self::ModernApw171215),
                _ => None,
            },
            Self::ImmersionApw121417 if version == 0x6a => Some(self),
            Self::T21Apw11a
                if version <= u16::from(u8::MAX)
                    && dcentrald_common::voltage_rail::T21_APW11A_VERSION_KEYS
                        .contains(&(version as u8)) =>
            {
                Some(self)
            }
            _ => None,
        }
    }

    pub fn voltage_code(self, voltage: f64, firmware: Option<u16>) -> Result<u8> {
        let (minimum, maximum, intercept, slope) = match self {
            // VNish cgminer 1.2.7 arm 0xed4d8 encodes this class as
            // vmla (1133.0, -70.83) — the N = intercept + slope*V form, not
            // the inverse (V-intercept)/slope parametrization of the Braiins
            // arms below — so it converts and clamps here and diverges.
            // Conversion is one vcvt.s32.f64 (FPSCR default round-to-nearest;
            // a statically unpinned RZ mode would instead truncate) followed
            // by the shared clamp (negative -> 0, >=0xff -> 0xff). Inside the
            // 12.4..16.0 V envelope the code range is exactly 0..=255.
            Self::ImmersionApw121417 => {
                if !voltage.is_finite() || !(12.4..=16.0).contains(&voltage) {
                    return Err(protocol_error(
                        "voltage outside ImmersionApw121417 12.4..16V envelope",
                    ));
                }
                return Ok(((1133.0 - 70.83 * voltage).round_ties_even().clamp(0.0, 255.0)) as u8);
            }
            Self::S19kApw121215 | Self::S21Apw121215 | Self::ClassicApw121215 => {
                (11.96, 15.2, 15.2, -0.0127058)
            }
            Self::ModernApw171215 => {
                // Stock S19j XP0df09c..: hardwarec1/c2 share table arms5fae4
                // and6009c. Command01 firmware low byte<=3 selects1275-85*V;
                // >3 selects1083.75-70.833333*V. Modern bosminer84eaf8
                // independently confirms the latter15.3/-0.014117647 law.
                let firmware = firmware.ok_or_else(|| {
                    protocol_error("APW17 voltage requires measured firmware word")
                })?;
                if firmware as u8 <= 3 {
                    if !voltage.is_finite() || !(12.0..=15.0).contains(&voltage) {
                        return Err(protocol_error("legacy APW17 voltage outside12..15V"));
                    }
                    // Stock vcvt.s32 truncates; do not apply modern fcvtas rounding.
                    return Ok((1275.0 - 85.0 * voltage).trunc() as u8);
                }
                (12.0, 15.0, 15.3, -0.014117647)
            }
            Self::ModernProXpAuto | Self::T21Apw11a => {
                return Err(protocol_error("voltage requires a measured PSU profile"));
            }
        };
        if !voltage.is_finite() || !(minimum..=maximum).contains(&voltage) {
            return Err(protocol_error(format!(
                "voltage outside {self:?} {minimum}..{maximum} V envelope"
            )));
        }
        // Production fcvtas rounds nearest, ties away from zero.
        let code = ((voltage - intercept) / slope).round();
        if !(0.0..=255.0).contains(&code) {
            return Err(protocol_error("voltage code exceeds byte envelope"));
        }
        Ok(code as u8)
    }
}

struct Protocol<W> {
    wire: W,
    mode: Mode,
    version: Option<u16>,
    firmware: Option<u16>,
    profile: ProductionProfile,
}

impl<W: PsuWire> Protocol<W> {
    fn command(&mut self, command: u8, payload: &[u8]) -> Result<Vec<u8>> {
        for byte in self.mode.frame(command, payload)? {
            match self.mode {
                Mode::RegisterByteSum => self.wire.write(&[0x11, byte])?,
                Mode::DirectWordSum => self.wire.write(&[byte])?,
            }
        }
        // Exact held version delay; conservatively retained for the other
        // finite commands as DCENT policy until their delay is independently bound.
        self.wire.wait(RESPONSE_WAIT)?;
        let mut previous = 0;
        for _ in 0..MAX_REPLY {
            let byte = self.wire.read_byte()?;
            if previous == 0x55 && byte == 0xaa {
                let len = self.wire.read_byte()? as usize;
                if !(4..=MAX_REPLY).contains(&len) {
                    return Err(protocol_error("response length out of bounds"));
                }
                let mut frame = vec![0x55, 0xaa, len as u8];
                for _ in 0..len - 1 {
                    frame.push(self.wire.read_byte()?);
                }
                return self.mode.parse(command, &frame);
            }
            previous = byte;
        }
        Err(protocol_error(
            "response preamble absent from bounded window",
        ))
    }

    fn discover(&mut self) -> Result<u16> {
        // A failed new observation must not retain authorization from an old
        // version. The immutable profile remains the admitted carrier scope.
        self.version = None;
        self.firmware = None;
        // 0x8c88d4 drains at most32 bytes; 0x20 is a count, not the address.
        for _ in 0..32 {
            match self.wire.read_byte() {
                Ok(_) => {}
                Err(HalError::I2c { .. }) => break,
                Err(error) => return Err(error),
            }
        }
        self.mode = Mode::RegisterByteSum;
        let reply = match self.command(0x02, &[]) {
            Ok(reply) => reply,
            Err(HalError::I2c { .. }) => {
                for _ in 0..32 {
                    match self.wire.read_byte() {
                        Ok(_) => {}
                        Err(HalError::I2c { .. }) => break,
                        Err(error) => return Err(error),
                    }
                }
                self.mode = Mode::DirectWordSum;
                self.command(0x02, &[])?
            }
            Err(error) => return Err(error),
        };
        let bytes: [u8; 2] = reply
            .try_into()
            .map_err(|_| protocol_error("version payload is not u16"))?;
        let version = u16::from_le_bytes(bytes);
        // Constructors0x84e964 and0x84eaf8 independently bind the modern
        // APW12 and APW17 laws. Other versions remain unselected.
        if self.profile.select(version).is_none() {
            return Err(protocol_error(format!(
                "no held production rail profile for version {version:#06x}"
            )));
        }
        // Discovery's fallback is only a probe. Operational encoding comes
        // from the selected version profile: constructor0x84e964 sets+c8=0
        // for75..77, while constructor0x84eaf8 sets+c8=2 for c1. The
        // production sender only treats1 as direct/word-sum; both0 and2 use
        // register/byte-sum. Startup0x8c90f8 copies the selected profile.
        self.mode = Mode::RegisterByteSum;
        let needs_fw = self.profile.select(version) == Some(ProductionProfile::ModernApw171215)
            || (self.profile.select(version) == Some(ProductionProfile::T21Apw11a)
                && crate::psu_apw11_hydro::Apw11DacLaw::for_version_key(version)
                    .is_some_and(|law| law.requires_firmware_word()));
        if needs_fw {
            // Exact stock query5b54c sends55aa04010500, receives eight bytes,
            // and decodes response payload[0..2] as LEu16. A failed query
            // cannot default to a voltage law or retain prior authorization.
            let reply = self.command(0x01, &[])?;
            let bytes: [u8; 2] = reply
                .try_into()
                .map_err(|_| protocol_error("APW17/APW11A firmware payload is not u16"))?;
            self.firmware = Some(u16::from_le_bytes(bytes));
        }
        self.version = Some(version);
        Ok(version)
    }

    fn set_voltage(&mut self, voltage: f64) -> Result<()> {
        let version = self
            .version
            .ok_or_else(|| protocol_error("voltage requested before version selection"))?;
        let selected = self
            .profile
            .select(version)
            .ok_or_else(|| protocol_error("measured version has no admitted PSU profile"))?;
        let n = if selected == ProductionProfile::T21Apw11a {
            let owner = crate::psu_apw11_hydro::T21Apw11aVoltageOwner::new(
                dcentrald_common::voltage_rail::BenchPsuIdentity {
                    family: "APW11A",
                    address_7bit: ADDRESS,
                    version: version as u8,
                },
                self.firmware,
                false,
            )
            .map_err(|e| protocol_error(format!("T21 APW11A owner rejected: {e}")))?;
            owner
                .encode_voltage(voltage)
                .map_err(|e| protocol_error(format!("T21 APW11A voltage rejected: {e}")))?
                .dac_code
        } else {
            selected.voltage_code(voltage, self.firmware)?
        };
        let payload = match self.mode {
            Mode::RegisterByteSum => (n as u16).to_le_bytes().to_vec(),
            Mode::DirectWordSum => (n as u32).to_le_bytes().to_vec(),
        };
        let reply = self.command(0x83, &payload)?;
        // Production parser0x8c50a8 requires a u16 in mode0 and u32 in
        // mode1. Require the returned setting to match our request before
        // advancing the native startup sequence (DCENT readback policy).
        if reply != payload {
            return Err(protocol_error("voltage setting readback mismatch"));
        }
        Ok(())
    }

    fn heartbeat(&mut self) -> Result<()> {
        if self.version.is_none() {
            return Err(protocol_error(
                "heartbeat requested before version selection",
            ));
        }
        self.command(
            match self.mode {
                Mode::RegisterByteSum => 0x0a,
                Mode::DirectWordSum => 0x0e,
            },
            &[],
        )?;
        Ok(())
    }

    fn initialize(&mut self, voltage: f64) -> Result<()> {
        self.set_voltage(voltage)?;
        // Parser0x8c4acc calls0x8c1f98: exactly two bytes, value0 or1.
        // Native startup requires the returned watchdog state to be enabled.
        if self.command(0x81, &[1, 0])? != [1, 0] {
            return Err(protocol_error("watchdog enable readback mismatch"));
        }
        self.heartbeat()
    }
}

/// Terminal cancellation for the response settle wait. The same lock guards
/// the wake predicate and the terminal transition, including a fence that
/// arrives just before the worker begins waiting.
#[derive(Default)]
struct PsuTerminalFence {
    latched: Mutex<bool>,
    changed: Condvar,
}

impl PsuTerminalFence {
    fn is_latched(&self) -> bool {
        self.latched.lock().map_or(true, |latched| *latched)
    }

    fn latch(&self) {
        *self.latched.lock().unwrap_or_else(|error| error.into_inner()) = true;
        self.changed.notify_all();
    }

    fn wait_for_reply(&self, duration: Duration) -> Result<()> {
        let state = self
            .latched
            .lock()
            .map_err(|_| protocol_error("PSU reply fence poisoned"))?;
        let (state, _) = self
            .changed
            .wait_timeout_while(state, duration, |latched| !*latched)
            .map_err(|_| protocol_error("PSU reply fence poisoned"))?;
        if *state {
            return Err(protocol_error("terminal fence during PSU response wait"));
        }
        Ok(())
    }
}

/// Only clones of this exact retained owner can issue commands. Closing is
/// terminal; re-opening requires a new admitted hardware session.
#[derive(Clone)]
pub struct S21PsuService {
    inner: Arc<Mutex<Option<Protocol<GpioWire>>>>,
    terminal: Arc<PsuTerminalFence>,
}

impl S21PsuService {
    pub fn open(profile: ProductionProfile) -> Result<Self> {
        let terminal = Arc::new(PsuTerminalFence::default());
        let wire = GpioWire::open(Arc::clone(&terminal))?;
        Ok(Self {
            inner: Arc::new(Mutex::new(Some(Protocol {
                wire,
                mode: Mode::RegisterByteSum,
                version: None,
                firmware: None,
                profile,
            }))),
            terminal,
        })
    }

    /// Open the traced `ImmersionApw121417` (`0x6a`, 12.4–16.0 V) service
    /// strictly for an exact immersion `board_target`; refuses all air/hydro
    /// targets fail-closed before touching GPIO476/477.
    pub fn open_immersion_target(board_target: &str) -> Result<Self> {
        let profile = ProductionProfile::for_immersion_target(board_target).ok_or_else(|| {
            protocol_error(format!(
                "refusing ImmersionApw121417 PSU binding for non-immersion target {board_target:?}"
            ))
        })?;
        Self::open(profile)
    }

    fn with<R>(&self, f: impl FnOnce(&mut Protocol<GpioWire>) -> Result<R>) -> Result<R> {
        if self.terminal.is_latched() {
            return Err(protocol_error("PSU service terminally fenced"));
        }
        let mut owner = self
            .inner
            .lock()
            .map_err(|_| protocol_error("PSU service mutex poisoned"))?;
        if self.terminal.is_latched() {
            return Err(protocol_error("PSU service fenced while waiting"));
        }
        f(owner
            .as_mut()
            .ok_or_else(|| protocol_error("PSU service closed"))?)
    }

    pub fn discover(&self) -> Result<u16> {
        self.with(Protocol::discover)
    }
    pub fn initialize(&self, voltage: f64) -> Result<()> {
        self.with(|psu| psu.initialize(voltage))
    }
    pub fn heartbeat(&self) -> Result<()> {
        self.with(Protocol::heartbeat)
    }
    pub fn fence(&self) {
        self.terminal.latch();
    }

    pub fn close_until(&self, deadline: Instant) -> Result<()> {
        self.fence();
        loop {
            match self.inner.try_lock() {
                Ok(mut owner) => {
                    owner.take();
                    return Ok(());
                }
                Err(TryLockError::Poisoned(_)) => {
                    return Err(protocol_error(
                        "PSU owner poisoned; physical lease retained",
                    ))
                }
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(protocol_error(
                        "PSU transaction did not quiesce before deadline",
                    ))
                }
            }
        }
    }
}

/// Open-drain sysfs implementation. Every pin operation checks I/O errors;
/// the older AM2 bit-bang helper intentionally has a different fabric and
/// must not be repurposed using environment-selected pins or dialects.
struct GpioWire {
    lease: I2cRawFabricLease,
    terminal: Arc<PsuTerminalFence>,
    root: PathBuf,
}

impl GpioWire {
    fn open(terminal: Arc<PsuTerminalFence>) -> Result<Self> {
        let lease = I2cRawFabricLease::reserve_bitbang(AM3_PSU_GPIO)?;
        let wire = Self {
            lease,
            terminal,
            root: PathBuf::from("/sys/class/gpio"),
        };
        for pin in [476, 477] {
            let path = wire.root.join(format!("gpio{pin}"));
            if !path.exists() {
                fs::write(wire.root.join("export"), pin.to_string())
                    .map_err(|e| HalError::Platform(format!("S21 PSU GPIO{pin} export: {e}")))?;
                let deadline = Instant::now() + Duration::from_millis(500);
                while !path.exists() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            fs::write(path.join("active_low"), "0")
                .map_err(|e| HalError::Platform(format!("S21 PSU GPIO{pin} polarity: {e}")))?;
            if fs::read_to_string(path.join("active_low"))?.trim() != "0" {
                return Err(HalError::Platform(format!(
                    "S21 PSU GPIO{pin} polarity readback"
                )));
            }
            wire.pin(pin, true)?;
        }
        Ok(wire)
    }

    fn pin(&self, pin: u32, high: bool) -> Result<()> {
        self.lease.validate_current_process()?;
        fs::write(
            self.root.join(format!("gpio{pin}/direction")),
            if high { "in" } else { "low" },
        )
        .map_err(|e| HalError::Platform(format!("S21 PSU GPIO{pin}: {e}")))
    }

    fn sample(&self, pin: u32) -> Result<bool> {
        self.lease.validate_current_process()?;
        let raw = fs::read_to_string(self.root.join(format!("gpio{pin}/value")))?;
        match raw.trim() {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(HalError::Platform(format!(
                "S21 PSU GPIO{pin} nonbinary readback"
            ))),
        }
    }

    // Conservative DCENT sysfs timing policy. The provider's argument333
    // is retained as evidence; its unit is not inferred as333Hz here.
    fn delay() {
        std::thread::sleep(Duration::from_micros(1_001));
    }
    fn clock_high(&self) -> Result<()> {
        self.pin(476, true)?;
        // DCENT bounded clock-stretch policy; no unbounded stuck-line loop.
        let end = Instant::now() + Duration::from_millis(20);
        while !self.sample(476)? {
            if Instant::now() >= end {
                return Err(protocol_error("SCL stuck low"));
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        Ok(())
    }
    fn start(&self) -> Result<()> {
        self.lease.validate_current_process()?;
        if self.terminal.is_latched() {
            return Err(protocol_error("terminal fence before wire transaction"));
        }
        self.pin(477, true)?;
        Self::delay();
        self.clock_high()?;
        Self::delay();
        if !self.sample(477)? {
            return Err(protocol_error("SDA stuck low before START"));
        }
        start_gpio_frame(
            |high| self.pin(477, high),
            |high| self.pin(476, high),
            Self::delay,
        )
    }
    fn stop(&self) -> Result<()> {
        stop_gpio_frame(|high| self.pin(477, high), || self.clock_high(), Self::delay)
    }
    fn bit(&self, high: bool) -> Result<()> {
        self.pin(477, high)?;
        Self::delay();
        self.clock_high()?;
        Self::delay();
        self.pin(476, false)?;
        Self::delay();
        Ok(())
    }
    fn read_bit(&self) -> Result<bool> {
        self.pin(477, true)?;
        Self::delay();
        self.clock_high()?;
        Self::delay();
        let value = self.sample(477)?;
        self.pin(476, false)?;
        Self::delay();
        Ok(value)
    }
    fn byte(&self, byte: u8) -> Result<()> {
        for shift in (0..8).rev() {
            self.bit((byte >> shift) & 1 != 0)?;
        }
        if self.read_bit()? {
            return Err(protocol_error("address/data NACK"));
        }
        Ok(())
    }
    fn transaction<R>(&self, body: impl FnOnce() -> Result<R>) -> Result<R> {
        self.start()?;
        let result = body();
        let stop = self.stop();
        match result {
            Ok(value) => stop.map(|_| value),
            Err(error) => {
                if let Err(stop_error) = stop {
                    tracing::error!(%stop_error, "S21 PSU STOP after failed transaction");
                }
                Err(error)
            }
        }
    }
}

fn start_gpio_frame(
    data: impl Fn(bool) -> Result<()>,
    clock: impl Fn(bool) -> Result<()>,
    delay: impl FnOnce(),
) -> Result<()> {
    let started = data(false).and_then(|()| {
        delay();
        clock(false)
    });
    if started.is_err() {
        // The falling edge may already be on the wire. Release the lines in
        // clock/data order without driving a new low edge or writing payload.
        let clock_released = clock(true);
        let data_released = data(true);
        if let Err(error) = clock_released.and(data_released) {
            tracing::error!(%error, "S21 PSU GPIO release after failed START");
        }
    }
    started
}

fn stop_gpio_frame(
    data: impl Fn(bool) -> Result<()>,
    clock_high: impl FnOnce() -> Result<()>,
    delay: impl Fn(),
) -> Result<()> {
    // Attempt both open-drain releases even if another operation fails.
    // In particular, an external SCL stretch must not leave our SDA output low.
    let data_low = data(false);
    delay();
    let clock_released = clock_high();
    delay();
    let data_released = data(true);
    delay();
    data_low.and(clock_released).and(data_released)
}

impl PsuWire for GpioWire {
    fn wait(&mut self, duration: Duration) -> Result<()> {
        self.terminal.wait_for_reply(duration)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.transaction(|| {
            self.byte(ADDRESS << 1)?;
            for byte in bytes {
                self.byte(*byte)?;
            }
            Ok(())
        })
    }
    fn read_byte(&mut self) -> Result<u8> {
        self.transaction(|| {
            self.byte((ADDRESS << 1) | 1)?;
            let mut value = 0;
            for _ in 0..8 {
                value = (value << 1) | u8::from(self.read_bit()?);
            }
            self.bit(true)?;
            Ok(value)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    struct Wire {
        writes: Vec<Vec<u8>>,
        replies: VecDeque<Option<u8>>,
        waits: usize,
    }
    impl PsuWire for Wire {
        fn write(&mut self, bytes: &[u8]) -> Result<()> {
            self.writes.push(bytes.to_vec());
            Ok(())
        }
        fn read_byte(&mut self) -> Result<u8> {
            self.replies
                .pop_front()
                .flatten()
                .ok_or_else(|| protocol_error("fixture NACK"))
        }
        fn wait(&mut self, duration: Duration) -> Result<()> {
            assert_eq!(duration, RESPONSE_WAIT);
            self.waits += 1;
            Ok(())
        }
    }
    #[test]
    fn terminal_fence_is_seen_before_entering_the_reply_wait() {
        let fence = PsuTerminalFence::default();
        assert!(!fence.is_latched());
        fence.latch();
        assert!(fence.is_latched());
        assert!(matches!(
            fence.wait_for_reply(RESPONSE_WAIT),
            Err(HalError::I2c { detail, .. }) if detail.contains("terminal fence during PSU response wait")
        ));
    }

    #[test]
    fn gpio_partial_start_releases_both_lines_and_preserves_the_failure() {
        use std::cell::RefCell;

        for (failure, sequence) in [
            (None, &["SDA low", "delay", "SCL low"][..]),
            (Some("SDA low"), &["SDA low", "SCL release", "SDA release"][..]),
            (
                Some("SCL low"),
                &["SDA low", "delay", "SCL low", "SCL release", "SDA release"][..],
            ),
        ] {
            let events = RefCell::new(Vec::new());
            let run = |event| {
                events.borrow_mut().push(event);
                if failure == Some(event) || event == "SCL release" {
                    Err(protocol_error(event))
                } else {
                    Ok(())
                }
            };
            let result = start_gpio_frame(
                |high| run(if high { "SDA release" } else { "SDA low" }),
                |high| run(if high { "SCL release" } else { "SCL low" }),
                || events.borrow_mut().push("delay"),
            );
            assert_eq!(events.into_inner(), sequence);
            match failure {
                Some(first) => assert!(matches!(
                    result,
                    Err(HalError::I2c { detail, .. }) if detail == format!("AM3 GPIO PSU: {first}")
                )),
                None => assert!(result.is_ok()),
            }
        }
    }

    #[test]
    fn gpio_stop_releases_both_lines_after_a_failed_step() {
        use std::cell::RefCell;

        for failures in [
            &[][..],
            &["clock release"][..],
            &["SDA low", "clock release", "SDA release"][..],
            &["SDA release"][..],
        ] {
            let events = RefCell::new(Vec::new());
            let run = |event| {
                events.borrow_mut().push(event);
                if failures.contains(&event) {
                    Err(protocol_error(event))
                } else {
                    Ok(())
                }
            };
            let result = stop_gpio_frame(
                |high| run(if high { "SDA release" } else { "SDA low" }),
                || run("clock release"),
                || events.borrow_mut().push("delay"),
            );
            assert_eq!(
                events.into_inner(),
                ["SDA low", "delay", "clock release", "delay", "SDA release", "delay"],
            );
            match failures.first() {
                Some(first) => assert!(matches!(
                    result,
                    Err(HalError::I2c { detail, .. }) if detail == format!("AM3 GPIO PSU: {first}")
                )),
                None => assert!(result.is_ok()),
            }
        }
    }

    fn reply(mode: Mode, cmd: u8, payload: &[u8]) -> Vec<Option<u8>> {
        mode.frame(cmd, payload)
            .unwrap()
            .into_iter()
            .map(Some)
            .collect()
    }

    #[test]
    fn production_version_rail_watchdog_heartbeat_execute_on_same_transport() {
        let mut replies = VecDeque::from([None]); // bounded initial drain
        for (cmd, payload) in [
            (2, &[0x76, 0][..]),
            (0x83, &[130, 0][..]),
            (0x81, &[1, 0][..]),
            (0x0a, &[0; 8][..]),
        ] {
            replies.extend(reply(Mode::RegisterByteSum, cmd, payload));
        }
        let mut psu = Protocol {
            wire: Wire {
                writes: vec![],
                replies,
                waits: 0,
            },
            mode: Mode::RegisterByteSum,
            version: None,
            firmware: None,
            profile: ProductionProfile::S21Apw121215,
        };
        assert_eq!(psu.discover().unwrap(), 0x76);
        psu.initialize(13.55).unwrap();
        let observed: Vec<u8> = psu
            .wire
            .writes
            .iter()
            .map(|tx| {
                assert_eq!(tx.len(), 2);
                assert_eq!(tx[0], 0x11);
                tx[1]
            })
            .collect();
        assert_eq!(
            observed,
            [
                0x55, 0xaa, 4, 2, 6, 0, 0x55, 0xaa, 6, 0x83, 130, 0, 0x0b, 1, 0x55, 0xaa, 6, 0x81,
                1, 0, 0x88, 0, 0x55, 0xaa, 4, 0x0a, 0x0e, 0
            ]
        );
        assert!(psu.wire.replies.is_empty());
        assert_eq!(psu.wire.waits, 4);
    }

    #[test]
    fn production_fallback_discovers_then_selects_version_bound_profile() {
        let mut replies = VecDeque::from([None, None, None]); // drain, failed mode0 query, fallback drain
        replies.extend(reply(Mode::DirectWordSum, 2, &[0x76, 0]));
        replies.extend(reply(Mode::RegisterByteSum, 0x0a, &[0; 8]));
        let mut psu = Protocol {
            wire: Wire {
                writes: vec![],
                replies,
                waits: 0,
            },
            mode: Mode::RegisterByteSum,
            version: None,
            firmware: None,
            profile: ProductionProfile::S21Apw121215,
        };
        assert_eq!(psu.discover().unwrap(), 0x76);
        psu.heartbeat().unwrap();
        assert_eq!(psu.mode, Mode::RegisterByteSum);
        assert_eq!(
            psu.wire.writes[6..12],
            vec![vec![0x55], vec![0xaa], vec![4], vec![2], vec![4], vec![2]]
        );
        assert_eq!(
            psu.wire.writes[12..],
            vec![
                vec![0x11, 0x55],
                vec![0x11, 0xaa],
                vec![0x11, 4],
                vec![0x11, 0x0a],
                vec![0x11, 0x0e],
                vec![0x11, 0]
            ]
        );
    }

    #[test]
    fn production_voltage_rounding_and_response_corruption_are_checked() {
        assert_eq!(
            ProductionProfile::S21Apw121215
                .voltage_code(13.55, None)
                .unwrap(),
            130
        );
        assert_eq!(
            ProductionProfile::S21Apw121215
                .voltage_code(15.2, None)
                .unwrap(),
            0
        );
        for bad in [f64::NAN, f64::INFINITY, 11.95, 15.21] {
            assert!(ProductionProfile::S21Apw121215
                .voltage_code(bad, None)
                .is_err());
        }
        let mut frame = Mode::RegisterByteSum.frame(2, &[0x76, 0]).unwrap();
        frame[4] ^= 1;
        assert!(Mode::RegisterByteSum.parse(2, &frame).is_err());
        assert!(Mode::RegisterByteSum
            .parse(0x83, &Mode::RegisterByteSum.frame(2, &[0x76, 0]).unwrap())
            .is_err());
    }

    #[test]
    fn incomplete_or_different_setting_reply_never_advances_to_watchdog() {
        for payload in [&[][..], &[129, 0][..], &[130, 0, 0, 0][..]] {
            let mut psu = Protocol {
                wire: Wire {
                    writes: vec![],
                    replies: reply(Mode::RegisterByteSum, 0x83, payload).into(),
                    waits: 0,
                },
                mode: Mode::RegisterByteSum,
                version: Some(0x76),
                firmware: None,
                profile: ProductionProfile::S21Apw121215,
            };
            assert!(psu.initialize(13.55).is_err());
            assert_eq!(psu.wire.writes.len(), 8);
            assert_eq!(psu.wire.waits, 1);
        }
    }
    #[test]
    fn s19k_and_apw17_production_profiles_execute_their_exact_rail_commands() {
        for (profile, version, volts, code, sum) in [
            (ProductionProfile::S19kApw121215, 0x76, 13.9, 102u8, 0xefu16),
            (
                ProductionProfile::ModernApw171215,
                0xc1,
                13.55,
                124u8,
                0x105u16,
            ),
            // 194 (0xc2) shares the traced 0xc1 firmware-split arm (cgminer
            // 1.2.7 switch arm 0xed450) including the firmware-word query.
            (
                ProductionProfile::ModernApw171215,
                0xc2,
                13.55,
                124u8,
                0x105u16,
            ),
        ] {
            let apw17 = matches!(version, 0xc1 | 0xc2);
            let mut replies = VecDeque::from([None]);
            for (cmd, payload) in [
                (2, vec![version, 0]),
                (0x83, vec![code, 0]),
                (0x81, vec![1, 0]),
                (0x0a, vec![0, 0]),
            ] {
                replies.extend(reply(Mode::RegisterByteSum, cmd, &payload));
                if cmd == 2 && apw17 {
                    replies.extend(reply(Mode::RegisterByteSum, 1, &[4, 0]));
                }
            }
            let mut psu = Protocol {
                wire: Wire {
                    writes: vec![],
                    replies,
                    waits: 0,
                },
                mode: Mode::RegisterByteSum,
                version: None,
                firmware: None,
                profile,
            };
            assert_eq!(psu.discover().unwrap(), u16::from(version));
            psu.initialize(volts).unwrap();
            let emitted: Vec<u8> = psu
                .wire
                .writes
                .iter()
                .map(|tx| {
                    assert_eq!(tx[0], 0x11);
                    assert_eq!(tx.len(), 2);
                    tx[1]
                })
                .collect();
            let start = if apw17 { 12 } else { 6 };
            if apw17 {
                assert_eq!(&emitted[6..12], &[0x55, 0xaa, 4, 1, 5, 0]);
            }
            assert_eq!(
                &emitted[start..start + 8],
                &[0x55, 0xaa, 6, 0x83, code, 0, sum as u8, (sum >> 8) as u8]
            );
            assert_eq!(
                &emitted[start + 8..],
                &[0x55, 0xaa, 6, 0x81, 1, 0, 0x88, 0, 0x55, 0xaa, 4, 0x0a, 0x0e, 0]
            );
            assert!(psu.wire.replies.is_empty());
            assert_eq!(psu.wire.waits, if apw17 { 5 } else { 4 });
        }
    }

    #[test]
    fn pro_xp_auto_executes_each_measured_production_rail_profile() {
        for (version, code, sum, selected) in [
            (0x71, 142, 0x117u16, ProductionProfile::S21Apw121215),
            (0x72, 142, 0x117u16, ProductionProfile::S21Apw121215),
            (0x74, 142, 0x117u16, ProductionProfile::S21Apw121215),
            (0x75, 142, 0x117u16, ProductionProfile::S21Apw121215),
            (0x76, 142, 0x117u16, ProductionProfile::S21Apw121215),
            (0x77, 142, 0x117u16, ProductionProfile::S21Apw121215),
            (0xc1, 135, 0x110u16, ProductionProfile::ModernApw171215),
            // 194 joins 193 through the cgminer 1.2.7 trace (same arm 0xed450,
            // same firmware-word query path).
            (0xc2, 135, 0x110u16, ProductionProfile::ModernApw171215),
        ] {
            let apw17 = matches!(version, 0xc1 | 0xc2);
            let mut replies = VecDeque::from([None]);
            for (command, payload) in [
                (2, vec![version, 0]),
                (0x83, vec![code, 0]),
                (0x81, vec![1, 0]),
                (0x0a, vec![0, 0]),
            ] {
                replies.extend(reply(Mode::RegisterByteSum, command, &payload));
                if command == 2 && apw17 {
                    replies.extend(reply(Mode::RegisterByteSum, 1, &[4, 0]));
                }
            }
            let mut psu = Protocol {
                wire: Wire {
                    writes: vec![],
                    replies,
                    waits: 0,
                },
                mode: Mode::RegisterByteSum,
                version: None,
                firmware: None,
                profile: ProductionProfile::ModernProXpAuto,
            };
            assert_eq!(psu.discover().unwrap(), u16::from(version));
            assert_eq!(psu.profile.select(u16::from(version)), Some(selected));
            psu.initialize(13.4).unwrap();
            let emitted: Vec<u8> = psu
                .wire
                .writes
                .iter()
                .map(|tx| {
                    assert_eq!(tx.len(), 2);
                    assert_eq!(tx[0], 0x11);
                    tx[1]
                })
                .collect();
            assert_eq!(&emitted[..6], &[0x55, 0xaa, 4, 2, 6, 0]);
            let start = if apw17 { 12 } else { 6 };
            if apw17 {
                assert_eq!(&emitted[6..12], &[0x55, 0xaa, 4, 1, 5, 0]);
            }
            assert_eq!(
                &emitted[start..start + 8],
                &[0x55, 0xaa, 6, 0x83, code, 0, sum as u8, (sum >> 8) as u8]
            );
            assert_eq!(
                &emitted[start + 8..],
                &[0x55, 0xaa, 6, 0x81, 1, 0, 0x88, 0, 0x55, 0xaa, 4, 0x0a, 0x0e, 0]
            );
            assert!(psu.wire.replies.is_empty());
            assert_eq!(psu.wire.waits, if apw17 { 5 } else { 4 });
        }
    }

    #[test]
    fn pro_xp_auto_enforces_selected_envelope_and_ack_before_watchdog() {
        // 15.1V is within the APW12 law but outside the APW17 envelope
        // (which 0xc2 shares with 0xc1 through the traced arm).
        for (version, allowed) in [(0x76, true), (0xc1, false), (0xc2, false)] {
            let apw17 = matches!(version, 0xc1 | 0xc2);
            let mut replies = VecDeque::from([None]);
            replies.extend(reply(Mode::RegisterByteSum, 2, &[version, 0]));
            if apw17 {
                replies.extend(reply(Mode::RegisterByteSum, 1, &[4, 0]));
            }
            if allowed {
                replies.extend(reply(Mode::RegisterByteSum, 0x83, &[8, 0]));
            }
            let mut psu = Protocol {
                wire: Wire {
                    writes: vec![],
                    replies,
                    waits: 0,
                },
                mode: Mode::RegisterByteSum,
                version: None,
                firmware: None,
                profile: ProductionProfile::ModernProXpAuto,
            };
            psu.discover().unwrap();
            assert_eq!(psu.set_voltage(15.1).is_ok(), allowed);
            assert_eq!(psu.wire.writes.len(), if allowed { 14 } else { 12 });
        }
        for (version, wrong_code) in [(0x76, 135), (0xc1, 142)] {
            let mut replies = VecDeque::from([None]);
            replies.extend(reply(Mode::RegisterByteSum, 2, &[version, 0]));
            if version == 0xc1 {
                replies.extend(reply(Mode::RegisterByteSum, 1, &[4, 0]));
            }
            replies.extend(reply(Mode::RegisterByteSum, 0x83, &[wrong_code, 0]));
            let mut psu = Protocol {
                wire: Wire {
                    writes: vec![],
                    replies,
                    waits: 0,
                },
                mode: Mode::RegisterByteSum,
                version: None,
                firmware: None,
                profile: ProductionProfile::ModernProXpAuto,
            };
            psu.discover().unwrap();
            assert!(psu
                .initialize(13.4)
                .unwrap_err()
                .to_string()
                .contains("readback mismatch"));
            assert_eq!(
                psu.wire.writes.len(),
                if version == 0xc1 { 20 } else { 14 },
                "bad voltage ACK must prevent watchdog enable"
            );
        }
    }

    #[test]
    fn pro_xp_auto_unknown_rediscovery_revokes_prior_rail_authorization() {
        // High-voltage 17.3V APW12 (0x73/0x78), immersion (0x6a), APW11 hydro
        // (0x65), and unknown keys (0xc3/0x0176) must revoke prior authorization.
        for version in [0x73u16, 0x78, 0x6a, 0x65, 0xc3, 0x0176] {
            let mut replies = VecDeque::from([None]);
            replies.extend(reply(Mode::RegisterByteSum, 2, &[0x76, 0]));
            replies.push_back(None);
            replies.extend(reply(Mode::RegisterByteSum, 2, &version.to_le_bytes()));
            let mut psu = Protocol {
                wire: Wire {
                    writes: vec![],
                    replies,
                    waits: 0,
                },
                mode: Mode::RegisterByteSum,
                version: None,
                firmware: None,
                profile: ProductionProfile::ModernProXpAuto,
            };
            assert_eq!(psu.discover().unwrap(), 0x76);
            assert!(psu.discover().is_err());
            assert_eq!(psu.version, None);
            assert!(psu.initialize(13.4).is_err());
            assert!(psu.heartbeat().is_err());
            assert_eq!(
                psu.wire.writes.len(),
                12,
                "only version queries may reach the wire"
            );
        }
    }

    #[test]
    fn production_profiles_do_not_admit_other_psu_families() {
        for (profile, version) in [
            (ProductionProfile::S19kApw121215, 0xc1),
            (ProductionProfile::S21Apw121215, 0x73),
            (ProductionProfile::S21Apw121215, 0x78),
            (ProductionProfile::S21Apw121215, 0x65),
            (ProductionProfile::ModernApw171215, 0xc3),
            (ProductionProfile::ModernApw171215, 0x76),
            // Version 106 (0x6a) stays refused by every air carrier: the
            // traced immersion arm belongs to the immersion SKUs only.
            (ProductionProfile::S19kApw121215, 0x6a),
            (ProductionProfile::S21Apw121215, 0x6a),
            (ProductionProfile::ClassicApw121215, 0x6a),
            (ProductionProfile::ModernApw171215, 0x6a),
            // The default-refused immersion variant must not swallow any
            // other population's keys either.
            (ProductionProfile::ImmersionApw121417, 0x76),
            (ProductionProfile::ImmersionApw121417, 0xc1),
            (ProductionProfile::ImmersionApw121417, 0xc2),
        ] {
            let mut replies = VecDeque::from([None]);
            replies.extend(reply(Mode::RegisterByteSum, 2, &[version, 0]));
            let mut psu = Protocol {
                wire: Wire {
                    writes: vec![],
                    replies,
                    waits: 0,
                },
                mode: Mode::RegisterByteSum,
                version: None,
                firmware: None,
                profile,
            };
            assert!(psu.discover().is_err());
            assert!(psu.initialize(13.55).is_err());
            assert_eq!(
                psu.wire.writes.len(),
                6,
                "only version query may reach the wire"
            );
        }
        assert_eq!(
            ProductionProfile::ModernApw171215
                .voltage_code(15.0, Some(4))
                .unwrap(),
            21
        );
        assert_eq!(
            ProductionProfile::ModernApw171215
                .voltage_code(12.0, Some(4))
                .unwrap(),
            234
        );
        assert!(ProductionProfile::ModernApw171215
            .voltage_code(15.01, Some(4))
            .is_err());
    }

    #[test]
    fn immersion_apw121417_traced_arm_is_encoded_but_default_refused() {
        // cgminer 1.2.7 (sha 38a5e354...) DAC switch arm 0xed4d8: version 106
        // encodes N = 1133.0 - 70.83*V. No admitted carrier binds this
        // profile; these checks pin the traced law for the future immersion
        // PSU owner without widening any production select().
        assert_eq!(
            ProductionProfile::ImmersionApw121417.select(0x6a),
            Some(ProductionProfile::ImmersionApw121417)
        );
        for profile in [
            ProductionProfile::S19kApw121215,
            ProductionProfile::S21Apw121215,
            ProductionProfile::ClassicApw121215,
            ProductionProfile::ModernApw171215,
        ] {
            assert_eq!(profile.select(0x6a), None);
        }
        // round_ties_even(1133 - 70.83*V): 13.55 -> 173, 12.4 -> 255,
        // 16.0 clamps to 0 like the traced bic; the firmware word is unused.
        for (volts, code) in [(13.55f64, 173u8), (12.4, 255), (15.996, 0), (16.0, 0)] {
            assert_eq!(
                ProductionProfile::ImmersionApw121417
                    .voltage_code(volts, None)
                    .unwrap(),
                code
            );
            assert_eq!(
                ProductionProfile::ImmersionApw121417
                    .voltage_code(volts, Some(4))
                    .unwrap(),
                code
            );
        }
        for bad in [f64::NAN, f64::INFINITY, 12.39, 16.01] {
            assert!(ProductionProfile::ImmersionApw121417
                .voltage_code(bad, None)
                .is_err());
        }
        // Full transport execution on the traced frame set: version 0x6a,
        // NO firmware-word query (the immersion arm is not firmware-gated),
        // set-voltage 13.55 -> 173, watchdog, heartbeat.
        let mut replies = VecDeque::from([None]);
        for (cmd, payload) in [
            (2, &[0x6a, 0][..]),
            (0x83, &[173, 0][..]),
            (0x81, &[1, 0][..]),
            (0x0a, &[0; 8][..]),
        ] {
            replies.extend(reply(Mode::RegisterByteSum, cmd, payload));
        }
        let mut psu = Protocol {
            wire: Wire {
                writes: vec![],
                replies,
                waits: 0,
            },
            mode: Mode::RegisterByteSum,
            version: None,
            firmware: None,
            profile: ProductionProfile::ImmersionApw121417,
        };
        assert_eq!(psu.discover().unwrap(), 0x6a);
        assert_eq!(psu.firmware, None, "immersion arm never queries firmware");
        psu.initialize(13.55).unwrap();
        let observed: Vec<u8> = psu
            .wire
            .writes
            .iter()
            .map(|tx| {
                assert_eq!(tx.len(), 2);
                assert_eq!(tx[0], 0x11);
                tx[1]
            })
            .collect();
        assert_eq!(
            observed,
            [
                0x55, 0xaa, 4, 2, 6, 0, // version query, ck 04+02=06
                0x55, 0xaa, 6, 0x83, 173, 0, 0x36, 0x01, // set-v, ck 06+83+AD=0136
                0x55, 0xaa, 6, 0x81, 1, 0, 0x88, 0, // watchdog
                0x55, 0xaa, 4, 0x0a, 0x0e, 0 // heartbeat m0
            ]
        );
        assert!(psu.wire.replies.is_empty());
        assert_eq!(psu.wire.waits, 4);
    }
    #[test]
    fn apw17_measured_firmware_word_selects_legacy_and_modern_voltage_commands() {
        // Independent stock conversion branches: <=3 is1275-85*V; >3 is
        //1083.75-70.833333*V. High firmware byte does not select the law.
        for (firmware, code) in [(3u16, 136u8), (4, 135), (0x0103, 136), (0x0104, 135)] {
            let mut replies = VecDeque::from([None]);
            for (command, payload) in [
                (2, vec![0xc1, 0]),
                (1, firmware.to_le_bytes().to_vec()),
                (0x83, vec![code, 0]),
                (0x81, vec![1, 0]),
                (0x0a, vec![0, 0]),
            ] {
                replies.extend(reply(Mode::RegisterByteSum, command, &payload));
            }
            let mut psu = Protocol {
                wire: Wire {
                    writes: vec![],
                    replies,
                    waits: 0,
                },
                mode: Mode::RegisterByteSum,
                version: None,
                firmware: None,
                profile: ProductionProfile::ModernProXpAuto,
            };
            psu.discover().unwrap();
            assert_eq!(psu.firmware, Some(firmware));
            psu.initialize(13.4).unwrap();
            let emitted: Vec<_> = psu
                .wire
                .writes
                .iter()
                .map(|tx| {
                    assert_eq!(tx[0], 0x11);
                    tx[1]
                })
                .collect();
            assert_eq!(
                &emitted[..12],
                &[0x55, 0xaa, 4, 2, 6, 0, 0x55, 0xaa, 4, 1, 5, 0]
            );
            let sum = 6u16 + 0x83 + u16::from(code);
            assert_eq!(
                &emitted[12..20],
                &[0x55, 0xaa, 6, 0x83, code, 0, sum as u8, (sum >> 8) as u8]
            );
            assert!(psu.wire.replies.is_empty());
        }
        assert!(ProductionProfile::ModernApw171215
            .voltage_code(13.4, None)
            .is_err());
    }

    #[test]
    fn failed_apw17_firmware_rediscovery_revokes_voltage_and_watchdog_authority() {
        for malformed in [vec![], vec![3], vec![3, 0, 0]] {
            let mut replies = VecDeque::from([None]);
            replies.extend(reply(Mode::RegisterByteSum, 2, &[0xc1, 0]));
            replies.extend(reply(Mode::RegisterByteSum, 1, &[4, 0]));
            replies.push_back(None);
            replies.extend(reply(Mode::RegisterByteSum, 2, &[0xc1, 0]));
            replies.extend(reply(Mode::RegisterByteSum, 1, &malformed));
            let mut psu = Protocol {
                wire: Wire {
                    writes: vec![],
                    replies,
                    waits: 0,
                },
                mode: Mode::RegisterByteSum,
                version: None,
                firmware: None,
                profile: ProductionProfile::ModernApw171215,
            };
            psu.discover().unwrap();
            assert!(psu.discover().is_err());
            assert_eq!(psu.version, None);
            assert_eq!(psu.firmware, None);
            assert!(psu.initialize(13.4).is_err());
            assert!(psu.heartbeat().is_err());
            assert_eq!(
                psu.wire.writes.len(),
                24,
                "only the two hardware and two firmware queries were emitted"
            );
        }
        let mut replies = VecDeque::from([None]);
        replies.extend(reply(Mode::RegisterByteSum, 2, &[0xc1, 0]));
        let mut bad = Mode::RegisterByteSum.frame(1, &[4, 0]).unwrap();
        bad[4] ^= 1;
        replies.extend(bad.into_iter().map(Some));
        let mut psu = Protocol {
            wire: Wire {
                writes: vec![],
                replies,
                waits: 0,
            },
            mode: Mode::RegisterByteSum,
            version: None,
            firmware: None,
            profile: ProductionProfile::ModernApw171215,
        };
        assert!(psu.discover().is_err());
        assert!(psu.set_voltage(13.4).is_err());
        assert_eq!(psu.wire.writes.len(), 12);
    }

    #[test]
    fn immersion_target_binding_enforces_exact_targets_rounding_and_clamping() {
        for target in [
            "amlogic-s21imm",
            "amlogic-s21xpimm",
            "am3-s21-imm",
            "am3-s21xp-imm",
        ] {
            assert_eq!(
                ProductionProfile::for_immersion_target(target),
                Some(ProductionProfile::ImmersionApw121417)
            );
        }
        for refused in [
            "am3-s21",
            "am3-s21pro",
            "am3-s21xp",
            "am3-t21",
            "amlogic-s21plus",
            "amlogic-s21ehydro",
            "am2-s21-hydro",
        ] {
            assert_eq!(ProductionProfile::for_immersion_target(refused), None);
            assert!(S21PsuService::open_immersion_target(refused).is_err());
        }

        // Exact clamping & round_ties_even checks for N = 1133.0 - 70.83*V.
        assert_eq!(
            ProductionProfile::ImmersionApw121417
                .voltage_code(12.4, None)
                .unwrap(),
            255
        );
        assert_eq!(
            ProductionProfile::ImmersionApw121417
                .voltage_code(14.0, None)
                .unwrap(),
            141
        );
        assert_eq!(
            ProductionProfile::ImmersionApw121417
                .voltage_code(15.0, None)
                .unwrap(),
            71
        );
        // 1133.0 - 70.83 * 16.0 = -0.28 -> clamped to 0.
        assert_eq!(
            ProductionProfile::ImmersionApw121417
                .voltage_code(16.0, None)
                .unwrap(),
            0
        );
        for bad in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            0.0,
            12.399,
            16.001,
        ] {
            assert!(
                ProductionProfile::ImmersionApw121417
                    .voltage_code(bad, None)
                    .is_err(),
                "must refuse out-of-range immersion voltage {bad}"
            );
        }
    }
}
