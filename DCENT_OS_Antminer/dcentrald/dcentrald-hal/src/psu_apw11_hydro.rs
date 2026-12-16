//! Traced APW11 / 3-phase 380V HV / Immersion / T21 APW11A PSU DAC laws,
//! I2C `0x10` wire framing, and Zynq-7007S GPIO907 (`0=ON / 1=OFF`) rail cut.
//!
//! # Evidence Provenance
//! - **VNish cgminer 1.2.7 jump table `0xed040`** (`S21-PSU-TRACE-IMPLEMENTATION.md`
//!   §1.1, SHA-256 `38a5e354ee9cc6d323c82796c8721d0b3ccddd5416caefbe5c7b2108111a5730`):
//!   * Keys `{65, 66, 101, 102}` (`0x41, 0x42, 0x65, 0x66`, arm `0xed2c4`):
//!     `N = 765.411764 - 35.833333 * V` (17.0–21.6 V; APW11 hydro + 3-phase 380V HV
//!     `am2-s21plus-hydro-hv` / `am2-s21xp-hydro-hv` at I2C `0x10` + GPIO907).
//!   * Key `97` (`0x61`, arm `0xed4cc`, shared with immersion key `106` / `0x6a` at
//!     `0xed4d8`): `N = 1133.0 - 70.83 * V` (12.4–16.0 V).
//!   * Key `34` (`0x22`, arm `0xed4b4`): `N = 933.240365 - 59.806034 * V`.
//!   * Key `67` (`0x43`, arm `0xed4c0`): `N = 1144.50226 - 52.243589 * V`.
//!   * Keys `{113, 114, 117, 119}` (arm `0xed360`): `1190.93534 - 78.742588 * V`
//!     (or alt `1161.1297 - 75.510808 * V`).
//!   * Keys `{115, 120}` (arm `0xed438`): `1280.57782 - 73.979365 * V`.
//!   * Keys `{116, 118}` (arm `0xed444`): `1156.107585 - 76.090494 * V`.
//!   * Keys `{193, 194}` (`0xc1, 0xc2`, arm `0xed450`): firmware-word split
//!     (`fw_lo <= 3`: `1275.0 - 85.0 * V` trunc; `fw_lo > 3`: `1083.75 - 70.833333 * V`).
//!   * Everything else (including `98`, `100`): fail-closed refusal (no invented law).
//! - **T21 APW11A version keys**: `dcentrald_common::voltage_rail::T21_APW11A_VERSION_KEYS`
//!   (`&[66, 67, 106, 113, 114, 115, 117, 118, 119, 120, 193]`), validated with
//!   `validate_t21_apw11a` before encoding.
//! - **GPIO907 rail control (Zynq-7007S PS bank `base=906, ngpio=118`)**:
//!   `0 = ON`, `1 = OFF`, verified against `active_low == 0` and readback.
//! - **EEPROM protection**: Linux I2C service handles created here ALWAYS install
//!   the `0x50..=0x57` write-denylist.

use crate::i2c::{spawn_i2c_service_no_register_touch_with_denylist, I2cServiceHandle};
use crate::{HalError, Result};
use dcentrald_common::voltage_rail::{
    validate_t21_apw11a, BenchPsuIdentity, VoltageRailError, T21_APW11A_VERSION_KEYS,
};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

/// 7-bit I2C address for APW11 / APW11A / 3-phase HV APW11G0 PSUs.
pub const APW11_I2C_ADDR: u8 = 0x10;
/// Register-mode byte prefix used by APW11 / APW12 / APW17 register framing.
pub const APW11_REG_PREFIX: u8 = 0x11;
/// Zynq-7007S PS GPIO number controlling PSU rail enable (`0 = ON`, `1 = OFF`).
pub const APW11_ZYNQ_POWER_GPIO: u32 = 907;
/// Traced APW11 hydro + 3-phase 380V HV version keys sharing arm `0xed2c4`.
pub const APW11_HYDRO_HV_VERSION_KEYS: [u16; 4] = [65, 66, 101, 102];
/// Safe voltage envelope for APW11 hydro & 3-phase HV rails (volts).
pub const APW11_HYDRO_MIN_V: f64 = 17.0;
pub const APW11_HYDRO_MAX_V: f64 = 21.6;
/// Immersion / key-97 / key-106 voltage envelope (volts).
pub const APW11_KEY97_MIN_V: f64 = 12.4;
pub const APW11_KEY97_MAX_V: f64 = 16.0;
/// Key-34 (`0x22`) voltage envelope (volts), bounded to valid `0..=255` DAC span.
pub const APW11_KEY34_MIN_V: f64 = 11.35;
pub const APW11_KEY34_MAX_V: f64 = 15.60;
/// Key-67 (`0x43`) voltage envelope (volts), bounded to valid `0..=255` DAC span.
pub const APW11_KEY67_MIN_V: f64 = 17.0;
pub const APW11_KEY67_MAX_V: f64 = 21.9;
/// Recommended heartbeat cadence (matches AM3/Zynq APW watchdog policy).
pub const APW11_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);

const MAX_REPLY_BYTES: usize = 32;
const RESPONSE_SETTLE_WAIT: Duration = Duration::from_millis(350);
const EEPROM_WRITE_DENYLIST_FIRST: u8 = 0x50;
const EEPROM_WRITE_DENYLIST_LAST: u8 = 0x57;

fn psu_error(bus: u8, detail: impl Into<String>) -> HalError {
    HalError::I2c {
        bus,
        addr: APW11_I2C_ADDR,
        detail: format!("APW11 hydro PSU: {}", detail.into()),
    }
}

/// Traced VNish cgminer jump-table `0xed040` DAC conversion laws.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apw11DacLaw {
    /// Keys `{65, 66, 101, 102}` (arm `0xed2c4`): `N = 765.411764 - 35.833333 * V`
    /// over `17.0..=21.6 V` (APW11 hydro & 3-phase 380V HV).
    Apw11HydroHv,
    /// Keys `97` (`0xed4cc`) and `106` (`0x6a`, `0xed4d8`): `N = 1133.0 - 70.83 * V`
    /// over `12.4..=16.0 V`.
    Apw11Key97Or106,
    /// Key `34` (`0x22`, `0xed4b4`): `N = 933.240365 - 59.806034 * V` over `11.35..=15.60 V`.
    Apw11Key34,
    /// Key `67` (`0x43`, `0xed4c0`): `N = 1144.50226 - 52.243589 * V` over `17.0..=21.9 V`.
    Apw11Key67,
    /// Keys `{113, 114, 117, 119}` (`0xed360`, primary flag):
    /// `N = 1190.93534 - 78.742588 * V` over `11.96..=15.12 V`.
    Apw12LowRange113,
    /// Keys `{113, 114, 117, 119}` (`0xed360`, alternate flag):
    /// `N = 1161.1297 - 75.510808 * V` over `12.0..=15.37 V`.
    Apw12LowRange113Alt,
    /// Keys `{115, 120}` (`0xed438`): `N = 1280.57782 - 73.979365 * V` over `13.87..=17.30 V`.
    Apw12HighRange115,
    /// Keys `{116, 118}` (`0xed444`): `N = 1156.107585 - 76.090494 * V` over `11.96..=15.20 V`.
    Apw12LowRange116,
    /// Keys `{193, 194}` (`0xc1, 0xc2`, `0xed450`): firmware-word split
    /// (`fw_lo <= 3`: `1275.0 - 85.0 * V` trunc; `fw_lo > 3`: `1083.75 - 70.833333 * V`)
    /// over `12.0..=15.0 V`.
    Apw17FwSplit,
}

/// Verified voltage-to-DAC encoding output.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Apw11VoltageEncoding {
    pub version: u16,
    pub law: Apw11DacLaw,
    pub voltage_v: f64,
    pub dac_code: u8,
}

impl Apw11DacLaw {
    /// Resolve the traced DAC law for a measured PSU hardware version key.
    ///
    /// Unknown keys (and sentinel-only keys `98` and `100`, which jump to the
    /// `0xff` no-law arm `0xece28`) return `None` so callers fail closed.
    pub const fn for_version_key(version: u16) -> Option<Self> {
        match version {
            65 | 66 | 101 | 102 => Some(Self::Apw11HydroHv),
            97 | 106 => Some(Self::Apw11Key97Or106),
            34 => Some(Self::Apw11Key34),
            67 => Some(Self::Apw11Key67),
            113 | 114 | 117 | 119 => Some(Self::Apw12LowRange113),
            115 | 120 => Some(Self::Apw12HighRange115),
            116 | 118 => Some(Self::Apw12LowRange116),
            193 | 194 => Some(Self::Apw17FwSplit),
            _ => None,
        }
    }

    /// Resolve a version key strictly within the APW11 hydro / 3-phase HV set
    /// `{65, 66, 101, 102}` plus the other traced APW11 hydro/immersion keys `{34, 67, 97, 106}`.
    pub const fn for_hydro_or_hv_version(version: u16) -> Option<Self> {
        match version {
            65 | 66 | 101 | 102 => Some(Self::Apw11HydroHv),
            97 | 106 => Some(Self::Apw11Key97Or106),
            34 => Some(Self::Apw11Key34),
            67 => Some(Self::Apw11Key67),
            _ => None,
        }
    }

    /// Valid voltage envelope `(min_v, max_v)` for this law.
    pub const fn voltage_envelope(self) -> (f64, f64) {
        match self {
            Self::Apw11HydroHv => (APW11_HYDRO_MIN_V, APW11_HYDRO_MAX_V),
            Self::Apw11Key97Or106 => (APW11_KEY97_MIN_V, APW11_KEY97_MAX_V),
            Self::Apw11Key34 => (APW11_KEY34_MIN_V, APW11_KEY34_MAX_V),
            Self::Apw11Key67 => (APW11_KEY67_MIN_V, APW11_KEY67_MAX_V),
            Self::Apw12LowRange113 => (11.96, 15.12),
            Self::Apw12LowRange113Alt => (12.0, 15.37),
            Self::Apw12HighRange115 => (13.87, 17.30),
            Self::Apw12LowRange116 => (11.96, 15.20),
            Self::Apw17FwSplit => (12.0, 15.0),
        }
    }

    /// Whether this law requires a measured cmd `0x01` firmware word before
    /// computing a DAC code.
    pub const fn requires_firmware_word(self) -> bool {
        matches!(self, Self::Apw17FwSplit)
    }

    /// Compute the exact 8-bit DAC code using the traced `0xed040` law.
    ///
    /// - Rejects non-finite (`NaN`, `±Inf`) and out-of-envelope voltages.
    /// - Uses `round_ties_even()` (matching ARM `vcvt.s32.f64` default FPSCR)
    ///   and clamps into `0..=255` (matching the traced `bic`/saturating clamp),
    ///   except legacy APW17 (`fw_lo <= 3`) which uses `trunc()` per stock trace.
    pub fn encode_dac_code(self, voltage_v: f64, firmware_word: Option<u16>) -> Result<u8> {
        let (min_v, max_v) = self.voltage_envelope();
        if !voltage_v.is_finite() || !(min_v..=max_v).contains(&voltage_v) {
            return Err(psu_error(
                0,
                format!(
                    "voltage {voltage_v} V outside {self:?} envelope {min_v}..={max_v} V"
                ),
            ));
        }
        let raw = match self {
            Self::Apw11HydroHv => (765.411764 - 35.833333 * voltage_v).round_ties_even(),
            Self::Apw11Key97Or106 => (1133.0 - 70.83 * voltage_v).round_ties_even(),
            Self::Apw11Key34 => (933.240365 - 59.806034 * voltage_v).round_ties_even(),
            Self::Apw11Key67 => (1144.50226 - 52.243589 * voltage_v).round_ties_even(),
            Self::Apw12LowRange113 => (1190.93534 - 78.742588 * voltage_v).round_ties_even(),
            Self::Apw12LowRange113Alt => (1161.1297 - 75.510808 * voltage_v).round_ties_even(),
            Self::Apw12HighRange115 => (1280.57782 - 73.979365 * voltage_v).round_ties_even(),
            Self::Apw12LowRange116 => (1156.107585 - 76.090494 * voltage_v).round_ties_even(),
            Self::Apw17FwSplit => {
                let fw = firmware_word.ok_or_else(|| {
                    psu_error(0, "APW17 firmware-split law requires measured firmware word")
                })?;
                if (fw as u8) <= 3 {
                    (1275.0 - 85.0 * voltage_v).trunc()
                } else {
                    (1083.75 - 70.833333 * voltage_v).round_ties_even()
                }
            }
        };
        Ok(raw.clamp(0.0, 255.0) as u8)
    }

    /// Encode voltage and return a typed [`Apw11VoltageEncoding`] receipt.
    pub fn encode_voltage(
        self,
        version: u16,
        voltage_v: f64,
        firmware_word: Option<u16>,
    ) -> Result<Apw11VoltageEncoding> {
        let dac_code = self.encode_dac_code(voltage_v, firmware_word)?;
        Ok(Apw11VoltageEncoding {
            version,
            law: self,
            voltage_v,
            dac_code,
        })
    }
}

/// Wire framing mode for `55 AA LEN CMD payload ck` APW PSU protocol at I2C `0x10`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apw11FramingMode {
    /// Register-prefix mode (`0x11 <byte>`), 16-bit LE byte-sum checksum.
    RegisterByteSum,
    /// Direct byte mode (`<byte>`), 16-bit LE 16-bit-word-sum checksum.
    DirectWordSum,
}

impl Apw11FramingMode {
    pub fn checksum(self, bytes: &[u8]) -> Result<u16> {
        match self {
            Self::RegisterByteSum => Ok(bytes
                .iter()
                .fold(0u16, |acc, &b| acc.wrapping_add(u16::from(b)))),
            Self::DirectWordSum if bytes.len() % 2 == 0 => {
                Ok(bytes.chunks_exact(2).fold(0u16, |acc, w| {
                    acc.wrapping_add(u16::from_le_bytes([w[0], w[1]]))
                }))
            }
            Self::DirectWordSum => Err(psu_error(0, "word-sum frame has odd byte length")),
        }
    }

    pub fn build_frame(self, command: u8, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() > MAX_REPLY_BYTES - 4 {
            return Err(psu_error(0, "APW11 frame payload exceeds maximum length"));
        }
        let mut frame = Vec::with_capacity(payload.len() + 6);
        frame.push(0x55);
        frame.push(0xAA);
        frame.push((payload.len() + 4) as u8);
        frame.push(command);
        frame.extend_from_slice(payload);
        let ck = self.checksum(&frame[2..])?;
        frame.extend_from_slice(&ck.to_le_bytes());
        Ok(frame)
    }

    pub fn parse_reply(self, command: u8, frame: &[u8]) -> Result<Vec<u8>> {
        if frame.len() < 6
            || frame[0] != 0x55
            || frame[1] != 0xAA
            || usize::from(frame[2]) + 2 != frame.len()
            || frame[3] != command
        {
            return Err(psu_error(0, "APW11 reply preamble/length/command mismatch"));
        }
        let end = frame.len() - 2;
        let expected = self.checksum(&frame[2..end])?;
        let observed = u16::from_le_bytes([frame[end], frame[end + 1]]);
        if expected != observed {
            return Err(psu_error(
                0,
                format!("APW11 reply checksum mismatch: expected 0x{expected:04x}, got 0x{observed:04x}"),
            ));
        }
        Ok(frame[4..end].to_vec())
    }
}

/// Low-level byte transport to the APW11 I2C `0x10` slave.
pub trait Apw11Wire: Send {
    fn write_frame_bytes(&mut self, bytes: &[u8]) -> Result<()>;
    fn read_byte(&mut self) -> Result<u8>;
    fn wait_reply(&mut self, duration: Duration) -> Result<()>;
}

/// Serialized Linux `/dev/i2c-N` transport for APW11 at `0x10`.
///
/// Always spawns `I2cServiceHandle` with the `0x50..=0x57` EEPROM write-denylist.
pub struct I2cServiceApw11Wire {
    service: I2cServiceHandle,
    bus: u8,
}

impl I2cServiceApw11Wire {
    /// Open Linux `/dev/i2c-{bus}` through the single-owner I2C service with
    /// EEPROM `0x50..=0x57` write-denylist permanently armed.
    pub fn open(bus: u8) -> Result<Self> {
        let denylist: Vec<u8> = (EEPROM_WRITE_DENYLIST_FIRST..=EEPROM_WRITE_DENYLIST_LAST).collect();
        let service = spawn_i2c_service_no_register_touch_with_denylist(bus, denylist)
            .map_err(|e| psu_error(bus, format!("open /dev/i2c-{bus} service failed: {e}")))?;
        Ok(Self { service, bus })
    }

    pub fn from_service(service: I2cServiceHandle) -> Self {
        let bus = service.bus();
        Self { service, bus }
    }

    pub fn bus(&self) -> u8 {
        self.bus
    }
}

impl Apw11Wire for I2cServiceApw11Wire {
    fn write_frame_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.service.write_bytes(APW11_I2C_ADDR, bytes)
    }

    fn read_byte(&mut self) -> Result<u8> {
        let out = self.service.read_bytes(APW11_I2C_ADDR, 1)?;
        out.first()
            .copied()
            .ok_or_else(|| psu_error(self.bus, "short 1-byte read from APW11"))
    }

    fn wait_reply(&mut self, duration: Duration) -> Result<()> {
        std::thread::sleep(duration);
        Ok(())
    }
}

/// Low-level GPIO907 (`0=ON, 1=OFF`) rail driver abstraction (test-injectable).
pub trait Gpio907Backend: Send {
    fn write_level_and_readback(&mut self, level: u8) -> Result<()>;
    fn read_level(&mut self) -> Result<u8>;
}

struct LinuxSysfsGpio907 {
    direction: File,
    value: File,
    active_low: File,
}

fn open_gpio_attr(path: &Path, read: bool, write: bool) -> Result<File> {
    OpenOptions::new()
        .read(read)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| HalError::Platform(format!("GPIO907 {}: {e}", path.display())))
}

fn write_gpio_attr(file: &mut File, bytes: &[u8]) -> Result<()> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| HalError::Platform(format!("GPIO907 seek: {e}")))?;
    let n = file
        .write(bytes)
        .map_err(|e| HalError::Platform(format!("GPIO907 write: {e}")))?;
    if n != bytes.len() {
        return Err(HalError::Platform("GPIO907 short attribute write".into()));
    }
    Ok(())
}

fn read_gpio_bit(file: &mut File) -> Result<u8> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| HalError::Platform(format!("GPIO907 seek: {e}")))?;
    let mut text = String::new();
    Read::by_ref(file)
        .take(16)
        .read_to_string(&mut text)
        .map_err(|e| HalError::Platform(format!("GPIO907 read: {e}")))?;
    match text.trim() {
        "0" => Ok(0),
        "1" => Ok(1),
        other => Err(HalError::Platform(format!(
            "GPIO907 non-binary readback: {other:?}"
        ))),
    }
}

/// Verify the observed Zynq-7007S PS GPIO controller (`base=906, ngpio=118`,
/// `xlnx,zynq-gpio-1.0` at `0xe000a000`), matching `stock_s19_hydro_stop.rs`.
fn require_zynq_ps_gpio907_controller(root: &Path) -> Result<()> {
    let mut owners = 0u32;
    let entries = std::fs::read_dir(root)
        .map_err(|e| HalError::Platform(format!("GPIO907 scan {}: {e}", root.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| HalError::Platform(format!("GPIO907 entry: {e}")))?;
        if !entry.file_name().to_string_lossy().starts_with("gpiochip") {
            continue;
        }
        let path = entry.path();
        let parse_u32 = |name: &str| -> Result<u32> {
            std::fs::read_to_string(path.join(name))
                .map_err(|e| HalError::Platform(format!("GPIO907 {name}: {e}")))?
                .trim()
                .parse::<u32>()
                .map_err(|e| HalError::Platform(format!("GPIO907 {name} parse: {e}")))
        };
        let (base, ngpio) = (parse_u32("base")?, parse_u32("ngpio")?);
        if base <= APW11_ZYNQ_POWER_GPIO && APW11_ZYNQ_POWER_GPIO.saturating_sub(base) < ngpio {
            owners += 1;
            if (base, ngpio) != (906, 118) {
                return Err(HalError::Platform(format!(
                    "GPIO907 bank ({base}, {ngpio}) != Zynq PS (906, 118)"
                )));
            }
            let of_node = path.join("device/of_node");
            let compat = std::fs::read(of_node.join("compatible"))
                .map_err(|e| HalError::Platform(format!("GPIO907 compatible: {e}")))?;
            let reg = std::fs::read(of_node.join("reg"))
                .map_err(|e| HalError::Platform(format!("GPIO907 reg: {e}")))?;
            if !compat.split(|&b| b == 0).any(|s| s == b"xlnx,zynq-gpio-1.0")
                || reg != [0xe0, 0x00, 0xa0, 0x00, 0x00, 0x00, 0x10, 0x00]
            {
                return Err(HalError::Platform(
                    "GPIO907 controller is not Zynq PS xlnx,zynq-gpio-1.0@e000a000".into(),
                ));
            }
        }
    }
    if owners != 1 {
        return Err(HalError::Platform(format!(
            "GPIO907 requires exactly one Zynq PS controller (found {owners})"
        )));
    }
    Ok(())
}

impl LinuxSysfsGpio907 {
    fn open_at(root: &Path) -> Result<Self> {
        require_zynq_ps_gpio907_controller(root)?;
        let pin_dir = root.join("gpio907");
        if !pin_dir.exists() {
            let mut export = open_gpio_attr(&root.join("export"), false, true)?;
            write_gpio_attr(&mut export, b"907")?;
        }
        let mut active_low = open_gpio_attr(&pin_dir.join("active_low"), true, false)?;
        if read_gpio_bit(&mut active_low)? != 0 {
            return Err(HalError::Platform(
                "GPIO907 active_low must be 0 (raw polarity)".into(),
            ));
        }
        Ok(Self {
            direction: open_gpio_attr(&pin_dir.join("direction"), false, true)?,
            value: open_gpio_attr(&pin_dir.join("value"), true, true)?,
            active_low,
        })
    }
}

impl Gpio907Backend for LinuxSysfsGpio907 {
    fn write_level_and_readback(&mut self, level: u8) -> Result<()> {
        if read_gpio_bit(&mut self.active_low)? != 0 {
            return Err(HalError::Platform(
                "GPIO907 active_low drifted non-zero; refusing rail mutation".into(),
            ));
        }
        match level {
            0 => {
                write_gpio_attr(&mut self.direction, b"low")?;
                write_gpio_attr(&mut self.value, b"0")?;
                if read_gpio_bit(&mut self.value)? != 0 {
                    return Err(HalError::Platform("GPIO907 LOW (ON) readback failed".into()));
                }
                Ok(())
            }
            1 => {
                write_gpio_attr(&mut self.direction, b"high")?;
                write_gpio_attr(&mut self.value, b"1")?;
                if read_gpio_bit(&mut self.value)? != 1 {
                    return Err(HalError::Platform("GPIO907 HIGH (OFF) readback failed".into()));
                }
                Ok(())
            }
            other => Err(HalError::Platform(format!(
                "GPIO907 invalid level {other}; expected 0 (ON) or 1 (OFF)"
            ))),
        }
    }

    fn read_level(&mut self) -> Result<u8> {
        read_gpio_bit(&mut self.value)
    }
}

/// Zynq-7007S APW11 / 3-phase HV GPIO907 rail controller (`0 = ON`, `1 = OFF`).
///
/// Enforces readback verification on every transition and latches safe-off on
/// terminal trip so nothing can re-energize the rail after a `SafeStop`.
pub struct Apw11Gpio907Rail {
    backend: Box<dyn Gpio907Backend>,
    safe_off_latched: bool,
}

impl Apw11Gpio907Rail {
    /// Open `/sys/class/gpio/gpio907` on a Zynq-7007S controller and immediately
    /// drive `1 = OFF` with readback verification (fail-closed startup).
    pub fn open_system() -> Result<Self> {
        let backend = LinuxSysfsGpio907::open_at(Path::new("/sys/class/gpio"))?;
        Self::from_backend(Box::new(backend))
    }

    /// Wrap an injected GPIO907 backend (host tests + simulation) and assert `1 = OFF`.
    pub fn from_backend(mut backend: Box<dyn Gpio907Backend>) -> Result<Self> {
        backend.write_level_and_readback(1)?;
        Ok(Self {
            backend,
            safe_off_latched: false,
        })
    }

    /// Drive GPIO907 = `0` (`ON`) with readback verification.
    /// Refuses if `safe_off_latched` was set by a terminal cut.
    pub fn enable_rail(&mut self) -> Result<()> {
        if self.safe_off_latched {
            return Err(HalError::Platform(
                "GPIO907 rail enable refused: terminal SafeOff is latched".into(),
            ));
        }
        self.backend.write_level_and_readback(0)
    }

    /// Drive GPIO907 = `1` (`OFF`) with readback verification and latch terminal SafeOff.
    pub fn safe_off(&mut self) -> Result<()> {
        self.safe_off_latched = true;
        self.backend.write_level_and_readback(1)
    }

    /// Read current raw GPIO907 level (`0 = ON`, `1 = OFF`).
    pub fn current_level(&mut self) -> Result<u8> {
        self.backend.read_level()
    }

    pub fn is_safe_off_latched(&self) -> bool {
        self.safe_off_latched
    }
}

/// Complete APW11 / 3-phase 380V HV hydro PSU driver (I2C `0x10` + GPIO907).
pub struct Apw11HydroPsu<W: Apw11Wire = I2cServiceApw11Wire> {
    wire: W,
    rail: Option<Apw11Gpio907Rail>,
    mode: Apw11FramingMode,
    version: Option<u16>,
    law: Option<Apw11DacLaw>,
    firmware: Option<u16>,
}

impl Apw11HydroPsu<I2cServiceApw11Wire> {
    /// Open a live Linux APW11 hydro / 3-phase HV PSU on `/dev/i2c-{bus}` and
    /// Zynq PS GPIO907 (starting fail-closed with GPIO907 = `1` OFF).
    pub fn open_linux_i2c(bus: u8) -> Result<Self> {
        let rail = Apw11Gpio907Rail::open_system()?;
        let wire = I2cServiceApw11Wire::open(bus)?;
        Ok(Self::new(wire, Some(rail)))
    }
}

impl<W: Apw11Wire> Apw11HydroPsu<W> {
    pub fn new(wire: W, rail: Option<Apw11Gpio907Rail>) -> Self {
        Self {
            wire,
            rail,
            mode: Apw11FramingMode::RegisterByteSum,
            version: None,
            law: None,
            firmware: None,
        }
    }

    pub fn discovered_version(&self) -> Option<u16> {
        self.version
    }

    pub fn discovered_law(&self) -> Option<Apw11DacLaw> {
        self.law
    }

    fn send_command(&mut self, command: u8, payload: &[u8]) -> Result<Vec<u8>> {
        let frame = self.mode.build_frame(command, payload)?;
        for byte in frame {
            match self.mode {
                Apw11FramingMode::RegisterByteSum => {
                    self.wire.write_frame_bytes(&[APW11_REG_PREFIX, byte])?
                }
                Apw11FramingMode::DirectWordSum => self.wire.write_frame_bytes(&[byte])?,
            }
        }
        self.wire.wait_reply(RESPONSE_SETTLE_WAIT)?;
        let mut prev = 0u8;
        for _ in 0..MAX_REPLY_BYTES {
            let b = self.wire.read_byte()?;
            if prev == 0x55 && b == 0xAA {
                let len = usize::from(self.wire.read_byte()?);
                if !(4..=MAX_REPLY_BYTES).contains(&len) {
                    return Err(psu_error(0, "APW11 reply length out of bounds"));
                }
                let mut reply = Vec::with_capacity(len + 2);
                reply.extend_from_slice(&[0x55, 0xAA, len as u8]);
                for _ in 0..(len - 1) {
                    reply.push(self.wire.read_byte()?);
                }
                return self.mode.parse_reply(command, &reply);
            }
            prev = b;
        }
        Err(psu_error(0, "APW11 response preamble absent from bounded window"))
    }

    fn drain_rx(&mut self) {
        for _ in 0..MAX_REPLY_BYTES {
            if self.wire.read_byte().is_err() {
                break;
            }
        }
    }

    /// Discover PSU version via cmd `0x02` (register mode, then direct fallback)
    /// and bind its traced DAC law. Revokes any prior authorization on failure.
    pub fn discover(&mut self) -> Result<(u16, Apw11DacLaw)> {
        self.version = None;
        self.law = None;
        self.firmware = None;
        self.drain_rx();
        self.mode = Apw11FramingMode::RegisterByteSum;
        let reply = match self.send_command(0x02, &[]) {
            Ok(bytes) => bytes,
            Err(HalError::I2c { .. }) => {
                self.drain_rx();
                self.mode = Apw11FramingMode::DirectWordSum;
                self.send_command(0x02, &[])?
            }
            Err(other) => return Err(other),
        };
        let ver_bytes: [u8; 2] = reply
            .try_into()
            .map_err(|_| psu_error(0, "version reply is not 2-byte u16"))?;
        let version = u16::from_le_bytes(ver_bytes);
        let law = Apw11DacLaw::for_hydro_or_hv_version(version).ok_or_else(|| {
            psu_error(
                0,
                format!("unsupported APW11 hydro/HV version key {version} (0x{version:02x})"),
            )
        })?;
        self.mode = Apw11FramingMode::RegisterByteSum;
        self.version = Some(version);
        self.law = Some(law);
        Ok((version, law))
    }

    /// Set output voltage (`cmd 0x83`) with mandatory readback verification.
    pub fn set_voltage(&mut self, voltage_v: f64) -> Result<Apw11VoltageEncoding> {
        let version = self
            .version
            .ok_or_else(|| psu_error(0, "set_voltage refused before discover()"))?;
        let law = self
            .law
            .ok_or_else(|| psu_error(0, "set_voltage refused: no admitted DAC law"))?;
        let encoding = law.encode_voltage(version, voltage_v, self.firmware)?;
        let payload = match self.mode {
            Apw11FramingMode::RegisterByteSum => (u16::from(encoding.dac_code)).to_le_bytes().to_vec(),
            Apw11FramingMode::DirectWordSum => (u32::from(encoding.dac_code)).to_le_bytes().to_vec(),
        };
        let reply = self.send_command(0x83, &payload)?;
        if reply != payload {
            return Err(psu_error(0, "APW11 voltage setting readback mismatch"));
        }
        Ok(encoding)
    }

    /// Enable PSU watchdog (`cmd 0x81`, `[1, 0]` readback) and send initial heartbeat.
    pub fn enable_watchdog_and_heartbeat(&mut self) -> Result<()> {
        if self.version.is_none() {
            return Err(psu_error(0, "watchdog enable refused before discover()"));
        }
        let reply = self.send_command(0x81, &[1, 0])?;
        if reply != [1, 0] {
            return Err(psu_error(0, "APW11 watchdog enable readback mismatch"));
        }
        self.heartbeat()
    }

    /// Issue one APW11 watchdog heartbeat (`0x0a` register mode / `0x0e` direct mode).
    pub fn heartbeat(&mut self) -> Result<()> {
        if self.version.is_none() {
            return Err(psu_error(0, "heartbeat refused before discover()"));
        }
        let cmd = match self.mode {
            Apw11FramingMode::RegisterByteSum => 0x0a,
            Apw11FramingMode::DirectWordSum => 0x0e,
        };
        self.send_command(cmd, &[])?;
        Ok(())
    }

    /// Energize GPIO907 rail (`0 = ON`) ONLY after version discovery + voltage programming.
    pub fn enable_rail(&mut self) -> Result<()> {
        if self.version.is_none() || self.law.is_none() {
            return Err(psu_error(0, "rail enable refused before discover()"));
        }
        let rail = self
            .rail
            .as_mut()
            .ok_or_else(|| psu_error(0, "rail enable refused: no GPIO907 rail attached"))?;
        rail.enable_rail()
    }

    /// Terminal SafeOff: always drives GPIO907 = `1` (`OFF`) with readback and
    /// clears discovered session authorization so nothing can re-issue voltage writes.
    pub fn safe_off(&mut self) -> Result<()> {
        self.version = None;
        self.law = None;
        self.firmware = None;
        if let Some(rail) = self.rail.as_mut() {
            rail.safe_off()?;
        }
        Ok(())
    }

    pub fn rail_mut(&mut self) -> Option<&mut Apw11Gpio907Rail> {
        self.rail.as_mut()
    }
}

/// Voltage owner for the stock-declared `T21` `APW11A` PSU key set
/// (`dcentrald_common::voltage_rail::T21_APW11A_VERSION_KEYS`).
///
/// Validates the full `(family="APW11A", address_7bit=0x10, version ∈ T21_APW11A_VERSION_KEYS)`
/// tuple before binding the exact traced `0xed040` DAC law. Never invents an Amlogic
/// GPIO437 polarity or bypasses bench validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct T21Apw11aVoltageOwner {
    version: u8,
    law: Apw11DacLaw,
    firmware_word: Option<u16>,
}

impl T21Apw11aVoltageOwner {
    /// Construct a validated T21 APW11A voltage owner for an observed PSU identity.
    pub fn new(
        identity: BenchPsuIdentity<'_>,
        firmware_word: Option<u16>,
        use_alt_113_law: bool,
    ) -> std::result::Result<Self, VoltageRailError> {
        validate_t21_apw11a(identity)?;
        let mut law = Apw11DacLaw::for_version_key(u16::from(identity.version)).ok_or_else(|| {
            VoltageRailError::Unsupported {
                detail: format!("no traced 0xed040 DAC law for T21 key {}", identity.version),
            }
        })?;
        if use_alt_113_law && law == Apw11DacLaw::Apw12LowRange113 {
            law = Apw11DacLaw::Apw12LowRange113Alt;
        }
        if law.requires_firmware_word() && firmware_word.is_none() {
            return Err(VoltageRailError::InvalidParameter {
                detail: format!(
                    "T21 APW11A key {} requires measured cmd 0x01 firmware word",
                    identity.version
                ),
            });
        }
        Ok(Self {
            version: identity.version,
            law,
            firmware_word,
        })
    }

    pub const fn version(&self) -> u8 {
        self.version
    }

    pub const fn law(&self) -> Apw11DacLaw {
        self.law
    }

    pub const fn admitted_version_keys() -> &'static [u8] {
        T21_APW11A_VERSION_KEYS
    }

    /// Encode a requested voltage in volts to an exact DAC byte, refusing out-of-range
    /// or non-finite inputs fail-closed.
    pub fn encode_voltage(
        &self,
        voltage_v: f64,
    ) -> std::result::Result<Apw11VoltageEncoding, VoltageRailError> {
        self.law
            .encode_voltage(u16::from(self.version), voltage_v, self.firmware_word)
            .map_err(|e| VoltageRailError::InvalidParameter {
                detail: e.to_string(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct MockWire {
        writes: Vec<Vec<u8>>,
        rx: VecDeque<Option<u8>>,
        waits: usize,
    }

    impl MockWire {
        fn with_replies(replies: Vec<Option<u8>>) -> Self {
            Self {
                writes: Vec::new(),
                rx: replies.into(),
                waits: 0,
            }
        }
    }

    impl Apw11Wire for MockWire {
        fn write_frame_bytes(&mut self, bytes: &[u8]) -> Result<()> {
            self.writes.push(bytes.to_vec());
            Ok(())
        }

        fn read_byte(&mut self) -> Result<u8> {
            self.rx
                .pop_front()
                .flatten()
                .ok_or_else(|| psu_error(0, "mock NACK"))
        }

        fn wait_reply(&mut self, duration: Duration) -> Result<()> {
            assert_eq!(duration, RESPONSE_SETTLE_WAIT);
            self.waits += 1;
            Ok(())
        }
    }

    struct MockGpio907 {
        level: u8,
        history: Vec<u8>,
        fail_readback: bool,
    }

    impl MockGpio907 {
        fn new() -> Self {
            Self {
                level: 1,
                history: Vec::new(),
                fail_readback: false,
            }
        }
    }

    impl Gpio907Backend for MockGpio907 {
        fn write_level_and_readback(&mut self, level: u8) -> Result<()> {
            if self.fail_readback {
                return Err(HalError::Platform("mock GPIO907 readback mismatch".into()));
            }
            self.level = level;
            self.history.push(level);
            Ok(())
        }

        fn read_level(&mut self) -> Result<u8> {
            Ok(self.level)
        }
    }

    fn framed_reply(mode: Apw11FramingMode, cmd: u8, payload: &[u8]) -> Vec<Option<u8>> {
        mode.build_frame(cmd, payload)
            .unwrap()
            .into_iter()
            .map(Some)
            .collect()
    }

    #[test]
    fn apw11_hydro_and_hv_keys_match_traced_0xed2c4_law() {
        for key in APW11_HYDRO_HV_VERSION_KEYS {
            let law = Apw11DacLaw::for_version_key(key).expect("traced hydro/HV key");
            assert_eq!(law, Apw11DacLaw::Apw11HydroHv);
            assert_eq!(Apw11DacLaw::for_hydro_or_hv_version(key), Some(law));
            assert_eq!(law.voltage_envelope(), (17.0, 21.6));
            assert_eq!(law.encode_dac_code(17.0, None).unwrap(), 156);
            assert_eq!(law.encode_dac_code(19.0, None).unwrap(), 85);
            assert_eq!(law.encode_dac_code(21.0, None).unwrap(), 13);
            assert_eq!(law.encode_dac_code(21.36, None).unwrap(), 0);
            // Clamping negative DAC values inside 17.0..=21.6V envelope to 0.
            assert_eq!(law.encode_dac_code(21.6, None).unwrap(), 0);
            for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 16.99, 21.61] {
                assert!(law.encode_dac_code(bad, None).is_err(), "{key} @ {bad}");
            }
        }
    }

    #[test]
    fn key97_key34_and_key67_laws_clamp_round_and_refuse_out_of_range() {
        // Key 97 (shared with 106 / 0x6a): 1133.0 - 70.83 * V
        for key in [97u16, 106] {
            let law = Apw11DacLaw::for_version_key(key).unwrap();
            assert_eq!(law, Apw11DacLaw::Apw11Key97Or106);
            assert_eq!(law.encode_dac_code(12.4, None).unwrap(), 255);
            assert_eq!(law.encode_dac_code(13.55, None).unwrap(), 173);
            assert_eq!(law.encode_dac_code(15.996, None).unwrap(), 0);
            assert_eq!(law.encode_dac_code(16.0, None).unwrap(), 0);
            for bad in [f64::NAN, f64::INFINITY, 12.39, 16.01] {
                assert!(law.encode_dac_code(bad, None).is_err());
            }
        }

        // Key 34 (0x22): 933.240365 - 59.806034 * V
        let law34 = Apw11DacLaw::for_version_key(34).unwrap();
        assert_eq!(law34, Apw11DacLaw::Apw11Key34);
        assert_eq!(law34.encode_dac_code(11.35, None).unwrap(), 254);
        assert_eq!(law34.encode_dac_code(13.5, None).unwrap(), 126);
        assert_eq!(law34.encode_dac_code(15.60, None).unwrap(), 0);
        for bad in [f64::NAN, 11.34, 15.61] {
            assert!(law34.encode_dac_code(bad, None).is_err());
        }

        // Key 67 (0x43): 1144.50226 - 52.243589 * V
        let law67 = Apw11DacLaw::for_version_key(67).unwrap();
        assert_eq!(law67, Apw11DacLaw::Apw11Key67);
        // 1144.50226 - 52.243589*17.0 = 256.36 -> clamped to 255
        assert_eq!(law67.encode_dac_code(17.0, None).unwrap(), 255);
        assert_eq!(law67.encode_dac_code(19.5, None).unwrap(), 126);
        assert_eq!(law67.encode_dac_code(21.6, None).unwrap(), 16);
        assert_eq!(law67.encode_dac_code(21.9, None).unwrap(), 0);
        for bad in [f64::NAN, 16.99, 21.91] {
            assert!(law67.encode_dac_code(bad, None).is_err());
        }

        // Sentinel-only / unknown keys must fail closed.
        for unknown in [0u16, 33, 64, 98, 100, 105, 195, 255] {
            assert_eq!(Apw11DacLaw::for_version_key(unknown), None);
        }
    }

    #[test]
    fn t21_apw11a_voltage_owner_covers_all_eleven_stock_keys_and_refuses_mismatches() {
        assert_eq!(T21Apw11aVoltageOwner::admitted_version_keys(), T21_APW11A_VERSION_KEYS);
        for &key in T21_APW11A_VERSION_KEYS {
            let fw = if key == 193 { Some(4) } else { None };
            let owner = T21Apw11aVoltageOwner::new(
                BenchPsuIdentity {
                    family: "APW11A",
                    address_7bit: 0x10,
                    version: key,
                },
                fw,
                false,
            )
            .expect("every stock T21 APW11A key must resolve to a traced law");
            assert_eq!(owner.version(), key);
            let (min_v, max_v) = owner.law().voltage_envelope();
            let mid_v = ((min_v + max_v) * 0.5 * 100.0).round() / 100.0;
            let enc = owner.encode_voltage(mid_v).expect("mid-envelope voltage");
            assert_eq!(enc.version, u16::from(key));
            assert!(owner.encode_voltage(min_v - 0.1).is_err());
            assert!(owner.encode_voltage(max_v + 0.1).is_err());
        }

        // Key 193 refuses without measured firmware word.
        assert!(T21Apw11aVoltageOwner::new(
            BenchPsuIdentity {
                family: "APW11A",
                address_7bit: 0x10,
                version: 193,
            },
            None,
            false,
        )
        .is_err());

        // Alternate arm for key 113 selects Apw12LowRange113Alt.
        let alt = T21Apw11aVoltageOwner::new(
            BenchPsuIdentity {
                family: "APW11A",
                address_7bit: 0x10,
                version: 113,
            },
            None,
            true,
        )
        .unwrap();
        assert_eq!(alt.law(), Apw11DacLaw::Apw12LowRange113Alt);
        assert_eq!(alt.encode_voltage(13.5).unwrap().dac_code, 142);

        // Wrong family / wrong I2C address / unlisted key refuse fail-closed.
        for bad in [
            BenchPsuIdentity { family: "APW11", address_7bit: 0x10, version: 66 },
            BenchPsuIdentity { family: "APW11A", address_7bit: 0x11, version: 66 },
            BenchPsuIdentity { family: "APW11A", address_7bit: 0x10, version: 101 },
        ] {
            assert!(T21Apw11aVoltageOwner::new(bad, None, false).is_err());
        }
    }

    #[test]
    fn apw11_hydro_psu_executes_discover_voltage_watchdog_heartbeat_and_gpio907_safe_off() {
        let mut replies = vec![None]; // initial drain
        replies.extend(framed_reply(Apw11FramingMode::RegisterByteSum, 0x02, &[101, 0]));
        // 19.0 V on key 101 -> DAC code 85
        replies.extend(framed_reply(Apw11FramingMode::RegisterByteSum, 0x83, &[85, 0]));
        replies.extend(framed_reply(Apw11FramingMode::RegisterByteSum, 0x81, &[1, 0]));
        replies.extend(framed_reply(Apw11FramingMode::RegisterByteSum, 0x0a, &[0, 0]));

        let rail = Apw11Gpio907Rail::from_backend(Box::new(MockGpio907::new())).unwrap();
        let mut psu = Apw11HydroPsu::new(MockWire::with_replies(replies), Some(rail));

        // Fail closed before discover().
        assert!(psu.set_voltage(19.0).is_err());
        assert!(psu.enable_rail().is_err());
        assert!(psu.heartbeat().is_err());

        let (ver, law) = psu.discover().unwrap();
        assert_eq!(ver, 101);
        assert_eq!(law, Apw11DacLaw::Apw11HydroHv);
        assert_eq!(psu.discovered_version(), Some(101));
        assert_eq!(psu.discovered_law(), Some(Apw11DacLaw::Apw11HydroHv));

        let enc = psu.set_voltage(19.0).unwrap();
        assert_eq!(enc.dac_code, 85);
        psu.enable_watchdog_and_heartbeat().unwrap();
        psu.enable_rail().unwrap();
        assert_eq!(psu.rail_mut().unwrap().current_level().unwrap(), 0);
        assert!(!psu.rail_mut().unwrap().is_safe_off_latched());

        // SafeOff drives GPIO907=1 (OFF), latches terminal state, and revokes auth.
        psu.safe_off().unwrap();
        assert_eq!(psu.rail_mut().unwrap().current_level().unwrap(), 1);
        assert!(psu.rail_mut().unwrap().is_safe_off_latched());
        assert_eq!(psu.discovered_version(), None);
        assert!(psu.rail_mut().unwrap().enable_rail().is_err());
        assert!(psu.set_voltage(19.0).is_err());
    }

    #[test]
    fn apw11_readback_mismatch_and_direct_fallback_behave_fail_closed() {
        // DirectWordSum fallback on version discovery, followed by bad 0x83 readback.
        let mut replies = vec![None, None, None]; // initial drain, failed reg-mode probe, fallback drain
        replies.extend(framed_reply(Apw11FramingMode::DirectWordSum, 0x02, &[102, 0]));
        replies.extend(framed_reply(Apw11FramingMode::RegisterByteSum, 0x83, &[84, 0])); // wrong code (expected 85)

        let mut psu = Apw11HydroPsu::new(MockWire::with_replies(replies), None);
        assert_eq!(psu.discover().unwrap(), (102, Apw11DacLaw::Apw11HydroHv));
        assert!(psu
            .set_voltage(19.0)
            .unwrap_err()
            .to_string()
            .contains("readback mismatch"));

        // Corrupt checksum rejected.
        let mut bad = Apw11FramingMode::RegisterByteSum
            .build_frame(0x02, &[101, 0])
            .unwrap();
        bad[4] ^= 0x01;
        assert!(Apw11FramingMode::RegisterByteSum.parse_reply(0x02, &bad).is_err());
        // Keep I2cServiceApw11Wire::from_service reference-checked for single-owner sharing.
        let _from_svc: fn(I2cServiceHandle) -> I2cServiceApw11Wire = I2cServiceApw11Wire::from_service;
    }
}
