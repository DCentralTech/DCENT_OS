//! Real hydro coolant-sensor acquisition sources — the four §2.3 driver
//! classes of the hydro/immersion cooling-custody platform (round-5 lane
//! L-O, HYDRO-PLATFORM-DESIGN §2.3): A (PIC relay), B (direct LM75A),
//! C (bus switch), D (law-only).
//!
//! These are HAL-side acquisition drivers: they speak the bus, not the
//! law. The CUSTODY side (`dcentrald-thermal::hydro_owner` +
//! `HydroSensorSource`) consumes their passes; the daemon-side adapter
//! that bridges a pass into `HydroSensorReadings` is the wave-3 wiring
//! (design §4.1). Every class keys off the §1.5 census
//! (`dcentrald_common::hydro_cooling_feedback::HYDRO_SENSOR_CENSUS`) —
//! the acquisition never invents a channel the roster does not carry.
//!
//! # Fail-closed posture (the honest negatives, §1.4 / §9)
//!
//! - **Class A per-chain reads refuse**: the held bytes prove the
//!   OPERATION NAME (`read_sensor_on_pic` — strings in every held hydro
//!   bmminer G1+) but NOT the PIC1704 sensor-path command framing; the
//!   framing is ◆ bench/sim-pinned from the held jigs, never assumed. The
//!   ctrlboard pair on class-A rows IS direct control-board I²C and is
//!   served through the class-B reader.
//! - **Class C live acquisition requires an exclusive transport bound to
//!   the exact controller and chain.** The FR-1.42 S21e sweep can be
//!   replayed through an injected transport in `s21e_switch`. The
//!   February 2025 S21+ Hydro Cvitek read can be replayed from captured
//!   Linux transfer results in `s21plus_cvitek`.
//! - **No leak/pressure/flow-meter sensor exists in any held hydro
//!   artifact** — leak custody is the owner's external-interlock ingest
//!   (`CutoffCause::ExternalTrip`), never an invented channel.
//!
//! The existing hardware sources run read-only over the I²C surface; hydro sensor
//! addresses live in 0x48-0x4C/0x98 space while EEPROMs sit at 0x50+ —
//! the HAL's 0x50..=0x57 write-denylist composition is unchanged (and
//! these sources never write).

use crate::i2c::{spawn_i2c_service_no_register_touch_with_denylist, I2cServiceHandle};
use dcentrald_common::hydro_cooling_feedback::{
    HydroSensorAccess, HydroSensorCensus, HydroSensorChip,
};
use std::time::{Duration, Instant};

pub use crate::psu_apw11_hydro;

pub mod s21e_switch;
pub mod s21plus_cvitek;

const EEPROM_WRITE_DENY_FIRST: u8 = 0x50;
const EEPROM_WRITE_DENY_LAST: u8 = 0x57;
const PIC1704_DEFAULT_I2C_ADDR: u8 = 0x20;
const LM75_SERVICE_TIMEOUT: Duration = Duration::from_millis(250);

/// True iff `addr` lies in the write-protected AT24C hashboard EEPROM space `0x50..=0x57`.
pub const fn is_eeprom_protected_addr(addr: u8) -> bool {
    addr >= EEPROM_WRITE_DENY_FIRST && addr <= EEPROM_WRITE_DENY_LAST
}

/// Which §2.3 acquisition class a source is (diagnostics + refusal labels).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydroSourceClass {
    /// A — chain PIC1704 sensor-path + ctrlboard direct pair.
    Pic,
    /// B — control-board `/dev/i2c` direct LM75A (zynq `ps7_i2c@e0005000`;
    /// AML `i2c@1e000`).
    DirectLm75,
    /// C — bus-switch segment select then per-segment LM75A.
    BusSwitch,
    /// D — law-only (no sensors declared; the S9 G0 row).
    LawOnly,
}

/// One successful raw temperature acquisition from a roster slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HydroRawSample {
    pub chip: HydroSensorChip,
    pub i2c_addr: u8,
    pub temp_c: i16,
}

/// Why an acquisition refused / failed. `Unproven` is the fail-closed
/// posture for every law the held bytes do not carry (◆ bench residuals).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydroSourceError {
    /// The bus answered NAK / timed out / short-read at this address.
    Bus { addr: u8, detail: &'static str },
    /// The acquisition law is Unproven (bench-pinned residual): the
    /// source refuses rather than assume framing.
    Unproven { class: HydroSourceClass, what: &'static str },
}

impl std::fmt::Display for HydroSourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HydroSourceError::Bus { addr, detail } => {
                write!(f, "hydro sensor bus error at 0x{addr:02X}: {detail}")
            }
            HydroSourceError::Unproven { class, what } => {
                write!(f, "hydro source class {class:?} unproven: {what} (bench-pinned; fail closed)")
            }
        }
    }
}

impl std::error::Error for HydroSourceError {}

/// One acquisition pass: the channels that answered and the per-slot
/// errors for those that did not (honest-None at the HAL boundary — an
/// absent channel is an error entry, never a defaulted sample).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HydroSourcePass {
    pub samples: Vec<HydroRawSample>,
    pub errors: Vec<HydroSourceError>,
}

// ---------------------------------------------------------------------------
// Register law (LM75A / NCT218 / TMP451 temperature registers)
// ---------------------------------------------------------------------------

/// LM75A temperature register (pointer 0x00), 16-bit MSB-first, 9-bit
/// resolution (0.5 °C/bit). Datasheet-standard; hydro rosters read it at
/// 0x48-0x4B.
pub const LM75A_TEMP_REGISTER: u8 = 0x00;
/// NCT218 temperature register (pointer 0x00), 16-bit MSB-first — the
/// same two-byte shape as LM75A (S19 Hydro board-direct roster @0x98).
pub const NCT218_TEMP_REGISTER: u8 = 0x00;
/// TMP451 LOCAL temperature register (pointer 0x00, signed 8-bit high
/// byte; the extended-range fractional decode is the ◆ bench residual —
/// first live read validates the map). HHB42's left/top pic slot @0x4C.
pub const TMP451_LOCAL_TEMP_REGISTER: u8 = 0x00;

/// Encode an integer °C into the LM75A/NCT218 two-byte register shape
/// (sim + codec tests; the fraction byte is zero — integer schedules).
pub const fn encode_lm75a_temp(temp_c: i16) -> [u8; 2] {
    // Integer part in the MSB (two's complement), fraction 0.
    [(temp_c & 0xFF) as u8, 0]
}

/// Decode the LM75A/NCT218 two-byte register into integer °C (the
/// fractional bits are truncated toward the MSB value — never rounded
/// DOWN toward safety-irrelevant precision).
pub const fn decode_lm75a_temp(bytes: [u8; 2]) -> i16 {
    (bytes[0] as i8) as i16
}

/// Encode an integer °C as the TMP451 local-temp high byte (sim + tests).
pub const fn encode_tmp451_local(temp_c: i16) -> [u8; 1] {
    [(temp_c & 0xFF) as u8]
}

/// Decode the TMP451 local-temp high byte (signed).
pub const fn decode_tmp451_local(byte: u8) -> i16 {
    (byte as i8) as i16
}

// ---------------------------------------------------------------------------
// PIC1704 sensor-path & AN6 framing (Class A — stock_s19_hydro_management.rs
// + stock_s19_hydro_pic_an6.rs verified wire framing)
// ---------------------------------------------------------------------------

/// Fixed 6-byte PIC1704 AN6 voltage-feedback request (`0x3A`, `stock_s19_hydro_pic_an6.rs`).
pub const PIC1704_AN6_REQUEST: [u8; 6] = [0x55, 0xAA, 0x04, 0x3A, 0x00, 0x3E];

/// Encode the 8-byte PIC1704 sensor-selector frame (`cmd 0x3B`) with big-endian checksum.
/// Matches `stock_s19_hydro_management.rs` byte-for-byte.
pub const fn encode_pic1704_select_frame(sensor_addr: u8) -> [u8; 8] {
    let sum = 6u16 + 0x3Bu16 + (sensor_addr as u16);
    [
        0x55,
        0xAA,
        0x06,
        0x3B,
        sensor_addr,
        0x00,
        (sum >> 8) as u8,
        sum as u8,
    ]
}

/// Encode the 8-byte PIC1704 2-byte temperature-read frame (`cmd 0x3C`) with big-endian checksum.
/// Matches `stock_s19_hydro_management.rs` byte-for-byte.
pub const fn encode_pic1704_read_frame(sensor_addr: u8) -> [u8; 8] {
    let sum = 6u16 + 0x3Cu16 + (sensor_addr as u16) + 2u16;
    [
        0x55,
        0xAA,
        0x06,
        0x3C,
        sensor_addr,
        0x02,
        (sum >> 8) as u8,
        sum as u8,
    ]
}

/// Validate the 2-byte PIC1704 sensor-selector ACK (`[0x3B, 0x01]`).
pub fn decode_pic1704_select_ack(sensor_addr: u8, reply: &[u8]) -> Result<(), HydroSourceError> {
    if reply == [0x3B, 0x01] {
        Ok(())
    } else {
        Err(HydroSourceError::Bus {
            addr: sensor_addr,
            detail: "PIC1704 sensor selector ACK invalid",
        })
    }
}

/// Validate and decode a 7-byte PIC1704 temperature reply
/// `[0x07, 0x3C, 0x01, raw_hi, raw_lo, ck_hi, ck_lo]` (big-endian checksum).
pub fn decode_pic1704_temp_reply(
    sensor_addr: u8,
    chip: HydroSensorChip,
    reply: &[u8],
) -> Result<i16, HydroSourceError> {
    if reply.len() != 7 || reply[0] != 0x07 || reply[1] != 0x3C || reply[2] != 0x01 {
        return Err(HydroSourceError::Bus {
            addr: sensor_addr,
            detail: "PIC1704 temperature reply header/length invalid",
        });
    }
    let sum: u16 = reply[..5].iter().map(|&b| u16::from(b)).sum();
    if reply[5..7] != sum.to_be_bytes() {
        return Err(HydroSourceError::Bus {
            addr: sensor_addr,
            detail: "PIC1704 temperature reply checksum mismatch",
        });
    }
    match chip {
        HydroSensorChip::Lm75a | HydroSensorChip::Nct218 => {
            Ok(decode_lm75a_temp([reply[3], reply[4]]))
        }
        HydroSensorChip::Tmp451 => Ok(decode_tmp451_local(reply[3])),
    }
}

/// Validate and decode a 7-byte PIC1704 AN6 voltage-feedback reply
/// `[0x07, 0x3A, 0x01, raw_hi, raw_lo, ck_hi, ck_lo]` into `(raw_adc, native_scaled_volts)`.
pub fn decode_pic1704_an6_volts(reply: &[u8]) -> Result<(u16, f64), HydroSourceError> {
    if reply.len() != 7 || reply[0] != 0x07 || reply[1] != 0x3A || reply[2] != 0x01 {
        return Err(HydroSourceError::Bus {
            addr: PIC1704_DEFAULT_I2C_ADDR,
            detail: "PIC1704 AN6 reply header/length invalid",
        });
    }
    let sum: u16 = reply[..5].iter().map(|&b| u16::from(b)).sum();
    if reply[5..7] != sum.to_be_bytes() {
        return Err(HydroSourceError::Bus {
            addr: PIC1704_DEFAULT_I2C_ADDR,
            detail: "PIC1704 AN6 reply checksum mismatch",
        });
    }
    let raw_adc = u16::from_be_bytes([reply[3], reply[4]]);
    let volts = ((f64::from(raw_adc) * 3.3) * 0.000_976_562_5) * 7.6;
    Ok((raw_adc, volts))
}

// ---------------------------------------------------------------------------
// Bus surface
// ---------------------------------------------------------------------------

/// Read-only temperature-register surface the sources consume. Implemented
/// by the real I²C adapter ([`I2cHydroTempBus`]) and by the sim board
/// (`platform::sim::hydro::SimHydroBoard`), so every source class is
/// host-testable against the clock-injected schedules without hardware.
pub trait HydroTempRegisterBus {
    /// Read one temperature register for `chip` at 7-bit `i2c_addr`.
    fn read_temperature_register(
        &mut self,
        chip: HydroSensorChip,
        i2c_addr: u8,
    ) -> Result<i16, HydroSourceError>;
}

/// Real adapter over the existing [`crate::i2c::I2cBus`] (control-board
/// `/dev/i2c`; AML `i2c@1e000` binding). Read-only: select, point the
/// register pointer, read the temperature bytes. Never writes a register
/// value, so the EEPROM denylist composition is untouched.
pub struct I2cHydroTempBus {
    bus: crate::i2c::I2cBus,
}

impl I2cHydroTempBus {
    /// Wrap an already-opened bus handle.
    pub fn new(bus: crate::i2c::I2cBus) -> Self {
        Self { bus }
    }
}

impl HydroTempRegisterBus for I2cHydroTempBus {
    fn read_temperature_register(
        &mut self,
        chip: HydroSensorChip,
        i2c_addr: u8,
    ) -> Result<i16, HydroSourceError> {
        let bus_err = |detail: &'static str| HydroSourceError::Bus { addr: i2c_addr, detail };
        if is_eeprom_protected_addr(i2c_addr) {
            return Err(bus_err("EEPROM 0x50..=0x57 write-deny protected"));
        }
        self.bus
            .set_slave(i2c_addr)
            .map_err(|_| bus_err("slave select failed"))?;
        match chip {
            HydroSensorChip::Lm75a | HydroSensorChip::Nct218 => {
                let register = if chip == HydroSensorChip::Lm75a {
                    LM75A_TEMP_REGISTER
                } else {
                    NCT218_TEMP_REGISTER
                };
                let mut bytes = [0u8; 2];
                self.bus
                    .write_read(&[register], &mut bytes)
                    .map_err(|_| bus_err("temperature read failed"))?;
                Ok(decode_lm75a_temp(bytes))
            }
            HydroSensorChip::Tmp451 => {
                let mut byte = [0u8; 1];
                self.bus
                    .write_read(&[TMP451_LOCAL_TEMP_REGISTER], &mut byte)
                    .map_err(|_| bus_err("local temperature read failed"))?;
                Ok(decode_tmp451_local(byte[0]))
            }
        }
    }
}

/// Live Linux `/dev/i2c-N` Class-B sensor transport backed by the single-owner
/// [`I2cServiceHandle`] with AT24C EEPROM `0x50..=0x57` write-denylist enforced.
pub struct I2cServiceHydroTempBus {
    service: I2cServiceHandle,
    bus: u8,
}

impl I2cServiceHydroTempBus {
    /// Open Linux `/dev/i2c-{bus}` through the serialized I2C service with
    /// EEPROM `0x50..=0x57` write-deny permanently armed.
    pub fn open_linux_i2c(bus: u8) -> Result<Self, HydroSourceError> {
        let denylist: Vec<u8> = (EEPROM_WRITE_DENY_FIRST..=EEPROM_WRITE_DENY_LAST).collect();
        let service =
            spawn_i2c_service_no_register_touch_with_denylist(bus, denylist).map_err(|_| {
                HydroSourceError::Bus {
                    addr: 0,
                    detail: "failed to open Linux /dev/i2c service for hydro sensors",
                }
            })?;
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

impl HydroTempRegisterBus for I2cServiceHydroTempBus {
    fn read_temperature_register(
        &mut self,
        chip: HydroSensorChip,
        i2c_addr: u8,
    ) -> Result<i16, HydroSourceError> {
        let bus_err = |detail: &'static str| HydroSourceError::Bus {
            addr: i2c_addr,
            detail,
        };
        let addr_7bit = if i2c_addr == 0x98 {
            0x4C
        } else {
            i2c_addr
        };
        if is_eeprom_protected_addr(addr_7bit) {
            return Err(bus_err("EEPROM 0x50..=0x57 write-deny protected"));
        }
        match chip {
            HydroSensorChip::Lm75a => {
                let deadline = Instant::now() + LM75_SERVICE_TIMEOUT;
                let reg = self
                    .service
                    .read_lm75_temperature_register_at(addr_7bit, deadline)
                    .map_err(|_| bus_err("LM75A service temperature read failed"))?;
                Ok(decode_lm75a_temp(reg.raw_be().to_be_bytes()))
            }
            HydroSensorChip::Nct218 => {
                let bytes = self
                    .service
                    .write_read(addr_7bit, &[NCT218_TEMP_REGISTER], 2)
                    .map_err(|_| bus_err("NCT218 temperature read failed"))?;
                if bytes.len() != 2 {
                    return Err(bus_err("NCT218 short temperature read"));
                }
                Ok(decode_lm75a_temp([bytes[0], bytes[1]]))
            }
            HydroSensorChip::Tmp451 => {
                let bytes = self
                    .service
                    .write_read(addr_7bit, &[TMP451_LOCAL_TEMP_REGISTER], 1)
                    .map_err(|_| bus_err("TMP451 local temperature read failed"))?;
                let first = bytes
                    .first()
                    .copied()
                    .ok_or_else(|| bus_err("TMP451 short temperature read"))?;
                Ok(decode_tmp451_local(first))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Class D — law-only (the S9 G0 row: no sensors declared anywhere)
// ---------------------------------------------------------------------------

/// Class D (§2.3): no sensors; law-only. `acquire` always returns an empty
/// pass — the owner's S9 laws (avg-temp / PWM) and the Unproven permit
/// authority carry the custody; nothing here invents a channel. A future
/// proven avg-temp source (chip/PIC telemetry) enters as a new roster
/// channel, never a silent default.
#[derive(Debug, Clone, Copy)]
pub struct NoSensorLawSource {
    census: &'static HydroSensorCensus,
}

impl NoSensorLawSource {
    /// Construct for a LAW-ONLY census row (refuses a row that declares
    /// sensors — that row belongs to a sensing class).
    pub fn new(census: &'static HydroSensorCensus) -> Result<Self, HydroSourceError> {
        if !census.law_only() {
            return Err(HydroSourceError::Unproven {
                class: HydroSourceClass::LawOnly,
                what: "census row declares sensors; use a sensing source class",
            });
        }
        Ok(Self { census })
    }

    pub fn census(&self) -> &'static HydroSensorCensus {
        self.census
    }

    /// One law-only pass: no channels, no errors — honest emptiness.
    pub fn acquire(&mut self) -> HydroSourcePass {
        HydroSourcePass::default()
    }
}

// ---------------------------------------------------------------------------
// Class B — direct LM75A over the control-board I²C (rows #10 ctrl pair,
// #14, and #15's AML binding)
// ---------------------------------------------------------------------------

/// Class B (§2.3): plain LM75A reads at the roster's direct-I²C slots
/// (`ctrlboard` + any `per_chain_board` slot marked `DirectI2c`). The AML
/// `/dev/i2c-N` ADAPTER ENUMERATION on the live A113D is the ◆ row-15
/// bench residual — the bus handle itself is injected, never discovered.
#[derive(Debug, Clone)]
pub struct DirectLm75Source<B: HydroTempRegisterBus> {
    bus: B,
    census: &'static HydroSensorCensus,
}

impl<B: HydroTempRegisterBus> DirectLm75Source<B> {
    /// Construct for a census row carrying direct-I²C LM75A slots
    /// (0x48/0x4C class pair). Refuses rows without any.
    pub fn new(bus: B, census: &'static HydroSensorCensus) -> Result<Self, HydroSourceError> {
        if census_direct_lm75a_slots(census).is_empty() {
            return Err(HydroSourceError::Unproven {
                class: HydroSourceClass::DirectLm75,
                what: "census row carries no direct-I2C LM75A slot",
            });
        }
        Ok(Self { bus, census })
    }

    /// The census row this source serves (the owner's `declares()` join).
    pub fn census(&self) -> &'static HydroSensorCensus {
        self.census
    }

    /// One acquisition pass: every roster slot that answers becomes a
    /// sample; every NAK/timeout becomes a per-address error entry
    /// (honest-None — the custody side never sees a defaulted value).
    pub fn acquire(&mut self) -> HydroSourcePass {
        let mut pass = HydroSourcePass::default();
        for slot in census_direct_lm75a_slots(self.census) {
            match self.bus.read_temperature_register(HydroSensorChip::Lm75a, slot) {
                Ok(temp_c) => pass
                    .samples
                    .push(HydroRawSample { chip: HydroSensorChip::Lm75a, i2c_addr: slot, temp_c }),
                Err(error) => pass.errors.push(error),
            }
        }
        pass
    }
}

/// The deduplicated direct-I²C LM75A addresses of a census row (shared by
/// construction and acquisition so the pass always walks the roster).
fn census_direct_lm75a_slots(census: &HydroSensorCensus) -> Vec<u8> {
    let mut slots: Vec<u8> = Vec::new();
    for slot in census.per_chain_board.iter().chain(census.ctrlboard.iter()) {
        if slot.access == HydroSensorAccess::DirectI2c
            && slot.chip == HydroSensorChip::Lm75a
            && !slots.contains(&slot.i2c_addr)
        {
            slots.push(slot.i2c_addr);
        }
    }
    slots
}

// ---------------------------------------------------------------------------
// Class A — chain PIC1704 relay + ctrlboard direct pair (rows #2-#11)
// ---------------------------------------------------------------------------

/// Class A (§2.3): the per-chain sensor path THROUGH the hashboard
/// PIC1704 (`read_sensor_on_pic` — the held-strings operation name) over
/// the existing FPGA UART relay, plus the control-board direct pair
/// through an embedded class-B reader.
///
/// The per-chain PIC1704 sensor-path COMMAND FRAMING is not held (◆
/// bench/sim-pinned from the held jigs — in-tree framing precedents:
/// `bm1396_pic.rs`, `am1_dspic_adapter.rs`, `dspic_heartbeat.rs`), so
/// every via-PIC slot refuses `Unproven` until pinned; the ctrlboard
/// direct pair (where the census carries one) serves real reads.
#[derive(Debug, Clone)]
pub struct PicHydroSensorSource<B: HydroTempRegisterBus> {
    census: &'static HydroSensorCensus,
    ctrlboard: Option<DirectLm75Source<B>>,
}

impl<B: HydroTempRegisterBus> PicHydroSensorSource<B> {
    /// Construct for a census row whose primary access is `ViaPic`.
    /// `ctrlboard_bus` is Some only where the row carries a direct
    /// ctrlboard pair (e.g. s21/s21xp).
    pub fn new(
        ctrlboard_bus: Option<B>,
        census: &'static HydroSensorCensus,
    ) -> Result<Self, HydroSourceError> {
        if census.access != Some(HydroSensorAccess::ViaPic) {
            return Err(HydroSourceError::Unproven {
                class: HydroSourceClass::Pic,
                what: "census row is not a via-PIC acquisition",
            });
        }
        let ctrlboard = match ctrlboard_bus {
            Some(bus) if !census.ctrlboard.is_empty() => {
                Some(DirectLm75Source::new(bus, census)?)
            }
            _ => None,
        };
        Ok(Self { census, ctrlboard })
    }

    pub fn census(&self) -> &'static HydroSensorCensus {
        self.census
    }

    /// One acquisition pass: ctrlboard pair reads where carried + one
    /// `Unproven` refusal per via-PIC slot group (the framing is not
    /// held — fail closed, never assumed).
    pub fn acquire(&mut self) -> HydroSourcePass {
        let mut pass = self
            .ctrlboard
            .as_mut()
            .map(DirectLm75Source::acquire)
            .unwrap_or_default();
        if !self.census.per_chain_pic.is_empty() || !self.census.per_chain_board.is_empty() {
            pass.errors.push(HydroSourceError::Unproven {
                class: HydroSourceClass::Pic,
                what: "read_sensor_on_pic framing not held (bench-pinned; per-chain slots refuse)",
            });
        }
        pass
    }
}

/// Low-level PIC1704 frame exchange transport for live Class-A sensor acquisition.
pub trait Pic1704RelayTransport: Send {
    /// Send a complete PIC1704 request frame for `chain` and read exact `rx_len` reply bytes.
    fn exchange_pic_frames(
        &mut self,
        chain: u8,
        tx: &[u8],
        rx_len: usize,
    ) -> Result<Vec<u8>, HydroSourceError>;

    /// Execute the verified 2-step PIC1704 sensor-path read (`0x3B` select + `0x3C` read).
    fn read_pic_sensor_c(
        &mut self,
        chain: u8,
        chip: HydroSensorChip,
        sensor_addr: u8,
    ) -> Result<i16, HydroSourceError> {
        if is_eeprom_protected_addr(sensor_addr) {
            return Err(HydroSourceError::Bus {
                addr: sensor_addr,
                detail: "EEPROM 0x50..=0x57 write-deny protected",
            });
        }
        let select_tx = encode_pic1704_select_frame(sensor_addr);
        let ack = self.exchange_pic_frames(chain, &select_tx, 2)?;
        decode_pic1704_select_ack(sensor_addr, &ack)?;

        let read_tx = encode_pic1704_read_frame(sensor_addr);
        let reply = self.exchange_pic_frames(chain, &read_tx, 7)?;
        decode_pic1704_temp_reply(sensor_addr, chip, &reply)
    }

    /// Execute the verified PIC1704 AN6 voltage-feedback read (`0x3A`).
    fn read_pic_an6_volts(&mut self, chain: u8) -> Result<(u16, f64), HydroSourceError> {
        let reply = self.exchange_pic_frames(chain, &PIC1704_AN6_REQUEST, 7)?;
        decode_pic1704_an6_volts(&reply)
    }
}

/// Live Linux `/dev/i2c-N` Class-A PIC1704 relay transport with `0x50..=0x57`
/// AT24C EEPROM write-denylist permanently enforced.
pub struct I2cServicePic1704Relay {
    service: I2cServiceHandle,
    pic_base_addr: u8,
}

impl I2cServicePic1704Relay {
    /// Open Linux `/dev/i2c-{bus}` for PIC1704 sensor relay at `pic_base_addr + chain`
    /// (default `0x20`), rejecting any address overlapping `0x50..=0x57`.
    pub fn open_linux_i2c(bus: u8, pic_base_addr: u8) -> Result<Self, HydroSourceError> {
        if is_eeprom_protected_addr(pic_base_addr)
            || is_eeprom_protected_addr(pic_base_addr.saturating_add(3))
        {
            return Err(HydroSourceError::Bus {
                addr: pic_base_addr,
                detail: "PIC base address overlaps EEPROM 0x50..=0x57 write-deny range",
            });
        }
        let denylist: Vec<u8> = (EEPROM_WRITE_DENY_FIRST..=EEPROM_WRITE_DENY_LAST).collect();
        let service =
            spawn_i2c_service_no_register_touch_with_denylist(bus, denylist).map_err(|_| {
                HydroSourceError::Bus {
                    addr: pic_base_addr,
                    detail: "failed to open Linux /dev/i2c service for PIC1704 relay",
                }
            })?;
        Self::from_service(service, pic_base_addr)
    }

    /// Wrap a shared single-owner [`I2cServiceHandle`] (already carrying the
    /// `0x50..=0x57` write-denylist) so ctrlboard sensors and PIC1704 relay on
    /// the same `/dev/i2c-N` bus share one serialized worker without lease conflict.
    pub fn from_service(
        service: I2cServiceHandle,
        pic_base_addr: u8,
    ) -> Result<Self, HydroSourceError> {
        if is_eeprom_protected_addr(pic_base_addr)
            || is_eeprom_protected_addr(pic_base_addr.saturating_add(3))
        {
            return Err(HydroSourceError::Bus {
                addr: pic_base_addr,
                detail: "PIC base address overlaps EEPROM 0x50..=0x57 write-deny range",
            });
        }
        Ok(Self {
            service,
            pic_base_addr,
        })
    }
}

impl Pic1704RelayTransport for I2cServicePic1704Relay {
    fn exchange_pic_frames(
        &mut self,
        chain: u8,
        tx: &[u8],
        rx_len: usize,
    ) -> Result<Vec<u8>, HydroSourceError> {
        let pic_addr = self.pic_base_addr.saturating_add(chain);
        if is_eeprom_protected_addr(pic_addr) {
            return Err(HydroSourceError::Bus {
                addr: pic_addr,
                detail: "PIC address overlaps EEPROM 0x50..=0x57 write-deny range",
            });
        }
        self.service
            .write_bytes(pic_addr, tx)
            .map_err(|_| HydroSourceError::Bus {
                addr: pic_addr,
                detail: "PIC1704 relay write failed",
            })?;
        std::thread::sleep(Duration::from_millis(10));
        let reply = self
            .service
            .read_bytes(pic_addr, rx_len)
            .map_err(|_| HydroSourceError::Bus {
                addr: pic_addr,
                detail: "PIC1704 relay read failed",
            })?;
        if reply.len() != rx_len {
            return Err(HydroSourceError::Bus {
                addr: pic_addr,
                detail: "PIC1704 relay short reply",
            });
        }
        Ok(reply)
    }
}

/// Live Class-A acquisition source combining an optional direct control-board
/// LM75A pair with a verified [`Pic1704RelayTransport`] for per-chain PIC1704
/// sensor reads (`0x3B`/`0x3C`). Any sensor read failure surfaces as an honest
/// `HydroSourceError::Bus` (fail closed, never defaulted).
pub struct LivePicHydroSensorSource<B: HydroTempRegisterBus, R: Pic1704RelayTransport> {
    census: &'static HydroSensorCensus,
    ctrlboard: Option<DirectLm75Source<B>>,
    relay: R,
    chains: Vec<u8>,
}

impl<B: HydroTempRegisterBus, R: Pic1704RelayTransport> LivePicHydroSensorSource<B, R> {
    pub fn new(
        ctrlboard_bus: Option<B>,
        relay: R,
        chains: Vec<u8>,
        census: &'static HydroSensorCensus,
    ) -> Result<Self, HydroSourceError> {
        if census.access != Some(HydroSensorAccess::ViaPic) {
            return Err(HydroSourceError::Unproven {
                class: HydroSourceClass::Pic,
                what: "census row is not a via-PIC acquisition",
            });
        }
        let ctrlboard = match ctrlboard_bus {
            Some(bus) if !census.ctrlboard.is_empty() => Some(DirectLm75Source::new(bus, census)?),
            _ => None,
        };
        Ok(Self {
            census,
            ctrlboard,
            relay,
            chains,
        })
    }

    pub fn census(&self) -> &'static HydroSensorCensus {
        self.census
    }

    /// Acquire returning `(ctrlboard_samples, per_chain_pic_samples, errors)`
    /// so daemon adapters retain exact per-chain attribution even if a single
    /// sensor NAKs on one chain.
    pub fn acquire_detailed(
        &mut self,
    ) -> (
        Vec<HydroRawSample>,
        Vec<(u8, Vec<HydroRawSample>)>,
        Vec<HydroSourceError>,
    ) {
        let mut ctrl_samples = Vec::new();
        let mut errors = Vec::new();
        if let Some(ctrl) = self.ctrlboard.as_mut() {
            let pass = ctrl.acquire();
            ctrl_samples.extend(pass.samples);
            errors.extend(pass.errors);
        }
        if self.chains.is_empty() {
            errors.push(HydroSourceError::Bus {
                addr: PIC1704_DEFAULT_I2C_ADDR,
                detail: "no active chains supplied to live PIC hydro source",
            });
            return (ctrl_samples, Vec::new(), errors);
        }
        let mut per_chain = Vec::with_capacity(self.chains.len());
        for &chain in &self.chains {
            let mut chain_samples = Vec::new();
            for sensor in self.census.per_chain_pic {
                let chip = if sensor.stock_type.eq_ignore_ascii_case("TMP451") {
                    HydroSensorChip::Tmp451
                } else {
                    HydroSensorChip::Lm75a
                };
                match self.relay.read_pic_sensor_c(chain, chip, sensor.i2c_addr) {
                    Ok(temp_c) => chain_samples.push(HydroRawSample {
                        chip,
                        i2c_addr: sensor.i2c_addr,
                        temp_c,
                    }),
                    Err(error) => errors.push(error),
                }
            }
            per_chain.push((chain, chain_samples));
        }
        (ctrl_samples, per_chain, errors)
    }

    pub fn acquire(&mut self) -> HydroSourcePass {
        let (ctrl_samples, per_chain, errors) = self.acquire_detailed();
        let mut samples = ctrl_samples;
        for (_, chain_samples) in per_chain {
            samples.extend(chain_samples);
        }
        HydroSourcePass { samples, errors }
    }
}

// ---------------------------------------------------------------------------
// Class C — bus-switch segments (rows #11-#13)
// ---------------------------------------------------------------------------

/// Class C (§2.3) live source pending an exact, exclusive physical mux
/// transport. The S21e sweep replays a modeled selector against an injected
/// transport. Acquisition on a physical controller returns `Unproven`.
#[derive(Debug, Clone, Copy)]
pub struct BusSwitchHydroSource {
    census: &'static HydroSensorCensus,
}

impl BusSwitchHydroSource {
    /// Construct for a `ViaBusSwitch` census row.
    pub fn new(census: &'static HydroSensorCensus) -> Result<Self, HydroSourceError> {
        if census.access != Some(HydroSensorAccess::ViaBusSwitch) {
            return Err(HydroSourceError::Unproven {
                class: HydroSourceClass::BusSwitch,
                what: "census row is not a bus-switch acquisition",
            });
        }
        Ok(Self { census })
    }

    pub fn census(&self) -> &'static HydroSensorCensus {
        self.census
    }

    /// Acquire through the existing daemon surface, which does not yet have
    /// a physically bound bus-switch transport.
    pub fn acquire(&mut self) -> HydroSourcePass {
        let mut pass = HydroSourcePass::default();
        pass.errors.push(HydroSourceError::Unproven {
            class: HydroSourceClass::BusSwitch,
            what: "no exclusive bus-switch transport bound to the physical controller and chain",
        });
        pass
    }
}

/// Live Class-C acquisition source bound to an exclusive [`s21e_switch::SwitchTransport`].
///
/// Walks every rostered bus-switch segment with pre-read select verification,
/// register read, and post-read mux confirmation. Any transfer fault or mux
/// readback mismatch emits a `HydroSourceError::Bus` and never publishes a byte.
pub struct LiveBusSwitchHydroSource<T: s21e_switch::SwitchTransport> {
    census: &'static HydroSensorCensus,
    chains: Vec<u8>,
    transport: T,
}

impl<T: s21e_switch::SwitchTransport> LiveBusSwitchHydroSource<T> {
    pub fn new(
        census: &'static HydroSensorCensus,
        chains: Vec<u8>,
        transport: T,
    ) -> Result<Self, HydroSourceError> {
        if census.access != Some(HydroSensorAccess::ViaBusSwitch) {
            return Err(HydroSourceError::Unproven {
                class: HydroSourceClass::BusSwitch,
                what: "census row is not a bus-switch acquisition",
            });
        }
        Ok(Self {
            census,
            chains,
            transport,
        })
    }

    pub fn census(&self) -> &'static HydroSensorCensus {
        self.census
    }

    pub fn acquire(&mut self) -> HydroSourcePass {
        let mut pass = HydroSourcePass::default();
        if self.chains.is_empty() {
            pass.errors.push(HydroSourceError::Bus {
                addr: s21e_switch::SWITCH_MUX_BASE_ADDR,
                detail: "no active chains supplied to live bus-switch hydro source",
            });
            return pass;
        }
        for &chain in &self.chains {
            for (idx, roster_slot) in self.census.per_chain_board.iter().enumerate() {
                if idx >= 8 {
                    break;
                }
                let channel = idx as u8;
                let mask = 1u8 << channel;
                if is_eeprom_protected_addr(roster_slot.i2c_addr) {
                    pass.errors.push(HydroSourceError::Bus {
                        addr: roster_slot.i2c_addr,
                        detail: "EEPROM 0x50..=0x57 write-deny protected",
                    });
                    continue;
                }
                let reg = match roster_slot.chip {
                    HydroSensorChip::Lm75a | HydroSensorChip::Nct218 => {
                        s21e_switch::TemperatureRegister::Lm75a
                    }
                    HydroSensorChip::Tmp451 => s21e_switch::TemperatureRegister::Tmp451Local,
                };
                let slot = s21e_switch::SensorSlot {
                    channel,
                    i2c_address: roster_slot.i2c_addr,
                    register: reg,
                };
                match self.transport.select(chain, mask) {
                    Ok(obs) if obs == mask => {}
                    Ok(_) => {
                        pass.errors.push(HydroSourceError::Bus {
                            addr: roster_slot.i2c_addr,
                            detail: "bus-switch select readback mismatch",
                        });
                        continue;
                    }
                    Err(_) => {
                        pass.errors.push(HydroSourceError::Bus {
                            addr: roster_slot.i2c_addr,
                            detail: "bus-switch select transfer failed",
                        });
                        continue;
                    }
                }
                let raw = match self.transport.read_register(chain, slot) {
                    Ok(v) => v,
                    Err(_) => {
                        pass.errors.push(HydroSourceError::Bus {
                            addr: roster_slot.i2c_addr,
                            detail: "bus-switch sensor read failed",
                        });
                        continue;
                    }
                };
                match self.transport.read_selection(chain) {
                    Ok(obs) if obs == mask => {
                        pass.samples.push(HydroRawSample {
                            chip: roster_slot.chip,
                            i2c_addr: roster_slot.i2c_addr,
                            temp_c: decode_tmp451_local(raw),
                        });
                    }
                    Ok(_) => {
                        pass.errors.push(HydroSourceError::Bus {
                            addr: roster_slot.i2c_addr,
                            detail: "bus-switch post-read confirm mismatch",
                        });
                    }
                    Err(_) => {
                        pass.errors.push(HydroSourceError::Bus {
                            addr: roster_slot.i2c_addr,
                            detail: "bus-switch confirm transfer failed",
                        });
                    }
                }
            }
        }
        pass
    }
}

// ---------------------------------------------------------------------------
// Tests (host): codec laws + class behaviors against a stub bus. The
// clock-injected schedule coverage lives in `platform/sim/hydro.rs`.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use dcentrald_common::hydro_cooling_feedback::{hydro_census_row, HydroCensusProvenance};
    use std::collections::HashMap;

    /// Scripted bus: per-(chip, addr) value; addresses in `nak` fail.
    #[derive(Default, Clone)]
    struct StubBus {
        values: HashMap<(HydroSensorChip, u8), i16>,
        nak: Vec<u8>,
    }

    impl HydroTempRegisterBus for StubBus {
        fn read_temperature_register(
            &mut self,
            chip: HydroSensorChip,
            i2c_addr: u8,
        ) -> Result<i16, HydroSourceError> {
            if self.nak.contains(&i2c_addr) {
                return Err(HydroSourceError::Bus { addr: i2c_addr, detail: "stub NAK" });
            }
            self.values
                .get(&(chip, i2c_addr))
                .copied()
                .ok_or(HydroSourceError::Bus { addr: i2c_addr, detail: "stub absent" })
        }
    }

    #[test]
    fn lm75a_and_nct218_codec_round_trip_including_negative_temps() {
        for temp in [-40i16, -1, 0, 1, 25, 30, 55, 80, 125] {
            assert_eq!(decode_lm75a_temp(encode_lm75a_temp(temp)), temp, "{temp} C");
        }
        assert_eq!(encode_lm75a_temp(30), [30, 0]);
        assert_eq!(encode_lm75a_temp(-1), [0xFF, 0]);
        assert_eq!(decode_lm75a_temp([0x85, 0x80]), -123);
        // NCT218 shares the two-byte shape (S19 roster @0x98).
        assert_eq!(decode_lm75a_temp(encode_lm75a_temp(42)), 42);
        // TMP451 local: signed byte.
        for temp in [-40i16, 0, 45, 127] {
            assert_eq!(decode_tmp451_local(encode_tmp451_local(temp)[0]), temp, "{temp} C");
        }
        assert_eq!(decode_tmp451_local(0xFF), -1);

        // PIC1704 0x3B / 0x3C / 0x3A (AN6) verified wire framing.
        assert_eq!(
            encode_pic1704_select_frame(0x48),
            [0x55, 0xAA, 0x06, 0x3B, 0x48, 0x00, 0x00, 0x89]
        );
        assert_eq!(
            encode_pic1704_read_frame(0x48),
            [0x55, 0xAA, 0x06, 0x3C, 0x48, 0x02, 0x00, 0x8C]
        );
        assert!(decode_pic1704_select_ack(0x48, &[0x3B, 0x01]).is_ok());
        assert!(decode_pic1704_select_ack(0x48, &[0x3B, 0x00]).is_err());
        let sum: u16 = [0x07u8, 0x3C, 0x01, 33, 0].iter().map(|&b| u16::from(b)).sum();
        let reply = [0x07, 0x3C, 0x01, 33, 0, (sum >> 8) as u8, sum as u8];
        assert_eq!(
            decode_pic1704_temp_reply(0x48, HydroSensorChip::Lm75a, &reply).unwrap(),
            33
        );
        let mut bad_reply = reply;
        bad_reply[6] ^= 1;
        assert!(decode_pic1704_temp_reply(0x48, HydroSensorChip::Lm75a, &bad_reply).is_err());
        let an6_raw: u16 = 0x0320; // 800
        let an6_sum: u16 = [0x07u8, 0x3A, 0x01, 0x03, 0x20]
            .iter()
            .map(|&b| u16::from(b))
            .sum();
        let an6_reply = [
            0x07,
            0x3A,
            0x01,
            0x03,
            0x20,
            (an6_sum >> 8) as u8,
            an6_sum as u8,
        ];
        let (got_raw, got_v) = decode_pic1704_an6_volts(&an6_reply).unwrap();
        assert_eq!(got_raw, an6_raw);
        assert!((got_v - 19.59375).abs() < 1e-4);
        assert!(is_eeprom_protected_addr(0x50) && is_eeprom_protected_addr(0x57));
        assert!(!is_eeprom_protected_addr(0x48) && !is_eeprom_protected_addr(0x4C));
    }

    #[test]
    fn class_b_reads_the_roster_direct_pair_and_reports_naks_honestly() {
        // Row #14 (s19xp-plus): direct pair 0x48/0x4C — VNish-only census.
        let census = hydro_census_row("am2-s19xp-plus-hydro").unwrap();
        assert_eq!(census.provenance, HydroCensusProvenance::VnishOnly);
        let mut bus = StubBus::default();
        bus.values.insert((HydroSensorChip::Lm75a, 0x48), 30);
        bus.values.insert((HydroSensorChip::Lm75a, 0x4C), 34);
        let mut source = DirectLm75Source::new(bus.clone(), census).expect("direct pair");
        let pass = source.acquire();
        assert_eq!(
            pass.samples,
            vec![
                HydroRawSample { chip: HydroSensorChip::Lm75a, i2c_addr: 0x48, temp_c: 30 },
                HydroRawSample { chip: HydroSensorChip::Lm75a, i2c_addr: 0x4C, temp_c: 34 },
            ]
        );
        assert!(pass.errors.is_empty());
        // The pass walks the roster and ONLY the roster: the sample order
        // above (0x48 then 0x4C, the census slot order) is that pin.

        // A NAK becomes a per-address error entry — never a defaulted sample.
        bus.nak = vec![0x4C];
        let mut source = DirectLm75Source::new(bus, census).expect("direct pair");
        let pass = source.acquire();
        assert_eq!(pass.samples.len(), 1);
        assert_eq!(
            pass.errors,
            vec![HydroSourceError::Bus { addr: 0x4C, detail: "stub NAK" }]
        );

        // Rows without direct-I2C LM75A slots refuse construction.
        let s19 = hydro_census_row("am2-s19-hydro").unwrap();
        assert!(matches!(
            DirectLm75Source::new(StubBus::default(), s19),
            Err(HydroSourceError::Unproven { class: HydroSourceClass::DirectLm75, .. })
        ));
    }

    #[test]
    fn class_a_serves_the_ctrlboard_pair_but_per_chain_pic_refuses_unproven() {
        // Row #10 (s21-hydro): quadrants via PIC + ctrlboard direct pair.
        let census = hydro_census_row("am2-s21-hydro").unwrap();
        let mut bus = StubBus::default();
        bus.values.insert((HydroSensorChip::Lm75a, 0x48), 31);
        bus.values.insert((HydroSensorChip::Lm75a, 0x4C), 36);
        let mut source = PicHydroSensorSource::new(Some(bus), census).expect("via-pic row");
        let pass = source.acquire();
        // The ctrlboard direct pair answers…
        assert_eq!(pass.samples.len(), 2);
        // …and the per-chain via-PIC slots REFUSE (framing not held ◆).
        assert_eq!(
            pass.errors,
            vec![HydroSourceError::Unproven {
                class: HydroSourceClass::Pic,
                what: "read_sensor_on_pic framing not held (bench-pinned; per-chain slots refuse)",
            }]
        );

        // A via-PIC row without a ctrlboard pair (s19-hydro) constructs
        // with no bus and refuses the per-chain path on every pass.
        let s19 = hydro_census_row("am2-s19-hydro").unwrap();
        let mut source = PicHydroSensorSource::<StubBus>::new(None, s19).expect("via-pic row");
        let pass = source.acquire();
        assert!(pass.samples.is_empty());
        assert_eq!(pass.errors.len(), 1);

        // Non-via-PIC rows refuse construction outright.
        let bus_switch = hydro_census_row("am2-s21e-xp-hydro").unwrap();
        assert!(matches!(
            PicHydroSensorSource::<StubBus>::new(None, bus_switch),
            Err(HydroSourceError::Unproven { class: HydroSourceClass::Pic, .. })
        ));

        // Live Class-A relay acquires per-chain PIC1704 sensors (0x3B/0x3C) and fails closed on errors.
        struct StubPicRelay {
            fail_addr: Option<u8>,
        }
        impl Pic1704RelayTransport for StubPicRelay {
            fn exchange_pic_frames(
                &mut self,
                _chain: u8,
                tx: &[u8],
                rx_len: usize,
            ) -> Result<Vec<u8>, HydroSourceError> {
                if tx.len() >= 5 && self.fail_addr == Some(tx[4]) {
                    return Err(HydroSourceError::Bus {
                        addr: tx[4],
                        detail: "stub PIC relay NAK",
                    });
                }
                if rx_len == 2 && tx[3] == 0x3B {
                    Ok(vec![0x3B, 0x01])
                } else if rx_len == 7 && tx[3] == 0x3C {
                    let temp = if tx[4] == 0x48 { 29u8 } else { 34u8 };
                    let sum: u16 = [0x07u8, 0x3C, 0x01, temp, 0]
                        .iter()
                        .map(|&b| u16::from(b))
                        .sum();
                    Ok(vec![0x07, 0x3C, 0x01, temp, 0, (sum >> 8) as u8, sum as u8])
                } else {
                    Err(HydroSourceError::Bus {
                        addr: 0x20,
                        detail: "unexpected PIC frame",
                    })
                }
            }
        }
        let mut live_pic = LivePicHydroSensorSource::<StubBus, _>::new(
            None,
            StubPicRelay { fail_addr: None },
            vec![0],
            s19,
        )
        .unwrap();
        let live_pass = live_pic.acquire();
        assert!(live_pass.errors.is_empty());
        assert_eq!(live_pass.samples.len(), 2);
        assert_eq!(live_pass.samples[0].temp_c, 29);
        assert_eq!(live_pass.samples[1].temp_c, 34);

        let mut failing_pic = LivePicHydroSensorSource::<StubBus, _>::new(
            None,
            StubPicRelay {
                fail_addr: Some(0x49),
            },
            vec![0],
            s19,
        )
        .unwrap();
        let fail_pass = failing_pic.acquire();
        assert_eq!(fail_pass.samples.len(), 1);
        assert_eq!(fail_pass.errors.len(), 1);
    }

    #[test]
    fn class_c_refuses_every_pass_without_physical_bus_binding() {
        let census = hydro_census_row("am2-s21e-xp-hydro").unwrap();
        let mut source = BusSwitchHydroSource::new(census).expect("bus-switch row");
        for _ in 0..3 {
            let pass = source.acquire();
            assert!(pass.samples.is_empty());
            assert_eq!(
                pass.errors,
                vec![HydroSourceError::Unproven {
                    class: HydroSourceClass::BusSwitch,
                    what: "no exclusive bus-switch transport bound to the physical controller and chain",
                }]
            );
        }
        // Non-bus-switch rows refuse construction.
        let s21 = hydro_census_row("am2-s21-hydro").unwrap();
        assert!(matches!(
            BusSwitchHydroSource::new(s21),
            Err(HydroSourceError::Unproven { class: HydroSourceClass::BusSwitch, .. })
        ));

        // Live Class-C bus-switch acquisition succeeds when bound to an exclusive SwitchTransport.
        struct StubSwitch {
            mask: u8,
            corrupt_confirm: bool,
        }
        impl s21e_switch::SwitchTransport for StubSwitch {
            type Error = &'static str;
            fn select(&mut self, _chain: u8, mask: u8) -> Result<u8, Self::Error> {
                self.mask = mask;
                Ok(mask)
            }
            fn read_register(
                &mut self,
                _chain: u8,
                slot: s21e_switch::SensorSlot,
            ) -> Result<u8, Self::Error> {
                Ok(30 + slot.channel)
            }
            fn read_selection(&mut self, _chain: u8) -> Result<u8, Self::Error> {
                if self.corrupt_confirm {
                    Ok(0)
                } else {
                    Ok(self.mask)
                }
            }
        }
        let s21plus = hydro_census_row("am2-s21plus-hydro").unwrap();
        let mut live_sw = LiveBusSwitchHydroSource::new(
            s21plus,
            vec![0],
            StubSwitch {
                mask: 0,
                corrupt_confirm: false,
            },
        )
        .unwrap();
        let pass = live_sw.acquire();
        assert!(pass.errors.is_empty());
        assert_eq!(pass.samples.len(), s21plus.per_chain_board.len());
        assert_eq!(pass.samples[0].temp_c, 30);

        let mut bad_sw = LiveBusSwitchHydroSource::new(
            s21plus,
            vec![0],
            StubSwitch {
                mask: 0,
                corrupt_confirm: true,
            },
        )
        .unwrap();
        let bad_pass = bad_sw.acquire();
        assert!(bad_pass.samples.is_empty());
        assert_eq!(bad_pass.errors.len(), s21plus.per_chain_board.len());
    }

    #[test]
    fn class_d_is_law_only_emptiness_and_refuses_sensing_rows() {
        let census = hydro_census_row("am1-s9-hydro").unwrap();
        assert_eq!(census.provenance, HydroCensusProvenance::HeldElfConfigOnly);
        let mut source = NoSensorLawSource::new(census).expect("law-only row");
        let pass = source.acquire();
        assert!(pass.samples.is_empty());
        assert!(pass.errors.is_empty(), "law-only emptiness is honest, not an error");
        // A sensing row belongs to a sensing class.
        let s21 = hydro_census_row("am2-s21-hydro").unwrap();
        assert!(matches!(
            NoSensorLawSource::new(s21),
            Err(HydroSourceError::Unproven { class: HydroSourceClass::LawOnly, .. })
        ));
    }
}
