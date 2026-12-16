//! Pure, fixed S19 Hydro ASIC thermometer command bodies over the SAME owner.
//!
//! Exact stock8f584fa9:20c5c/589f4/58a84,595c0/596ac/5983c,
//! 59768/4b130/49eb0,17830/17a98 and table67e48. This module does no I/O.
//! Preparing bytes does not grant ASIC/power access or assert calibration.
//! A real shared receiver, wire ASIC census, discovered sensor/calibration
//! lifecycle and actual cut owner are still required before execution.

use super::StockHydroPicOwner;
use crate::stock_fpga::{
    REG_BC_COMMAND_BUFFER, REG_BC_COMMAND_BUFFER_W1, REG_BC_COMMAND_BUFFER_W2,
};
use dcentrald_api_types::zhiju_eeprom::bitmain_crc5;
use dcentrald_common::hydro_cooling_feedback::S19_HYDRO_NCT218_ASIC_INDICES;
use std::sync::Arc;

/// Observed manufacturer DATA supported by stock, not a live device issuer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StockSensorModel {
    Nct218,
    Tmp451,
    Ct7451,
}
impl StockSensorModel {
    pub fn manufacturer_id(self) -> u8 {
        match self {
            Self::Nct218 => 0x1a,
            Self::Tmp451 => 0x55,
            Self::Ct7451 => 0x59,
        }
    }
    pub fn hydro_offset(self) -> i8 {
        match self {
            Self::Nct218 => -10,
            Self::Tmp451 => -14,
            Self::Ct7451 => -12,
        }
    }
    /// Match a registerFE payload already associated with the real request.
    /// The caller still owns the ASIC/chain/CRC/clock association.
    pub fn from_manufacturer_result(word: u32) -> Result<Self, String> {
        match sensor_byte(0xfe, word)? {
            0x1a => Ok(Self::Nct218),
            0x55 => Ok(Self::Tmp451),
            0x59 => Ok(Self::Ct7451),
            _ => Err("stock thermometer manufacturer is not in the held three-part table".into()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensorChannel {
    Local,
    Remote,
}
impl SensorChannel {
    fn register(self) -> u8 {
        match self {
            Self::Local => 0,
            Self::Remote => 1,
        }
    }
    /// Extended-range integer data only. This does not establish that a live
    /// part entered extended mode; the actual calibrated owner must do that.
    pub fn decode_extended_result(self, word: u32) -> Result<i16, String> {
        Ok(i16::from(sensor_byte(self.register(), word)?) - 0x40)
    }
}
fn sensor_byte(register: u8, word: u32) -> Result<u8, String> {
    if word & 0xe000_0000 != 0 || ((word >> 8) & 0xff) as u8 != register || word as u8 == 0 {
        return Err("stock ASIC thermometer error, subregister mismatch or absent data".into());
    }
    Ok(word as u8)
}

/// Fixed wire operations; no arbitrary ASIC register or generic write exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StockSensorCommandKind {
    Manufacturer,
    Temperature(SensorChannel),
    ReadBridgeStatus,
    EnableExtendedRange,
    SetHydroOffset(StockSensorModel),
}

/// Immutable command DATA for one expected profile position. No chain or
/// device authority is inferred from the profile's selected ASIC address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StockSensorCommand {
    asic_index: u16,
    kind: StockSensorCommandKind,
    body: Vec<u8>,
}
impl StockSensorCommand {
    pub fn for_profile_position(
        asic_index: u16,
        kind: StockSensorCommandKind,
    ) -> Result<Self, String> {
        if !S19_HYDRO_NCT218_ASIC_INDICES.contains(&asic_index) {
            return Err(
                "ASIC position is outside the exact six-position Hydro source profile".into(),
            );
        }
        // Profile expectation only: actual wire ID/count/addressing is a
        // separate receiver/bootstrap obligation, never minted by this math.
        let address = u8::try_from(asic_index * 2).map_err(|_| "Hydro profile address overflow")?;
        let bridge = match kind {
            StockSensorCommandKind::Manufacturer => Some((0xfe, None)),
            StockSensorCommandKind::Temperature(channel) => Some((channel.register(), None)),
            StockSensorCommandKind::EnableExtendedRange => Some((9, Some(4_u8))),
            StockSensorCommandKind::SetHydroOffset(model) => {
                Some((0x11, Some(model.hydro_offset() as u8)))
            }
            StockSensorCommandKind::ReadBridgeStatus => None,
        };
        let mut body = if let Some((subregister, write)) = bridge {
            // Read589f4 and write58a84 BOTH set bit24. Bit16 distinguishes
            // the peripheral write;7-bit4c is encoded from wire address98.
            let data = 0x0198_0000
                | (u32::from(subregister) << 8)
                | write.map(|byte| 0x0001_0000 | u32::from(byte)).unwrap_or(0);
            let mut frame = vec![0x41, 9, address, 0x1c];
            frame.extend_from_slice(&data.to_be_bytes());
            frame
        } else {
            vec![0x42, 5, address, 0x1c]
        };
        body.push(bitmain_crc5(&body, body.len() * 8) & 0x1f);
        Ok(Self {
            asic_index,
            kind,
            body,
        })
    }
    pub fn asic_index(&self) -> u16 {
        self.asic_index
    }
    pub fn kind(&self) -> StockSensorCommandKind {
        self.kind
    }
    /// Body supplied to the stock BC port, without adding a serial preamble.
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    /// Exact59768 MSB-first packing, with zero-filled final-word tail.
    pub fn port_words(&self) -> [u32; 3] {
        let mut padded = [0u8; 12];
        padded[..self.body.len()].copy_from_slice(&self.body);
        std::array::from_fn(|i| {
            u32::from_be_bytes([
                padded[i * 4],
                padded[i * 4 + 1],
                padded[i * 4 + 2],
                padded[i * 4 + 3],
            ])
        })
    }
}

/// Pure plan bound to the same management allocation. It neither opens a
/// device nor executes a command. Actual dispatch must recheck its live owner
/// and ASIC/cut lifecycle, read back the data registers, read currentC0, then
/// poll completion. NativeRegisters' admitted offsets are unchanged.
#[derive(Clone, Debug)]
pub struct PreparedStockSensorCommand {
    issuer: Arc<()>,
    chain: u8,
    command: StockSensorCommand,
}
impl PreparedStockSensorCommand {
    pub fn belongs_to_active_owner(&self, owner: &StockHydroPicOwner) -> bool {
        !owner.terminal() && Arc::ptr_eq(&self.issuer, &owner.identity)
    }
    pub fn chain(&self) -> u8 {
        self.chain
    }
    pub fn command(&self) -> &StockSensorCommand {
        &self.command
    }
    pub fn port_data(&self) -> [(u32, u32); 3] {
        let words = self.command.port_words();
        [
            (REG_BC_COMMAND_BUFFER, words[0]),
            (REG_BC_COMMAND_BUFFER_W1, words[1]),
            (REG_BC_COMMAND_BUFFER_W2, words[2]),
        ]
    }
    /// Data transformation of the ACTUAL prior control read, not a receipt or
    /// MMIO write. Logical1b maps nonlinearly to byteC0 in the exact V9 table.
    pub fn control_after_read(&self, actual_prior: u32) -> u32 {
        (actual_prior & 0xfff0_ffff) | 0x8080_0000 | (u32::from(self.chain) << 16)
    }
}
impl StockHydroPicOwner {
    pub fn prepare_sensor_command(
        self: &Arc<Self>,
        chain: u8,
        asic_index: u16,
        kind: StockSensorCommandKind,
    ) -> Result<PreparedStockSensorCommand, String> {
        if self.terminal() || !self.observation.chains.contains(&chain) {
            return Err("stock sensor command needs this active observed chain owner".into());
        }
        Ok(PreparedStockSensorCommand {
            issuer: self.identity.clone(),
            chain,
            command: StockSensorCommand::for_profile_position(asic_index, kind)?,
        })
    }
}
