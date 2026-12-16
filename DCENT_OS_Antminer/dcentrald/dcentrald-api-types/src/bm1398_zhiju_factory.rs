//! Exact stock BM1398 zhiju factory layouts, including S19 Hydro FMT3/4.
//!
//! Held Hydro bmminer SHA8f584fa9..., loader1a1cc, dispatch1c4f4,
//! decrypt1c444/key1c2ec and CRC35b74. The dispatch explicitly selects factory
//! key slot1 before decrypting. FMT3 expands FT-program to9 bytes; FMT4 also
//! expands ASIC sensor addresses from4 to6. These are decoded data, not model,
//! transport, physical population, voltage or power-admission authority. The
//! production HHB machine label comes separately from topol.conf.

use crate::deployed_eeprom::{decrypt_region, key_words, LIVE_PROVEN_BM1398_GENERATION_SLOT1_KEY};
use crate::zhiju_eeprom::bitmain_crc5;

/// Read-only sensor/PCB/BOM facts from the encoded factory block. Raw sensor
/// codes and addresses retain their wire representation; no part codec or
/// physical NCT/LM75 endpoint is inferred from them here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bm1398FactoryTuple {
    /// Exact fixed wire fields. These remain authoritative, including NULs,
    /// padding and non-ASCII bytes; they are never a model or power permit.
    pub serial_raw: [u8; 17],
    pub chip_die_raw: [u8; 2],
    pub chip_marking_raw: [u8; 13],
    /// Optional printable ASCII prefix before the first NUL, for display.
    /// Empty/binary metadata has no display identity; decoding still succeeds.
    pub serial: Option<String>,
    pub chip_die: Option<String>,
    pub chip_marking: Option<String>,
    pub chip_bin: u8,
    pub ft_program: Vec<u8>,
    pub asic_sensor_code: u8,
    pub asic_sensor_addresses: Vec<u8>,
    pub pic_sensor_code: u8,
    pub pic_sensor_address: u8,
    pub pcb_version: [u8; 2],
    pub bom_version: [u8; 2],
    pub chip_technology: [u8; 2],
    /// Raw stock calibration in centivolts, never a voltage request.
    pub factory_voltage_cv: u16,
    pub factory_frequency_mhz: u16,
    pub factory_nonce_rate_hundredths: u16,
    pub pcb_temperature_in: i8,
    pub pcb_temperature_out: i8,
    pub test_version: u8,
    pub test_standard: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bm1398FactoryDecodeError {
    PageLength,
    AlgorithmAndKey,
    PayloadLength,
    Format(u8),
    Field(&'static str),
    Crc { stored: u8, calculated: u8 },
}
impl core::fmt::Display for Bm1398FactoryDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BM1398 zhiju factory decode: {self:?}")
    }
}
impl std::error::Error for Bm1398FactoryDecodeError {}

/// Immutable checked raw page and decoded tuple. No board-name field exists
/// in these layouts; callers cannot acquire an HHB/NBP name from this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bm1398ZhijuFactoryPage {
    raw: [u8; 256],
    format: u8,
    declared_length: u8,
    tuple: Bm1398FactoryTuple,
}
impl Bm1398ZhijuFactoryPage {
    pub fn decode(raw: &[u8]) -> Result<Self, Bm1398FactoryDecodeError> {
        use Bm1398FactoryDecodeError as Error;
        let raw: [u8; 256] = raw.try_into().map_err(|_| Error::PageLength)?;
        if raw[0] != 0x11 {
            return Err(Error::AlgorithmAndKey);
        }
        let length = usize::from(raw[1]);
        let payload = (length + 5) & !7;
        if length < 3 || payload < 8 || payload >= 255 || payload + 2 > raw.len() {
            return Err(Error::PayloadLength);
        }
        let mut plaintext = raw[..2].to_vec();
        plaintext.extend_from_slice(&decrypt_region(
            &raw,
            2,
            payload + 2,
            &key_words(&LIVE_PROVEN_BM1398_GENERATION_SLOT1_KEY),
        ));
        // The caller copies length-2 decoded bytes; alignment padding is not
        // interpreted as additional factory fields or included in the CRC.
        plaintext.truncate(length);
        let format = plaintext[2];
        let (ft_len, asic_sensor, address_count, crc_offset) = match format {
            1 | 2 => (4, 0x28, 4, 0x41),
            3 => (9, 0x2d, 4, 0x49),
            4 => (9, 0x2d, 6, 0x49),
            other => return Err(Error::Format(other)),
        };
        if length <= crc_offset {
            return Err(Error::PayloadLength);
        }
        // Production35b74 covers (declared_length-1)*8 bits, then compares
        // the format-specific stored CRC byte. CRC5 is not authentication.
        let calculated = bitmain_crc5(&plaintext, (length - 1) * 8);
        let stored = plaintext[crc_offset];
        if calculated != stored {
            return Err(Error::Crc { stored, calculated });
        }
        // Native1a1cc zero-allocates18/3/14 bytes and directly copies the
        // fixed17/2/13 metadata bytes; text validity is not its CRC/format law.
        // Preserve every source byte and project display text separately.
        let serial_raw: [u8; 17] = plaintext[3..20]
            .try_into()
            .map_err(|_| Error::PayloadLength)?;
        let chip_die_raw: [u8; 2] = plaintext[20..22]
            .try_into()
            .map_err(|_| Error::PayloadLength)?;
        let chip_marking_raw: [u8; 13] = plaintext[22..35]
            .try_into()
            .map_err(|_| Error::PayloadLength)?;
        let display_ascii = |bytes: &[u8]| {
            let end = bytes
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(bytes.len());
            let prefix = &bytes[..end];
            if prefix.is_empty()
                || !prefix
                    .iter()
                    .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
            {
                None
            } else {
                String::from_utf8(prefix.to_vec()).ok()
            }
        };
        let pic_sensor = asic_sensor + 1 + address_count;
        let pcb = pic_sensor + 2;
        let voltage = pcb + 6;
        let word = |at| u16::from_be_bytes([plaintext[at], plaintext[at + 1]]);
        let tuple = Bm1398FactoryTuple {
            serial: display_ascii(&serial_raw),
            chip_die: display_ascii(&chip_die_raw),
            chip_marking: display_ascii(&chip_marking_raw),
            serial_raw,
            chip_die_raw,
            chip_marking_raw,
            chip_bin: plaintext[0x23],
            ft_program: plaintext[0x24..0x24 + ft_len].to_vec(),
            asic_sensor_code: plaintext[asic_sensor],
            asic_sensor_addresses: plaintext[asic_sensor + 1..pic_sensor].to_vec(),
            pic_sensor_code: plaintext[pic_sensor],
            pic_sensor_address: plaintext[pic_sensor + 1],
            pcb_version: [plaintext[pcb], plaintext[pcb + 1]],
            bom_version: [plaintext[pcb + 2], plaintext[pcb + 3]],
            chip_technology: [plaintext[pcb + 4], plaintext[pcb + 5]],
            factory_voltage_cv: word(voltage),
            factory_frequency_mhz: word(voltage + 2),
            factory_nonce_rate_hundredths: word(voltage + 4),
            pcb_temperature_in: plaintext[voltage + 6] as i8,
            pcb_temperature_out: plaintext[voltage + 7] as i8,
            test_version: plaintext[voltage + 8],
            test_standard: plaintext[voltage + 9],
        };
        Ok(Self {
            raw,
            format,
            declared_length: length as u8,
            tuple,
        })
    }
    pub fn raw(&self) -> &[u8; 256] {
        &self.raw
    }
    pub fn format(&self) -> u8 {
        self.format
    }
    pub fn declared_length(&self) -> u8 {
        self.declared_length
    }
    pub fn tuple(&self) -> &Bm1398FactoryTuple {
        &self.tuple
    }
}

#[cfg(test)]
#[path = "bm1398_zhiju_factory_tests.rs"]
mod tests;
