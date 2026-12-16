//! S9 SE / BM1393 VIL frame builders (desk-only).
//!
//! Stock `cgminer_1393` + S9k `asic.c` speak BM139x VIL + software CRC5.
//! This module packs those frames. It does **not** write FPGA BC buffers,
//! open UART, or admit a transport.
//!
//! Evidence: .

/// `set_address` (`buf[0] = 64`).
pub const HDR_SET_ADDR: u8 = 0x40;
/// Write-register, single chip.
pub const HDR_WRITE_SINGLE: u8 = 0x41;
/// Read-register, single chip.
pub const HDR_READ_SINGLE: u8 = 0x42;
/// Write-register, broadcast.
pub const HDR_WRITE_ALL: u8 = 0x51;
/// Read-register, broadcast.
pub const HDR_READ_ALL: u8 = 0x52;
/// `chain_inactive` VIL (`buf[0] = 83`).
pub const HDR_INACTIVE_ALL: u8 = 0x53;

pub const VIL_LEN_SHORT: u8 = 5;
pub const VIL_LEN_SET_CONFIG: u8 = 9;

pub const CRC5_POLY: u8 = 0x05;
pub const CRC5_INIT: u8 = 0x1F;
pub const CRC5_VIL_SHORT_BITS: u32 = 32;
pub const CRC5_VIL_SET_CONFIG_BITS: u32 = 64;

/// W11.10 catalog treated these FPGA AXI *offsets* as UART opcodes.
pub const FPGA_OFFSETS_NOT_UART: &[u8] = &[0xC0, 0xC4, 0xC8, 0xCC, 0x30, 0x34, 0x80, 0x1C];

/// VIL fixture for the Issue #2 BC words 0x4205781c and 0x00000000 (FU-49).
/// The stock builder favours a read of register 0x1c on chip 0x78. The same
/// words also fit a four-byte frame ending in CRC5/27, so the wire length is open.
pub const ISSUE2_CAPTURED_REGISTER_READ: [u8; 5] = [0x42, 0x05, 0x78, 0x1c, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S9SeVilError {
    FpgaOffsetIsNotUartOpcode { observed: u8 },
    HeaderNotVil,
    CrcMismatch { expected: u8, observed: u8 },
}

/// Bit-serial CRC5 (MSB-first). `nbits` is Bitmain `CRC5(buf, n)`.
pub fn crc5_bits(data: &[u8], nbits: u32) -> u8 {
    let mut crc = CRC5_INIT;
    for i in 0..nbits {
        let byte = data.get((i / 8) as usize).copied().unwrap_or(0);
        let bit_index = 7 - (i % 8);
        let input_bit = (byte >> bit_index) & 1;
        let crc_top = (crc >> 4) & 1;
        crc = (crc << 1) & 0x1F;
        if input_bit ^ crc_top != 0 {
            crc ^= CRC5_POLY;
        }
    }
    crc
}

/// Refuse the W11.10 FPGA-offset-as-opcode catalog.
pub fn refuse_fpga_offset_as_uart_opcode(byte: u8) -> Result<(), S9SeVilError> {
    if FPGA_OFFSETS_NOT_UART.contains(&byte) {
        return Err(S9SeVilError::FpgaOffsetIsNotUartOpcode { observed: byte });
    }
    Ok(())
}

/// VIL 5-byte short frame: CRC5 over 32 bits (`set_address` / `chain_inactive`).
pub fn pack_vil_short(header: u8, addr: u8) -> Result<[u8; 5], S9SeVilError> {
    refuse_fpga_offset_as_uart_opcode(header)?;
    if !is_known_vil_header(header) {
        return Err(S9SeVilError::HeaderNotVil);
    }
    let mut frame = [header, VIL_LEN_SHORT, addr, 0, 0];
    frame[4] = crc5_bits(&frame[..4], CRC5_VIL_SHORT_BITS);
    Ok(frame)
}

pub fn pack_chain_inactive_vil() -> [u8; 5] {
    pack_vil_short(HDR_INACTIVE_ALL, 0).expect("0x53 is a VIL header")
}

pub fn pack_set_address_vil(addr: u8) -> [u8; 5] {
    pack_vil_short(HDR_SET_ADDR, addr).expect("0x40 is a VIL header")
}

/// VIL set-config 9-byte: type/write/single `0x41`, CRC5 over 64 bits.
pub fn pack_set_config_single(chip_addr: u8, reg: u8, value: u32) -> [u8; 9] {
    pack_set_config(false, chip_addr, reg, value)
}

/// VIL set-config 9-byte broadcast (`0x51`, S9k `set_config_BM1393` `mode!=0`).
pub fn pack_set_config_all(chip_addr: u8, reg: u8, value: u32) -> [u8; 9] {
    pack_set_config(true, chip_addr, reg, value)
}

pub fn pack_set_config(broadcast: bool, chip_addr: u8, reg: u8, value: u32) -> [u8; 9] {
    let v = value.to_be_bytes();
    let header = if broadcast {
        HDR_WRITE_ALL
    } else {
        HDR_WRITE_SINGLE
    };
    let mut frame = [
        header,
        VIL_LEN_SET_CONFIG,
        chip_addr,
        reg,
        v[0],
        v[1],
        v[2],
        v[3],
        0,
    ];
    frame[8] = crc5_bits(&frame[..8], CRC5_VIL_SET_CONFIG_BITS);
    frame
}

/// Check the DCENT read builder against the five-byte interpretation of the fixture.
pub fn admit_issue2_captured_short_frame() -> Result<(), S9SeVilError> {
    let expected = crate::s9se_regs::pack_read_vil(0x78, 0x1c, false);
    if expected != ISSUE2_CAPTURED_REGISTER_READ {
        return Err(S9SeVilError::CrcMismatch {
            expected: expected[4],
            observed: ISSUE2_CAPTURED_REGISTER_READ[4],
        });
    }
    Ok(())
}

fn is_known_vil_header(header: u8) -> bool {
    matches!(
        header,
        HDR_SET_ADDR
            | HDR_WRITE_SINGLE
            | HDR_READ_SINGLE
            | HDR_WRITE_ALL
            | HDR_READ_ALL
            | HDR_INACTIVE_ALL
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue2_capture_uses_32_bit_crc5_and_keeps_the_register_byte() {
        admit_issue2_captured_short_frame().unwrap();
        assert_eq!(crc5_bits(&[0x42, 0x05, 0x78], 24), 0x11);
        assert_ne!(crc5_bits(&[0x42, 0x05, 0x78], 24), 0x1C);
        assert_ne!(
            crate::s9se_regs::pack_read_vil(0x78, 0, false)[4],
            ISSUE2_CAPTURED_REGISTER_READ[4]
        );

        // Appending CRC5/27 as the fourth byte gives a zero 32-bit residue.
        for chip in 0..=u8::MAX {
            let short_crc = crc5_bits(&[0x42, 0x05, chip], 27);
            assert_eq!(crc5_bits(&[0x42, 0x05, chip, short_crc], 32), 0);
            if chip <= 0xec && chip % 4 == 0 {
                assert_eq!(short_crc == 0x1c, matches!(chip, 0x78 | 0xec));
            }
        }

        // Known answers for the runtime read builder away from the ambiguous words.
        for (chip, reg, broadcast, expected) in [
            (0x78, 0x18, false, [0x42, 5, 0x78, 0x18, 0x14]),
            (0x74, 0x1c, false, [0x42, 5, 0x74, 0x1c, 0x04]),
            (0x9c, 0x1c, false, [0x42, 5, 0x9c, 0x1c, 0x16]),
            (0, 0, true, [0x52, 5, 0, 0, 0x0a]),
        ] {
            assert_eq!(
                crate::s9se_regs::pack_read_vil(chip, reg, broadcast),
                expected
            );
        }
        assert_eq!(crc5_bits(&[0x42, 5, 0x74], 27), 0x0a);
        assert_eq!(crc5_bits(&[0x42, 5, 0x9c], 27), 0x13);
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Issue2BcReading {
        Both,
        VilOnly,
        ShortOnly,
        Neither,
    }

    fn bc_words(frame: &[u8; 5]) -> [u32; 2] {
        [
            u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]),
            u32::from_be_bytes([frame[4], 0, 0, 0]),
        ]
    }

    fn classify(words: [u32; 2]) -> Issue2BcReading {
        let [b0, b1, b2, b3] = words[0].to_be_bytes();
        let [b4, p1, p2, p3] = words[1].to_be_bytes();
        let header_ok = matches!(b0, HDR_READ_SINGLE | HDR_READ_ALL) && b1 == VIL_LEN_SHORT;
        let vil_ok = header_ok
            && p1 == 0
            && p2 == 0
            && p3 == 0
            && crc5_bits(&[b0, b1, b2, b3], CRC5_VIL_SHORT_BITS) == b4;
        let short_ok = header_ok && words[1] == 0 && crc5_bits(&[b0, b1, b2], 27) == b3;
        match (vil_ok, short_ok) {
            (true, true) => Issue2BcReading::Both,
            (true, false) => Issue2BcReading::VilOnly,
            (false, true) => Issue2BcReading::ShortOnly,
            (false, false) => Issue2BcReading::Neither,
        }
    }

    #[test]
    fn issue2_capture_crc_cannot_choose_between_readings() {
        // (1) Reported Issue #2 BC word pair fits both readings and matches the VIL builder.
        let reported = [0x4205_781Cu32, 0];
        assert_eq!(classify(reported), Issue2BcReading::Both);
        assert_eq!(bc_words(&ISSUE2_CAPTURED_REGISTER_READ), reported);
        assert_eq!(
            bc_words(&crate::s9se_regs::pack_read_vil(0x78, 0x1c, false)),
            reported
        );

        // (2) & (3) CRC5 residue identity across all 256 chip addresses:
        // appending CRC5/27 as byte 3 always gives CRC5/32 == 0, so B-form words
        // never classify as ShortOnly.
        for chip in 0u8..=u8::MAX {
            let short_crc = crc5_bits(&[HDR_READ_SINGLE, VIL_LEN_SHORT, chip], 27);
            assert_eq!(
                crc5_bits(&[HDR_READ_SINGLE, VIL_LEN_SHORT, chip, short_crc], CRC5_VIL_SHORT_BITS),
                0
            );
            let b_words = [
                u32::from_be_bytes([HDR_READ_SINGLE, VIL_LEN_SHORT, chip, short_crc]),
                0,
            ];
            let reading = classify(b_words);
            assert_ne!(reading, Issue2BcReading::ShortOnly);
            assert_eq!(reading, Issue2BcReading::Both);
        }

        // (4) Among populated stride-4 addresses (0x00..=0xEC step 4), A (reg 0x1c) and B
        // words coincide only at 0x78 and 0xEC.
        let mut collisions = Vec::new();
        for chip in (0u8..=0xEC).step_by(4) {
            let a_words = bc_words(&crate::s9se_regs::pack_read_vil(chip, 0x1c, false));
            let short_crc = crc5_bits(&[HDR_READ_SINGLE, VIL_LEN_SHORT, chip], 27);
            let b_words = [
                u32::from_be_bytes([HDR_READ_SINGLE, VIL_LEN_SHORT, chip, short_crc]),
                0,
            ];
            if a_words == b_words {
                collisions.push(chip);
            }
        }
        assert_eq!(collisions.as_slice(), &[0x78, 0xEC]);

        // (5) Discriminating vectors between reading A (5-byte VIL) and reading B (4-byte short).
        let v_78_18 = bc_words(&crate::s9se_regs::pack_read_vil(0x78, 0x18, false));
        assert_eq!(v_78_18, [0x4205_7818, 0x1400_0000]);
        assert_eq!(classify(v_78_18), Issue2BcReading::VilOnly);

        let v_9c_1c = bc_words(&crate::s9se_regs::pack_read_vil(0x9c, 0x1c, false));
        assert_eq!(v_9c_1c, [0x4205_9C1C, 0x1600_0000]);
        assert_eq!(classify(v_9c_1c), Issue2BcReading::VilOnly);
        let b_9c = [
            u32::from_be_bytes([
                HDR_READ_SINGLE,
                VIL_LEN_SHORT,
                0x9c,
                crc5_bits(&[HDR_READ_SINGLE, VIL_LEN_SHORT, 0x9c], 27),
            ]),
            0,
        ];
        assert_eq!(b_9c, [0x4205_9C13, 0]);
        assert_eq!(classify(b_9c), Issue2BcReading::Both);

        let v_74_1c = bc_words(&crate::s9se_regs::pack_read_vil(0x74, 0x1c, false));
        assert_eq!(v_74_1c, [0x4205_741C, 0x0400_0000]);
        assert_eq!(classify(v_74_1c), Issue2BcReading::VilOnly);
        let b_74 = [
            u32::from_be_bytes([
                HDR_READ_SINGLE,
                VIL_LEN_SHORT,
                0x74,
                crc5_bits(&[HDR_READ_SINGLE, VIL_LEN_SHORT, 0x74], 27),
            ]),
            0,
        ];
        assert_eq!(b_74, [0x4205_740A, 0]);
        assert_eq!(classify(b_74), Issue2BcReading::Both);

        let v_bcast_0 = bc_words(&crate::s9se_regs::pack_read_vil(0x00, 0x00, true));
        assert_eq!(v_bcast_0, [0x5205_0000, 0x0A00_0000]);
        assert_eq!(classify(v_bcast_0), Issue2BcReading::VilOnly);

        // Negative control: corrupted CRC byte fits neither reading.
        assert_eq!(classify([0x4205_781C, 0x0100_0000]), Issue2BcReading::Neither);
    }

    #[test]
    fn fpga_offsets_are_refused_as_headers() {
        for b in FPGA_OFFSETS_NOT_UART {
            assert!(refuse_fpga_offset_as_uart_opcode(*b).is_err());
            assert!(pack_vil_short(*b, 0).is_err());
        }
        refuse_fpga_offset_as_uart_opcode(HDR_READ_SINGLE).unwrap();
    }

    #[test]
    fn vil_inactive_is_32bit_crc5() {
        let frame = pack_chain_inactive_vil();
        assert_eq!(frame[0], 0x53);
        assert_eq!(frame[1], 5);
        assert_eq!(frame[4], crc5_bits(&frame[..4], 32));
    }

    #[test]
    fn set_address_vil_is_5_bytes() {
        let frame = pack_set_address_vil(0x78);
        assert_eq!(frame[0], 0x40);
        assert_eq!(frame[2], 0x78);
        assert_eq!(frame[4], crc5_bits(&frame[..4], 32));
    }

    #[test]
    fn set_config_is_9_bytes_64bit_crc5() {
        let frame = pack_set_config_single(0x00, 0x00, 0);
        assert_eq!(frame[0], HDR_WRITE_SINGLE);
        assert_eq!(frame[1], 9);
        assert_eq!(frame.len(), 9);
        assert_eq!(frame[8], crc5_bits(&frame[..8], 64));
        let all = pack_set_config_all(0, 0x18, 0x3A01);
        assert_eq!(all[0], HDR_WRITE_ALL);
        assert_eq!(all[3], 0x18);
    }
}
