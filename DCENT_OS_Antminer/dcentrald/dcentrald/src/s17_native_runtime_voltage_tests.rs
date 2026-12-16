// SPDX-License-Identifier: GPL-3.0-or-later
use super::{factory, S17RuntimeProfile};

#[test]
fn effective_voltage_is_validated_before_apw9_programming() {
    let board = "am2-t17";
    let mut profile = S17RuntimeProfile::builtin(board).unwrap();
    // A 30-chip, 450 MHz T17 calibration with independent stored CRCs.
    let mut page = [0u8; 256];
    page[..4].copy_from_slice(&[0x97, 0x13, 1, 0]);
    page[28] = 2;
    page[0x1e..0x20].copy_from_slice(&0x4144u16.to_le_bytes());
    page[0x28..0x2a].copy_from_slice(&[0x97, 0x13]);
    page[0x2a..0x48].fill(90);
    page[0x4e] = 1;

    for (cv, crc, valid) in [
        (1800u16, 0x306bu16, true),
        (1850, 0x5126, true),
        (2100, 0x712a, true),
        (1450, 0x8e0b, false),
        (1799, 0xc02a, false),
        (2101, 0xe127, false),
    ] {
        profile.psu_voltage_cv = cv;
        page[0x48..0x4a].copy_from_slice(&cv.to_le_bytes());
        page[0x51..0x53].copy_from_slice(&crc.to_le_bytes());
        let selected = factory::decode(board, &page)
            .and_then(|record| factory::common_mode(&[record.clone(), record.clone(), record]));
        assert_eq!(
            (profile.validate(board).is_ok(), selected.is_ok()),
            (valid, valid)
        );
        if valid {
            assert_eq!(selected.unwrap(), (0, cv, 450));
            assert_eq!(profile.psu_voltage_cv, cv);
        }
    }
}
