// SPDX-License-Identifier: GPL-3.0-or-later
//! Hammer ST7789 i80 panel pin truth and collision guards.
//!
//! This module is intentionally pure: it records the byte-verified vendor pin
//! map and host-tests ownership without initializing the panel. GPIO15 remains
//! a bench blocker because it is a shared board-power + LCD-power net and the
//! vendor sequence drives it low; no runtime display code may touch it yet.

/// ST7789 i80 signal map shared by every held Hammer image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct St7789I80PinMap {
    pub dc: i32,
    pub wr: i32,
    pub cs: i32,
    pub data: [i32; 8],
    /// Shared board-power + LCD-power net. Metadata only; never drive from the
    /// current firmware.
    pub shared_power: i32,
}

pub const ST7789_DC_GPIO: i32 = 7;
pub const ST7789_WR_GPIO: i32 = 8;
pub const ST7789_CS_GPIO: i32 = 6;
pub const ST7789_DATA_GPIOS: [i32; 8] = [39, 40, 41, 42, 45, 46, 47, 48];
pub const ST7789_SHARED_POWER_GPIO: i32 = 15;

pub const fn st7789_i80_pin_map() -> St7789I80PinMap {
    St7789I80PinMap {
        dc: ST7789_DC_GPIO,
        wr: ST7789_WR_GPIO,
        cs: ST7789_CS_GPIO,
        data: ST7789_DATA_GPIOS,
        shared_power: ST7789_SHARED_POWER_GPIO,
    }
}

/// Every GPIO physically claimed by the panel block, including the shared
/// power net that must not be borrowed by another compiled peripheral.
pub const ST7789_ALL_GPIOS: [i32; 12] = [
    ST7789_DC_GPIO,
    ST7789_WR_GPIO,
    ST7789_CS_GPIO,
    ST7789_DATA_GPIOS[0],
    ST7789_DATA_GPIOS[1],
    ST7789_DATA_GPIOS[2],
    ST7789_DATA_GPIOS[3],
    ST7789_DATA_GPIOS[4],
    ST7789_DATA_GPIOS[5],
    ST7789_DATA_GPIOS[6],
    ST7789_DATA_GPIOS[7],
    ST7789_SHARED_POWER_GPIO,
];

pub fn overlap(left: &[i32], right: &[i32]) -> Vec<i32> {
    left.iter()
        .copied()
        .filter(|pin| right.contains(pin))
        .collect()
}

// ── Lilygo T-Display S3 ST7789V i80 LCD (Nerd-family boards) ────────────────
// Verified against upstream `ESP-Miner-NerdQAxePlus/main/displays/displayDriver.{h,cpp}`
// and the Lilygo T-Display S3 schematic. Unlike Hammer (where GPIO15 is a shared
// board-power net), on T-Display S3 GPIO15 is the dedicated LCD power rail
// (`TDISPLAYS3_PIN_PWR`, active HIGH) and GPIO38 is the LCD backlight (`BK_LIGHT`).

/// ST7789V 8-bit Intel 8080 parallel LCD pin map for Lilygo T-Display S3 Nerd boards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NerdSt7789PinMap {
    pub dc: i32,
    pub wr: i32,
    pub cs: i32,
    pub rd: i32,
    pub rst: i32,
    pub pwr: i32,
    pub backlight: i32,
    pub data: [i32; 8],
}

pub const NERD_ST7789_DC_GPIO: i32 = 7;
pub const NERD_ST7789_WR_GPIO: i32 = 8;
pub const NERD_ST7789_CS_GPIO: i32 = 6;
pub const NERD_ST7789_RD_GPIO: i32 = 9;
pub const NERD_ST7789_RST_GPIO: i32 = 5;
pub const NERD_ST7789_PWR_GPIO: i32 = 15;
pub const NERD_ST7789_BL_GPIO: i32 = 38;
pub const NERD_ST7789_DATA_GPIOS: [i32; 8] = [39, 40, 41, 42, 45, 46, 47, 48];

/// Landscape panel geometry after `swap_xy(true)` (320×170 with (0, 35) GRAM gap).
pub const NERD_ST7789_WIDTH: usize = 320;
pub const NERD_ST7789_HEIGHT: usize = 170;
pub const NERD_ST7789_GAP_X: i32 = 0;
pub const NERD_ST7789_GAP_Y: i32 = 35;
pub const NERD_ST7789_PCLK_HZ: u32 = 6_528_000;

pub const fn nerd_st7789_pin_map() -> NerdSt7789PinMap {
    NerdSt7789PinMap {
        dc: NERD_ST7789_DC_GPIO,
        wr: NERD_ST7789_WR_GPIO,
        cs: NERD_ST7789_CS_GPIO,
        rd: NERD_ST7789_RD_GPIO,
        rst: NERD_ST7789_RST_GPIO,
        pwr: NERD_ST7789_PWR_GPIO,
        backlight: NERD_ST7789_BL_GPIO,
        data: NERD_ST7789_DATA_GPIOS,
    }
}

/// All 15 GPIOs driven by the Lilygo T-Display S3 ST7789V i80 LCD driver.
pub const NERD_ST7789_ALL_GPIOS: [i32; 15] = [
    NERD_ST7789_DC_GPIO,
    NERD_ST7789_WR_GPIO,
    NERD_ST7789_CS_GPIO,
    NERD_ST7789_RD_GPIO,
    NERD_ST7789_RST_GPIO,
    NERD_ST7789_PWR_GPIO,
    NERD_ST7789_BL_GPIO,
    NERD_ST7789_DATA_GPIOS[0],
    NERD_ST7789_DATA_GPIOS[1],
    NERD_ST7789_DATA_GPIOS[2],
    NERD_ST7789_DATA_GPIOS[3],
    NERD_ST7789_DATA_GPIOS[4],
    NERD_ST7789_DATA_GPIOS[5],
    NERD_ST7789_DATA_GPIOS[6],
    NERD_ST7789_DATA_GPIOS[7],
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn hammer_st7789_pin_map_is_byte_verified_and_unique() {
        let pins = st7789_i80_pin_map();
        assert_eq!((pins.dc, pins.wr, pins.cs), (7, 8, 6));
        assert_eq!(pins.data, [39, 40, 41, 42, 45, 46, 47, 48]);
        assert_eq!(pins.shared_power, 15);
        assert_eq!(
            ST7789_ALL_GPIOS
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .len(),
            ST7789_ALL_GPIOS.len(),
            "the panel map must not assign one GPIO to two panel signals"
        );
    }

    #[test]
    fn hammer_i2c_and_control_outputs_never_reuse_a_panel_gpio() {
        assert!(overlap(&ST7789_ALL_GPIOS, &[44, 43]).is_empty());
        // GPIO46 was previously driven push-pull as a fake buck-enable. It is
        // panel D5, so Hammer now uses the explicit -1/no-buck sentinel.
        assert!(ST7789_ALL_GPIOS.contains(&46));
        for model in [
            crate::board::BitAxeModel::HammerBc01,
            crate::board::BitAxeModel::HammerBc01Pro,
            crate::board::BitAxeModel::HammerBc02,
            crate::board::BitAxeModel::HammerBc04,
            crate::board::BitAxeModel::HammerDc02,
            crate::board::BitAxeModel::HammerDc04,
            crate::board::BitAxeModel::HammerDc06,
        ] {
            let cfg = crate::board::BoardConfig::for_model(model);
            assert_eq!((cfg.i2c_sda_pin, cfg.i2c_scl_pin), (44, 43));
            assert_eq!(cfg.buck_enable_pin, -1, "{model:?}");
            for pin in [
                cfg.i2c_sda_pin,
                cfg.i2c_scl_pin,
                cfg.asic_reset_pin,
                cfg.led_pin,
            ] {
                assert!(
                    !ST7789_ALL_GPIOS.contains(&pin),
                    "{model:?} binds GPIO{pin}, which belongs to the panel"
                );
            }
        }
    }

    #[cfg(feature = "pins-lora")]
    #[test]
    fn lora_collision_set_is_exact_and_requires_compile_refusal() {
        use crate::lora_pins::*;
        let lora = [
            LORA_SCLK_GPIO,
            LORA_MOSI_GPIO,
            LORA_MISO_GPIO,
            LORA_NSS_GPIO,
            LORA_BUSY_GPIO,
            LORA_DIO1_GPIO,
            LORA_NRESET_GPIO,
            LORA_TXEN_GPIO,
            LORA_RXEN_GPIO,
        ];
        assert_eq!(overlap(&ST7789_ALL_GPIOS, &lora), [7, 8, 6, 15]);
    }

    #[cfg(feature = "eth-w5500")]
    #[test]
    fn bap_w5500_collision_set_is_exact_and_requires_compile_refusal() {
        use crate::eth::*;
        let w5500 = [
            W5500_MISO_GPIO,
            W5500_MOSI_GPIO,
            W5500_SCLK_GPIO,
            W5500_CS_GPIO,
        ];
        assert_eq!(overlap(&ST7789_ALL_GPIOS, &w5500), [39, 40, 41, 42]);
    }

    #[test]
    fn nerd_tdisplay_s3_st7789_pin_map_is_unique_and_avoids_nerd_peripherals() {
        let pins = nerd_st7789_pin_map();
        assert_eq!(
            (pins.dc, pins.wr, pins.cs, pins.rd, pins.rst, pins.pwr, pins.backlight),
            (7, 8, 6, 9, 5, 15, 38)
        );
        assert_eq!(pins.data, [39, 40, 41, 42, 45, 46, 47, 48]);
        assert_eq!(
            NERD_ST7789_ALL_GPIOS
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .len(),
            NERD_ST7789_ALL_GPIOS.len(),
            "T-Display S3 ST7789V pin map must not duplicate any GPIO"
        );
        // Must not overlap Nerd I2C (18,17), ASIC UART (43,44), ASIC reset (1),
        // buck EN (10), LDO EN (13), status LED (4), or TMP451 mux (2,3,12).
        let nerd_bus_and_ctrl = [18, 17, 43, 44, 1, 10, 13, 4, 2, 3, 12];
        assert!(
            overlap(&NERD_ST7789_ALL_GPIOS, &nerd_bus_and_ctrl).is_empty(),
            "Nerd T-Display S3 LCD pins must never collide with Nerd board buses/control lines"
        );
    }
}
