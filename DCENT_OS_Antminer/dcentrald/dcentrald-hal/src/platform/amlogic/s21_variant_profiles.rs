//! Typed Amlogic S21+ / Pro+ / Plus+ / Immersion / T21 / S21e-Hydro variant
//! profiles, PSU bindings, and fail-closed GPIO437 polarity policy.
//!
//! # Safety & Honesty Invariants
//! - `gpio437_polarity` is `Some(Gpio437Polarity::ActiveLow)` ONLY for two-vendor
//!   traced `am3-t21` (`BHB68701` / `BHB68703` per `dcentrald_common::amlogic_gpio437`,
//!   corroborated by Braiins r13 + VNish T21 1.2.7 cgminer).
//! - ALL untraced Amlogic variants (`amlogic-s21plus`, `amlogic-s21proplus`,
//!   `amlogic-s21plusplus`, `amlogic-s21imm`, `amlogic-s21xpimm`, `amlogic-s21ehydro`)
//!   explicitly carry `gpio437_polarity: None` and FAIL CLOSED on any GPIO437
//!   readback or drive attempt. Polarity is NEVER guessed or inherited from a sibling.
//! - No TAS5782M audio-DAC registers exist or are invented anywhere in this module;
//!   all voltage control binds strictly to traced APW11 / APW11A / APW12 / APW17 laws.
//! - Topologies are single-sourced from `dcentrald_common::{bm1370_board_profiles,
//!   t21_bm1368_profile, hydro_cooling_feedback}` and `dcentrald-silicon-profiles::hydro_fleet`.

use crate::hydro_sensors::psu_apw11_hydro::{
    Apw11DacLaw, T21Apw11aVoltageOwner, APW11_I2C_ADDR,
};
use crate::platform::amlogic::s21_psu::ProductionProfile;
use crate::{HalError, Result};
use dcentrald_common::amlogic_gpio437::resolve_identity_recipe;
use dcentrald_common::bm1370_board_profiles::Bm1370BoardProfile;
use dcentrald_common::board_desc::AsicProtocolIdentity;
use dcentrald_common::cooling_medium::CoolingMedium;
use dcentrald_common::t21_bm1368_profile::T21 as T21_COMMON;
use dcentrald_common::voltage_rail::{BenchPsuIdentity, VoltageRailError, T21_APW11A_VERSION_KEYS};

/// Explicit GPIO437 electrical polarity state.
///
/// Only populated when two independent vendor control-flow traces agree on the
/// exact board target + hashboard identity. Untraced variants use `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gpio437Polarity {
    /// Raw `0` = PSU rail ON, raw `1` = PSU rail OFF.
    ActiveLow,
    /// Raw `1` = PSU rail ON, raw `0` = PSU rail OFF.
    ActiveHigh,
}

impl Gpio437Polarity {
    pub const fn on_raw(self) -> u8 {
        match self {
            Self::ActiveLow => 0,
            Self::ActiveHigh => 1,
        }
    }

    pub const fn off_raw(self) -> u8 {
        match self {
            Self::ActiveLow => 1,
            Self::ActiveHigh => 0,
        }
    }
}

/// Traced PSU family binding for an Amlogic S21-family variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmlogicVariantPsuBinding {
    /// T21 stock-declared APW11A key set at I2C `0x10` (`T21_APW11A_VERSION_KEYS`).
    T21Apw11a {
        i2c_addr_7bit: u8,
        version_keys: &'static [u8],
    },
    /// Air-cooled modern S21 Pro/XP/Plus auto-discovery (APW121215 + APW171215;
    /// strictly refuses immersion `0x6a` and APW11 hydro keys).
    ModernProXpAuto {
        profile: ProductionProfile,
    },
    /// Immersion APW121417 (`0x6a`, 12.4–16.0 V, `N = 1133.0 - 70.83*V`).
    ImmersionApw121417 {
        profile: ProductionProfile,
        version_key: u16,
    },
    /// Hydro APW11 key `101` (`0x65`, 17.0–21.6 V, `N = 765.411764 - 35.833333*V`).
    Apw11Hydro {
        i2c_addr_7bit: u8,
        version_key: u16,
        law: Apw11DacLaw,
    },
}

/// Thermal sensor bus topology class for an Amlogic S21-family variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmlogicSensorAccessKind {
    /// Air-cooled control-board / hashboard standard I2C + PIC path.
    AirStandard,
    /// Class A — per-chain PIC1704 relay (`IHB68601`).
    ViaPic,
    /// Class B — direct Linux `/dev/i2c-*` LM75A (`amlogic-s21ehydro`).
    DirectI2c,
    /// Class C — bus-switch mux segments (`M1HB70601/02`).
    ViaBusSwitch,
}

/// Typed, immutable hardware profile for one Amlogic S21-family / T21 / Immersion
/// / S21e-Hydro variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmlogicS21VariantProfile {
    /// Canonical DCENTos board target name.
    pub board_target: &'static str,
    /// Alternate catalog / census target aliases (empty if none).
    pub target_aliases: &'static [&'static str],
    /// Exact factory hashboard model identifiers admitted by this profile.
    pub board_names: &'static [&'static str],
    /// Silicon protocol family.
    pub asic: AsicProtocolIdentity,
    /// Physical hashboard chain count.
    pub chains: u8,
    /// Voltage domains per chain.
    pub domains_per_chain: u8,
    /// Chips per voltage domain.
    pub chips_per_domain: u8,
    /// Exact ASIC chip population per chain (`domains_per_chain * chips_per_domain`).
    pub chips_per_chain: u16,
    /// ASIC register address interval (`asic_addr_interval`).
    pub address_interval: u8,
    /// Cooling medium (`None` = air-cooled, `Some(Hydro)` or `Some(Immersion)`).
    pub cooling_medium: Option<CoolingMedium>,
    /// Chassis fan count (0 for hydro / immersion; 4 for air).
    pub chassis_fans: u8,
    /// Thermal sensor bus access class.
    pub sensor_access: AmlogicSensorAccessKind,
    /// Traced PSU profile binding (never TAS5782M).
    pub psu_binding: AmlogicVariantPsuBinding,
    /// Traced GPIO437 polarity, or `None` (MUST fail closed on readback/drive).
    pub gpio437_polarity: Option<Gpio437Polarity>,
}

impl AmlogicS21VariantProfile {
    /// Exact full-unit ASIC population (`chains * chips_per_chain`).
    pub const fn chips_per_unit(&self) -> u16 {
        self.chips_per_chain * (self.chains as u16)
    }

    /// True if `target` matches this profile's canonical `board_target` or an alias.
    pub fn matches_target(&self, target: &str) -> bool {
        self.board_target == target || self.target_aliases.contains(&target)
    }

    /// Validate a GPIO437 raw sysfs readback (`"0"` or `"1"`) against this
    /// profile's polarity contract.
    ///
    /// - Returns `Err` (fail-closed) whenever `gpio437_polarity` is `None`.
    /// - Cross-checks `dcentrald_common::amlogic_gpio437::resolve_identity_recipe`
    ///   when a hashboard identity is supplied so partially-traced revisions (such
    ///   as T21 `BHB68705`) stay fail-closed.
    /// - Returns `Ok(true)` if the rail reads as energized (`ON`), `Ok(false)` if `OFF`.
    pub fn validate_gpio437_readback(
        &self,
        hashboard_name: &str,
        raw_value: &str,
    ) -> Result<bool> {
        let polarity = self.gpio437_polarity.ok_or_else(|| {
            HalError::Platform(format!(
                "GPIO437 readback refused fail-closed for untraced variant {}",
                self.board_target
            ))
        })?;
        let recipe = resolve_identity_recipe(self.board_target, hashboard_name).map_err(|e| {
            HalError::Platform(format!(
                "GPIO437 polarity contract refused {} / {}: {e:?}",
                self.board_target, hashboard_name
            ))
        })?;
        if recipe.on_raw() != polarity.on_raw() || recipe.off_raw() != polarity.off_raw() {
            return Err(HalError::Platform(format!(
                "GPIO437 polarity mismatch between profile and contract for {}",
                self.board_target
            )));
        }
        let bit = match raw_value.trim() {
            "0" => 0u8,
            "1" => 1u8,
            other => {
                return Err(HalError::Platform(format!(
                    "GPIO437 non-binary readback {other:?} on {}",
                    self.board_target
                )));
            }
        };
        Ok(bit == polarity.on_raw())
    }

    /// Construct a validated [`T21Apw11aVoltageOwner`] if this profile is `T21`
    /// and the observed bench PSU identity matches stock `APW11A @ 0x10`.
    pub fn resolve_t21_voltage_owner(
        &self,
        identity: BenchPsuIdentity<'_>,
        firmware_word: Option<u16>,
        use_alt_113_law: bool,
    ) -> std::result::Result<T21Apw11aVoltageOwner, VoltageRailError> {
        match self.psu_binding {
            AmlogicVariantPsuBinding::T21Apw11a { .. } => {
                T21Apw11aVoltageOwner::new(identity, firmware_word, use_alt_113_law)
            }
            _ => Err(VoltageRailError::Unsupported {
                detail: format!(
                    "T21 APW11A voltage owner is not bound to variant {}",
                    self.board_target
                ),
            }),
        }
    }
}

/// Antminer T21 (`am3-t21`, BM1368, 3×108 = 324, 12×9, interval 2).
/// Two-vendor-traced `ActiveLow` GPIO437 (`0=ON, 1=OFF`) for `BHB68701`/`BHB68703`.
pub const T21: AmlogicS21VariantProfile = AmlogicS21VariantProfile {
    board_target: T21_COMMON.board_target,
    target_aliases: &["amlogic-t21"],
    board_names: T21_COMMON.board_names,
    asic: AsicProtocolIdentity::Bm1368,
    chains: T21_COMMON.chains,
    domains_per_chain: T21_COMMON.domains_per_board,
    chips_per_domain: T21_COMMON.chips_per_domain,
    chips_per_chain: T21_COMMON.chips_per_chain,
    address_interval: T21_COMMON.address_interval,
    cooling_medium: None,
    chassis_fans: T21_COMMON.fans,
    sensor_access: AmlogicSensorAccessKind::AirStandard,
    psu_binding: AmlogicVariantPsuBinding::T21Apw11a {
        i2c_addr_7bit: APW11_I2C_ADDR,
        version_keys: T21_APW11A_VERSION_KEYS,
    },
    gpio437_polarity: Some(Gpio437Polarity::ActiveLow),
};

/// Antminer S21+ (`amlogic-s21plus`, BM1370, 3×55 = 165, 11×5, interval 2).
/// Untraced GPIO437 polarity -> `None` (fail-closed on readback).
pub const S21_PLUS: AmlogicS21VariantProfile = AmlogicS21VariantProfile {
    board_target: Bm1370BoardProfile::PLUS.board_target,
    target_aliases: &["am3-s21plus"],
    board_names: Bm1370BoardProfile::PLUS.board_names,
    asic: AsicProtocolIdentity::Bm1370,
    chains: 3,
    domains_per_chain: Bm1370BoardProfile::PLUS.domains_per_board,
    chips_per_domain: Bm1370BoardProfile::PLUS.chips_per_domain,
    chips_per_chain: Bm1370BoardProfile::PLUS.chips_per_chain,
    address_interval: 2,
    cooling_medium: None,
    chassis_fans: 4,
    sensor_access: AmlogicSensorAccessKind::AirStandard,
    psu_binding: AmlogicVariantPsuBinding::ModernProXpAuto {
        profile: ProductionProfile::ModernProXpAuto,
    },
    gpio437_polarity: None,
};

/// Antminer S21 Pro+ (`amlogic-s21proplus`, BM1370, 3×65 = 195, 13×5, interval 2, `A3HB70606`).
/// Untraced GPIO437 polarity -> `None` (fail-closed on readback).
pub const S21_PRO_PLUS: AmlogicS21VariantProfile = AmlogicS21VariantProfile {
    board_target: "amlogic-s21proplus",
    target_aliases: &["am3-s21proplus"],
    board_names: &["A3HB70606"],
    asic: AsicProtocolIdentity::Bm1370,
    chains: 3,
    domains_per_chain: 13,
    chips_per_domain: 5,
    chips_per_chain: 65,
    address_interval: 2,
    cooling_medium: None,
    chassis_fans: 4,
    sensor_access: AmlogicSensorAccessKind::AirStandard,
    psu_binding: AmlogicVariantPsuBinding::ModernProXpAuto {
        profile: ProductionProfile::ModernProXpAuto,
    },
    gpio437_polarity: None,
};

/// Antminer S21++ (`amlogic-s21plusplus`, BM1370, 3×55 = 165, 11×5, interval 2, `A3HB70705`).
/// Untraced GPIO437 polarity -> `None` (fail-closed on readback).
pub const S21_PLUS_PLUS: AmlogicS21VariantProfile = AmlogicS21VariantProfile {
    board_target: "amlogic-s21plusplus",
    target_aliases: &["am3-s21plusplus"],
    board_names: &["A3HB70705"],
    asic: AsicProtocolIdentity::Bm1370,
    chains: 3,
    domains_per_chain: 11,
    chips_per_domain: 5,
    chips_per_chain: 55,
    address_interval: 2,
    cooling_medium: None,
    chassis_fans: 4,
    sensor_access: AmlogicSensorAccessKind::AirStandard,
    psu_binding: AmlogicVariantPsuBinding::ModernProXpAuto {
        profile: ProductionProfile::ModernProXpAuto,
    },
    gpio437_polarity: None,
};

/// Antminer S21 Immersion (`amlogic-s21imm` / `am3-s21-imm`, BM1368, 3×156 = 468, 13×12,
/// `IHB68601`, APW121417 `0x6a` 12.4–16.0 V, 0 fans, `ViaPic` sensors).
/// Untraced GPIO437 polarity -> `None` (fail-closed on readback).
pub const S21_IMM: AmlogicS21VariantProfile = AmlogicS21VariantProfile {
    board_target: "amlogic-s21imm",
    target_aliases: &["am3-s21-imm"],
    board_names: &["IHB68601"],
    asic: AsicProtocolIdentity::Bm1368,
    chains: 3,
    domains_per_chain: 13,
    chips_per_domain: 12,
    chips_per_chain: 156,
    address_interval: 1,
    cooling_medium: Some(CoolingMedium::Immersion),
    chassis_fans: 0,
    sensor_access: AmlogicSensorAccessKind::ViaPic,
    psu_binding: AmlogicVariantPsuBinding::ImmersionApw121417 {
        profile: ProductionProfile::ImmersionApw121417,
        version_key: 0x6a,
    },
    gpio437_polarity: None,
};

/// Antminer S21 XP Immersion (`amlogic-s21xpimm` / `am3-s21xp-imm`, BM1370, 3×91 = 273, 13×7,
/// `M1HB70601`/`M1HB70602`, APW121417 `0x6a` 12.4–16.0 V, 0 fans, `ViaBusSwitch` sensors).
/// Untraced GPIO437 polarity -> `None` (fail-closed on readback).
pub const S21_XP_IMM: AmlogicS21VariantProfile = AmlogicS21VariantProfile {
    board_target: "amlogic-s21xpimm",
    target_aliases: &["am3-s21xp-imm"],
    board_names: &["M1HB70601", "M1HB70602"],
    asic: AsicProtocolIdentity::Bm1370,
    chains: 3,
    domains_per_chain: 13,
    chips_per_domain: 7,
    chips_per_chain: 91,
    address_interval: 2,
    cooling_medium: Some(CoolingMedium::Immersion),
    chassis_fans: 0,
    sensor_access: AmlogicSensorAccessKind::ViaBusSwitch,
    psu_binding: AmlogicVariantPsuBinding::ImmersionApw121417 {
        profile: ProductionProfile::ImmersionApw121417,
        version_key: 0x6a,
    },
    gpio437_polarity: None,
};

/// Antminer S21e Hydro on Amlogic (`amlogic-s21ehydro`, BM1370, 3×85 = 255, 17×5,
/// stock FR-1.42 interval 1, `H6HB70801`/`H6HB70802`, APW11 key `101` 17.0–21.6 V,
/// 0 fans, `DirectI2c` sensors on AML `i2c@1e000`).
/// Untraced GPIO437 polarity -> `None` (fail-closed on readback).
pub const S21E_HYDRO: AmlogicS21VariantProfile = AmlogicS21VariantProfile {
    board_target: "amlogic-s21ehydro",
    target_aliases: &[],
    board_names: &["H6HB70801", "H6HB70802"],
    asic: AsicProtocolIdentity::Bm1370,
    chains: 3,
    domains_per_chain: 17,
    chips_per_domain: 5,
    chips_per_chain: 85,
    address_interval: 1,
    cooling_medium: Some(CoolingMedium::Hydro),
    chassis_fans: 0,
    sensor_access: AmlogicSensorAccessKind::DirectI2c,
    psu_binding: AmlogicVariantPsuBinding::Apw11Hydro {
        i2c_addr_7bit: APW11_I2C_ADDR,
        version_key: 101,
        law: Apw11DacLaw::Apw11HydroHv,
    },
    gpio437_polarity: None,
};

/// Complete table of the 7 Amlogic S21-family / T21 / Immersion / S21e-Hydro profiles.
pub const ALL_S21_VARIANT_PROFILES: [&AmlogicS21VariantProfile; 7] = [
    &T21,
    &S21_PLUS,
    &S21_PRO_PLUS,
    &S21_PLUS_PLUS,
    &S21_IMM,
    &S21_XP_IMM,
    &S21E_HYDRO,
];

/// Look up an Amlogic variant profile by canonical target or alias.
pub fn for_board_target(target: &str) -> Option<&'static AmlogicS21VariantProfile> {
    ALL_S21_VARIANT_PROFILES
        .iter()
        .copied()
        .find(|p| p.matches_target(target))
}

/// Look up an Amlogic variant profile by exact factory hashboard model string.
pub fn for_hashboard_name(board_name: &str) -> Option<&'static AmlogicS21VariantProfile> {
    ALL_S21_VARIANT_PROFILES
        .iter()
        .copied()
        .find(|p| p.board_names.contains(&board_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_seven_profiles_have_exact_topologies_and_unique_identities() {
        assert_eq!(ALL_S21_VARIANT_PROFILES.len(), 7);
        for (i, profile) in ALL_S21_VARIANT_PROFILES.iter().enumerate() {
            assert_eq!(
                u16::from(profile.domains_per_chain) * u16::from(profile.chips_per_domain),
                profile.chips_per_chain,
                "{} domain*chip mismatch",
                profile.board_target
            );
            assert_eq!(
                for_board_target(profile.board_target),
                Some(*profile),
                "lookup by canonical target {}",
                profile.board_target
            );
            for alias in profile.target_aliases {
                assert_eq!(for_board_target(alias), Some(*profile));
            }
            for &name in profile.board_names {
                assert_eq!(for_hashboard_name(name), Some(*profile));
            }
            for other in &ALL_S21_VARIANT_PROFILES[..i] {
                assert_ne!(profile.board_target, other.board_target);
            }
        }
        assert_eq!(T21.chips_per_unit(), 324);
        assert_eq!(S21_PLUS.chips_per_unit(), 165);
        assert_eq!(S21_PRO_PLUS.chips_per_unit(), 195);
        assert_eq!(S21_PLUS_PLUS.chips_per_unit(), 165);
        assert_eq!(S21_IMM.chips_per_unit(), 468);
        assert_eq!(S21_XP_IMM.chips_per_unit(), 273);
        assert_eq!(S21E_HYDRO.chips_per_unit(), 255);
    }

    #[test]
    fn untraced_variants_fail_closed_on_gpio437_and_only_traced_t21_admits() {
        // Traced T21 BHB68701 / BHB68703: ActiveLow (0=ON, 1=OFF).
        assert_eq!(T21.gpio437_polarity, Some(Gpio437Polarity::ActiveLow));
        for board in ["BHB68701", "BHB68703"] {
            assert_eq!(T21.validate_gpio437_readback(board, "0\n").unwrap(), true);
            assert_eq!(T21.validate_gpio437_readback(board, "1\n").unwrap(), false);
            assert!(T21.validate_gpio437_readback(board, "2").is_err());
        }
        // Untraced T21 revision BHB68705 stays fail-closed via amlogic_gpio437 contract.
        assert!(T21.validate_gpio437_readback("BHB68705", "0").is_err());

        // ALL 6 untraced Amlogic variants MUST keep gpio437_polarity = None and refuse.
        for profile in [
            &S21_PLUS,
            &S21_PRO_PLUS,
            &S21_PLUS_PLUS,
            &S21_IMM,
            &S21_XP_IMM,
            &S21E_HYDRO,
        ] {
            assert_eq!(
                profile.gpio437_polarity, None,
                "{} must NEVER invent GPIO437 polarity",
                profile.board_target
            );
            assert!(profile
                .validate_gpio437_readback(profile.board_names[0], "0")
                .is_err());
            assert!(profile
                .validate_gpio437_readback(profile.board_names[0], "1")
                .is_err());
        }
    }

    #[test]
    fn psu_bindings_match_cooling_medium_and_t21_owner_resolves() {
        // Immersion profiles bind ImmersionApw121417 (0x6a) and have 0 fans.
        for imm in [&S21_IMM, &S21_XP_IMM] {
            assert_eq!(imm.cooling_medium, Some(CoolingMedium::Immersion));
            assert_eq!(imm.chassis_fans, 0);
            assert!(matches!(
                imm.psu_binding,
                AmlogicVariantPsuBinding::ImmersionApw121417 {
                    profile: ProductionProfile::ImmersionApw121417,
                    version_key: 0x6a,
                }
            ));
            assert_eq!(
                ProductionProfile::for_immersion_target(imm.board_target),
                Some(ProductionProfile::ImmersionApw121417)
            );
        }

        // S21e Hydro binds APW11 key 101 (17.0..=21.6V) and has 0 fans.
        assert_eq!(S21E_HYDRO.cooling_medium, Some(CoolingMedium::Hydro));
        assert_eq!(S21E_HYDRO.chassis_fans, 0);
        assert!(matches!(
            S21E_HYDRO.psu_binding,
            AmlogicVariantPsuBinding::Apw11Hydro {
                i2c_addr_7bit: 0x10,
                version_key: 101,
                law: Apw11DacLaw::Apw11HydroHv,
            }
        ));

        // T21 voltage owner resolves cleanly for stock APW11A key 66 and refuses non-T21.
        let owner = T21
            .resolve_t21_voltage_owner(
                BenchPsuIdentity {
                    family: "APW11A",
                    address_7bit: 0x10,
                    version: 66,
                },
                None,
                false,
            )
            .expect("T21 APW11A key 66");
        assert_eq!(owner.encode_voltage(19.0).unwrap().dac_code, 85);
        assert!(S21_PLUS
            .resolve_t21_voltage_owner(
                BenchPsuIdentity {
                    family: "APW11A",
                    address_7bit: 0x10,
                    version: 66,
                },
                None,
                false,
            )
            .is_err());
    }
}
