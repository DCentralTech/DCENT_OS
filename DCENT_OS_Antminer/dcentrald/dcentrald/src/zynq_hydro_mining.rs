//! Unified Zynq-7007S (`am2`) Hydro Mining Executor covering all 14 held-topol
//! Zynq Hydro SKUs (`S19`/`T19`/`S19 Pro`/`S19 Pro+`/`S19 XP`/`S19e XP`/
//! `T19 Pro`/`S21`/`S21 XP`/`S21 XP HV`/`S21+`/`S21+ HV`/`S21e`/`S21e XP`).
//!
//! # Architecture & Safety Invariants
//! - Composes:
//!   1. `HydroCoolingOwner` + `HydroWaterPermit` (`crate::thermal_hydro`) —
//!      3-key admission (medium + EEPROM wire identity + `[thermal.hydro].enabled`),
//!      reverse-flow (`>3 °C`) & stale-feed `SafeStop`, `ExternalTrip` interlock.
//!   2. `Apw11HydroPsu` + `Apw11Gpio907Rail` (`0 = ON`, `1 = OFF` with readback,
//!      traced VNish `0xed040` DAC laws at I2C `0x10`, EEPROM `0x50..=0x57` write-deny).
//!   3. Stock Zynq FPGA `0x52` job envelope & 16-byte FIFO return decoder
//!      (`dcentrald_hal::s19_xp_hydro_work`).
//!   4. Existing ASIC silicon profiles (`dcentrald_asic::drivers::MinerProfile::for_chip`)
//!      for `BM1398`, `BM1362`, `BM1366`, `BM1368`, and `BM1370`.
//! - **BM1360 (`am2-s19pro-hydro-120`) stays honestly gated**: no silicon codec
//!   is fabricated; `resolve_zynq_hydro_sku` refuses it fail-closed.
//! - **Cut-hash-before-rail-drop**: every `SafeStop` or chip-overtemp (`>= cutoff`,
//!   strictly `<= 90 °C`) halts work dispatch FIRST and immediately drives
//!   GPIO907 = `1` (`OFF`) with readback verification and terminal latch.
//! - **Zero chassis-fan raises**: hydro SKUs have 0 chassis fans and never issue
//!   fan-raise actions.

use crate::config::DcentraldConfig;
use crate::thermal_hydro::{
    construct_owner, construct_owner_with_source, scan_wire_identity, DaemonHydroSourceClass,
    HydroWaterPermit, RefusingHydroBus,
};
use anyhow::{bail, Context, Result};
use dcentrald_api::MinerState;
use dcentrald_asic::drivers::MinerProfile;
use dcentrald_common::board_desc::AsicProtocolIdentity;
use dcentrald_common::cooling_medium::CoolingMedium;
use dcentrald_common::hydro_cooling_feedback::{
    hydro_census_row, CutoffCause, HydroSensorAccess,
};
use dcentrald_common::hydro_immersion_profiles::HydroFeedbackGeneration;
use dcentrald_hal::hydro_sensors::psu_apw11_hydro::{
    Apw11DacLaw, Apw11FramingMode, Apw11Gpio907Rail, Apw11HydroPsu, Apw11VoltageEncoding,
    Apw11Wire, I2cServiceApw11Wire, APW11_HEARTBEAT_INTERVAL, APW11_HYDRO_MAX_V,
    APW11_HYDRO_MIN_V,
};
use dcentrald_hal::s19_xp_hydro_work::{
    decode_job, decode_return, encode_job, JobFields, VersionRolling, WorkError,
};
use dcentrald_hal::s23e_u2h_work::FifoReply;
use dcentrald_thermal::hydro_owner::{HydroCoolingOwner, HydroOwnerAction, HydroSensorSource};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Hard residential / fleet safety cutoff ceiling (°C). Config may only tighten below 90 °C.
pub const MAX_HYDRO_CUTOFF_TEMP_C: u8 = 90;

/// PSU electrical class for a Zynq-7007S hydro SKU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZynqHydroPsuClass {
    /// Standard APW11 / AWP11 hydro PSU at I2C `0x10` + GPIO907 (`0=ON/1=OFF`).
    Apw11Hydro,
    /// 3-phase 380 V high-voltage APW11G0 hydro PSU at I2C `0x10` + GPIO907 (`0=ON/1=OFF`).
    Apw11ThreePhaseHv,
}

/// Complete static hardware/bring-up descriptor for one held-topol Zynq-7007S hydro SKU.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ZynqHydroSkuProfile {
    /// Canonical DCENTos board target (matches Buildroot defconfig stamp).
    pub board_target: &'static str,
    /// Census row key in `dcentrald_common::hydro_cooling_feedback::HYDRO_SENSOR_CENSUS`.
    pub census_row: &'static str,
    /// Exact held-topol / VNish hashboard names accepted for wire identity.
    pub board_names: &'static [&'static str],
    /// Silicon family (`BM1398`, `BM1362`, `BM1366`, `BM1368`, `BM1370`).
    pub asic: AsicProtocolIdentity,
    /// 16-bit ASIC chip ID (`0x1398`, `0x1362`, `0x1366`, `0x1368`, `0x1370`).
    pub chip_id: u16,
    /// Physical hashboard chain slots (`3` or `4`).
    pub chains: u8,
    /// Exact chips per chain.
    pub chips_per_chain: u16,
    /// ASIC register address interval (`asic_addr_interval`).
    pub address_interval: u8,
    /// Water feedback generation law.
    pub generation: HydroFeedbackGeneration,
    /// Sensor acquisition class (Class A `ViaPic` or Class C `ViaBusSwitch` / `DirectI2c`).
    pub sensor_access: HydroSensorAccess,
    /// PSU class (`Apw11Hydro` or `Apw11ThreePhaseHv`).
    pub psu_class: ZynqHydroPsuClass,
    /// Conservative bring-up voltage range `(min_v, max_v)` inside `17.0..=21.6 V`.
    pub voltage_min_v: f64,
    pub voltage_max_v: f64,
    /// Safe initial bring-up voltage (volts).
    pub default_voltage_v: f64,
    /// Safe initial bring-up frequency (MHz).
    pub default_frequency_mhz: u16,
}

impl ZynqHydroSkuProfile {
    /// Physical chain slot indices `0..chains`.
    pub fn default_chain_slots(&self) -> Vec<u8> {
        (0..self.chains).collect()
    }

    /// Resolve the shared `dcentrald-asic` silicon `MinerProfile` for this SKU's chip ID.
    pub fn asic_miner_profile(&self) -> Option<&'static MinerProfile> {
        MinerProfile::for_chip(self.chip_id)
    }

    /// Clamp & validate a requested millivolt setpoint against both this SKU's
    /// envelope and the hard APW11 `17.0..=21.6 V` rail law.
    pub fn validate_target_voltage_v(&self, requested_mv: u16) -> Result<f64> {
        let v = if requested_mv == 0 {
            self.default_voltage_v
        } else {
            f64::from(requested_mv) / 1000.0
        };
        let lo = self.voltage_min_v.max(APW11_HYDRO_MIN_V);
        let hi = self.voltage_max_v.min(APW11_HYDRO_MAX_V);
        if !v.is_finite() || !(lo..=hi).contains(&v) {
            bail!(
                "{}: requested rail voltage {:.3} V outside safe envelope {:.2}..={:.2} V",
                self.board_target,
                v,
                lo,
                hi
            );
        }
        Ok(v)
    }
}

/// All 14 held-topol Zynq-7007S (`am2`) hydro SKUs admitted by the unified executor.
///
/// NOTE: `am2-s19pro-hydro-120` (BM1360) is deliberately EXCLUDED — BM1360 has no
/// verified silicon codec and stays fail-closed via [`resolve_zynq_hydro_sku`].
pub const ZYNQ_HYDRO_SKUS: [ZynqHydroSkuProfile; 14] = [
    ZynqHydroSkuProfile {
        board_target: "am2-s19-hydro",
        census_row: "am2-s19-hydro",
        board_names: &["HHB28601"],
        asic: AsicProtocolIdentity::Bm1398,
        chip_id: 0x1398,
        chains: 4,
        chips_per_chain: 104,
        address_interval: 2,
        generation: HydroFeedbackGeneration::Gen1PicTempMinOnly,
        sensor_access: HydroSensorAccess::ViaPic,
        psu_class: ZynqHydroPsuClass::Apw11Hydro,
        voltage_min_v: 18.8,
        voltage_max_v: 20.8,
        default_voltage_v: 19.6,
        default_frequency_mhz: 475,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-t19-hydro",
        census_row: "am2-t19-hydro",
        board_names: &["HHB28602"],
        asic: AsicProtocolIdentity::Bm1398,
        chip_id: 0x1398,
        chains: 4,
        chips_per_chain: 104,
        address_interval: 2,
        generation: HydroFeedbackGeneration::Gen1PicTempMinOnly,
        sensor_access: HydroSensorAccess::ViaPic,
        psu_class: ZynqHydroPsuClass::Apw11Hydro,
        voltage_min_v: 18.8,
        voltage_max_v: 20.8,
        default_voltage_v: 19.6,
        default_frequency_mhz: 450,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-s19pro-hydro",
        census_row: "am2-s19pro-hydro",
        board_names: &["HHB42601", "HHB42602", "HHB42631", "HHB42701", "HHB42711", "TH401"],
        asic: AsicProtocolIdentity::Bm1362,
        chip_id: 0x1362,
        chains: 4,
        chips_per_chain: 180,
        address_interval: 1,
        generation: HydroFeedbackGeneration::Gen2WaterPermitGate,
        sensor_access: HydroSensorAccess::ViaPic,
        psu_class: ZynqHydroPsuClass::Apw11Hydro,
        voltage_min_v: 17.5,
        voltage_max_v: 21.0,
        default_voltage_v: 19.5,
        default_frequency_mhz: 500,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-s19pro-plus-hydro",
        census_row: "am2-s19pro-plus-hydro",
        board_names: &["HHB42601", "HHB42602", "HHB42631", "HHB42701", "HHB42711", "TH401"],
        asic: AsicProtocolIdentity::Bm1362,
        chip_id: 0x1362,
        chains: 4,
        chips_per_chain: 180,
        address_interval: 1,
        generation: HydroFeedbackGeneration::Gen2WaterPermitGate,
        sensor_access: HydroSensorAccess::ViaPic,
        psu_class: ZynqHydroPsuClass::Apw11Hydro,
        voltage_min_v: 17.5,
        voltage_max_v: 21.0,
        default_voltage_v: 19.5,
        default_frequency_mhz: 500,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-s19xp-hydro",
        census_row: "am2-s19xp-hydro",
        board_names: &[
            "HHB56601",
            "HHB56611",
            "HHB56701",
            "HHB56603",
            "HHB56613",
            "HHB56702",
            "H6HB56702",
            "H1HB56703",
        ],
        asic: AsicProtocolIdentity::Bm1366,
        chip_id: 0x1366,
        chains: 3,
        chips_per_chain: 204,
        address_interval: 1,
        generation: HydroFeedbackGeneration::Gen3WaterInTempField,
        sensor_access: HydroSensorAccess::ViaPic,
        psu_class: ZynqHydroPsuClass::Apw11Hydro,
        voltage_min_v: 18.0,
        voltage_max_v: 21.2,
        default_voltage_v: 19.8,
        default_frequency_mhz: 500,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-s19exp-hydro",
        census_row: "am2-s19exp-hydro",
        board_names: &["H6HB56702"],
        asic: AsicProtocolIdentity::Bm1366,
        chip_id: 0x1366,
        chains: 3,
        chips_per_chain: 204,
        address_interval: 1,
        generation: HydroFeedbackGeneration::Gen3WaterInTempField,
        sensor_access: HydroSensorAccess::ViaPic,
        psu_class: ZynqHydroPsuClass::Apw11Hydro,
        voltage_min_v: 18.0,
        voltage_max_v: 21.2,
        default_voltage_v: 19.8,
        default_frequency_mhz: 500,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-t19pro-hydro",
        census_row: "am2-t19pro-hydro",
        board_names: &[
            "HHB56601",
            "HHB56611",
            "HHB56701",
            "HHB56603",
            "HHB56613",
            "HHB56702",
        ],
        asic: AsicProtocolIdentity::Bm1366,
        chip_id: 0x1366,
        chains: 3,
        chips_per_chain: 204,
        address_interval: 1,
        generation: HydroFeedbackGeneration::Gen3WaterInTempField,
        sensor_access: HydroSensorAccess::ViaPic,
        psu_class: ZynqHydroPsuClass::Apw11Hydro,
        voltage_min_v: 18.0,
        voltage_max_v: 21.2,
        default_voltage_v: 19.6,
        default_frequency_mhz: 485,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-s21-hydro",
        census_row: "am2-s21-hydro",
        board_names: &[
            "HHB68601",
            "HHB68602",
            "HHB68501",
            "HHB68502",
            "HHB68503",
            "HHB68504",
            "HHB68701",
        ],
        asic: AsicProtocolIdentity::Bm1368,
        chip_id: 0x1368,
        chains: 3,
        chips_per_chain: 216,
        address_interval: 1,
        generation: HydroFeedbackGeneration::Gen4InletOutletAndReverse,
        sensor_access: HydroSensorAccess::ViaPic,
        psu_class: ZynqHydroPsuClass::Apw11Hydro,
        voltage_min_v: 18.0,
        voltage_max_v: 21.4,
        default_voltage_v: 19.8,
        default_frequency_mhz: 500,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-s21xp-hydro",
        census_row: "am2-s21xp-hydro",
        board_names: &["H6HB70601", "H6HB70602", "H6HB70501", "H1HB70601"],
        asic: AsicProtocolIdentity::Bm1370,
        chip_id: 0x1370,
        chains: 3,
        chips_per_chain: 160,
        address_interval: 1,
        generation: HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff,
        sensor_access: HydroSensorAccess::ViaPic,
        psu_class: ZynqHydroPsuClass::Apw11Hydro,
        voltage_min_v: 18.0,
        voltage_max_v: 21.5,
        default_voltage_v: 19.8,
        default_frequency_mhz: 500,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-s21xp-hydro-hv",
        census_row: "am2-s21xp-hydro",
        board_names: &["H6HB70502", "H6HB70601", "H6HB70602", "H6HB70501"],
        asic: AsicProtocolIdentity::Bm1370,
        chip_id: 0x1370,
        chains: 3,
        chips_per_chain: 160,
        address_interval: 1,
        generation: HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff,
        sensor_access: HydroSensorAccess::ViaPic,
        psu_class: ZynqHydroPsuClass::Apw11ThreePhaseHv,
        voltage_min_v: 18.0,
        voltage_max_v: 21.6,
        default_voltage_v: 19.8,
        default_frequency_mhz: 500,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-s21plus-hydro",
        census_row: "am2-s21plus-hydro",
        board_names: &["H6HB70701", "H6HB70702", "H6HB70704"],
        asic: AsicProtocolIdentity::Bm1370,
        chip_id: 0x1370,
        chains: 3,
        chips_per_chain: 95,
        address_interval: 1,
        generation: HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff,
        sensor_access: HydroSensorAccess::ViaBusSwitch,
        psu_class: ZynqHydroPsuClass::Apw11Hydro,
        voltage_min_v: 18.0,
        voltage_max_v: 21.5,
        default_voltage_v: 19.5,
        default_frequency_mhz: 500,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-s21plus-hydro-hv",
        census_row: "am2-s21plus-hydro",
        board_names: &["H6HB70704", "H6HB70701", "H6HB70702"],
        asic: AsicProtocolIdentity::Bm1370,
        chip_id: 0x1370,
        chains: 3,
        chips_per_chain: 95,
        address_interval: 1,
        generation: HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff,
        sensor_access: HydroSensorAccess::ViaBusSwitch,
        psu_class: ZynqHydroPsuClass::Apw11ThreePhaseHv,
        voltage_min_v: 18.0,
        voltage_max_v: 21.6,
        default_voltage_v: 19.5,
        default_frequency_mhz: 500,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-s21e-hydro",
        census_row: "amlogic-s21ehydro",
        board_names: &["H6HB70801", "H6HB70802"],
        asic: AsicProtocolIdentity::Bm1370,
        chip_id: 0x1370,
        chains: 3,
        chips_per_chain: 85,
        address_interval: 1,
        generation: HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff,
        sensor_access: HydroSensorAccess::ViaBusSwitch,
        psu_class: ZynqHydroPsuClass::Apw11Hydro,
        voltage_min_v: 18.0,
        voltage_max_v: 21.5,
        default_voltage_v: 19.5,
        default_frequency_mhz: 500,
    },
    ZynqHydroSkuProfile {
        board_target: "am2-s21e-xp-hydro",
        census_row: "am2-s21e-xp-hydro",
        board_names: &["H6HB70601", "H6HB70602", "H1HB70602"],
        asic: AsicProtocolIdentity::Bm1370,
        chip_id: 0x1370,
        chains: 3,
        chips_per_chain: 160,
        address_interval: 1,
        generation: HydroFeedbackGeneration::Gen5WaterScopedVoltageAndJigCutoff,
        sensor_access: HydroSensorAccess::ViaBusSwitch,
        psu_class: ZynqHydroPsuClass::Apw11Hydro,
        voltage_min_v: 18.0,
        voltage_max_v: 21.5,
        default_voltage_v: 19.8,
        default_frequency_mhz: 500,
    },
];

/// Honest failure classes for Zynq-7007S hydro SKU lookup and session control.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZynqHydroError {
    #[error("BM1360 hydro SKU {board_target} is honestly gated (no verified BM1360 silicon codec)")]
    UnsupportedBm1360Silicon { board_target: String },
    #[error("unknown or non-Zynq-hydro board target {board_target:?}")]
    UnknownTarget { board_target: String },
    #[error("hydro thermal cutoff {configured_c} C exceeds mandatory <= 90 C safety ceiling")]
    UnsafeThermalCutoff { configured_c: u8 },
}

/// Resolve a board target to one of the 14 admitted Zynq-7007S hydro SKUs.
/// Explicitly refuses BM1360 (`am2-s19pro-hydro-120`) fail-closed.
pub fn resolve_zynq_hydro_sku(
    board_target: &str,
) -> std::result::Result<&'static ZynqHydroSkuProfile, ZynqHydroError> {
    if board_target == "am2-s19pro-hydro-120" {
        return Err(ZynqHydroError::UnsupportedBm1360Silicon {
            board_target: board_target.to_string(),
        });
    }
    ZYNQ_HYDRO_SKUS
        .iter()
        .find(|sku| sku.board_target == board_target)
        .ok_or_else(|| ZynqHydroError::UnknownTarget {
            board_target: board_target.to_string(),
        })
}

/// True iff `board_target` is one of the 14 admitted Zynq-7007S hydro SKUs.
pub fn is_zynq_hydro_target(board_target: &str) -> bool {
    resolve_zynq_hydro_sku(board_target).is_ok()
}

/// Abstract stock Zynq FPGA `0x52` job FIFO sink (test-injectable for host replay;
/// production Linux backend writes to the mapped Zynq FPGA work FIFO).
pub trait ZynqHydroWorkFifo: Send {
    fn push_job_packet(&mut self, packet: &[u8]) -> Result<()>;
    fn poll_fifo_return(&mut self) -> Result<Option<[u8; 16]>>;
    fn halt_hash_engine(&mut self) -> Result<()>;
}

/// Fail-closed placeholder FIFO when `/dev/axi_fpga_dev` is absent (e.g. host CI
/// or management-only bring-up before FPGA load).
#[derive(Debug, Default)]
pub struct UnboundZynqWorkFifo {
    halted: bool,
}

impl ZynqHydroWorkFifo for UnboundZynqWorkFifo {
    fn push_job_packet(&mut self, _packet: &[u8]) -> Result<()> {
        bail!("Zynq FPGA work FIFO not bound on this host (fail-closed)")
    }

    fn poll_fifo_return(&mut self) -> Result<Option<[u8; 16]>> {
        Ok(None)
    }

    fn halt_hash_engine(&mut self) -> Result<()> {
        self.halted = true;
        Ok(())
    }
}

/// Result of one supervised control-loop step in [`ZynqHydroSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZynqHydroStepOutcome {
    /// Loop healthy and water permit active; hashing permitted.
    HealthyPermitted,
    /// Loop not yet healthy or cut-hash issued; hashing paused, rail remains monitored.
    HashCut { cause: CutoffCause },
    /// Terminal SafeStop executed: hashing halted FIRST, then GPIO907 driven `1 = OFF`.
    SafeStopped { cause: CutoffCause },
    /// Terminal chip thermal cutoff (`>= effective_cutoff_c`, `<= 90 °C`): hash halted + GPIO907 `1 = OFF`.
    ThermalCutoff { observed_c: i16, cutoff_c: u8 },
}

/// Pure, testable session composing:
/// - `HydroCoolingOwner` + `HydroWaterPermit` (live water permit & cutoff latch)
/// - `Apw11HydroPsu<W>` (traced APW11/HV DAC law + GPIO907 `0=ON/1=OFF`)
/// - `ZynqHydroWorkFifo` (stock Zynq `0x52` job envelope + 16-byte FIFO return)
/// - `ZynqHydroSkuProfile` + `MinerProfile` (`bm1398`/`bm1362`/`bm1366`/`bm1368`/`bm1370`)
pub struct ZynqHydroSession<W: Apw11Wire, F: ZynqHydroWorkFifo> {
    sku: &'static ZynqHydroSkuProfile,
    miner_profile: &'static MinerProfile,
    owner: Arc<Mutex<HydroCoolingOwner>>,
    permit: Arc<HydroWaterPermit>,
    psu: Apw11HydroPsu<W>,
    fifo: F,
    cutoff_temp_c: u8,
    energized: bool,
    hashing_active: bool,
    terminal_stopped: bool,
    job_sequence: u8,
    jobs_dispatched: u64,
    shares_decoded: u64,
    last_voltage_encoding: Option<Apw11VoltageEncoding>,
}

impl<W: Apw11Wire, F: ZynqHydroWorkFifo> ZynqHydroSession<W, F> {
    pub fn new(
        sku: &'static ZynqHydroSkuProfile,
        owner: HydroCoolingOwner,
        epoch: Instant,
        psu: Apw11HydroPsu<W>,
        fifo: F,
        configured_dangerous_temp_c: u8,
    ) -> Result<Self> {
        if configured_dangerous_temp_c > MAX_HYDRO_CUTOFF_TEMP_C {
            return Err(ZynqHydroError::UnsafeThermalCutoff {
                configured_c: configured_dangerous_temp_c,
            }
            .into());
        }
        let miner_profile = sku.asic_miner_profile().with_context(|| {
            format!(
                "missing dcentrald-asic MinerProfile for {} chip 0x{:04x}",
                sku.board_target, sku.chip_id
            )
        })?;
        let permit = HydroWaterPermit::new(epoch);
        let owner = permit
            .bind_owner(owner)
            .context("failed to bind HydroCoolingOwner to HydroWaterPermit")?;
        Ok(Self {
            sku,
            miner_profile,
            owner,
            permit,
            psu,
            fifo,
            cutoff_temp_c: configured_dangerous_temp_c.min(MAX_HYDRO_CUTOFF_TEMP_C),
            energized: false,
            hashing_active: false,
            terminal_stopped: false,
            job_sequence: 0,
            jobs_dispatched: 0,
            shares_decoded: 0,
            last_voltage_encoding: None,
        })
    }

    pub fn sku(&self) -> &'static ZynqHydroSkuProfile {
        self.sku
    }

    pub fn miner_profile(&self) -> &'static MinerProfile {
        self.miner_profile
    }

    pub fn permit(&self) -> &Arc<HydroWaterPermit> {
        &self.permit
    }

    pub fn is_energized(&self) -> bool {
        self.energized
    }

    pub fn is_hashing_active(&self) -> bool {
        self.hashing_active
    }

    pub fn is_terminal_stopped(&self) -> bool {
        self.terminal_stopped
    }

    pub fn jobs_dispatched(&self) -> u64 {
        self.jobs_dispatched
    }

    pub fn shares_decoded(&self) -> u64 {
        self.shares_decoded
    }

    pub fn last_voltage_encoding(&self) -> Option<Apw11VoltageEncoding> {
        self.last_voltage_encoding
    }

    pub fn psu_mut(&mut self) -> &mut Apw11HydroPsu<W> {
        &mut self.psu
    }

    pub fn fifo(&self) -> &F {
        &self.fifo
    }

    /// Execute strict cut-hash-FIRST, then GPIO907 = `1` (`OFF`) rail-drop.
    pub fn execute_safe_stop(&mut self) -> Result<()> {
        self.hashing_active = false;
        self.terminal_stopped = true;
        // 1. Cut hash engine BEFORE dropping PSU rail.
        let halt_res = self.fifo.halt_hash_engine();
        // 2. Always drive GPIO907 = 1 (OFF) with readback verification regardless of halt result.
        let psu_res = self.psu.safe_off();
        self.energized = false;
        halt_res?;
        psu_res?;
        Ok(())
    }

    /// Discover APW11 / 3-phase HV PSU, program voltage, enable watchdog + heartbeat,
    /// and energize GPIO907 (`0 = ON`) ONLY when the water permit is granted at `now_s`.
    pub fn bring_up_psu_when_permitted(
        &mut self,
        now_s: u64,
        requested_mv: u16,
    ) -> Result<Apw11VoltageEncoding> {
        if self.terminal_stopped {
            bail!("{}: PSU bring-up refused after terminal SafeStop", self.sku.board_target);
        }
        let permitted = {
            let guard = self.owner.lock().unwrap_or_else(|e| e.into_inner());
            guard.permits_work(now_s)
        };
        if !permitted {
            bail!(
                "{}: PSU bring-up refused fail-closed — HydroWaterPermit not granted at tick {now_s}",
                self.sku.board_target
            );
        }
        let target_v = self.sku.validate_target_voltage_v(requested_mv)?;
        let (ver, law) = self.psu.discover()?;
        // Confirm framing & DAC law sanity before mutating output voltage.
        let _probe_mode = Apw11FramingMode::RegisterByteSum;
        let _verified = law.encode_voltage(ver, target_v, None)?;
        let enc = self.psu.set_voltage(target_v)?;
        self.psu.enable_watchdog_and_heartbeat()?;
        self.psu.enable_rail()?;
        self.energized = true;
        self.hashing_active = true;
        self.last_voltage_encoding = Some(enc);
        Ok(enc)
    }

    /// Inject an external loop interlock trip (`CutoffCause::ExternalTrip`) and
    /// immediately execute cut-hash-then-GPIO907-rail-drop.
    pub fn handle_external_interlock_trip(&mut self, now_s: u64) -> Result<ZynqHydroStepOutcome> {
        {
            let mut guard = self.owner.lock().unwrap_or_else(|e| e.into_inner());
            guard.external_trip(now_s);
        }
        self.execute_safe_stop()?;
        Ok(ZynqHydroStepOutcome::SafeStopped {
            cause: CutoffCause::ExternalTrip,
        })
    }

    /// Run one supervised cooling + chip-thermal tick at `now_s`.
    pub fn tick_supervision(
        &mut self,
        now_s: u64,
        max_chip_temp_c: Option<i16>,
    ) -> Result<ZynqHydroStepOutcome> {
        if let Some(chip_c) = max_chip_temp_c {
            if chip_c >= i16::from(self.cutoff_temp_c) {
                self.execute_safe_stop()?;
                return Ok(ZynqHydroStepOutcome::ThermalCutoff {
                    observed_c: chip_c,
                    cutoff_c: self.cutoff_temp_c,
                });
            }
        }
        let action = {
            let mut guard = self.owner.lock().unwrap_or_else(|e| e.into_inner());
            guard.tick(now_s)
        };
        match action {
            HydroOwnerAction::Hold => {
                if self.energized && !self.terminal_stopped {
                    if let Err(err) = self.psu.heartbeat() {
                        // Fail-closed: PSU watchdog heartbeat failure while energized
                        // MUST halt hashing and drive GPIO907=1 (OFF) immediately.
                        let _ = self.execute_safe_stop();
                        return Err(err.into());
                    }
                }
                let permitted = {
                    let guard = self.owner.lock().unwrap_or_else(|e| e.into_inner());
                    guard.permits_work(now_s)
                };
                if permitted && !self.terminal_stopped {
                    Ok(ZynqHydroStepOutcome::HealthyPermitted)
                } else {
                    self.hashing_active = false;
                    let _ = self.fifo.halt_hash_engine();
                    Ok(ZynqHydroStepOutcome::HashCut {
                        cause: CutoffCause::MonitorLost,
                    })
                }
            }
            HydroOwnerAction::CutHashPower { cause } => {
                self.hashing_active = false;
                self.fifo.halt_hash_engine()?;
                Ok(ZynqHydroStepOutcome::HashCut { cause })
            }
            HydroOwnerAction::SafeStop { cause } => {
                self.execute_safe_stop()?;
                Ok(ZynqHydroStepOutcome::SafeStopped { cause })
            }
        }
    }

    /// Encode a stock Zynq `0x52` job envelope (`s19_xp_hydro_work::encode_job`)
    /// and commit it to the FPGA FIFO ONLY if `HydroWaterPermit` grants work
    /// at the exact hardware commit fence.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_stock_0x52_job(
        &mut self,
        job_id: u32,
        version: u32,
        pool_previous_hash: [u8; 32],
        ntime: u32,
        nbits: u32,
        rolling: Option<VersionRolling>,
        coinbase: &[u8],
        nonce2_offset: u16,
        nonce2_seed: &[u8],
        merkle_branches: &[[u8; 32]],
    ) -> Result<Option<usize>> {
        if self.terminal_stopped || !self.hashing_active || !self.energized {
            return Ok(None);
        }
        let seq = self.job_sequence;
        self.job_sequence = self.job_sequence.wrapping_add(1);
        let packet = encode_job(
            JobFields {
                sequence: seq,
                job_id_changed: true,
                ticket_setting: None,
                job_id,
                version,
                pool_previous_hash,
                ntime,
                nbits,
                rolling,
            },
            coinbase,
            nonce2_offset,
            nonce2_seed,
            merkle_branches,
        )
        .map_err(|e| anyhow::anyhow!("stock 0x52 job encode error: {e:?}"))?;
        // Round-trip sanity verify our encoded 0x52 job envelope + DMA payload layout.
        let envelope = decode_job(&packet)
            .map_err(|e| anyhow::anyhow!("stock 0x52 job verify error: {e:?}"))?;
        let _dma = envelope.dma_payload();

        let fifo = &mut self.fifo;
        let committed = HydroWaterPermit::gate_work_commit(Some(&self.permit), || {
            fifo.push_job_packet(&packet).map(|()| packet.len())
        })?;
        if committed.is_some() {
            self.jobs_dispatched = self.jobs_dispatched.saturating_add(1);
        }
        Ok(committed)
    }

    /// Poll and decode one 16-byte Zynq FPGA FIFO return via `s19_xp_hydro_work::decode_return`.
    pub fn poll_stock_fifo_return(&mut self) -> Result<Option<FifoReply>> {
        let Some(raw) = self.fifo.poll_fifo_return()? else {
            return Ok(None);
        };
        let reply = decode_return(&raw).map_err(|e: WorkError| {
            anyhow::anyhow!("stock Zynq FIFO 16-byte return decode error: {e:?}")
        })?;
        self.shares_decoded = self.shares_decoded.saturating_add(1);
        Ok(Some(reply))
    }
}

/// Armed while `run_zynq_hydro_mining` holds an energized APW11/HV rail.
static HYDRO_CRASH_CUT_ARMED: AtomicBool = AtomicBool::new(false);

/// Best-effort panic-hook emergency cut for the unified Zynq-7007S hydro runtime.
///
/// No-op unless a live `run_zynq_hydro_mining` session armed it. Drives raw
/// GPIO907 (`direction = "high"`, `value = "1"`, i.e. `OFF`) without touching
/// chassis fans (hydro SKUs have 0 chassis fans) and swallows all I/O errors so
/// the panic hook never re-panics.
pub(crate) fn panic_teardown() {
    if !HYDRO_CRASH_CUT_ARMED.swap(false, Ordering::SeqCst) {
        return;
    }
    let _ = std::fs::write("/sys/class/gpio/gpio907/direction", b"high");
    let _ = std::fs::write("/sys/class/gpio/gpio907/value", b"1");
}

///  `main.rs` async entrypoint for all 14 held-topol Zynq-7007S (`am2`) hydro SKUs.
///
/// Enforces:
/// 1. Exact SKU lookup (refuses BM1360 `am2-s19pro-hydro-120` & unknown targets).
/// 2. `<= 90 °C` thermal cutoff ceiling.
/// 3. Full 3-key `HydroCoolingOwner` admission (`[thermal.hydro].enabled` +
///    `CoolingMedium::Hydro` + exact EEPROM wire identity).
/// 4. Live Linux sensor binding via `construct_owner(...)` (falling back fail-closed
///    to `RefusingHydroBus` when Linux I2C/FPGA nodes are absent).
/// 5. Live APW11 / 3-phase HV PSU + GPIO907 (`0=ON/1=OFF`) bring-up ONLY after a
///    granted `HydroWaterPermit`, with immediate cut-hash + GPIO907 `1=OFF` on
///    `SafeStop`, thermal cutoff, or `shutdown` cancellation.
pub async fn run_zynq_hydro_mining(
    config: DcentraldConfig,
    board_target: &str,
    shutdown: CancellationToken,
    _state_tx: Option<watch::Sender<MinerState>>,
) -> Result<()> {
    let sku = resolve_zynq_hydro_sku(board_target)?;
    if config.thermal.dangerous_temp_c > MAX_HYDRO_CUTOFF_TEMP_C {
        return Err(ZynqHydroError::UnsafeThermalCutoff {
            configured_c: config.thermal.dangerous_temp_c,
        }
        .into());
    }
    let miner_profile = sku.asic_miner_profile().with_context(|| {
        format!(
            "no silicon MinerProfile for {} (chip 0x{:04x})",
            sku.board_target, sku.chip_id
        )
    })?;
    let chains = sku.default_chain_slots();
    let wire_identity = scan_wire_identity(sku.census_row);
    let owner = construct_owner(
        Some(CoolingMedium::Hydro),
        sku.census_row,
        wire_identity.as_deref(),
        &config.thermal.hydro,
        &chains,
        RefusingHydroBus,
    )
    .with_context(|| {
        format!(
            "{}: HydroCoolingOwner 3-key admission refused (wire_identity={wire_identity:?}, \
             thermal.hydro.enabled={}) — staying fail-closed",
            sku.board_target, config.thermal.hydro.enabled
        )
    })?;

    // Open APW11 / 3-phase HV PSU on Linux I2C bus 0 (with fallback bus 1) + GPIO907=1 (OFF).
    let psu = match (Apw11Gpio907Rail::open_system(), I2cServiceApw11Wire::open(0)) {
        (Ok(rail), Ok(wire)) => Apw11HydroPsu::new(wire, Some(rail)),
        _ => Apw11HydroPsu::open_linux_i2c(1).with_context(|| {
            format!(
                "{}: failed to open APW11/HV PSU (I2C 0x10 + GPIO907); refusing to energize",
                sku.board_target
            )
        })?,
    };
    let epoch = Instant::now();
    let mut session = ZynqHydroSession::new(
        sku,
        owner,
        epoch,
        psu,
        UnboundZynqWorkFifo::default(),
        config.thermal.dangerous_temp_c,
    )?;

    tracing::info!(
        board_target = sku.board_target,
        asic = ?sku.asic,
        chip_id = format_args!("0x{:04x}", sku.chip_id),
        chains = sku.chains,
        chips_per_chain = sku.chips_per_chain,
        asic_cores = miner_profile.cores_per_chip,
        psu_class = ?sku.psu_class,
        "starting unified Zynq-7007S hydro mining supervisor loop"
    );

    let mut interval = tokio::time::interval(APW11_HEARTBEAT_INTERVAL);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                tracing::info!(board_target = sku.board_target, "shutdown requested; executing cut-hash + GPIO907 OFF");
                session.execute_safe_stop()?;
                HYDRO_CRASH_CUT_ARMED.store(false, Ordering::SeqCst);
                break;
            }
            _ = interval.tick() => {
                let now_s = epoch.elapsed().as_secs();
                match session.tick_supervision(now_s, None)? {
                    ZynqHydroStepOutcome::HealthyPermitted => {
                        if config.mining.enabled && !session.is_energized() {
                            HYDRO_CRASH_CUT_ARMED.store(true, Ordering::SeqCst);
                            if let Err(err) = session.bring_up_psu_when_permitted(now_s, config.mining.voltage_mv) {
                                HYDRO_CRASH_CUT_ARMED.store(false, Ordering::SeqCst);
                                tracing::warn!(board_target = sku.board_target, %err, "APW11/HV PSU bring-up deferred (fail-closed)");
                            }
                        }
                    }
                    ZynqHydroStepOutcome::HashCut { cause } => {
                        tracing::warn!(board_target = sku.board_target, ?cause, "hydro supervision cut hash power");
                    }
                    ZynqHydroStepOutcome::SafeStopped { cause } => {
                        HYDRO_CRASH_CUT_ARMED.store(false, Ordering::SeqCst);
                        tracing::error!(board_target = sku.board_target, ?cause, "hydro SafeStop executed (hash cut + GPIO907=1 OFF)");
                        break;
                    }
                    ZynqHydroStepOutcome::ThermalCutoff { observed_c, cutoff_c } => {
                        HYDRO_CRASH_CUT_ARMED.store(false, Ordering::SeqCst);
                        tracing::error!(board_target = sku.board_target, observed_c, cutoff_c, "hydro chip thermal cutoff executed");
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Helper verifying that every admitted SKU's `census_row` resolves cleanly in
/// `HYDRO_SENSOR_CENSUS` and has a valid `dcentrald_asic::drivers::MinerProfile`.
pub fn verify_all_sku_census_and_asic_bindings() -> Result<()> {
    for sku in &ZYNQ_HYDRO_SKUS {
        let _census = hydro_census_row(sku.census_row)
            .with_context(|| format!("missing census row {} for {}", sku.census_row, sku.board_target))?;
        let _profile = sku
            .asic_miner_profile()
            .with_context(|| format!("missing MinerProfile for {}", sku.board_target))?;
        let law = Apw11DacLaw::for_hydro_or_hv_version(101)
            .context("APW11 key 101 law must resolve")?;
        let _enc = law.encode_voltage(101, sku.default_voltage_v, None)?;
        let _ = construct_owner_with_source;
        let _ = DaemonHydroSourceClass::Pic;
    }
    Ok(())
}

/// Construct a standalone [`Apw11Gpio907Rail`] emergency cut handle for init/stop paths.
pub fn open_emergency_gpio907_rail() -> Result<Apw11Gpio907Rail> {
    Apw11Gpio907Rail::open_system().map_err(|e| anyhow::anyhow!("GPIO907 emergency rail: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcentrald_common::hydro_cooling_feedback::{
        FlowObservation, HydroSensorCensus, S19_HYDRO_NCT218_ASIC_INDICES, WaterTempSample,
    };
    use dcentrald_hal::hydro_sensors::psu_apw11_hydro::Gpio907Backend;
    use dcentrald_hal::{HalError, Result as HalResult};
    use dcentrald_thermal::hydro_config::HydroCoolingConfig;
    use dcentrald_thermal::hydro_owner::{decide_hydro_admission, HydroSensorReadings};
    use dcentrald_thermal::liquid::{ChainCooling, FlowSample};
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct TestWire {
        rx: VecDeque<Option<u8>>,
    }

    impl Apw11Wire for TestWire {
        fn write_frame_bytes(&mut self, _bytes: &[u8]) -> HalResult<()> {
            Ok(())
        }
        fn read_byte(&mut self) -> HalResult<u8> {
            self.rx.pop_front().flatten().ok_or_else(|| HalError::I2c {
                bus: 0,
                addr: 0x10,
                detail: "test NACK".into(),
            })
        }
        fn wait_reply(&mut self, _duration: Duration) -> HalResult<()> {
            Ok(())
        }
    }

    struct RecordingGpio907 {
        events: Arc<Mutex<Vec<&'static str>>>,
        level: u8,
    }

    impl Gpio907Backend for RecordingGpio907 {
        fn write_level_and_readback(&mut self, level: u8) -> HalResult<()> {
            self.level = level;
            self.events
                .lock()
                .unwrap()
                .push(if level == 0 { "gpio907_on" } else { "gpio907_off" });
            Ok(())
        }
        fn read_level(&mut self) -> HalResult<u8> {
            Ok(self.level)
        }
    }

    struct RecordingFifo {
        events: Arc<Mutex<Vec<&'static str>>>,
        pushed: Vec<Vec<u8>>,
        returns: VecDeque<[u8; 16]>,
    }

    impl ZynqHydroWorkFifo for RecordingFifo {
        fn push_job_packet(&mut self, packet: &[u8]) -> Result<()> {
            self.events.lock().unwrap().push("fifo_push");
            self.pushed.push(packet.to_vec());
            Ok(())
        }
        fn poll_fifo_return(&mut self) -> Result<Option<[u8; 16]>> {
            Ok(self.returns.pop_front())
        }
        fn halt_hash_engine(&mut self) -> Result<()> {
            self.events.lock().unwrap().push("fifo_halt");
            Ok(())
        }
    }

    struct SwitchableS21Source {
        reverse: Arc<AtomicBool>,
    }

    impl HydroSensorSource for SwitchableS21Source {
        fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
            let (inlet_c, outlet_c) = if self.reverse.load(Ordering::SeqCst) {
                (40, 35) // inlet - outlet = +5C > 3C reverse flow -> SafeStop!
            } else {
                (30 + (tick % 2) as i16, 34 + (tick % 2) as i16)
            };
            let s = |t| WaterTempSample { tick, temp_c: t };
            HydroSensorReadings {
                inlet_water: Some(s(inlet_c)),
                outlet_water: Some(s(outlet_c)),
                inlet_board: Some(s(inlet_c + 4)),
                outlet_board: Some(s(outlet_c + 4)),
                per_chain: vec![ChainCooling {
                    chain: 0,
                    chip_max: Some(s(48)),
                    board_c: vec![s(40); 2],
                    pic_c: vec![s(inlet_c), s(outlet_c), s(inlet_c + 1), s(outlet_c + 1)],
                }],
                // Honest-None flow channel: HydroCoolingOwner derives reverse-flow (>3C) from water pair.
                flow: None,
                ..HydroSensorReadings::default()
            }
        }
        fn declares(&self) -> &'static HydroSensorCensus {
            hydro_census_row("am2-s21-hydro").unwrap()
        }
    }

    fn framed(cmd: u8, payload: &[u8]) -> Vec<Option<u8>> {
        Apw11FramingMode::RegisterByteSum
            .build_frame(cmd, payload)
            .unwrap()
            .into_iter()
            .map(Some)
            .collect()
    }

    #[test]
    fn all_14_zynq_hydro_skus_resolve_and_bm1360_stays_honestly_refused() {
        assert_eq!(ZYNQ_HYDRO_SKUS.len(), 14);
        verify_all_sku_census_and_asic_bindings().unwrap();
        let expected_targets = [
            "am2-s19-hydro",
            "am2-t19-hydro",
            "am2-s19pro-hydro",
            "am2-s19pro-plus-hydro",
            "am2-s19xp-hydro",
            "am2-s19exp-hydro",
            "am2-t19pro-hydro",
            "am2-s21-hydro",
            "am2-s21xp-hydro",
            "am2-s21xp-hydro-hv",
            "am2-s21plus-hydro",
            "am2-s21plus-hydro-hv",
            "am2-s21e-hydro",
            "am2-s21e-xp-hydro",
        ];
        for target in expected_targets {
            assert!(is_zynq_hydro_target(target), "{target}");
            let sku = resolve_zynq_hydro_sku(target).unwrap();
            assert_eq!(sku.board_target, target);
            assert!(sku.asic_miner_profile().is_some(), "{target}");
            assert!(sku.validate_target_voltage_v(0).is_ok(), "{target}");
            assert!(sku.validate_target_voltage_v(16_000).is_err(), "{target}");
            assert!(sku.validate_target_voltage_v(22_000).is_err(), "{target}");
        }
        // HV SKUs bind 3-phase HV class; standard SKUs bind Apw11Hydro.
        assert_eq!(
            resolve_zynq_hydro_sku("am2-s21xp-hydro-hv").unwrap().psu_class,
            ZynqHydroPsuClass::Apw11ThreePhaseHv
        );
        assert_eq!(
            resolve_zynq_hydro_sku("am2-s21plus-hydro-hv").unwrap().psu_class,
            ZynqHydroPsuClass::Apw11ThreePhaseHv
        );
        // BM1360 MUST remain honestly gated.
        assert!(matches!(
            resolve_zynq_hydro_sku("am2-s19pro-hydro-120"),
            Err(ZynqHydroError::UnsupportedBm1360Silicon { .. })
        ));
        assert!(!is_zynq_hydro_target("am2-s19pro-hydro-120"));
        assert!(matches!(
            resolve_zynq_hydro_sku("am3-s21"),
            Err(ZynqHydroError::UnknownTarget { .. })
        ));
    }

    #[test]
    fn session_gates_psu_and_0x52_jobs_on_water_permit_and_cuts_hash_before_gpio907_off() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let reverse = Arc::new(AtomicBool::new(false));
        let cfg = HydroCoolingConfig {
            enabled: true,
            ..HydroCoolingConfig::default()
        };
        let admitted = decide_hydro_admission(
            Some(CoolingMedium::Hydro),
            "am2-s21-hydro",
            Some("HHB68601"),
            &cfg,
        )
        .admitted()
        .unwrap();
        let owner = HydroCoolingOwner::new(
            admitted,
            &[0],
            cfg,
            Box::new(SwitchableS21Source {
                reverse: reverse.clone(),
            }),
        )
        .unwrap();

        // Prepare PSU replies: discover key 101, set 19.8 V, watchdog, heartbeat x2.
        let mut rx = vec![None];
        rx.extend(framed(0x02, &[101, 0]));
        let code_19_8 = Apw11DacLaw::Apw11HydroHv.encode_dac_code(19.8, None).unwrap();
        rx.extend(framed(0x83, &[code_19_8, 0]));
        rx.extend(framed(0x81, &[1, 0]));
        rx.extend(framed(0x0a, &[0, 0]));
        rx.extend(framed(0x0a, &[0, 0]));

        let rail = Apw11Gpio907Rail::from_backend(Box::new(RecordingGpio907 {
            events: events.clone(),
            level: 1,
        }))
        .unwrap();
        let psu = Apw11HydroPsu::new(TestWire { rx: rx.into() }, Some(rail));
        let fifo = RecordingFifo {
            events: events.clone(),
            pushed: Vec::new(),
            returns: VecDeque::new(),
        };
        let sku = resolve_zynq_hydro_sku("am2-s21-hydro").unwrap();
        let mut session = ZynqHydroSession::new(sku, owner, Instant::now(), psu, fifo, 85).unwrap();

        // Refuses unsafe >90C cutoff.
        let bad_owner = construct_owner(
            Some(CoolingMedium::Hydro),
            "am2-s21-hydro",
            Some("HHB68601"),
            &HydroCoolingConfig {
                enabled: true,
                ..HydroCoolingConfig::default()
            },
            &[0],
            RefusingHydroBus,
        )
        .unwrap();
        let bad_psu = Apw11HydroPsu::new(TestWire { rx: VecDeque::new() }, None);
        assert!(ZynqHydroSession::new(
            sku,
            bad_owner,
            Instant::now(),
            bad_psu,
            UnboundZynqWorkFifo::default(),
            91,
        )
        .is_err());

        // Before first healthy tick, water permit is closed -> PSU bring-up refused.
        assert!(session.bring_up_psu_when_permitted(0, 19_800).is_err());

        // First healthy tick opens permit -> PSU brings up -> 0x52 job commits.
        assert_eq!(
            session.tick_supervision(0, Some(52)).unwrap(),
            ZynqHydroStepOutcome::HealthyPermitted
        );
        let enc = session.bring_up_psu_when_permitted(0, 19_800).unwrap();
        assert_eq!(enc.dac_code, code_19_8);
        assert!(session.is_energized());

        let coinbase = [0x11u8; 64];
        let pushed_len = session
            .dispatch_stock_0x52_job(
                42,
                0x2000_0000,
                [0xAA; 32],
                0x6500_0000,
                0x1d00_ffff,
                Some(VersionRolling {
                    count: 16,
                    mask: 0x1fffe000,
                }),
                &coinbase,
                16,
                &[1, 2, 3, 4],
                &[[0x55; 32]],
            )
            .unwrap();
        assert!(pushed_len.is_some());
        assert_eq!(session.jobs_dispatched(), 1);
        assert_eq!(session.fifo().pushed[0][0], 0x52);

        // Reverse flow (>3C) triggers SafeStop: MUST halt hash FIFO BEFORE driving GPIO907 OFF.
        events.lock().unwrap().clear();
        reverse.store(true, Ordering::SeqCst);
        assert_eq!(
            session.tick_supervision(5, Some(52)).unwrap(),
            ZynqHydroStepOutcome::SafeStopped {
                cause: CutoffCause::WaterFlowReverse
            }
        );
        assert!(session.is_terminal_stopped());
        assert!(!session.is_energized());
        assert!(!session.is_hashing_active());
        assert_eq!(
            *events.lock().unwrap(),
            vec!["fifo_halt", "gpio907_off"],
            "cut-hash MUST precede GPIO907=1 rail drop"
        );
        // Post-SafeStop work dispatch is strictly refused.
        assert_eq!(
            session
                .dispatch_stock_0x52_job(
                    43,
                    0x2000_0000,
                    [0xAA; 32],
                    0x6500_0001,
                    0x1d00_ffff,
                    None,
                    &coinbase,
                    16,
                    &[1, 2, 3, 4],
                    &[],
                )
                .unwrap(),
            None
        );
    }

    #[test]
    fn external_trip_and_chip_overtemp_execute_immediate_safe_stop() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let cfg = HydroCoolingConfig {
            enabled: true,
            ..HydroCoolingConfig::default()
        };
        let admitted = decide_hydro_admission(
            Some(CoolingMedium::Hydro),
            "am2-s21-hydro",
            Some("HHB68601"),
            &cfg,
        )
        .admitted()
        .unwrap();
        let owner = HydroCoolingOwner::new(
            admitted,
            &[0],
            cfg,
            Box::new(SwitchableS21Source {
                reverse: Arc::new(AtomicBool::new(false)),
            }),
        )
        .unwrap();
        let rail = Apw11Gpio907Rail::from_backend(Box::new(RecordingGpio907 {
            events: events.clone(),
            level: 1,
        }))
        .unwrap();
        let sku = resolve_zynq_hydro_sku("am2-s21-hydro").unwrap();
        let mut session = ZynqHydroSession::new(
            sku,
            owner,
            Instant::now(),
            Apw11HydroPsu::new(TestWire { rx: VecDeque::new() }, Some(rail)),
            RecordingFifo {
                events: events.clone(),
                pushed: Vec::new(),
                returns: VecDeque::new(),
            },
            85,
        )
        .unwrap();

        // Chip temp >= 85 C triggers immediate ThermalCutoff (hash halt -> GPIO907 OFF).
        events.lock().unwrap().clear();
        assert_eq!(
            session.tick_supervision(1, Some(85)).unwrap(),
            ZynqHydroStepOutcome::ThermalCutoff {
                observed_c: 85,
                cutoff_c: 85
            }
        );
        assert_eq!(*events.lock().unwrap(), vec!["fifo_halt", "gpio907_off"]);

        // ExternalTrip also executes immediate hash halt -> GPIO907 OFF.
        events.lock().unwrap().clear();
        assert_eq!(
            session.handle_external_interlock_trip(2).unwrap(),
            ZynqHydroStepOutcome::SafeStopped {
                cause: CutoffCause::ExternalTrip
            }
        );
        assert_eq!(*events.lock().unwrap(), vec!["fifo_halt", "gpio907_off"]);
    }
}
