//! WP-26b calibrated VCORE ADC readback (ADC1_CH1 / GPIO2) and freshness/tolerance monitor.
//!
//! Host-pure types and validation rules compile on all targets so x86_64 replay tests
//! exercise the exact tolerance, freshness, clipping, and latch logic. The ESP-IDF
//! ADC1_CH1 one-shot reader compiles only under `target_os = "espidf"` when GPIO2 is
//! not claimed by LoRa (`pins-lora`) or the TMP451 diode mux (`temp-tmp451`).

use core::fmt;

/// Maximum permitted absolute error between commanded and measured VCORE in microvolts
/// (±50 mV inclusive; strictly `> 50 mV` trips a latched cut).
pub const VCORE_MAX_ERROR_UV: u32 = 50_000;

/// Maximum age of a VCORE ADC sample before it is considered stale (10 seconds).
pub const VCORE_MAX_AGE_MS: u64 = 10_000;

/// 12-bit ESP32-S3 ADC saturation rails (raw 0 or 4095 indicates clipping / open / short).
pub const ADC_RAW_MIN_VALID: u16 = 1;
pub const ADC_RAW_MAX_VALID: u16 = 4094;

/// Typed failure modes for calibrated VCORE acquisition and comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VcoreAdcError {
    /// ADC peripheral was never initialized or is unavailable on this hardware/build.
    Unavailable,
    /// Curve calibration failed or is unsupported.
    CalibrationFailed,
    /// Raw one-shot acquisition failed.
    AcquisitionFailed,
    /// Raw 12-bit reading hit 0 or 4095 (rail clipped / shorted / disconnected).
    Clipped { raw: u16 },
    /// Board-level scaling parameters are invalid (non-positive or non-finite).
    InvalidScale,
    /// Sample belongs to an older command generation or exceeded freshness budget.
    Stale {
        sample_gen: u64,
        expected_gen: u64,
        age_ms: u64,
    },
    /// Fresh calibrated measurement deviated strictly more than ±50 mV from command.
    ToleranceExceeded {
        commanded_mv: u16,
        measured_uv: u32,
        error_uv: u32,
    },
    /// A prior VCORE fault already latched this rail; requires reboot/recovery.
    FaultLatched,
}

impl fmt::Display for VcoreAdcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => write!(f, "VCORE ADC unavailable"),
            Self::CalibrationFailed => write!(f, "VCORE ADC calibration failed"),
            Self::AcquisitionFailed => write!(f, "VCORE ADC read failed"),
            Self::Clipped { raw } => write!(f, "VCORE ADC reading clipped (raw={raw})"),
            Self::InvalidScale => write!(f, "VCORE ADC board scale invalid"),
            Self::Stale {
                sample_gen,
                expected_gen,
                age_ms,
            } => write!(
                f,
                "VCORE ADC sample stale (gen {sample_gen} != {expected_gen}, age {age_ms} ms)"
            ),
            Self::ToleranceExceeded {
                commanded_mv,
                measured_uv,
                error_uv,
            } => write!(
                f,
                "VCORE mismatch: commanded {commanded_mv} mV, measured {:.1} mV (|err|={:.1} mV > 50.0 mV)",
                *measured_uv as f64 / 1000.0,
                *error_uv as f64 / 1000.0
            ),
            Self::FaultLatched => write!(f, "VCORE readback fault latched"),
        }
    }
}

/// Raw-plus-scaled VCORE reading keeping raw ADC counts and board-level microvolts distinct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcoreAdcReading {
    /// Raw 12-bit ADC sample (1..=4094 when unclipped).
    pub raw_counts: u16,
    /// Calibrated pin voltage in microvolts (before board divider scaling).
    pub pin_uv: u32,
    /// Scaled board-level VCORE in microvolts.
    pub board_vcore_uv: u32,
    /// Monotonic timestamp (ms) when acquired.
    pub captured_ms: u64,
    /// Command generation this sample was captured after.
    pub command_gen: u64,
}

impl VcoreAdcReading {
    /// Construct a validated reading from raw 12-bit counts, calibrated pin mV, and
    /// integer rational scaling (`scale_num / scale_den`, e.g. `1 / 1` for direct VDD->GPIO2).
    pub fn from_calibrated_pin_mv(
        raw_counts: u16,
        pin_mv: u16,
        scale_num: u32,
        scale_den: u32,
        captured_ms: u64,
        command_gen: u64,
    ) -> Result<Self, VcoreAdcError> {
        if raw_counts < ADC_RAW_MIN_VALID || raw_counts > ADC_RAW_MAX_VALID {
            return Err(VcoreAdcError::Clipped { raw: raw_counts });
        }
        if scale_num == 0 || scale_den == 0 {
            return Err(VcoreAdcError::InvalidScale);
        }
        let pin_uv = u32::from(pin_mv).checked_mul(1_000).ok_or(VcoreAdcError::InvalidScale)?;
        let scaled = u64::from(pin_uv)
            .checked_mul(u64::from(scale_num))
            .ok_or(VcoreAdcError::InvalidScale)?
            / u64::from(scale_den);
        let board_vcore_uv = u32::try_from(scaled).map_err(|_| VcoreAdcError::InvalidScale)?;
        Ok(Self {
            raw_counts,
            pin_uv,
            board_vcore_uv,
            captured_ms,
            command_gen,
        })
    }

    pub fn board_vcore_mv_f32(&self) -> f32 {
        self.board_vcore_uv as f32 / 1000.0
    }
}

/// Pure command-generation + freshness + ±50 mV comparator with one-way fault latch.
#[derive(Debug, Default, Clone)]
pub struct VcoreReadbackMonitor {
    command_gen: u64,
    commanded_mv: Option<u16>,
    last_good: Option<VcoreAdcReading>,
    last_observed: Option<VcoreAdcReading>,
    fault_latched: bool,
}

impl VcoreReadbackMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_latched(&self) -> bool {
        self.fault_latched
    }

    pub fn current_generation(&self) -> u64 {
        self.command_gen
    }

    pub fn commanded_mv(&self) -> Option<u16> {
        self.commanded_mv
    }

    /// Last observed reading (retained out-of-band for fault diagnosis even after trip).
    pub fn last_observed(&self) -> Option<VcoreAdcReading> {
        self.last_observed
    }

    /// Record a new voltage command, bumping generation and invalidating prior valid samples.
    pub fn begin_command(&mut self, voltage_mv: u16) -> Result<u64, VcoreAdcError> {
        if self.fault_latched {
            return Err(VcoreAdcError::FaultLatched);
        }
        self.command_gen = self.command_gen.saturating_add(1);
        self.commanded_mv = Some(voltage_mv);
        self.last_good = None;
        Ok(self.command_gen)
    }

    /// Verify a sample against the active command generation, freshness budget, and ±50 mV gate.
    /// Any error latches `fault_latched = true` so subsequent healthy samples cannot clear it.
    pub fn ingest(
        &mut self,
        sample: Result<VcoreAdcReading, VcoreAdcError>,
        now_ms: u64,
    ) -> Result<VcoreAdcReading, VcoreAdcError> {
        if self.fault_latched {
            return Err(VcoreAdcError::FaultLatched);
        }
        let commanded_mv = match self.commanded_mv {
            Some(mv) => mv,
            None => {
                self.fault_latched = true;
                self.last_good = None;
                return Err(VcoreAdcError::Unavailable);
            }
        };
        let reading = match sample {
            Ok(r) => r,
            Err(err) => {
                self.fault_latched = true;
                self.last_good = None;
                return Err(err);
            }
        };
        self.last_observed = Some(reading);
        let age_ms = now_ms.saturating_sub(reading.captured_ms);
        if reading.command_gen != self.command_gen || age_ms >= VCORE_MAX_AGE_MS {
            self.fault_latched = true;
            self.last_good = None;
            return Err(VcoreAdcError::Stale {
                sample_gen: reading.command_gen,
                expected_gen: self.command_gen,
                age_ms,
            });
        }
        let expected_uv = u32::from(commanded_mv) * 1_000;
        let error_uv = reading.board_vcore_uv.abs_diff(expected_uv);
        if error_uv > VCORE_MAX_ERROR_UV {
            self.fault_latched = true;
            self.last_good = None;
            return Err(VcoreAdcError::ToleranceExceeded {
                commanded_mv,
                measured_uv: reading.board_vcore_uv,
                error_uv,
            });
        }
        self.last_good = Some(reading);
        Ok(reading)
    }

    /// Return the fresh measured VCORE in mV if unlatched and still within age budget.
    pub fn fresh_voltage_mv(&self, now_ms: u64) -> Option<f32> {
        if self.fault_latched {
            return None;
        }
        let reading = self.last_good?;
        if reading.command_gen != self.command_gen {
            return None;
        }
        if now_ms.saturating_sub(reading.captured_ms) >= VCORE_MAX_AGE_MS {
            return None;
        }
        Some(reading.board_vcore_mv_f32())
    }
}

#[cfg(all(
    target_os = "espidf",
    feature = "upstream-math",
    any(feature = "pins-lora", feature = "temp-tmp451")
))]
compile_error!(
    "WP-26b: `upstream-math` VCORE ADC claims GPIO2 (ADC1_CH1), which collides with \
     `pins-lora` (TXEN=GPIO2) and `temp-tmp451` (mux A0=GPIO2). Do not combine these features."
);

#[cfg(all(
    target_os = "espidf",
    not(any(feature = "pins-lora", feature = "temp-tmp451"))
))]
pub mod espidf_adc {
    use super::{VcoreAdcError, VcoreAdcReading};
    use esp_idf_hal::adc::{
        attenuation,
        oneshot::{
            config::{AdcChannelConfig, Calibration},
            AdcChannelDriver, AdcDriver,
        },
        Resolution, ADC1, ADCCH1, ADCU1,
    };
    use esp_idf_hal::gpio::Gpio2;

    /// Calibrated ESP32-S3 ADC1_CH1 (GPIO2) one-shot VCORE reader.
    pub struct Adc1Ch1VcoreReader {
        channel: AdcChannelDriver<'static, ADCCH1<ADCU1>, AdcDriver<'static, ADCU1>>,
        scale_num: u32,
        scale_den: u32,
    }

    impl Adc1Ch1VcoreReader {
        pub fn new(
            adc: ADC1<'static>,
            pin: Gpio2<'static>,
            scale_num: u32,
            scale_den: u32,
        ) -> Result<Self, VcoreAdcError> {
            if scale_num == 0 || scale_den == 0 {
                return Err(VcoreAdcError::InvalidScale);
            }
            let config = AdcChannelConfig {
                attenuation: attenuation::DB_12,
                calibration: Calibration::Curve,
                resolution: Resolution::Resolution12Bit,
            };
            let driver = AdcDriver::new(adc).map_err(|_| VcoreAdcError::Unavailable)?;
            let channel = AdcChannelDriver::new(driver, pin, &config)
                .map_err(|_| VcoreAdcError::CalibrationFailed)?;
            Ok(Self {
                channel,
                scale_num,
                scale_den,
            })
        }

        pub fn read_sample(
            &mut self,
            now_ms: u64,
            command_gen: u64,
        ) -> Result<VcoreAdcReading, VcoreAdcError> {
            let raw = self
                .channel
                .read_raw()
                .map_err(|_| VcoreAdcError::AcquisitionFailed)?;
            let pin_mv = self
                .channel
                .raw_to_mv(raw)
                .map_err(|_| VcoreAdcError::CalibrationFailed)?;
            VcoreAdcReading::from_calibrated_pin_mv(
                raw,
                pin_mv,
                self.scale_num,
                self.scale_den,
                now_ms,
                command_gen,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_rejects_clipping_and_invalid_scale() {
        assert_eq!(
            VcoreAdcReading::from_calibrated_pin_mv(0, 0, 1, 1, 100, 1),
            Err(VcoreAdcError::Clipped { raw: 0 })
        );
        assert_eq!(
            VcoreAdcReading::from_calibrated_pin_mv(4095, 3100, 1, 1, 100, 1),
            Err(VcoreAdcError::Clipped { raw: 4095 })
        );
        assert_eq!(
            VcoreAdcReading::from_calibrated_pin_mv(1500, 1200, 1, 0, 100, 1),
            Err(VcoreAdcError::InvalidScale)
        );
        let ok = VcoreAdcReading::from_calibrated_pin_mv(1600, 1212, 1, 1, 500, 1).unwrap();
        assert_eq!(ok.pin_uv, 1_212_000);
        assert_eq!(ok.board_vcore_uv, 1_212_000);
    }

    #[test]
    fn monitor_allows_fifty_mv_inclusive_and_latches_at_fifty_one_mv() {
        for (delta_uv, should_pass) in [
            (-51_000_i32, false),
            (-50_000, true),
            (-49_000, true),
            (0, true),
            (49_000, true),
            (50_000, true),
            (51_000, false),
        ] {
            let mut mon = VcoreReadbackMonitor::new();
            let gen = mon.begin_command(1200).unwrap();
            let measured_uv = (1_200_000_i32 + delta_uv) as u32;
            let sample = VcoreAdcReading {
                raw_counts: 1600,
                pin_uv: measured_uv,
                board_vcore_uv: measured_uv,
                captured_ms: 1000,
                command_gen: gen,
            };
            let res = mon.ingest(Ok(sample), 1050);
            assert_eq!(res.is_ok(), should_pass, "delta_uv={delta_uv}");
            assert_eq!(mon.is_latched(), !should_pass);
            if !should_pass {
                // Subsequent healthy sample or new command cannot clear the latch.
                assert!(mon.begin_command(1200).is_err());
                assert!(mon.fresh_voltage_mv(1060).is_none());
                assert_eq!(mon.last_observed().unwrap().board_vcore_uv, measured_uv);
            }
        }
    }

    #[test]
    fn monitor_rejects_old_generation_and_expired_samples() {
        let mut mon = VcoreReadbackMonitor::new();
        let gen1 = mon.begin_command(1200).unwrap();
        let gen2 = mon.begin_command(1250).unwrap();
        let old = VcoreAdcReading {
            raw_counts: 1600,
            pin_uv: 1_250_000,
            board_vcore_uv: 1_250_000,
            captured_ms: 2000,
            command_gen: gen1,
        };
        assert!(matches!(
            mon.ingest(Ok(old), 2010),
            Err(VcoreAdcError::Stale {
                sample_gen,
                expected_gen,
                ..
            }) if sample_gen == gen1 && expected_gen == gen2
        ));
        assert!(mon.is_latched());
    }
}
