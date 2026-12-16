// SPDX-License-Identifier: GPL-3.0-or-later
//
// hwmon temperature read for K230 Linux. Reads `/sys/class/hwmon/hwmonN/temp*_input`.
// K230 has on-die temp sensor (-40 to 125°C ±3°C per
// ); kernel exposes it via
// hwmon when the relevant DT node is present. NTC thermistors on the Nano 3S
// hashboard wait on teardown confirmation.
//
// FAIL-CLOSED (Wave 6 R4a): a missing `/sys/class/hwmon` tree returns `Err`,
// never an empty `Ok`. An absent thermal sensor tree must never read as
// "no temperatures, everything fine" — the caller has to see the failure and
// decide (refuse to mine, bypass with an explicit lab override, etc.).

use std::path::Path;

use crate::HalError;

const HWMON_ROOT: &str = "/sys/class/hwmon";
/// Default K230 Linux IIO SAR-ADC sysfs device node exposing NTC channels.
pub const DEFAULT_IIO_ADC_DIR: &str = "/sys/bus/iio/devices/iio:device0";

/// Beta-model NTC thermistor divider parameters for K230 12-bit SAR-ADC.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NtcParams {
    pub r_pullup_ohms: f64,
    pub r_nominal_ohms: f64,
    pub t_nominal_k: f64,
    pub beta: f64,
    pub adc_max: u16,
}

impl NtcParams {
    /// Standard 10 kΩ @ 25 °C (B=3950 K) thermistor with 10 kΩ pull-up on 12-bit ADC.
    pub const fn standard_10k_3950() -> Self {
        Self {
            r_pullup_ohms: 10_000.0,
            r_nominal_ohms: 10_000.0,
            t_nominal_k: 298.15,
            beta: 3950.0,
            adc_max: 4095,
        }
    }
}

/// Decode a raw K230 IIO SAR-ADC count into °C using the Beta equation.
/// Fails closed on short (`raw == 0`), open (`raw >= adc_max`), or implausible
/// decoded temperatures outside `-40..=150 °C`.
pub fn decode_ntc_raw_c(raw: u16, params: &NtcParams) -> Result<f32, HalError> {
    if raw == 0 {
        return Err(HalError::SensorFault(
            "IIO-NTC raw ADC == 0 (thermistor shorted to GND)".into(),
        ));
    }
    if raw >= params.adc_max {
        return Err(HalError::SensorFault(format!(
            "IIO-NTC raw ADC {raw} >= {} (thermistor open circuit)",
            params.adc_max
        )));
    }
    let ratio = f64::from(raw) / f64::from(params.adc_max - raw);
    let r_ntc = params.r_pullup_ohms * ratio;
    let inv_t = (1.0 / params.t_nominal_k) + (r_ntc / params.r_nominal_ohms).ln() / params.beta;
    let temp_c = (1.0 / inv_t) - 273.15;
    if !temp_c.is_finite() || !(-40.0..=150.0).contains(&temp_c) {
        return Err(HalError::SensorFault(format!(
            "IIO-NTC decoded temperature {temp_c:.2}°C outside plausible -40..=150°C window"
        )));
    }
    Ok(temp_c as f32)
}

/// Read and decode one or more K230 IIO-NTC sysfs ADC channels
/// (`/sys/bus/iio/devices/iio:device0/in_voltage<ch>_raw`).
pub fn read_iio_ntc_channels(
    channels: &[u8],
    params: &NtcParams,
) -> Result<Vec<(String, f32)>, HalError> {
    read_iio_ntc_channels_at(Path::new(DEFAULT_IIO_ADC_DIR), channels, params)
}

/// Testable core of [`read_iio_ntc_channels`] over an arbitrary IIO device dir.
pub fn read_iio_ntc_channels_at(
    iio_dir: &Path,
    channels: &[u8],
    params: &NtcParams,
) -> Result<Vec<(String, f32)>, HalError> {
    if !iio_dir.is_dir() {
        return Err(HalError::SysfsMissing(iio_dir.display().to_string()));
    }
    let mut out = Vec::with_capacity(channels.len());
    for &ch in channels {
        let fname = format!("in_voltage{ch}_raw");
        let path = iio_dir.join(&fname);
        let raw_str = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(HalError::SysfsMissing(path.display().to_string()));
            }
            Err(e) => return Err(HalError::Io(e)),
        };
        let raw = raw_str.trim().parse::<u16>().map_err(|e| {
            HalError::SensorFault(format!("failed to parse {}: {e}", path.display()))
        })?;
        let temp_c = decode_ntc_raw_c(raw, params)?;
        out.push((format!("iio/{fname}"), temp_c));
    }
    Ok(out)
}

/// Iterate hwmon temp inputs; returns `(label, millicelsius)` tuples.
///
/// Errors:
/// - `HalError::SysfsMissing` when `/sys/class/hwmon` does not exist.
/// - `HalError::Io` on any other error opening the hwmon root.
///
/// An existing-but-empty hwmon tree still returns `Ok(vec![])`; callers that
/// need a live sensor must treat an empty list as "no thermal telemetry" too.
pub fn read_all_temps() -> Result<Vec<(String, i32)>, HalError> {
    read_all_temps_at(Path::new(HWMON_ROOT))
}

/// Testable core of [`read_all_temps`] with an explicit hwmon root.
pub fn read_all_temps_at(root: &Path) -> Result<Vec<(String, i32)>, HalError> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(root) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(HalError::SysfsMissing(root.display().to_string()));
        }
        Err(e) => return Err(HalError::Io(e)),
    };
    for hwmon in entries.flatten() {
        let name = std::fs::read_to_string(hwmon.path().join("name"))
            .unwrap_or_else(|_| hwmon.file_name().to_string_lossy().into());
        let name = name.trim().to_string();
        if let Ok(inputs) = std::fs::read_dir(hwmon.path()) {
            for inp in inputs.flatten() {
                let fname = inp.file_name();
                let fname = fname.to_string_lossy();
                if fname.starts_with("temp") && fname.ends_with("_input") {
                    if let Ok(s) = std::fs::read_to_string(inp.path()) {
                        if let Ok(millic) = s.trim().parse::<i32>() {
                            out.push((format!("{}/{}", name, fname), millic));
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::read_all_temps_at;
    use crate::HalError;

    #[test]
    fn missing_hwmon_root_is_an_error_not_an_empty_ok() {
        let dir = std::env::temp_dir().join(format!(
            "dcentaxe-nano3s-hal-temp-missing-{}",
            std::process::id()
        ));
        // Deliberately never created.
        let err = read_all_temps_at(&dir).expect_err("missing sysfs must be Err");
        match err {
            HalError::SysfsMissing(p) => assert!(p.contains("dcentaxe-nano3s-hal-temp-missing")),
            other => panic!("expected SysfsMissing, got: {other:?}"),
        }
    }

    #[test]
    fn present_hwmon_root_parses_temp_inputs() {
        let dir = std::env::temp_dir().join(format!(
            "dcentaxe-nano3s-hal-temp-present-{}",
            std::process::id()
        ));
        let hwmon0 = dir.join("hwmon0");
        std::fs::create_dir_all(&hwmon0).unwrap();
        std::fs::write(hwmon0.join("name"), "k230_tsensor\n").unwrap();
        std::fs::write(hwmon0.join("temp1_input"), "47500\n").unwrap();
        std::fs::write(hwmon0.join("temp1_label"), "die\n").unwrap(); // ignored: not *_input

        let temps = read_all_temps_at(&dir).unwrap();
        assert_eq!(
            temps,
            vec![("k230_tsensor/temp1_input".to_string(), 47_500)]
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn iio_ntc_decodes_midscale_and_fails_closed_on_open_or_short() {
        use super::{decode_ntc_raw_c, read_iio_ntc_channels_at, NtcParams};

        let params = NtcParams::standard_10k_3950();
        // Midscale (~2048/4095) gives R_ntc ~= R_pullup = 10k -> ~25.0°C.
        let t25 = decode_ntc_raw_c(2048, &params).unwrap();
        assert!((t25 - 25.0).abs() < 0.2, "got {t25}");
        assert!(matches!(
            decode_ntc_raw_c(0, &params),
            Err(HalError::SensorFault(_))
        ));
        assert!(matches!(
            decode_ntc_raw_c(4095, &params),
            Err(HalError::SensorFault(_))
        ));

        let dir = std::env::temp_dir().join(format!(
            "dcentaxe-nano3s-hal-iio-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("in_voltage0_raw"), "2048\n").unwrap();
        std::fs::write(dir.join("in_voltage1_raw"), "1500\n").unwrap();
        let readings = read_iio_ntc_channels_at(&dir, &[0, 1], &params).unwrap();
        assert_eq!(readings.len(), 2);
        assert_eq!(readings[0].0, "iio/in_voltage0_raw");
        assert!((readings[0].1 - 25.0).abs() < 0.2);
        assert!(readings[1].1 > 30.0);
        std::fs::remove_dir_all(&dir).ok();
    }
}
