//! Pure legacy DAC conversion; no raw I/O, nominal power or model authority.
//!
//! Original8f584 helper4de38, interpolation5063c, join41fc071e. The original
//! helper returns double d0; its decompiler's low-word return type is not a
//! voltage value. Only actual legacy coefficient families are projected here.
//! V2's negative-code branch is not published as a physical negative voltage.
use super::{StockPsuCalibrationFrame, StockPsuChecksumDialect};

/// One CRC-checked raw calibration point at an actual legacy DAC code.
/// Values are pure projections, never a measurement or power permission.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StockPsuLegacyCalibrationPoint {
    pub dac_code: u8,
    pub nominal_volts: f64,
    pub reported_volts: f64,
}

/// Exact original legacy coefficients. Unsupported raw versions stay absent;
/// this never rejects a raw frame or substitutes another PSU family's curve.
pub fn stock_psu_legacy_nominal_volts(raw_version: u16, code: u8) -> Option<f64> {
    // Each pair is (intercept, divisor), raw f64 bits from original literal
    // pool4e0a0..4e10f. Preserve subtract then divide as separate operations.
    let (intercept, divisor) = match raw_version {
        0x22 => (0x4092_ff93_e814_50f0, 0x404d_f73b_9f12_7f5f),
        0x41 | 0x42 => (0x4087_eb4b_4aec_8d5c, 0x4041_eaaa_a7de_d6bb),
        0x43 => (0x408d_29ec_447c_30d3, 0x404d_e72c_1f42_bb66),
        0x61 => (0x4091_e202_50f8_4018, 0x404a_1f2d_eca2_552a),
        0x71 | 0x72 | 0x75 | 0x77 => (0x4092_9bbd_c93e_a2d3, 0x4053_af86_8fd1_99bb),
        0x73 | 0x78 => (0x4094_024f_b04e_e7c5, 0x4052_7ead_ea89_7636),
        0x74 | 0x76 => (0x4092_106e_2ac3_2229, 0x4053_05ca_a758_9efe),
        _ => return None,
    };
    Some((f64::from_bits(intercept) - f64::from(code)) / f64::from_bits(divisor))
}

impl StockPsuCalibrationFrame {
    /// Exact supplied version retained by decode; only an actual owned worker
    /// observation supplies endpoint provenance outside this pure frame.
    pub fn raw_version(&self) -> u16 {
        self.raw_version
    }

    /// Actual V1 rounded DAC grid plus cumulative signed calibration offsets.
    /// One-point, invalid inner CRC and unsupported coefficient families are
    /// unavailable data states; the validated outer observation is preserved.
    pub fn byte_sum_points(&self) -> Option<Vec<StockPsuLegacyCalibrationPoint>> {
        if self.dialect != StockPsuChecksumDialect::ByteSum {
            return None;
        }
        let body = self.payload().ok()?;
        let count = body.point_count();
        if count <= 1 {
            return None;
        }
        let mut correction = i32::from(body.offset_millivolts());
        let mut points = Vec::with_capacity(count);
        let step = 255.0 / (count - 1) as f64;
        for index in 0..count {
            // Original uses round(), with positive DAC domain0..255. The
            // sentinel delta is not consumed; only preceding offsets apply.
            let code = (index as f64 * step).round() as u8;
            if index != 0 {
                correction += i32::from(body.raw[13 + index] as i8);
            }
            let nominal = stock_psu_legacy_nominal_volts(self.raw_version, code)?;
            points.push(StockPsuLegacyCalibrationPoint {
                dac_code: code,
                nominal_volts: nominal,
                reported_volts: nominal + f64::from(correction) / 1000.0,
            });
        }
        Some(points)
    }

    /// Pure interpolation for a supplied observed ADC/DAC code. This is not an
    /// ADC acquisition, a fresh reading or physical voltage confirmation.
    /// Original5063c scans every matching interval, so shared endpoints use the
    /// last matching interval. Out-of-grid original-1.0 is represented as None.
    pub fn byte_sum_reported_volts(&self, code: u16) -> Option<f64> {
        let points = self.byte_sum_points()?;
        interpolate_legacy_points(&points, code)
    }
}

// Shared with the complete-frame projection and actual-original golden cases.
// Private: callers cannot turn constructed points into observed calibration.
fn interpolate_legacy_points(points: &[StockPsuLegacyCalibrationPoint], code: u16) -> Option<f64> {
    let mut result = None;
    for pair in points.windows(2) {
        let (left, right) = (pair[0], pair[1]);
        let (a, b) = (u16::from(left.dac_code), u16::from(right.dac_code));
        if (a <= code && code <= b) || (b <= code && code <= a) {
            let delta = f64::from(right.dac_code) - f64::from(left.dac_code);
            let offset = f64::from(code) - f64::from(left.dac_code);
            let slope = (right.reported_volts - left.reported_volts) / delta;
            // Original VMLA is non-fused; do not replace with mul_add.
            result = Some(left.reported_volts + slope * offset);
        }
    }
    result
}

#[cfg(test)]
#[path = "stock_s19_hydro_psu_legacy_curve_tests.rs"]
mod tests;
