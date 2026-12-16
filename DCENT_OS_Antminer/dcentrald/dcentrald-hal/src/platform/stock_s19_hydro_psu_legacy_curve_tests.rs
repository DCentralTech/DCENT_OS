//! Constructed CRC-valid raw frames and exact native DAC-grid contracts.
//! The retained golden was emitted by actual original pure-function runtime.
//! Private RAM fixtures are constructed; no physical measurement is asserted.
use super::super::decode_stock_psu_calibration;
use super::*;

fn zeros() -> [u8; 32] {
    let mut raw = [0; 32];
    raw[30..].copy_from_slice(&[0x4f, 0xfe]); // Original-table fixed vector.
    raw
}
fn frame(version: u16, raw: [u8; 32]) -> StockPsuCalibrationFrame {
    let word = matches!(version, 0x62 | 0x64..=0x66);
    let (length, prefix) = if word { (40, 6) } else { (39, 5) };
    let mut reply = vec![0; length];
    reply[..4].copy_from_slice(&[0x55, 0xaa, (length - 2) as u8, 6]);
    reply[4] = 0xa7;
    if word {
        reply[5] = 0x5c;
    }
    reply[prefix..prefix + 32].copy_from_slice(&raw);
    let tail = length - 2;
    let sum = if word {
        reply[2..tail].chunks_exact(2).fold(0_u16, |sum, w| {
            sum.wrapping_add(u16::from_le_bytes([w[0], w[1]]))
        })
    } else {
        reply[2..tail]
            .iter()
            .fold(0_u16, |sum, &byte| sum.wrapping_add(u16::from(byte)))
    };
    reply[tail..].copy_from_slice(&sum.to_le_bytes());
    decode_stock_psu_calibration(version, &reply).unwrap()
}

#[test]
fn legacy_grid_preserves_known_version_and_complete_zero_correction_payload() {
    let frame = frame(0x61, zeros());
    assert_eq!(frame.raw_version(), 0x61);
    let points = frame.byte_sum_points().unwrap();
    assert_eq!(
        points.iter().map(|p| p.dac_code).collect::<Vec<_>>(),
        [0, 18, 36, 55, 73, 91, 109, 128, 146, 164, 182, 200, 219, 237, 255]
    );
    for point in &points {
        assert!(point.nominal_volts.is_finite() && point.nominal_volts > 0.0);
        assert_eq!(
            point.reported_volts.to_bits(),
            point.nominal_volts.to_bits()
        );
    }
    assert!(frame.word_sum_points().is_none());
    assert_eq!(frame.payload().unwrap().raw(), &zeros());
}

#[test]
fn signed_offsets_use_preceding_deltas_and_shared_points_keep_last_interval() {
    let mut raw = [0; 32];
    raw[13] = 100;
    raw[14..17].copy_from_slice(&[1, 0xfe, 0x80]);
    raw[30..].copy_from_slice(&[0, 0xaa]); // Original-table fixed signed vector.
    let frame = frame(0x61, raw);
    let points = frame.byte_sum_points().unwrap();
    assert_eq!(
        points.iter().map(|p| p.dac_code).collect::<Vec<_>>(),
        [0, 128, 255]
    );
    for (point, correction) in points.iter().zip([0.100, 0.101, 0.099]) {
        assert!((point.reported_volts - point.nominal_volts - correction).abs() < 1e-12);
    }
    assert_eq!(
        frame.byte_sum_reported_volts(0).unwrap().to_bits(),
        points[0].reported_volts.to_bits()
    );
    assert_eq!(
        frame.byte_sum_reported_volts(128).unwrap().to_bits(),
        points[1].reported_volts.to_bits()
    );
    assert!(frame.byte_sum_reported_volts(256).is_none());
    assert!(frame.byte_sum_reported_volts(u16::MAX).is_none());
}

#[test]
fn word_dialect_and_unknown_legacy_family_preserve_raw_without_foreign_curve() {
    let word = frame(0x62, zeros());
    assert_eq!(word.raw_version(), 0x62);
    assert!(word.word_sum_points().is_some() && word.byte_sum_points().is_none());
    for version in [0, 0x23, 0x63, u16::MAX] {
        let unknown = frame(version, zeros());
        assert!(unknown.byte_sum_points().is_none());
        assert!(stock_psu_legacy_nominal_volts(version, 0).is_none());
        assert_eq!(unknown.payload().unwrap().raw(), &zeros());
    }
    // Original helper's V2 negative-code branch is not a legacy volts API.
    for version in [0x62, 0x64, 0x65, 0x66] {
        assert!(stock_psu_legacy_nominal_volts(version, 255).is_none());
    }
}

#[test]
fn single_point_and_inner_crc_failure_remain_raw_calibration_status() {
    let mut one = [0; 32];
    one[14] = 0x80;
    one[30..].copy_from_slice(&[0xef, 0x9f]); // Native-table fixed one-point vector.
    let one = frame(0x61, one);
    assert_eq!(one.payload().unwrap().point_count(), 1);
    assert!(one.byte_sum_points().is_none() && one.byte_sum_reported_volts(0).is_none());
    let mut invalid = zeros();
    invalid[0] ^= 1; // Keep outer valid; inner status must fail independently.
    let invalid = frame(0x61, invalid);
    assert!(invalid.payload().is_err());
    assert!(invalid.byte_sum_points().is_none() && invalid.byte_sum_reported_volts(0).is_none());
    assert_eq!(invalid.raw_payload()[0], 1);
}

#[test]
fn supported_curve_matches_actual_original_binary64_results_and_bounds() {
    // Exact 793822-byte vendor.json from admitted479945 original8f584 runtime,
    // result84caaace; all6174 original rows separately joined to PC5392/798.
    // This test's numerical Rust domain is13 legacy families and the valid
    // interpolation curves; V2/unknown/invalid-flag fallback is not a volts API.
    let golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/stock_s19_psu_original_math.json"
    ))
    .unwrap();
    assert_eq!(golden["schema"], "dcent-original-PSU-pure-double-oracle/v1");
    assert_eq!(golden["actual_rows"], 6174);
    assert_eq!(golden["all_global_RAM_unchanged"], true);
    let mut numerical_matches = 0;
    let mut absent_bounds = 0;
    let mut outside_projection = 0;
    let rows = golden["cases"].as_array().unwrap();
    assert_eq!(rows.len(), 6174);
    for row in rows {
        assert_eq!(row["private_RAM_unchanged"], true);
        let version = u16::try_from(row["version"].as_u64().unwrap()).unwrap();
        let input = u16::try_from(row["input"].as_u64().unwrap()).unwrap();
        let original = u64::from_str_radix(row["result_bits"].as_str().unwrap(), 16).unwrap();
        match (
            row["kind"].as_str().unwrap(),
            row["fixture"].as_str().unwrap(),
        ) {
            ("nominal", "DAC-byte") => {
                let projected =
                    stock_psu_legacy_nominal_volts(version, u8::try_from(input).unwrap());
                if let Some(value) = projected {
                    assert_eq!(
                        value.to_bits(),
                        original,
                        "version={version:x} code={input}"
                    );
                    numerical_matches += 1;
                } else {
                    assert!(matches!(version, 0 | 0x23 | 0x62..=0x66 | u16::MAX));
                    outside_projection += 1;
                }
            }
            ("interpolation", name @ ("two" | "three" | "fifteen" | "one-point")) => {
                let (codes, volts): (&[u8], &[f64]) = match name {
                    "two" => (&[0, 255], &[21.6, 17.0]),
                    "three" => (&[0, 128, 255], &[21.6, 20.5, 17.0]),
                    "fifteen" => (
                        &[
                            0, 18, 36, 55, 73, 91, 109, 128, 146, 164, 182, 200, 219, 237, 255,
                        ],
                        &[
                            21.6, 21.3, 21.0, 20.7, 20.4, 20.1, 19.8, 19.5, 19.2, 18.9, 18.6, 18.3,
                            18.0, 17.7, 17.4,
                        ],
                    ),
                    "one-point" => (&[0], &[21.6]),
                    _ => unreachable!(),
                };
                let points = codes
                    .iter()
                    .zip(volts)
                    .map(
                        |(&dac_code, &reported_volts)| StockPsuLegacyCalibrationPoint {
                            dac_code,
                            nominal_volts: 0.0,
                            reported_volts,
                        },
                    )
                    .collect::<Vec<_>>();
                if let Some(value) = interpolate_legacy_points(&points, input) {
                    assert_eq!(value.to_bits(), original, "fixture={name} code={input}");
                    numerical_matches += 1;
                } else {
                    assert_eq!(original, (-1.0_f64).to_bits());
                    absent_bounds += 1;
                }
            }
            ("interpolation", "invalid-calibration" | "disabled") => outside_projection += 1,
            _ => panic!("unexpected original case {row}"),
        }
    }
    assert_eq!(
        (numerical_matches, absent_bounds, outside_projection),
        (4096, 14, 2064)
    );
}
