#[path = "../../dcentaxe/src/vcore_wire.rs"]
mod vcore_wire;
use serde::Serialize;
use std::time::Duration;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Wire {
    core_voltage: u16,
    #[serde(flatten, serialize_with = "vcore_wire::serialize")]
    core_voltage_actual: Option<u16>,
}

#[test]
fn firmware_voltage_fields_follow_command_and_age() {
    for (sample, command, age_ms, expected) in [
        (Some(1161.0), 1200, 9999, Some(1161)),
        (None, 1200, 0, None),
        (Some(1161.0), 1200, 10000, None),
        (Some(1161.0), 1220, 0, None),
        (Some(f32::NAN), 1200, 0, None),
        (Some(f32::INFINITY), 1200, 0, None),
        (Some(-1.0), 1200, 0, None),
        (Some(65536.0), 1200, 0, None),
        (Some(0.0), 1200, 0, Some(0)),
    ] {
        let mv = vcore_wire::fresh(sample, command, 1200, Duration::from_millis(age_ms));
        let bytes = serde_json::to_vec(&Wire {
            core_voltage: 1200,
            core_voltage_actual: mv.map(|v| v as u16),
        })
        .unwrap();
        let expected_wire = if expected == Some(0) {
            br#"{"coreVoltage":1200,"coreVoltageActual":0,"coreVoltageActualValid":true}"#
                .as_slice()
        } else if expected.is_some() {
            br#"{"coreVoltage":1200,"coreVoltageActual":1161,"coreVoltageActualValid":true}"#
                .as_slice()
        } else {
            br#"{"coreVoltage":1200,"coreVoltageActual":null,"coreVoltageActualValid":false}"#
                .as_slice()
        };
        assert_eq!(bytes, expected_wire);
    }
}
