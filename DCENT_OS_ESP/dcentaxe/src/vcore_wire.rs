//! System-info's two voltage fields are serialized from one fresh sample.
use serde::{Serialize, Serializer};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Measurement {
    core_voltage_actual: Option<u16>,
    core_voltage_actual_valid: bool,
}

pub fn serialize<S>(sample_mv: &Option<u16>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    Measurement {
        core_voltage_actual: *sample_mv,
        core_voltage_actual_valid: sample_mv.is_some(),
    }
    .serialize(serializer)
}

/// Bind a sample to its command and the maximum age used by all consumers.
pub fn fresh(
    mv: Option<f32>,
    command: u16,
    requested: u16,
    age: std::time::Duration,
) -> Option<f32> {
    if command != requested || age >= std::time::Duration::from_secs(10) {
        return None;
    }
    // The public millivolt field is u16. A saturating float cast would
    // publish 65535 as a measured voltage that the sensor never returned.
    mv.filter(|v| (0.0..=f32::from(u16::MAX)).contains(v))
}
