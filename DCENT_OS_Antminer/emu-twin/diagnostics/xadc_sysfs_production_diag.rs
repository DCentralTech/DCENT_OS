// SPDX-License-Identifier: GPL-3.0-only
//! Read-only production-XADC observation example for an explicitly isolated guest.
//! Pure classifier output below is model data, never miner startup authority.

#[cfg(any(
    feature = "lab",
    feature = "sim-hal",
    feature = "recovery-tool",
    feature = "axi-ioctl-debug"
))]
compile_error!("this diagnostic requires the default HAL without hardware overrides");

use dcentrald_common::{measured_startup_thermal_state, ThermalSafetyState};
use dcentrald_hal::{xadc::Xadc, HalError};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

// Explicit software policy fixture, matching current config.rs defaults
// (default_dangerous_temp = 75; default_hysteresis_c = 3).
// These are not device calibration constants or an admission receipt.
const DANGEROUS_TEMP_C: u8 = 75;
const HYSTERESIS_C: u8 = 3;
// Reporting-only bounds; the production provider independently applies its own
// OF/clock/IRQ/identity/attribute-admission decision and read bounds.
const MAX_IIO_ENTRIES: usize = 256;
const MAX_ATTRIBUTE_BYTES: usize = 128;
const MAX_CAPTURED_XADC_CANDIDATES: usize = 4;
const MAX_REPORT_BYTES: usize = 256 * 1024;
const ATTRIBUTES: [&str; 7] = [
    "in_temp0_raw",
    "in_temp0_offset",
    "in_temp0_scale",
    "in_voltage0_vccint_raw",
    "in_voltage0_vccint_scale",
    "in_voltage1_vccaux_raw",
    "in_voltage1_vccaux_scale",
];

#[derive(Serialize)]
struct BytesObservation {
    bytes: Option<Vec<u8>>,
    error: Option<String>,
}

fn capture_bytes(path: &Path) -> BytesObservation {
    let result = (|| -> io::Result<Vec<u8>> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "not a regular sysfs attribute"));
        }
        let mut bytes = Vec::new();
        file.take((MAX_ATTRIBUTE_BYTES + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_ATTRIBUTE_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "attribute exceeds reporting cap"));
        }
        Ok(bytes)
    })();
    match result {
        Ok(bytes) => BytesObservation { bytes: Some(bytes), error: None },
        Err(error) => BytesObservation { bytes: None, error: Some(error.to_string()) },
    }
}

#[derive(Serialize)]
struct CandidateDump {
    iio_entry: String,
    canonical_device: String,
    name: BytesObservation,
    attributes: BTreeMap<&'static str, BytesObservation>,
}

#[derive(Serialize)]
struct RawDump {
    candidates: Vec<CandidateDump>,
    errors: Vec<String>,
    complete_within_bound: bool,
    is_production_provider_selection: bool,
}

fn raw_dump() -> RawDump {
    let mut dump = RawDump {
        candidates: Vec::new(), errors: Vec::new(), complete_within_bound: true,
        is_production_provider_selection: false,
    };
    let entries = match fs::read_dir("/sys/bus/iio/devices") {
        Ok(entries) => entries,
        Err(error) => {
            dump.errors.push(error.to_string());
            dump.complete_within_bound = false;
            return dump;
        }
    };
    let root = match fs::canonicalize("/sys/devices") {
        Ok(root) => root,
        Err(error) => {
            dump.errors.push(error.to_string());
            dump.complete_within_bound = false;
            return dump;
        }
    };
    for (index, entry) in entries.enumerate() {
        if index >= MAX_IIO_ENTRIES {
            dump.errors.push("IIO entry-reporting bound exceeded".into());
            dump.complete_within_bound = false;
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => { dump.errors.push(error.to_string()); continue; }
        };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else { continue; };
        let Some(number) = name.strip_prefix("iio:device") else { continue; };
        if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) { continue; }
        let device = match entry.path().canonicalize() {
            Ok(device) if device.starts_with(&root) && device != root => device,
            Ok(_) => { dump.errors.push(format!("{name}: outside /sys/devices")); continue; }
            Err(error) => { dump.errors.push(format!("{name}: {error}")); continue; }
        };
        let observed_name = capture_bytes(&device.join("name"));
        if let Some(error) = &observed_name.error {
            dump.errors.push(format!("{name}: name read failed: {error}"));
            continue;
        }
        if observed_name.bytes.as_deref() != Some(b"xadc\n".as_slice()) { continue; }
        if dump.candidates.len() >= MAX_CAPTURED_XADC_CANDIDATES {
            dump.errors.push("named XADC reporting bound exceeded".into());
            dump.complete_within_bound = false;
            break;
        }
        let attributes = ATTRIBUTES.into_iter()
            .map(|attribute| (attribute, capture_bytes(&device.join(attribute))))
            .collect();
        dump.candidates.push(CandidateDump {
            iio_entry: name, canonical_device: device.display().to_string(),
            name: observed_name, attributes,
        });
    }
    dump.complete_within_bound &= dump.errors.is_empty();
    dump.candidates.sort_by(|a, b| a.iio_entry.cmp(&b.iio_entry));
    dump
}

#[derive(Serialize)]
struct ApiObservation<T> {
    ok: bool,
    value: Option<T>,
    error_variant: Option<&'static str>,
    error_display: Option<String>,
    error_debug: Option<String>,
}

fn observed<T>(name: &'static str, result: Result<T, HalError>) -> ApiObservation<T> {
    match result {
        Ok(value) => ApiObservation { ok: true, value: Some(value), error_variant: None, error_display: None, error_debug: None },
        Err(error) => {
            tracing::warn!(api = name, error = %error, "production XADC diagnostic observation returned an error");
            let variant = match &error { HalError::Xadc(_) => "Xadc", _ => "other_HalError" };
            ApiObservation { ok: false, value: None, error_variant: Some(variant), error_display: Some(error.to_string()), error_debug: Some(format!("{error:?}")) }
        }
    }
}

#[derive(Serialize)]
struct AllReadings {
    die_temp_c: f32,
    vccint_v: f32,
    vccaux_v: f32,
}

#[derive(Serialize)]
struct ModelClassification {
    state: &'static str,
    input_temperature_c: Option<f32>,
    dangerous_temp_c: u8,
    hysteresis_c: u8,
    model_only: bool,
    miner_startup_authority: bool,
}

fn classified(temperature: Option<f32>) -> ModelClassification {
    let state = match measured_startup_thermal_state(temperature, DANGEROUS_TEMP_C, HYSTERESIS_C) {
        ThermalSafetyState::Ready => "Ready",
        ThermalSafetyState::NotReady => "NotReady",
        ThermalSafetyState::Emergency => "Emergency",
        ThermalSafetyState::HandoffUnowned => "HandoffUnowned",
    };
    ModelClassification { state, input_temperature_c: temperature,
        dangerous_temp_c: DANGEROUS_TEMP_C, hysteresis_c: HYSTERESIS_C,
        model_only: true, miner_startup_authority: false }
}

#[derive(Serialize)]
struct Report {
    schema: &'static str,
    report_complete: bool,
    raw_before: RawDump,
    read_temp: ApiObservation<f32>,
    read_all: ApiObservation<AllReadings>,
    read_temp_pure_classifier: ModelClassification,
    read_all_pure_classifier: ModelClassification,
    raw_after: RawDump,
    snapshot_is_atomic: bool,
    fixture_provenance: &'static str,
    no_sysfs_or_device_writes_authored: bool,
    readiness_receipt_issued: bool,
    watchdog_or_power_admission_issued: bool,
    physical_calibration_claim: bool,
}

fn report_once() -> io::Result<()> {
    if std::env::args_os().count() != 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "this example accepts no arguments or override paths"));
    }
    let raw_before = raw_dump();
    let temp_result = Xadc::read_temp();
    let all_result = Xadc::read_all();
    let temp_state = classified(temp_result.as_ref().ok().copied());
    let all_state = classified(all_result.as_ref().ok().map(|readings| readings.die_temp_c));
    let raw_after = raw_dump();
    let report = Report {
        schema: "dcent-XADC-production-API-observation/v1", report_complete: true,
        raw_before,
        read_temp: observed("Xadc::read_temp", temp_result),
        read_all: observed("Xadc::read_all", all_result.map(|r| AllReadings {
            die_temp_c: r.die_temp_c, vccint_v: r.vccint_v, vccaux_v: r.vccaux_v,
        })),
        read_temp_pure_classifier: temp_state, read_all_pure_classifier: all_state,
        raw_after, snapshot_is_atomic: false,
        fixture_provenance: "External Root qtest transcript/profile, exact ELF and kernel/sysfs bindings are required; this process accepts no profile or temperature override",
        no_sysfs_or_device_writes_authored: true, readiness_receipt_issued: false,
        watchdog_or_power_admission_issued: false, physical_calibration_claim: false,
    };
    let bytes = serde_json::to_vec(&report).map_err(io::Error::other)?;
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "JSON report exceeds bound"));
    }
    let stdout = io::stdout();
    let mut out = stdout.lock();
    out.write_all(&bytes)?;
    out.write_all(b"\n")?;
    out.flush()
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // Existing production APIs are synchronous. All their blocking sysfs and
    // std::io protocol I/O is confined to an awaited Tokio blocking task.
    match tokio::task::spawn_blocking(report_once).await {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(error)) => {
            tracing::error!(%error, "XADC diagnostic report could not be emitted");
            ExitCode::FAILURE
        }
        Err(error) => {
            tracing::error!(%error, "XADC diagnostic worker did not join normally");
            ExitCode::FAILURE
        }
    }
}
