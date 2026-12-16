//! Compatibility for the factory-voltage placeholder in older BM1396 configs.
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;

use crate::bm1396_contract::Bm1396Model;
use crate::{
    AsicProtocolIdentity, BoardDesc, BoardFamily, GenericConstruction, LifecycleLane, RuntimeStatus,
};

pub const LEGACY_FACTORY_VOLTAGE_MV: u16 = 20_000;

/// Identify the old placeholder using the local image's exact board declarations.
/// This is configuration compatibility only. Native runtime admission separately
/// checks the electrical owner, live factory calibration and thermal population.
pub fn validate_legacy_factory_voltage(
    identity: &Path,
    model: Option<&str>,
    protocol: Option<AsicProtocolIdentity>,
    chip_count: Option<u16>,
) -> Result<(), String> {
    let family = read_marker(identity, "board_family")?;
    let target = read_marker(identity, "board_target")?;
    let platform = read_marker(identity, "platform")?;
    let target = target.trim();
    let native_model = Bm1396Model::from_board_target(target)
        .ok_or("legacy BM1396 voltage requires an exact S17e or T17e board target")?;
    let model_name = match native_model {
        Bm1396Model::S17e => "s17e",
        Bm1396Model::T17e => "t17e",
    };
    let registered_native = BoardDesc::lookup(target).is_some_and(|desc| {
        desc.family == BoardFamily::Zynq
            && desc.asic_protocol == AsicProtocolIdentity::Bm1396
            && desc.runtime_status
                == (RuntimeStatus::SpecialisedLifecycle {
                    lane: LifecycleLane::Bm1396Native,
                    generic_construction: GenericConstruction::Refused,
                })
    });
    if family.trim() != "am2"
        || platform.trim() != "zynq-bm1396-stock"
        || !registered_native
        || model != Some(model_name)
        || protocol != Some(AsicProtocolIdentity::Bm1396)
        || chip_count != Some(native_model.expected_chips_per_present_chain())
    {
        return Err(
            "legacy BM1396 voltage requires matching native board, model, protocol and population"
                .into(),
        );
    }
    Ok(())
}

fn read_marker(identity: &Path, name: &str) -> Result<String, String> {
    const LIMIT: u64 = 256;
    let path = identity.join(name);
    let io_error = |error: std::io::Error| {
        format!("legacy BM1396 voltage requires the {name} marker: {error}")
    };
    let invalid =
        || format!("legacy BM1396 voltage requires the {name} marker to be a bounded regular file");
    let metadata = path.symlink_metadata().map_err(io_error)?;
    if !metadata.is_file() || metadata.len() > LIMIT {
        return Err(invalid());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(io_error)?;
    let opened = file.metadata().map_err(io_error)?;
    if !opened.is_file() || opened.len() > LIMIT {
        return Err(invalid());
    }
    let mut marker = String::new();
    file.take(LIMIT + 1)
        .read_to_string(&mut marker)
        .map_err(io_error)?;
    if marker.len() as u64 > LIMIT {
        return Err(invalid());
    }
    Ok(marker)
}
