//! Gate access to the C43 register owner on attested boot inputs and C501 readback.
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FabricReceipt {
    schema: u8,
    boot_id: String,
    bitstream_sha256: String,
    load_completed: bool,
    prog_done: bool,
}

pub(super) fn admit<R>(
    receipt_json: &str,
    current_boot: &str,
    image_pin: &str,
    expected_pin: &str,
    map: impl FnOnce() -> Result<R, String>,
    read_version: impl FnOnce(&R) -> Result<u32, String>,
) -> Result<R, String> {
    let receipt: FabricReceipt =
        serde_json::from_str(receipt_json).map_err(|e| format!("C43 boot receipt: {e}"))?;
    if receipt.schema != 1
        || current_boot.trim().is_empty()
        || receipt.boot_id != current_boot.trim()
        || !receipt.load_completed
        || !receipt.prog_done
        || receipt.bitstream_sha256 != expected_pin
        || image_pin.trim() != expected_pin
    {
        return Err("C43 loaded fabric does not match this boot and exact admitted source".into());
    }
    let owner = map()?;
    let expected_version = u32::from(dcentrald_common::s9se_fpga::HARDWARE_VERSION_VALUE);
    if read_version(&owner)? & 0xffff != expected_version {
        return Err("C43 hardware version readback is not stock C501".into());
    }
    Ok(owner)
}
