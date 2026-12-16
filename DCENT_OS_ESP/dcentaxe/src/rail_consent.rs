//! The NVS record is separate from the configuration that USB and OTA installers preserve.
#[cfg(target_os = "espidf")]
use crate::config::DcentAxeConfig;
#[cfg(target_os = "espidf")]
use dcentaxe_hal::board::{BoardVersionProfile, PowerControllerKind};
#[cfg(target_os = "espidf")]
use esp_idf_svc::nvs::{EspDefaultNvsPartition, EspNvs, NvsDefault};
#[cfg(target_os = "espidf")]
use esp_idf_svc::sys;
#[cfg(target_os = "espidf")]
use std::sync::atomic::{AtomicBool, Ordering};

pub const KEY: &str = "ds_mining_ack";
// A separately committed denial remains effective if erasing the old grant fails.
pub const VALID: &str = "ds_ack_valid";
pub const ACCEPT: &str = "--accept-ds4432u-risk";
pub const REVOKE: &str = "--revoke-ds4432u-risk";
#[cfg(target_os = "espidf")]
static DENIAL_PENDING: AtomicBool = AtomicBool::new(false);
pub const WARNING: &str = "If the mining software crashes, this board may keep supplying power to the hashboards. Core voltage may exceed the requested value. Software has not verified the actual rail voltage or a reliable cutoff on this revision. The watchdog can restart software. Confirm the revision printed on the board before accepting.";

/// The caller must hold the owner session. Only the exact scope displayed by this
/// boot is actionable. The separate revision field is the owner's PCB confirmation.
pub fn matches_request(
    scope: Option<&str>,
    challenge: &str,
    action: &str,
    requested_scope: Option<&str>,
    pcb: Option<&str>,
    answer: Option<&str>,
) -> bool {
    let Some(scope) = scope else { return false };
    matches!(action, ACCEPT | REVOKE)
        && requested_scope == Some(scope)
        && pcb.is_some()
        && pcb == scope.split('@').nth(3)
        && !challenge.is_empty()
        && answer == Some(challenge)
}

#[cfg(target_os = "espidf")]
pub fn factory_revision(partition: &EspDefaultNvsPartition) -> Option<String> {
    let factory = EspNvs::<NvsDefault>::new(partition.clone(), "main", false).ok()?;
    let mut bytes = [0; 64];
    factory.get_str("boardversion", &mut bytes).ok()?.map(str::to_owned)
}

pub(crate) fn invalidate_with<E>(tombstone: impl FnOnce() -> Result<(), E>, erase: impl FnOnce() -> Result<(), E>) -> Result<(), E> {
    tombstone().or(erase())
}

pub(crate) fn record_matches(record: &str, scope: Option<&str>, valid: bool) -> bool {
    valid && Some(record) == scope
}

#[cfg(target_os = "espidf")]
pub fn request_withdrawal() {
    dcentaxe_hal::ds4432u_guard::DS_RAIL.request_cut();
    DENIAL_PENDING.store(true, Ordering::Release);
}

#[cfg(target_os = "espidf")]
pub fn invalidate(nvs: &EspNvs<NvsDefault>) -> Result<(), esp_idf_svc::sys::EspError> {
    // Either successful write invalidates the grant. Issue both even on error.
    let result = invalidate_with(|| nvs.set_u8(VALID, 0), || nvs.remove(KEY).map(|_| ()));
    DENIAL_PENDING.store(result.is_err(), Ordering::Release);
    result
}

#[cfg(target_os = "espidf")]
pub fn retry_pending_denial(state: &crate::shared::SharedState) {
    if !DENIAL_PENDING.load(Ordering::Acquire) {
        return;
    }
    // An API handler may still own NVS. Keep the supervisor free to perform
    // the physical cut and service its monitors while a flash write finishes.
    if let Ok(guard) = state.nvs.try_lock() {
        if !DENIAL_PENDING.load(Ordering::Acquire) {
            return;
        }
        if let Some(nvs) = guard.as_ref() {
            if let Err(e) = invalidate(nvs) {
                log::error!("DS4432U denial still pending in NVS: {e}");
            }
        }
    }
}

/// A missing factory record requires explicit PCB revision confirmation at acceptance.
/// An available factory revision that disagrees with the active profile vetoes it.
#[cfg(target_os = "espidf")]
pub fn boot_scope(config: &DcentAxeConfig, partition: &EspDefaultNvsPartition) -> Option<String> {
    let revision = config.board_version.trim();
    let row = BoardVersionProfile::find(revision)?;
    if row.model != crate::config::default_model_for_build()
        || row.model != config.board_config().model
        || row.power_controller != PowerControllerKind::Ds4432u
        || !config.board_identity_family_consistent()
    {
        return None;
    }
    match EspNvs::<NvsDefault>::new(partition.clone(), "main", false) {
        Ok(nvs) => {
            let mut buf = [0u8; 64];
            if nvs
                .get_str("boardversion", &mut buf)
                .ok()?
                .is_some_and(|v| !v.is_empty() && v != revision)
            {
                return None;
            }
        }
        Err(e) if e.code() == sys::ESP_ERR_NVS_NOT_FOUND => {}
        Err(_) => return None,
    }
    let mac = crate::api::device_mac_string();
    let running = unsafe { sys::esp_ota_get_running_partition() };
    let mut digest = [0u8; 32];
    if mac.is_empty()
        || running.is_null()
        || unsafe { sys::esp_partition_get_sha256(running, digest.as_mut_ptr()) } != sys::ESP_OK
    {
        return None;
    }
    let image = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    Some(format!(
        "ds-mining-v1@{mac}@{}@{revision}@esp-{}-{}@{image}",
        config.board_target(),
        config.mining_mode.as_str(),
        if config.split_pool.is_some() {
            "split"
        } else {
            "single"
        }
    ))
}

#[cfg(target_os = "espidf")]
pub fn restore(nvs: &EspNvs<NvsDefault>, scope: Option<&str>) -> bool {
    let mut buf = [0u8; 256];
    match nvs.get_str(KEY, &mut buf) {
        Ok(Some(record)) if record_matches(record, scope, matches!(nvs.get_u8(VALID), Ok(Some(1)))) => true,
        Ok(None) => false,
        _ => {
            // Once a new image, route or revision has booted, switching back
            // must not revive its predecessor's consent.
            while let Err(e) = invalidate(nvs) {
                // Reset is already held. Never open the API or apply a route
                // transition until at least one durable denial has committed.
                log::error!("Cannot invalidate DS4432U consent: {e}");
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            false
        }
    }
}
