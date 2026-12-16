// SPDX-License-Identifier: GPL-3.0-or-later
//
// Host integration tests driving the real `dcentaxe/src/nvs_config.rs`
// `load_config` / `save_config` boundary against an in-memory typed NVS double.
// Hardware/FFI storage primitives are test doubles; all migration and safety
// logic is compiled straight from production `nvs_config.rs` + `config.rs` +
// `axeos_pools.rs`.

pub mod config {
    pub use dcentaxe_core::config::*;

    pub fn default_profile_for_build() -> &'static dcentaxe_hal::board::BoardVersionProfile {
        dcentaxe_core::default_profile_for_build_host()
    }
}
pub use dcentaxe_core::ota_signature;
#[path = "../../dcentaxe/src/boot_recovery.rs"]
pub mod boot_recovery;

mod esp_idf_svc {
    pub mod sys {
        pub const ESP_OK: i32 = 0;
        pub const ESP_ERR_NVS_NOT_FOUND: i32 = 0x1102;
        pub const ESP_ERR_NVS_TYPE_MISMATCH: i32 = 0x1103;
        pub const ESP_ERR_NVS_NO_FREE_PAGES: i32 = 0x110D;
        pub const ESP_ERR_NVS_NEW_VERSION_FOUND: i32 = 0x1110;
        pub const ESP_ERR_NVS_WRITE_FAIL: i32 = 0x1115;

        pub unsafe fn esp_restart() -> ! {
            panic!("esp_restart() invoked in host test");
        }

        pub unsafe fn nvs_flash_erase() -> i32 {
            ESP_OK
        }

        pub unsafe fn nvs_flash_init() -> i32 {
            ESP_OK
        }
    }

    pub mod nvs {
        use std::collections::BTreeMap;
        use std::marker::PhantomData;
        use std::sync::{Arc, Mutex};

        use super::sys;

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct EspError(pub i32);

        impl EspError {
            pub fn code(&self) -> i32 {
                self.0
            }
        }

        #[derive(Debug, Clone, Copy, Default)]
        pub struct NvsDefault;

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum NvsValue {
            Str(String),
            U8(u8),
            U16(u16),
            I32(i32),
            Blob(Vec<u8>),
        }

        #[derive(Debug, Default)]
        pub struct MemNvsState {
            pub namespaces: BTreeMap<String, BTreeMap<String, NvsValue>>,
            pub corrupt_next_blob_readback: bool,
            pub fail_next_blob_write: bool,
        }

        #[derive(Debug, Clone)]
        pub struct EspDefaultNvsPartition {
            pub state: Arc<Mutex<MemNvsState>>,
        }

        impl EspDefaultNvsPartition {
            pub fn new() -> Self {
                Self {
                    state: Arc::new(Mutex::new(MemNvsState::default())),
                }
            }

            pub fn set_val(&self, ns: &str, key: &str, val: NvsValue) {
                let mut g = self.state.lock().unwrap();
                g.namespaces
                    .entry(ns.to_string())
                    .or_default()
                    .insert(key.to_string(), val);
            }

            pub fn snapshot_namespace(&self, ns: &str) -> BTreeMap<String, NvsValue> {
                let g = self.state.lock().unwrap();
                g.namespaces.get(ns).cloned().unwrap_or_default()
            }

            pub fn set_corrupt_next_blob_readback(&self, flag: bool) {
                self.state.lock().unwrap().corrupt_next_blob_readback = flag;
            }

            pub fn set_fail_next_blob_write(&self, flag: bool) {
                self.state.lock().unwrap().fail_next_blob_write = flag;
            }
        }

        pub struct EspNvs<T> {
            state: Arc<Mutex<MemNvsState>>,
            namespace: String,
            read_write: bool,
            _marker: PhantomData<T>,
        }

        impl<T> EspNvs<T> {
            pub fn new(
                partition: EspDefaultNvsPartition,
                namespace: &str,
                read_write: bool,
            ) -> Result<Self, EspError> {
                if !read_write {
                    let g = partition.state.lock().unwrap();
                    if !g.namespaces.contains_key(namespace) {
                        return Err(EspError(sys::ESP_ERR_NVS_NOT_FOUND));
                    }
                }
                Ok(Self {
                    state: partition.state,
                    namespace: namespace.to_string(),
                    read_write,
                    _marker: PhantomData,
                })
            }

            pub fn get_blob<'a>(
                &self,
                name: &str,
                buf: &'a mut [u8],
            ) -> Result<Option<&'a [u8]>, EspError> {
                let mut g = self.state.lock().unwrap();
                let corrupt = g.corrupt_next_blob_readback;
                let Some(ns) = g.namespaces.get(&self.namespace) else {
                    return Ok(None);
                };
                match ns.get(name) {
                    None => Ok(None),
                    Some(NvsValue::Blob(bytes)) => {
                        if corrupt {
                            let truncated = bytes.len().saturating_sub(5);
                            if truncated > buf.len() {
                                return Err(EspError(sys::ESP_ERR_NVS_TYPE_MISMATCH));
                            }
                            buf[..truncated].copy_from_slice(&bytes[..truncated]);
                            g.corrupt_next_blob_readback = false;
                            return Ok(Some(&buf[..truncated]));
                        }
                        if bytes.len() > buf.len() {
                            return Err(EspError(sys::ESP_ERR_NVS_TYPE_MISMATCH));
                        }
                        buf[..bytes.len()].copy_from_slice(bytes);
                        Ok(Some(&buf[..bytes.len()]))
                    }
                    Some(_) => Err(EspError(sys::ESP_ERR_NVS_TYPE_MISMATCH)),
                }
            }

            pub fn set_blob(&self, name: &str, val: &[u8]) -> Result<(), EspError> {
                if !self.read_write {
                    return Err(EspError(sys::ESP_ERR_NVS_WRITE_FAIL));
                }
                let mut g = self.state.lock().unwrap();
                if g.fail_next_blob_write {
                    g.fail_next_blob_write = false;
                    return Err(EspError(sys::ESP_ERR_NVS_WRITE_FAIL));
                }
                g.namespaces
                    .entry(self.namespace.clone())
                    .or_default()
                    .insert(name.to_string(), NvsValue::Blob(val.to_vec()));
                Ok(())
            }

            pub fn get_str<'a>(
                &self,
                name: &str,
                buf: &'a mut [u8],
            ) -> Result<Option<&'a str>, EspError> {
                let g = self.state.lock().unwrap();
                let Some(ns) = g.namespaces.get(&self.namespace) else {
                    return Ok(None);
                };
                match ns.get(name) {
                    None => Ok(None),
                    Some(NvsValue::Str(s)) => {
                        let bytes = s.as_bytes();
                        if bytes.len() > buf.len() {
                            return Err(EspError(sys::ESP_ERR_NVS_TYPE_MISMATCH));
                        }
                        buf[..bytes.len()].copy_from_slice(bytes);
                        std::str::from_utf8(&buf[..bytes.len()])
                            .map(Some)
                            .map_err(|_| EspError(sys::ESP_ERR_NVS_TYPE_MISMATCH))
                    }
                    Some(_) => Err(EspError(sys::ESP_ERR_NVS_TYPE_MISMATCH)),
                }
            }

            pub fn set_str(&self, name: &str, val: &str) -> Result<(), EspError> {
                if !self.read_write {
                    return Err(EspError(sys::ESP_ERR_NVS_WRITE_FAIL));
                }
                let mut g = self.state.lock().unwrap();
                g.namespaces
                    .entry(self.namespace.clone())
                    .or_default()
                    .insert(name.to_string(), NvsValue::Str(val.to_string()));
                Ok(())
            }

            pub fn get_u8(&self, name: &str) -> Result<Option<u8>, EspError> {
                let g = self.state.lock().unwrap();
                let Some(ns) = g.namespaces.get(&self.namespace) else {
                    return Ok(None);
                };
                match ns.get(name) {
                    None => Ok(None),
                    Some(NvsValue::U8(v)) => Ok(Some(*v)),
                    Some(_) => Err(EspError(sys::ESP_ERR_NVS_TYPE_MISMATCH)),
                }
            }

            pub fn set_u8(&self, name: &str, val: u8) -> Result<(), EspError> {
                if !self.read_write {
                    return Err(EspError(sys::ESP_ERR_NVS_WRITE_FAIL));
                }
                let mut g = self.state.lock().unwrap();
                g.namespaces
                    .entry(self.namespace.clone())
                    .or_default()
                    .insert(name.to_string(), NvsValue::U8(val));
                Ok(())
            }

            pub fn get_u16(&self, name: &str) -> Result<Option<u16>, EspError> {
                let g = self.state.lock().unwrap();
                let Some(ns) = g.namespaces.get(&self.namespace) else {
                    return Ok(None);
                };
                match ns.get(name) {
                    None => Ok(None),
                    Some(NvsValue::U16(v)) => Ok(Some(*v)),
                    Some(_) => Err(EspError(sys::ESP_ERR_NVS_TYPE_MISMATCH)),
                }
            }

            pub fn set_u16(&self, name: &str, val: u16) -> Result<(), EspError> {
                if !self.read_write {
                    return Err(EspError(sys::ESP_ERR_NVS_WRITE_FAIL));
                }
                let mut g = self.state.lock().unwrap();
                g.namespaces
                    .entry(self.namespace.clone())
                    .or_default()
                    .insert(name.to_string(), NvsValue::U16(val));
                Ok(())
            }

            pub fn get_i32(&self, name: &str) -> Result<Option<i32>, EspError> {
                let g = self.state.lock().unwrap();
                let Some(ns) = g.namespaces.get(&self.namespace) else {
                    return Ok(None);
                };
                match ns.get(name) {
                    None => Ok(None),
                    Some(NvsValue::I32(v)) => Ok(Some(*v)),
                    Some(_) => Err(EspError(sys::ESP_ERR_NVS_TYPE_MISMATCH)),
                }
            }

            pub fn remove(&self, name: &str) -> Result<bool, EspError> {
                if !self.read_write {
                    return Err(EspError(sys::ESP_ERR_NVS_WRITE_FAIL));
                }
                let mut g = self.state.lock().unwrap();
                Ok(g.namespaces
                    .get_mut(&self.namespace)
                    .and_then(|ns| ns.remove(name))
                    .is_some())
            }

            pub fn str_len(&self, name: &str) -> Result<Option<usize>, EspError> {
                let g = self.state.lock().unwrap();
                let Some(ns) = g.namespaces.get(&self.namespace) else {
                    return Ok(None);
                };
                match ns.get(name) {
                    None => Ok(None),
                    Some(NvsValue::Str(s)) => Ok(Some(s.len() + 1)),
                    Some(_) => Err(EspError(sys::ESP_ERR_NVS_TYPE_MISMATCH)),
                }
            }
        }
    }
}

#[allow(dead_code, unused_imports, unused_variables, unused_mut)]
mod nvs_config {
    use crate::esp_idf_svc;
    include!("../../dcentaxe/src/nvs_config.rs");
}

use esp_idf_svc::nvs::{EspDefaultNvsPartition, NvsValue};
use serde_json::Value;

const FIXTURE_JSON: &str = include_str!("fixtures/axeos-v2.15.1-pools.json");

fn load_fixture() -> Value {
    serde_json::from_str(FIXTURE_JSON).expect("valid AxeOS v2.15.1 pool fixture JSON")
}

fn seed_base_stock_device(part: &EspDefaultNvsPartition, case: &Value) {
    part.set_val(
        "main",
        "wifissid",
        NvsValue::Str(case["wifi_ssid"].as_str().unwrap().into()),
    );
    part.set_val(
        "main",
        "wifipass",
        NvsValue::Str(case["wifi_pass"].as_str().unwrap().into()),
    );
    part.set_val(
        "main",
        "boardversion",
        NvsValue::Str(case["board_version"].as_str().unwrap().into()),
    );
    part.set_val(
        "main",
        "devicemodel",
        NvsValue::Str(case["device_model"].as_str().unwrap().into()),
    );
    part.set_val(
        "main",
        "asicmodel",
        NvsValue::Str(case["asic_model"].as_str().unwrap().into()),
    );
}

fn seed_legacy_primary(part: &EspDefaultNvsPartition, legacy: &Value) {
    part.set_val(
        "main",
        "stratumurl",
        NvsValue::Str(legacy["url"].as_str().unwrap().into()),
    );
    part.set_val(
        "main",
        "stratumport",
        NvsValue::U16(legacy["port"].as_u64().unwrap() as u16),
    );
    part.set_val(
        "main",
        "stratumuser",
        NvsValue::Str(legacy["user"].as_str().unwrap().into()),
    );
    part.set_val(
        "main",
        "stratumpass",
        NvsValue::Str(legacy["pass"].as_str().unwrap().into()),
    );
    part.set_val(
        "main",
        "stratumdiff",
        NvsValue::U16(legacy["diff"].as_u64().unwrap() as u16),
    );
    part.set_val(
        "main",
        "stratumtls",
        NvsValue::U8(u8::from(legacy["tls"].as_bool().unwrap())),
    );
}

#[test]
fn axeos_migration_maps_pool_1() {
    let fixture = load_fixture();
    let case = &fixture["cases"]["modern_primary_and_failover_with_conflicting_legacy"];

    // 1. Modern pool_1 (primary) + pool_2 (failover) beat conflicting legacy globals.
    let part = EspDefaultNvsPartition::new();
    seed_base_stock_device(&part, case);
    seed_legacy_primary(&part, &case["legacy_primary"]);
    part.set_val(
        "main",
        "primary_pool",
        NvsValue::U16(case["primary_pool"].as_u64().unwrap() as u16),
    );
    part.set_val(
        "main",
        "secondary_pool",
        NvsValue::U16(case["secondary_pool"].as_u64().unwrap() as u16),
    );
    part.set_val("main", "pool_1", NvsValue::Str(case["pool_1"].to_string()));
    part.set_val("main", "pool_2", NvsValue::Str(case["pool_2"].to_string()));
    let stock_before = part.snapshot_namespace("main");

    let (loaded, _nvs) = nvs_config::load_config(part.clone());
    let cfg = loaded.expect("migrated config must be returned");
    assert!(
        cfg.is_ready_for_configured_boot(),
        "valid modern AxeOS migration must be ready for configured boot: {:?}",
        cfg.migration_setup_reason
    );
    assert_eq!(cfg.stratum.url, "primary.owner.invalid");
    assert_eq!(cfg.stratum.port, 3333);
    assert_eq!(
        cfg.stratum.worker_name,
        "bc1qowner0primary0fixture00000000000000001.rig1"
    );
    assert_eq!(cfg.stratum.password, "owner-p1");
    assert_eq!(cfg.stratum.suggest_difficulty, 1000);

    let fb = cfg
        .fallback_pool
        .as_ref()
        .expect("secondary pool must map to fallback_pool");
    assert_eq!(fb.url, "failover.owner.invalid");
    assert_eq!(fb.port, 4444);
    assert_eq!(
        fb.worker_name,
        "bc1qowner0backup0fixture000000000000000002.rig2"
    );
    assert_eq!(fb.password, "owner-p2");
    assert_eq!(fb.suggest_difficulty, 512);
    assert!(
        cfg.split_pool.is_none(),
        "secondary pool must map to fallback_pool, never split_pool"
    );

    // Reload from persisted DCENT blob — all fields must round-trip and stock
    // "main" namespace must be untouched.
    assert_eq!(part.snapshot_namespace("main"), stock_before);
    let (reloaded, _nvs2) = nvs_config::load_config(part.clone());
    let cfg2 = reloaded.expect("reloaded persisted config");
    assert!(cfg2.is_ready_for_configured_boot());
    assert_eq!(cfg2.stratum.url, "primary.owner.invalid");
    assert_eq!(cfg2.fallback_pool.as_ref().unwrap().url, "failover.owner.invalid");

    // 2. Swapped selector indices: primary_pool=2, secondary_pool=1.
    let swapped = EspDefaultNvsPartition::new();
    seed_base_stock_device(&swapped, case);
    seed_legacy_primary(&swapped, &case["legacy_primary"]);
    swapped.set_val("main", "primary_pool", NvsValue::U8(2));
    swapped.set_val("main", "secondary_pool", NvsValue::U8(1));
    swapped.set_val("main", "pool_1", NvsValue::Str(case["pool_1"].to_string()));
    swapped.set_val("main", "pool_2", NvsValue::Str(case["pool_2"].to_string()));
    let (loaded_swap, _) = nvs_config::load_config(swapped);
    let cfg_swap = loaded_swap.unwrap();
    assert!(cfg_swap.is_ready_for_configured_boot());
    assert_eq!(cfg_swap.stratum.url, "failover.owner.invalid");
    assert_eq!(
        cfg_swap.fallback_pool.as_ref().unwrap().url,
        "primary.owner.invalid"
    );

    // 3. Disabled secondary (secondary_pool = 0).
    let disabled_sec = EspDefaultNvsPartition::new();
    seed_base_stock_device(&disabled_sec, case);
    disabled_sec.set_val("main", "primary_pool", NvsValue::U16(1));
    disabled_sec.set_val("main", "secondary_pool", NvsValue::U16(0));
    disabled_sec.set_val("main", "pool_1", NvsValue::Str(case["pool_1"].to_string()));
    disabled_sec.set_val("main", "pool_2", NvsValue::Str(case["pool_2"].to_string()));
    let (loaded_dis, _) = nvs_config::load_config(disabled_sec);
    let cfg_dis = loaded_dis.unwrap();
    assert!(cfg_dis.is_ready_for_configured_boot());
    assert_eq!(cfg_dis.stratum.url, "primary.owner.invalid");
    assert!(cfg_dis.fallback_pool.is_none());

    // 4. Genuine legacy-only unit (no modern slots or selectors).
    let legacy_case = &fixture["cases"]["legacy_only_owner"];
    let legacy_part = EspDefaultNvsPartition::new();
    seed_base_stock_device(&legacy_part, legacy_case);
    seed_legacy_primary(&legacy_part, &legacy_case["legacy_primary"]);
    let leg_fb = &legacy_case["legacy_fallback"];
    legacy_part.set_val(
        "main",
        "fallbackstratumurl",
        NvsValue::Str(leg_fb["url"].as_str().unwrap().into()),
    );
    legacy_part.set_val(
        "main",
        "fallbackstratumport",
        NvsValue::U16(leg_fb["port"].as_u64().unwrap() as u16),
    );
    legacy_part.set_val(
        "main",
        "fallbackstratumuser",
        NvsValue::Str(leg_fb["user"].as_str().unwrap().into()),
    );
    legacy_part.set_val(
        "main",
        "fallbackstratumpass",
        NvsValue::Str(leg_fb["pass"].as_str().unwrap().into()),
    );
    let (loaded_leg, _) = nvs_config::load_config(legacy_part);
    let cfg_leg = loaded_leg.unwrap();
    assert!(cfg_leg.is_ready_for_configured_boot());
    assert_eq!(cfg_leg.stratum.url, "legacy-primary.owner.invalid");
    assert_eq!(
        cfg_leg.fallback_pool.as_ref().unwrap().url,
        "legacy-backup.owner.invalid"
    );

    // 5. Pre-existing valid DCENT config blob wins over stock "main".
    let existing = part.clone();
    existing.set_val(
        "main",
        "pool_1",
        NvsValue::Str(r#"{"url":"ignored.invalid","port":9999,"user":"bc1qother.w"}"#.into()),
    );
    let (loaded_existing, _) = nvs_config::load_config(existing);
    let cfg_existing = loaded_existing.unwrap();
    assert_eq!(cfg_existing.stratum.url, "primary.owner.invalid");
}

#[test]
fn axeos_migration_requires_owner_pool_before_mining() {
    let fixture = load_fixture();
    let case = &fixture["cases"]["modern_primary_and_failover_with_conflicting_legacy"];
    let factory_worker = fixture["factory_identity"]["sample_factory_worker_with_suffix"]
        .as_str()
        .unwrap();

    // 1. Populated SSID + stale legacy factory destination must NOT reach configured mining.
    {
        let part = EspDefaultNvsPartition::new();
        seed_base_stock_device(&part, case);
        seed_legacy_primary(&part, &case["legacy_primary"]);
        let stock_before = part.snapshot_namespace("main");

        let (loaded, _) = nvs_config::load_config(part.clone());
        let cfg = loaded.expect("setup context retained");
        assert!(cfg.is_configured(), "SSID is present");
        assert!(
            !cfg.is_ready_for_configured_boot(),
            "factory legacy worker must require owner setup before mining"
        );
        assert!(cfg.stratum.worker_name.is_empty());
        assert!(part.snapshot_namespace("dcentaxe").is_empty());
        assert_eq!(part.snapshot_namespace("main"), stock_before);
    }

    // 2. Modern primary with reserved factory worker (case-insensitive + suffix).
    {
        let part = EspDefaultNvsPartition::new();
        seed_base_stock_device(&part, case);
        part.set_val("main", "primary_pool", NvsValue::U16(1));
        part.set_val(
            "main",
            "pool_1",
            NvsValue::Str(format!(
                r#"{{"url":"pool.owner.invalid","port":3333,"user":"{}","pass":"x","tls":false}}"#,
                factory_worker.to_ascii_uppercase()
            )),
        );
        let (loaded, _) = nvs_config::load_config(part.clone());
        let cfg = loaded.unwrap();
        assert!(!cfg.is_ready_for_configured_boot());
        assert!(cfg.stratum.worker_name.is_empty());
        assert!(part.snapshot_namespace("dcentaxe").is_empty());
    }

    // 3. Valid primary + unsafe secondary (factory worker or TLS): primary imports,
    //    unsafe secondary is dropped so it can never become a later payout.
    for bad_secondary in [
        format!(
            r#"{{"url":"backup.invalid","port":3333,"user":"{}","pass":"x","tls":false}}"#,
            factory_worker
        ),
        r#"{"url":"stratum+ssl://backup.invalid","port":443,"user":"bc1qowner0ok0000000000000000000000000000005.rig","pass":"x","tls":false}"#.to_string(),
        r#"{"url":"backup.invalid","port":443,"user":"bc1qowner0ok0000000000000000000000000000005.rig","pass":"x","tls":true}"#.to_string(),
    ] {
        let part = EspDefaultNvsPartition::new();
        seed_base_stock_device(&part, case);
        part.set_val("main", "primary_pool", NvsValue::U16(1));
        part.set_val("main", "secondary_pool", NvsValue::U16(2));
        part.set_val("main", "pool_1", NvsValue::Str(case["pool_1"].to_string()));
        part.set_val("main", "pool_2", NvsValue::Str(bad_secondary));

        let (loaded, _) = nvs_config::load_config(part);
        let cfg = loaded.unwrap();
        assert!(cfg.is_ready_for_configured_boot());
        assert_eq!(cfg.stratum.url, "primary.owner.invalid");
        assert!(
            cfg.fallback_pool.is_none(),
            "unsafe secondary pool must never become an active failover destination"
        );
    }

    // 4. Malformed modern primary alongside valid legacy keys: NO silent fallback to legacy.
    {
        let part = EspDefaultNvsPartition::new();
        seed_base_stock_device(&part, case);
        let legacy_case = &fixture["cases"]["legacy_only_owner"];
        seed_legacy_primary(&part, &legacy_case["legacy_primary"]);
        part.set_val("main", "primary_pool", NvsValue::U16(1));
        part.set_val("main", "pool_1", NvsValue::Str("{not-valid-json".into()));

        let (loaded, _) = nvs_config::load_config(part);
        let cfg = loaded.unwrap();
        assert!(
            !cfg.is_ready_for_configured_boot(),
            "malformed modern primary must not silently fall back to stale legacy keys"
        );
        assert!(cfg.stratum.url.is_empty());
    }

    // 5. Invalid primary indices (0, out-of-range, wrong NVS type).
    for bad_idx in [NvsValue::U16(0), NvsValue::U16(99), NvsValue::Str("one".into())] {
        let part = EspDefaultNvsPartition::new();
        seed_base_stock_device(&part, case);
        part.set_val("main", "primary_pool", bad_idx);
        part.set_val("main", "pool_1", NvsValue::Str(case["pool_1"].to_string()));

        let (loaded, _) = nvs_config::load_config(part);
        let cfg = loaded.unwrap();
        assert!(!cfg.is_ready_for_configured_boot());
    }

    // 6. TLS flag and TLS URL on primary both route to owner setup with redacted reason.
    for tls_slot in [
        r#"{"url":"tls-flag.owner.invalid","port":3333,"user":"bc1qowner0tls000000000000000000000000000006.rig","pass":"x","tls":true}"#,
        r#"{"url":"stratum+tls://tls-url.owner.invalid","port":3333,"user":"bc1qowner0tls000000000000000000000000000006.rig","pass":"x","tls":false}"#,
    ] {
        let part = EspDefaultNvsPartition::new();
        seed_base_stock_device(&part, case);
        part.set_val("main", "primary_pool", NvsValue::U16(1));
        part.set_val("main", "pool_1", NvsValue::Str(tls_slot.into()));

        let (loaded, _) = nvs_config::load_config(part);
        let cfg = loaded.unwrap();
        assert!(!cfg.is_ready_for_configured_boot());
        let reason = cfg.migration_setup_reason.as_deref().unwrap();
        assert!(reason.contains("TLS"));
        assert!(!reason.contains("owner.invalid"));
        assert!(!reason.contains("bc1qowner"));
    }

    // 7. Injected verification failure on save_config refuses RAM-only boot,
    //    preserves stock NVS, and retries cleanly on the next boot.
    {
        let part = EspDefaultNvsPartition::new();
        seed_base_stock_device(&part, case);
        part.set_val("main", "primary_pool", NvsValue::U16(1));
        part.set_val("main", "secondary_pool", NvsValue::U16(2));
        part.set_val("main", "pool_1", NvsValue::Str(case["pool_1"].to_string()));
        part.set_val("main", "pool_2", NvsValue::Str(case["pool_2"].to_string()));
        let stock_before = part.snapshot_namespace("main");

        // Inject write failure first: refuses RAM-only boot and retries directly.
        part.set_fail_next_blob_write(true);
        let (write_fail_attempt, _) = nvs_config::load_config(part.clone());
        assert!(
            !write_fail_attempt.unwrap().is_ready_for_configured_boot(),
            "failed save write must never admit RAM-only configured boot"
        );
        assert_eq!(part.snapshot_namespace("main"), stock_before);

        // Inject torn read-back verification failure on the next attempt.
        part.set_corrupt_next_blob_readback(true);
        let (first_attempt, _) = nvs_config::load_config(part.clone());
        let cfg_first = first_attempt.unwrap();
        assert!(
            !cfg_first.is_ready_for_configured_boot(),
            "failed save verification must never admit RAM-only configured boot"
        );
        assert_eq!(part.snapshot_namespace("main"), stock_before);

        // Clear the unverified torn blob and verify deterministic retry succeeds.
        part.state.lock().unwrap().namespaces.remove("dcentaxe");
        let (retry, _) = nvs_config::load_config(part.clone());
        let cfg_retry = retry.unwrap();
        assert!(
            cfg_retry.is_ready_for_configured_boot(),
            "retry after transient verification failure must succeed deterministically"
        );
        assert_eq!(cfg_retry.stratum.url, "primary.owner.invalid");
        assert_eq!(
            cfg_retry.fallback_pool.as_ref().unwrap().url,
            "failover.owner.invalid"
        );
        assert_eq!(part.snapshot_namespace("main"), stock_before);
    }
}
