// DCENT_axe — Pure AxeOS v2.15.1 stock pool migration policy.
// Copyright (C) 2026 D-Central Technologies
// License: GPL-3.0
//
// Included from `config.rs` (`pub mod axeos_pools { include!("axeos_pools.rs"); }`)
// so both firmware (`dcentaxe`) and host test harness (`dcentaxe-core`) compile
// one single source of truth without ESP-IDF FFI dependencies.

use dcentaxe_stratum::{double_sha256, parse_pool_endpoint, EndpointParseError, StratumConfig};
use serde_json::Value;

/// Maximum 1-based modern stock pool slot index (`pool_1` .. `pool_8`).
pub const MAX_STOCK_POOL_SLOTS: u16 = 8;

/// Double-SHA256 fingerprint of the lowercase public upstream ESP-Miner factory
/// payout address shipped in `config-601.cvs` / stock `config.cvs`
/// (base address before optional `.worker` suffix).
pub const UPSTREAM_FACTORY_PAYOUT_DOUBLE_SHA256: [u8; 32] = [
    0x7d, 0xff, 0x43, 0x65, 0x0e, 0x85, 0xd1, 0xf2, 0xd0, 0x90, 0xbf, 0xaf, 0xee, 0x53, 0xbb,
    0x9e, 0x27, 0x50, 0x9d, 0xb9, 0x49, 0x64, 0xa9, 0xbe, 0x96, 0xed, 0x1a, 0x33, 0x6a, 0x54,
    0x11, 0xfb,
];

/// Typed read status distinguishing absent NVS keys from malformed values and
/// storage read errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NvsField<T> {
    Absent,
    Present(T),
    Malformed,
    Unreadable,
}

/// Decoded stock AxeOS pool record (from modern `pool_N` or legacy global keys).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AxeosPoolSlot {
    pub url: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub suggest_difficulty: u32,
    pub tls: bool,
}

/// Logical snapshot of stock AxeOS pool NVS records read from namespace `"main"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxeosStockPools {
    /// 1-based primary pool selector (`primary_pool`, `1..=MAX_STOCK_POOL_SLOTS`).
    pub primary_pool_index: NvsField<u16>,
    /// 1-based secondary/failover selector (`secondary_pool`, `0` = disabled).
    pub secondary_pool_index: NvsField<u16>,
    /// Typed modern slot records `(slot_index_1_based, record)` for `pool_1..=pool_8`.
    pub slots: Vec<(u16, NvsField<AxeosPoolSlot>)>,
    /// Legacy global primary keys (`stratumurl`, `stratumport`, `stratumuser`, ...).
    pub legacy_primary: NvsField<AxeosPoolSlot>,
    /// Legacy global fallback keys (`fallbackstratumurl`, `fallbackstratumport`, ...).
    pub legacy_fallback: NvsField<AxeosPoolSlot>,
}

impl Default for AxeosStockPools {
    fn default() -> Self {
        Self {
            primary_pool_index: NvsField::Absent,
            secondary_pool_index: NvsField::Absent,
            slots: Vec::new(),
            legacy_primary: NvsField::Absent,
            legacy_fallback: NvsField::Absent,
        }
    }
}

/// Pure migration decision for stock AxeOS pool settings.
///
/// All reason/warning strings are redacted and never expose raw pool URLs,
/// worker addresses, or passwords.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxeosPoolMigrationOutcome {
    /// Validated primary pool config, or `None` when owner setup is required.
    pub primary: Option<StratumConfig>,
    /// Validated optional failover pool (mapped to `fallback_pool`, never `split_pool`).
    pub fallback: Option<StratumConfig>,
    /// Redacted reason why owner setup is required before mining.
    pub setup_required_reason: Option<String>,
    /// Redacted warning when a secondary/fallback pool was dropped as unsafe or invalid.
    pub fallback_warning: Option<String>,
}

/// Normalize a stock AxeOS worker string (trim whitespace and leading CSV comma).
pub fn normalize_stock_worker(raw: &str) -> String {
    raw.trim().trim_start_matches(',').trim().to_string()
}

/// True when `worker` is empty, a known placeholder (`dcentaxe` / `bitaxe`),
/// or matches the verified upstream ESP-Miner factory payout identity
/// (including optional `.worker` suffix handling, case-insensitively).
pub fn is_reserved_factory_worker(worker: &str) -> bool {
    let normalized = normalize_stock_worker(worker);
    if normalized.is_empty() {
        return true;
    }
    let lower = normalized.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "dcentaxe" | "bitaxe" | "worker" | "your_btc_address" | "your_wallet_address"
    ) {
        return true;
    }
    let base = lower.split('.').next().unwrap_or(&lower).trim();
    if base.is_empty() || matches!(base, "dcentaxe" | "bitaxe") {
        return true;
    }
    double_sha256(base.as_bytes()) == UPSTREAM_FACTORY_PAYOUT_DOUBLE_SHA256
}

fn json_bool_or_int(val: &Value) -> Option<bool> {
    if let Some(b) = val.as_bool() {
        Some(b)
    } else if let Some(n) = val.as_u64() {
        Some(n != 0)
    } else {
        None
    }
}

fn json_u16_field(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Result<Option<u16>, ()> {
    for key in keys {
        if let Some(v) = obj.get(*key) {
            let n = v.as_u64().ok_or(())?;
            let port = u16::try_from(n).map_err(|_| ())?;
            return Ok(Some(port));
        }
    }
    Ok(None)
}

fn json_u32_field(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Result<Option<u32>, ()> {
    for key in keys {
        if let Some(v) = obj.get(*key) {
            let n = v.as_u64().ok_or(())?;
            let val = u32::try_from(n).map_err(|_| ())?;
            return Ok(Some(val));
        }
    }
    Ok(None)
}

fn json_str_field(
    obj: &serde_json::Map<String, Value>,
    keys: &[&str],
) -> Result<Option<String>, ()> {
    for key in keys {
        if let Some(v) = obj.get(*key) {
            let s = v.as_str().ok_or(())?;
            return Ok(Some(s.to_string()));
        }
    }
    Ok(None)
}

/// Parse a modern stock `pool_N` JSON string into a typed `AxeosPoolSlot`.
///
/// Rejects invalid JSON, non-objects, and wrongly-typed fields as `Malformed`
/// so a partial or corrupt modern record never falls back to stale legacy keys.
pub fn parse_stock_pool_slot_json(raw: &str) -> NvsField<AxeosPoolSlot> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return NvsField::Malformed;
    }
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
        return NvsField::Malformed;
    };

    let Ok(url) = json_str_field(&obj, &["url", "stratumURL", "stratumurl"]) else {
        return NvsField::Malformed;
    };
    let Ok(port) = json_u16_field(&obj, &["port", "stratumPort", "stratumport"]) else {
        return NvsField::Malformed;
    };
    let Ok(user) = json_str_field(&obj, &["user", "stratumUser", "stratumuser"]) else {
        return NvsField::Malformed;
    };
    let Ok(password) = json_str_field(
        &obj,
        &["pass", "password", "stratumPassword", "stratumpass"],
    ) else {
        return NvsField::Malformed;
    };
    let Ok(suggest_difficulty) = json_u32_field(
        &obj,
        &[
            "diff",
            "suggestedDifficulty",
            "stratumSuggestedDifficulty",
            "stratumdiff",
        ],
    ) else {
        return NvsField::Malformed;
    };

    let tls = if let Some(raw_tls) = obj
        .get("tls")
        .or_else(|| obj.get("stratumTLS"))
        .or_else(|| obj.get("stratumtls"))
    {
        match json_bool_or_int(raw_tls) {
            Some(flag) => flag,
            None => return NvsField::Malformed,
        }
    } else {
        false
    };

    NvsField::Present(AxeosPoolSlot {
        url: url.unwrap_or_default(),
        port: port.unwrap_or(0),
        user: user.unwrap_or_default(),
        password: password.unwrap_or_default(),
        suggest_difficulty: suggest_difficulty.unwrap_or(0),
        tls,
    })
}

fn validate_stock_slot(
    slot: &AxeosPoolSlot,
    version_rolling: bool,
) -> Result<StratumConfig, &'static str> {
    if slot.tls {
        return Err(
            "AxeOS pool has TLS enabled, which is unsupported; configure a plain TCP pool in setup",
        );
    }
    if let Err(err) = parse_pool_endpoint(&slot.url, slot.port) {
        return Err(match err {
            EndpointParseError::UnsupportedTlsTransport => {
                "AxeOS pool uses an unsupported TLS/SSL URL; configure a plain TCP pool in setup"
            }
            EndpointParseError::UnsupportedScheme => {
                "AxeOS pool uses an unsupported URL scheme; configure a plain TCP pool in setup"
            }
            EndpointParseError::EmptyUrl => "AxeOS pool URL is empty; configure a pool in setup",
            EndpointParseError::ZeroPort => "AxeOS pool port is zero; configure a pool in setup",
            EndpointParseError::MissingHost => {
                "AxeOS pool URL has no host; configure a pool in setup"
            }
        });
    }
    let worker = normalize_stock_worker(&slot.user);
    if is_reserved_factory_worker(&worker) {
        return Err(
            "AxeOS pool uses a reserved factory or placeholder worker; enter your own payout address in setup",
        );
    }
    Ok(StratumConfig {
        url: slot.url.trim().to_string(),
        port: slot.port,
        worker_name: worker,
        password: if slot.password.is_empty() {
            "x".to_string()
        } else {
            slot.password.clone()
        },
        suggest_difficulty: slot.suggest_difficulty,
        version_rolling,
    })
}

fn find_slot<'a>(
    slots: &'a [(u16, NvsField<AxeosPoolSlot>)],
    idx: u16,
) -> &'a NvsField<AxeosPoolSlot> {
    slots
        .iter()
        .find(|(slot_idx, _)| *slot_idx == idx)
        .map(|(_, field)| field)
        .unwrap_or(&NvsField::Absent)
}

/// Resolve stock AxeOS pool records into DCENT_axe primary + optional failover
/// pool configs, or a redacted owner-setup requirement.
pub fn resolve_axeos_stock_pools(
    stock: &AxeosStockPools,
    version_rolling: bool,
) -> AxeosPoolMigrationOutcome {
    let has_modern = !matches!(stock.primary_pool_index, NvsField::Absent)
        || !matches!(stock.secondary_pool_index, NvsField::Absent)
        || stock
            .slots
            .iter()
            .any(|(_, field)| !matches!(field, NvsField::Absent));

    if has_modern {
        // Modern v2.15.1 pool layout present: NEVER fall back to stale legacy keys.
        let primary_idx = match stock.primary_pool_index {
            NvsField::Present(idx) if (1..=MAX_STOCK_POOL_SLOTS).contains(&idx) => idx,
            NvsField::Absent => {
                if !matches!(find_slot(&stock.slots, 1), NvsField::Absent) {
                    1
                } else {
                    return AxeosPoolMigrationOutcome {
                        primary: None,
                        fallback: None,
                        setup_required_reason: Some(
                            "AxeOS primary pool selector is missing; configure your pool in setup"
                                .to_string(),
                        ),
                        fallback_warning: None,
                    };
                }
            }
            NvsField::Present(_) => {
                return AxeosPoolMigrationOutcome {
                    primary: None,
                    fallback: None,
                    setup_required_reason: Some(
                        "AxeOS primary pool index is out of range; configure your pool in setup"
                            .to_string(),
                    ),
                    fallback_warning: None,
                };
            }
            NvsField::Malformed | NvsField::Unreadable => {
                return AxeosPoolMigrationOutcome {
                    primary: None,
                    fallback: None,
                    setup_required_reason: Some(
                        "AxeOS primary pool selector is malformed or unreadable; configure your pool in setup"
                            .to_string(),
                    ),
                    fallback_warning: None,
                };
            }
        };

        let primary = match find_slot(&stock.slots, primary_idx) {
            NvsField::Present(slot) => match validate_stock_slot(slot, version_rolling) {
                Ok(cfg) => cfg,
                Err(reason) => {
                    return AxeosPoolMigrationOutcome {
                        primary: None,
                        fallback: None,
                        setup_required_reason: Some(reason.to_string()),
                        fallback_warning: None,
                    };
                }
            },
            NvsField::Absent => {
                return AxeosPoolMigrationOutcome {
                    primary: None,
                    fallback: None,
                    setup_required_reason: Some(
                        "Selected AxeOS primary pool slot is absent; configure your pool in setup"
                            .to_string(),
                    ),
                    fallback_warning: None,
                };
            }
            NvsField::Malformed | NvsField::Unreadable => {
                return AxeosPoolMigrationOutcome {
                    primary: None,
                    fallback: None,
                    setup_required_reason: Some(
                        "Selected AxeOS primary pool slot is malformed or unreadable; configure your pool in setup"
                            .to_string(),
                    ),
                    fallback_warning: None,
                };
            }
        };

        // Secondary pool maps to `fallback_pool` (NEVER `split_pool`).
        let (fallback, fallback_warning) = match stock.secondary_pool_index {
            NvsField::Absent | NvsField::Present(0) => (None, None),
            NvsField::Malformed | NvsField::Unreadable => (
                None,
                Some(
                    "AxeOS secondary pool selector is malformed or unreadable; failover disabled"
                        .to_string(),
                ),
            ),
            NvsField::Present(sec_idx) if sec_idx > MAX_STOCK_POOL_SLOTS => (
                None,
                Some("AxeOS secondary pool index is out of range; failover disabled".to_string()),
            ),
            NvsField::Present(sec_idx) => match find_slot(&stock.slots, sec_idx) {
                NvsField::Present(slot) => match validate_stock_slot(slot, version_rolling) {
                    Ok(cfg) => (Some(cfg), None),
                    Err(reason) => (
                        None,
                        Some(format!("AxeOS failover pool dropped: {reason}")),
                    ),
                },
                NvsField::Absent => (
                    None,
                    Some("Selected AxeOS secondary pool slot is absent; failover disabled".to_string()),
                ),
                NvsField::Malformed | NvsField::Unreadable => (
                    None,
                    Some(
                        "Selected AxeOS secondary pool slot is malformed or unreadable; failover disabled"
                            .to_string(),
                    ),
                ),
            },
        };

        return AxeosPoolMigrationOutcome {
            primary: Some(primary),
            fallback,
            setup_required_reason: None,
            fallback_warning,
        };
    }

    // Genuine legacy-only stock unit (no modern pool slots or selectors).
    let primary = match &stock.legacy_primary {
        NvsField::Present(slot) => match validate_stock_slot(slot, version_rolling) {
            Ok(cfg) => cfg,
            Err(reason) => {
                return AxeosPoolMigrationOutcome {
                    primary: None,
                    fallback: None,
                    setup_required_reason: Some(reason.to_string()),
                    fallback_warning: None,
                };
            }
        },
        NvsField::Absent => {
            return AxeosPoolMigrationOutcome {
                primary: None,
                fallback: None,
                setup_required_reason: Some(
                    "No AxeOS pool configuration found; configure your pool in setup".to_string(),
                ),
                fallback_warning: None,
            };
        }
        NvsField::Malformed | NvsField::Unreadable => {
            return AxeosPoolMigrationOutcome {
                primary: None,
                fallback: None,
                setup_required_reason: Some(
                    "Legacy AxeOS pool configuration is malformed or unreadable; configure your pool in setup"
                        .to_string(),
                ),
                fallback_warning: None,
            };
        }
    };

    let (fallback, fallback_warning) = match &stock.legacy_fallback {
        NvsField::Absent => (None, None),
        NvsField::Malformed | NvsField::Unreadable => (
            None,
            Some("Legacy AxeOS fallback pool is malformed or unreadable; failover disabled".to_string()),
        ),
        NvsField::Present(slot)
            if slot.url.trim().is_empty() && slot.user.trim().is_empty() && !slot.tls =>
        {
            (None, None)
        }
        NvsField::Present(slot) => match validate_stock_slot(slot, version_rolling) {
            Ok(cfg) => (Some(cfg), None),
            Err(reason) => (
                None,
                Some(format!("Legacy AxeOS failover pool dropped: {reason}")),
            ),
        },
    };

    AxeosPoolMigrationOutcome {
        primary: Some(primary),
        fallback,
        setup_required_reason: None,
        fallback_warning,
    }
}
