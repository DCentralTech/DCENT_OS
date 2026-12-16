//! Configuration import, validation and persistence.

use super::*;

/// Body for `POST /api/config/import`: a full daemon config as a TOML document
/// (exactly the `config_toml` field produced by `GET /api/config/export`).
#[derive(Debug, Deserialize)]
pub(super) struct ConfigImportPayload {
    config_toml: String,
}

/// Top-level sections present in the imported table that are NOT in the import
/// allowlist (would crash-loop the deny-unknown-fields daemon at restart).
pub(super) fn disallowed_import_sections(table: &toml::Table) -> Vec<String> {
    table
        .keys()
        .filter(|k| !CONFIG_IMPORT_ALLOWED_SECTIONS.contains(&k.as_str()))
        .cloned()
        .collect()
}

pub(super) fn validate_psu_override(ovr: &toml::Table) -> std::result::Result<(), String> {
    for key in ["enabled", "no_smbus_peer"] {
        if ovr.get(key).is_some_and(|v| !v.is_bool()) {
            return Err(format!("power.psu_override.{key} must be a boolean"));
        }
    }
    if ovr.get("voltage_v").is_some_and(|v| v.as_float().is_none() && v.as_integer().is_none()) {
        return Err("power.psu_override.voltage_v must be numeric".into());
    }
    if ovr.get("model").is_some_and(|v| v.as_str().is_none_or(|s| s.trim().is_empty())) {
        return Err("power.psu_override.model must be a non-empty string".into());
    }
    if let Some(value) = ovr.get("psu_hardware_variant") {
        let variant = value.as_str().ok_or("psu_hardware_variant must be a string")?
            .trim().to_ascii_lowercase();
        if !ALLOWED_PSU_HARDWARE_VARIANTS.contains(&variant.as_str()) {
            return Err("Unknown PSU hardware variant".into());
        }
        if variant != "stock-apw12" && ovr.get("enabled").and_then(|v| v.as_bool()) != Some(true) {
            return Err("A fixed-rail PSU declaration requires enabled = true".into());
        }
        if variant == "bare-apw3" && ovr.get("no_smbus_peer").and_then(|v| v.as_bool()) != Some(true) {
            return Err("bare-apw3 requires no_smbus_peer = true".into());
        }
    }
    Ok(())
}

pub(super) fn validate_mining_write(table: &toml::Table) -> std::result::Result<(), String> {
    let Some(mining) = table.get("mining").and_then(|v| v.as_table()) else {
        return Ok(());
    };
    const MINING_VOLTAGE_MV_MIN: i64 = 5000;
    const MINING_VOLTAGE_MV_MAX: i64 = 20000;
    const MINING_FREQ_MHZ_MIN: i64 = 50;
    const MINING_FREQ_MHZ_MAX: i64 = 1200;
    if let Some(mv) = mining.get("voltage_mv").and_then(toml_value_as_i64) {
        if mv > 0 && !(MINING_VOLTAGE_MV_MIN..=MINING_VOLTAGE_MV_MAX).contains(&mv) {
            return Err(format!(
                "mining.voltage_mv {} out of range. Valid: {}-{} mV.",
                mv, MINING_VOLTAGE_MV_MIN, MINING_VOLTAGE_MV_MAX
            ));
        }
        const MINING_VOLTAGE_MV_AM2_CEILING: i64 = 14_500;
        if mv > MINING_VOLTAGE_MV_AM2_CEILING {
            return Err(format!(
                "mining.voltage_mv ({}) exceeds the {} mV am2 chip-rail ceiling. An \
                 imported config cannot safely know the target platform; the am2 \
                 beta-gate hardware refuses any chip-rail above {} mV (risk of dsPIC \
                 corruption / EEPROM damage - see .74 hb2 incident 2026-04-29). \
                 Reduce mining.voltage_mv to <= {}.",
                mv,
                MINING_VOLTAGE_MV_AM2_CEILING,
                MINING_VOLTAGE_MV_AM2_CEILING,
                MINING_VOLTAGE_MV_AM2_CEILING
            ));
        }
    }
    if let Some(freq) = mining.get("frequency_mhz").and_then(toml_value_as_i64) {
        if freq > 0 && !(MINING_FREQ_MHZ_MIN..=MINING_FREQ_MHZ_MAX).contains(&freq) {
            return Err(format!(
                "mining.frequency_mhz {} out of range. Valid: {}-{} MHz.",
                freq, MINING_FREQ_MHZ_MIN, MINING_FREQ_MHZ_MAX
            ));
        }
    }
    if let Some(0) = mining.get("serial_chip_count").and_then(toml_value_as_i64) {
        return Err(
            "mining.serial_chip_count must be >= 1 (0 chips is not a valid chain geometry; \
             it divide-by-zero panics chain address assignment at init)"
                .to_string(),
        );
    }
    Ok(())
}

/// W9-D3 — strict admission for the `[telemetry]` consent section.
///
/// ONE SHAPE LAW: this runs the CONSENT ENGINE's own parser
/// (`routes::telemetry_receipts::TelemetryConsent::parse`) on the JSON view
/// of the persisted `[telemetry.qualification]` table. The config surface
/// admits EXACTLY the shapes the engine accepts — nothing looser (an
/// admitted-but-engine-refused table would be a silent divergence), nothing
/// stricter (the dashboard consent pane's payload is this exact shape).
///
/// Law (all fail-closed, mirroring the engine's G1/G2 invariants):
/// - `telemetry` ABSENT → admissible (the default image: no consent
///   statement, defaults OFF).
/// - `telemetry` present → must be a TABLE carrying ONLY `qualification`
///   (unknown sub-sections refused), and `qualification` must be present
///   (a half statement `[telemetry]` with nothing under it is refused —
///   the engine would treat it as malformed and surface an error).
/// - `qualification` must parse under `TelemetryConsent::parse`: unknown
///   key / unknown-or-reserved class (`tuning_convergence` included) /
///   duplicate class / out-of-range `health_tier` / malformed `transmit`
///   / `enabled = true` with an empty classes list all refuse.
///
/// Called from [`validate_imported_config_table`], the shared chokepoint of
/// POST /api/config (merged table), POST /api/config/import (standalone
/// imported table), and the shared-config patch path.
fn validate_telemetry_table(table: &toml::Table) -> std::result::Result<(), String> {
    let Some(telemetry) = table.get("telemetry") else {
        return Ok(()); // absent section = no consent statement, defaults OFF
    };
    let Some(t) = telemetry.as_table() else {
        return Err(
            "telemetry section must be a table ([telemetry.qualification]) — scalar/array forms are refused".to_string(),
        );
    };
    for key in t.keys() {
        if key != "qualification" {
            return Err(format!(
                "unknown telemetry sub-section {key:?} — only [telemetry.qualification] is admitted"
            ));
        }
    }
    let Some(qualification) = t.get("qualification") else {
        return Err(
            "[telemetry] present without [telemetry.qualification] — omit the section entirely \
             (defaults OFF) or provide the qualification consent table"
                .to_string(),
        );
    };
    let json = serde_json::to_value(qualification)
        .map_err(|e| format!("telemetry.qualification could not be converted: {e}"))?;
    crate::routes::telemetry_receipts::TelemetryConsent::parse(&json)
        .map(|_| ())
        .map_err(|e| format!("telemetry.qualification refused: {e}"))
}

/// Sanity-bounds validation mirroring the platform-independent subset of
/// `dcentrald::config::DcentraldConfig::validate()`.
///
/// We CANNOT call `DcentraldConfig::validate()` here: the daemon crate
/// (`dcentrald`) depends on `dcentrald-api`, not the reverse, so importing the
/// validator would be a dependency cycle. This replicates the validator's
/// platform-independent, security-relevant checks so an obviously-bad value is
/// rejected BEFORE it is persisted to `/data` (the full validator still runs on
/// the next daemon start, but it REJECTS rather than clamps — persisting a bad
/// value would risk a start-time crash-loop). The board-temperature ladder
/// uses the runtime defaults for omitted keys.
pub(super) fn validate_imported_config_table(table: &toml::Table) -> std::result::Result<(), String> {
    let _ = saved_tou_schedule(table)?;
    cgminer_settings::validate(table)?;
    validate_pool_mining_dialects(table)?;
    // W9-D3: strict consent-section admission (the engine's own parser).
    validate_telemetry_table(table)?;
    if let Some(thermal) = table.get("thermal").and_then(|v| v.as_table()) {
        let defaults = dcentrald_thermal::profiles::ThermalProfile::default();
        let read_temp = |key: &str, default: u8| -> std::result::Result<u8, String> {
            match thermal.get(key) {
                None => Ok(default),
                Some(value) => value
                    .as_integer()
                    .and_then(|value| u8::try_from(value).ok())
                    .ok_or_else(|| format!("thermal.{key} must be a whole degree from 0 to 255")),
            }
        };
        let target = read_temp("target_temp_c", defaults.target_temp_c)?;
        let hot = read_temp("hot_temp_c", defaults.hot_temp_c)?;
        let dangerous = read_temp("dangerous_temp_c", defaults.dangerous_temp_c)?;
        if target >= hot {
            return Err(format!(
                "thermal.target_temp_c ({target}) must be less than thermal.hot_temp_c ({hot})"
            ));
        }
        if hot >= dangerous {
            return Err(format!(
                "thermal.hot_temp_c ({hot}) must be less than thermal.dangerous_temp_c ({dangerous})"
            ));
        }
        if dangerous > 90 {
            return Err(format!(
                "thermal.dangerous_temp_c ({dangerous}) must be <= 90 (residential safety limit)"
            ));
        }
        // FIX 3: thermal.pid_interval_s feeds Duration::from_secs_f32 on the PID
        // loop (config.rs validate() ~:1075). A non-finite/overflowing value
        // PANICS (panic=abort → daemon aborts with boards powered); <=0 or >60 s
        // defeats thermal cadence. Reject before persist so the daemon can't
        // crash-loop at the next start. Default is 5.0.
        if let Some(pid) = thermal.get("pid_interval_s").and_then(toml_value_as_f64) {
            if !pid.is_finite() || pid <= 0.0 || pid > 60.0 {
                return Err(format!(
                    "thermal.pid_interval_s ({}) must be finite and in (0, 60] s — a \
                     non-finite/<=0/too-large value panics or defeats the thermal PID \
                     loop (config.rs validate()). Default is 5.0.",
                    pid
                ));
            }
        }
    }
    if let Some(o) = table
        .get("mode")
        .and_then(|v| v.as_table())
        .and_then(|m| m.get("hacker"))
        .and_then(|v| v.as_table())
        .and_then(|h| h.get("dangerous_temp_override"))
        .and_then(toml_value_as_i64)
    {
        if o > 90 {
            return Err(format!(
                "mode.hacker.dangerous_temp_override ({}) must be <= 90 (residential safety limit)",
                o
            ));
        }
    }
    // FIX 3: mode.active gates the quiet/home thermal posture but is coerced to
    // Standard by every consumer's `_ =>` arm (config.rs validate() ~:1098), so a
    // typo silently discards operator intent. Reject anything outside the known
    // set before persist. ("mining" is the autotuner alias for standard.)
    if let Some(active) = table
        .get("mode")
        .and_then(|v| v.as_table())
        .and_then(|m| m.get("active"))
        .and_then(|v| v.as_str())
    {
        let normalized = active.trim().to_ascii_lowercase();
        if !matches!(
            normalized.as_str(),
            "home" | "standard" | "hacker" | "mining"
        ) {
            return Err(format!(
                "mode.active ('{}') is not a known mode — expected one of \
                 home | standard | hacker (alias: mining). An unknown value is \
                 silently coerced to Standard, discarding operator intent on the \
                 field that gates the quiet/home thermal posture.",
                active
            ));
        }
    }
    if let Some(http_bind) = table
        .get("api")
        .and_then(|v| v.as_table())
        .and_then(|api| api.get("http_bind"))
        .and_then(|v| v.as_str())
    {
        if http_bind.parse::<std::net::IpAddr>().is_err() {
            return Err(format!(
                "api.http_bind ('{}') must be an IP address such as 0.0.0.0, 127.0.0.1, or ::",
                http_bind
            ));
        }
    }
    if let Some(donation) = table.get("donation").and_then(|v| v.as_table()) {
        if let Some(p) = donation.get("percent").and_then(toml_value_as_f64) {
            if !(0.0..=5.0).contains(&p) {
                return Err(format!(
                    "donation.percent ({}) must be between 0.0 and 5.0",
                    p
                ));
            }
        }
        if let Some(c) = donation.get("cycle_duration_s").and_then(toml_value_as_i64) {
            if !(60..=86400).contains(&c) {
                return Err(format!(
                    "donation.cycle_duration_s ({}) must be between 60 and 86400",
                    c
                ));
            }
        }
    }
    if let Some(power) = table.get("power") {
        let power = power.as_table().ok_or("power must be a table")?;
        let target = power.get("target_watts").and_then(toml_value_as_i64);
        let max = power.get("max_watts").and_then(toml_value_as_i64);
        if let (Some(t), Some(m)) = (target, max) {
            if t > m {
                return Err(format!(
                    "power.target_watts ({}) cannot exceed power.max_watts ({})",
                    t, m
                ));
            }
        }
        if let Some(ovr) = power.get("psu_override") {
            let ovr = ovr.as_table().ok_or("power.psu_override must be a table")?;
            validate_psu_override(ovr)?;
        }
        if let Some(v) = power
            .get("psu_override")
            .and_then(|v| v.as_table())
            .and_then(|o| o.get("voltage_v"))
            .and_then(toml_value_as_f64)
        {
            if v <= 5.0 || v > 20.0 {
                return Err(format!(
                    "power.psu_override.voltage_v ({:.2}) is outside the sane PSU rail range (5.0-20.0 V)",
                    v
                ));
            }
        }
    }
    if let Some(mining) = table.get("mining").and_then(|v| v.as_table()) {
        const MINING_VOLTAGE_MV_MIN: i64 = 5000;
        const MINING_VOLTAGE_MV_MAX: i64 = 20000;
        const MINING_FREQ_MHZ_MIN: i64 = 50;
        const MINING_FREQ_MHZ_MAX: i64 = 1200;
        if let Some(mv) = mining.get("voltage_mv").and_then(toml_value_as_i64) {
            if mv > 0 && !(MINING_VOLTAGE_MV_MIN..=MINING_VOLTAGE_MV_MAX).contains(&mv) {
                return Err(format!(
                    "mining.voltage_mv {} out of range. Valid: {}-{} mV.",
                    mv, MINING_VOLTAGE_MV_MIN, MINING_VOLTAGE_MV_MAX
                ));
            }
            // FIX 3: the am2 beta-gate hardware refuses any chip-rail target above
            // 14_500 mV (config.rs validate() ~:990 — the .74 hb2 EEPROM corruption
            // envelope). An imported config CANNOT safely know the target platform,
            // so reject >14_500 UNCONDITIONALLY before persist; otherwise the
            // daemon's platform-aware validate() would crash-loop an am2 unit at the
            // next start. This is stricter than the generic 5000-20000 envelope
            // above and applies regardless of detected platform.
            const MINING_VOLTAGE_MV_AM2_CEILING: i64 = 14_500;
            if mv > MINING_VOLTAGE_MV_AM2_CEILING {
                return Err(format!(
                    "mining.voltage_mv ({}) exceeds the {} mV am2 chip-rail ceiling. An \
                     imported config cannot safely know the target platform; the am2 \
                     beta-gate hardware refuses any chip-rail above {} mV (risk of dsPIC \
                     corruption / EEPROM damage — see .74 hb2 incident 2026-04-29). \
                     Reduce mining.voltage_mv to <= {}.",
                    mv,
                    MINING_VOLTAGE_MV_AM2_CEILING,
                    MINING_VOLTAGE_MV_AM2_CEILING,
                    MINING_VOLTAGE_MV_AM2_CEILING
                ));
            }
        }
        if let Some(freq) = mining.get("frequency_mhz").and_then(toml_value_as_i64) {
            if freq > 0 && !(MINING_FREQ_MHZ_MIN..=MINING_FREQ_MHZ_MAX).contains(&freq) {
                return Err(format!(
                    "mining.frequency_mhz {} out of range. Valid: {}-{} MHz.",
                    freq, MINING_FREQ_MHZ_MIN, MINING_FREQ_MHZ_MAX
                ));
            }
        }
        if let Some(0) = mining.get("serial_chip_count").and_then(toml_value_as_i64) {
            return Err(
                "mining.serial_chip_count must be >= 1 (0 chips is not a valid chain geometry; \
                 it divide-by-zero panics chain address assignment at init)"
                    .to_string(),
            );
        }
    }
    // FIX 3: watchdog cadence sanity (config.rs validate() ~:1118-1142). The
    // kicker period is fed verbatim into tokio::time::interval, which PANICS on a
    // zero period (panic=abort → daemon aborts right after the hardware watchdog
    // is armed → the SoC auto-reboots once timeout_s elapses). A kick interval at
    // or above the timeout means even a healthy daemon can't kick in time, so the
    // SoC reboots a working unit. Only enforced when the watchdog is (or defaults
    // to) enabled — WatchdogConfig::enabled defaults to true (config.rs:5203), so
    // a present [watchdog] section that omits `enabled` is treated as enabled.
    if let Some(watchdog) = table.get("watchdog").and_then(|v| v.as_table()) {
        let enabled = watchdog
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if enabled {
            let kick = watchdog.get("kick_interval_s").and_then(toml_value_as_i64);
            let timeout = watchdog.get("timeout_s").and_then(toml_value_as_i64);
            if let Some(k) = kick {
                if k <= 0 {
                    return Err(format!(
                        "watchdog.kick_interval_s ({}) must be > 0 when watchdog.enabled is \
                         true — a zero/negative kick interval panics the watchdog kicker \
                         (tokio::time::interval rejects a zero period), which on a \
                         panic=abort build aborts the daemon right after the hardware \
                         watchdog is armed. Default is 5.",
                        k
                    ));
                }
                if let Some(t) = timeout {
                    if k >= t {
                        return Err(format!(
                            "watchdog.kick_interval_s ({}) must be less than watchdog.timeout_s \
                             ({}) — a kick interval at or above the hardware timeout means even a \
                             healthy daemon cannot kick before the watchdog fires, so the SoC \
                             reboots a working unit. Default is kick=5 / timeout=30.",
                            k, t
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// COMP-1 keep-existing: a re-imported export carries the redaction placeholder
/// for every secret AND for the wallet/payout addresses that FIX 1 masks
/// (`worker`, `fallback_worker`, `coinbase_output_address`). Restore each from
/// the current stored config so we NEVER persist the literal mask and never
/// clobber a real secret. A placeholder with no current counterpart is dropped.
///
/// FIX 2 (2026-06-20): this resolver is intentionally key-AGNOSTIC — it restores
/// ANY string value that equals the placeholder, matched to the current config by
/// its exact structural position (same nested table / same array index / same key
/// name). That inherently mirrors FIX 1's generalized key set (the masked
/// wallet/secret keys are all placeholders, restored by position) PLUS every
/// `key_is_secret` key, with no per-key list to drift out of sync. Credential
/// URLs are NOT placeholders after export (FIX 1 sanitizes them — only the inline
/// `user:pass@` is stripped and the clean host round-trips verbatim), so they are
/// left untouched here; their stripped credentials are not restorable and must be
/// re-entered (a placeholder a caller DOES put on a `url`/`*_url`/`broker` key is
/// still honoured by the generic restore below).
pub(super) fn resolve_import_redaction_placeholders(imported: &mut toml::Table, current: &toml::Table) {
    let keys: Vec<String> = imported.keys().cloned().collect();
    let mut remove_keys: Vec<String> = Vec::new();
    for key in keys {
        let current_val = current.get(&key);
        match imported.get_mut(&key) {
            Some(toml::Value::String(s)) if s.as_str() == SECRET_REDACTION_PLACEHOLDER => {
                match current_val.and_then(|v| v.as_str()) {
                    Some(existing) => *s = existing.to_string(),
                    None => remove_keys.push(key.clone()),
                }
            }
            Some(toml::Value::Table(inner)) => {
                if let Some(cur_inner) = current_val.and_then(|v| v.as_table()) {
                    resolve_import_redaction_placeholders(inner, cur_inner);
                } else {
                    drop_placeholder_strings(inner);
                }
            }
            Some(toml::Value::Array(items)) => {
                let cur_items = current_val.and_then(|v| v.as_array());
                for (idx, item) in items.iter_mut().enumerate() {
                    if let toml::Value::Table(inner) = item {
                        match cur_items
                            .and_then(|arr| arr.get(idx))
                            .and_then(|v| v.as_table())
                        {
                            Some(cur_inner) => {
                                resolve_import_redaction_placeholders(inner, cur_inner)
                            }
                            None => drop_placeholder_strings(inner),
                        }
                    }
                }
            }
            _ => {}
        }
    }
    for key in &remove_keys {
        imported.remove(key);
    }
}

/// Remove any string value equal to the redaction placeholder (used when an
/// imported section has no counterpart in the current config — there is nothing
/// to keep-existing from, so the mask must never be persisted as a real value).
fn drop_placeholder_strings(table: &mut toml::Table) {
    let keys: Vec<String> = table.keys().cloned().collect();
    let mut remove_keys: Vec<String> = Vec::new();
    for key in keys {
        match table.get_mut(&key) {
            Some(toml::Value::String(s)) if s.as_str() == SECRET_REDACTION_PLACEHOLDER => {
                remove_keys.push(key.clone())
            }
            Some(toml::Value::Table(inner)) => drop_placeholder_strings(inner),
            Some(toml::Value::Array(items)) => {
                for item in items.iter_mut() {
                    if let toml::Value::Table(inner) = item {
                        drop_placeholder_strings(inner);
                    }
                }
            }
            _ => {}
        }
    }
    for key in &remove_keys {
        table.remove(key);
    }
}

/// Outcome of a successful [`apply_config_import`]: which top-level sections were
/// overlaid from the upload (`applied`) and which existing sections the merge
/// preserved because the upload omitted them (`preserved`). Both sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ConfigImportOutcome {
    applied: Vec<String>,
    preserved: Vec<String>,
    mqtt_credentials_required: bool,
}

/// FIX 4 / SW-13 section-preservation merge: overlay each top-level section
/// present in `imported` onto a clone of `current`, preserving every current
/// section the upload omitted. A wholesale persist of `imported` alone would
/// silently DROP every unmentioned section (data loss) — this is the same
/// read-modify-write section-preservation invariant the rest of this file's
/// config writers use. Overlay is at top-level-section granularity (an imported
/// section REPLACES the corresponding current section; that mirrors the
/// full-section export and matches operator expectations). Pure → host-testable.
/// Returns `(merged_table, applied_sorted, preserved_sorted)`.
pub(super) fn merge_imported_config_sections(
    current: &toml::Table,
    imported: &toml::Table,
) -> (toml::Table, Vec<String>, Vec<String>) {
    let mut merged = current.clone();
    let mut applied: Vec<String> = Vec::with_capacity(imported.len());
    for (key, value) in imported.iter() {
        merged.insert(key.clone(), value.clone());
        applied.push(key.clone());
    }
    let mut preserved: Vec<String> = current
        .keys()
        .filter(|k| !imported.contains_key(k.as_str()))
        .cloned()
        .collect();
    applied.sort();
    preserved.sort();
    (merged, applied, preserved)
}

/// A wiped destination can restore a redacted backup with publishing disabled.
/// Retrying that backup after the first save must produce the same disposition.
fn defer_unavailable_mqtt_credentials(imported: &mut toml::Table, current: &toml::Table) -> bool {
    let Some(mqtt) = imported.get_mut("mqtt").and_then(toml::Value::as_table_mut) else {
        return false;
    };
    if mqtt.get("password").and_then(toml::Value::as_str) != Some(SECRET_REDACTION_PLACEHOLDER) {
        return false;
    }
    let stored = read_mqtt_config(current);
    if stored.enabled || !stored.username.is_empty() || !stored.password.is_empty() {
        return false;
    }
    let same_broker = mqtt.get("broker").and_then(toml::Value::as_str) == Some(stored.broker.as_str());
    if !stored.broker.is_empty() && stored.broker != MqttConfigPayload::default().broker && !same_broker {
        return false;
    }
    mqtt.remove("username");
    mqtt.remove("password");
    mqtt.insert("enabled".into(), toml::Value::Boolean(false));
    true
}

/// Parse + validate (fail-closed) + keep-existing-resolve + MERGE onto the current
/// effective config + atomically persist an imported config. Returns which
/// top-level sections were applied and which existing ones were preserved.
pub(super) fn apply_config_import(
    config_toml: &str,
) -> std::result::Result<ConfigImportOutcome, ConfigPersistenceError> {
    // 1. Parse — fail closed on malformed TOML.
    let mut imported: toml::Table = toml::from_str(config_toml)
        .map_err(|e| ConfigPersistenceError::bad_request(format!("Invalid config TOML at byte {}", e.span().map_or(0, |span| span.start))))?;

    // 2. Reject unknown top-level sections (daemon deny_unknown_fields → restart
    //    crash-loop). Fail closed.
    let unknown = disallowed_import_sections(&imported);
    if !unknown.is_empty() {
        return Err(ConfigPersistenceError::bad_request(format!(
            "Disallowed config sections: {}. Allowed: {}",
            unknown.join(", "),
            CONFIG_IMPORT_ALLOWED_SECTIONS.join(", "),
        )));
    }

    // 3. Resolve an exact old BM1396 backup to its factory setting before the
    //    ordinary voltage and sanity bounds run. Live patch bodies still go
    //    through the regular validator without rewriting requested values.
    normalize_legacy_bm1396_config(&mut imported, config_board_identity_path());
    validate_imported_config_table(&imported).map_err(ConfigPersistenceError::bad_request)?;

    // 4. Keep-existing: resolve redaction placeholders against the current config
    //    so a re-imported export never overwrites a real secret with the mask.
    // RELIAB-2b: hold the config-write lock across load→merge→write so a
    // concurrent config writer can't interleave and cause a lost update. This is
    // a synchronous fn — the guard drops on return, never across an `.await`.
    let _cfg_write_guard = crate::atomic_io::config_write_lock();
    let current = load_config_table_for_write().map_err(ConfigPersistenceError::bad_request)?;
    // An export omits the actual password. Only a destination without stored
    // authentication may discard the mask. Otherwise the ordinary resolver
    // must prove the broker, TLS mode and user match before reusing anything.
    let mqtt_credentials_required = defer_unavailable_mqtt_credentials(&mut imported, &current);
    resolve_imported_mqtt_config(&mut imported, &current)
        .map_err(ConfigPersistenceError::bad_request)?;
    resolve_import_redaction_placeholders(&mut imported, &current);

    // 5. FIX 4: MERGE the uploaded sections onto the current effective config so
    //    sections the upload omitted are PRESERVED (a wholesale persist of the
    //    upload would drop them — SW-13 section-preservation invariant).
    let (mut merged, applied, preserved) = merge_imported_config_sections(&current, &imported);

    validate_imported_config_table(&merged).map_err(ConfigPersistenceError::bad_request)?;

    // 6. Stamp schema + persist atomically via the canonical write path.
    migrate_config_schema(&mut merged);
    omit_false_sv2_ack(&mut merged).map_err(ConfigPersistenceError::bad_request)?;
    let config_path = get_writable_config_path();
    if let Some(parent) = std::path::Path::new(config_path).parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| ConfigPersistenceError::from_io("Failed to create config directory", e))?;
    }
    let output = toml::to_string_pretty(&merged).map_err(|e| {
        ConfigPersistenceError::bad_request(format!("Failed to serialize config: {}", e))
    })?;
    atomic_write(config_path, output)
        .map_err(|e| ConfigPersistenceError::from_io("Failed to write config", e))?;

    Ok(ConfigImportOutcome { applied, preserved, mqtt_credentials_required })
}

/// POST /api/config/import — validate (fail-closed) then atomically persist an
/// exported config. Restart required to apply (COMP-1, LuxOS/Braiins parity).
pub(super) async fn post_config_import(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ConfigImportPayload>,
) -> Response {
    if let Err(response) = require_antminer_runtime_capability(
        &state,
        RuntimeCapability::ConfigRw,
        "/api/config/import",
    ) {
        return response;
    }

    match apply_config_import(&body.config_toml) {
        Ok(outcome) => {
            push_rest_audit_free(
                &state,
                "config_import",
                format!(
                    "Config imported and validated ({} sections applied, {} preserved, restart required)",
                    outcome.applied.len(),
                    outcome.preserved.len()
                ),
            );
            Json(serde_json::json!({
                "status": "ok",
                "restart_required": true,
                "mqtt_credentials_required": outcome.mqtt_credentials_required,
                "message": if outcome.mqtt_credentials_required {
                    "Configuration imported. MQTT publishing is disabled. Re-enter the broker username and password before enabling it. Restart dcentrald to apply."
                } else { "Configuration imported, value-validated, and merged onto the current config (omitted sections preserved). Restart dcentrald to apply. NOTE: unknown/typo'd NESTED keys are only fully checked at the next daemon start — if one is present the daemon parks in management-only mode (mining disabled, config NOT lost) until corrected." },
                "applied_sections": outcome.applied,
                "preserved_sections": outcome.preserved,
                // Back-compat alias: `sections` mirrors the applied list.
                "sections": outcome.applied,
            }))
            .into_response()
        }
        Err(error) => error.into_response(),
    }
}
