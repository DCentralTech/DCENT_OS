//! Reset authorization is narrower than runtime image admission: old signed
//! images can reset only with a signed legacy mining-off default.
use std::path::Path;
use serde::Serialize;
use sha2::{Digest, Sha256};

pub const DEFAULT_SETTINGS_PATH: &str = "/usr/share/dcentos/default-dcentrald.toml";

#[derive(Debug, Serialize)]
pub struct CheckedResetDefault {
    manifest_profile: &'static str,
    settings_default_sha256: String,
    bytes: usize,
}

pub async fn verify_installed_reset_default() -> Result<CheckedResetDefault, String> {
    let board = tokio::fs::read_to_string("/etc/dcentos/board_target").await
        .map_err(|_| "reset: exact installed board identity unavailable")?;
    let image = crate::runtime_image::verify_installed_runtime_image(board.trim(), env!("CARGO_PKG_VERSION")).await?;
    let a7 = image.first_boot_config_sha256().is_some();
    let b6 = image.b6_profile().is_some();
    let expected = image.settings_default_sha256().ok_or("reset: this signed image has no settings default binding")?.to_owned();
    tokio::task::spawn_blocking(move || {
        let bytes = protected_default(Path::new(DEFAULT_SETTINGS_PATH))?;
        CheckedResetDefault::from_signed_default(&bytes, &expected, a7, b6)
    }).await.map_err(|_| "reset: default validation task failed")?
}

pub(crate) fn verify_installed_a7_configs(image: &crate::runtime_image::VerifiedRuntimeImage) -> Result<(), String> {
    let Some(first) = image.first_boot_config_sha256() else { return Ok(()); };
    let reset = image.settings_default_sha256().ok_or("missing A7 reset digest")?;
    let is_am2_s19j_nand =
        image.board_target() == "am2-s19j" && image.native_sd_profile_sha256().is_none();
    let persistent_xil = is_am2_s19j_nand
        && image.hardware_recipe()
            == dcentrald_common::runtime_hardware_recipe::HardwareRecipeProfile::Xil25Loki;
    let path = if persistent_xil { "/etc/dcentrald/xil_override.toml" } else { "/etc/dcentrald.toml" };
    let startup = protected_default(Path::new(path))?;
    let backup = protected_default(Path::new(DEFAULT_SETTINGS_PATH))?;
    CheckedResetDefault::from_signed_default(&startup, first, true, image.b6_profile().is_some())?;
    CheckedResetDefault::from_signed_default(&backup, reset, true, image.b6_profile().is_some())?;
    if startup != backup { return Err("reset differs from selected startup template".into()); }
    if persistent_xil {
        let table: toml::Table = std::str::from_utf8(&startup).map_err(|_| "invalid XIL config")?
            .parse().map_err(|_| "invalid XIL config")?;
        let psu = table.get("power").and_then(|p| p.get("psu_override")).ok_or("XIL PSU override missing")?;
        if psu.get("enabled").and_then(toml::Value::as_bool) != Some(true)
            || psu.get("model").and_then(toml::Value::as_str) != Some("APW3")
            || psu.get("voltage_v").and_then(toml::Value::as_float) != Some(12.8) {
            return Err("persistent XIL requires the APW3 12.8 V override".into());
        }
    } else if is_am2_s19j_nand {
        let table: toml::Table = std::str::from_utf8(&startup)
            .map_err(|_| "invalid retail APW12 am2-s19j config")?
            .parse()
            .map_err(|_| "invalid retail APW12 am2-s19j config")?;
        let override_enabled = table
            .get("power")
            .and_then(|p| p.get("psu_override"))
            .and_then(|p| p.get("enabled"))
            .and_then(toml::Value::as_bool);
        if override_enabled == Some(true) {
            return Err(
                "standard retail APW12 am2-s19j NAND image must not enable Loki APW3 psu_override"
                    .into(),
            );
        }
    }
    Ok(())
}

fn protected_default(path: &Path) -> Result<Vec<u8>, String> {
    #[cfg(unix)] {
        use std::os::unix::fs::MetadataExt;
        for ancestor in path.ancestors() {
            let metadata = std::fs::symlink_metadata(ancestor).map_err(|_| "reset: default path unavailable")?;
            if metadata.file_type().is_symlink() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err("reset: default path is not protected image content".into());
            }
            if ancestor == path && (!metadata.is_file() || metadata.nlink() != 1) {
                return Err("reset: default is not an exact regular image file".into());
            }
        }
    }
    crate::diagnostics::read_bounded(path, 1024 * 1024).map_err(|_| "reset: default is unreadable or oversized".into())
}

#[cfg(test)]
fn validate_default(bytes: &[u8], expected: &str) -> Result<CheckedResetDefault, String> {
    CheckedResetDefault::from_signed_default(bytes, expected, false, true)
}

impl CheckedResetDefault {
    fn from_signed_default(bytes: &[u8], expected: &str, a7: bool, require_disconnect_off: bool) -> Result<Self, String> {
        let digest = format!("{:x}", Sha256::digest(bytes));
        if digest != expected { return Err("reset: settings default differs from the signed image".into()); }
        let text = std::str::from_utf8(bytes).map_err(|_| "reset: invalid UTF-8 default")?;
        let value: toml::Value = toml::from_str(text).map_err(|_| "reset: malformed default TOML")?;
        let enabled = value.get("mining").and_then(|v| v.get("enabled")).and_then(toml::Value::as_bool);
        let profile = if a7 {
            if enabled != Some(true) {
                return Err("A7 config must explicitly enable mining".into());
            }
            validate_a7_idle_config(&value, require_disconnect_off)?;
            crate::runtime_image::RUNTIME_IMAGE_MANIFEST_PROFILE_A7
        } else if enabled == Some(false) {
            crate::runtime_image::RUNTIME_IMAGE_MANIFEST_PROFILE
        } else {
            return Err("reset: signed default must explicitly disable mining".into());
        };
        Ok(CheckedResetDefault { manifest_profile: profile, settings_default_sha256: digest, bytes: bytes.len() })
    }
}

fn validate_a7_idle_config(value: &toml::Value, require_disconnect_off: bool) -> Result<(), String> {
    let pool = value.get("pool").and_then(toml::Value::as_table).ok_or("missing A7 pool")?;
    if ["url", "worker"].iter().any(|k| pool.get(*k).and_then(toml::Value::as_str) != Some(""))
        || pool.get("sv2_url").is_some_and(|v| v.as_str() != Some(""))
        || pool.contains_key("failover1") || pool.contains_key("failover2") {
        return Err("A7 config requires an empty owner pool".into());
    }
    let supported_argument = |value: &toml::Value| {
        value.as_str().is_some_and(|s| s.is_empty() || s == "x" || (!require_disconnect_off
            && s.strip_prefix("d=").is_some_and(|n| (1..=12).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))))
    };
    if pool.get("password").is_some_and(|v| !supported_argument(v))
        || pool.get("routing_mode").is_some_and(|v| v.as_str() != Some("failover"))
        || ["smart_failover_drive", "smart_failover_enabled"].iter()
            .any(|k| pool.get(*k).is_some_and(|v| v.as_bool() != Some(false)))
        || value.get("mining").and_then(|t| t.get("passthrough")).is_some_and(|v| v.as_bool() != Some(false)) {
        return Err("A7 config contains an alternate mining or pool route".into());
    }
    if require_disconnect_off && value.get("hash_on_disconnect").and_then(|t| t.get("enabled")).and_then(toml::Value::as_bool) != Some(false) {
        return Err("A7 config must explicitly disable hash_on_disconnect".into());
    }
    if value.get("datum").is_some_and(|v| v.as_table().is_none_or(|t| !t.is_empty())) {
        return Err("A7 config contains a DATUM endpoint".into());
    }
    for name in ["donation", "job_declaration"] {
        if let Some(section) = value.get(name) {
            let table = section.as_table().ok_or("invalid alternative work table")?;
            if table.get("enabled").is_some_and(|v| v.as_bool() != Some(false)) {
                return Err("A7 config enables alternative work".into());
            }
        }
    }
    let mut section = Some(value);
    for name in ["mode", "home", "pool"] {
        if let Some(parent) = section {
            section = parent.as_table().ok_or("invalid A7 home mode table")?.get(name);
        }
    }
    if let Some(override_pool) = section {
        let table = override_pool.as_table().ok_or("invalid A7 home pool")?;
        if table.get("password").is_some_and(|v| !matches!(v.as_str(), Some("") | Some("x"))) {
            return Err("A7 config contains a home pool override".into());
        }
        if ["url", "worker", "sv2_url"].iter().any(|k| table.get(*k).is_some_and(|v| v.as_str() != Some(""))) {
            return Err("A7 config contains a home pool override".into());
        }
    }
    let mode_active = value
        .get("mode")
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("active"))
        .and_then(toml::Value::as_str)
        .unwrap_or("home")
        .trim()
        .to_ascii_lowercase();
    let max_allowed_fan_pwm = if mode_active == "hacker" { 80.0 } else { 30.0 };
    let fan = value.get("thermal").and_then(|t| t.get("fan_max_pwm"))
        .and_then(|v| v.as_float().or_else(|| v.as_integer().map(|n| n as f64)));
    if !fan.is_some_and(|n| (0.0..=max_allowed_fan_pwm).contains(&n)) {
        return Err("A7 home fan PWM cap differs".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a7_default_is_enabled_with_empty_pool_and_bound_bytes() {
        // The pre-v2 test backport calls the historical signed-digest validator.
        // On this tree the inherent method selects the authenticated profile.
        #[allow(dead_code)]
        trait LegacyReset {
            fn from_signed_default(bytes: &[u8], expected: &str, _: bool, _: bool) -> Result<CheckedResetDefault, String> {
                validate_default(bytes, expected)
            }
        }
        impl LegacyReset for CheckedResetDefault {}
        let good = "[mining]\nenabled=true\n[pool]\nurl=''\nworker=''\n[thermal]\nfan_max_pwm=30\n[hash_on_disconnect]\nenabled=false\n";
        let check = |s: &str| CheckedResetDefault::from_signed_default(s.as_bytes(), &format!("{:x}", Sha256::digest(s.as_bytes())), true, true);
        assert_eq!(check(good).unwrap().manifest_profile, "dcentos-runtime-image/v2");
        for bad in [good.replace("enabled=true", "enabled=false"), good.replace("url=''", "url='pool'"),
                    good.replace("30", "31"), good.replace("[hash_on_disconnect]\nenabled=false", "[hash_on_disconnect]\nenabled=true"),
                    good.replace("[hash_on_disconnect]\nenabled=false", ""),
                    good.replace("[pool]", "[pool]\nsmart_failover_drive=true"),
                    good.replace("[mining]", "[mining]\npassthrough=true"),
                    format!("{good}[pool.failover1]\nurl='backup'\n"),
                    format!("{good}[mode.home.pool]\nworker='other'\n")] {
            assert!(check(&bad).is_err());
        }
        assert!(CheckedResetDefault::from_signed_default(good.as_bytes(), &"0".repeat(64), true, true).is_err());
        assert!(validate_default(good.as_bytes(), &format!("{:x}", Sha256::digest(good))).is_err());
        let hacker_ok = format!("{good}[mode]\nactive='hacker'\n").replace("fan_max_pwm=30", "fan_max_pwm=80");
        assert!(check(&hacker_ok).is_ok());
        let hacker_too_high = hacker_ok.replace("fan_max_pwm=80", "fan_max_pwm=81");
        assert!(check(&hacker_too_high).is_err());
    }

    #[test]
    fn actual_toml_semantics_and_signed_digest_are_both_required() {
        let good = b"[mining]\nenabled = false\n";
        let digest = format!("{:x}", Sha256::digest(good));
        assert_eq!(validate_default(good, &digest).unwrap().bytes, good.len());
        assert!(validate_default(good, &"a".repeat(64)).is_err());
        for bad in ["[mining]\nenabled=true\n", "[mining]\nenabled='false'\n", "[mining]\n", "[mining]\nenabled=false\nenabled=true\n", "invalid"] {
            assert!(validate_default(bad.as_bytes(), &format!("{:x}", Sha256::digest(bad))).is_err());
        }
    }
}
