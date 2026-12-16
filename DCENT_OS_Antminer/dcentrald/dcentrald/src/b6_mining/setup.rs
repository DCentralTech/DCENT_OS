// SPDX-License-Identifier: GPL-3.0-only
//! Recover exactly a signed v2 first-boot configuration at the normal load
//! point. Pool configuration can subsequently wake the idle process. Runtime
//! hardware admission is performed afresh on its ordinary self-exec.

use anyhow::Result;
use dcentrald_api::runtime_image::{verify_installed_runtime_image, VerifiedRuntimeImage};

use crate::config::{read_bounded_config, DcentraldConfig, MissingOwnerPool};
use sha2::{Digest, Sha256};
use std::path::Path;

const FIRST_BOOT: &str = "/etc/dcentrald.toml";
const SETTINGS_DEFAULT: &str = "/usr/share/dcentos/default-dcentrald.toml";
const PERSISTENT: &str = "/data/dcentrald.toml";

/// Remove only values written by the setup wizard. All other fields, including
/// selector, engine, cooling, power policy and alternative work routes, are
/// compared to the signed template. The complete typed loader still validates
/// the actual table and refuses an incomplete owner pool.
fn remove_wizard_values(table: &mut toml::Table) {
    let fields: &[(&str, &[&str])] = &[
        ("general", &["hostname", "schema_version"]),
        ("mode", &["active"]),
        ("pool", &["url", "worker", "password"]),
        (
            "power",
            &[
                "circuit_capacity_watts",
                "circuit_voltage_v",
                "circuit_amperage_a",
                "source_profile",
            ],
        ),
        (
            "home",
            &[
                "electricity_rate",
                "currency",
                "electricity_rate_calibrated",
            ],
        ),
    ];
    for &(section, keys) in fields {
        if let Some(values) = table.get_mut(section).and_then(toml::Value::as_table_mut) {
            for key in keys {
                values.remove(*key);
            }
            if values.is_empty() {
                table.remove(section);
            }
        }
    }
}

fn is_setup_update(saved: &str, signed: &str) -> Result<bool> {
    let mut saved: toml::Table = toml::from_str(saved)?;
    let mut signed: toml::Table = toml::from_str(signed)?;
    remove_wizard_values(&mut saved);
    remove_wizard_values(&mut signed);
    Ok(saved == signed)
}

pub(crate) fn check_setup_origin(
    contents: &str,
    path: &str,
    image: &VerifiedRuntimeImage,
) -> Result<()> {
    let first = image
        .first_boot_config_sha256()
        .ok_or_else(|| anyhow::anyhow!("signed first-boot role required"))?;
    let reset = image
        .settings_default_sha256()
        .ok_or_else(|| anyhow::anyhow!("signed settings-default role required"))?;
    let digest = hex::encode(Sha256::digest(contents.as_bytes()));
    if digest == first || path == PERSISTENT && digest == reset {
        return Ok(());
    }
    anyhow::ensure!(
        path == PERSISTENT,
        "first-boot config differs from its signed role"
    );
    for (source, expected) in [(FIRST_BOOT, first), (SETTINGS_DEFAULT, reset)] {
        let signed = read_bounded_config(Path::new(source))?;
        anyhow::ensure!(
            hex::encode(Sha256::digest(signed.as_bytes())) == expected,
            "protected config differs from its signed role"
        );
        if is_setup_update(contents, &signed)? {
            return Ok(());
        }
    }
    anyhow::bail!("persistent config differs outside the owner's setup fields")
}

/// Normal daemon invocations can select the signed serial engine explicitly.
/// Refuse duplicate, positional, laboratory, custody and one-shot arguments.
fn normal_entry(args: &[String]) -> Option<bool> {
    let mut args = args.iter().skip(1);
    let mut serial = false;
    let mut config = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" if !config => {
                if !matches!(
                    args.next().map(String::as_str),
                    Some("/etc/dcentrald.toml" | "/data/dcentrald.toml")
                ) {
                    return None;
                }
                config = true;
            }
            "--serial-mining" if !serial => serial = true,
            _ => return None,
        }
    }
    Some(serial)
}

pub(crate) async fn load(
    ordinary: Result<DcentraldConfig>,
    path: &str,
    board: &str,
    args: &[String],
    verified_starter: &mut Option<VerifiedRuntimeImage>,
) -> Result<DcentraldConfig> {
    if !matches!(path, FIRST_BOOT | PERSISTENT)
        || !dcentrald_api::b6_signed_profile::known_board(board)
    {
        return ordinary;
    }
    let Some(serial) = normal_entry(args) else {
        return ordinary;
    };
    match &ordinary {
        Err(error) if !error.is::<MissingOwnerPool>() => return ordinary,
        Ok(config) if !config.mining.enabled => return ordinary,
        _ => {}
    }
    let image = verify_installed_runtime_image(board, env!("CARGO_PKG_VERSION"))
        .await
        .map_err(anyhow::Error::msg)?;
    let Some(profile) = image.b6_profile() else {
        return ordinary;
    };
    anyhow::ensure!(
        !serial || profile.engine == "bm1370-serial",
        "serial route differs from signed B6 engine"
    );
    // The primary already existed when strict validation failed. A race on
    // the second open must never convert this into NotFound fallback authority.
    let mut config = DcentraldConfig::load_signed_b6_starter(path, &image)
        .map_err(|_| anyhow::anyhow!("signed first-boot configuration could not be validated"))?;
    if config.has_configured_pool() {
        // Restart still verifies the saved configuration against the signed
        // template before following the ordinary hardware admission path.
        if dcentrald_api::rest::b6_setup_commissioned() {
            return Ok(config);
        }
        // A pool persisted just before the wizard commit must remain idle on a
        // crash or restart. Retain the owner's actual setting on disk.
        config.mining.enabled = false;
    }
    *verified_starter = Some(image);
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b6_idle_entry_recognizes_only_setup_changes() {
        let starter =
            "[mining]\nenabled=true\n[pool]\nurl=''\nworker=''\n[platform]\ntarget='fixture'\n";
        let edited = format!("{starter}[general]\nschema_version=1\nhostname='owner'\n[home]\ncurrency='CAD'\n[power]\ncircuit_capacity_watts=1800\n");
        assert!(is_setup_update(&edited, starter).unwrap());
        for changed in [
            edited.replace("target='fixture'", "target='sibling'"),
            edited.replace("enabled=true", "enabled=false"),
            format!("{edited}voltage_mv=15200\n"),
            format!("{edited}[pool.failover1]\nurl='stratum+tcp://example.invalid:3333'\n"),
            format!("{edited}[home.other]\nunexpected=true\n"),
        ] {
            assert!(!is_setup_update(&changed, starter).unwrap());
        }
    }

    #[test]
    fn b6_idle_entry_admits_only_normal_config_and_exact_route_arguments() {
        fn entry(args: &[&str]) -> Option<bool> {
            normal_entry(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
        }
        assert_eq!(entry(&["dcentrald"]), Some(false));
        assert_eq!(
            entry(&["dcentrald", "--config", "/etc/dcentrald.toml"]),
            Some(false)
        );
        assert_eq!(
            entry(&[
                "dcentrald",
                "--serial-mining",
                "--config",
                "/data/dcentrald.toml"
            ]),
            Some(true)
        );
        for arg in [
            "--safe-off",
            "--firstlight-census",
            "--stock-fpga",
            "--lab-runtime",
            "--config",
        ] {
            assert_eq!(entry(&["dcentrald", arg]), None);
        }
        assert_eq!(entry(&["dcentrald", "--config", "/tmp/foreign"]), None);
        assert_eq!(
            entry(&["dcentrald", "--serial-mining", "--serial-mining"]),
            None
        );
    }
}
