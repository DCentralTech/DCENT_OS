//! Migrate only the persistent primary. A factory image or an imported table
//! is never evidence of an operator's PSU topology.
use super::{atomic_write, read_bounded_config};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::path::Path;
use toml::Value;

pub(super) fn is_primary(path: &Path) -> bool {
    path == Path::new("/data/dcentrald.toml") || cfg!(test) && path.ends_with("data/dcentrald.toml")
}

fn save_original(path: &Path, raw: &str) -> Result<()> {
    let snapshot = path.with_extension("toml.pre-0.11.0");
    let temp = path.with_extension(format!("toml.snapshot-{}", std::process::id()));
    use dcentrald_common::atomic_file::{AtomicWriteOptions, ModePolicy};
    dcentrald_common::atomic_file::atomic_write(
        &temp,
        raw.as_bytes(),
        AtomicWriteOptions::state_file(super::MAX_PERSISTED_CONFIG_BYTES)
            .with_mode(ModePolicy::Exact(0o600)),
    )?;
    let result = std::fs::hard_link(&temp, &snapshot);
    std::fs::remove_file(&temp)?;
    match result {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                ensure!(
                    std::fs::symlink_metadata(&snapshot)?.mode() & 0o777 == 0o600,
                    "snapshot is not private"
                );
            }
            ensure!(
                read_bounded_config(&snapshot)? == raw,
                "existing upgrade snapshot differs from primary"
            );
        }
        Err(e) => return Err(e.into()),
    }
    std::fs::File::open(path.parent().context("primary directory")?)?.sync_all()?;
    Ok(())
}

fn migrate_pool_endpoint(pool: &mut toml::Table, notices: &mut Vec<&str>) -> Result<bool> {
    for key in ["url", "worker", "protocol"] {
        ensure!(
            pool.get(key).is_none_or(Value::is_str),
            "invalid pool settings"
        );
    }
    let protocol = pool.get("protocol").and_then(Value::as_str);
    let use_v1_fallback = match protocol {
        Some(value) => matches!(value.trim().to_ascii_lowercase().as_str(), "sv2" | "v2" | "auto"),
        // The historical router interpreted an omitted preference as Auto.
        None => true,
    };
    if use_v1_fallback {
        pool.insert("protocol".into(), Value::String("sv1".into()));
        if !notices.contains(&"sv1_fallback") { notices.push("sv1_fallback"); }
    }
    let url = pool.get("url").and_then(Value::as_str).unwrap_or("");
    let worker = pool
        .get("worker")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let valid = dcentrald_stratum::url_validator::validate_v1_pool_url(url).ok();
    let sample = valid.as_ref().is_some_and(|url| {
        let host = url.host.trim_end_matches('.').to_ascii_lowercase();
        // Exact public pool/worker pairs from the Drop-1 XIL seed and chain4
        // configs also appear in copied /data files. The host alone is valid
        // for an owner who has configured a different payout.
        let seeded = match (host.as_str(), url.port) {
            ("btc.global.luxor.tech", 700) => worker == "DCentralTech.s19jpro-am2-chain4",
            ("public-pool.io", 21496) => worker.split_once('.').is_some_and(|(account, rig)|
                account == "bc1q04lzwddzgmtjex6jlsv2fwhe4se4jxje6rhzp6"
                    && matches!(rig, "s19jpro-xil" | "s19jpro-xil" | "xil")),
            _ => false,
        };
        seeded || [
            "example.com",
            "example.org",
            "example.net",
            "invalid",
            "example",
        ]
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
    }) || matches!(
        worker.to_ascii_lowercase().as_str(),
        "your.worker" | "your_worker" | "yourworker" | "username.worker"
    );
    let configured = valid.is_some() && !sample && !worker.is_empty();
    if !configured && (!url.is_empty() || !worker.is_empty()) {
        pool.insert("url".into(), Value::String(String::new()));
        pool.insert("worker".into(), Value::String(String::new()));
        if !notices.contains(&"confirm_pool") { notices.push("confirm_pool"); }
    }
    Ok(configured)
}

fn migrate_pool(table: &mut toml::Table, identity: &Path, notices: &mut Vec<&str>) -> Result<()> {
    let pool = table.entry("pool").or_insert_with(|| Value::Table(Default::default()))
        .as_table_mut().context("invalid pool settings")?;
    let mut configured = migrate_pool_endpoint(pool, notices)?;
    for key in ["failover1", "failover2"] {
        if let Some(backup) = pool.get_mut(key) {
            let ready = migrate_pool_endpoint(backup.as_table_mut().context("invalid failover pool settings")?, notices)?;
            if !ready {
                configured = false;
                if !notices.contains(&"confirm_pool") { notices.push("confirm_pool"); }
            }
        }
    }
    // An explicit historical pause survives a pool change or an upgrade.
    // An unversioned, populated pool without an intent is ambiguous. The
    // pre-migration backup retains it for the owner to confirm in setup.
    let intent = table.get("mining").and_then(|m| m.get("enabled")).cloned();
    ensure!(intent.as_ref().is_none_or(Value::is_bool), "invalid mining.enabled");
    let board = read_bounded_config(&identity.join("board_target")).unwrap_or_default();
    let board = dcentrald_common::board_desc::canonical_board_target(board.trim());
    let registered = dcentrald_common::BoardDesc::lookup(board).is_some();
    if !configured || intent.is_none() || !registered {
        let pool = table.get_mut("pool").and_then(Value::as_table_mut).context("missing primary pool")?;
        let had_endpoint = ["url", "worker", "sv2_url"].iter().any(|k|
            pool.get(*k).and_then(Value::as_str).is_some_and(|s| !s.is_empty()))
            || pool.contains_key("failover1") || pool.contains_key("failover2");
        pool.insert("url".into(), Value::String(String::new()));
        pool.insert("worker".into(), Value::String(String::new()));
        for key in ["sv2_url", "failover1", "failover2"] {
            pool.remove(key);
        }
        if had_endpoint && !notices.contains(&"confirm_pool") { notices.push("confirm_pool"); }
        configured = false;
    }
    if configured && dcentrald_common::mining_activation_policy::needs_cut_evidence(board) {
        notices.push("crash_cut_ack_required");
    }
    let enabled = registered && intent.as_ref().and_then(Value::as_bool) != Some(false);
    let mining = table.entry("mining").or_insert_with(|| Value::Table(Default::default()))
        .as_table_mut().context("invalid mining settings")?;
    mining.insert("enabled".into(), Value::Boolean(enabled));
    Ok(())
}

pub(super) fn migrate(path: &Path, raw: &str, identity: &Path) -> Result<String> {
    let mut table: toml::Table = toml::from_str(raw)?;
    let version = table.get("general").and_then(|g| g.get("schema_version"));
    if let Some(v) = version {
        let n = v.as_integer().context("invalid config schema version")?;
        if n >= dcentrald_api::PERSISTED_CONFIG_SCHEMA {
            return Ok(raw.to_owned());
        }
        ensure!(n == 0 || n == 1, "invalid config schema version");
    }
    save_original(path, raw)?;
    let mut notices = Vec::new();
    // Drop-1 had no experimental-consent field. An upgraded document cannot
    // supply the acknowledgement that the 0.11 protocol writer requires.
    if let Some(sv2) = table.get_mut("sv2").and_then(Value::as_table_mut) {
        if let Some(ack) = sv2.remove("experimental_ack") {
            ensure!(ack.is_bool(), "invalid experimental protocol acknowledgement");
            notices.push("sv1_fallback");
        }
    }
    if let Some(mqtt) = table.get_mut("mqtt").and_then(Value::as_table_mut) {
        if mqtt.get("topic_prefix").and_then(Value::as_str) == Some("dcentrald") {
            mqtt.insert("topic_prefix".into(), Value::String(String::new()));
            notices.push("mqtt_per_device");
        }
    }
    if let Some(slots) = table
        .get_mut("autotuner")
        .and_then(|t| t.get_mut("schedule"))
        .and_then(|s| s.get_mut("slots"))
        .and_then(Value::as_array_mut)
    {
        ensure!(slots.len() <= 168, "too many historical schedule slots");
        let before = slots.len();
        let mut active = Vec::new();
        for slot in std::mem::take(slots) {
            let mut parsed: dcentrald_autotuner::schedule::PowerSlot = slot
                .clone()
                .try_into()
                .map_err(|_| dcentrald_api::StartupConfigReason::InvalidSchedule)?;
            if parsed.start_hour == parsed.end_hour && parsed.start_hour < 24 {
                // Validate all the other slot fields even when this slot was
                // historically inert. Use the tuner's own bounds.
                parsed.start_hour = 0;
                parsed.end_hour = 24;
                dcentrald_autotuner::PowerSchedule {
                    slots: vec![parsed],
                    ..Default::default()
                }
                .validate()
                .map_err(|_| dcentrald_api::StartupConfigReason::InvalidSchedule)?;
            } else {
                active.push(slot);
            }
        }
        *slots = active;
        if slots.len() != before {
            notices.push("inactive_equal_hours")
        }
    }
    migrate_pool(&mut table, identity, &mut notices)?;
    // Pre-0.11 daemons had no experimental protocol consent. Resume on SV1.
    if let Some(sv2) = table.get_mut("sv2").and_then(Value::as_table_mut) {
        sv2.remove("experimental_ack");
    }
    if let Some(psu) = table
        .get_mut("power")
        .and_then(|p| p.get_mut("psu_override"))
        .and_then(Value::as_table_mut)
    {
        if psu
            .get("psu_hardware_variant")
            .and_then(Value::as_str)
            .is_some_and(|v| super::PsuHardwareVariant::parse(v).is_none())
        {
            notices.push("review_psu");
        }
        if psu.get("enabled").and_then(Value::as_bool) == Some(true)
            && psu.get("psu_hardware_variant").and_then(Value::as_str) == Some("bare-apw3")
            && !psu.contains_key("no_smbus_peer")
        {
            // This file is published in the volatile root-owned run directory
            // by the source verifier. Nothing under writable /data is proof.
            let run = if cfg!(test) && identity != Path::new("/etc/dcentos") {
                identity.join("run")
            } else {
                "/run/dcentos-drop1".into()
            };
            let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
            // The historical bare-APW3 wizard persisted both the APW3
            // model and a bounded output voltage. An inconsistent or partial
            // declaration still needs the owner's hardware correction.
            let voltage = psu.get("voltage_v")
                .and_then(|v| v.as_float().or_else(|| v.as_integer().map(|n| n as f64)));
            let writer_shape = psu.get("model").and_then(Value::as_str) == Some("APW3")
                && voltage.is_some_and(|v| (10.0..=20.0).contains(&v));
            if writer_shape && trusted_config_digest(&run, &digest) {
                psu.insert("no_smbus_peer".into(), Value::Boolean(true));
                notices.push("verified_bare_apw3");
            } else {
                notices.push("confirm_psu")
            }
        }
    }
    table
        .entry("general")
        .or_insert_with(|| Value::Table(Default::default()))
        .as_table_mut()
        .context("invalid general settings")?
        .insert(
            "schema_version".into(),
            Value::Integer(dcentrald_api::PERSISTED_CONFIG_SCHEMA),
        );
    let updated = toml::to_string_pretty(&table)?;
    ensure!(
        read_bounded_config(path)? == raw,
        "primary changed during upgrade"
    );
    atomic_write(
        &path.with_extension("toml.upgrade-notices"),
        &serde_json::to_vec(&notices)?,
    )?;
    atomic_write(path, updated.as_bytes())?;
    Ok(updated)
}

fn trusted_config_digest(run: &Path, digest: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let path = run.join("verified-config.sha256");
        let owner = if cfg!(test) {
            run.parent()
                .and_then(|p| p.metadata().ok())
                .map_or(0, |m| m.uid())
        } else {
            0
        };
        let dir_ok = run
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && m.uid() == owner && m.mode() & 0o077 == 0);
        let file_ok = path.symlink_metadata().is_ok_and(|m| {
            m.is_file() && m.uid() == owner && m.mode() & 0o077 == 0 && m.len() <= 65
        });
        dir_ok && file_ok && read_bounded_config(&path).is_ok_and(|s| s.trim() == digest)
    }
    #[cfg(not(unix))]
    {
        let _ = (run, digest);
        false
    }
}
