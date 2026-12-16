//! Run the firmware NVS importer, config serializer and safety stores on a
//! typed in-memory partition. A new handle simulates the next boot.
#![cfg(all(feature = "host-recording", not(target_os = "espidf")))]
include!("support/recording_nvs.rs");

#[test]
fn revocation_checks_storage_and_survives_an_interrupted_erase() {
    const KEY: &str = "ds_mining_ack";
    const SCOPE: &str = "ds-mining-v1@fixture@bitaxe-ultra@205@pool@test";
    for (fault, durable) in [
        (None, true),
        (Some("remove"), true),
        (Some("drop_remove"), true),
        (Some("read_only"), false),
    ] {
        let part = EspDefaultNvsPartition::default();
        let nvs = EspNvs::<NvsDefault>::new(part.clone(), "dcentaxe", true).unwrap();
        nvs.set_str(KEY, SCOPE).unwrap();
        if let Some(op) = fault {
            part.inject(op, KEY);
        }
        assert_eq!(actual::revoke_rail_grant(&nvs, KEY), durable);
        drop(nvs);
        let reopened = EspNvs::<NvsDefault>::new(part, "dcentaxe", true).unwrap();
        let mut buf = [0; 256];
        let saved = reopened.get_str(KEY, &mut buf).unwrap();
        assert_eq!(saved == Some(SCOPE), !durable);
        match fault {
            None => assert_eq!(saved, None),
            Some("remove" | "drop_remove") => assert_eq!(saved, Some("revoked")),
            _ => {}
        }
    }
}
#[test]
fn import_retries_torn_or_interrupted_writes_and_preserves_native_selection() {
    for fault in [
        ("write", "axeos_pending"),
        ("write", "config"),
        ("truncate", "config"),
        ("remove", "axeos_pending"),
    ] {
        let (part, source) = indexed();
        let before = source.read("pool_8").unwrap();
        part.inject(fault.0, fault.1);
        let (cfg, native) = actual::load_config(part.clone());
        assert!(cfg.is_none());
        assert_eq!(native.read("ds_mining_ack").unwrap(), None);
        assert_eq!(source.read("pool_8").unwrap(), before);
        let (cfg, _) = actual::load_config(part.clone());
        let cfg = cfg.unwrap();
        assert!(cfg.owner_pool_saved);
        assert_eq!(cfg.stratum.url, "selected.invalid");
        assert_eq!(cfg.confirmed_revision.as_deref(), Some("205"));
        assert_eq!(cfg.fallback_pool.unwrap().worker_name, "owner.backup");
        source.set_str("pool_8", "malformed").unwrap();
        let (reloaded, native) = actual::load_config(part);
        assert_eq!(reloaded.unwrap().stratum.worker_name, "owner.primary");
        assert_eq!(native.read("axeos_pending").unwrap(), None);
    }
}
#[test]
fn owner_reset_preserves_the_selected_pool_but_requires_the_next_owner_to_confirm_it() {
    let (partition, _) = indexed();
    let (saved, mut nvs) = actual::load_config(partition.clone());
    let mut config = saved.unwrap();
    assert!(config.owner_pool_saved);
    partition.inject("write", "config");
    assert!(actual::retire_owner_pool(&mut nvs, &mut config).is_err());
    assert!(config.owner_pool_saved);
    assert!(actual::load_config(partition.clone()).0.unwrap().owner_pool_saved);
    actual::retire_owner_pool(&mut nvs, &mut config).unwrap();
    assert!(!config.owner_pool_saved);
    let restored = actual::load_config(partition).0.unwrap();
    assert!(!restored.owner_pool_saved);
    assert_eq!(restored.stratum.worker_name, "owner.primary");
    assert_eq!(restored.fallback_pool.unwrap().worker_name, "owner.backup");
}

#[test]
fn malformed_index_tls_and_unclaimed_worker_cannot_enter_the_native_store() {
    for (key,value) in [
        ("prim_idx",Value::Text("7".into())),("prim_idx",Value::U16(8)),
        ("pool_8",Value::Text("{}".into())),
        ("pool_8",Value::Text(r#"{"stratumURL":"x.invalid","stratumPort":3333,"stratumUser":"bc1qnp980s5fpp8l94p5cvttmtdqy8rvrq74qly2yrfmzkdsntqzlc5qkc4rkq.bitaxe"}"#.into())),
        ("pool_2",Value::Text(r#"{"stratumURL":"x.invalid","stratumPort":3333,"stratumUser":"bc1qnp980s5fpp8l94p5cvttmtdqy8rvrq74qly2yrfmzkdsntqzlc5qkc4rkq.renamed"}"#.into())),
        ("pool_8",Value::Text(r#"{"stratumURL":"x.invalid","stratumPort":3333,"stratumUser":"dcentaxe"}"#.into())),
        ("pool_8",Value::Text(r#"{"stratumURL":"x.invalid","stratumPort":3333,"stratumUser":"owner","stratumTLS":1}"#.into()))
    ] {
        let (part,source)=indexed();
        source.put(key,value).unwrap();
        let (cfg,native)=actual::load_config(part);
        assert!(cfg.is_none());
        assert_eq!(native.read("config").unwrap(),None);
    }
}
#[test]
fn durable_clear_and_floor_failure_retain_the_prior_state() {
    let part = EspDefaultNvsPartition::default();
    let native: EspNvs<NvsDefault> = EspNvs::new(part.clone(), "dcentaxe", true).unwrap();
    let mut window = actual::read_fault_window(&native).unwrap();
    for now in [1, 2, 300001] {
        window.record(Some(now));
    }
    assert!(window.latched());
    actual::store_fault_window(&native, window).unwrap();
    part.inject("write", "fault_window1");
    assert!(actual::store_fault_window(&native, Default::default()).is_err());
    assert!(actual::read_fault_window(&native).unwrap().latched());
    actual::update_ota_floor_if_newer(&native, "0.3.2").unwrap();
    part.inject("write", "ota_floor");
    assert!(actual::update_ota_floor_if_newer(&native, "0.3.3").is_err());
    assert_eq!(
        actual::read_ota_floor(&native).unwrap().as_deref(),
        Some("0.3.2")
    );
    native.set_blob("fault_window1", b"truncated").unwrap();
    assert!(actual::read_fault_window(&native).is_err());
}

#[test]
fn verified_payload_to_trial_selection_survives_interruption() {
    use sha2::{Digest, Sha256};
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("data/schema2-public-vector.json")).unwrap();
    let field = |key: &str| fixture[key].as_str().unwrap();
    let payload = field("payload_ascii").as_bytes();
    let digest = hex::encode(Sha256::digest(payload));
    assert_eq!(digest, field("sha256"));
    let version = field("version");
    let verify = |body: &[u8]| {
        ota_signature::verify_with_public_input(
            field("public"),
            Some(field("key_id")),
            field("board_target"),
            field("device_model"),
            version,
            body.len(),
            &hex::encode(Sha256::digest(body)),
            field("key_id"),
            field("signature"),
        )
    };
    let intent = format!(
        "{}:{}:{}:{digest}",
        field("board_target"),
        field("device_model"),
        version
    );
    for injection in [
        Some(("remove", "consent")),
        Some(("drop_remove", "consent")),
        Some(("drop_write", "ota_floor")),
        Some(("drop_write", "ota_intent")),
        Some(("read", "ota_intent")),
        Some(("write", "ota_intent")),
        Some(("write", "ota_floor")),
        None,
    ] {
        let part = EspDefaultNvsPartition::default();
        let native: EspNvs<NvsDefault> = EspNvs::new(part.clone(), "dcentaxe", true).unwrap();
        native.set_str("consent", "old scope").unwrap();
        if let Some((op, key)) = injection {
            part.inject(op, key);
        }
        let attempts = std::cell::Cell::new(0);
        let activate = |body: &[u8], nvs: &EspNvs<NvsDefault>, rc| {
            verify(body).map_err(|_| "signature")?;
            actual::activate_verified_trial(
                Some(nvs),
                Some("consent"),
                Some(("0.3.1", version, &intent)),
                || {
                    assert_eq!(nvs.str_len("consent").unwrap(), None);
                    assert_eq!(
                        actual::read_ota_floor(nvs).unwrap().as_deref(),
                        Some(version)
                    );
                    attempts.set(attempts.get() + 1);
                    rc
                },
            )
        };
        assert!(activate(b"wrong upload", &native, 0).is_err());
        assert_eq!(attempts.get(), 0);
        let first = activate(payload, &native, -1);
        if injection.is_some() {
            assert!(first.is_err());
            assert_eq!(attempts.get(), 0);
        } else {
            assert_eq!(first, Ok(-1));
            assert_eq!(attempts.get(), 1);
        }
        let reopened = EspNvs::new(part, "dcentaxe", true).unwrap();
        let prior = attempts.get();
        assert_eq!(activate(payload, &reopened, 0), Ok(0));
        assert_eq!(attempts.get(), prior + 1);
        assert!(actual::activate_verified_trial(
            Some(&reopened),
            None,
            Some(("0.3.1", version, "different payload")),
            || panic!("wrong slot selected")
        )
        .is_err());
    }
}

#[test]
fn portal_protocol_mode_tokens_survive_config_serialization() {
    use config::MiningMode;
    for (saved, canonical) in [
        ("pool", "pool"),
        ("solo", "solo"),
        ("gateway_solo", "gateway-solo"),
        ("mesh_solo", "mesh-solo"),
    ] {
        let mode = MiningMode::from_token(saved).unwrap();
        let stored = serde_json::to_vec(&mode).unwrap();
        let restored: MiningMode = serde_json::from_slice(&stored).unwrap();
        assert_eq!(restored.as_str(), canonical);
        assert_eq!(MiningMode::from_token(restored.as_str()).unwrap(), restored);
    }
    for product_label in ["Space Heater", "Heating", "Standard", "Advanced", "Hacker"] {
        assert!(MiningMode::from_token(product_label).is_err());
    }
}

#[test]
fn full_size_upload_rejects_the_factory_role_before_trial_selection() {
    use sha2::{Digest, Sha256};
    let f: serde_json::Value =
        serde_json::from_str(include_str!("data/schema2-role-vector.json")).unwrap();
    let field = |k: &str| f[k].as_str().unwrap();
    let mut body = vec![b'U'; 65536];
    body[..2].copy_from_slice(&[0xe9, 1]);
    let digest = hex::encode(Sha256::digest(&body));
    assert_eq!(body.len() as u64, f["update_size"].as_u64().unwrap());
    assert_eq!(digest, field("update_sha256"));
    let nvs = EspNvs::new(EspDefaultNvsPartition::default(), "dcentaxe", true).unwrap();
    let mut selections = 0;
    for role in ["bundle_signature", "update_signature"] {
        let verified = ota_signature::verify_with_public_input(
            field("public"),
            Some(field("key_id")),
            field("board_target"),
            field("device_model"),
            field("version"),
            body.len(),
            &digest,
            field("key_id"),
            field(role),
        );
        let result = verified.and_then(|_| {
            let intent = format!(
                "{}:{}:{}:{digest}",
                field("board_target"),
                field("device_model"),
                field("version")
            );
            actual::activate_verified_trial(
                Some(&nvs),
                None,
                Some(("0.2.9", field("version"), &intent)),
                || {
                    selections += 1;
                    0
                },
            )
            .map_err(str::to_owned)
        });
        if role == "bundle_signature" {
            assert!(result.is_err());
            assert_eq!(selections, 0);
            assert_eq!(actual::read_ota_floor(&nvs).unwrap(), None);
        } else {
            assert_eq!(result, Ok(0));
            assert_eq!(selections, 1);
            assert_eq!(
                actual::read_ota_floor(&nvs).unwrap().as_deref(),
                Some(field("version"))
            );
        }
    }
}

#[cfg(feature = "host-recording")]
#[test]
fn saved_primary_and_fallback_choose_the_issuing_pool_version_convention() {
    use dcentaxe_stratum::{
        submit_version::Endpoint, MiningEvent, ShareSubmission, StratumClient, StratumEvent,
    };
    use serde_json::json;
    use std::sync::mpsc;

    let (partition, _) = indexed();
    let (cfg, mut nvs) = actual::load_config(partition.clone());
    let mut cfg = cfg.unwrap();
    let fallback = cfg.fallback_pool.as_mut().unwrap();
    fallback.port = 4444;
    cfg.legacy_xor_pools = vec![Endpoint { host: fallback.url.clone(), port: fallback.port }];
    actual::save_config(&mut nvs, &cfg).unwrap();
    drop(nvs);
    drop(cfg);
    let cfg = actual::load_config(partition).0.unwrap();
    let policies = cfg.legacy_xor_pools;
    let fixture: serde_json::Value = serde_json::from_str(include_str!("data/genesis.json")).unwrap();
    let mut notify = fixture["notify"].clone();
    notify["params"][5] = json!("00002001");
    for (route, expected) in [(cfg.stratum, "00000000"), (cfg.fallback_pool.unwrap(), "00002000")] {
        let (public, events) = mpsc::channel();
        let (mining, submissions) = mpsc::channel();
        let worker = route.worker_name.clone();
        let mut client = StratumClient::new(route, public, submissions);
        client.set_pool_version_policy(policies.clone());
        client.start_recording(vec![
            json!({"id":1,"result":{"version-rolling":true,"version-rolling.mask":"00006000"},"error":null}).to_string(),
            json!({"id":2,"result":[[],"00000000",4],"error":null}).to_string(),
            json!({"id":3,"result":true,"error":null}).to_string(),
        ]).unwrap();
        client.recorded_message(&notify.to_string()).unwrap();
        let issuing = events.try_iter().find_map(|event| match event {
            StratumEvent::NewJob(job) => Some(job),
            _ => None,
        }).unwrap();
        mining.send(MiningEvent::SubmitShare(ShareSubmission {
            v1_work_epoch: issuing.v1_work_epoch, job_id: issuing.job_id, version: 1,
            extranonce2: "00000000".into(), nonce: "7c2bac1d".into(), ntime: "495fab29".into(),
            version_bits: None, difficulty: 1.0,
        })).unwrap();
        client.drain_pending_shares().unwrap();
        let submits: Vec<serde_json::Value> = client.recorded_output().iter()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|line| line["method"] == "mining.submit").collect();
        assert_eq!(submits.len(), 1);
        assert_eq!(submits[0]["params"], json!([worker, "genesis-b7", "00000000", "495fab29", "7c2bac1d", expected]));
        println!("B7_SAVED_POOL_SUBMIT {}", submits[0]);
    }
}
