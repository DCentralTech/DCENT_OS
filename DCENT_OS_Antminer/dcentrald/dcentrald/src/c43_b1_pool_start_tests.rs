//! Join the two fresh WP-40 guest runs for each exact board. The guest
//! producer performs the real HTTP, exec, work and cutoff observations.
use crate::{admit_board_desc_runtime_dispatch, config::DcentraldConfig, RuntimeDispatchKind};
use dcentrald_common::{AsicProtocolIdentity, BoardDesc};
use sha2::{Digest, Sha256};
use std::path::Path;

fn guest_commissioning(model: &str) {
    let target = format!("am1-{model}");
    let profile = Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/beta")
        .join(format!("{target}-baked-default.toml"));
    let bytes = std::fs::read(&profile).unwrap();
    let idle = DcentraldConfig::load(profile.to_str().unwrap()).unwrap();
    assert!(idle.mining.enabled, "missing A7 mining intent in {target}");
    assert_eq!(idle.mining.model.as_deref(), Some(model));
    assert!(idle.pool.url.is_empty() && idle.pool.worker.is_empty() && !idle.mining_start_enabled());
    let board = BoardDesc::lookup(&target).unwrap();
    let silicon = Some(AsicProtocolIdentity::Bm1393);
    let dispatch = |active| admit_board_desc_runtime_dispatch(
        Some(board), RuntimeDispatchKind::C43Native, active, silicon).unwrap();
    assert!(dispatch(false).require_c43().is_err());
    let route = dispatch(true).require_c43().unwrap();
    assert_eq!(route.board_target(), target);
    assert_eq!(route.identity(), AsicProtocolIdentity::Bm1393);
    let mut boots = std::collections::BTreeSet::new();
    let mut elfs = std::collections::BTreeSet::new();
    for how in ["step5", "after-skip"] {
        let path = Path::new("/run/dcentos/b1-commissioning").join(&target).join(format!("{how}.json"));
        let result: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)
            .unwrap_or_else(|e| panic!("missing paired WP-40 observation {}: {e}", path.display()))).unwrap();
        assert_eq!(result["target"], target);
        assert_eq!(result["route"], how);
        assert_eq!(result["evidence_class"], "S");
        assert_eq!(result["fault"], "healthy");
        assert_eq!(result["protected_config_sha256"], hex::encode(Sha256::digest(&bytes)));
        assert!(result["process"]["pid"].as_u64().is_some_and(|pid| pid > 0));
        let boot = result["process"]["boot_id"].as_str().unwrap();
        let parts: Vec<_> = boot.split('-').collect();
        assert_eq!(parts.iter().map(|p| p.len()).collect::<Vec<_>>(), [8, 4, 4, 4, 12]);
        assert_eq!(hex::decode(parts.concat()).unwrap().len(), 16);
        assert!(boots.insert(boot.to_owned()), "two fresh guests required");
        let elf = result["process"]["elf_sha256"].as_str().unwrap();
        assert_eq!(hex::decode(elf).unwrap().len(), 32);
        elfs.insert(elf.to_owned());
        for field in ["exec_trace_sha256", "fixture_log_sha256", "data_config_sha256"] {
            assert_eq!(hex::decode(result[field].as_str().unwrap()).unwrap().len(), 32);
        }
        for surface in ["setup", "status"] {
            let shown = &result["presentation"][surface];
            assert_eq!(shown["surface"], surface);
            assert_eq!(shown["board"], target);
            assert_eq!(shown["class"], "S");
            assert!(shown["risk"].as_str().unwrap().contains("leave the hashboards powered"));
            let text = shown["visible_text"].as_str().unwrap();
            assert!(text.contains("Class S") && text.contains("modeled C43 controller"));
            assert_eq!(shown["visible_text_sha256"], hex::encode(Sha256::digest(text.as_bytes())));
        }
        assert_eq!(result["supervised_stop"]["supervisor_verified"], true);
        assert_eq!(result["supervised_stop"]["latch"], "clear");
        let share = &result["accepted_share"];
        assert_eq!(share["accepted"], true);
        let header = hex::decode(share["header"].as_str().unwrap()).unwrap();
        assert_eq!(header.len(), 80);
        let mut hash = Sha256::digest(Sha256::digest(header)).to_vec();
        hash.reverse();
        assert_eq!(hex::encode(&hash), share["display_hash"].as_str().unwrap());
        let limit = hex::decode(share["share_target"].as_str().unwrap()).unwrap();
        assert_eq!(limit.len(), 32);
        assert!(hash <= limit);
        let mask = share["mask"].as_u64().unwrap();
        assert_ne!(mask, 0);
        assert_eq!(share["bits"].as_u64().unwrap() & !mask, 0);
    }
    assert_eq!(elfs.len(), 1, "shared verified executable across both commissioning paths");
}

#[test]
fn s9se_pool_save_starts_native_owner() {
    guest_commissioning("s9se");
}

#[test]
fn s9k_pool_save_starts_native_owner() {
    guest_commissioning("s9k");
}
