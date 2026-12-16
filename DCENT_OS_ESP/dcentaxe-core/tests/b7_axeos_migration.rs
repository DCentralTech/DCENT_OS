pub use dcentaxe_core::config;
#[allow(dead_code)]
#[path = "../../dcentaxe/src/mining_admission.rs"]
mod mining_admission;
#[path = "../../dcentaxe/src/b7_axeos_pools.rs"]
mod axeos_pools;
use serde_json::json;

fn record(host: &str, worker: &str, tls: u16) -> String {
    json!({"stratumURL":host,"stratumUser":worker,"stratumPort":3333,"stratumTLS":tls,
           "stratumProtocol":"SV1"})
    .to_string()
}

#[test]
fn axeos_migration_maps_pool_1() {
    for index in 0..8 {
        let backup = (index + 3) % 8;
        let key = format!("pool_{}", index + 1);
        let other = format!("pool_{}", backup + 1);
        let (primary, fallback) = axeos_pools::selected(Some(index), Some(backup), true, |name| {
            if name == key {
                Ok(Some(record("p.invalid", "owner.primary", 0)))
            } else if name == other {
                Ok(Some(record("b.invalid", "owner.backup", 0)))
            } else {
                panic!("read unselected slot")
            }
        })
        .unwrap();
        assert_eq!(primary.worker_name, "owner.primary");
        assert_eq!(fallback.unwrap().worker_name, "owner.backup");
        let encoded = serde_json::to_vec(&primary).unwrap();
        let restored: dcentaxe_stratum::StratumConfig = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(restored.url, "p.invalid");
        assert_eq!(restored.worker_name, "owner.primary");
    }
}

#[test]
fn axeos_migration_requires_owner_pool_before_mining() {
    for row in [
        record("bare.invalid", "owner", 1),
        record("tls://p.invalid", "owner", 0),
        record("p.invalid", "replace-this-with-your-btc-address.bitaxe", 0),
        "malformed".into(),
    ] {
        assert!(axeos_pools::selected(Some(7), None, false, |name| {
            Ok(Some(if name == "pool_8" {
                row.clone()
            } else {
                record("p.invalid", "owner", 0)
            }))
        })
        .is_err());
    }
    assert!(axeos_pools::selected(None, Some(1), true, |_| unreachable!()).is_err());
    assert!(axeos_pools::selected(Some(8), None, true, |_| unreachable!()).is_err());
}
