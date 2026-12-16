//! Exercise the firmware's first-run transaction order with a disposable store.
#[path = "../../dcentaxe/src/provisioning_transaction.rs"]
mod transaction;

use std::collections::BTreeMap;
use transaction::{commit, requires_setup};

#[test]
fn pending_setup_survives_partial_commits_and_retry() {
    for failure in ["hold", "config", "owner", "release"] {
        let mut durable = BTreeMap::new();
        let write = |store: &mut BTreeMap<&str, u8>, stage| {
            if stage == failure {
                return Err(stage);
            }
            match stage {
                "hold" => { store.insert("force_setup", 1); }
                "config" => { store.insert("pool", 1); }
                "owner" => { store.insert("owner", 1); }
                "release" => { store.remove("force_setup"); }
                _ => unreachable!(),
            }
            Ok(())
        };
        assert_eq!(commit(&mut durable,
            |s| write(s, "hold"), |s| write(s, "config"),
            |s| write(s, "owner"), |s| write(s, "release")), Err(failure));

        // Reconstruct from persisted values alone. A partially committed pool
        // cannot escape the portal on boot after owner or release failure.
        let boot_inhibited = |s: &BTreeMap<&str, u8>| {
            !s.contains_key("pool") || requires_setup::<()>(Ok(s.get("force_setup").copied()))
        };
        assert!(boot_inhibited(&durable));
        assert_eq!(durable.contains_key("pool"), matches!(failure, "owner" | "release"));
        assert_eq!(durable.contains_key("owner"), failure == "release");

        let retry: Result<(), ()> = commit(&mut durable,
            |s| { s.insert("force_setup", 1); Ok(()) },
            |s| { s.insert("pool", 1); Ok(()) },
            |s| { s.insert("owner", 1); Ok(()) },
            |s| { s.remove("force_setup"); Ok(()) });
        assert_eq!(retry, Ok(()));
        assert_eq!(durable.len(), 2);
        assert!(!boot_inhibited(&durable));
    }
}

#[test]
fn unreadable_or_active_marker_keeps_setup_inhibited() {
    assert!(requires_setup(Err("NVS read failed")));
    assert!(requires_setup::<()>(Ok(Some(1))));
    assert!(!requires_setup::<()>(Ok(None)));
    assert!(!requires_setup::<()>(Ok(Some(0))));
}

#[test]
fn synchronous_failure_restores_the_prior_pool_and_preserves_the_boot_fence() {
    use transaction::commit_with_recovery;
    for previous in [None, Some(3)] {
        for failure in ["hold", "config", "owner", "release", "restore", "none"] {
            let mut durable = BTreeMap::new();
            if let Some(value) = previous { durable.insert("pool", value); }
            let result = commit_with_recovery(
                &mut durable, previous,
                |store| {
                    if failure == "hold" { return Err("hold"); }
                    store.insert("force_setup", 1);
                    Ok(())
                },
                |store| {
                    store.insert("pool", 9);
                    if failure == "config" { Err("config") } else { Ok(()) }
                },
                |_| if failure == "owner" || failure == "restore" { Err("owner") } else { Ok(()) },
                |store| {
                    if failure == "release" { return Err("release"); }
                    store.remove("force_setup");
                    Ok(())
                },
                |store, previous| {
                    store.insert("force_setup", 1);
                    if failure == "restore" { return Err("restore"); }
                    if let Some(value) = previous { store.insert("pool", *value); }
                    else { store.remove("pool"); }
                    Ok(())
                },
            );
            match failure {
                "none" => {
                    assert_eq!(result, Ok(()));
                    assert_eq!(durable.get("pool"), Some(&9));
                    assert!(!durable.contains_key("force_setup"));
                }
                "restore" => {
                    assert_eq!(result, Err("restore"));
                    assert_eq!(durable.get("force_setup"), Some(&1));
                }
                stage => {
                    assert_eq!(result, Err(stage));
                    assert_eq!(durable.get("pool").copied(), previous);
                    assert_eq!(durable.contains_key("force_setup"), stage != "hold");
                }
            }
        }
    }
}
