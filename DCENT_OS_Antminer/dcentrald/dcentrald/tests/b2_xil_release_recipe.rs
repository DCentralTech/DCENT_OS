//! Component tests for the shared-pin guard. Signed boot and topology
//! observations must be supplied by the external cold-guest observer.
#[path = "../src/am2_xil_standalone.rs"]
mod am2_xil_standalone;

use am2_xil_standalone::RelayTopology;

#[test]
fn cold_relay_requires_loki_identity_and_exclusive_bypass_at_each_write() {
    for declared in [None, Some(false), Some(true)] {
        for legacy in [false, true] {
            for bypass in [false, true] {
                for smart in [false, true] {
                    for excluded in [false, true] {
                        let mut calls = Vec::new();
                        for site in ["pre-rail-probe", "pre-enum"] {
                            let result = RelayTopology::from_observations(declared, Some(true), || legacy)
                                .and_then(|owner| {
                                    owner.with_bus(bypass, smart, excluded, || calls.push(site))
                                });
                            let admitted = declared.unwrap_or(legacy) && bypass && !smart && excluded;
                            assert_eq!(result.is_ok(), admitted);
                        }
                        if declared.unwrap_or(legacy) && bypass && !smart && excluded {
                            assert_eq!(calls, ["pre-rail-probe", "pre-enum"]);
                        } else {
                            assert!(calls.is_empty());
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn b2_crossed_or_unobserved_psu_refuses_before_either_relay_site() {
    for (declared, observed, legacy, expected) in [
        (Some(true), None, false, false),
        (Some(true), Some(false), true, false),
        (Some(false), Some(true), true, false),
        (None, Some(true), false, false),
        (None, None, true, true),
        (Some(true), None, true, true),
        (Some(true), Some(true), false, true),
    ] {
        let mut writes = 0;
        for _ in ["pre-rail-probe", "pre-enum"] {
            let result = RelayTopology::from_observations(declared, observed, || legacy)
                .and_then(|validated| validated.with_bus(true, false, true, || writes += 1));
            assert_eq!(result.is_ok(), expected);
        }
        assert_eq!(writes, if expected { 2 } else { 0 });
    }
}
