//! Observe each registered entry through the normal runtime policy resolver.
//! A model here cannot provide a signed boot, an armed cut, or coolant custody.
use dcentrald_common::{runtime_policy::BoardRuntimePolicy, BoardDesc, WorkEngineKind};

const SELECTORS: [&str; 9] = [
    "am2-s19-hydro", "am2-s19pro-hydro", "am2-s19pro-plus-hydro", "am2-s19pro-hydro-120",
    "am2-s19xp-hydro", "am2-s19xp-plus-hydro", "am2-s19exp-hydro", "am2-t19pro-hydro",
    "am2-t19-hydro",
];

#[test]
fn b2_hydro_policy_refuses_crossed_engine_and_keeps_storage_independent() {
    for target in SELECTORS {
        let board = BoardDesc::lookup(target).expect("registered Hydro selector");
        let policy = BoardRuntimePolicy::for_board(board).expect("exact registered descriptor");
        assert_eq!(policy.board_target, target);
        if board.work_engine == WorkEngineKind::ManagementOnly {
            // Uncaptured BM1360 (`am2-s19pro-hydro-120`) and `am2-s19xp-plus-hydro`
            // remain strictly management-only with no OTA/install authority.
            assert!(!policy.ota_storage && !policy.persistent_update_allowed, "{target}");
            assert!(!policy.daemon_hardware, "{target}");
        } else {
            // Promoted held-topol Zynq Hydro targets run `zynq_hydro_mining`.
            assert!(policy.ota_storage && policy.persistent_update_allowed, "{target}");
        }
        let mut crossed = board.clone();
        crossed.board_target = "am2-s19pro";
        assert!(BoardRuntimePolicy::for_board(&crossed).is_none(), "{target}");
        eprintln!("{target} engine={:?} daemon_hardware={} boot_safeoff={}",
                  board.work_engine, policy.daemon_hardware, policy.boot_safeoff);
    }
}
