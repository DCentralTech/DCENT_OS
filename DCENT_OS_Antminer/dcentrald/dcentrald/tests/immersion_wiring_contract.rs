//! Immersion daemon-WIRING contract (Round-15 A3 follow-up).
//!
//! The five `[thermal.immersion]` tests in `src/config.rs` are RESOLVER
//! tests: they call `cfg.thermal.immersion.decide(true)` with a hard-coded
//! argument, so they cannot see what production actually passes
//!.
//! Nothing pinned the daemon's actual wiring — deleting the
//! `enable_immersion` call in `daemon.rs`, flipping the caller's
//! `platform_looks_air_cooled` choice, or dropping the fan-write
//! `immersion_active()` gates failed no test. This source contract extracts
//! the caller's actual choices from `src/daemon.rs` and pins them.
//!
//! NOTE (self-match trap, ):
//! this file pins a DIFFERENT file (`daemon.rs`), so the needles below cannot
//! be satisfied by this test's own source. Needles are kept as single exact
//! literals of the production lines.

const DAEMON_SRC: &str = include_str!("../src/daemon.rs");

/// The daemon must actually arm immersion on the production controller with
/// the production-captured config + platform choice — not a test-local pair.
#[test]
fn daemon_arms_immersion_on_the_production_controller() {
    assert!(
        DAEMON_SRC.contains(
            "controller.enable_immersion(&thermal_immersion_cfg, thermal_platform_looks_air_cooled);"
        ),
        "daemon.rs no longer calls enable_immersion with the captured config + \
         platform choice — the immersion capability would silently become an \
         orphan (config accepted, controller never armed). If the wiring was \
         intentionally moved, update this pin to the new call site."
    );
    assert!(
        DAEMON_SRC.contains("sup.enable_immersion("),
        "daemon.rs must also arm the thermal supervisor's immersion offset"
    );
    // The config the call consumes must be captured from the daemon's own
    // parsed config, not constructed ad hoc.
    assert!(
        DAEMON_SRC.contains("let thermal_immersion_cfg = self.config.thermal.immersion.clone();"),
        "daemon.rs no longer captures [thermal.immersion] from the parsed \
         config for the controller-arming call."
    );
}

/// The caller's extracted choice ( / R1 §4, H2): the daemon DERIVES
/// `platform_looks_air_cooled` from the effective declared cooling medium
/// (BoardDesc registry row) via `!fan_bypass_permitted(...)` — the
/// replacement for the former hard-coded `true`. Every registered row
/// declares `None` today (medium is a hashboard facet), so the derivation
/// still evaluates `true` for the whole shipping fleet: a bare
/// `[thermal.immersion] enabled = true` WITHOUT the explicit acknowledgement
/// keeps failing closed (RefusedAirCooled — fans stay managed). A blanket
/// flip to `false` remains impossible: only a per-board declared
/// external-loop medium (dcentrald_common::cooling_medium) can make the
/// derivation yield `false`, and even then the fan-bypass grant still
/// requires the operator `enabled` act inside `enable_immersion` (C8-F9).
#[test]
fn daemon_platform_choice_is_derived_from_declared_medium() {
    assert!(
        DAEMON_SRC.contains(
            "let thermal_platform_looks_air_cooled = !dcentrald_common::cooling_medium::fan_bypass_permitted("
        ),
        "daemon.rs must DERIVE platform_looks_air_cooled from the declared \
         cooling medium via fan_bypass_permitted (Wave 7 / R1 §4) — not \
         hard-code it. On the all-undeclared fleet the derivation yields \
         true, preserving the fail-closed RefusedAirCooled posture for a \
         bare enabled=true without the acknowledgement."
    );
    assert!(
        DAEMON_SRC.contains(".and_then(|desc| desc.cooling_medium);"),
        "the derivation must consult the BoardDesc registry row's declared \
         cooling_medium facet (never a substring guess on the board_target)."
    );
    // Behavioral half of the pin (not just source shape): for every medium
    // the registry can declare today the derivation must agree with the
    // fail-closed direction — undeclared and Air look air-cooled.
    use dcentrald_common::cooling_medium::{fan_bypass_permitted, CoolingMedium};
    for declared in [None, Some(CoolingMedium::Air)] {
        assert!(
            !fan_bypass_permitted(declared),
            "undeclared/Air must look air-cooled (fail-closed)"
        );
    }
    // And the declared-medium census: since the round-5 L-O wave-3
    // registration, EXACTLY the fifteen hydro PRODUCT rows declare Hydro
    // (each with its own held-bytes citation — see board_desc.rs's
    // only_the_fifteen_hydro_product_rows_declare_a_cooling_medium pin);
    // every other row stays undeclared, so the rest of the fleet still
    // derives air-cooled=true (byte-identical to the pre- hard-code).
    // On a hydro product row the derivation correctly yields FALSE — a
    // hydro platform does not look air-cooled — and the fan-bypass GRANT
    // still requires the operator `[thermal.immersion].enabled` act inside
    // `enable_immersion` (C8-F9's second half, unchanged).
    const HYDRO_PRODUCT_ROWS: &[&str] = &[
        "am1-s9-hydro",
        "am2-s19-hydro",
        "am2-t19-hydro",
        "am2-s19pro-hydro",
        "am2-s19pro-hydro-120",
        "am2-s19pro-plus-hydro",
        "am2-s19xp-hydro",
        "am2-s19xp-plus-hydro",
        "am2-s19exp-hydro",
        "am2-t19pro-hydro",
        "am2-s21-hydro",
        "am2-s21xp-hydro",
        "am2-s21xp-hydro-hv",
        "am2-s21plus-hydro",
        "am2-s21plus-hydro-hv",
        "am2-s21e-hydro",
        "am2-s21e-xp-hydro",
        "amlogic-s21ehydro",
        "cv1835-s21plus-hydro",
    ];
    const IMMERSION_PRODUCT_ROWS: &[&str] = &[
        "amlogic-s21imm",
        "amlogic-s21xpimm",
    ];
    for row in dcentrald_common::BoardDesc::all_registered() {
        if HYDRO_PRODUCT_ROWS.contains(&row.board_target) {
            assert_eq!(
                row.cooling_medium,
                Some(CoolingMedium::Hydro),
                "{}: the hydro product row must keep its Hydro declaration",
                row.board_target
            );
        } else if IMMERSION_PRODUCT_ROWS.contains(&row.board_target) {
            assert_eq!(
                row.cooling_medium,
                Some(CoolingMedium::Immersion),
                "{}: the immersion product row must declare Immersion",
                row.board_target
            );
        } else {
            assert!(
                row.cooling_medium.is_none(),
                "{}: a registered row declaring a medium is a registry change \
                 that must re-run this contract",
                row.board_target
            );
        }
    }
}

/// Both HAL fan-write arms (SetFanPwm + ThrottleAndFan) must stay gated on
/// `!controller.immersion_active()` — the daemon-side half of "no fan command
/// reaches hardware on an immersion rig".
#[test]
fn daemon_fan_writes_are_gated_on_immersion_active() {
    assert!(
        DAEMON_SRC.contains("let command_ordinary_fan = |pwm: u8| {\n                            if controller.immersion_active() { pwm } else { set_running_fan(pwm) }\n                        };"),
        "command_ordinary_fan immersion gate missing from daemon.rs"
    );
    let call_count = DAEMON_SRC
        .matches("command_ordinary_fan(")
        .count();
    assert!(
        call_count >= 2,
        "expected >= 2 fan-write arms routed through command_ordinary_fan() \
         in daemon.rs (SetFanPwm + ThrottleAndFan), found {call_count} — a \
         removed gate lets a fan command reach hardware while immersion is \
         active."
    );
}
