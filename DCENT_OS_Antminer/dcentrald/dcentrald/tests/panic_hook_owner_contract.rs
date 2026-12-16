// SPDX-License-Identifier: GPL-3.0-or-later
//! Overlay this file alone on the release base. All inspected sources exist on
//! both revisions. Keep known RG-17 gaps visible when the F02 core is merged.
const MAIN: &str = include_str!("../src/main.rs");
const S17: &str = include_str!("../src/s17_native_runtime.rs");
const S17_DISPATCH: &str = include_str!("../src/s17_hybrid_mining.rs");
const BM1398: &str = include_str!("../src/s19_bm1398_native_mining.rs");

fn body<'a>(source: &'a str, start: &str) -> &'a str {
    let (before, tail) = source.split_once(start).unwrap();
    let prefix = before.rsplit('\n').next().unwrap();
    let indent = &prefix[..prefix.len() - prefix.trim_start().len()];
    tail.split_once(&format!("\n{indent}}}")).unwrap().0
}

fn statements(source: &str) -> Vec<&str> {
    source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .collect()
}

// Match production calls in order, skipping the line comments in these bodies.
fn in_order(source: &str, fragments: &[&str]) -> bool {
    let code = statements(source).join("\n");
    let mut rest = code.as_str();
    for fragment in fragments {
        let Some((_, after)) = rest.split_once(fragment) else {
            return false;
        };
        rest = after;
    }
    true
}

#[test]
fn panic_hook_covers_every_energizing_owner() {
    // New dispatch variants must be classified here, including delegates and
    // routes which have no local rail authority.
    assert_eq!(
        statements(body(MAIN, "enum RuntimeDispatchKind {")),
        [
            "Bm1396Native,",
            "Bm1391Native,",
            "C43Native,", // RG-17 gap: am1-s9se / am1-s9k
            "T9PlusNative,",
            "ZynqHydro,",
            "Cv1835Serial,",
            "Am3BeagleBone,",
            "StratumProxy,", // proxy: external power owner
            "Tap,",          // tap dispatches work, bosminer owns the rails
            "S19jHybrid,",
            "S17Hybrid,",
            "Serial,",         // NoPic/classic AML, BM1362 hybrid, BM1398 native
            "StockFpga,",      // parked dispatch, retain stock owner's backstop
            "StandardDaemon,", // RG-17 gap: am1-s9 / am1-s9i / am1-s9j
        ]
    );

    let hook = body(MAIN, "fn install_cut_hash_on_crash_panic_hook() {");
    let (cuts, diagnostics) = hook
        .split_once("dcentrald_api::diagnostics::record_panic(info);")
        .unwrap();
    // Compare the entire executable prefix. A string, comment, conditional,
    // duplicate or a callback moved below diagnostics cannot satisfy it.
    assert_eq!(
        statements(cuts),
        [
            "let previous = std::panic::take_hook();",
            "std::panic::set_hook(Box::new(move |info| {",
            "crate::s17_hybrid_mining::panic_teardown();",
            "crate::s19_bm1398_native_mining::panic_teardown();",
            "crate::s19j_hybrid_mining::panic_hook_best_effort_teardown();",
            "crate::serial_mining::nopic_panic_hook_best_effort_teardown();",
            "crate::am3_bb_mining::am3_bb_panic_hook_best_effort_teardown();",
            "crate::stock_mining::stock_fpga_panic_hook_best_effort_teardown();",
            "crate::bm1391_mining::panic_hook_best_effort_teardown();",
            "crate::bm1396_mining_work::runtime::panic_teardown();",
            "crate::zynq_hydro_mining::panic_teardown();",
            "crate::t9plus_bm1387_mining::panic_teardown();",
            "crate::serial_mining::cv1835::panic_teardown();",
        ]
    );
    assert_eq!(statements(diagnostics), ["previous(info);", "}));"]);

    for owner in [S17_DISPATCH, BM1398] {
        assert_eq!(
            statements(body(owner, "pub(crate) fn panic_teardown() {")),
            ["CRASH_CUT.panic_cut();"]
        );
    }
    assert!(in_order(
        body(S17, "async fn initialize(&mut self, shutdown:"),
        &[
            "set_psu_gpio(false)?;",
            "CRASH_CUT.arm(",
            "I2cMutationLabel::Energize",
            "self.pic(chain.profile.slot, 0x15, &[1], 2)?;",
            "set_psu_gpio(true)?;",
        ]
    ));
    assert!(in_order(
        body(BM1398, "pub(crate) async fn run("),
        &[
            "armed.require_armed(route)?;",
            "custody.power_control.cut_power_checked()?;",
            "CRASH_CUT.arm(",
            "custody.power_control.polarity.off_level(),",
            "start_bounded_by_firstlight(&mut runtime).await",
            "custody.terminal_power_off().await",
            ".disarm_and_join(",
            "CRASH_CUT.disarm_after_closeout();",
        ]
    ));
    assert!(in_order(
        body(S17, "pub(super) async fn run("),
        &[
            "CRASH_CUT.fence();",
            "set_psu_gpio(false).is_ok()",
            ".disarm_and_join(",
            "CRASH_CUT.disarm_after_closeout();",
        ]
    ));

    for (source, arm) in [
        (
            include_str!("../src/bm1396_mining.rs"),
            "let crash = custody::install(",
        ),
        (
            include_str!("../src/bm1391_mining.rs"),
            "let crash_guard = custody::install_crash_guard(",
        ),
        (
            include_str!("../src/am3_bb_mining.rs"),
            "pre_energize_try!(arm_am3_bb_teardown(",
        ),
        (
            include_str!("../src/stock_mining.rs"),
            "mark_stock_chain_energized(&STOCK_FPGA_ENERGIZED_CHAIN_MASK, chain_id);",
        ),
        (
            include_str!("../src/s19j_hybrid_mining.rs"),
            "arm_am2_teardown_params(&self.config)?;",
        ),
    ] {
        let production = source.split("\nmod tests {").next().unwrap();
        assert!(statements(production).contains(&arm));
    }
    let serial = include_str!("../src/serial_mining.rs");
    assert!(statements(body(
        serial,
        "pub fn nopic_panic_hook_best_effort_teardown() {"
    ))
    .contains(&"classic_aml_runtime::panic_teardown();"));
    let serial = serial.split_once("\nmod tests {").unwrap().0;
    assert!(statements(body(serial, "fn prepare_enable("))
        .contains(&"arm_nopic_teardown(fan_max_pwm);"));
    assert!(in_order(
        serial,
        &[
            "return crate::s19_bm1398_native_mining::run(",
            "crate::s19j_hybrid_mining::arm_am2_teardown_params(&self.config)"
        ]
    ));
    assert!(statements(body(S17_DISPATCH, "pub async fn run(mut self)"))
        .contains(&"native::run(self, safety).await"));
    let firstlight = include_str!("../src/firstlight_census.rs");
    assert!(in_order(
        firstlight,
        &[
            "crate::s19_bm1398_native_mining::run(",
            "S17HybridMiner::new("
        ]
    ));

    // These owners still energize, with no dedicated hook. The ordered registry
    // above deliberately requires review when either gap gains a callback.
    assert!(in_order(
        include_str!("../../dcentrald-common/src/bm1393_native.rs"),
        &["self.pic(chain, Bm1393PicCommand::Enable(true)).await"]
    ));
    assert!(in_order(
        include_str!("../src/daemon.rs"),
        &["match pic.cold_boot_init(initial_pic_val) {"]
    ));
    let ownership = include_str!("../../../docs/architecture/RUNTIME_HARDWARE_OWNERSHIP.md");
    for gap in ["am1-s9se, am1-s9k", "am1-s9, am1-s9i, am1-s9j"] {
        assert!(ownership
            .lines()
            .any(|row| row.contains(gap) && row.contains("RG-17 gap")));
    }

    // The Nano SDK uses a separate process tree. Keep its four participants
    // explicit alongside the daemon owners and retain the unresolved cutoff.
    let sdk = ownership.split_once("## Nano 3S SDK service").unwrap().1
        .split_once("\n## ").unwrap().0;
    for (process, duty) in [
        ("core_miner", "usable Stratum job lease"),
        ("asic_miner", "UART work"),
        ("mm_miner", "guardian"),
        ("dcent-cutoff", "exclusive lock"),
    ] {
        let name = format!("| `{process}` |");
        assert!(sdk.lines().any(|row| row.starts_with(&name) && row.contains(duty)));
    }
    assert!(sdk.contains("RG-17 remains open for N_MM1v1_X1/MM319"));
}
