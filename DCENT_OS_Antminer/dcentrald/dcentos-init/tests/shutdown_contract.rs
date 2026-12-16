use std::{fs, path::Path, process::Command};

#[test]
fn stop_budget() {
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let board = project.join("br2_external_dcentos/board");
    let s82 = |target: &str| {
        fs::read_to_string(
            board
                .join(target)
                .join("rootfs-overlay/etc/init.d/S82dcentrald"),
        )
        .expect("read installed S82 variant")
    };
    let helper = fs::read_to_string(
        board.join("common/rootfs-overlay/usr/libexec/dcentos/dcentrald-process-identity.sh"),
    )
    .expect("read managed stop helper");
    assert_eq!(
        helper
            .matches("dcent_stop_pause_until \"$DCENT_STOP_RECEIPT_END\"")
            .count(),
        2,
        "child receipt and native wrapper must share one absolute wait deadline"
    );
    for target in [
        "zynq",
        "zynq/am2-s17plus",
        "zynq/am2-s17pro",
        "zynq/am2-t17",
        "zynq/am2-t17plus",
        "zynq/am2-s19pro",
        "zynq/am2-s19jpro",
    ] {
        let script = s82(target);
        let stop = script
            .split_once("\n    stop)")
            .unwrap()
            .1
            .split_once(";;")
            .unwrap()
            .0;
        assert!(stop.contains("dcent_stop_managed_session"), "{target} stop");
        assert!(
            stop.contains("30 5 30 || exit $?")
                || stop.contains("35 5 5 \"$DCENT_STOP_DEADLINE\" || exit $?"),
            "{target} must pass the covered legacy or current production tuple"
        );
    }
    let amlogic = s82("amlogic");
    let stop = amlogic.split_once("\n    stop)").unwrap().1.split_once(";;").unwrap().0;
    let grace_check = stop.find("! dcent_stop_in_budget || [ \"$DCENT_STOP_NOW\" -lt \"$GRACE_END\" ]").unwrap();
    assert!(stop.find("kill -TERM").unwrap() < grace_check);
    assert!(grace_check < stop.find("kill -9").unwrap());
    assert!(stop.contains("if child_identity_matches \"$CHILD_PID\" \"$CHILD_START_TICKS\"; then\n                dcent_stop_in_budget || exit 1\n                kill -9"));
    assert!(stop.contains("GRACE_END=$((DCENT_STOP_NOW + 3500))"));
    assert!(stop.contains("dcent_stop_pause_until \"$REAP_END\""));
    assert!(stop.contains("dcent_stop_in_budget || exit 1\n        rm -f \"$PIDFILE\" \"$CHILD_PIDFILE\""));
    let bb = s82("beaglebone/am3-bb-s19jpro");
    assert!(bb.contains("STOP_GRACE=2\n            STOP_REAP=1\n            STOP_RECEIPT=0"));
    assert!(
        bb.contains("STOP_GRACE=30\n            STOP_REAP=5\n            STOP_RECEIPT=30")
            || bb.contains("STOP_GRACE=35\n            STOP_REAP=5\n            STOP_RECEIPT=5")
    );
    let generic_bb = s82("beaglebone/am3-bb");
    let generic_stop = generic_bb
        .split_once("\n    stop)")
        .unwrap()
        .1
        .split_once(";;")
        .unwrap()
        .0;
    if generic_bb.contains("DCENT_RUNTIME_OWNER_POLICY=not-implemented-refusal") {
        assert!(generic_stop.contains("if pidof dcentrald"));
        assert!(generic_stop.contains("unverified process\""));
        assert!(generic_stop.contains("exit 1"));
        assert!(!generic_stop.contains("kill -"));
    } else {
        assert!(generic_stop.contains("dcent_stop_managed_session"));
    }

    let result = Command::new("sh")
        .arg(project.join("scripts/test_dcentrald_process_identity.sh"))
        .arg("--budget-only")
        .output()
        .expect("run unprivileged stop-budget cases");
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    for case in [
        "remaining-grace",
        "dispatch-delay",
        "clock-failure",
        "grace-floor",
        "late-kill-probe",
        "native-receipt",
        "late-terminal",
        "unrecorded-term",
    ] {
        assert_eq!(
            stdout
                .lines()
                .filter(|line| *line == format!("PASS: managed-stop budget {case}"))
                .count(),
            1
        );
    }
}

#[test]
fn meson_residual_grace_stays_bounded_after_custody_stop() {
    let source = include_str!("../src/main.rs")
        .split("#[cfg(test)]")
        .next()
        .unwrap();
    let shutdown = source.split_once("fn do_shutdown(").unwrap().1;
    let typed_stop = shutdown
        .find("run_init_scripts(\"stop\", service_posture)")
        .unwrap();
    let term = shutdown.find("libc::kill(-1, libc::SIGTERM)").unwrap();
    let kill = shutdown.find("libc::kill(-1, libc::SIGKILL)").unwrap();
    assert!(typed_stop < term && term < kill);
    assert!(
        shutdown[term..kill].contains("wait_for_residual_owner("),
        "after the typed stops, grant residual owners platform-bounded grace"
    );
    let custody = shutdown[typed_stop..term].rsplit_once("if custody {").unwrap().1;
    let wait_for_owner = custody.find("while published_daemon().is_some() || live_supervisor()").unwrap();
    let short_platform = custody.find("if !long_residual_grace(&compatible)").unwrap();
    let release = custody.find("WATCHDOG_RELEASE.get_or_init(Instant::now)").unwrap();
    let s13 = custody.find("let name = \"S13watchdog_custody\"").unwrap();
    let s13_stop = custody.find("execute_init_scripts(Path::new(INIT_D), &[name], \"stop\", false)").unwrap();
    assert!(short_platform < wait_for_owner && wait_for_owner < s13);
    assert!(s13 < release && release < s13_stop);
    let late_owner = shutdown[term..kill].split_once("if !long_residual_grace(&compatible)")
        .unwrap().1.split_once("child_wait::reap_detached()").unwrap().0;
    let cap = late_owner.find("WATCHDOG_RELEASE.get().is_some_and(|at| at.elapsed() >= Duration::from_secs(3))").unwrap();
    let sync = late_owner.find("libc::sync()").unwrap();
    let park = late_owner.find("loop { std::thread::park(); }").unwrap();
    assert!(cap < sync && sync < park);
    assert!(!late_owner.contains("libc::kill") && !late_owner.contains("unmount_all()"));
    let grace = source
        .split_once("fn wait_for_residual_owner(")
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    assert!(grace.contains("ordinary = Duration::from_secs(3)"));
    assert!(grace.contains("let extend = long_residual_grace(compatible)"));
    assert!(grace.contains("deadline.min(WATCHDOG_RELEASE.get().copied().unwrap_or_else(Instant::now) + ordinary)"));
    let platforms = source.split_once("fn long_residual_grace(").unwrap().1.split_once("\n}").unwrap().0;
    assert!(platforms.contains("matches!(soc, b\"xlnx,zynq-7000\" | b\"ti,am33xx\")"));
    assert!(grace.contains("while extend && Instant::now() < deadline && may_execute()"));
}

fn run_pid1_fixtures(scenarios: &[&str]) {
    let mut failures = Vec::new();
    for scenario in scenarios {
        let output = std::process::Command::new("/usr/bin/python3")
            .args(["-I", "-B", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/pid1_shutdown_fixture.py")])
            .arg(env!("CARGO_BIN_EXE_dcentos-init"))
            .arg(scenario)
            .env_clear()
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .output()
            .expect("launch the isolated PID 1 fixture");
        if !output.status.success() {
            let detail = format!("{scenario}: {}{}", String::from_utf8_lossy(&output.stdout),
                                 String::from_utf8_lossy(&output.stderr));
            // Only the verified orderly-exit behavioral failures may continue
            // to the next isolated scenario. Surface setup/containment failures immediately.
            assert_eq!(output.status.code(), Some(10), "{detail}");
            failures.push(detail);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
#[ignore = "real PID 1, requires release_root.sh and private Linux PID/mount namespaces"]
fn interrupted_start_settles_before_stop_pass() {
    run_pid1_fixtures(&["cooperative-reboot", "cooperative-poweroff"]);
}

#[test]
#[ignore = "real PID 1, requires release_root.sh and private Linux PID/mount namespaces"]
fn stop_never_overlaps_live_start_pid() {
    run_pid1_fixtures(&["resistant", "resistant-legacy", "writer"]);
}

#[test]
#[ignore = "real PID 1, requires release_root.sh and private Linux PID/mount namespaces"]
fn residual_owner_gets_remaining_grace() {
    run_pid1_fixtures(&["residual"]);
}

#[test]
#[ignore = "real PID 1, requires release_root.sh and private Linux PID/mount namespaces"]
fn failed_external_gate_gets_cleanup_only() {
    run_pid1_fixtures(&[
        "external-failed", "external-interrupted", "external-missing", "external-unsafe",
        "external-unspawned",
    ]);
}
