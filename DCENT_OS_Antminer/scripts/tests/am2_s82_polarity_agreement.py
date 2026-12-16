#!/usr/bin/env python3
"""Run shipped S82 safety branches against an offline raw-GPIO and custodian fixture."""

import re
import subprocess
import tempfile
from pathlib import Path

BOARD = Path(__file__).resolve().parents[2] / "br2_external_dcentos/board"
HELPER = "usr/libexec/dcentos/dcentrald-am2-power-cut.sh"
S82 = "rootfs-overlay/etc/init.d/S82dcentrald"
LAUNCHERS = {
    "am2-s17pro": "am2-s17p",
    "am2-s17plus": "am2-s17plus",
    "am2-t17": "am2-t17",
    "am2-t17plus": "am2-t17plus",
    "am2-s19jpro": "am2-s19j",
    "": "am2-s19j",
}


def fixture_path(root, source):
    # Change only absolute I/O paths. Both the old and new launchers use the same
    # kernel attributes and daemon entry point, including on the release base.
    return re.sub(
        r"/(?:etc|data|var/run|tmp|sys/class/gpio|usr/local/bin|usr/libexec/dcentos)/",
        lambda match: str(root) + match.group(),
        source,
    )


def write(root, path, content):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    return target


def setup(root):
    write(root, "etc/dcentos/platform", "zynq-bm3-am2\n")
    (root / "tmp").mkdir()
    (root / "var/run").mkdir(parents=True)
    daemon = write(root, "usr/local/bin/dcentrald", """#!/bin/sh
case "$1" in
    --am2-pwr-control-off-level)
        echo "query ${DCENT_AM2_PWR_CONTROL_ACTIVE_LOW:-0}:${DCENT_AM2_PWR_CONTROL_ACTIVE_HIGH:-0}" >> "$JOURNAL"
        printf '%b' "$REPLY"
        exit "$QUERY_RC" ;;
    --safe-off)
        echo "cut ${DCENT_AM2_PWR_CONTROL_ACTIVE_LOW:-0}:${DCENT_AM2_PWR_CONTROL_ACTIVE_HIGH:-0}" >> "$JOURNAL"
        exit "$CUT_RC" ;;
    *) exit 64 ;;
esac
""")
    daemon.chmod(0o755)
    write(root, "usr/libexec/dcentos/dcentrald-process-identity.sh",
          "dcent_dcentrald_may_execute() { return 1; }\n")
    write(root, "usr/libexec/dcentos/dcentrald-fan-custody.sh", """
dcent_fan_lock_acquire() { return 0; }
dcent_fan_lock_release() { return 0; }
dcent_fan_custodian_start_locked() {
    echo "pwm $2" >> "$JOURNAL"
    if [ -n "${DCENT_AM2_PWR_CONTROL_ACTIVE_LOW:-}${DCENT_AM2_PWR_CONTROL_ACTIVE_HIGH:-}" ]; then
        echo "fan inherited cut markers" >> "$JOURNAL"
    fi
}
""")
    source = BOARD / "common/rootfs-overlay" / HELPER
    if source.is_file():
        write(root, HELPER, source.read_text())


def check(root, launcher, *, reply="1\n", raw="1", mode="0", direction="out",
          markers=(), query_rc=0, cut_rc=0, missing_helper=False, expect_cut, quiet):
    script = write(root, "S82", fixture_path(root, (BOARD / "zynq" / launcher / S82).read_text()))
    write(root, "etc/dcentos/board_target", LAUNCHERS[launcher] + "\n")
    write(root, "sys/class/gpio/gpio907/value", raw + "\n")
    write(root, "sys/class/gpio/gpio907/direction", direction + "\n")
    write(root, "sys/class/gpio/gpio907/active_low", mode + "\n")
    journal = write(root, "journal", "")
    env = {"PATH": "/bin:/usr/bin", "JOURNAL": str(journal), "REPLY": reply,
           "QUERY_RC": str(query_rc), "CUT_RC": str(cut_rc)}
    env.update({"DCENT_AM2_PWR_CONTROL_ACTIVE_" + marker: "1" for marker in markers})
    result = subprocess.run(["sh", str(script), "safety"], env=env, capture_output=True, timeout=5)
    expected = ([] if missing_helper else ["query 0:0"]) + [
        "cut " + expect_cut, "pwm 10" if quiet else "pwm 30"]
    events = journal.read_text().splitlines()
    # Check the fan decision independently. The old launcher has a working
    # safety command and selects quiet fans while this fixture is still ON.
    pwm = [entry for entry in events if entry.startswith("pwm ")]
    assert pwm == [expected[-1]], (launcher, pwm, expected[-1], events)
    assert events == expected, (launcher, events, expected)
    assert result.returncode == (0 if quiet else 1), (launcher, result.returncode, result.stderr)


def check_report(root):
    # Exercise the report-only V5 function with the same daemon and GPIO.
    source = (BOARD / "zynq/rootfs-overlay/etc/init.d/S99verify").read_text()
    start = source.index("check_rail_gpio() {")
    end = source.index("\n}", start) + 2
    fragment = fixture_path(root, source[start:end])
    script = write(root, "v5", fragment + """
emit_check() { printf '%s %s %s\\n' "$1" "$2" "$3"; }
am2_management_only_quiet_idle() { return 1; }
PLATFORM=am2
check_rail_gpio
""")
    env = {"PATH": "/bin:/usr/bin", "JOURNAL": str(root / "journal"), "QUERY_RC": "0",
           "DAEMON": str(root / "usr/local/bin/dcentrald")}
    for reply, raw, expected in (("1", "0", "true gpio907 PWR_CONTROL asserted"),
                                 ("1", "1", "false gpio907 PWR_CONTROL de-asserted"),
                                 ("0", "0", "false gpio907 PWR_CONTROL de-asserted"),
                                 ("?", "0", "false gpio907 PWR_CONTROL recipe or raw output unproven")):
        write(root, "sys/class/gpio/gpio907/value", raw + "\n")
        write(root, "sys/class/gpio/gpio907/direction", "out\n")
        output = subprocess.check_output(["sh", str(script)], env={**env, "REPLY": reply}, text=True)
        assert output.startswith("V5 " + expected), (reply, raw, output)


def check_non_am2(root):
    # A missing AM2 helper must leave the generic AM1 response usable.
    write(root, "etc/dcentos/platform", "am1-s9\n")
    write(root, "etc/dcentos/board_target", "am1-s9\n")
    write(root, "bin/devmem", '#!/bin/sh\necho "fan $3" >> "$JOURNAL"\n').chmod(0o755)
    journal = write(root, "journal", "")
    env = {"PATH": f"{root}/bin:/bin:/usr/bin", "JOURNAL": str(journal), "CUT_RC": "0"}
    script = write(root, "S82", fixture_path(root, (BOARD / "zynq" / S82).read_text()))
    subprocess.run(["sh", str(script), "safety"], env=env, check=True, timeout=5)
    assert journal.read_text().splitlines() == ["cut 0:0", "fan 30", "fan 30"]


def main():
    with tempfile.TemporaryDirectory(prefix="wp15-s82-") as tmp:
        root = Path(tmp)
        setup(root)
        for launcher in LAUNCHERS:
            check(root, launcher, raw="0", markers=("LOW", "HIGH"), expect_cut="1:0", quiet=False)
            check(root, launcher, expect_cut="1:0", quiet=True)
            check(root, launcher, reply="", query_rc=2, markers=("HIGH",), expect_cut="0:0", quiet=False)
        # Both resolved raw polarities, including the zero case used by the
        # legacy generic launcher. A readback can never rescue a failed cut.
        check(root, "", reply="0\n", raw="0", expect_cut="0:1", quiet=True)
        check(root, "", cut_rc=1, expect_cut="1:0", quiet=False)
        for reply in ("", "ON", "1\n0\n", "1\n\n", r"1\000"):
            check(root, "am2-s19jpro", reply=reply, expect_cut="0:0", quiet=False)
        for invalid in (dict(raw="?"), dict(mode="1"), dict(direction="in"),
                        dict(raw="1\n"), dict(raw="1\x00"), dict(mode="0\n"), dict(direction="out\n")):
            check(root, "am2-s17pro", **invalid, expect_cut="1:0", quiet=False)
        check(root, "am2-s19jpro", reply="1\n", query_rc=1, expect_cut="0:0", quiet=False)
        check_report(root)
        (root / HELPER).unlink()
        check(root, "", markers=("LOW", "HIGH"), missing_helper=True, expect_cut="0:0", quiet=False)
        check_non_am2(root)
    print("PASS: am2_s82_polarity_agreement")
    print("PASS")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as failure:
        print(failure)
        print("FAIL: am2_s82_polarity_agreement")
        raise SystemExit(1)
