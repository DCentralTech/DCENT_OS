#!/usr/bin/env python3
"""Pin the S13watchdog_custody boot-custody init script (B-02 fix wave 1).

Static source-contract test in the house style of the other overlay-script
pins (see test_dcentrald_crash_restart_policy.sh, test_busybox_applet_coverage.py).
The Rust side of the shared law (marker paths, timing policy, the daemon's
handoff-routed open) is pinned by
dcentrald-common/src/init_watchdog_custody.rs; this file pins what only the
desk tree can see as a whole: POSIX parseability, the executable bit, LF-only
bytes, per-family busybox applet availability for the feeder, and that every
product defconfig actually ships the common overlay that carries the script.
"""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DCENTOS_ROOT = REPO_ROOT / "projects" / "dcentos"
BR2_EXTERNAL = DCENTOS_ROOT / "br2_external_dcentos"
CONFIGS_DIR = BR2_EXTERNAL / "configs"
BOARD_DIR = BR2_EXTERNAL / "board"
SCRIPT = BOARD_DIR / "common" / "rootfs-overlay" / "etc" / "init.d" / "S13watchdog_custody"
ZYNQ_BUSYBOX = BOARD_DIR / "zynq" / "busybox.config"
NATIVE_SD_BUSYBOX = BOARD_DIR / "zynq" / "native-sd" / "busybox.config"
BUILDROOT_DEFAULT_BUSYBOX = DCENTOS_ROOT / "buildroot" / "package" / "busybox" / "busybox.config"
COMMON_MODULE = (
    DCENTOS_ROOT / "dcentrald" / "dcentrald-common" / "src" / "init_watchdog_custody.rs"
)
DAEMON_SOURCE = DCENTOS_ROOT / "dcentrald" / "dcentrald" / "src" / "daemon.rs"


class WatchdogCustodyInitScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = SCRIPT.read_text(encoding="utf-8")

    def test_script_is_present_executable_posix_and_lf_only(self):
        self.assertTrue(SCRIPT.is_file(), f"missing {SCRIPT}")
        self.assertTrue(SCRIPT.stat().st_mode & 0o111, "the overlay script must carry the exec bit")
        self.assertNotIn("\r", self.text, "overlay scripts are LF-only")
        self.assertTrue(self.text.startswith("#!/bin/sh"))
        result = subprocess.run(
            ["sh", "-n", str(SCRIPT)], capture_output=True, text=True
        )
        self.assertEqual(
            result.returncode,
            0,
            f"S13watchdog_custody must parse under POSIX sh: {result.stderr}",
        )

    def test_guarded_no_op_without_a_watchdog_device(self):
        # The existence guard is a character-device test on the real node and
        # the no-op exit text names the management-image case.
        self.assertIn("[ -c /dev/watchdog ] && return 0", self.text)
        self.assertIn("if ! dcent_watchdog_node_ready; then", self.text)
        self.assertIn("no /dev/watchdog device; boot-time watchdog custody not assumed", self.text)

    def test_ordering_pin_runs_before_every_mining_surface_script(self):
        name = SCRIPT.name
        self.assertTrue(name.startswith("S13"), name)
        overlays = sorted(
            {*(BOARD_DIR / "zynq" / "rootfs-overlay" / "etc" / "init.d").iterdir()}
            | {*(BOARD_DIR / "amlogic" / "rootfs-overlay" / "etc" / "init.d").iterdir()}
            | {*(BOARD_DIR / "beaglebone" / "am3-bb" / "rootfs-overlay" / "etc" / "init.d").iterdir()}
        )
        later = [entry.name for entry in overlays if entry.name > name]
        for required in ("S82dcentrald", "S99upgrade"):
            self.assertIn(
                required, later, f"{name} must sort before {required} in the SysV pass"
            )
        self.assertLess(name, "S15pic_boot")

    def test_handoff_markers_cross_match_the_rust_constants(self):
        module = COMMON_MODULE.read_text(encoding="utf-8")
        marker = 'pub const CUSTODY_MARKER_DIR: &str = "'
        self.assertIn(marker, module, "Rust constant CUSTODY_MARKER_DIR drifted shape")
        custody_dir = module.split(marker)[1].split('";')[0]
        self.assertIn(
            f'CUSTODY_DIR="{custody_dir}"',
            self.text,
            f"script CUSTODY_DIR must equal the Rust CUSTODY_MARKER_DIR ({custody_dir})",
        )
        for constant, shell_assignment in (
            ("HANDOFF_REQUEST_MARKER", "HANDOFF_REQUEST"),
            ("OWNER_MARKER", "OWNER_MARKER"),
        ):
            literal = f'pub const {constant}: &str = "'
            self.assertIn(literal, module, f"Rust constant {constant} drifted shape")
            value = module.split(literal)[1].split('";')[0]
            basename = value.rsplit("/", 1)[1]
            self.assertIn(
                f'{shell_assignment}="$CUSTODY_DIR/{basename}"',
                self.text,
                f"script {shell_assignment} must compose the Rust {constant} ({value})",
            )

    def test_feeder_is_the_busybox_applet_with_a_documented_fallback(self):
        self.assertIn("command -v watchdog >/dev/null 2>&1", self.text)
        self.assertIn('watchdog -T "$CUSTODY_TIMEOUT_S" -t "$CUSTODY_FEED_INTERVAL_S"', self.text)
        self.assertIn("-F /dev/watchdog", self.text)
        # The degraded fallback exists and documents its jitter + the
        # driver-default-timeout limitation.
        self.assertIn("exec 3>/dev/watchdog", self.text)
        self.assertIn("printf '\\000' >&3", self.text)
        self.assertIn("DEGRADED: busybox watchdog applet absent", self.text)

    def test_feeder_death_is_sigkill_only(self):
        self.assertIn('kill -9 "$(cat "$FEEDER_PIDFILE" 2>/dev/null)"', self.text)
        for forbidden in ("kill -TERM", "kill -s TERM", "kill -15"):
            self.assertNotIn(forbidden, self.text)
        self.assertIn("no magic close written", self.text)

    def test_zynq_family_pins_the_watchdog_applet(self):
        self.assertIn("CONFIG_WATCHDOG=y", ZYNQ_BUSYBOX.read_text(encoding="utf-8"))
        self.assertIn("CONFIG_WATCHDOG=y", NATIVE_SD_BUSYBOX.read_text(encoding="utf-8"))

    def test_default_busybox_families_ship_the_applet_at_the_pinned_buildroot(self):
        # Families that do not override BR2_PACKAGE_BUSYBOX_CONFIG (the whole
        # amlogic-aarch64 family and both am3-bb defconfigs) inherit the
        # Buildroot default config; the pinned Buildroot commit must keep the
        # watchdog applet on so the primary feeder exists there too.
        default = BUILDROOT_DEFAULT_BUSYBOX.read_text(encoding="utf-8")
        self.assertIn("CONFIG_WATCHDOG=y", default)

    def test_every_product_defconfig_installs_the_common_overlay_first(self):
        defconfigs = sorted(CONFIGS_DIR.glob("*_defconfig"))
        self.assertTrue(defconfigs)
        for defconfig in defconfigs:
            text = defconfig.read_text(encoding="utf-8")
            overlays = [
                line.split("=", 1)[1].strip().strip('"')
                for line in text.splitlines()
                if line.startswith("BR2_ROOTFS_OVERLAY=")
            ]
            if not overlays:
                continue
            self.assertTrue(
                overlays[0].startswith("$(BR2_EXTERNAL_DCENTOS_PATH)/board/common/rootfs-overlay"),
                f"{defconfig.name} must install the common overlay first",
            )

    def test_daemon_routes_the_admission_open_through_the_handoff(self):
        daemon = DAEMON_SOURCE.read_text(encoding="utf-8")
        self.assertIn("fn open_watchdog_with_custody_handoff", daemon)
        self.assertIn("open_watchdog_with_custody_handoff()", daemon)
        self.assertIn("libc::EBUSY", daemon)


if __name__ == "__main__":
    unittest.main()
