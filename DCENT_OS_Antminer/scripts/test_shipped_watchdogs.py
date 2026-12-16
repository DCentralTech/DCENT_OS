#!/usr/bin/env python3
"""Every installed daemon profile must permit its mandatory watchdog owner."""
from pathlib import Path
import unittest

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


ROOT = Path(__file__).resolve().parents[1]


class ShippedWatchdogTests(unittest.TestCase):
    def test_every_installed_overlay_explicitly_enables_watchdog(self):
        profiles = sorted((ROOT / "br2_external_dcentos/board").glob(
            "**/rootfs-overlay/etc/dcentrald.toml"))
        self.assertGreaterEqual(len(profiles), 14, "shipped overlay inventory is missing")
        for profile in profiles:
            with self.subTest(profile=str(profile.relative_to(ROOT))):
                config = tomllib.loads(profile.read_text(encoding="utf-8"))
                self.assertIs(config.get("watchdog", {}).get("enabled"), True,
                              "native safety admission requires an armed watchdog")

    def test_clean_xil_override_cannot_disable_installed_watchdog(self):
        profile = ROOT / "dcentrald/configs/dcentrald_s19jpro_xil_baked_default.toml"
        config = tomllib.loads(profile.read_text(encoding="utf-8"))
        self.assertIs(config["watchdog"]["enabled"], True)
        self.assertIs(config["mining"]["enabled"], True)
        self.assertEqual(config["pool"]["url"], "")


if __name__ == "__main__":
    unittest.main()
