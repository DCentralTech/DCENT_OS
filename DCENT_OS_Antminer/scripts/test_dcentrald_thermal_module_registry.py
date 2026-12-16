#!/usr/bin/env python3
"""Pin the path-aware dcentrald-thermal registry and both complete profiles.

Ledger-of-record decision (wave-12 drift-repin, 2026-10-14): the thermal
ledger-of-record is the FROZEN 2026-08-05 campaign capability-ledger.json PLUS
the append-only chain of dated addendum files
(capability-ledger-addendum-<date>.json) beside it. The frozen campaign file
is retired evidence and is never edited (finding-9 laundering rule); modules
that need ledger rows after campaign close -- first the `liquid` module of
30935f4fb -- extend the addendum chain, and this test resolves ledger owners
against the composite truth. Future modules append new dated addenda; no
addendum row may shadow a frozen campaign id. Full decision record:

"""

from __future__ import annotations

import json
from pathlib import Path
import re
import unittest


REPO_ROOT = Path(__file__).resolve().parents[3]
DCENTOS_ROOT = REPO_ROOT / "projects" / "dcentos"
THERMAL_ROOT = DCENTOS_ROOT / "dcentrald" / "dcentrald-thermal"
REGISTRY_PATH = (
    DCENTOS_ROOT / "docs" / "architecture" / "dcentrald_thermal_module_registry.json"
)
CAMPAIGN_DIR = (
    REPO_ROOT / "docs" / "dev" / "2026-08-05-hardware-supremacy-campaign"
)
LEDGER_PATH = CAMPAIGN_DIR / "capability-ledger.json"
LEDGER_ADDENDA_GLOB = "capability-ledger-addendum-*.json"

# Library counts from the locked offline WP-17 runs on 2026-12-02.
# Only offgrid's ten tests require the default HAL feature.
EXPECTED_DEFAULT_COUNTS = {
    "battery": 0,
    "controller": 65,
    "cooling_switch": 19,
    "curtailment": 8,
    "die_calibration": 16,
    "heater": 4,
    "hydro_config": 6,
    "hydro_owner": 33,
    "immersion": 7,
    "liquid": 25,
    "offgrid": 10,
    "profiles": 21,
    "supervisor": 69,
}
EXPECTED_NO_DEFAULT_COUNTS = {
    **EXPECTED_DEFAULT_COUNTS,
    "offgrid": 0,
}


class DcentraldThermalModuleRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
        cls.modules = {row["module"]: row for row in cls.registry["modules"]}
        # Composite ledger-of-record: frozen campaign + append-only dated
        # addenda (date-ordered). An addendum id that shadows a frozen
        # campaign id is laundering and must fail here, not pass.
        ledger = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
        cls.ledger = {entry["id"]: entry for entry in ledger["entries"]}
        cls.addenda_ids: dict[str, str] = {}
        for addendum_path in sorted(CAMPAIGN_DIR.glob(LEDGER_ADDENDA_GLOB)):
            addendum = json.loads(addendum_path.read_text(encoding="utf-8"))
            for entry in addendum["entries"]:
                assert entry["id"] not in cls.ledger, (
                    f"{addendum_path.name} shadows frozen/earlier id {entry['id']}"
                )
                cls.addenda_ids[entry["id"]] = addendum_path.name
                cls.ledger[entry["id"]] = entry

    def test_registry_exactly_matches_declared_exports_and_hal_profile(self) -> None:
        lib_rs = (THERMAL_ROOT / "src" / "lib.rs").read_text(encoding="utf-8")
        manifest = (THERMAL_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        declared = set(re.findall(r"^pub mod ([A-Za-z0-9_]+);", lib_rs, re.M))
        self.assertEqual(declared, set(EXPECTED_DEFAULT_COUNTS))
        self.assertEqual(set(self.modules), declared)
        self.assertRegex(
            lib_rs,
            r'#\[cfg\(feature = "hal"\)\]\s+pub mod offgrid;',
        )
        self.assertRegex(manifest, r'(?m)^default = \["hal"\]$')
        self.assertEqual(self.modules["offgrid"]["required_feature"], "hal")

    def test_every_source_and_ledger_scope_exists_at_a_nonproduction_ceiling(
        self,
    ) -> None:
        for owner in self.modules["liquid"]["ledger_rows"]:
            with self.subTest(liquid_owner=owner):
                # Ledger-of-record decision: post-campaign owners resolve
                # through the dated addendum chain, never the frozen file.
                self.assertIn(owner, self.addenda_ids)
        for name, row in self.modules.items():
            with self.subTest(module=name):
                source = REPO_ROOT / row["source"]
                self.assertTrue(source.is_file(), source)
                self.assertTrue(row["ledger_rows"])
                self.assertGreaterEqual(len(row["authority_ceiling"]), 80)
                for owner in row["ledger_rows"]:
                    self.assertIn(owner, self.ledger)
                    self.assertIn(
                        self.ledger[owner]["status"],
                        {"experimental", "evidence-insufficient"},
                    )

    def test_default_and_hal_free_test_accounting_is_exact(self) -> None:
        self.assertEqual(
            {name: row["default_tests"] for name, row in self.modules.items()},
            EXPECTED_DEFAULT_COUNTS,
        )
        self.assertEqual(
            {name: row["no_default_tests"] for name, row in self.modules.items()},
            EXPECTED_NO_DEFAULT_COUNTS,
        )
        self.assertEqual(sum(EXPECTED_DEFAULT_COUNTS.values()), 283)
        self.assertEqual(sum(EXPECTED_NO_DEFAULT_COUNTS.values()), 273)
        self.assertEqual(self.registry["default_test_prefixes"], 12)
        self.assertEqual(self.registry["no_default_test_prefixes"], 11)
        self.assertEqual(self.registry["default_zero_test_prefixes"], ["battery"])
        self.assertEqual(self.registry["no_default_zero_test_prefixes"], ["battery"])
        self.assertEqual(self.registry["default_tests"], 283)
        self.assertEqual(self.registry["no_default_tests"], 273)
        self.assertEqual(self.registry["declared_public_modules"], 13)
        self.assertEqual(self.registry["default_enabled_modules"], 13)
        self.assertEqual(self.registry["hal_free_modules"], 12)
        self.assertEqual(sum(row["default_enabled"] for row in self.modules.values()), 13)
        self.assertEqual(
            self.registry["hal_only_test_prefixes"],
            [{"module": "offgrid", "feature": "hal", "tests": 10}],
        )

    def test_source_retains_high_risk_fail_closed_boundaries(self) -> None:
        sources = {
            name: (THERMAL_ROOT / "src" / f"{name}.rs").read_text(encoding="utf-8")
            for name in (
                "controller",
                "cooling_switch",
                "die_calibration",
                "immersion",
                "liquid",
                "offgrid",
                "supervisor",
            )
        }
        self.assertIn("home_tick_never_commands_pwm_above_cap", sources["controller"])
        self.assertIn(
            "immersion_on_still_fails_closed_on_stale_temp", sources["controller"]
        )
        self.assertIn(
            "guarantees the thermal supervisor can only ever trip EARLIER",
            sources["die_calibration"],
        )
        self.assertIn("EXPLICIT, default-OFF opt-in", sources["immersion"])
        self.assertIn(
            "cannot reconstruct or reset the cutoff gate", sources["liquid"]
        )
        self.assertIn(
            "No pump, GPIO polarity or fan-blast actuator exists here",
            sources["liquid"],
        )
        self.assertIn(
            "nan_bus_voltage_fails_closed_and_does_not_poison_ema", sources["offgrid"]
        )
        self.assertIn(
            "hydro_configured_non_finite_inlet_fails_closed", sources["supervisor"]
        )
        self.assertIn(
            "hydro_stale_feed_watchdog_fails_closed", sources["supervisor"]
        )
        self.assertIn(
            "air_never_auto_enters_external_loop", sources["cooling_switch"]
        )
        self.assertIn(
            "boot_restore_derives_air_managed_within_one_tick", sources["cooling_switch"]
        )

    def test_registry_keeps_software_actions_separate_from_physical_authority(
        self,
    ) -> None:
        self.assertEqual(self.registry["schema_version"], 1)
        self.assertEqual(self.registry["crate"], "dcentrald-thermal")
        ceiling = self.registry["authority_ceiling"]
        for needle in (
            "do not prove",
            "fresh sensors",
            "fan identity",
            "electrical cutoff",
            "authority to control physical hardware",
        ):
            self.assertIn(needle, ceiling)

    def test_workflow_and_aggregate_own_both_complete_profiles(self) -> None:
        workflow = (
            REPO_ROOT / ".github" / "workflows" / "dcentos-offline-gates.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("cargo test --locked -p dcentrald-thermal --lib", workflow)
        self.assertIn(
            "cargo test --locked -p dcentrald-thermal --lib --no-default-features",
            workflow,
        )
        aggregate = (DCENTOS_ROOT / "scripts" / "ci_offline_gates.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("scripts/test_dcentrald_thermal_module_registry.py -q", aggregate)
        campaign = (
            REPO_ROOT
            / "docs"
            / "dev"
            / "2026-08-05-hardware-supremacy-campaign"
            / "README.md"
        ).read_text(encoding="utf-8")
        self.assertIn("thermal-crate registry convergence", campaign)


if __name__ == "__main__":
    unittest.main()
