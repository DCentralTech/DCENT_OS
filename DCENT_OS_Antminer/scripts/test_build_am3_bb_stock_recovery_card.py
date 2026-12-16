# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed BBCtrl stock archive roles without starting vendor code."""

import tempfile
import unittest
import zipfile
from pathlib import Path

import build_am3_bb_stock_recovery_card as card

STOCK = (Path(__file__).resolve().parents[3]
         / "vendor-inputs/firmware-archive/vnish-farm-2026-05-01/stock/x19")
PROFILES = {
    "am3-bb-s19j": ("S19j", "s19j/Antminer-S19j-Release-sd2nand-BBCtrl-20210622.zip"),
    "am3-bb-s19jpro": ("S19j-P", "s19jpro/Antminer-S19j-Pro-Release-sd2nand-BBCtrl-20210622.zip"),
    "am3-bb-s19j-plus": ("S19j+", "s19j-plus/Antminer-S19j+-Release-sd2nand-BBCtrl-2022-12262043.zip"),
}


class StockSignatureTests(unittest.TestCase):
    def roles(self, target):
        source = STOCK / PROFILES[target][1]
        if not source.is_file():
            self.skipTest(f"held stock recovery ZIP missing for {target}")
        with zipfile.ZipFile(source) as archive:
            return {entry.filename: archive.read(entry) for entry in archive.infolist() if not entry.is_dir()}

    def test_authenticates_exact_model_fields_and_all_three_stock_signature_chains(self):
        for target, (label, _) in PROFILES.items():
            with self.subTest(target=target), tempfile.TemporaryDirectory() as directory:
                result = card.verify_stock_signatures(target, self.roles(target), Path(directory))
                self.assertEqual(result["bmu_model"], label)
                self.assertTrue(result["bmu_master_signature_verified"])
                self.assertEqual(len(result["bmu_verified_components"]), 6)
                self.assertEqual(len(result["outer_detached_signatures_verified"]), 4)

    def test_refuses_the_genuine_pro_bmu_with_shared_outer_roles(self):
        roles = self.roles("am3-bb-s19j-plus")
        roles["bin/update.bmu"] = self.roles("am3-bb-s19jpro")["bin/update.bmu"]
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(ValueError, "BMU model"):
            card.verify_stock_signatures("am3-bb-s19j-plus", roles, Path(directory))

    def test_refuses_the_other_genuine_s19j_plus_bbctrl_variant(self):
        from dcent_toolbox.bmu import parse_bmu

        source = STOCK / "s19j-plus/Antminer-S19j+-merge-release-20221226013227.bmu"
        if not source.is_file():
            self.skipTest("held S19j+ merged stock BMU missing")
        sibling = next(row for row in parse_bmu(source).partitions if row.variant_name == "BBCtrl_BHB42XXX")
        roles = self.roles("am3-bb-s19j-plus")
        with source.open("rb") as merged:
            merged.seek(sibling.bmu_offset)
            roles["bin/update.bmu"] = merged.read(sibling.part_size)
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(ValueError, "BMU model"):
            card.verify_stock_signatures("am3-bb-s19j-plus", roles, Path(directory))

    def test_refuses_a_changed_signed_outer_role_for_the_exact_plus_bmu(self):
        roles = self.roles("am3-bb-s19j-plus")
        roles["devicetree.dtb"] += b"\0"
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(ValueError, "detached signature differs"):
            card.verify_stock_signatures("am3-bb-s19j-plus", roles, Path(directory))


if __name__ == "__main__":
    unittest.main()
