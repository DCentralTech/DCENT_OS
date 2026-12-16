# SPDX-License-Identifier: GPL-3.0-only
"""Regression checks for exact UMC runtime evidence composition."""

import unittest
from copy import deepcopy

from audit_epic_umc_runtime import _check_observation, _expectations


class RuntimeEvidenceTests(unittest.TestCase):
    def setUp(self):
        source = {"sku": "A3HB70601", "provenance": "desk_jig_db_experimental", "chip": {"name": "BM1370", "chip_id": 4976},
                  "chain": {"chips_per_chain": 65, "chains_per_unit": 3},
                  "board_sensors": [{"device": "LM75A", "i2c_addr": 0x48, "index": 0}], "ctrl_board_sensors": [],
                  "switch_sensors": [{"device": "LM75A", "i2c_addr": 0x4C, "index": index} for index in range(4)]}
        audit = {"rows": [{"controller": "epic-antminer-umc", "model_key": "s21pro", "model": "S21 Pro",
                           "competitor_hashboard_ids": ["A3HB70601", "unmatched"]}]}
        self.groups = _expectations(audit, [source])
        self.observation = {**self.groups[0]["hashboards"][0], "model_key": "s21pro"}

    def test_switched_sensor_address_still_represents_four_positions(self):
        self.assertTrue(_check_observation(self.groups, self.observation)["matches_offline_expectations"])
        collapsed = deepcopy(self.observation)
        collapsed["sensor_banks"]["switch_sensors"] = collapsed["sensor_banks"]["switch_sensors"][:1]
        result = _check_observation(self.groups, collapsed)
        self.assertFalse(result["matches_offline_expectations"])
        self.assertEqual(result["mismatched_fields"], ["switch_sensors"])

    def test_model_and_board_identity_must_be_joined(self):
        self.assertEqual(self.groups[0]["hashboard_ids_without_descriptors"], ["unmatched"])
        with self.assertRaisesRegex(ValueError, "listed together"):
            _check_observation(self.groups, dict(self.observation, model_key="s21xp"))


if __name__ == "__main__":
    unittest.main()
