#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline metadata and snapshot regressions; no device access."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import cv1835_pwm_discovery as discovery


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'sys'
        self.tree = self.root / 'firmware/devicetree/base'
        self.tree.mkdir(parents=True)
        for name in ('#address-cells', '#size-cells'):
            (self.tree / name).write_bytes((2).to_bytes(4, 'big'))

    def node(self, address):
        path = self.tree / ('pwm@' + format(address, 'x'))
        path.mkdir(exist_ok=True)
        (path / 'compatible').write_bytes(b'cvitek,cvi-pwm\0')
        (path / 'reg').write_bytes(address.to_bytes(8, 'big') + (4096).to_bytes(8, 'big'))
        (path / '#pwm-cells').write_bytes((discovery.RESOURCES.index(address) + 1).to_bytes(4, 'big'))
        return path

    def chip(self, index, address):
        node = self.node(address)
        device = self.root / 'devices/platform' / format(address, 'x')
        path = device / ('pwm/pwmchip' + str(index))
        path.mkdir(parents=True)
        (path / 'npwm').write_text('4\n')
        (path / 'device').symlink_to('../..')
        (device / 'of_node').symlink_to(node)
        (self.root / 'class/pwm').mkdir(parents=True, exist_ok=True)
        (self.root / 'class/pwm' / path.name).symlink_to(path)
        return path

    def snapshot(self, tach_selector=2, upper=0):
        data = bytearray(4096)
        for index, (_, offset, _, selector, _) in enumerate(discovery.PADS):
            value = selector if index < 2 else tach_selector if index < 6 else 3
            data[offset:offset + 4] = (upper | value).to_bytes(4, 'little')
        path = Path(self.temporary.name) / 'pads.bin'
        path.write_bytes(data)
        return path, hashlib.sha256(data).hexdigest()

    def test_resource_identity_survives_changed_global_indices(self):
        self.chip(71, 0x03062000)
        self.chip(101, 0x03063000)
        result = discovery.discover(self.root)
        self.assertEqual(len(result['routes']), 6)
        output = [r for r in result['routes'] if r['address'] == '0x3062000']
        self.assertEqual([r['local_channel'] for r in output], [0, 1])
        self.assertTrue(all(r['sysfs_path'].endswith('pwmchip71') for r in output))
        self.assertFalse(result['runtime_admission'])
        self.assertEqual([r['pwm_cells'] for r in result['registered']], [4, 3])

    def test_exported_channel_reads_state_without_exporting_other_channels(self):
        chip = self.chip(600, 0x03062000)
        channel = chip / 'pwm1'
        channel.mkdir()
        for name, value in [('period', '1000000'), ('duty_cycle', '500000'), ('enable', '1')]:
            (channel / name).write_text(value)
        before = sorted(str(p.relative_to(self.root)) for p in self.root.rglob('*'))
        result = discovery.discover(self.root)
        after = sorted(str(p.relative_to(self.root)) for p in self.root.rglob('*'))
        self.assertEqual(before, after)
        states = result['registered'][0]['channels']
        self.assertFalse(states[0]['exported'])
        self.assertNotIn('state', states[0])
        self.assertEqual(states[1]['state']['enable'], 1)

    def test_absence_and_deferred_probe_are_actionable(self):
        self.node(0x03062000)
        debug = self.root / 'kernel/debug'
        debug.mkdir(parents=True)
        (debug / 'devices_deferred').write_text('3062000.pwm\tclock provider not ready\n')
        result = discovery.discover(self.root)
        self.assertEqual(result['routes'], [])
        self.assertEqual(len(result['declared']), 1)
        self.assertIn('clock provider', result['deferred_probe_metadata'])
        self.assertIn('provider not registered', {r.get('state') for r in result['diagnostics']})

    def test_duplicate_registration_does_not_choose_first(self):
        self.chip(8, 0x03062000)
        # A second class entry for the same provider/resource is ambiguous.
        (self.root / 'class/pwm/pwmchip200').symlink_to(self.root / 'class/pwm/pwmchip8')
        result = discovery.discover(self.root)
        self.assertEqual(result['routes'], [])
        self.assertIn('ambiguous provider registration', {r.get('state') for r in result['diagnostics']})

    def test_wrong_compatible_and_npwm_do_not_create_routes(self):
        first = self.chip(8, 0x03062000)
        (first / 'npwm').write_text('16')
        second = self.chip(12, 0x03063000)
        (second / 'device/of_node/compatible').write_bytes(b'cvitek,cv181x-pwm\0')
        result = discovery.discover(self.root)
        self.assertEqual(result['registered'], [])
        self.assertEqual(result['routes'], [])

    def test_malformed_or_disabled_dt_is_not_an_active_route(self):
        chip = self.chip(9, 0x03062000)
        (chip / 'device/of_node/status').write_bytes(b'disabled\0')
        self.assertEqual(discovery.discover(self.root)['routes'], [])
        (chip / 'device/of_node/reg').write_bytes(b'bad')
        result = discovery.discover(self.root)
        self.assertEqual(result['registered'], [])
        self.assertTrue(any('tuple' in d.get('error', '') for d in result['diagnostics']))

    def test_escape_and_nonregular_files_are_not_opened_as_metadata(self):
        outside = Path(self.temporary.name) / 'outside'
        outside.write_bytes(b'secret')
        (self.root / 'escape').symlink_to(outside)
        with self.assertRaisesRegex(ValueError, 'escapes'):
            discovery.regular_bytes(self.root / 'escape', 128, self.root.resolve())
        fifo = self.root / 'fifo'
        os.mkfifo(fifo)
        with self.assertRaisesRegex(ValueError, 'regular'):
            discovery.regular_bytes(fifo, 128, self.root.resolve())

    def test_snapshot_preserves_upper_bits_and_never_establishes_initial_state(self):
        path, digest = self.snapshot(upper=0xa5000000)
        result = discovery.interpret_snapshot(path, digest, discovery.PINMUX_BASE, 'little')
        self.assertTrue(result['output_pad_selectors_match_stock'])
        self.assertEqual(result['tach_selector_policy'], 'stock PWM tach selectors')
        self.assertEqual(result['pads'][0]['upper_bits_uninterpreted'], '0xa5000000')
        self.assertIn('unknown', result['pwm_oe_r44_polarity_reset_state'])
        self.assertFalse(result['runtime_admission'])

    def test_braiins_gpio_and_mixed_tach_policies(self):
        path, digest = self.snapshot(tach_selector=3)
        result = discovery.interpret_snapshot(path, digest, discovery.PINMUX_BASE, 'little')
        self.assertEqual(result['tach_selector_policy'], 'Braiins GPIO tach selectors')
        data = bytearray(path.read_bytes())
        data[0xa8:0xac] = (2).to_bytes(4, 'little')
        path.write_bytes(data)
        result = discovery.interpret_snapshot(path, hashlib.sha256(data).hexdigest(), discovery.PINMUX_BASE, 'little')
        self.assertEqual(result['tach_selector_policy'], 'mixed/other tach selectors')

    def test_snapshot_contract_rejects_wrong_metadata_lengths_and_hash(self):
        path, digest = self.snapshot()
        for base, endian, expected in [(0, 'little', digest), (discovery.PINMUX_BASE, 'big', digest),
                                       (discovery.PINMUX_BASE, 'little', '0' * 64),
                                       (discovery.PINMUX_BASE, 'little', None)]:
            with self.subTest(base=base, endian=endian, digest=expected), self.assertRaises(ValueError):
                discovery.interpret_snapshot(path, expected, base, endian)
        for count in (0, 4095, 4097):
            path.write_bytes(b'\0' * count)
            with self.assertRaises(ValueError):
                discovery.interpret_snapshot(path, hashlib.sha256(path.read_bytes()).hexdigest(), discovery.PINMUX_BASE, 'little')

    def test_cli_accepts_pinned_snapshot_and_rejects_missing_metadata(self):
        path, digest = self.snapshot()
        script = Path(discovery.__file__)
        base = [sys.executable, str(script), '--sysfs-root', str(self.root), '--pad-snapshot', str(path)]
        rejected = subprocess.run(base, capture_output=True, check=False, text=True)
        self.assertEqual(rejected.returncode, 2)
        self.assertEqual(rejected.stdout, '')
        passed = subprocess.run(base + ['--pad-snapshot-base', '0x03001000', '--pad-snapshot-endian', 'little',
                                        '--pad-snapshot-sha256', digest], capture_output=True, check=False, text=True)
        self.assertEqual(passed.returncode, 0, passed.stderr)
        self.assertFalse(json.loads(passed.stdout)['runtime_admission'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
