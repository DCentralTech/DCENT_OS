#!/usr/bin/env python3
"""Physical-record admission using ordinary files; never host MTD or fwtools."""
import importlib.util
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parent / 'lib/sysupgrade_s9_stock95.py'
spec = importlib.util.spec_from_file_location('stock95_candidate', SOURCE)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def bank(records, flag=1):
    body = b'\0'.join(records) + b'\0\0'
    body += b'\xff' * (0x20000 - 5 - len(body))
    return zlib.crc32(body).to_bytes(4, 'little') + bytes([flag]) + body


class Fixture(m.System):
    def __init__(self, root):
        super().__init__(root)
        self.cli = 'firmware=1\nmemo=before\n'
        self.calls = []
        for key, value in {'name': 'uboot_env', 'size': '524288',
                           'erasesize': '131072', 'writesize': '2048',
                           'type': 'nand', 'dev': '90:8'}.items():
            file = self.path('/sys/class/mtd/mtd4/' + key)
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(value + '\n')
        self.path('/dev').mkdir()
        self.save(bank([b'firmware=1', b'memo=before']))

    def node(self, name, dev, character=True):
        # Only device-node type is substituted; production read and parser run.
        m.require(name == 'mtd4' and dev == '90:8', 'foreign fake node')

    def save(self, first, second=None):
        self.path('/dev/mtd4').write_bytes(first + (first if second is None else second))

    def run(self, arguments):
        self.calls.append(arguments)
        m.require(arguments == ['fw_printenv', '-c', '/etc/fw_env.config'],
                  'unexpected or mutating command')
        return subprocess.CompletedProcess(arguments, 0, self.cli, '')


class RawInventory(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='stock95-env-records-')
        self.addCleanup(self.temp.cleanup)
        self.system = Fixture(Path(self.temp.name))

    def test_complete_cli_matches_physical_records(self):
        self.assertEqual(m.read_environment(self.system), self.system.cli.rstrip('\n'))

    def test_one_multiline_value_cannot_forge_recovery_key(self):
        forged = bank([b'memo=before\n' + m.RECOVERY_KEY.encode() + b'=' + m.RECOVERY_PARTITION.encode()])
        self.system.save(forged)
        with self.assertRaisesRegex(m.Refusal, 'inline LF/CR'):
            self.system.verify_recovery_env_pair()
        self.assertEqual(self.system.calls, [])

    def test_fake_operating_key_refuses_before_source_or_command(self):
        self.system.save(bank([b'memo=before\nfirmware=1']))
        with self.assertRaisesRegex(m.Refusal, 'inline LF/CR'):
            m.source_metadata(self.system, 'memo=before\nfirmware=1')
        self.assertEqual(self.system.calls, [])

    def test_raw_carriage_return_refuses(self):
        with self.assertRaisesRegex(m.Refusal, 'inline LF/CR'):
            m.raw_environment(bank([b'memo=before\rcarry']))

    def test_duplicate_nul_keys_refuse(self):
        with self.assertRaisesRegex(m.Refusal, 'duplicate'):
            m.raw_environment(bank([b'firmware=1', b'firmware=2']))

    def test_malformed_nul_record_refuses(self):
        with self.assertRaisesRegex(m.Refusal, 'malformed'):
            m.raw_environment(bank([b'firmware=1', b'bare']))

    def test_other_line_separators_remain_value_bytes(self):
        value = 'before\v\f\u0085\u2028\u2029after '
        self.assertEqual(m.raw_environment(bank([('memo=' + value).encode()])), {'memo': value})

    def test_empty_and_leading_space_values_preserved(self):
        self.assertEqual(m.raw_environment(bank([b'empty=', b'blank= \tvalue '])),
                         {'empty': '', 'blank': ' \tvalue '})

    def test_cli_inventory_absent_from_both_banks_refuses(self):
        self.system.cli += 'foreign=carry\n'
        with self.assertRaisesRegex(m.Refusal, 'differs from CRC-valid'):
            m.read_environment(self.system)

    def test_historical_one_invalid_bank_allowed_for_source(self):
        valid = bank([b'firmware=1', b'memo=before'])
        self.system.save(b'\xff' * 0x20000, valid)
        self.assertEqual(m.read_environment(self.system), self.system.cli.rstrip('\n'))

    def test_both_invalid_banks_refuse_default_cli(self):
        self.system.save(b'\xff' * 0x20000)
        with self.assertRaisesRegex(m.Refusal, 'differs from CRC-valid'):
            m.read_environment(self.system)

    def test_completed_recovery_requires_both_crc_valid(self):
        valid = bank([m.RECOVERY_KEY.encode() + b'=' + m.RECOVERY_PARTITION.encode()])
        self.system.save(valid, b'\xff' * 0x20000)
        with self.assertRaisesRegex(m.Refusal, 'CRC-valid'):
            self.system.verify_recovery_env_pair()

    def test_unselected_valid_multiline_bank_refuses(self):
        self.system.save(bank([b'firmware=1', b'memo=before']), bank([b'other=before\nshadow=carry']))
        with self.assertRaisesRegex(m.Refusal, 'inline LF/CR'):
            m.read_environment(self.system)

    def test_pair_change_across_cli_refuses(self):
        original = self.system.run
        def changed(arguments):
            result = original(arguments)
            self.system.save(bank([b'firmware=2']))
            return result
        with (patch.object(self.system, 'run', side_effect=changed),
              self.assertRaisesRegex(m.Refusal, 'changed during fw_printenv')):
            m.read_environment(self.system)

    def test_short_physical_bank_refuses(self):
        self.system.path('/dev/mtd4').write_bytes(b'\xff' * 0x20000)
        with self.assertRaisesRegex(m.Refusal, 'short physical'):
            m.read_environment(self.system)
        self.assertEqual(self.system.calls, [])

    def test_second_read_change_refuses(self):
        original = m.os.pread
        count = 0
        def changed(fd, size, offset):
            nonlocal count
            count += 1
            data = original(fd, size, offset)
            return data if count < 3 else b'X' + data[1:]
        with (patch.object(m.os, 'pread', side_effect=changed),
              self.assertRaisesRegex(m.Refusal, 'changed during read')):
            self.system.environment_pair()

    def test_valid_older_bank_cannot_supply_fresh_source_authority(self):
        self.system.save(bank([b'firmware=1', b'memo=before'], 1),
                         bank([b'firmware=1', b'memo=after'], 2))
        self.system.cli = 'firmware=1\nmemo=after\n'
        with self.assertRaisesRegex(m.Refusal, 'freshly selected raw inventory'):
            m.source_metadata(self.system, 'firmware=1\nmemo=before')
        self.assertEqual(self.system.calls, [['fw_printenv', '-c', '/etc/fw_env.config']])


if __name__ == '__main__':
    unittest.main(verbosity=2)
