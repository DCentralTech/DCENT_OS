"""Public fixed-width native command controls; no firmware/MMIO execution."""
import re
import unittest

from classic_aml_entry import prepare_native_boot as native
from classic_aml_entry import native_fdt


class NativeHalfwordTest(unittest.TestCase):
    def test_entire_dynamic_preload_range_maps_to_the_same_disjoint_pool(self):
        commands = native.memory_preflight()
        self.assertEqual(commands[:3], ['itest.w *0xff80024c == 0x0 &&',
                                        'itest.w *0xff80024e -ge 0xc00 &&',
                                        'itest.w *0xff80024e -le 0x1000 &&'])
        self.assertEqual(commands[3:], native.itest_u32(0xff800254, 0x05000000))
        for kib in range(0xc00, 0x1001):
            # This finite admission domain is exhaustive, not a sampled tuple.
            result = native_fdt.reservation_ranges(kib << 16, 0x5000000, 0)
            self.assertEqual(result['spans'], {'secmon_pool': (0x5000000, 0x5400000),
                                               'ramoops': (0x7400000, 0x7500000)})
            native_fdt.require_disjoint_payloads(result, {
                'kernel': (0x1080000, 0x1fab000), 'fdt-work': (0x56a2000, 0x56ad000),
                'initrd-header-probe': (0x57abfc0, 0x7400000),
                'guard': (0x7800000, 0x7810000), 'crc': (0x781f000, 0x781f004),
                'boot-environment': (native.BOOT_ENV_ADDRESS, native.BOOT_ENV_READBACK_CRC + 4),
                'script': (0x7c00000, 0x7c10000)})

    def test_two_reads_cover_only_the_four_le_bytes_with_arbitrary_neighbors(self):
        address = 0x0781f000
        for value in (0, 1, 0x12345678, 0x80000000, 0xffffffff):
            lines = native.itest_u32(address, value)
            parsed = [re.fullmatch(r"itest.w \*0x([0-9a-f]+) == 0x([0-9a-f]+) &&", line)
                      for line in lines]
            self.assertTrue(all(parsed))
            reads = [(int(row[1], 16) - address, int(row[2], 16)) for row in parsed]
            self.assertEqual([offset for offset, _ in reads], [0, 2])
            for following in (bytes(4), b"\xff" * 4, b"\x12\x34\x56\x78"):
                raw = value.to_bytes(4, 'little') + following
                self.assertTrue(all(int.from_bytes(raw[offset:offset + 2], 'little') == expected
                                    for offset, expected in reads))
                for byte in range(4):
                    changed = bytearray(raw)
                    changed[byte] ^= 1
                    self.assertFalse(all(int.from_bytes(changed[offset:offset + 2], 'little') == expected
                                         for offset, expected in reads))

    def test_aligned_u32_bounds_refuse_foreign_width_and_aliased_types(self):
        for address, value in ((0, 0), (1, 0), (0xffffffff, 0), (0xfffffffe, 0),
                               (0x7800000, -1), (0x7800000, 2**32), (True, 0),
                               (0x7800000, True)):
            with self.subTest(address=address, value=value), self.assertRaises(ValueError):
                native.itest_u32(address, value)


if __name__ == '__main__':
    unittest.main()
