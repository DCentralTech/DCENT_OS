"""Public deterministic native-FDT/decoder controls, with real libfdt consumers."""
import copy
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from classic_aml_entry import native_fdt as native


def cells(*values):
    return struct.pack('>' + 'I' * len(values), *values)


def fixture():
    # A minimal authored tree with the actual source node/property contracts.
    return {'/': {'#address-cells': cells(2), '#size-cells': cells(2)},
            '/reserved-memory': {'#address-cells': cells(2), '#size-cells': cells(2), 'ranges': b''},
            '/reserved-memory/secmon_reserved': {
                'compatible': b'shared-dma-pool\0', 'reusable': b'', 'size': cells(0, 0x400000),
                'alignment': cells(0, 0x400000), 'alloc-ranges': cells(0, 0x5000000, 0, 0x400000),
                'phandle': cells(8)},
            '/reserved-memory/secos@5300000': {
                'compatible': b'amlogic, aml_secos_memory\0', 'reg': cells(0, 0x5300000, 0, 0x2000000),
                'status': b'disabled\0', 'no-map': b''},
            '/reserved-memory/ramoops@7400000': {
                'compatible': b'ramoops\0', 'reg': cells(0, 0x7400000, 0, 0x100000)},
            '/secmon': {'compatible': b'amlogic, secmon\0', 'memory-region': cells(8),
                        'reserve_mem_size': cells(0x300000)},
            '/memory': {'device_type': b'memory\0', 'reg': cells(0, 0, 0, 0x40000000)}}


class NativeFdtTest(unittest.TestCase):
    def test_two_names_change_and_all_property_bytes_and_phandles_survive(self):
        source = fixture()
        before = copy.deepcopy(source)
        result = native.resident_nodes(source)
        self.assertEqual(source, before)
        self.assertEqual(len(result), len(source))
        for name, props in source.items():
            self.assertEqual(result[native.RENAMES.get(name, name)], props)
        self.assertIn('/reserved-memory/ramoops@7400000', result)
        self.assertNotIn('/reserved-memory/ramoops', result)
        self.assertEqual(result['/secmon']['memory-region'],
                         result['/reserved-memory/linux,secmon']['phandle'])
        for change in ('duplicate', 'compatible', 'link', 'child'):
            bad = fixture()
            if change == 'duplicate':
                bad['/reserved-memory/linux,secmon'] = {}
            elif change == 'compatible':
                bad['/reserved-memory/secmon_reserved']['compatible'] = b'other\0'
            elif change == 'link':
                bad['/secmon']['memory-region'] = cells(9)
            else:
                bad['/reserved-memory/secmon_reserved/child'] = {}
            with self.subTest(change=change), self.assertRaises(ValueError):
                native.resident_nodes(bad)

    def test_actual_fdtget_and_fdtput_source_counterexample_and_derived_positive(self):
        missing = [name for name in ('fdtget', 'fdtput') if shutil.which(name) is None]
        if missing:
            self.skipTest('libfdt host tools unavailable: ' + ', '.join(missing))
        with tempfile.TemporaryDirectory(prefix='native-fdt-consumer-') as directory:
            source = Path(directory) / 'source.dtb'
            derived = Path(directory) / 'derived.dtb'
            source.write_bytes(native.serialize(fixture()))
            derived.write_bytes(native.serialize(native.resident_nodes(fixture())))
            def get(path, node, prop):
                return subprocess.run(['fdtget', str(path), node, prop], capture_output=True, timeout=10)
            self.assertNotEqual(get(source, '/reserved-memory/linux,secmon', 'compatible').returncode, 0)
            self.assertNotEqual(get(source, '/reserved-memory/linux,secos', 'compatible').returncode, 0)
            # Actual libfdt unit-address matching accepts this original name.
            self.assertEqual(get(source, '/reserved-memory/ramoops', 'compatible').stdout, b'ramoops\n')
            self.assertEqual(get(derived, '/reserved-memory/linux,secmon', 'compatible').stdout, b'shared-dma-pool\n')
            self.assertEqual(get(derived, '/reserved-memory/linux,secos', 'compatible').stdout,
                             b'amlogic, aml_secos_memory\n')
            # Same property updates as actual rsvmem's2-cell shared-pool branch.
            for node, prop, values in [('/reserved-memory/linux,secmon', 'size', ['0', '800000']),
                                       ('/reserved-memory/linux,secmon', 'alloc-ranges', ['0', '5000000', '0', '800000']),
                                       ('/secmon', 'reserve_mem_size', ['700000']),
                                       ('/reserved-memory/ramoops', 'reg', ['0', '5800000', '0', '100000'])]:
                run = subprocess.run(['fdtput', '-t', 'x', str(derived), node, prop, *values],
                                     capture_output=True, timeout=10)
                self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(get(derived, '/reserved-memory/ramoops', 'compatible').stdout, b'ramoops\n')
            self.assertEqual(get(derived, '/secmon', 'compatible').stdout, b'amlogic, secmon\n')

    def test_boot_tree_reserves_native_growth_and_records_explicit_chosen(self):
        start, end = 0x5800000, 0x7300000
        raw = native.boot_fdt(fixture(), b'console=ttyAML0,115200n8 rdinit=/bin/sh\0', start, end)
        fields = struct.unpack_from('>10I', raw)
        self.assertEqual((fields[0], fields[1], fields[4:8]),
                         (0xd00dfeed, len(raw), (40, 17, 16, 0)))
        address, size, initrd, count, terminator, zero = struct.unpack_from('>6Q', raw, 40)
        self.assertEqual((address, initrd, count, terminator, zero),
                         (0x56a2000, start, end - start, 0, 0))
        self.assertEqual(size % 4096, 0)
        self.assertGreaterEqual(size, len(raw) + 0x5000)
        for chosen in (b'rdinit=/bin/sh\0', b'rdinit=/init\0'):
            self.assertIn(chosen, native.boot_fdt(fixture(), chosen, start, end))
        with self.assertRaisesRegex(ValueError, 'workspace overlaps'):
            native.boot_fdt(fixture(), b'rdinit=/init\0', 0x56a3000, end)

    def test_dynamic_native_rounding_accepts_distinct_raw_reservations(self):
        for mib in (2, 3, 4):
            result = native.reservation_ranges((mib * 1024) << 16, 0x5000000, 0)
            self.assertEqual(result['raw_bl31_bytes'], mib * 1024**2)
            self.assertEqual(result['native_pool_bytes'], 4 * 1024**2)
            self.assertEqual(result['spans']['secmon_pool'], (0x5000000, 0x5400000))
            self.assertFalse(result['physical_registers_observed'])
        combined = native.reservation_ranges((3072 << 16) | 4096, 0x5000000, 0x5300000)
        self.assertTrue(combined['contiguous_bl32'])
        self.assertEqual(combined['native_pool_bytes'], 0x800000)
        self.assertEqual(combined['spans']['ramoops'], (0x5800000, 0x5900000))
        self.assertNotIn('secos', combined['spans'])
        separate = native.reservation_ranges((3072 << 16) | 4096, 0x5000000, 0x8000000)
        self.assertFalse(separate['contiguous_bl32'])
        self.assertEqual(separate['spans']['secos'], (0x8000000, 0x8400000))

    def test_effective_pool_and_ramoops_growth_block_real_load_span_overlap(self):
        payloads = {'kernel': (0x1080000, 0x1fab000), 'fdt-work': (0x56a2000, 0x56ad000),
                    'initrd-header-probe': (0x57abfc0, 0x7400000),
                    'guard': (0x7800000, 0x7810000), 'crc': (0x781f000, 0x781f004),
                    'script': (0x7c00000, 0x7c10000)}
        for size, base32 in ((3072 << 16, 0), ((3072 << 16) | 1024, 0x5300000),
                             ((3072 << 16) | 4096, 0x8000000)):
            decoded = native.reservation_ranges(size, 0x5000000, base32)
            native.require_disjoint_payloads(decoded, payloads)
        # The actual contiguous35MiB secure span rounds to36MiB and collides
        # with the predecessor's FDT/initrd placement. Raw3MiB alone does not.
        decoded = native.reservation_ranges((3072 << 16) | 32768, 0x5000000, 0x5300000)
        self.assertEqual(decoded['spans']['secmon_pool'], (0x5000000, 0x7400000))
        with self.assertRaisesRegex(ValueError, 'payload overlaps secmon_pool'):
            native.require_disjoint_payloads(decoded, payloads)
        for args in ((0, 0, 0), (3072 << 16, 0, 0), ((3072 << 16) | 1, 0x5000000, 0),
                     (3072 << 16, 0x5100000, 0), ((3072 << 16) | 4096, 0x5000000, 0xfff00000),
                     (-1, 0x5000000, 0), (True, 0x5000000, 0)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                native.reservation_ranges(*args)


if __name__ == '__main__':
    unittest.main()
