# SPDX-License-Identifier: GPL-3.0-only
import unittest

from memory_envelope import dtb_workspace, envelope


class MemoryEnvelopeTests(unittest.TestCase):
    def arguments(self):
        return {'load': 0x84000000, 'ram_start': 0x80000000, 'ram_bytes': 0x10000000,
                'image_bytes': 0x2000000, 'kernel_text': 0xc0008000,
                'kernel_end': 0xc2108000, 'compressed_start': 0, 'compressed_end': 0x1000000,
                'dtb_bytes': 55244, 'atag_compat': True}

    def test_growth_alignment_then_clamps(self):
        self.assertEqual(dtb_workspace(40, atag_compat=True), 32768)
        self.assertEqual(dtb_workspace(55244, atag_compat=True), 82872)
        self.assertEqual(dtb_workspace(1000000, atag_compat=True), 1048576)
        self.assertEqual(dtb_workspace(55244, atag_compat=False), 55248)

    def test_one_byte_ram_boundary(self):
        args = self.arguments()
        result = envelope(**args)
        args['ram_bytes'] = result['self_overwrite_comparison_end_with_16KiB_margin']-args['ram_start']
        self.assertTrue(envelope(**args)['fits'])
        args['ram_bytes'] -= 1
        self.assertFalse(envelope(**args)['fits'])

    def test_old_literal_dtb_can_misclassify(self):
        args = self.arguments()
        # Same stack and malloc, but old validation omitted ATAG growth.
        old_end = args['load']+args['compressed_end']+4096+args['dtb_bytes']+65536+16384
        args['ram_bytes'] = old_end-args['ram_start']
        self.assertLessEqual(old_end, args['ram_start']+args['ram_bytes'])
        self.assertFalse(envelope(**args)['fits'])

    def test_bss_collision_despite_smaller_image(self):
        args = self.arguments()
        args['kernel_end'] = args['kernel_text']+0x4000001
        self.assertFalse(envelope(**args)['fits'])

    def test_auto_address_requires_first_128mib_for_same_output(self):
        args = self.arguments()
        self.assertEqual(envelope(**args)['output'], 0x80008000)
        args['load'] = 0x88000000
        self.assertEqual(envelope(**args)['output'], 0x88008000)
        self.assertFalse(envelope(**args)['fits'])

    def test_invalid_geometry_and_dtb_bounds(self):
        for total in (0, 39, 1048577):
            with self.assertRaises(ValueError):
                dtb_workspace(total, atag_compat=True)
        for key, value in (('kernel_end', 0), ('compressed_end', 0), ('ram_bytes', 0)):
            args = self.arguments()
            args[key] = value
            with self.assertRaises(ValueError):
                envelope(**args)


if __name__ == '__main__':
    unittest.main()
