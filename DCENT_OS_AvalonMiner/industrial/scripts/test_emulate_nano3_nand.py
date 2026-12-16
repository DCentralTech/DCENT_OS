# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Targeted tests for the nano3 file NAND and transaction evidence checks."""

import struct
import tempfile
import unittest

from emulate_nano3_nand import (
    ACTIVE,
    CMD_ERASE_LBA,
    CMD_READ_LBA,
    CMD_WRITE_LBA,
    K230_EXECUTION_MAX_READ_BYTES,
    PEB_SIZE,
    PROFILE,
    RECOVERY,
    EmulationError,
    FileNand,
    K230Kburn,
    verify_recovery_readback,
)


class Nano3FileNandTests(unittest.TestCase):
    def test_kburn_erases_and_programs_file_but_refuses_zero_to_one(self):
        with tempfile.TemporaryFile() as backing:
            backing.truncate(PROFILE.capacity)
            nand = FileNand(backing)
            transport = K230Kburn(dev=nand)
            transport.open()
            transport.probe()
            transport.get_info()

            transport.erase(ACTIVE.offset, PEB_SIZE)
            self.assertEqual(nand.read_region(ACTIVE.offset - 1, 2), b"\x00\xff")
            page = b"\x55" * nand.block_size
            transport.write_image(page, ACTIVE.offset)
            self.assertEqual(transport.read_lba(ACTIVE.offset, len(page)), page)
            with self.assertRaisesRegex(EmulationError, "zero-to-one"):
                transport.write_image(b"\xff" * len(page), ACTIVE.offset)
            self.assertEqual(nand.read_region(ACTIVE.offset, len(page)), page)

    def test_active_erase_requires_every_recovery_read_in_order(self):
        with tempfile.TemporaryFile() as backing:
            backing.truncate(PROFILE.capacity)
            nand = FileNand(backing)

            nand.written_frames.append((CMD_WRITE_LBA, 0, 32, struct.pack(
                "<QQQQ", RECOVERY.offset, RECOVERY.size, RECOVERY.size, 0,
            )))
            for offset in range(0, RECOVERY.size, K230_EXECUTION_MAX_READ_BYTES):
                nand.written_frames.append((CMD_READ_LBA, 0, 16, struct.pack(
                    "<QQ", RECOVERY.offset + offset, K230_EXECUTION_MAX_READ_BYTES,
                )))
            nand.written_frames.append(
                (CMD_ERASE_LBA, 0, 16, struct.pack("<QQ", ACTIVE.offset, ACTIVE.size)),
            )
            self.assertEqual(verify_recovery_readback(nand, active_erased=True), 96)
            nand.written_frames.pop(-2)
            with self.assertRaisesRegex(EmulationError, "exact slot"):
                verify_recovery_readback(nand, active_erased=True)


if __name__ == "__main__":
    unittest.main()
