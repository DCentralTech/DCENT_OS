# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the closed BBCtrl S19j volatile payload contract without hardware."""

import gzip
import stat
import struct
import unittest
import zlib
from dataclasses import replace
from hashlib import sha256
from unittest.mock import patch

import build_am3_bb_s19j_qemu_sd  # noqa: F401
from dcent_toolbox.core import am3_bb_volatile_model as card


def static_arm_fixture():
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    header = struct.pack("<16sHHIIIIIHHHHHH", ident, 2, 40, 1, 0x10000, 52, 0,
                         0x05000000, 52, 32, 1, 0, 0, 0)
    return header + struct.pack("<8I", 1, 0, 0x10000, 0x10000, 84, 84, 5, 4096)


def replace_ramdisk_archive(image, members):
    payload = gzip.compress(card.cpio(members), mtime=0)
    header = bytearray(image[:64])
    struct.pack_into(">III", header, 4, 0, 0, len(payload))
    struct.pack_into(">I", header, 24, zlib.crc32(payload))
    struct.pack_into(">I", header, 4, zlib.crc32(header))
    return bytes(header) + payload


class S19jVolatileCardTests(unittest.TestCase):
    def setUp(self):
        self.init = static_arm_fixture()
        self.files = {card.KERNEL: b"stub-kernel", card.DTB: b"stub-dtb", "uEnv.txt": card.uenv("ttyS0")}
        valid_pins = {
            "RECOVERY_KERNEL_SHA256": sha256(self.files[card.KERNEL]).hexdigest(),
            "RECOVERY_DTB_SHA256": sha256(self.files[card.DTB]).hexdigest(),
        }
        self.enterContext(patch.multiple(card.modern, **valid_pins))
        self.enterContext(patch.object(card.modern, "kernel_envelope", return_value={"bounded": True}))
        self.profile = replace(card.S19J, init_sha256=sha256(self.init).hexdigest())
        self.files[card.RAMDISK] = card.pack_ramdisk(self.init, self.profile)

    def test_recipe_contains_only_identity_init_and_console(self):
        parsed = card.cpio_entries(card.init_archive(self.init, self.profile))
        self.assertEqual(set(parsed), {"dev", "dev/console", "etc", "etc/dcentos", "etc/dcentos/board_target", "init"})
        self.assertEqual(parsed["etc/dcentos/board_target"][1], b"am3-bb-s19j\n")
        self.assertEqual(card.verify_payloads(self.files, self.profile), {"bounded": True})

    def test_exact_init_pin_and_legacy_payload_integrity(self):
        with self.assertRaisesRegex(ValueError, "volatile model init digest"):
            card.pack_ramdisk(self.init + b"\x00", self.profile)
        self.files[card.RAMDISK] = self.files[card.RAMDISK][:-1]
        with self.assertRaises(ValueError):
            card.verify_payloads(self.files, self.profile)

    def test_valid_wrapper_refuses_sibling_marker_and_extra_executable(self):
        parsed = card.cpio_entries(card.init_archive(self.init, self.profile))
        expected = {name: (fields[1], body, fields[9], fields[10]) for name, (fields, body) in parsed.items()}
        for change in ({"etc/dcentos/board_target": (stat.S_IFREG | 0o444, b"am3-bb-s19jpro\n", 0, 0)},
                       {"nand-helper": (stat.S_IFREG | 0o755, self.init, 0, 0)}):
            with self.subTest(member=list(change)):
                self.files[card.RAMDISK] = replace_ramdisk_archive(self.files[card.RAMDISK], expected | change)
                with self.assertRaisesRegex(ValueError, "file inventory, ownership or identity"):
                    card.verify_payloads(self.files, self.profile)

    def test_exact_boot_inputs_cannot_be_swapped(self):
        for key in (card.DTB, card.KERNEL, "uEnv.txt"):
            with self.subTest(role=key), self.assertRaisesRegex(ValueError, "exact S19j model kernel, DTB and boot profile"):
                card.verify_payloads(self.files | {key: b"different"}, self.profile)

    def test_target_requires_its_exact_bbctrl_variant_marker(self):
        targets = (
            (card.S19J_PLUS, b"am3-bb-s19j-plus\nBBCtrl_BHB42701\n", b"BBCtrl_BHB42XXX\n"),
            (card.S19J_PRO_A, b"am3-bb-s19jpro-a\nBBCtrl_BHB42601_A\n", b"BBCtrl_BHB42601\n"),
        )
        for target, correct, wrong_variant in targets:
            with self.subTest(target=target.target):
                profile = replace(target, init_sha256=self.profile.init_sha256)
                ramdisk = card.pack_ramdisk(self.init, profile)
                self.assertEqual(card.verify_payloads(self.files | {card.RAMDISK: ramdisk}, profile), {"bounded": True})
                members = card.cpio_entries(card.init_archive(self.init, profile))
                marker = "etc/dcentos/board_target"
                self.assertEqual(members[marker][1], correct)
                expected = {name: (fields[1], body, fields[9], fields[10]) for name, (fields, body) in members.items()}
                target_line = profile.target.encode() + b"\n"
                for wrong in (target_line, target_line + wrong_variant):
                    with self.subTest(marker=wrong), self.assertRaisesRegex(ValueError, "inventory, ownership or identity"):
                        wrong_marker = {marker: (stat.S_IFREG | 0o444, wrong, 0, 0)}
                        changed = replace_ramdisk_archive(ramdisk, expected | wrong_marker)
                        card.verify_payloads(self.files | {card.RAMDISK: changed}, profile)

    def test_c78_pic_requires_exact_hashboard_marker_and_inert_environment(self):
        profile = replace(card.S19J_PRO_PIC, init_sha256=self.profile.init_sha256)
        ramdisk = card.pack_ramdisk(self.init, profile)
        files = self.files | {card.RAMDISK: ramdisk}
        with self.assertRaisesRegex(ValueError, "exact S19j model kernel, DTB and boot profile"):
            card.verify_payloads(files, profile)

        files["uEnv.txt"] = b"uenvcmd=echo DCENT signed C78 PIC CPU model. Automatic boot disabled.\n"
        self.assertEqual(card.verify_payloads(files, profile), {"bounded": True})
        members = card.cpio_entries(card.init_archive(self.init, profile))
        marker = "etc/dcentos/board_target"
        self.assertEqual(members[marker][1], b"am3-bb-s19jpro-pic\nBBCtrl_BHB42601\nBHB42621\n")
        expected = {name: (fields[1], body, fields[9], fields[10]) for name, (fields, body) in members.items()}
        wrong_marker = (stat.S_IFREG | 0o444, b"am3-bb-s19jpro-pic\nBBCtrl_BHB42601\nBHB42601\n", 0, 0)
        files[card.RAMDISK] = replace_ramdisk_archive(ramdisk, expected | {marker: wrong_marker})
        with self.assertRaisesRegex(ValueError, "inventory, ownership or identity"):
            card.verify_payloads(files, profile)


if __name__ == "__main__":
    unittest.main()
