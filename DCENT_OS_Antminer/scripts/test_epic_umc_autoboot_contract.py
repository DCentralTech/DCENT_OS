# SPDX-License-Identifier: GPL-3.0-only
"""Check UMC SD role assignment and the exact generated boot guard."""

import shutil
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from dcent_toolbox.core.epic_umc_root_handoff import RAM_HANDOFF, verify_native_memory

from epic_umc_autoboot_contract import (
    ALIASES,
    BOARD_FILENAME,
    MOUNT_ARGS,
    ROOT_BYTES,
    ROOT_GUID,
    ROOT_IMAGE,
    boot_command,
    configure_control_tree,
    parse_fdt,
    qemu_management_boot_command,
)

TREE = """/dts-v1/;
/ {
    aliases { serial0 = "/soc/serial"; };
    soc {
        #address-cells = <1>;
        #size-cells = <1>;
        serial {};
        mmc@58005000 { reg = <0x58005000 0x400>; bus-width = <4>; status = "okay"; };
        mmc@58007000 { reg = <0x58007000 0x400>; bus-width = <8>; status = "okay"; non-removable; };
    };
};
"""


class AutobootContractTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("dtc") and shutil.which("fdtput"), "FDT tools required")
    def test_only_explicit_storage_aliases_are_added(self):
        with TemporaryDirectory() as temp:
            work = Path(temp)
            original, updated = work / "original.dtb", work / "new.dtb"
            subprocess.run(("dtc", "-I", "dts", "-O", "dtb", "-o", original), check=True, input=TREE.encode())
            configure_control_tree(work, original, updated)
            tree = parse_fdt(updated.read_bytes())
            self.assertEqual({name: tree.ascii_string("/aliases", name) for name in ALIASES}, ALIASES)
            self.assertEqual(tree.ascii_string("/aliases", "serial0"), "/soc/serial")
            with self.assertRaisesRegex(ValueError, "preexisting MMC alias"):
                configure_control_tree(work, updated, work / "second.dtb")

    def test_primary_only_and_digests_are_part_of_boot_admission(self):
        pins = {"boot/zImage": {"bytes": 33, "sha256": "a" * 64},
                f"boot/{BOARD_FILENAME}": {"bytes": 55, "sha256": "b" * 64}}
        report = {"files": {ROOT_IMAGE: {"bytes": ROOT_BYTES, "sha256": "c" * 64}},
                  "management_root": {"root_partition_guid": ROOT_GUID, "kernel_bootargs": MOUNT_ARGS,
                                      "verified_files": pins}}
        command = boot_command(report)
        self.assertIn('test "${boot_instance}" = 0', command)
        self.assertIn("part list mmc 0 -bootable", command)
        self.assertEqual(command.count("hash -v sha256"), 3)
        self.assertIn("ext4load mmc 0:4 ${kernel_addr_r} /boot/zImage 0x22", command)
        self.assertNotIn("mmc 1:", command)
        report["management_root"]["kernel_bootargs"] = MOUNT_ARGS.replace(" ro ", " rw ")
        with self.assertRaisesRegex(ValueError, "Management root differs"):
            boot_command(report)

    def test_qemu_hands_the_checked_sd_extent_to_the_ram_block_driver(self):
        report = {"files": {ROOT_IMAGE: {"bytes": ROOT_BYTES, "sha256": "c" * 64}},
                  "management_root": {"root_partition_guid": ROOT_GUID, "kernel_bootargs": MOUNT_ARGS,
                                      "verified_files": {
                                          "boot/zImage": {"bytes": 33, "sha256": "a" * 64},
                                          f"boot/{BOARD_FILENAME}": {"bytes": 55, "sha256": "b" * 64},
                                      }}}
        command = qemu_management_boot_command(report)
        self.assertIn("virtio read ${ramdisk_addr_r}", command)
        self.assertIn("hash -v sha256 ${ramdisk_addr_r} 0x3000000 " + "c" * 64, command)
        self.assertLess(command.index(f"/boot/{BOARD_FILENAME}"), command.index("fdt move ${fdtcontroladdr}"))
        self.assertIn("root=/dev/ram0 rootfstype=ext4 ro", command)
        self.assertIn("bootz ${kernel_addr_r} ${ramdisk_addr_r}:0x3000000 ${fdt_addr_r}", command)
        self.assertNotIn("mmc dev", command)

        report["root_handoff"] = RAM_HANDOFF
        native = boot_command(report)
        model = qemu_management_boot_command(report)
        self.assertIn("setenv ramdisk_addr_r 0xc6400000", native)
        self.assertIn("setenv ramdisk_addr_r 0x46400000", model)
        self.assertIn("fdt rsvmem add 0x4f800000 0x800000", model)
        self.assertIn("cma=64M", model)
        for command in (native, model):
            self.assertIn("initrd_high 0xffffffff", command)
            self.assertIn("dcent.epic_ram_root=1", command)
            self.assertIn("bootz ${kernel_addr_r} ${ramdisk_addr_r}:0x3000000 ${fdt_addr_r}", command)
            self.assertNotIn("root=PARTUUID", command)
        self.assertIn("mmc read ${ramdisk_addr_r}", native)
        self.assertNotIn("dcent.epic_qemu", native)

    @unittest.skipUnless(shutil.which("dtc"), "dtc required")
    def test_native_ram_guard_checks_header_reservations(self):
        declaration = """
        / {
            #address-cells = <1>; #size-cells = <1>;
            memory@c0000000 { device_type = "memory"; reg = <0xc0000000 0x10000000>; };
            reserved-memory {
                #address-cells = <1>; #size-cells = <1>; ranges;
                optee@ce000000 { reg = <0xcf800000 0x800000>; };
                linux,cma { size = <0x4000000>; };
            };
        };
        """
        with TemporaryDirectory() as temp:
            path = Path(temp) / "board.dtb"
            for prefix in ("", "/memreserve/ 0xc6800000 0x1000;"):
                source = f"/dts-v1/;\n{prefix}\n{declaration}"
                subprocess.run(("dtc", "-q", "-I", "dts", "-O", "dtb", "-o", path),
                               input=source.encode(), check=True)
                tree = parse_fdt(path.read_bytes())
                if prefix:
                    with self.assertRaisesRegex(ValueError, "Boot window overlaps FDT reserve map"):
                        verify_native_memory(tree)
                else:
                    verify_native_memory(tree)


if __name__ == "__main__":
    unittest.main()
