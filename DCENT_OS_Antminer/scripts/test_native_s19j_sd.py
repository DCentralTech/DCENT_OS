#!/usr/bin/env python3
"""Current S19j SD composition, independent image and storage-owner admission.

Held inputs, real image tools, a production-identity ARM fixture and disposable
Ed25519 keys are mandatory. No fixture daemon, service or device is executed.
"""
import copy
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import prepare_release_am2_s19j_boot as prepare_boot
import release_native_sd as native
import release_producer
import release_runtime_exports as exports
import release_stage_boot
import runtime_image_manifest as runtime
import source_closure
import test_release_native_sd as fixtures
from held_assets import held_root
from native_zynq_sd import current_release, s19j_boot

# release_native_sd installs the checked local Toolbox source import path.
# isort: split
from dcent_toolbox.core import current_native_release as reader
from dcent_toolbox.core import current_s19j_sd_layout as independent
from dcent_toolbox.core.squashfs_files import SquashfsFiles

SCRIPTS = Path(__file__).resolve().parent
SOURCE = SCRIPTS.parents[2]
OWNER_PATH = SOURCE / "DCENT_OS_Antminer/br2_external_dcentos/board/zynq/native-sd/rootfs-overlay/usr/libexec/dcentos/native-zynq-sd-storage.py"
SPEC = importlib.util.spec_from_file_location("s19j_native_storage", OWNER_PATH)
storage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(storage)


def setUpModule():
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        raise RuntimeError("native S19j filesystem qualification requires the root Linux gate runner")
    missing = [name for name in ("arm-linux-gnueabihf-gcc", "rustup", "openssl", "mksquashfs",
                                "mke2fs", "mkfs.fat", "mcopy", "dumpimage", "debugfs")
               if not shutil.which(name)]
    if missing:
        raise RuntimeError("native S19j qualification tools missing: " + ", ".join(missing))


class SelectionAndPolicyTests(unittest.TestCase):
    def test_media_selection_preserves_the_existing_nand_default(self):
        nand = exports.producer_for("am2-s19j")
        self.assertEqual((nand.producer, nand.artifact_kind, nand.runtime_root),
                         ("am2-s19jpro", "sysupgrade-tar", "sysupgrade-root"))
        sd = exports.producer_for("am2-s19j", artifact_kind="native-sd-image")
        self.assertEqual((sd.producer, sd.board_target, sd.runtime_root),
                         ("am2-s19j-sd", "am2-s19j", "partition2-squashfs"))
        self.assertEqual(release_producer.get_producer("am2-s19j-sd"), sd)
        self.assertEqual(len(release_producer.list_producers()), 54)
        self.assertEqual(len(release_producer.list_producers(include_media=True)), 67)
        self.assertNotIn(sd, release_producer.list_producers())
        self.assertEqual(exports.producer_for("am2-s19j", artifact_kind="sysupgrade-tar"), nand)
        for board, kind in (("am2-s19jpro", "native-sd-image"), ("am2-s19j", "image"),
                            ("am2-s19j", "sd-payload-tar")):
            with self.subTest(board=board, kind=kind), self.assertRaises(ValueError):
                exports.producer_for(board, artifact_kind=kind)

    def test_idle_config_is_independently_checked_and_keeps_hybrid_dispatch(self):
        plan = current_release.source_assets(SOURCE, "am2-s19j")
        raw = plan["etc/dcentrald.toml"].content
        config = current_release.assets.tomllib.loads(raw.decode())
        current_release.validate_s19j_config(raw)
        independent.validate_config(config, mining_enabled=True)
        for path, wrong in (("mining.enabled", False), ("mining.serial_chip_type", "BM1398"),
                            ("mining.am2_boot_origin", "inherited_handoff"), ("power.psu_override.enabled", True),
                            ("pool.url", "stratum+tcp://foreign"), ("thermal.fan_max_pwm", 100)):
            altered = copy.deepcopy(config)
            keys = path.split(".")
            section = altered
            for key in keys[:-1]:
                section = section[key]
            section[keys[-1]] = wrong
            with self.subTest(path=path), self.assertRaises(ValueError):
                independent.validate_config(altered, mining_enabled=True)
        supervisor = plan["etc/init.d/S82dcentrald"].content
        self.assertNotIn(b'set -- "$@" --serial-mining', supervisor)
        self.assertNotIn("etc/dcentos/xil25_unit_identity", plan)
        self.assertNotIn("etc/dcentos/external-media-ephemeral-root", plan)
        profile = json.loads(plan["etc/dcentos/native-zynq-sd.json"].content)
        self.assertEqual(storage.profile_from_bytes(json.dumps(profile).encode()), storage.expected_profile("am2-s19j"))
        self.assertEqual(profile["data_uuid"], independent.geometry("am2-s19j")["data_uuid"])


class HeldBootTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.assets = held_root(SOURCE)
        cls.temporary = tempfile.TemporaryDirectory(prefix="native-s19j-boot-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.output = Path(cls.temporary.name) / "boot"
        cls.receipt = prepare_boot.prepare(cls.assets / "firmware-archive/braiins-os_am2-s17_sd.img",
                                          cls.assets / "extractions/s19j/kernel.bin",
                                          cls.assets / "extractions/s19j/fpga_bitstream.bit", cls.output)
        cls.boot = {name: (cls.output / name).read_bytes() for name in s19j_boot.INPUT_PINS}

    def test_real_held_tuple_agrees_with_independent_reader_and_fit_extractor(self):
        independent.boot_identity(self.boot)
        self.assertEqual(dict(s19j_boot.INPUT_PINS), independent.BOOT_PINS)
        self.assertEqual(self.receipt["sources"]["x19_kernel_fit"]["sha256"], s19j_boot.SOURCE_FIT_PIN[1])
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "fabric.bit"
            subprocess.run(["dumpimage", "-T", "flat_dt", "-p", "0", "-o", str(output), str(self.output / "am2-fabric.itb")],
                           check=True, capture_output=True, timeout=30)
            self.assertEqual(output.read_bytes(), self.boot["system.bit"])
        image = reader.parse_uboot_legacy_image(self.boot["uImage"])
        self.assertEqual(hashlib.sha256(image.payload).hexdigest(), s19j_boot.KERNEL_PIN[1])
        self.assertIn(b"Linux4.4.0-xilinx", self.boot["uImage"][:64])

    def test_missing_mutated_or_s17_components_and_source_partition_corruption_refuse(self):
        for name in self.boot:
            altered = dict(self.boot)
            altered[name] = altered[name][:-1] + bytes([altered[name][-1] ^ 1])
            for checker in (s19j_boot.checked_assets, independent.boot_identity):
                with self.subTest(name=name, checker=checker.__name__), self.assertRaises(ValueError):
                    checker(altered)
        missing = dict(self.boot)
        del missing["u-boot.img"]
        with self.assertRaises(ValueError):
            independent.boot_identity(missing)
        source = (self.assets / "extractions/s19j/kernel.bin").read_bytes()
        with self.assertRaises(ValueError):
            s19j_boot.extract_kernel_fit(source[:-1] + b"\0")
        with self.assertRaises(ValueError):
            prepare_boot.prepare(self.assets / "firmware-archive/braiins-os_am2-s17_sd.img",
                                 self.assets / "extractions/s19j/kernel.bin",
                                 self.assets / "extractions/s19j/fpga_bitstream.bit", self.output)

    def test_media_source_closure_and_real_snapshot_staging_keep_nand_inputs_separate(self):
        import release_build_config

        expected = (source_closure.AM2_S17_DONOR_RELATIVE_PATH,
                    "vendor-inputs/extractions/s19j/kernel.bin", "vendor-inputs/extractions/s19j/fpga_bitstream.bit")
        self.assertEqual(source_closure.TARGET_BUILD_INPUTS["am2-s19j-native-sd"], expected)
        self.assertEqual(source_closure.TARGET_BUILD_INPUTS["am2-s19jpro"], expected[1:])
        self.assertEqual(source_closure.PREBUILT_RUST_INPUTS_BY_TARGET["am2-s19j-native-sd"],
                         ("dcentos-init", "dcentrald", "dcentos-discovery"))
        configured = release_build_config.configure('BR2_ROOTFS_POST_BUILD_SCRIPT="base-post-build.sh"\n', "am2-s19j-sd")
        self.assertIn("base-post-build.sh $(BR2_EXTERNAL_DCENTOS_PATH)/../scripts/release_native_sd_post_build.sh", configured)
        self.assertIn("release_native_sd_post_image.sh", configured)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            files = root / "snapshot"
            for relative in expected:
                destination = files / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(self.assets / Path(relative).relative_to("vendor-inputs"), destination)
            output = root / "prepared"
            with patch.dict(os.environ, {"DCENT_MKIMAGE": ""}):
                release_stage_boot.stage("am2-s19j-sd", files, output)
            independent.boot_identity({name: (output / name).read_bytes() for name in independent.BOOT_PINS})
            # A correct filename in an otherwise valid snapshot grants no authority.
            (files / expected[1]).write_bytes(b"foreign S17 FIT")
            refused = root / "refused"
            with self.assertRaises(ValueError):
                release_stage_boot.stage("am2-s19j-sd", files, refused)
            self.assertFalse(refused.exists())


class NativeImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Reuse the established real ARM production-identity and C-helper fixture.
        fixtures.NativeReleaseTests.setUpClass.__func__(cls)

    def setUp(self):
        fixtures.NativeReleaseTests.setUp(self)
        fixtures.NativeReleaseTests.base_for(self, self.root, "am2-s19j")

    def test_actual_native_image_and_data_identity_roundtrip_without_foreign_owner(self):
        native.prepare_root(self.root, "am2-s19j", self.binaries)
        boot = self.directory / "boot"
        prepare_boot.prepare(self.assets / "firmware-archive/braiins-os_am2-s17_sd.img",
                             self.assets / "extractions/s19j/kernel.bin",
                             self.assets / "extractions/s19j/fpga_bitstream.bit", boot)
        image = native.assemble(self.root, self.directory / "images", "am2-s19j", boot)
        native.command("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.key,
                       "-in", image, "-out", str(image) + ".sig")
        result = reader.validate_current_native_release(image, "am2-s19j", version="1.2.3", channel="beta", pubkey=self.pubkey)
        self.assertTrue(result["qualified_full_candidate"])
        with self.assertRaises(ValueError):
            reader.validate_current_native_release(image, "am2-s19pro", version="1.2.3", channel="beta", pubkey=self.pubkey)
        # Parser selection is explicit: the NAND default must refuse a disk image.
        with self.assertRaises(ValueError):
            exports.artifact_files(image, "am2-s19j")
        files = exports.artifact_files(image, "am2-s19j", artifact_kind="native-sd-image")
        self.assertIn(runtime.MANIFEST, files)
        # Ordinary CLI and TUI consumers prefer the authenticated current
        # image under the exact model. They never call the donor/legacy route.
        from dcent_toolbox.core import native_sd_journey, sd_first_install

        with patch.dict(os.environ, {"DCENT_RELEASE_PUBKEY_HEX": runtime.public_key_bytes(self.pubkey).hex()}), \
                patch.object(sd_first_install, "build_from_vnish", side_effect=AssertionError("legacy donor path must not run")), \
                patch.object(sd_first_install, "write_sdcard", side_effect=AssertionError("dry-run must not write")):
            plan = sd_first_install.plan_sd_first_install("am2-s19jpro-zynq", payload_path=image, dry_run=True,
                                                        release_version="1.2.3", release_channel="beta")
            self.assertEqual(plan["sd_first_state"], "dry_run_ready")
            self.assertEqual(plan["board_target"], "am2-s19j")
            self.assertEqual(plan["proof_scope"], "signed_image_and_exact_boot_root_identity")
            self.assertEqual(plan["build_plan"]["image_sha256"], result["image_sha256"])
            wrong = sd_first_install.plan_sd_first_install("am2-s19j", payload_path=image, dry_run=True,
                                                         release_version="1.2.4", release_channel="beta")
            self.assertNotEqual(wrong["sd_first_state"], "dry_run_ready")
            # A configured wrong authority must not fall back to the correct
            # adjacent/test public key or to the historical integrity reader.
            with patch.dict(os.environ, {"DCENT_RELEASE_PUBKEY_HEX": "22" * 32}):
                wrong_authority = sd_first_install.plan_sd_first_install("am2-s19j", payload_path=image, dry_run=True,
                                                                         release_version="1.2.3", release_channel="beta")
            self.assertNotEqual(wrong_authority["sd_first_state"], "dry_run_ready")
            self.assertEqual(native_sd_journey.CURRENT_ONLY_MODELS["S19j Pro (AM2)"], "am2-s19j")
            with patch.object(native_sd_journey, "_reader", side_effect=AssertionError("historical reader must not run")):
                selected = native_sd_journey.plan_native_sd(board_target="am2-s19j", action="inspect", image=image,
                                                            release_version="1.2.3", release_channel="beta")
            self.assertEqual(selected["inspection"]["image_sha256"], result["image_sha256"])
        raw = image.read_bytes()
        parts = reader.exact_parts(raw, independent.geometry("am2-s19j"))
        independent.read_boot(parts[0])
        fs = SquashfsFiles(parts[1])
        self.assertIn(b"am2-s19j", fs.read("etc/dcentos-early-init.sh", 16384))
        self.assertNotIn(b"ubiattach", fs.read("etc/dcentos-early-init.sh", 16384))
        for name in ("etc/dcentos/xil25_unit_identity", "etc/dcentos/external-media-ephemeral-root", "usr/sbin/sysupgrade"):
            self.assertNotIn(name, fs.inventory())
        profile = storage.expected_profile("am2-s19j")
        args = {
            "identities": {key: profile[key] for key in ("board_target", "board_family", "platform")},
            "cmdline": "root=/dev/mmcblk0p2 rootfstype=squashfs ro rootwait",
            "mounts": "20 0 179:2 / / ro - squashfs /dev/root ro\n", "sd_type": "SD\n",
            "root_dev": "179:2\n", "data_dev": "179:3\n", "data_node_dev": "179:3",
            "data_sectors": "131072\n", "data_start": "296960\n", "superblock": parts[2][1024:2048],
        }
        self.assertEqual(storage.validate_boot(profile, **args), "179:3")
        for field, wrong in (("sd_type", "MMC"), ("data_start", "139264"), ("data_sectors", "32768"),
                             ("root_dev", "179:3"), ("data_dev", "31:7")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                storage.validate_boot(profile, **{**args, field: wrong})
        foreign = bytearray(parts[2][1024:2048])
        foreign[104] ^= 1
        with self.assertRaisesRegex(ValueError, "UUID"):
            storage.validate_boot(profile, **{**args, "superblock": bytes(foreign)})
        # Separate debugfs processes write and read this actual admitted ext4
        # copy. This proves durable file storage, not a reboot or kernel mount.
        data = self.directory / "data-roundtrip.ext4"
        data.write_bytes(parts[2])
        canary = self.directory / "operator-canary"
        canary.write_bytes(b"native-S19j-private-data-persistence\n")
        subprocess.run(["debugfs", "-w", "-R", f"write {canary} /operator-canary", str(data)],
                       check=True, capture_output=True, timeout=30)
        content = subprocess.check_output(["debugfs", "-R", "cat /operator-canary", str(data)], stderr=subprocess.DEVNULL)
        self.assertEqual(content, canary.read_bytes())
        with data.open("rb") as handle:
            handle.seek(1024)
            updated_superblock = handle.read(1024)
        self.assertEqual(storage.validate_boot(profile, **{**args, "superblock": updated_superblock}), "179:3")

    def test_inherited_unit_stamp_refuses_before_composition(self):
        stamp = self.root / "etc/dcentos/xil25_unit_identity"
        stamp.write_bytes(b"operator-specific stamp must never be cloned")
        before = (self.root / runtime.DAEMON).read_bytes()
        with self.assertRaisesRegex(ValueError, "unit identity stamp"):
            native.prepare_root(self.root, "am2-s19j", self.binaries)
        self.assertEqual(stamp.read_bytes(), b"operator-specific stamp must never be cloned")
        self.assertEqual((self.root / runtime.DAEMON).read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
