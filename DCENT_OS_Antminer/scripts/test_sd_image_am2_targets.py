#!/usr/bin/env python3
"""Unit coverage for build_sd_image.sh's AM2 X17/X19 SD route (wave-13 sd-zynq).

The determinism contract (byte-reproducibility) is proven by
test_sd_image_determinism.py's Am2SdImageDeterminismTests. THIS suite pins
the route's own laws, independent of reproducibility:

  1. the builder's embedded tables are the python sources of truth: the ten
     donor boot pins == native_zynq_sd/boot_assets.py AM2_BOOT_PINS, the
     per-target /data UUIDs == native_zynq_sd/current_release.py profile(),
     the mke2fs config == native_zynq_sd/prepare_data.py MKFS_CONFIG, and
     the partition geometry == profile()["partitions"] for every target;
  2. fail-closed input custody: non-donor boot inputs are refused WITHOUT
     the explicit lab escape (and no output is written); missing files,
     wrong magic and non-squashfs/oversized rootfs inputs are refused by
     name;
  3. mode laws (wave-14 sd-piggyback-swap): contradictory --sd-swap +
     --piggyback is refused, missing --disk-image is refused, ambiguous
     am1+am2 targets are refused, unsupported targets list the three
     verified ones, and --sd-swap is refused on the am1 route; the modes
     themselves are pinned as products: --sd-swap is the atlas-channel
     full-card alias (byte-identical image to the default, mode-named
     manifest) and --piggyback is the nine-file stock-NAND-coexistence
     card (no boot.bin in the FAT, honest BOOT.bin:false artifact,
     reduced signer policy);
  4. the produced manifest is the integrity record the signer admits:
     schema/target pairs exist in sign_sd_image.py MANIFEST_POLICIES, the
     pins section covers every consumed input, the p2 bytes are the rootfs
     verbatim, and the p1 boot partition is byte-identical across the whole
     target class (per-target difference lives only in p3's pinned uuid).

Sandboxed, synthetic fixtures (exact pinned sizes, correct magics) — no
gitignored held-asset dependency, runs in any worktree. Scratch law: builds
are staged under the repo's gitignored <repo-root>/scratch/ when writable
(GB-scale SD work never rides a small tmpfs /tmp).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent
REPO = SCRIPTS.parents[2]
sys.path.insert(0, str(SCRIPTS))

import test_sd_image_determinism as determinism  # noqa: E402

SANDBOX_FILES = determinism.SANDBOX_FILES
BUILDER = (SCRIPTS / "build_sd_image.sh").read_text(encoding="utf-8")

AM2_TARGETS = ("am2-s17p", "am2-s19", "am2-t19")
AM2_SCHEMA = "dcentos.am2_sd_image_manifest.v1"
EPOCH = determinism.EPOCH


class Am2SdRouteUnitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        repo_scratch = REPO / "scratch"
        scratch_dir = None
        try:
            repo_scratch.mkdir(parents=True, exist_ok=True)
            scratch_dir = repo_scratch if os.access(repo_scratch, os.W_OK) else None
        except OSError:
            scratch_dir = None
        cls._tmp = tempfile.TemporaryDirectory(prefix=".sd-am2-unit-", dir=scratch_dir)
        base = Path(cls._tmp.name)
        cls.firmware = determinism.make_sandbox(base)
        self_src = (SCRIPTS / "build_sd_image.sh").read_bytes()
        self_copy = (cls.firmware / "scripts" / "build_sd_image.sh").read_bytes()
        assert self_src == self_copy, "sandbox builder diverged from the repo script"
        cls.boot_inputs = determinism.make_am2_fixtures(cls.firmware)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def run_route(self, output: Path, *, target: str, epoch: str | None = str(EPOCH),
                  escape: bool = True, extra_env: dict | None = None,
                  boot_inputs: Path | None = None, rootfs: Path | None = None,
                  args: tuple[str, ...] = ("--standalone", "--disk-image")) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env.pop("SOURCE_DATE_EPOCH", None)
        env.pop("TZ", None)
        env.pop("DCENT_AM2_ALLOW_NONDONOR_BOOT_INPUTS", None)
        env.pop("DCENTOS_S9_BOARD_TARGET", None)
        if epoch is not None:
            env["SOURCE_DATE_EPOCH"] = epoch
        env["DCENTOS_SD_OUTPUT_DIR"] = str(output)
        env["DCENTOS_AM2_BOARD_TARGET"] = target
        env["DCENTOS_AM2_BOOT_INPUTS"] = str(boot_inputs or self.boot_inputs)
        if rootfs is not None:
            env["DCENTOS_AM2_ROOTFS"] = str(rootfs)
        if escape:
            env["DCENT_AM2_ALLOW_NONDONOR_BOOT_INPUTS"] = "1"
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(self.firmware / "scripts" / "build_sd_image.sh"), *args],
            cwd=self.firmware, env=env, capture_output=True, text=True, timeout=300)

    # ------------------------------------------------------------------
    # 1. Embedded tables == the python sources of truth
    # ------------------------------------------------------------------

    def test_builder_pin_table_is_boot_assets_am2_boot_pins(self):
        from native_zynq_sd.boot_assets import AM2_BOOT_PINS
        table = {}
        for line in BUILDER.splitlines():
            line = line.strip()
            if "|" not in line or not line[0].isalnum():
                continue
            parts = line.split("|")
            if len(parts) == 3 and parts[1].isdigit() and len(parts[2]) == 64 \
                    and all(c in "0123456789abcdef" for c in parts[2]):
                table[parts[0]] = (int(parts[1]), parts[2])
        self.assertEqual(table, dict(AM2_BOOT_PINS),
                         "the builder's AM2_BOOT_PIN_TABLE must be byte-identical "
                         "to native_zynq_sd/boot_assets.py AM2_BOOT_PINS")

    def test_builder_geometry_and_uuids_match_the_release_profiles(self):
        from native_zynq_sd.current_release import profile
        for target in AM2_TARGETS:
            with self.subTest(target=target):
                selected = profile(target)
                self.assertIn(f'"{selected["data_uuid"]}"', BUILDER,
                              f"{target}: data uuid missing from the builder table")
                self.assertEqual(selected["board_family"], "am2")
                self.assertEqual(selected["root_source"], "/dev/mmcblk0p2")
                self.assertEqual([list(p) for p in selected["partitions"]],
                                 [[2048, 196608, 12], [198656, 98304, 131],
                                  [296960, 131072, 131]])
                self.assertEqual(selected["image_bytes"], 219152384)

    def test_builder_mke2fs_config_is_prepare_data_mkfs_config(self):
        from native_zynq_sd.prepare_data import MKFS_CONFIG
        marker = "AM2_MKE2FS_CONF"
        start = BUILDER.index("cat > \"$" + marker + "\" << 'MKE2FS_EOF'\n")
        start = BUILDER.index("\n", start) + 1
        end = BUILDER.index("MKE2FS_EOF", start)
        embedded = BUILDER[start:end]
        self.assertEqual(embedded, MKFS_CONFIG.decode("utf-8"),
                         "the am2 /data mke2fs config must equal "
                         "native_zynq_sd/prepare_data.py MKFS_CONFIG")

    # ------------------------------------------------------------------
    # 2. Fail-closed input custody
    # ------------------------------------------------------------------

    def test_nondonor_inputs_are_refused_without_the_lab_escape(self):
        output = Path(self._tmp.name) / "refuse-nondonor"
        result = self.run_route(output, target="am2-s19", escape=False)
        self.assertNotEqual(result.returncode, 0,
                            "non-donor inputs must fail closed without the escape")
        combined = result.stdout + result.stderr
        self.assertIn("do NOT match the pinned donor set", combined)
        self.assertIn("DCENT_AM2_ALLOW_NONDONOR_BOOT_INPUTS=1", combined)
        self.assertFalse(output.exists(), "no output may exist after the refusal")

    def test_missing_boot_input_is_refused_by_name(self):
        victim = self.boot_inputs / "am2-fabric.itb"
        hidden = self.boot_inputs / ".hidden-fabric"
        victim.rename(hidden)
        try:
            output = Path(self._tmp.name) / "refuse-missing"
            result = self.run_route(output, target="am2-s19")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("am2-fabric.itb", result.stdout + result.stderr)
            self.assertFalse(output.exists())
        finally:
            hidden.rename(victim)

    def test_wrong_uimage_magic_is_refused(self):
        bad = Path(self._tmp.name) / "bad-boot-inputs"
        shutil.copytree(self.boot_inputs, bad)
        payload = (bad / "uImage").read_bytes()
        (bad / "uImage").write_bytes(b"\x00\x01\x02\x03" + payload[4:])
        output = Path(self._tmp.name) / "refuse-magic"
        result = self.run_route(output, target="am2-s19", boot_inputs=bad)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("uImage (legacy U-Boot header) has wrong magic",
                      result.stdout + result.stderr)
        self.assertFalse(output.exists())

    def test_non_squashfs_rootfs_is_refused(self):
        not_squashfs = Path(self._tmp.name) / "not-squashfs.bin"
        not_squashfs.write_bytes(b"\x00" * 4096)
        output = Path(self._tmp.name) / "refuse-rootfs"
        result = self.run_route(output, target="am2-s19", rootfs=not_squashfs)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a squashfs", result.stdout + result.stderr)

    def test_oversized_rootfs_is_refused_against_the_partition_ceiling(self):
        oversized = Path(self._tmp.name) / "oversized.squashfs"
        payload = b"hsqs" + b"\x00" * (48 * 1024 * 1024 - 4 + 1)
        oversized.write_bytes(payload)
        output = Path(self._tmp.name) / "refuse-oversized"
        result = self.run_route(output, target="am2-t19", rootfs=oversized)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exceeds the 48 MiB p2 partition",
                      result.stdout + result.stderr)

    # ------------------------------------------------------------------
    # 3. Mode laws
    # ------------------------------------------------------------------

    def test_unsupported_target_lists_the_verified_class(self):
        output = Path(self._tmp.name) / "refuse-target"
        result = self.run_route(output, target="am2-s99")
        self.assertNotEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertIn("Unsupported AM2 SD board target: am2-s99", combined)
        for verified in AM2_TARGETS:
            self.assertIn(verified, combined)

    def test_piggyback_mode_is_the_nine_file_stock_nand_card(self):
        """--piggyback (wave-14): the S9-piggyback stock-NAND-coexistence
        pattern on am2. The FAT carries the donor-parity set MINUS boot.bin
        (the S9 BOOT.BIN law); the manifest is honest about it and the
        reduced signer policy (COMMON_ZYNQ_ARTIFACTS - BOOT.bin) admits it."""
        output = Path(self._tmp.name) / "mode-piggyback"
        result = self.run_route(output, target="am2-s19",
                                args=("--piggyback", "--disk-image"))
        self.assertEqual(result.returncode, 0,
                         f"piggyback build failed:\n{result.stdout}\n{result.stderr}")
        manifest = json.loads(
            (output / "dcentos-am2-sd.img.manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["target"], "am2-s19-sd-piggyback")
        self.assertEqual(manifest["mode"], "piggyback")
        self.assertIs(manifest["artifacts"]["BOOT.bin"], False)
        self.assertIs(manifest["artifacts"]["u-boot.img"], True)
        self.assertEqual(sorted(manifest["boot_files_in_image"]),
                         sorted([n for n in determinism.AM2_BOOT_INPUTS
                                 if n != "boot.bin"]))
        # The signer's reduced policy must carry this target (S9 parity).
        import sign_sd_image
        for target in AM2_TARGETS:
            with self.subTest(target=target):
                self.assertIn(
                    (AM2_SCHEMA, f"{target}-sd-piggyback"),
                    sign_sd_image.MANIFEST_POLICIES)
                self.assertEqual(
                    sign_sd_image.MANIFEST_POLICIES[(AM2_SCHEMA, f"{target}-sd-piggyback")],
                    sign_sd_image.MANIFEST_POLICIES[("dcentos.am1_s9_sd_image_manifest.v1",
                                                     "am1-s9-sd-piggyback")])
        # The bytes hold the law: the staged boot.bin content is NOT in p1,
        # while a piggyback-needed file (u-boot.img) IS.
        image = (output / "dcentos-am2-sd.img").read_bytes()
        p1 = image[2048 * 512:(2048 + 196608) * 512]
        bootbin = (self.boot_inputs / "boot.bin").read_bytes()
        uboot = (self.boot_inputs / "u-boot.img").read_bytes()
        self.assertNotIn(bootbin, p1,
                         "piggyback p1 must NOT contain the card SPL boot.bin")
        self.assertIn(uboot, p1,
                      "piggyback p1 must carry u-boot.img (the stock-chain entry)")

    def test_sd_swap_mode_is_the_atlas_channel_full_card_alias(self):
        """--sd-swap (wave-14): the atlas sd-swap channel product. All ten
        files (incl. boot.bin), the manifest carries the mode name, and the
        image bytes are IDENTICAL to the default standalone build of the
        same epoch+inputs (the mode is the channel-named product shape, not
        a different medium) — while the manifest targets differ."""
        output_swap = Path(self._tmp.name) / "mode-sdswap"
        result = self.run_route(output_swap, target="am2-s19",
                                args=("--sd-swap", "--disk-image"))
        self.assertEqual(result.returncode, 0,
                         f"sd-swap build failed:\n{result.stdout}\n{result.stderr}")
        manifest = json.loads(
            (output_swap / "dcentos-am2-sd.img.manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["target"], "am2-s19-sd-swap")
        self.assertEqual(manifest["mode"], "sd-swap")
        self.assertIs(manifest["artifacts"]["BOOT.bin"], True)
        self.assertEqual(sorted(manifest["boot_files_in_image"]),
                         sorted(determinism.AM2_BOOT_INPUTS))
        import sign_sd_image
        self.assertEqual(
            sign_sd_image.MANIFEST_POLICIES[(AM2_SCHEMA, "am2-s19-sd-swap")],
            sign_sd_image.COMMON_ZYNQ_ARTIFACTS)
        # Byte-identity with the default standalone product (same epoch).
        output_default = Path(self._tmp.name) / "mode-default-twin"
        self.run_route(output_default, target="am2-s19",
                       args=("--standalone", "--disk-image"))
        image_swap = (output_swap / "dcentos-am2-sd.img").read_bytes()
        image_default = (output_default / "dcentos-am2-sd.img").read_bytes()
        self.assertEqual(image_swap, image_default,
                         "--sd-swap and the default build must be byte-identical "
                         "(the channel-named alias of the same full-card product)")
        # And the piggyback image of the same epoch DIFFERS (mode separation).
        output_piggy = Path(self._tmp.name) / "mode-piggy-twin"
        self.run_route(output_piggy, target="am2-s19",
                       args=("--piggyback", "--disk-image"))
        self.assertNotEqual(image_swap,
                            (output_piggy / "dcentos-am2-sd.img").read_bytes())

    def test_contradictory_mode_flags_are_refused(self):
        output = Path(self._tmp.name) / "refuse-contradictory"
        result = self.run_route(output, target="am2-s19",
                                args=("--sd-swap", "--piggyback"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Contradictory am2 mode flags", result.stdout + result.stderr)
        self.assertFalse(output.exists(), "no output may exist after the refusal")

    def test_sd_swap_flag_is_refused_for_the_am1_route(self):
        output = Path(self._tmp.name) / "refuse-sdswap-am1"
        env = os.environ.copy()
        env.pop("SOURCE_DATE_EPOCH", None)
        env.pop("DCENTOS_AM2_BOARD_TARGET", None)
        env["DCENTOS_SD_OUTPUT_DIR"] = str(output)
        result = subprocess.run(
            ["bash", str(self.firmware / "scripts" / "build_sd_image.sh"),
             "--sd-swap"], cwd=self.firmware, env=env,
            capture_output=True, text=True, timeout=120)
        self.assertNotEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertIn("--sd-swap selects the am2 sd-swap channel mode", combined)

    def test_piggyback_p1_is_identical_across_the_target_class(self):
        """The class law extended per-mode: the piggyback p1 boot partition
        is byte-identical across all three targets (only p3's pinned uuid
        differs per target) and differs from the full-card p1."""
        images = {}
        for target in AM2_TARGETS:
            output, manifest, image = self._build_mode(target, "--piggyback")
            with self.subTest(target=target):
                self.assertEqual(manifest["mode"], "piggyback")
            images[target] = image
        p1 = lambda img: img[2048 * 512:(2048 + 196608) * 512]  # noqa: E731
        self.assertEqual(p1(images["am2-s17p"]), p1(images["am2-s19"]))
        self.assertEqual(p1(images["am2-s19"]), p1(images["am2-t19"]))
        _, _, full_image = self._build_mode("am2-s19", "--standalone")
        self.assertNotEqual(p1(images["am2-s19"]), p1(full_image),
                            "piggyback p1 (nine files) must differ from the "
                            "full-card p1 (ten files)")

    def _build_mode(self, target: str, mode_flag: str) -> tuple[Path, dict, bytes]:
        output = Path(self._tmp.name) / f"unit-{target}-{mode_flag.strip('-')}"
        self.addCleanup(shutil.rmtree, output, ignore_errors=True)
        result = self.run_route(output, target=target,
                                args=(mode_flag, "--disk-image"))
        self.assertEqual(result.returncode, 0,
                         f"{target} {mode_flag} build failed:\n{result.stdout}\n{result.stderr}")
        image_path = output / "dcentos-am2-sd.img"
        manifest = json.loads(
            (output / "dcentos-am2-sd.img.manifest.json").read_text(encoding="utf-8"))
        return output, manifest, image_path.read_bytes()

    def test_disk_image_is_required_for_am2(self):
        output = Path(self._tmp.name) / "refuse-nodisk"
        result = self.run_route(output, target="am2-s19", args=("--standalone",))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("REQUIRES --disk-image", result.stdout + result.stderr)

    def test_ambiguous_am1_and_am2_targets_are_refused(self):
        output = Path(self._tmp.name) / "refuse-ambiguous"
        result = self.run_route(output, target="am2-s19",
                                extra_env={"DCENTOS_S9_BOARD_TARGET": "am1-s9i"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Ambiguous board targets", result.stdout + result.stderr)

    # ------------------------------------------------------------------
    # 4. Manifest/integrity + per-class boot-partition law (real builds)
    # ------------------------------------------------------------------

    def _build_target(self, target: str) -> tuple[Path, dict, bytes]:
        output = Path(self._tmp.name) / f"unit-{target}"
        self.addCleanup(shutil.rmtree, output, ignore_errors=True)
        result = self.run_route(output, target=target)
        self.assertEqual(result.returncode, 0,
                         f"{target} build failed:\n{result.stdout}\n{result.stderr}")
        image_path = output / "dcentos-am2-sd.img"
        manifest = json.loads(
            (output / "dcentos-am2-sd.img.manifest.json").read_text(encoding="utf-8"))
        return output, manifest, image_path.read_bytes()

    def test_manifest_is_the_signer_admitted_integrity_record(self):
        output, manifest, image = self._build_target("am2-s19")
        # The signer's policy table must admit this (schema, target) pair —
        # otherwise the F-6 admission path cannot sign the image at all.
        import sign_sd_image
        for target in AM2_TARGETS:
            with self.subTest(target=target):
                self.assertIn(
                    (AM2_SCHEMA, f"{target}-sd"),
                    sign_sd_image.MANIFEST_POLICIES,
                    "sign_sd_image.py must carry the am2 signing policy")
        self.assertEqual(manifest["schema"], AM2_SCHEMA)
        self.assertEqual(manifest["target"], "am2-s19-sd")
        self.assertEqual(manifest["image"], "dcentos-am2-sd.img")
        self.assertEqual(manifest["image_size_bytes"], len(image))
        self.assertTrue(manifest["boot_artifacts_complete"])
        self.assertFalse(manifest["nand_writes"])
        self.assertEqual(manifest["physical_qualification"], "pending")
        # Lab-escape honesty (synthetic inputs are not the donor set).
        self.assertFalse(manifest["boot_inputs_donor_pinned"])
        # Every consumed input is pinned.
        self.assertEqual(
            sorted(manifest["pins"]),
            sorted([*determinism.AM2_BOOT_INPUTS,
                    "rootfs.squashfs", "data.ext4", "boot.vfat"]))
        for name, pin in manifest["pins"].items():
            self.assertIn("sha256", pin)
            self.assertGreater(pin["bytes"], 0)
        # The unsigned-lab admission ran as part of the build (rc=0 proves
        # it: the builder fails hard when the signer admission fails).

    def test_geometry_and_p2_readback_for_every_target(self):
        from native_zynq_sd.current_release import profile
        rootfs = (self.firmware / "buildroot" / "output" / "images" /
                  "rootfs.squashfs").read_bytes()
        images = {}
        for target in AM2_TARGETS:
            output, manifest, image = self._build_target(target)
            selected = profile(target)
            with self.subTest(target=target):
                self.assertEqual(len(image), selected["image_bytes"])
                self.assertEqual(manifest["partitions"],
                                 [list(p) for p in selected["partitions"]])
                self.assertEqual(manifest["data_uuid"], selected["data_uuid"])
                # p2 = the rootfs input, verbatim (the raw-copy law).
                p2_start = selected["partitions"][1][0] * 512
                self.assertEqual(image[p2_start:p2_start + len(rootfs)], rootfs)
                # MBR: signature, p1 bootable + type 0x0C, p2/p3 type 0x83.
                self.assertEqual(image[510:512], b"\x55\xaa")
                self.assertEqual(image[446], 0x80)
                self.assertEqual(image[446 + 4], 0x0C)
                self.assertEqual(image[446 + 16 + 4], 0x83)
                self.assertEqual(image[446 + 32 + 4], 0x83)
                images[target] = image
        # The p1 boot partition is IDENTICAL across the whole target class
        # (the ten donor pins are class-shared; only p3's pinned uuid and
        # the manifest differ per target) — the release-composer law.
        p1 = lambda img: img[2048 * 512:(2048 + 196608) * 512]  # noqa: E731
        p2 = lambda img: img[198656 * 512:(198656 + 98304) * 512]  # noqa: E731
        self.assertEqual(p1(images["am2-s17p"]), p1(images["am2-s19"]))
        self.assertEqual(p1(images["am2-s19"]), p1(images["am2-t19"]))
        self.assertEqual(p2(images["am2-s17p"]), p2(images["am2-s19"]))
        self.assertEqual(p2(images["am2-s19"]), p2(images["am2-t19"]))
        # And the images as a whole DO differ (per-target /data uuid in p3).
        self.assertNotEqual(images["am2-s17p"], images["am2-t19"])


if __name__ == "__main__":
    unittest.main()
