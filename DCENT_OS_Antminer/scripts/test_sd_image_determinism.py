#!/usr/bin/env python3
"""Determinism contract gate for scripts/build_sd_image.sh (SOURCE_DATE_EPOCH).

Closes register row 6 of the 2026-10-13 SD-image health register
:
the S9 SD builder was not byte-reproducible -- uImage/uramdisk embed mkimage
build timestamps and dcentos-sd.img embedded per-run MBR/FAT ids and FAT
directory times. The fix is environment-only (SOURCE_DATE_EPOCH plumbing; no
tool changes, the pinned mkimage stays untouched). This suite proves the
contract with sandboxed fixture builds -- tiny synthetic boot inputs, no
gitignored held-asset dependency, so it runs in any worktree:

  1. two builds with the same SOURCE_DATE_EPOCH produce byte-identical
     BOOT.BIN / uEnv.txt / system.bit / uImage / devicetree.dtb /
     uramdisk.image.gz / dcentos-sd.img, and the pinned metadata derives
     from the epoch (mkimage ih_time, MBR disk id, FAT volume id, manifest
     created_utc + image_sha256);
  2. two builds WITHOUT the environment variable keep the historical
     build-clock behavior (uImage headers differ and carry the current wall
     clock, the .img differs) -- the default mode is unchanged;
  3. a malformed SOURCE_DATE_EPOCH is refused before any output is written.

Wave-13 sd-zynq lane (2026-10-15) extends the SAME contract to the AM2
X17/X19 image class (`Am2SdImageDeterminismTests`): the builder's am2 route
(DCENTOS_AM2_BOARD_TARGET=am2-s17p|am2-s19|am2-t19, the three-partition
XIL2/XIL3 geometry) must be byte-reproducible under SOURCE_DATE_EPOCH (p1
FAT32 volume id + directory times, p3 ext4 superblock times, MBR disk id all
epoch-derived; the ten pinned boot inputs are pure copies) and must keep
per-build timestamps when the variable is unset. Synthetic boot inputs carry
the EXACT pinned byte sizes so the FAT layout matches the production
geometry; the donor-pin gate is exercised through its explicit lab escape
(`DCENT_AM2_ALLOW_NONDONOR_BOOT_INPUTS=1`), and the synthetic inputs never
match the real donor pins, so every epoch build here also proves the escape
is what admitted them (manifest `boot_inputs_donor_pinned=false`).

Wave-14 sd-piggyback-swap lane (2026-10-15) adds the MODE law: the am2
piggyback mode (--piggyback, the nine-file stock-NAND-coexistence card
without boot.bin) is byte-reproducible under the same epoch contract, and
its p1 pins the coexistence file-set law (no boot.bin bytes, u-boot.img
present).

The builder under test is a byte copy of the repo script run from a sandbox
tree (its paths are script-relative), with the full signer closure so the
unsigned-lab admission path executes exactly as in production. Linux-only
(mkimage/mkfs.vfat/sfdisk/mtools/mke2fs/e2fsck), matching the blocking-gate
host.
"""
from __future__ import annotations

import gzip
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent

# The sandbox needs the builder plus the exact signer closure it execs in
# Phase 8 (sign_sd_image.sh -> sign_sd_image.py -> these modules); a future
# import added there fails this suite loud instead of silently skipping.
SANDBOX_FILES = (
    "build_sd_image.sh",
    "sd_ext_rootfs_type.py",
    "sign_sd_image.sh",
    "sign_sd_image.py",
    "release_set_publication.py",
    "sign_release_receipt.py",
    "atomic_publish_file.py",
    "atomic_publish_directory.py",
    "durable_file_io.py",
)

BOOT_FILES = (
    "BOOT.BIN",
    "uEnv.txt",
    "system.bit",
    "uImage",
    "devicetree.dtb",
    "uramdisk.image.gz",
)

# The ten AM2 boot inputs with their EXACT pinned byte sizes (mirrors
# native_zynq_sd/boot_assets.py AM2_BOOT_PINS — the am2 unit suite pins the
# builder's table to that source of truth; here the sizes reproduce the
# production FAT layout) and the magic bytes the builder structurally checks.
AM2_BOOT_INPUTS = {
    "am2-fabric.itb": (2084351, "d00dfeed"),
    "boot.bin": (78039, None),
    "devicetree.dtb": (16454, "d00dfeed"),
    "miner.btm": (2048, None),
    "miner.btm.sig": (256, None),
    "system.bit.gz": (259234, "1f8b"),
    "system_bm.bit.gz": (365657, "1f8b"),
    "u-boot.img": (572780, None),
    "uEnv.txt": (4375, None),
    "uImage": (2827808, "27051956"),
}

# AM2 geometry law (native_zynq_sd/current_release.py; make_boot_{s17,s19}.sh
# proven; the shipped XIL2/XIL3 images): 209 MiB, p1 FAT32 @2048 sectors,
# p2 raw squashfs @198656, p3 ext4 /data @296960.
AM2_IMAGE_BYTES = 219152384
AM2_PARTITIONS = [[2048, 196608, 12], [198656, 98304, 131], [296960, 131072, 131]]
AM2_DATA_UUIDS = {
    "am2-s17p": "8b894379-3478-5f80-b4e8-3358aaf53076",
    "am2-s19": "55c9d40f-7bac-5346-8046-57a8f661ac61",
    "am2-t19": "32fa8733-adf1-5be8-b507-308647b63073",
}

EPOCH = 1600000000  # 2020-09-13 12:26:40 UTC
EPOCH_UTC = "2020-09-13 12:26:40 UTC"


def make_sandbox(base: Path) -> Path:
    """Assemble a minimal firmware tree with synthetic extraction fixtures.

    Mirrors the builder's own path resolution: <base>/firmware/scripts,
    <base>/extractions/s9 (PROJECT_ROOT-relative, like
    DCENT_OS_Antminer/extractions/s9 in the real tree) and
    <base>/firmware/buildroot/... so the primary (non-fallback) extraction
    path is exercised.
    """
    firmware = base / "firmware"
    scripts = firmware / "scripts"
    scripts.mkdir(parents=True)
    for name in SANDBOX_FILES:
        shutil.copy2(SCRIPTS / name, scripts / name)

    extractions = base / "extractions" / "s9"
    extractions.mkdir(parents=True)

    # Kernel fixture: valid ARM zImage magic (0x016F2818, raw 18 28 6f 01)
    # at offset +0x24 so the builder's magic check passes clean.
    kernel = bytearray(b"K" * 4096)
    kernel[36:40] = bytes.fromhex("18286f01")
    (extractions / "kernel.bin").write_bytes(kernel)

    # Recovery FIT: a REAL FIT wrapping the kernel fixture as kernel@1,
    # built once here under a fixed epoch (mkimage embeds the timestamp —
    # the FIT is input-only, it never lands in any output hash). Since the
    # wave-13 recovery-rails custody hardening, the builder requires the
    # cached kernel's size to equal the FIT's OWN kernel@1 Data Size
    # (dumpimage -l) — a filler stand-in now correctly fails custody, so
    # this fixture must satisfy the law rather than dodge it.
    its = extractions / "sandbox.its"
    its.write_text(
        "/dts-v1/;\n/ {\n"
        '  description = "determinism-sandbox";\n'
        "  #address-cells = <1>;\n"
        '  images { kernel@1 { description = "k"; data = /incbin/("kernel.bin"); '
        'type = "kernel"; arch = "arm"; os = "linux"; compression = "none"; '
        "load = <0x8000>; entry = <0x8000>; }; };\n"
        '  configurations { default = "c"; c { description = "c"; kernel = "kernel@1"; }; };\n'
        "};\n"
    )
    fit_env = os.environ.copy()
    fit_env["SOURCE_DATE_EPOCH"] = "1600000000"
    subprocess.run(
        ["mkimage", "-f", str(its), "-r", str(extractions / "mtd6_recovery.bin")],
        cwd=extractions, env=fit_env, capture_output=True, check=True,
    )
    its.unlink()

    # FPGA bitstream fixture: a clean gzip member (gunzips to 2 MiB so the
    # builder's "expected ~2 MB" sanity note stays above its warn line).
    (extractions / "mtd2_fpga1.bin").write_bytes(gzip.compress(b"\x00" * (2 * 1024 * 1024)))

    # DTB fixture: copied verbatim into the output.
    (extractions / "s9_devicetree.dtb").write_bytes(b"D" * 4096)

    # BOOT.BIN fixture: must clear the builder's 500000-byte floor.
    (extractions / "sd_recovery_BOOT.BIN").write_bytes(b"B" * 600001)

    # Rootfs fixture (squashfs mode): incompressible-ish bytes; one file
    # shared by both compared builds, so its content need not be canonical.
    images = firmware / "buildroot" / "output" / "images"
    images.mkdir(parents=True)
    images.joinpath("rootfs.squashfs").write_bytes(
        random.Random(0).randbytes(256 * 1024)
    )
    return firmware


def run_builder(firmware: Path, output: Path, epoch: str | None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env.pop("SOURCE_DATE_EPOCH", None)
    env.pop("TZ", None)
    if epoch is not None:
        env["SOURCE_DATE_EPOCH"] = epoch
    env["DCENTOS_SD_OUTPUT_DIR"] = str(output)
    result = subprocess.run(
        ["bash", str(firmware / "scripts" / "build_sd_image.sh"),
         "--standalone", "--disk-image"],
        cwd=firmware, env=env, capture_output=True, text=True, timeout=120,
    )
    return result


def make_am2_fixtures(firmware: Path) -> Path:
    """Synthetic AM2 boot inputs (exact pinned sizes, correct magics) + rootfs.

    The content is deterministic filler — these can never match the real
    donor pins, which is exactly what the am2 epoch tests need: every build
    here runs under the explicit lab escape and the manifest must record
    `boot_inputs_donor_pinned=false` (proving the fail-closed gate, not a
    bypass of it).
    """
    boot_inputs = firmware.parent / "am2-boot-inputs"
    boot_inputs.mkdir(parents=True)
    for index, (name, (size, magic)) in enumerate(sorted(AM2_BOOT_INPUTS.items())):
        data = bytearray(random.Random(0xA2_00 + index).randbytes(size))
        if magic is not None:
            data[: len(magic) // 2] = bytes.fromhex(magic)
        (boot_inputs / name).write_bytes(bytes(data))
    images = firmware / "buildroot" / "output" / "images"
    images.mkdir(parents=True, exist_ok=True)
    images.joinpath("rootfs.squashfs").write_bytes(
        b"hsqs" + random.Random(0xA2_FF).randbytes(4 * 1024 * 1024)
    )
    return boot_inputs


def run_am2_builder(
    firmware: Path, boot_inputs: Path, output: Path, epoch: str | None,
    target: str = "am2-s19", mode_flag: str = "--standalone",
) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env.pop("SOURCE_DATE_EPOCH", None)
    env.pop("TZ", None)
    env.pop("DCENT_AM2_ALLOW_NONDONOR_BOOT_INPUTS", None)
    if epoch is not None:
        env["SOURCE_DATE_EPOCH"] = epoch
    env["DCENTOS_SD_OUTPUT_DIR"] = str(output)
    env["DCENTOS_AM2_BOARD_TARGET"] = target
    env["DCENTOS_AM2_BOOT_INPUTS"] = str(boot_inputs)
    # Synthetic fixtures never match the real donor pins: exercise the
    # route through its EXPLICIT lab escape (the fail-closed default is a
    # dedicated unit test in test_sd_image_am2_targets.py).
    env["DCENT_AM2_ALLOW_NONDONOR_BOOT_INPUTS"] = "1"
    return subprocess.run(
        ["bash", str(firmware / "scripts" / "build_sd_image.sh"),
         mode_flag, "--disk-image"],
        cwd=firmware, env=env, capture_output=True, text=True, timeout=300,
    )


def ih_time(image: bytes) -> int:
    """Legacy uImage header timestamp (big-endian u32 at offset 8)."""
    return struct.unpack(">I", image[8:12])[0]


class SdImageDeterminismTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix=".sd-determinism-")
        base = Path(cls._tmp.name)
        cls.firmware = make_sandbox(base)
        # The sandbox builder must be the real script (byte copy of the
        # repository file), not a stale or hand-written stand-in.
        self_src = (SCRIPTS / "build_sd_image.sh").read_bytes()
        self_copy = (cls.firmware / "scripts" / "build_sd_image.sh").read_bytes()
        assert self_src == self_copy, "sandbox builder diverged from the repo script"

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _build(self, name: str, epoch: str | None) -> Path:
        output = Path(self._tmp.name) / name
        result = run_builder(self.firmware, output, epoch)
        self.assertEqual(
            result.returncode, 0,
            f"builder failed ({name}):\n{result.stdout}\n{result.stderr}")
        for artifact in (*BOOT_FILES, "dcentos-sd.img"):
            self.assertTrue((output / artifact).is_file(),
                            f"{name}: missing output artifact {artifact}")
        return output

    def test_two_epoch_builds_are_byte_identical_and_pinned_to_the_epoch(self):
        first = self._build("epoch-a", str(EPOCH))
        time.sleep(1.2)  # prove the wall clock moved; the outputs must not
        second = self._build("epoch-b", str(EPOCH))

        for artifact in (*BOOT_FILES, "dcentos-sd.img"):
            self.assertEqual(
                (first / artifact).read_bytes(), (second / artifact).read_bytes(),
                f"SOURCE_DATE_EPOCH builds differ in {artifact}")

        # The pinned metadata derives from the epoch, not the build clock.
        self.assertEqual(ih_time((first / "uImage").read_bytes()), EPOCH)
        self.assertEqual(ih_time((first / "uramdisk.image.gz").read_bytes()), EPOCH)

        image = (first / "dcentos-sd.img").read_bytes()
        disk_id = EPOCH & 0xFFFFFFFF
        self.assertEqual(struct.unpack("<I", image[440:444])[0], disk_id,
                         "MBR disk id must be the epoch-derived label-id")
        volume_id = struct.unpack("<I", image[1048576 + 67:1048576 + 71])[0]
        self.assertEqual(volume_id, disk_id,
                         "FAT32 volume id must be the epoch-derived mkfs.vfat -i id")

        manifest = json.loads(
            (first / "dcentos-sd.img.manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["created_utc"], EPOCH_UTC)
        import hashlib
        self.assertEqual(manifest["image_sha256"],
                         hashlib.sha256(image).hexdigest())
        self.assertTrue(manifest["boot_artifacts_complete"])

    def test_default_mode_keeps_build_clock_behavior(self):
        started = int(time.time())
        first = self._build("default-a", None)
        time.sleep(2.2)  # cross the 2 s FAT / 1 s ih_time granularity floor
        second = self._build("default-b", None)
        finished = int(time.time())

        # Historically time-stamped artifacts still differ between builds...
        for artifact in ("uImage", "uramdisk.image.gz", "dcentos-sd.img"):
            self.assertNotEqual(
                (first / artifact).read_bytes(), (second / artifact).read_bytes(),
                f"default-mode {artifact} must keep per-build timestamps")

        # ...and the embedded times are the current wall clock (the test's
        # own execution window), i.e. unset behavior is unchanged.
        for build in (first, second):
            stamp = ih_time((build / "uImage").read_bytes())
            self.assertTrue(started - 2 <= stamp <= finished + 2,
                            f"unset-mode ih_time {stamp} outside the test window "
                            f"[{started}, {finished}]")

        # Time-free artifacts remain identical (pure copies of the inputs).
        for artifact in ("BOOT.BIN", "uEnv.txt", "system.bit", "devicetree.dtb"):
            self.assertEqual((first / artifact).read_bytes(),
                             (second / artifact).read_bytes())

    def test_malformed_source_date_epoch_is_refused_before_any_output(self):
        output = Path(self._tmp.name) / "refused"
        result = run_builder(self.firmware, output, "2026-13-32-not-a-number")
        self.assertNotEqual(result.returncode, 0,
                            "malformed SOURCE_DATE_EPOCH must fail the build")
        self.assertIn("SOURCE_DATE_EPOCH", result.stdout + result.stderr)
        self.assertFalse(output.exists(),
                         "no output may exist after the refusal")


class Am2SdImageDeterminismTests(unittest.TestCase):
    """SOURCE_DATE_EPOCH contract for the AM2 X17/X19 SD image class.

    The am2 route (build_sd_image.sh DCENTOS_AM2_BOARD_TARGET) produces the
    three-partition XIL2/XIL3-geometry image (register row 11 of the
    2026-10-13 SD-image health register): p1 FAT32 boot, p2 raw squashfs
    root, p3 ext4 /data. Same law as the S9 class: two epoch builds must be
    byte-identical with epoch-derived metadata; unset builds keep build-clock
    bytes in exactly the time-dependent regions and stay pure copies
    everywhere else.

    Scratch law: each build materializes ~0.5 GiB transiently and every
    output is a 209 MiB image, so this class stages under the repo's
    gitignored <repo-root>/scratch/ when that is writable (GB-scale SD work
    never rides a small tmpfs /tmp), falling back to the system default only
    when it is not. Outputs are removed per-test to bound peak usage.
    """

    @classmethod
    def setUpClass(cls):
        # SCRIPTS = <repo>/DCENT_OS_Antminer/scripts -> parents[2] = repo root.
        repo_scratch = SCRIPTS.parents[2] / "scratch"
        scratch_dir = None
        try:
            repo_scratch.mkdir(parents=True, exist_ok=True)
            scratch_dir = repo_scratch if os.access(repo_scratch, os.W_OK) else None
        except OSError:
            scratch_dir = None
        cls._tmp = tempfile.TemporaryDirectory(prefix=".sd-am2-determinism-",
                                               dir=scratch_dir)
        base = Path(cls._tmp.name)
        cls.firmware = make_sandbox(base)
        self_src = (SCRIPTS / "build_sd_image.sh").read_bytes()
        self_copy = (cls.firmware / "scripts" / "build_sd_image.sh").read_bytes()
        assert self_src == self_copy, "sandbox builder diverged from the repo script"
        cls.boot_inputs = make_am2_fixtures(cls.firmware)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _build(self, name: str, epoch: str | None, target: str = "am2-s19",
               mode_flag: str = "--standalone") -> Path:
        output = Path(self._tmp.name) / name
        self.addCleanup(shutil.rmtree, output, ignore_errors=True)
        result = run_am2_builder(self.firmware, self.boot_inputs, output, epoch,
                                 target, mode_flag)
        self.assertEqual(
            result.returncode, 0,
            f"am2 builder failed ({name}):\n{result.stdout}\n{result.stderr}")
        image = output / "dcentos-am2-sd.img"
        self.assertTrue(image.is_file(), f"{name}: missing dcentos-am2-sd.img")
        return output

    def test_two_epoch_builds_are_byte_identical_and_pinned_to_the_epoch(self):
        first = self._build("am2-epoch-a", str(EPOCH))
        time.sleep(1.2)  # prove the wall clock moved; the outputs must not
        second = self._build("am2-epoch-b", str(EPOCH))

        image_a = (first / "dcentos-am2-sd.img").read_bytes()
        image_b = (second / "dcentos-am2-sd.img").read_bytes()
        self.assertEqual(image_a, image_b, "SOURCE_DATE_EPOCH am2 builds differ")

        # Exact geometry (the XIL2/XIL3 layout law).
        self.assertEqual(len(image_a), AM2_IMAGE_BYTES)
        manifest = json.loads(
            (first / "dcentos-am2-sd.img.manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], "dcentos.am2_sd_image_manifest.v1")
        self.assertEqual(manifest["target"], "am2-s19-sd")
        self.assertEqual(manifest["board_target"], "am2-s19")
        self.assertEqual(manifest["partitions"], AM2_PARTITIONS)
        self.assertEqual(manifest["data_uuid"], AM2_DATA_UUIDS["am2-s19"])
        self.assertEqual(manifest["created_utc"], EPOCH_UTC)
        import hashlib
        self.assertEqual(manifest["image_sha256"],
                         hashlib.sha256(image_a).hexdigest())
        self.assertTrue(manifest["boot_artifacts_complete"])
        # Lab-escape honesty: synthetic inputs are NOT donor-pinned and the
        # manifest must say so (the fail-closed default admitted them only
        # through DCENT_AM2_ALLOW_NONDONOR_BOOT_INPUTS=1).
        self.assertFalse(manifest["boot_inputs_donor_pinned"])
        # Every consumed input is pinned in the custody record.
        self.assertEqual(
            sorted(manifest["pins"]),
            sorted([*AM2_BOOT_INPUTS, "rootfs.squashfs", "data.ext4", "boot.vfat"]))

        # Epoch-derived metadata inside the bytes: MBR disk id (offset 440)
        # and the FAT32 volume id (p1 VBR +67) both = epoch low-32.
        disk_id = EPOCH & 0xFFFFFFFF
        self.assertEqual(struct.unpack("<I", image_a[440:444])[0], disk_id,
                         "MBR disk id must be the epoch-derived label-id")
        volume_id = struct.unpack("<I", image_a[1048576 + 67:1048576 + 71])[0]
        self.assertEqual(volume_id, disk_id,
                         "FAT32 volume id must be the epoch-derived mkfs.vfat -i id")
        # MBR signature + partition-type bytes at the pinned geometry.
        self.assertEqual(image_a[510:512], b"\x55\xaa")
        self.assertEqual(image_a[446 + 4], 0x0C)  # p1 type 0x0C at entry 0
        self.assertEqual(image_a[446 + 16 + 4], 0x83)  # p2 type at entry 1

        # The p2 payload is the rootfs input verbatim (raw squashfs copy).
        rootfs = (self.firmware / "buildroot" / "output" / "images" /
                  "rootfs.squashfs").read_bytes()
        p2_start = AM2_PARTITIONS[1][0] * 512
        self.assertEqual(image_a[p2_start:p2_start + len(rootfs)], rootfs)
        # And the p2 tail (payload end..partition end) is zeros.
        p2_end = (AM2_PARTITIONS[1][0] + AM2_PARTITIONS[1][1]) * 512
        self.assertEqual(image_a[p2_start + len(rootfs):p2_end], b"\x00" * (p2_end - p2_start - len(rootfs)))

    def test_am2_epoch_determinism_holds_across_the_target_class(self):
        """The law is per-class, not per-target: am2-s17p and am2-t19 epoch
        builds are byte-stable too (their only per-target byte difference is
        the /data uuid embedded in p3 — same epoch + same inputs otherwise)."""
        for target in ("am2-s17p", "am2-t19"):
            with self.subTest(target=target):
                first = self._build(f"am2-{target}-a", str(EPOCH), target)
                time.sleep(1.2)
                second = self._build(f"am2-{target}-b", str(EPOCH), target)
                self.assertEqual(
                    (first / "dcentos-am2-sd.img").read_bytes(),
                    (second / "dcentos-am2-sd.img").read_bytes(),
                    f"SOURCE_DATE_EPOCH am2 builds differ for {target}")
                manifest = json.loads(
                    (first / "dcentos-am2-sd.img.manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["target"], f"{target}-sd")
                self.assertEqual(manifest["data_uuid"], AM2_DATA_UUIDS[target])

    def test_piggyback_mode_epoch_builds_are_byte_identical(self):
        """Wave-14 sd-piggyback-swap: the piggyback mode (the nine-file
        stock-NAND-coexistence card, no boot.bin) holds the same SOURCE_DATE_
        EPOCH law — two epoch builds are byte-identical, the manifest records
        the mode/target, and the FAT holds the coexistence file-set law
        (boot.bin absent, u-boot.img present)."""
        first = self._build("am2-piggy-epoch-a", str(EPOCH), mode_flag="--piggyback")
        time.sleep(1.2)
        second = self._build("am2-piggy-epoch-b", str(EPOCH), mode_flag="--piggyback")

        image_a = (first / "dcentos-am2-sd.img").read_bytes()
        image_b = (second / "dcentos-am2-sd.img").read_bytes()
        self.assertEqual(image_a, image_b,
                         "SOURCE_DATE_EPOCH am2 piggyback builds differ")
        self.assertEqual(len(image_a), AM2_IMAGE_BYTES)
        manifest = json.loads(
            (first / "dcentos-am2-sd.img.manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], "dcentos.am2_sd_image_manifest.v1")
        self.assertEqual(manifest["target"], "am2-s19-sd-piggyback")
        self.assertEqual(manifest["mode"], "piggyback")
        self.assertEqual(manifest["created_utc"], EPOCH_UTC)
        # Mode file-set law, pinned in the bytes: the staged boot.bin content
        # is NOT in p1 while u-boot.img (the stock-chain entry) IS.
        p1 = image_a[2048 * 512:(2048 + 196608) * 512]
        self.assertNotIn((self.boot_inputs / "boot.bin").read_bytes(), p1,
                         "piggyback p1 must not contain the card SPL boot.bin")
        self.assertIn((self.boot_inputs / "u-boot.img").read_bytes(), p1,
                      "piggyback p1 must carry u-boot.img")
        # The p2 payload stays the verbatim rootfs copy in this mode too.
        rootfs = (self.firmware / "buildroot" / "output" / "images" /
                  "rootfs.squashfs").read_bytes()
        p2_start = AM2_PARTITIONS[1][0] * 512
        self.assertEqual(image_a[p2_start:p2_start + len(rootfs)], rootfs)

    def test_default_mode_keeps_build_clock_behavior(self):
        first = self._build("am2-default-a", None)
        time.sleep(2.2)  # cross the FAT 2 s / ext4 superblock time granularity
        second = self._build("am2-default-b", None)

        image_a = (first / "dcentos-am2-sd.img").read_bytes()
        image_b = (second / "dcentos-am2-sd.img").read_bytes()
        self.assertNotEqual(image_a, image_b,
                            "default-mode am2 image must keep per-build timestamps")

        # Time-FREE regions stay identical: the p2 raw-squashfs payload is a
        # pure copy of the input in BOTH modes (the am2 ten boot inputs are
        # pinned copies inside p1's FAT, whose directory times legitimately
        # differ in default mode — the S9 class pins this by file instead).
        rootfs = (self.firmware / "buildroot" / "output" / "images" /
                  "rootfs.squashfs").read_bytes()
        p2_start = AM2_PARTITIONS[1][0] * 512
        self.assertEqual(image_a[p2_start:p2_start + len(rootfs)], rootfs)
        self.assertEqual(image_b[p2_start:p2_start + len(rootfs)], rootfs)
        # The FAT *file contents* are identical too: extract the uImage
        # payload region through the pinned uImage bytes (pure copy).
        uimage = (self.boot_inputs / "uImage").read_bytes()
        self.assertIn(uimage[:64], image_a)
        self.assertIn(uimage[:64], image_b)


if __name__ == "__main__":
    unittest.main()
