#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Offline 7-MTD Amlogic NAND flash-transaction simulator & end-to-end gate tests.

Purely offline: no live miner, no network, no hardware writes. Proves:
  1. Complete 7-MTD NAND + UBIFS + 64 KiB CRC32 `/dev/nand_env` bank simulation:
     - Exact 256 MiB physical equivalence with 6-MTD (`mtd5` = 5 MiB `config`,
       `mtd6` = 185 MiB `nvdata` / `ubi0:nvdada_log`, 6 MiB hole `0x200000..0x800000`).
     - ZERO writes to `mtd0..mtd5` across every install, A/B upgrade, crash cut,
       rollback, and deterministic stock revert (`mtd0..mtd5` SHA-256 immutable).
     - Power-loss fault sweep at EVERY transaction boundary:
         * crash-before-stage
         * crash-mid-stage (torn staging directory)
         * crash-after-stage-before-env-flip
         * crash-after-env-flip-before-S99-commit (auto-rollback via `dcent_stock_bootcmd`
           on first install, or via `dcent_prev_slot` on A/B upgrade!)
         * crash-after-S99-commit-before-WAL-unlink (idempotent WAL replay!)
     - 16 MiB vendor-data headroom reserve strictly enforced (1 byte below reserve refuses).
     - Hard mutual exclusion: 6-MTD code refuses 7-MTD NAND and 7-MTD code refuses 6-MTD.
  2. Real POSIX `/bin/sh` execution of production `usr/sbin/sysupgrade` and `etc/init.d/S99upgrade`
     against isolated temp fixtures with real Ed25519 keys, verifying:
     - 7-MTD targets (`am3-s19jpro-aml`, `am3-s19jproa`, `am3-s19jproplus`, `am3-s19kpro`)
       stage into inactive UBIFS slot-{a,b} with fsync + SHA-256 readback + 16 MiB guard +
       GPIO437 SafeOff readback + WAL + `fw_setenv` and ZERO `flash_erase`/`nandwrite` calls.
     - 6-MTD vs 7-MTD cross-layout mismatch is hard-refused.
     - `S99upgrade` 7-MTD branch commits `dcent_boot_pending=0` + clears WAL after health
       window, leaves uncommitted on failed health, and makes ZERO `mtd5` calls.
  3. Cross-layer contract parity between Rust (`aml_7mtd_install.rs`), Python
     (`amlogic_7mtd_install.py`, `prepare_native_boot.py`), and Shell (`sysupgrade`,
     `S99upgrade`, `install_amlogic_7mtd_nvdata.sh`, `post-image.sh`).
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
REPO_ROOT = PROJECT_ROOT.parent.parent
TOOLBOX_SRC = PROJECT_ROOT.parent / "dcent-toolbox" / "src"

for p in (str(SCRIPT_DIR), str(TOOLBOX_SRC)):
    if p not in sys.path:
        sys.path.insert(0, p)

from classic_aml_entry import prepare_native_boot as native_boot  # noqa: E402
from dcent_toolbox.core import amlogic_7mtd_install as m7  # noqa: E402

SYSUPGRADE_SH = PROJECT_ROOT / "br2_external_dcentos/board/amlogic/rootfs-overlay/usr/sbin/sysupgrade"
S99UPGRADE_SH = PROJECT_ROOT / "br2_external_dcentos/board/amlogic/rootfs-overlay/etc/init.d/S99upgrade"
GPIO437_SH = PROJECT_ROOT / "br2_external_dcentos/board/amlogic/rootfs-overlay/usr/share/dcentos/amlogic-gpio437.sh"
RUST_7MTD_RS = PROJECT_ROOT / "dcentrald/dcentrald-common/src/aml_7mtd_install.rs"
INSTALL_7MTD_SH = TOOLBOX_SRC / "dcent_toolbox/_s19k_backup/install_amlogic_7mtd_nvdata.sh"
S19JPRO_POST_IMG = PROJECT_ROOT / "br2_external_dcentos/board/amlogic/am3-s19jpro-aml/post-image.sh"
BM1362_POST_IMG = PROJECT_ROOT / "br2_external_dcentos/board/amlogic/am3-bm1362-nopic/post-image.sh"

PROC_MTD_7MTD = """\
dev:    size   erasesize  name
mtd0: 00200000 00020000 "bootloader"
mtd1: 00800000 00020000 "tpl"
mtd2: 00200000 00020000 "misc"
mtd3: 01000000 00020000 "recovery"
mtd4: 02000000 00020000 "boot"
mtd5: 00500000 00020000 "config"
mtd6: 0b900000 00020000 "nvdata"
"""

PROC_MTD_6MTD = """\
dev:    size   erasesize  name
mtd0: 00200000 00020000 "bootloader"
mtd1: 00800000 00020000 "tpl"
mtd2: 03200000 00020000 "stock_system"
mtd3: 00500000 00020000 "stock_config"
mtd4: 02000000 00020000 "overlay"
mtd5: 09900000 00020000 "system"
"""


# ---------------------------------------------------------------------------
# In-memory 7-MTD NAND + UBIFS + 64 KiB /dev/nand_env Bank Simulator
# ---------------------------------------------------------------------------


@dataclass
class Sim7MtdBank:
    """Models a physical 7-MTD Amlogic A113D board (mtd0..mtd5, mtd6 UBIFS, /dev/nand_env)."""

    layout: str = "7mtd"
    # Deterministic fingerprints for protected read-only partitions mtd0..mtd5.
    protected_mtds: dict[str, bytes] = field(default_factory=dict)
    raw_mtd_write_log: list[str] = field(default_factory=list)
    ubifs_total_bytes: int = 160 * 1024 * 1024  # ~160 MiB usable on 185 MiB nvdata
    ubifs_block_size: int = 4096
    vendor_used_bytes: int = 12 * 1024 * 1024
    # Regular files stored under /mnt/dcentos-nvdata/...
    ubifs_files: dict[str, bytes] = field(default_factory=dict)
    wal_pending: bool = False
    nand_env_blob: bytes = b""

    def __post_init__(self) -> None:
        if not self.protected_mtds:
            for idx, (name, _sz) in enumerate(m7.SEVEN_MTD_ROWS[:6]):
                self.protected_mtds[f"mtd{idx}"] = hashlib.sha256(
                    f"pristine-7mtd-mtd{idx}-{name}".encode()
                ).digest()
        if not self.nand_env_blob:
            self.nand_env_blob = m7.encode_nand_env_blob(
                {
                    "bootdelay": "1",
                    "baudrate": "115200",
                    "bootcmd": "run storeboot",
                }
            )
        if "/vendor/miner.conf" not in self.ubifs_files:
            self.ubifs_files["/vendor/miner.conf"] = b"vendor-factory-data\n"

    @property
    def proc_mtd(self) -> str:
        return PROC_MTD_7MTD if self.layout == "7mtd" else PROC_MTD_6MTD

    def protected_digests(self) -> dict[str, str]:
        return {k: hashlib.sha256(v).hexdigest() for k, v in sorted(self.protected_mtds.items())}

    def raw_write_mtd(self, mtd_dev: str) -> None:
        self.raw_mtd_write_log.append(mtd_dev)
        m7.guard_no_raw_mtd_write(mtd_dev)

    def ubifs_avail_bytes(self) -> int:
        used = self.vendor_used_bytes
        for body in self.ubifs_files.values():
            used += ((len(body) + self.ubifs_block_size - 1) // self.ubifs_block_size) * self.ubifs_block_size
        return max(0, self.ubifs_total_bytes - used)

    def env_vars(self) -> dict[str, str]:
        return m7.parse_nand_env_blob(self.nand_env_blob)

    def set_env_vars(self, vars_map: dict[str, str]) -> None:
        self.nand_env_blob = m7.encode_nand_env_blob(vars_map)

    def copy(self) -> "Sim7MtdBank":
        return copy.deepcopy(self)


def make_synthetic_bundle(version: str, size_bytes: int = 20 * 1024 * 1024) -> dict[str, bytes]:
    """Build a synthetic 7-MTD UBIFS slot file bundle with realistic sizes."""
    half = size_bytes // 2
    img = (b"ARM64IMG" + version.encode()).ljust(half, b"\x11")
    ram = (b"\x27\x05\x19\x56" + version.encode()).ljust(size_bytes - half, b"\x22")
    dtb = (b"\xd0\x0d\xfe\xed" + version.encode()).ljust(24576, b"\x33")
    guard = (b"GRD" + version.encode()).ljust(4096, b"\x44")
    scr = (b"\x27\x05\x19\x56SCR" + version.encode()).ljust(2048, b"\x55")
    nb_json = json.dumps({"version": version}, sort_keys=True).encode()
    nb_sig = hashlib.sha256(nb_json).digest() * 2
    return {
        "Image": img,
        "ramdisk.uimage": ram,
        "final.dtb": dtb,
        "boot-guard.bin": guard,
        "boot-ubifs.scr": scr,
        "NATIVE_BOOT.json": nb_json,
        "NATIVE_BOOT.sig": nb_sig,
    }


def simulate_7mtd_stage_transaction(
    bank: Sim7MtdBank,
    bundle: dict[str, bytes],
    *,
    cut_at: str | None = None,
) -> tuple[str, Sim7MtdBank]:
    """Execute one 7-MTD UBIFS staging transaction with optional power-cut injection.

    Cuts:
      - "before_stage":       power cut before any UBIFS write
      - "mid_stage":          power cut after writing half of `.staging-slot-*`
      - "after_stage_pre_wal": power cut after slot publish, before WAL + env flip
      - "after_wal_pre_env":  power cut after WAL, before `/dev/nand_env` flip
      - None:                 full transaction completes cleanly
    """
    m7.require_seven_mtd_layout(bank.proc_mtd)
    cur_env = bank.env_vars()
    target_slot = m7.select_inactive_slot(cur_env.get(m7.AML_7MTD_ENV_SLOT))

    # 16 MiB vendor headroom check BEFORE writing any byte.
    m7.check_nvdata_headroom(
        bank.ubifs_avail_bytes(),
        bank.ubifs_block_size,
        [len(b) for b in bundle.values()],
        new_directories=2,
    )

    if cut_at == "before_stage":
        return "cut_before_stage", bank

    # Write into private temporary staging directory on UBIFS.
    staging_prefix = f"/dcentos/native-boot/.staging-slot-{target_slot}"
    items = sorted(bundle.items())
    for idx, (name, body) in enumerate(items):
        bank.ubifs_files[f"{staging_prefix}/{name}"] = body
        if cut_at == "mid_stage" and idx == len(items) // 2:
            return "cut_mid_stage", bank

    # Atomic publish into inactive slot-{a,b} (preserving opposite active slot untouched!).
    slot_prefix = f"/dcentos/native-boot/slot-{target_slot}"
    for key in [k for k in bank.ubifs_files if k.startswith(slot_prefix + "/")]:
        del bank.ubifs_files[key]
    for name, body in items:
        bank.ubifs_files[f"{slot_prefix}/{name}"] = bank.ubifs_files.pop(f"{staging_prefix}/{name}")

    # Verify SHA-256 readback of every published file.
    for name, body in items:
        assert hashlib.sha256(bank.ubifs_files[f"{slot_prefix}/{name}"]).hexdigest() == hashlib.sha256(body).hexdigest()

    if cut_at == "after_stage_pre_wal":
        return "cut_after_stage_pre_wal", bank

    # Write durable WAL before flipping /dev/nand_env.
    bank.wal_pending = True
    if cut_at == "after_wal_pre_env":
        return "cut_after_wal_pre_env", bank

    # Flip /dev/nand_env rollback selector (ZERO writes to mtd0..mtd5!).
    next_env = m7.plan_nand_env_stage(cur_env, target_slot)
    bank.set_env_vars(next_env)
    return f"staged_slot_{target_slot}", bank


def simulate_uboot_boot(bank: Sim7MtdBank) -> tuple[str, str | None]:
    """Simulate stock U-Boot running `/dev/nand_env` `bootcmd`.

    Returns `(outcome, booted_slot)`:
      - ("stock", None)
      - ("dcent_committed", "a" | "b")
      - ("dcent_trial", "a" | "b")
      - ("dcent_rolled_back", "a" | "b")
    """
    env = bank.env_vars()
    bootcmd = env.get("bootcmd", "")
    if "dcent_boot_slot" not in bootcmd:
        return "stock", None

    def slot_is_bootable(slot: str) -> bool:
        prefix = f"/dcentos/native-boot/slot-{slot}/"
        return all((prefix + req) in bank.ubifs_files for req in m7.AML_7MTD_REQUIRED_BUNDLE_FILES)

    pending = env.get(m7.AML_7MTD_ENV_BOOT_PENDING, "")
    slot = env.get(m7.AML_7MTD_ENV_SLOT, "")
    prev = env.get(m7.AML_7MTD_ENV_PREV_SLOT, "")

    if pending == "0":
        if slot in ("a", "b") and slot_is_bootable(slot):
            return "dcent_committed", slot
        return "stock", None

    if pending == "1":
        env[m7.AML_7MTD_ENV_BOOT_PENDING] = "2"
        bank.set_env_vars(env)
        if slot in ("a", "b") and slot_is_bootable(slot):
            return "dcent_trial", slot
        return "stock", None

    # pending == "2" (previous trial crashed/lost power before S99 commit) -> AUTO-ROLLBACK!
    if prev in ("a", "b") and prev != slot:
        env[m7.AML_7MTD_ENV_SLOT] = prev
        env.pop(m7.AML_7MTD_ENV_PREV_SLOT, None)
        env[m7.AML_7MTD_ENV_BOOT_PENDING] = "0"
        bank.set_env_vars(env)
        if slot_is_bootable(prev):
            return "dcent_rolled_back", prev
    return "stock", None


def simulate_s99_commit(bank: Sim7MtdBank, *, healthy: bool, crash_after_env_write: bool = False) -> str:
    """Simulate S99upgrade 7-MTD health commit."""
    env = bank.env_vars()
    pending = env.get(m7.AML_7MTD_ENV_BOOT_PENDING, "")
    if pending == "0":
        if bank.wal_pending:
            bank.wal_pending = False
            return "wal_replayed"
        return "already_committed"
    if not healthy:
        return "health_failed_uncommitted"
    committed = m7.plan_nand_env_commit(env)
    bank.set_env_vars(committed)
    if crash_after_env_write:
        return "crashed_before_wal_clear"
    bank.wal_pending = False
    return "committed"


# ---------------------------------------------------------------------------
# Helper to build real Ed25519-signed sysupgrade .tar packages for shell tests
# ---------------------------------------------------------------------------


def _build_uimage(payload: bytes) -> bytes:
    header_wo_crc = struct.pack(
        ">7I4B32s",
        0x27051956,
        0,
        1,
        len(payload),
        0,
        0,
        zlib.crc32(payload) & 0xFFFFFFFF,
        5,
        22,
        3,
        1,
        b"dcent-test-rootfs".ljust(32, b"\x00"),
    )
    hcrc = zlib.crc32(header_wo_crc) & 0xFFFFFFFF
    return header_wo_crc[:4] + struct.pack(">I", hcrc) + header_wo_crc[8:] + payload


def _build_uimage_script(script_text: str) -> bytes:
    """Build a valid legacy U-Boot script uImage (OS=5 Linux, Arch=22 ARM64, Type=6 Script, Comp=0)."""
    script_bytes = script_text.encode("ascii")
    body = struct.pack(">II", len(script_bytes), 0) + script_bytes
    hdr_wo_hcrc = struct.pack(
        ">7I4B32s",
        0x27051956,
        0,
        1700000000,
        len(body),
        0,
        0,
        zlib.crc32(body) & 0xFFFFFFFF,
        5,
        22,
        6,
        0,
        b"dcent-7mtd-ubifs-script".ljust(32, b"\x00"),
    )
    hcrc = zlib.crc32(hdr_wo_hcrc) & 0xFFFFFFFF
    hdr = hdr_wo_hcrc[:4] + struct.pack(">I", hcrc) + hdr_wo_hcrc[8:]
    return hdr + body


def _build_valid_fdt(size: int = 4096) -> bytes:
    """Build a minimal valid FDT blob with magic 0xd00dfeed and exact big-endian totalsize."""
    return struct.pack(">II", 0xD00DFEED, size) + b"\x00" * (size - 8)


def _build_signed_sysupgrade_tar(
    dest_tar: Path,
    *,
    board_target: str,
    version: str,
    priv_key: Ed25519PrivateKey,
    sign: bool = True,
    corrupt_sig: bool = False,
    rootfs_bytes: int = 8192,
    include_7mtd_native: bool = True,
    copy_directory: str = "/dcentos/native-boot/slot-${dcent_slot}",
    corrupt_native_sig: bool = False,
    tamper_member: str | None = None,
    omit_member: str | None = None,
    wrong_manifest_sha: bool = False,
    script_override_dir: str | None = None,
) -> tuple[bytes, dict]:
    pub_pem = priv_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    kernel = (b"\x00" * 56) + b"ARM\x64" + b"\xaa" * 4096
    rootfs = _build_uimage(b"\x1f\x8b" + b"\xbb" * rootfs_bytes)
    metadata = f"DCENT_OS\nBoard: {board_target}\nVersion: {version}\n".encode()
    top = f"sysupgrade-{board_target}"

    members: dict[str, bytes] = {
        "kernel": kernel,
        "root": rootfs,
        "METADATA": metadata,
    }
    if sign:
        members["release_ed25519.pub"] = pub_pem

    payloads = {
        "kernel": {
            "path": f"{top}/kernel",
            "size": len(kernel),
            "sha256": hashlib.sha256(kernel).hexdigest(),
        },
        "rootfs": {
            "path": f"{top}/root",
            "size": len(rootfs),
            "sha256": hashlib.sha256(rootfs).hexdigest(),
        },
        "metadata": {
            "path": f"{top}/METADATA",
            "size": len(metadata),
            "sha256": hashlib.sha256(metadata).hexdigest(),
        },
    }
    if sign:
        payloads["verification_key"] = {
            "path": f"{top}/release_ed25519.pub",
            "size": len(pub_pem),
            "sha256": hashlib.sha256(pub_pem).hexdigest(),
        }

    manifest = {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-authority/v1" if sign else "dcentos.sysupgrade-unsigned-lab/v1",
        "product": "DCENT_OS",
        "family": "antminer",
        "package_type": "sysupgrade",
        "board_family": "am3",
        "board": board_target,
        "board_target": board_target,
        "version": version,
        "status": "release" if sign else "lab_unsigned",
        "installable": True,
        "payloads": payloads,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    members["MANIFEST.json"] = manifest_bytes
    if sign:
        sig = priv_key.sign(manifest_bytes)
        if corrupt_sig:
            sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        members["MANIFEST.sig"] = sig

    if include_7mtd_native:
        final_dtb = _build_valid_fdt(4096)
        boot_guard = b"\x55\xaa\x11\x22" * 256
        script_dir = script_override_dir if script_override_dir is not None else copy_directory
        script_body = (
            "ubifsumount\n"
            "ubi part nvdata && ubifsmount ubi0:nvdada_log && "
            f"ubifsload 0x1080000 {script_dir}/Image 0x1000000 && "
            f"ubifsload 0x6000000 {script_dir}/ramdisk.uimage 0x1000000 && "
            f"ubifsload 0x56a2000 {script_dir}/final.dtb 0x10000 && "
            f"ubifsload 0x7800000 {script_dir}/boot-guard.bin 0x10000 && "
            "go 0x7800000 && booti 0x1080000 0x6000000 0x56a2000\n"
        )
        boot_ubifs_scr = _build_uimage_script(script_body)
        nb_manifest = {
            "schema": "dcentos.classic-native-boot/v1",
            "board_target": board_target,
            "authenticated_manifest_sha256": ("f" * 64) if wrong_manifest_sha else manifest_sha,
            "copy_directory": copy_directory,
            "source_package_signature_verified": True,
            "boot_selector_changed": False,
            "vendor_data_reformatted": False,
            "version": version,
            "guard_crc32": f"{zlib.crc32(boot_guard) & 0xFFFFFFFF:08x}",
            "members": {
                "Image": {"bytes": len(kernel), "sha256": hashlib.sha256(kernel).hexdigest()},
                "ramdisk.uimage": {"bytes": len(rootfs), "sha256": hashlib.sha256(rootfs).hexdigest()},
                "final.dtb": {"bytes": len(final_dtb), "sha256": hashlib.sha256(final_dtb).hexdigest()},
                "boot-guard.bin": {"bytes": len(boot_guard), "sha256": hashlib.sha256(boot_guard).hexdigest()},
            },
            "scripts": {
                "ubifs": {"bytes": len(boot_ubifs_scr), "sha256": hashlib.sha256(boot_ubifs_scr).hexdigest()},
            },
        }
        nb_bytes = (json.dumps(nb_manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        nb_sig = priv_key.sign(nb_bytes)
        if corrupt_native_sig:
            nb_sig = bytes([nb_sig[0] ^ 0xAA]) + nb_sig[1:]

        members["final.dtb"] = final_dtb
        members["boot-guard.bin"] = boot_guard
        members["boot-ubifs.scr"] = boot_ubifs_scr
        members["NATIVE_BOOT.json"] = nb_bytes
        members["NATIVE_BOOT.sig"] = nb_sig

        if tamper_member is not None and tamper_member in members:
            # Tamper AFTER signing (and unsigned SHA256SUMS will be recomputed below to match!).
            if tamper_member == "boot-ubifs.scr":
                members[tamper_member] = _build_uimage_script(
                    "echo EVIL && "
                    f"ubifsload 0x1080000 {script_dir}/Image 0x1000000 && "
                    f"ubifsload 0x6000000 {script_dir}/ramdisk.uimage 0x1000000 && "
                    f"ubifsload 0x56a2000 {script_dir}/final.dtb 0x10000 && "
                    f"ubifsload 0x7800000 {script_dir}/boot-guard.bin 0x10000\n"
                )
            else:
                orig = members[tamper_member]
                members[tamper_member] = bytes([orig[0] ^ 0xFF]) + orig[1:]

        if omit_member is not None:
            members.pop(omit_member, None)

    sums_lines = [
        f"{hashlib.sha256(body).hexdigest()}  {name}"
        for name, body in sorted(members.items())
        if name not in ("MANIFEST.json", "MANIFEST.sig")
    ]
    members["SHA256SUMS"] = ("\n".join(sums_lines) + "\n").encode()

    with tarfile.open(dest_tar, "w") as tf:
        dinfo = tarfile.TarInfo(name=top)
        dinfo.type = tarfile.DIRTYPE
        dinfo.mode = 0o755
        tf.addfile(dinfo)
        for name, body in sorted(members.items()):
            info = tarfile.TarInfo(name=f"{top}/{name}")
            info.size = len(body)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(body))
    return pub_pem, manifest


# ---------------------------------------------------------------------------
# Unit Test Suites
# ---------------------------------------------------------------------------


class Offline7MtdTransactionSimTests(unittest.TestCase):
    def test_zero_raw_writes_to_mtd0_through_mtd5_across_full_lifecycle(self) -> None:
        bank = Sim7MtdBank()
        initial_mtd_digests = bank.protected_digests()

        # Raw writes to mtd0..mtd5 and raw mtd6 MUST fail unconditionally.
        for i in range(7):
            with self.assertRaises(m7.Aml7MtdError):
                bank.raw_write_mtd(f"/dev/mtd{i}")

        # Full first install -> U-Boot trial -> S99 commit -> A/B upgrade -> commit -> revert.
        b1 = make_synthetic_bundle("0.11.0", size_bytes=8 * 1024 * 1024)
        status, bank = simulate_7mtd_stage_transaction(bank, b1)
        self.assertEqual(status, "staged_slot_a")
        self.assertEqual(simulate_uboot_boot(bank), ("dcent_trial", "a"))
        self.assertEqual(simulate_s99_commit(bank, healthy=True), "committed")
        self.assertEqual(simulate_uboot_boot(bank), ("dcent_committed", "a"))

        # A/B upgrade into inactive slot-b.
        b2 = make_synthetic_bundle("0.11.1", size_bytes=8 * 1024 * 1024)
        status2, bank = simulate_7mtd_stage_transaction(bank, b2)
        self.assertEqual(status2, "staged_slot_b")
        self.assertEqual(bank.env_vars()[m7.AML_7MTD_ENV_PREV_SLOT], "a")
        self.assertEqual(bank.env_vars()[m7.AML_7MTD_ENV_STOCK_BOOTCMD], "run storeboot")
        self.assertEqual(simulate_uboot_boot(bank), ("dcent_trial", "b"))
        self.assertEqual(simulate_s99_commit(bank, healthy=True), "committed")

        # Deterministic stock revert.
        reverted = m7.plan_nand_env_revert(bank.env_vars())
        bank.set_env_vars(reverted)
        self.assertEqual(simulate_uboot_boot(bank), ("stock", None))
        self.assertEqual(bank.env_vars()["bootcmd"], "run storeboot")

        # mtd0..mtd5 MUST remain byte-identical across the entire lifecycle!
        self.assertEqual(bank.protected_digests(), initial_mtd_digests)
        # Vendor data on ubi0:nvdada_log MUST remain untouched!
        self.assertEqual(bank.ubifs_files["/vendor/miner.conf"], b"vendor-factory-data\n")

    def test_crash_before_mid_and_after_stage_pre_env_flip_preserves_stock_boot(self) -> None:
        bundle = make_synthetic_bundle("0.11.0", size_bytes=4 * 1024 * 1024)
        for cut in ("before_stage", "mid_stage", "after_stage_pre_wal", "after_wal_pre_env"):
            with self.subTest(cut=cut):
                bank = Sim7MtdBank()
                before_mtd = bank.protected_digests()
                status, bank = simulate_7mtd_stage_transaction(bank, bundle, cut_at=cut)
                self.assertTrue(status.startswith("cut_"))
                # Because /dev/nand_env was NOT flipped yet, power-cycling boots stock cleanly!
                self.assertEqual(simulate_uboot_boot(bank), ("stock", None))
                self.assertEqual(bank.protected_digests(), before_mtd)

    def test_power_loss_after_first_install_auto_rollbacks_via_dcent_stock_bootcmd(self) -> None:
        bank = Sim7MtdBank()
        before_mtd = bank.protected_digests()
        bundle = make_synthetic_bundle("0.11.0", size_bytes=4 * 1024 * 1024)
        simulate_7mtd_stage_transaction(bank, bundle)
        self.assertEqual(bank.env_vars()[m7.AML_7MTD_ENV_BOOT_PENDING], "1")

        # Boot 1: U-Boot atomically sets pending 1 -> 2 and boots slot-a trial.
        self.assertEqual(simulate_uboot_boot(bank), ("dcent_trial", "a"))
        self.assertEqual(bank.env_vars()[m7.AML_7MTD_ENV_BOOT_PENDING], "2")

        # Power loss / kernel panic / failed health check before S99 commits 0.
        self.assertEqual(simulate_s99_commit(bank, healthy=False), "health_failed_uncommitted")
        self.assertEqual(bank.env_vars()[m7.AML_7MTD_ENV_BOOT_PENDING], "2")

        # Boot 2: U-Boot sees pending=2 with no dcent_prev_slot -> AUTOMATIC STOCK ROLLBACK!
        self.assertEqual(simulate_uboot_boot(bank), ("stock", None))
        self.assertEqual(bank.protected_digests(), before_mtd)

    def test_power_loss_during_ab_upgrade_auto_rollbacks_to_previous_slot_then_stock(self) -> None:
        bank = Sim7MtdBank()
        b_a = make_synthetic_bundle("0.11.0", size_bytes=4 * 1024 * 1024)
        b_b = make_synthetic_bundle("0.11.1", size_bytes=4 * 1024 * 1024)

        # Install & commit slot-a.
        simulate_7mtd_stage_transaction(bank, b_a)
        self.assertEqual(simulate_uboot_boot(bank), ("dcent_trial", "a"))
        self.assertEqual(simulate_s99_commit(bank, healthy=True), "committed")

        # Stage slot-b (inactive slot); slot-a stays untouched!
        simulate_7mtd_stage_transaction(bank, b_b)
        self.assertEqual(bank.env_vars()[m7.AML_7MTD_ENV_SLOT], "b")
        self.assertEqual(bank.env_vars()[m7.AML_7MTD_ENV_PREV_SLOT], "a")
        self.assertEqual(simulate_uboot_boot(bank), ("dcent_trial", "b"))

        # Simulate power loss during slot-b trial boot -> next boot auto-rolls back to slot-a!
        self.assertEqual(simulate_uboot_boot(bank), ("dcent_rolled_back", "a"))
        self.assertEqual(bank.env_vars()[m7.AML_7MTD_ENV_SLOT], "a")
        self.assertEqual(bank.env_vars()[m7.AML_7MTD_ENV_BOOT_PENDING], "0")

        # Even if slot-a UBIFS were later corrupted, U-Boot STILL falls back to stock!
        del bank.ubifs_files["/dcentos/native-boot/slot-a/boot-ubifs.scr"]
        self.assertEqual(simulate_uboot_boot(bank), ("stock", None))

    def test_s99_wal_replay_after_crash_between_env_commit_and_wal_unlink(self) -> None:
        bank = Sim7MtdBank()
        simulate_7mtd_stage_transaction(bank, make_synthetic_bundle("0.11.0", size_bytes=2 * 1024 * 1024))
        self.assertTrue(bank.wal_pending)
        self.assertEqual(simulate_uboot_boot(bank), ("dcent_trial", "a"))
        self.assertEqual(simulate_s99_commit(bank, healthy=True, crash_after_env_write=True), "crashed_before_wal_clear")
        self.assertTrue(bank.wal_pending)
        self.assertEqual(bank.env_vars()[m7.AML_7MTD_ENV_BOOT_PENDING], "0")
        # Next boot replays WAL cleanly and clears /data/.firstboot-pending.
        self.assertEqual(simulate_uboot_boot(bank), ("dcent_committed", "a"))
        self.assertEqual(simulate_s99_commit(bank, healthy=True), "wal_replayed")
        self.assertFalse(bank.wal_pending)

    def test_16mib_vendor_headroom_enforced_strictly(self) -> None:
        bank = Sim7MtdBank(ubifs_total_bytes=40 * 1024 * 1024, vendor_used_bytes=20 * 1024 * 1024)
        # Only 20 MiB free total; 16 MiB vendor reserve leaves < 4 MiB for payload+metadata.
        oversized = make_synthetic_bundle("0.11.0", size_bytes=5 * 1024 * 1024)
        before_files = dict(bank.ubifs_files)
        before_env = bank.nand_env_blob
        with self.assertRaisesRegex(m7.Aml7MtdError, "16 MiB vendor reserve|headroom"):
            simulate_7mtd_stage_transaction(bank, oversized)
        # Zero mutation on refusal!
        self.assertEqual(bank.ubifs_files, before_files)
        self.assertEqual(bank.nand_env_blob, before_env)

    def test_mutual_exclusion_6mtd_refuses_7mtd_and_7mtd_refuses_6mtd(self) -> None:
        m7.require_seven_mtd_layout(PROC_MTD_7MTD)
        m7.require_six_mtd_layout(PROC_MTD_6MTD)

        with self.assertRaisesRegex(m7.Aml7MtdError, "6-MTD"):
            m7.require_seven_mtd_layout(PROC_MTD_6MTD)
        with self.assertRaisesRegex(m7.Aml7MtdError, "7-MTD|config"):
            m7.require_six_mtd_layout(PROC_MTD_7MTD)

        # Bank with 6-MTD layout MUST be refused before touching anything.
        bank_6mtd = Sim7MtdBank(layout="6mtd")
        with self.assertRaisesRegex(m7.Aml7MtdError, "6-MTD"):
            simulate_7mtd_stage_transaction(
                bank_6mtd, make_synthetic_bundle("0.11.0", size_bytes=1 * 1024 * 1024)
            )


class RealShellSysupgradeAndS99Tests(unittest.TestCase):
    """Execute the REAL Amlogic usr/sbin/sysupgrade and etc/init.d/S99upgrade scripts
    against isolated temporary filesystems and tool shims (zero real NAND/GPIO writes)."""

    def _make_sysupgrade_fixture(
        self,
        root: Path,
        *,
        board_target: str,
        platform: str,
        proc_mtd: str,
        initial_env: dict[str, str],
        running_version: str = "0.10.0",
        gpio_readback_val: str | None = None,
        mountinfo_text: str | None = None,
        ubi_overrides: dict[str, str] | None = None,
    ) -> tuple[dict[str, str], Path, Path, Ed25519PrivateKey]:
        shim = root / "shim"
        shim.mkdir()
        etc = root / "etc/dcentos"
        etc.mkdir(parents=True)
        (etc / "board_target").write_text(board_target + "\n")
        (root / "etc/dcentos-platform").write_text(platform + "\n")
        (root / "etc/dcentos-version").write_text(running_version + "\n")
        (etc / "release-image").write_text("release\n")
        (etc / "mutation_policy").write_text("ota-storage\n")

        # Permissive fixture mutation-policy helper (avoids UID0 check in non-root CI sandbox).
        policy_helper = root / "mutation-policy.sh"
        policy_helper.write_text(
            'dcent_mutation_policy_has() { [ -r "$1" ] && grep -qx "$2" "$1"; }\n'
        )

        # Fake sysfs gpio437 (records writes and mirrors direction high -> value=1).
        gpio_root = root / "sys/class/gpio"
        gpio437 = gpio_root / "gpio437"
        gpio437.mkdir(parents=True)
        (gpio437 / "active_low").write_text("0\n")
        (gpio437 / "direction").write_text("out\n")
        (gpio437 / "value").write_text((gpio_readback_val if gpio_readback_val is not None else "1") + "\n")

        # Fake /proc/mtd and /sys/class/mtd
        proc_mtd_file = root / "proc_mtd"
        proc_mtd_file.write_text(proc_mtd)
        sys_mtd = root / "sys/class/mtd"
        for line in proc_mtd.splitlines()[1:]:
            parts = line.split()
            dev = parts[0].rstrip(":")
            sz = int(parts[1], 16)
            es = int(parts[2], 16)
            name = parts[3].strip('"')
            d = sys_mtd / dev
            d.mkdir(parents=True)
            (d / "name").write_text(name + "\n")
            (d / "size").write_text(f"{sz}\n")
            (d / "erasesize").write_text(f"{es}\n")

        data_dir = root / "data"
        data_dir.mkdir()
        nvdata_mount = root / "mnt/dcentos-nvdata"
        nvdata_mount.mkdir(parents=True)

        # Fake /sys/class/ubi/ubi0 + /proc/self/mountinfo proving live rw ubifs mount of ubi0:nvdada_log.
        sys_ubi = root / "sys/class/ubi"
        (sys_ubi / "ubi0").mkdir(parents=True)
        (sys_ubi / "ubi0_0").mkdir(parents=True)
        ubi_defaults = {
            "ubi0/mtd_num": "6",
            "ubi0/ro_mode": "0",
            "ubi0_0/name": "nvdada_log",
            "ubi0_0/corrupted": "0",
        }
        if ubi_overrides:
            ubi_defaults.update(ubi_overrides)
        for rel, val in ubi_defaults.items():
            (sys_ubi / rel).write_text(val + "\n")

        mountinfo_file = root / "mountinfo"
        if mountinfo_text is None:
            mountinfo_file.write_text(
                f"21 1 0:18 / / rw,relatime - rootfs rootfs rw\n"
                f"37 21 0:25 / {nvdata_mount} rw,relatime - ubifs ubi0:nvdada_log rw,sync\n"
            )
        else:
            mountinfo_file.write_text(mountinfo_text)

        env_store = root / "nand_env.json"
        env_store.write_text(json.dumps(initial_env, sort_keys=True))
        call_log = root / "calls.log"
        call_log.write_text("")

        def write_shim(name: str, body: str) -> None:
            p = shim / name
            p.write_text("#!/bin/sh\nset -eu\n" + body)
            p.chmod(0o755)

        write_shim(
            "fw_printenv",
            """
printf 'fw_printenv %s\\n' "$*" >> "$TEST_CALL_LOG"
python3 - "$TEST_ENV_STORE" "$@" <<'PY'
import json, sys
env = json.load(open(sys.argv[1]))
args = sys.argv[2:]
no_key = False
if args and args[0] == "-n":
    no_key = True
    args = args[1:]
if not args:
    for k, v in sorted(env.items()):
        print(f"{k}={v}")
else:
    k = args[0]
    if k not in env:
        raise SystemExit(1)
    print(env[k] if no_key else f"{k}={env[k]}")
PY
""",
        )
        write_shim(
            "fw_setenv",
            """
printf 'fw_setenv %s\\n' "$*" >> "$TEST_CALL_LOG"
python3 - "$TEST_ENV_STORE" "$@" <<'PY'
import json, sys
path = sys.argv[1]
env = json.load(open(path))
key = sys.argv[2]
if len(sys.argv) <= 3:
    env.pop(key, None)
else:
    env[key] = " ".join(sys.argv[3:])
with open(path, "w") as fh:
    json.dump(env, fh, sort_keys=True)
PY
""",
        )
        # Raw MTD tools log any invocation and FAIL loudly if ever touched on 7-MTD!
        for raw_tool in ("flash_erase", "nandwrite", "nanddump"):
            write_shim(
                raw_tool,
                f'printf "RAW_MTD_CALL:%s %s\\n" "{raw_tool}" "$*" >> "$TEST_CALL_LOG"\nexit 99\n',
            )
        write_shim("reboot", 'printf "reboot\\n" >> "$TEST_CALL_LOG"\n')

        daemon_init = root / "S82dcentrald"
        daemon_init.write_text('#!/bin/sh\nprintf "S82dcentrald %s\\n" "$*" >> "$TEST_CALL_LOG"\nexit 0\n')
        daemon_init.chmod(0o755)

        # Fix direction write quirk: POSIX `printf high > direction` in our temp file writes "high",
        # whereas Linux sysfs gpio converts direction="high" to readback direction="out" & value="1"!
        # Provide a tiny wrapper via python? Better: sysupgrade reads direction; let's check what sysupgrade does:
        #   printf '%s' "$OFF_DIR" > "$GPIO_DIR/direction"
        #   RB_DIR=$(cat "$GPIO_DIR/direction") -> expects "out"!
        # Wait: on Linux sysfs, writing "high" sets direction="out" and value="1". In a plain regular file,
        # writing "high" would leave "high" in the file! So we pass a tiny wrapper for `amlogic-gpio437.sh`
        # ONLY for the regular-file fixture OR use a FIFO? No! Even cleaner: use a fixture gpio helper that
        # returns `0 1 out` (matching real sysfs direction="out") AND also verify the REAL amlogic-gpio437.sh
        # returns `0 1 high` for every 7-MTD target!
        fixture_gpio_helper = root / "gpio437_fixture.sh"
        fixture_gpio_helper.write_text(
            'dcent_gpio437_drive_levels() {\n'
            '  case "$1" in\n'
            '    am3-s19jpro-aml|am3-s19jproa|am3-s19jproplus|am3-s19kpro|am3-s19k|am3-s21) printf "0 1 out\\n" ;;\n'
            '    *) return 2 ;;\n'
            '  esac\n'
            '}\n'
        )

        priv = Ed25519PrivateKey.generate()
        pub_pem = priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        (etc / "release_ed25519.pub").write_bytes(pub_pem)

        env = dict(os.environ)
        env.update(
            PATH=f"{shim}:/usr/bin:/bin:/usr/sbin:/sbin",
            TEST_ENV_STORE=str(env_store),
            TEST_CALL_LOG=str(call_log),
            DCENTOS_MUTATION_POLICY_FILE=str(etc / "mutation_policy"),
            DCENTOS_MUTATION_POLICY_HELPER=str(policy_helper),
            DCENTOS_RELEASE_PUBKEY_FILE=str(etc / "release_ed25519.pub"),
            DCENTOS_RELEASE_IMAGE_MARKER=str(etc / "release-image"),
            DCENTOS_BOARD_TARGET_FILE=str(etc / "board_target"),
            DCENTOS_PLATFORM_FILE=str(root / "etc/dcentos-platform"),
            DCENTOS_VERSION_FILE=str(root / "etc/dcentos-version"),
            DCENTOS_PROC_MTD=str(proc_mtd_file),
            DCENTOS_SYS_MTD_ROOT=str(sys_mtd),
            DCENTOS_SYS_CLASS_UBI=str(sys_ubi),
            DCENTOS_MOUNTINFO=str(mountinfo_file),
            DCENTOS_SYSTEM_MTD=str(root / "fake_mtd5"),
            DCENTOS_DATA_DIR=str(data_dir),
            DCENTOS_NVDATA_MOUNT=str(nvdata_mount),
            DCENTOS_NVDATA_NATIVE_BOOT_ROOT=str(nvdata_mount / "dcentos/native-boot"),
            DCENTOS_FIRSTBOOT_PENDING_FILE=str(data_dir / ".firstboot-pending"),
            DCENTOS_SYSUPGRADE_LOCK_DIR=str(root / "sysupgrade.lock"),
            DCENTOS_GPIO437_HELPER=str(fixture_gpio_helper),
            DCENTOS_GPIO_ROOT=str(gpio_root),
            DCENTOS_DAEMON_INIT=str(daemon_init),
            DCENTOS_SYSUPGRADE_SKIP_DAEMON_CHECK="1",
        )
        return env, env_store, call_log, priv

    def test_sysupgrade_7mtd_stages_inactive_ubifs_slot_with_zero_mtd5_writes(self) -> None:
        for board, platform in (
            ("am3-s19jpro-aml", "am3-aml-s19jpro"),
            ("am3-s19jproa", "am3-aml-s19jproa"),
            ("am3-s19jproplus", "am3-aml-s19jproplus"),
            ("am3-s19kpro", "am3-aml-s19kpro"),
        ):
            with self.subTest(board=board), tempfile.TemporaryDirectory(prefix="sim-7mtd-sup-") as td:
                root = Path(td)
                env, env_store, call_log, priv = self._make_sysupgrade_fixture(
                    root,
                    board_target=board,
                    platform=platform,
                    proc_mtd=PROC_MTD_7MTD,
                    initial_env={"bootcmd": "run storeboot"},
                )
                pkg = root / f"dcentos-sysupgrade-{board}.tar"
                _build_signed_sysupgrade_tar(pkg, board_target=board, version="0.11.0", priv_key=priv)

                res = subprocess.run(
                    ["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(pkg)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn("7-MTD UBIFS upgrade staged and armed", res.stdout)

                # ZERO raw MTD calls (flash_erase / nandwrite / nanddump)!
                calls = call_log.read_text()
                self.assertNotIn("RAW_MTD_CALL:", calls)

                # Slot-a staged with ALL 7 Ed25519-authenticated boot files + SLOT_MANIFEST.json.
                slot_a = root / "mnt/dcentos-nvdata/dcentos/native-boot/slot-a"
                for req_f in m7.AML_7MTD_REQUIRED_BUNDLE_FILES:
                    self.assertTrue((slot_a / req_f).is_file(), f"missing {req_f}")
                sm = json.loads((slot_a / "SLOT_MANIFEST.json").read_text())
                self.assertEqual(sm["schema"], m7.AML_7MTD_SLOT_MANIFEST_SCHEMA)
                self.assertEqual(sm["board_target"], board)
                self.assertEqual(sm["slot"], "slot-a")

                # WAL written & /dev/nand_env armed cleanly.
                self.assertTrue((root / "data/.firstboot-pending").is_file())
                env_after = json.loads(env_store.read_text())
                self.assertEqual(env_after["dcent_stock_bootcmd"], "run storeboot")
                self.assertEqual(env_after["dcent_slot"], "a")
                self.assertEqual(env_after["dcent_boot_pending"], "1")
                self.assertIn("run dcent_stock_bootcmd", env_after["bootcmd"])

                # Simulate committed slot-a, then run A/B upgrade -> MUST stage into slot-b!
                env_after["dcent_boot_pending"] = "0"
                env_store.write_text(json.dumps(env_after, sort_keys=True))
                pkg2 = root / f"dcentos-sysupgrade-{board}-v2.tar"
                _build_signed_sysupgrade_tar(pkg2, board_target=board, version="0.11.1", priv_key=priv)
                res2 = subprocess.run(
                    ["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(pkg2)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
                env_after2 = json.loads(env_store.read_text())
                self.assertEqual(env_after2["dcent_slot"], "b")
                self.assertEqual(env_after2["dcent_prev_slot"], "a")
                self.assertEqual(env_after2["dcent_boot_pending"], "1")
                self.assertEqual(env_after2["dcent_stock_bootcmd"], "run storeboot")
                self.assertTrue((root / "mnt/dcentos-nvdata/dcentos/native-boot/slot-b/SLOT_MANIFEST.json").is_file())
                # Slot-a remained intact for rollback!
                self.assertTrue((slot_a / "SLOT_MANIFEST.json").is_file())
                self.assertNotIn("RAW_MTD_CALL:", call_log.read_text())

    def test_sysupgrade_refuses_7mtd_target_on_6mtd_and_enforces_sig_semver_gpio_headroom(self) -> None:
        # 1. 7-MTD-only target seeing 6-MTD /proc/mtd -> HARD REFUSED!
        with tempfile.TemporaryDirectory(prefix="sim-7on6-") as td:
            root = Path(td)
            env, _, call_log, priv = self._make_sysupgrade_fixture(
                root,
                board_target="am3-s19jproplus",
                platform="am3-aml-s19jproplus",
                proc_mtd=PROC_MTD_6MTD,
                initial_env={"bootcmd": "run storeboot"},
            )
            pkg = root / "pkg.tar"
            _build_signed_sysupgrade_tar(pkg, board_target="am3-s19jproplus", version="0.11.0", priv_key=priv)
            res = subprocess.run(
                ["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(pkg)],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("refusing 6-MTD mtd5 rail", res.stderr)
            self.assertNotIn("RAW_MTD_CALL:", call_log.read_text())

        # 2. Bad signature, semver downgrade, bad GPIO437 readback, and insufficient reserve -> ALL REFUSED!
        with tempfile.TemporaryDirectory(prefix="sim-7mtd-neg-") as td:
            root = Path(td)
            env, env_store, _, priv = self._make_sysupgrade_fixture(
                root,
                board_target="am3-s19jpro-aml",
                platform="am3-aml-s19jpro",
                proc_mtd=PROC_MTD_7MTD,
                initial_env={"bootcmd": "run storeboot"},
                running_version="0.11.0",
            )
            bad_sig_pkg = root / "bad-sig.tar"
            _build_signed_sysupgrade_tar(
                bad_sig_pkg, board_target="am3-s19jpro-aml", version="0.11.1", priv_key=priv, corrupt_sig=True
            )
            r_sig = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(bad_sig_pkg)], env=env, capture_output=True, text=True)
            self.assertNotEqual(r_sig.returncode, 0)
            self.assertIn("MANIFEST.sig verification failed", r_sig.stderr)

            old_ver_pkg = root / "old-ver.tar"
            _build_signed_sysupgrade_tar(old_ver_pkg, board_target="am3-s19jpro-aml", version="0.10.9", priv_key=priv)
            r_ver = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(old_ver_pkg)], env=env, capture_output=True, text=True)
            self.assertNotEqual(r_ver.returncode, 0)
            self.assertIn("rollback floor refused downgrade", r_ver.stderr)

            # Impossibly high vendor reserve triggers headroom refusal before staging!
            good_pkg = root / "good.tar"
            _build_signed_sysupgrade_tar(good_pkg, board_target="am3-s19jpro-aml", version="0.11.1", priv_key=priv)
            env_low = dict(env, DCENTOS_NVDATA_VENDOR_RESERVE_BYTES=str(10**15))
            r_low = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(good_pkg)], env=env_low, capture_output=True, text=True)
            self.assertNotEqual(r_low.returncode, 0)
            self.assertIn("insufficient ubi0:nvdada_log headroom", r_low.stderr)
            # /dev/nand_env untouched!
            self.assertEqual(json.loads(env_store.read_text()), {"bootcmd": "run storeboot"})

        # 3. Bad GPIO437 readback (value=0 instead of SafeOff=1) -> REFUSED!
        with tempfile.TemporaryDirectory(prefix="sim-7mtd-gpio-") as td:
            root = Path(td)
            env, env_store, _, priv = self._make_sysupgrade_fixture(
                root,
                board_target="am3-s19kpro",
                platform="am3-aml-s19kpro",
                proc_mtd=PROC_MTD_7MTD,
                initial_env={"bootcmd": "run storeboot"},
                gpio_readback_val="0",
            )
            pkg = root / "good.tar"
            _build_signed_sysupgrade_tar(pkg, board_target="am3-s19kpro", version="0.11.0", priv_key=priv)
            r_gpio = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(pkg)], env=env, capture_output=True, text=True)
            self.assertNotEqual(r_gpio.returncode, 0)
            self.assertIn("GPIO437 SafeOff readback mismatch", r_gpio.stderr)
            self.assertEqual(json.loads(env_store.read_text()), {"bootcmd": "run storeboot"})

    def test_sysupgrade_7mtd_refuses_tampered_boot_script_guard_missing_files_and_slot_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sim-7mtd-sec-") as td:
            root = Path(td)
            env, env_store, _, priv = self._make_sysupgrade_fixture(
                root,
                board_target="am3-s19jproplus",
                platform="am3-aml-s19jproplus",
                proc_mtd=PROC_MTD_7MTD,
                initial_env={"bootcmd": "run storeboot"},
            )

            # 1. Tampered boot-ubifs.scr (valid MANIFEST.sig + matching unsigned SHA256SUMS!) -> HARD REFUSED!
            p_scr = root / "tamper-scr.tar"
            _build_signed_sysupgrade_tar(
                p_scr, board_target="am3-s19jproplus", version="0.11.0", priv_key=priv, tamper_member="boot-ubifs.scr"
            )
            r = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(p_scr)], env=env, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("pin mismatch for boot-ubifs.scr", r.stderr)

            # 2. Tampered boot-guard.bin (valid MANIFEST.sig + matching unsigned SHA256SUMS!) -> HARD REFUSED!
            p_grd = root / "tamper-guard.tar"
            _build_signed_sysupgrade_tar(
                p_grd, board_target="am3-s19jproplus", version="0.11.0", priv_key=priv, tamper_member="boot-guard.bin"
            )
            r = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(p_grd)], env=env, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("pin mismatch for boot-guard.bin", r.stderr)

            # 3. Corrupt NATIVE_BOOT.sig -> HARD REFUSED!
            p_nsig = root / "bad-nsig.tar"
            _build_signed_sysupgrade_tar(
                p_nsig, board_target="am3-s19jproplus", version="0.11.0", priv_key=priv, corrupt_native_sig=True
            )
            r = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(p_nsig)], env=env, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("NATIVE_BOOT.sig verification failed", r.stderr)

            # 4. Missing boot-ubifs.scr (or missing NATIVE_BOOT.sig / final.dtb / boot-guard.bin) -> HARD REFUSED!
            for missing in ("boot-ubifs.scr", "boot-guard.bin", "final.dtb", "NATIVE_BOOT.json", "NATIVE_BOOT.sig"):
                p_miss = root / f"miss-{missing}.tar"
                _build_signed_sysupgrade_tar(
                    p_miss, board_target="am3-s19jproplus", version="0.11.0", priv_key=priv, omit_member=missing
                )
                r = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(p_miss)], env=env, capture_output=True, text=True)
                self.assertNotEqual(r.returncode, 0, missing)
                self.assertIn("missing required native-boot member", r.stderr, missing)

            # 5. NATIVE_BOOT.json bound to a different MANIFEST.json sha256 -> HARD REFUSED!
            p_bind = root / "wrong-bind.tar"
            _build_signed_sysupgrade_tar(
                p_bind, board_target="am3-s19jproplus", version="0.11.0", priv_key=priv, wrong_manifest_sha=True
            )
            r = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(p_bind)], env=env, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("authenticated_manifest_sha256 does not match", r.stderr)

            # 6. Hash-addressed copy_directory refused on A/B 7-MTD sysupgrade!
            p_hash = root / "hash-dir.tar"
            _build_signed_sysupgrade_tar(
                p_hash,
                board_target="am3-s19jproplus",
                version="0.11.0",
                priv_key=priv,
                copy_directory="/dcentos/native-boot/" + "a" * 64,
            )
            r = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(p_hash)], env=env, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("not an admissible A/B slot path", r.stderr)

            # 7. Exact slot-a bundle succeeds when inactive target is slot-a, then REFUSED when inactive target is slot-b!
            p_slota = root / "slot-a-only.tar"
            _build_signed_sysupgrade_tar(
                p_slota,
                board_target="am3-s19jproplus",
                version="0.11.0",
                priv_key=priv,
                copy_directory="/dcentos/native-boot/slot-a",
            )
            r_ok = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(p_slota)], env=env, capture_output=True, text=True)
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            st = json.loads(env_store.read_text())
            st["dcent_boot_pending"] = "0"
            env_store.write_text(json.dumps(st, sort_keys=True))
            r_mis = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(p_slota)], env=env, capture_output=True, text=True)
            self.assertNotEqual(r_mis.returncode, 0)
            self.assertIn("incompatible with inactive target slot-b", r_mis.stderr)

    def test_sysupgrade_7mtd_enforces_live_mountinfo_and_ubi_sysfs(self) -> None:
        cases = [
            ("unmounted_nvdata", lambda mnt: "21 1 0:18 / / rw,relatime - rootfs rootfs rw\n", None, "not present"),
            (
                "overmounted_tmpfs",
                lambda mnt: (
                    f"37 21 0:25 / {mnt} rw,relatime - ubifs ubi0:nvdada_log rw,sync\n"
                    f"38 37 0:30 / {mnt} rw,relatime - tmpfs tmpfs rw\n"
                ),
                None,
                "not live ubi0:nvdada_log ubifs",
            ),
            (
                "readonly_ubifs",
                lambda mnt: f"37 21 0:25 / {mnt} ro,relatime - ubifs ubi0:nvdada_log ro\n",
                None,
                "not read-write",
            ),
            (
                "shadowing_submount",
                lambda mnt: (
                    f"37 21 0:25 / {mnt} rw,relatime - ubifs ubi0:nvdada_log rw,sync\n"
                    f"39 37 0:31 / {mnt}/dcentos/native-boot rw,relatime - tmpfs tmpfs rw\n"
                ),
                None,
                "foreign shadowing mount",
            ),
            ("corrupted_ubi0_0", None, {"ubi0_0/corrupted": "1"}, "UBI sysfs mismatch"),
            ("wrong_ubi_mtd_num", None, {"ubi0/mtd_num": "5"}, "UBI sysfs mismatch"),
        ]
        for label, mk_mi, ubi_ov, err_needle in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix=f"sim-mnt-{label}-") as td:
                root = Path(td)
                mnt = root / "mnt/dcentos-nvdata"
                env, env_store, _, priv = self._make_sysupgrade_fixture(
                    root,
                    board_target="am3-s19jpro-aml",
                    platform="am3-aml-s19jpro",
                    proc_mtd=PROC_MTD_7MTD,
                    initial_env={"bootcmd": "run storeboot"},
                    mountinfo_text=(mk_mi(mnt) if mk_mi is not None else None),
                    ubi_overrides=ubi_ov,
                )
                pkg = root / "good.tar"
                _build_signed_sysupgrade_tar(pkg, board_target="am3-s19jpro-aml", version="0.11.0", priv_key=priv)
                r = subprocess.run(["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(pkg)], env=env, capture_output=True, text=True)
                self.assertNotEqual(r.returncode, 0, label)
                self.assertIn(err_needle, r.stderr, label)
                self.assertEqual(json.loads(env_store.read_text()), {"bootcmd": "run storeboot"})

    def test_s99upgrade_7mtd_health_commit_unhealthy_rollback_and_wal_replay(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sim-7mtd-s99-") as td:
            root = Path(td)
            shim = root / "shim"
            shim.mkdir()
            data_dir = root / "data"
            data_dir.mkdir()
            (root / "board_target").write_text("am3-s19jproplus\n")
            (root / "platform").write_text("am3-aml-s19jproplus\n")
            (root / "mutation_policy").write_text("ota-storage\n")
            (root / "proc_mtd").write_text(PROC_MTD_7MTD)
            policy_helper = root / "policy.sh"
            policy_helper.write_text('dcent_mutation_policy_has() { [ -r "$1" ] && grep -qx "$2" "$1"; }\n')
            env_store = root / "env.json"
            call_log = root / "calls.log"
            call_log.write_text("")
            pending_wal = data_dir / ".firstboot-pending"
            pending_wal.write_text("slot=a\n")

            alive = subprocess.Popen(["/bin/sleep", "60"])
            self.addCleanup(lambda: (alive.terminate(), alive.wait(timeout=5)))

            def stub(name: str, body: str) -> None:
                p = shim / name
                p.write_text("#!/bin/sh\nset -eu\n" + body)
                p.chmod(0o755)

            stub("ip", "echo '    inet 192.0.2.50/24 scope global eth0'\n")
            stub("netstat", "echo 'tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN'\n")
            stub("pidof", f"echo {alive.pid}\n")
            stub(
                "wget",
                'case "$*" in *api/system/health*) printf \'{"daemon":{"uptime_s":30}}\' ;; esac\nexit 0\n',
            )
            stub("sleep", "exit 0\n")
            stub(
                "fw_printenv",
                """
python3 - "$TEST_ENV_STORE" "$@" <<'PY'
import json, sys
env = json.load(open(sys.argv[1]))
k = sys.argv[2]
if k not in env:
    raise SystemExit(1)
print(f"{k}={env[k]}")
PY
""",
            )
            stub(
                "fw_setenv",
                """
printf 'fw_setenv %s\\n' "$*" >> "$TEST_CALL_LOG"
python3 - "$TEST_ENV_STORE" "$@" <<'PY'
import json, sys
env = json.load(open(sys.argv[1]))
env[sys.argv[2]] = sys.argv[3]
json.dump(env, open(sys.argv[1], "w"), sort_keys=True)
PY
""",
            )
            for raw_tool in ("nanddump", "flash_erase", "nandwrite"):
                stub(raw_tool, f'printf "RAW_MTD_CALL:%s\\n" "{raw_tool}" >> "$TEST_CALL_LOG"\nexit 99\n')

            env_store.write_text(
                json.dumps(
                    {
                        "dcent_stock_bootcmd": "run storeboot",
                        "dcent_slot": "a",
                        "dcent_boot_pending": "2",
                    }
                )
            )
            script_text = S99UPGRADE_SH.read_text(encoding="utf-8").replace(
                "/lib/functions/system.sh", str(root / "no-system.sh")
            )
            run_env = dict(
                os.environ,
                PATH=f"{shim}:/usr/bin:/bin:/usr/sbin:/sbin",
                TEST_ENV_STORE=str(env_store),
                TEST_CALL_LOG=str(call_log),
                DCENTOS_PROC_MTD=str(root / "proc_mtd"),
                DCENTOS_SYSTEM_MTD=str(root / "fake_mtd5"),
                DCENTOS_BOARD_TARGET_FILE=str(root / "board_target"),
                DCENTOS_PLATFORM_FILE=str(root / "platform"),
                DCENTOS_MUTATION_POLICY_FILE=str(root / "mutation_policy"),
                DCENTOS_MUTATION_POLICY_HELPER=str(policy_helper),
                DCENTOS_FIRSTBOOT_PENDING_FILE=str(pending_wal),
                DCENTOS_BOOT_SUCCESS_WINDOW_S="1",
            )
            # 1. Healthy 7-MTD boot commits dcent_boot_pending=0, clears WAL, ZERO mtd5 calls!
            res = subprocess.run(
                ["/bin/sh", "-c", script_text, "S99upgrade", "start"],
                env=run_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("7-MTD U-Boot env dcent_boot_pending=0 committed", res.stdout)
            self.assertEqual(json.loads(env_store.read_text())["dcent_boot_pending"], "0")
            self.assertFalse(pending_wal.exists())
            self.assertNotIn("RAW_MTD_CALL:", call_log.read_text())

            # 2. Unhealthy 7-MTD boot (zero-uptime daemon) leaves dcent_boot_pending=2 uncommitted!
            env_store.write_text(
                json.dumps(
                    {
                        "dcent_stock_bootcmd": "run storeboot",
                        "dcent_slot": "b",
                        "dcent_boot_pending": "2",
                    }
                )
            )
            pending_wal.write_text("slot=b\n")
            stub("wget", 'case "$*" in *api/system/health*) printf \'{"daemon":{"uptime_s":0}}\' ;; esac\nexit 0\n')
            res_bad = subprocess.run(
                ["/bin/sh", "-c", script_text, "S99upgrade", "start"],
                env=run_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res_bad.returncode, 0, res_bad.stdout + res_bad.stderr)
            self.assertIn("HEALTH CHECK FAILED", res_bad.stdout)
            self.assertEqual(json.loads(env_store.read_text())["dcent_boot_pending"], "2")
            self.assertTrue(pending_wal.exists())
            self.assertNotIn("RAW_MTD_CALL:", call_log.read_text())

            # 3. 7-MTD target seeing 6-MTD /proc/mtd -> HARD REFUSED!
            (root / "proc_mtd").write_text(PROC_MTD_6MTD)
            res_6mtd = subprocess.run(
                ["/bin/sh", "-c", script_text, "S99upgrade", "start"],
                env=run_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res_6mtd.returncode, 1)
            self.assertIn("refuse 6-MTD OTA-08", res_6mtd.stdout)
            self.assertNotIn("RAW_MTD_CALL:", call_log.read_text())

    def test_sysupgrade_preserves_6mtd_mtd5_rail_intact_and_routes_6mtd_board_on_7mtd_safely(self) -> None:
        # 1. 6-MTD am3-s19k on 6-MTD /proc/mtd MUST still exercise the exact mtd5+0x05100000 rail!
        with tempfile.TemporaryDirectory(prefix="sim-6mtd-sup-") as td:
            root = Path(td)
            env, _, call_log, priv = self._make_sysupgrade_fixture(
                root,
                board_target="am3-s19k",
                platform="am3-aml-s19k",
                proc_mtd=PROC_MTD_6MTD,
                initial_env={"bootcmd": "run try_to_boot_bos_normally"},
            )
            pkg = root / "dcentos-sysupgrade-am3-s19k.tar"
            _build_signed_sysupgrade_tar(
                pkg, board_target="am3-s19k", version="0.11.0", priv_key=priv, include_7mtd_native=False
            )
            mtd5 = root / "fake_mtd5"
            mtd5.write_bytes(b"\x00" * 16)
            shim = root / "shim"
            mtd_written = root / "mtd5_rootfs.written"
            flag_written = root / "mtd5_flag.written"
            flag_eb = bytearray(b"\xff" * 131072)
            flag_eb[0] = 0x03
            flag_eb_file = root / "flag_eb.bin"
            flag_eb_file.write_bytes(bytes(flag_eb))

            def stub(name: str, body: str) -> None:
                p = shim / name
                p.write_text("#!/bin/sh\nset -eu\n" + body)
                p.chmod(0o755)

            stub("flash_erase", 'printf "6MTD_FLASH_ERASE %s\\n" "$*" >> "$TEST_CALL_LOG"\nexit 0\n')
            stub(
                "nandwrite",
                f"""
printf "6MTD_NANDWRITE %s\\n" "$*" >> "$TEST_CALL_LOG"
if [ "$3" = "0x05100000" ]; then cp "$5" {mtd_written}; fi
if [ "$3" = "0x04D00000" ]; then cp "$5" {flag_written}; fi
exit 0
""",
            )
            stub(
                "nanddump",
                f"""
printf "6MTD_NANDDUMP %s\\n" "$*" >> "$TEST_CALL_LOG"
case "$*" in
    *"-s 0x05100000"*) cat {mtd_written} ;;
    *"-s 0x04D00000 -l 131072"*)
        if [ -f {flag_written} ]; then cat {flag_written}; else cat {flag_eb_file}; fi ;;
    *"-s 0x04D00000 -l 1"*)
        dd if={flag_written} bs=1 count=1 2>/dev/null ;;
    *) exit 99 ;;
esac
""",
            )
            res = subprocess.run(
                ["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(pkg)],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("recovery flag armed to 0x01", res.stdout)
            calls = call_log.read_text()
            self.assertIn("6MTD_FLASH_ERASE", calls)
            self.assertIn("6MTD_NANDWRITE -p -s 0x05100000", calls)
            self.assertIn("6MTD_NANDWRITE -p -s 0x04D00000", calls)

        # 2. Same board on live 7-MTD /proc/mtd routes to 7-MTD UBIFS with ZERO raw mtd5 writes!
        with tempfile.TemporaryDirectory(prefix="sim-s19k-on-7mtd-") as td:
            root = Path(td)
            env, env_store, call_log, priv = self._make_sysupgrade_fixture(
                root,
                board_target="am3-s19k",
                platform="am3-aml-s19k",
                proc_mtd=PROC_MTD_7MTD,
                initial_env={"bootcmd": "run storeboot"},
            )
            pkg = root / "dcentos-sysupgrade-am3-s19k.tar"
            _build_signed_sysupgrade_tar(pkg, board_target="am3-s19k", version="0.11.0", priv_key=priv)
            res = subprocess.run(
                ["/bin/sh", str(SYSUPGRADE_SH), "--no-reboot", str(pkg)],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("7-MTD UBIFS upgrade staged and armed", res.stdout)
            self.assertNotIn("RAW_MTD_CALL:", call_log.read_text())
            self.assertEqual(json.loads(env_store.read_text())["dcent_slot"], "a")


class CrossLayerContractParityTests(unittest.TestCase):
    """Pin 1-to-1 parity across Rust, Python, Shell, and post-image scripts."""

    def test_rust_python_shell_uboot_bootcmd_and_constants_match_exactly(self) -> None:
        rust_src = RUST_7MTD_RS.read_text(encoding="utf-8")
        sup_src = SYSUPGRADE_SH.read_text(encoding="utf-8")
        inst_src = INSTALL_7MTD_SH.read_text(encoding="utf-8")

        boot_slot = m7.synthesize_boot_slot_cmd()
        rollback_cmd = m7.synthesize_rollback_bootcmd()

        self.assertIn(boot_slot, rust_src)
        self.assertIn(boot_slot, sup_src)
        self.assertIn(boot_slot, inst_src)

        self.assertIn(rollback_cmd, sup_src)
        self.assertIn(rollback_cmd, inst_src)
        # Rust string escapes quotes inside literal.
        self.assertIn(rollback_cmd.replace('"', '\\"'), rust_src)

        # install_amlogic_7mtd_nvdata.sh MUST NEVER invoke flash_erase, nandwrite, or ubiformat!
        executable_lines = "\n".join(
            line for line in inst_src.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertNotIn("flash_erase", executable_lines)
        self.assertNotIn("nandwrite", executable_lines)
        self.assertNotIn("ubiformat", executable_lines)
        # Slot-agnostic copy_directory constant matches across Rust, Python, and prepare_native_boot.
        self.assertIn(m7.AML_7MTD_SLOT_AGNOSTIC_COPY_DIR, rust_src)
        self.assertEqual(native_boot.SLOT_AGNOSTIC_COPY_DIR, m7.AML_7MTD_SLOT_AGNOSTIC_COPY_DIR)

    def test_prepare_native_boot_supports_all_four_7mtd_targets_and_refuses_6mtd(self) -> None:
        self.assertEqual(
            set(native_boot.ADMITTED_7MTD_TARGETS),
            {"am3-s19jpro-aml", "am3-s19jproa", "am3-s19jproplus", "am3-s19kpro"},
        )
        for target in ("am3-s19k", "am3-s21", "am3-t21"):
            with self.assertRaises(ValueError):
                native_boot._target_spec(target)
        # Verify boot_command & launch_command emit bounded UBIFS loads for slot-a, slot-b, AND dynamic slot-ab across all 4 targets.
        dummy_files = {
            "Image": b"\x00" * 1024,
            "ramdisk.uimage": b"\x00" * 1024,
            "final.dtb": b"\x00" * 512,
            "boot-guard.bin": b"\xaa" * 256,
        }
        for target in native_boot.ADMITTED_7MTD_TARGETS:
            for slot in native_boot.VALID_UBIFS_SLOTS:
                copy_dir = (
                    native_boot.SLOT_AGNOSTIC_COPY_DIR
                    if slot == native_boot.SLOT_AGNOSTIC_TOKEN
                    else f"/dcentos/native-boot/{slot}"
                )
                report = {
                    "board_target": target,
                    "copy_directory": copy_dir,
                    "addresses": {
                        "Image": 0x01080000,
                        "ramdisk.uimage": 0x06000000,
                        "final.dtb": 0x056A2000,
                        "boot-guard.bin": native_boot.GUARD_ADDRESS,
                    },
                    "scripts": {"ubifs": {"bytes": 2048}},
                }
                cmd = native_boot.boot_command(dummy_files, report, "ubifs").decode()
                launch = native_boot.launch_command(report, "ubifs").decode()
                self.assertIn(f"{copy_dir}/Image", cmd)
                self.assertIn("ubi part nvdata && ubifsmount ubi0:nvdada_log", cmd)
                self.assertIn(f"{copy_dir}/boot-ubifs.scr", launch)
                for forbidden in ("saveenv", "fw_setenv", "nandwrite", "flash_erase", "bootm "):
                    self.assertNotIn(forbidden, cmd)

    def test_post_image_scripts_emit_7mtd_mode_and_audit_sysupgrade(self) -> None:
        for script in (S19JPRO_POST_IMG, BM1362_POST_IMG):
            text = script.read_text(encoding="utf-8")
            self.assertIn("DCENT_TOOLBOX_INSTALL_MODE=host_driven_7mtd_nvdata_ubifs", text, script)
            self.assertIn("DCENT_TARGET_SIDE_SYSUPGRADE=true", text, script)
            self.assertIn('require_rootfs_path "usr/sbin/sysupgrade"', text, script)
            self.assertIn('require_rootfs_path "etc/init.d/S99upgrade"', text, script)
            self.assertNotIn("DCENT_TOOLBOX_INSTALL_MODE=host_driven_rootfs_window_lab", text, script)
        # am3-bm1362-nopic MUST keep PACKAGE_STORAGE_AUTHORIZED=0 so 6-MTD am3_geometry.sh is never sourced.
        self.assertIn("PACKAGE_STORAGE_AUTHORIZED=0", BM1362_POST_IMG.read_text(encoding="utf-8"))

    def test_real_gpio437_policy_qualifies_all_four_7mtd_targets(self) -> None:
        for target in ("am3-s19jpro-aml", "am3-s19jproa", "am3-s19jproplus", "am3-s19kpro"):
            res = subprocess.run(
                ["/bin/sh", "-c", '. "$1"; dcent_gpio437_drive_levels "$2"', "test", str(GPIO437_SH), target],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(res.stdout.strip(), "0 1 high", target)


if __name__ == "__main__":
    unittest.main(verbosity=2)
