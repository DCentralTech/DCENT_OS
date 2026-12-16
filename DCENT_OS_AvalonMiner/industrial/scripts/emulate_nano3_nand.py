#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Run the Nano 3 Toolbox flash executor against private file-backed NAND."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
from typing import Any, BinaryIO

from prepare_nano3_user_donor_restore import verify_restore_bytes
from verify_nano3_user_donor_mutation import (
    MAX_MUTATION_BYTES,
    _read_regular_stable,
    _write_new,
    canonical_receipt_bytes,
    load_accepted_donor,
    verify_mutation_bytes,
)

# The donor-verification scripts above source the adjacent Toolbox checkout.
from dcent_toolbox.core.k230_execution_contract import (  # noqa: E402
    K230_EXECUTION_MAX_READ_BYTES,
    NANO3_ROOTFS_EXECUTION_SLOTS,
)
from dcent_toolbox.core.k230_fingerprint import K230FingerprintResult  # noqa: E402
from dcent_toolbox.core.k230_flasher import K230FlashError, K230FlashResult, flash_image  # noqa: E402
from dcent_toolbox.core.k230_release_manifest import K230_RELEASE_PROFILES  # noqa: E402
from dcent_toolbox.core.kdimg import (  # noqa: E402
    KDIMG_HEADER_SIZE,
    KDIMG_PART_STRUCT_SIZE,
    KdImage,
    KdimgPartition,
    parse_kdimg,
)
from dcent_toolbox.core.ubi_image import analyze_ubi_image  # noqa: E402
from dcent_toolbox.transport.k230_kburn import (  # noqa: E402
    CMD_ERASE_LBA,
    CMD_READ_LBA,
    CMD_WRITE_LBA,
    KBurnMockDevice,
    K230Error,
    K230Kburn,
)


PROFILE = K230_RELEASE_PROFILES["nano3"]
RECOVERY, ACTIVE = NANO3_ROOTFS_EXECUTION_SLOTS
PEB_SIZE = RECOVERY.erase_size
ERASED_BLOCK = b"\xff" * PEB_SIZE
MAX_RESTORE_BYTES = (
    KDIMG_HEADER_SIZE + len(PROFILE.slots) * KDIMG_PART_STRUCT_SIZE + PROFILE.data_offset
)


class EmulationError(RuntimeError):
    """An observed virtual NAND state violated the emulation contract."""


class PowerCut(EmulationError):
    """The backing store stopped programming at the requested block boundary."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise EmulationError(message)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FileNand(KBurnMockDevice):
    """Reuse KBURN framing and replace sparse mock storage with a NAND file."""

    def __init__(self, backing: BinaryIO, fault: str | None = None):
        super().__init__(capacity=PROFILE.capacity, erase_size=PEB_SIZE)
        require(os.fstat(backing.fileno()).st_size == self.capacity, "incorrect NAND size")
        self.backing = backing
        self.fault = fault

    def _read_nand_range(self, offset: int, size: int) -> bytes:
        require(size >= 0 and 0 <= offset <= self.capacity - size, "NAND read outside capacity")
        self.backing.seek(offset)
        data = self.backing.read(size)
        require(len(data) == size, "short NAND read")
        return data

    def _erase_nand_range(self, offset: int, size: int) -> None:
        require(offset % PEB_SIZE == size % PEB_SIZE == 0, "unaligned NAND erase")
        require(0 <= offset < offset + size <= self.capacity, "NAND erase outside capacity")
        self.backing.seek(offset)
        for _ in range(size // PEB_SIZE):
            require(self.backing.write(ERASED_BLOCK) == PEB_SIZE, "short NAND erase")

    def _program(self, offset: int, data: bytes) -> None:
        require(offset % self.block_size == len(data) % self.block_size == 0, "unaligned NAND write")
        require(0 <= offset < offset + len(data) <= self.capacity, "NAND write outside capacity")
        for cursor in range(0, len(data), PEB_SIZE):
            block = data[cursor:cursor + PEB_SIZE]
            position = offset + cursor
            previous = self._read_nand_range(position, len(block))
            if previous != block and previous != ERASED_BLOCK[:len(block)]:
                require(
                    all((before & after) == after for before, after in zip(previous, block)),
                    "NAND programming attempted a zero-to-one transition",
                )
            self.backing.seek(position)
            require(self.backing.write(block) == len(block), "short NAND write")

    def _finalize_pending_write(self) -> None:
        if self._pending_write is None:
            return
        _, expected_size = self._pending_write
        require(len(self._write_buf) == expected_size, "incomplete KBURN write stream")
        super()._finalize_pending_write()
        offset, payload = self.nand_writes.pop()
        self.nand_ranges.clear()
        if self.fault == "active-program-cut" and offset == ACTIVE.offset:
            self._program(offset, payload[:PEB_SIZE])
            raise PowerCut("active rootfs programming interrupted after one erase block")
        self._program(offset, payload)
        if self.fault == "recovery-readback-mismatch" and offset == RECOVERY.offset:
            require(payload[-1] == 0xFF, "expected erased padding at the end of recovery B")
            position = offset + len(payload) - self.block_size
            last_page = payload[-self.block_size:-1] + b"\xfe"
            self._program(position, last_page)

    def write(self, ep: int, data: bytes, timeout: int | None = None) -> int:
        length = super().write(ep, data, timeout)
        self.raw_writes.clear()
        return length

    def read_region(self, offset: int, size: int) -> bytes:
        """Read backing bytes directly for independent verification."""
        return self._read_nand_range(offset, size)

    def digest(self) -> str:
        digest = hashlib.sha256()
        for offset in range(0, self.capacity, 1024 * 1024):
            digest.update(self.read_region(offset, 1024 * 1024))
        return digest.hexdigest()


def run_executor(nand: FileNand, image: KdImage) -> K230FlashResult:
    transport = K230Kburn(dev=nand)
    transport.open()
    admitted = []

    def before_erase(fingerprint: K230FingerprintResult) -> None:
        require(fingerprint.accepted, "unaccepted stock fingerprint at emulated erase boundary")
        admitted.append(fingerprint.fingerprint_sha256)

    # Attestation represents the known test responder. No API opens a real
    # USB device. The normal executor still applies the real NAND fingerprint.
    result = flash_image(
        transport, image, "nano3", loader_attested=True, before_erase=before_erase,
    )
    require(admitted == [result.fingerprint_sha256], "wrong emulated erase boundary count")
    return result


def verify_recovery_readback(nand: FileNand, *, active_erased: bool) -> int:
    """Require the entire recovery readback on the wire before any A erase."""
    reads = []
    recovery_started = False
    saw_active_erase = False
    for command, _, _, body in nand.written_frames:
        if command == CMD_WRITE_LBA and struct.unpack_from("<Q", body)[0] == RECOVERY.offset:
            recovery_started = True
        if command == CMD_ERASE_LBA and struct.unpack_from("<Q", body)[0] == ACTIVE.offset:
            saw_active_erase = True
            break
        if recovery_started and command == CMD_READ_LBA:
            reads.append(struct.unpack("<QQ", body))
    expected = [
        (RECOVERY.offset + cursor, min(K230_EXECUTION_MAX_READ_BYTES, RECOVERY.size - cursor))
        for cursor in range(0, RECOVERY.size, K230_EXECUTION_MAX_READ_BYTES)
    ]
    require(reads == expected, "recovery B wire readback did not cover the exact slot")
    require(saw_active_erase == active_erased, "unexpected active A erase state")
    return len(reads)


def verify_ubi(nand: FileNand, part: KdimgPartition, volume: str) -> dict[str, Any]:
    evidence = analyze_ubi_image(nand.read_region(part.nand_offset, part.content_size))
    require(evidence.peb_size == PEB_SIZE, f"{part.name}: wrong physical eraseblock size")
    require(len(evidence.volumes) == 1, f"{part.name}: expected exactly one volume")
    actual = evidence.volumes[0]
    require(actual.name == volume and actual.payload_kind == "ubifs", f"{part.name}: wrong UBIFS volume")
    return {
        "slot": part.name,
        "volume": actual.name,
        "serialized_pebs": evidence.peb_count,
        "ubi_integrity": evidence.integrity_status,
    }


def exercise(donor: bytes, mutation: KdImage, restore: KdImage, fault: str | None) -> dict[str, Any]:
    with tempfile.TemporaryFile() as backing:
        require(backing.write(donor) == len(donor), "short write when seeding NAND")
        backing.flush()
        nand = FileNand(backing, fault)
        a, b = mutation.partitions
        stock_a = donor[ACTIVE.offset:ACTIVE.offset + ACTIVE.size]
        dc_a = mutation.read_part_data(a)
        dc_b = mutation.read_part_data(b)
        volumes = []
        install_verified_slots = []
        if fault == "recovery-readback-mismatch":
            try:
                run_executor(nand, mutation)
            except K230FlashError as exc:
                require("byte-exact read-back mismatch in rootfs_2" in str(exc), str(exc))
            else:
                raise EmulationError("corrupted recovery readback was accepted")
            require(
                nand.read_region(ACTIVE.offset, ACTIVE.size) == stock_a,
                "active A changed after failed B verification",
            )
            expected_b = dc_b[:-1] + b"\xfe"
            require(
                nand.read_region(RECOVERY.offset, RECOVERY.size) == expected_b,
                "B corruption not present on backing store",
            )
            phase = "recovery-readback-refused-active-a-preserved"
        elif fault == "active-program-cut":
            try:
                run_executor(nand, mutation)
            except PowerCut:
                pass
            else:
                raise EmulationError("active A cut was not injected")
            require(
                nand.read_region(ACTIVE.offset, PEB_SIZE) == dc_a[:PEB_SIZE],
                "first A block was not programmed",
            )
            tail = nand.read_region(ACTIVE.offset + PEB_SIZE, ACTIVE.size - PEB_SIZE)
            require(
                tail == ERASED_BLOCK * (ACTIVE.size // PEB_SIZE - 1),
                "remaining A blocks were not erased",
            )
            require(nand.read_region(RECOVERY.offset, RECOVERY.size) == dc_b, "verified recovery B changed")
            volumes.append(verify_ubi(nand, b, "ubi_rootfs_part_b"))
            phase = "one-active-a-block-programmed-verified-recovery-b-preserved"
        else:
            result = run_executor(nand, mutation)
            install_verified_slots = result.partitions_verified
            require(install_verified_slots == [RECOVERY.name, ACTIVE.name], "wrong install readback order")
            require(result.bytes_read_back == RECOVERY.size + ACTIVE.size, "incomplete padded slot readback")
            require(nand.read_region(ACTIVE.offset, ACTIVE.size) == dc_a, "active A differs after install")
            require(nand.read_region(RECOVERY.offset, RECOVERY.size) == dc_b, "recovery B differs after install")
            volumes = [
                verify_ubi(nand, a, "ubi_rootfs_part_a"),
                verify_ubi(nand, b, "ubi_rootfs_part_b"),
            ]
            phase = "both-rootfs-slots-programmed-and-read-back"

        readback_count = verify_recovery_readback(nand, active_erased=fault != "recovery-readback-mismatch")
        require((nand.reboot_mark is not None) == (fault is None), "unexpected emulated reboot command")
        require(
            nand.read_region(0, ACTIVE.offset) == donor[:ACTIVE.offset],
            "image changed bytes before rootfs A",
        )
        interval_end = RECOVERY.offset + RECOVERY.size
        require(
            nand.read_region(interval_end, PROFILE.capacity - interval_end) == donor[interval_end:],
            "image changed app or persistent NAND bytes",
        )

        # Reopen the same backing store with an independent responder to clear
        # any pending KBURN state left by interruption.
        reset_nand = FileNand(backing)
        restored = run_executor(reset_nand, restore)
        require(len(restored.partitions_written) == len(restore.partitions), "incomplete stock restore")
        require(reset_nand.reboot_mark is not None, "missing emulated stock restore reboot command")
        restored_sha = reset_nand.digest()
        require(restored_sha == PROFILE.donor_sha256, "stock restore did not reconstruct exact donor")
        return {
            "case": fault or "clean-install",
            "install_outcome": phase,
            "recovery_read_requests_before_active_a": readback_count,
            "install_verified_slots": install_verified_slots,
            "candidate_filesystems": volumes,
            "outside_rootfs_preserved": True,
            "restore_slots_written": restored.partitions_written,
            "restored_nand_sha256": restored_sha,
            "stock_fingerprint": restored.fingerprint_revision,
            "hardware_boot_observed": False,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--donor", type=Path, required=True)
    parser.add_argument("--mutation", type=Path, required=True)
    parser.add_argument("--restore", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    try:
        require(not args.report.exists() and not args.report.is_symlink(), "report already exists")
        donor = load_accepted_donor(args.donor)
        mutation_bytes = _read_regular_stable(
            args.mutation, "Nano 3 mutation", maximum_size=MAX_MUTATION_BYTES,
        )
        restore_bytes = _read_regular_stable(
            args.restore, "Nano 3 stock restore", maximum_size=MAX_RESTORE_BYTES,
        )
        verify_mutation_bytes(donor, mutation_bytes)
        restore_receipt = verify_restore_bytes(donor, restore_bytes)
        mutation = parse_kdimg(mutation_bytes)
        restore = parse_kdimg(restore_bytes)
        report = {
            "schema": "dcent.nano3.file-nand-emulation.v1",
            "model": "nano3",
            "backend": "toolbox-kburn-frames-private-file-nand",
            "nand_bytes": PROFILE.capacity,
            "factory_donor_sha256": PROFILE.donor_sha256,
            "mutation_sha256": sha(mutation_bytes),
            "restore_sha256": sha(restore_bytes),
            "restore_profile": restore_receipt["restore"]["container_profile"],
            "persistent_data_sha256": sha(donor[PROFILE.data_offset:]),
            "device_contact": "none",
            "boot_rom_emulated": False,
            "loader_firmware_executed": False,
            "nand_ecc_oob_bad_blocks_emulated": False,
            "automatic_a_b_fallback_proven": False,
            "mining_emulated": False,
            "hardware_install_authorized": False,
            "cases": [
                exercise(donor, mutation, restore, fault)
                for fault in (None, "recovery-readback-mismatch", "active-program-cut")
            ],
        }
        _write_new(args.report, canonical_receipt_bytes(report))
        print(json.dumps({"status": "PASS", "cases": len(report["cases"]), "report": str(args.report)}))
        return 0
    except (OSError, ValueError, EmulationError, K230Error, K230FlashError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
