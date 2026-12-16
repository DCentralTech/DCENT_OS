#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Guest-only nandsim bitflip fault driver for WP-39 stock3 phase-1 hardening.

Injects repeatable, kernel-observed correctable (1-bit) and uncorrectable
(2-bit) physical bitflips on newly programmed stock3 critical pages strictly
outside the shipped s9-nand-window helper. Uses Linux MTD UAPI RAW mode +
MEMREADOOB64 + MEMWRITE (MTD_OPS_RAW) to clear 1->0 bits in the first 256-byte
ECC step while preserving the original OOB ECC bytes, then independently
verifies kernel ECCGETSTATS counters and logical byte equivalence before
allowing stage1.sh's final verify_boot_chain_readback stage to execute.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat
import struct
import subprocess
import sys

PAGE = 2048
OOB = 64
ECC_STEP = 256

# Linux UAPI include/uapi/mtd/mtd-abi.h (x86-64 / ARM Linux ABI)
MTDFILEMODE = 0x00004D13      # _IO('M', 19)
ECCGETSTATS = 0x80104D12      # _IOR('M', 18, struct mtd_ecc_stats)
MEMREADOOB64 = 0xC0184D16     # _IOWR('M', 22, struct mtd_oob_buf64)
MEMWRITE = 0xC0304D18         # _IOWR('M', 24, struct mtd_write_req)
MTD_FILE_MODE_NORMAL = 0
MTD_FILE_MODE_RAW = 3
MTD_OPS_RAW = 2

ROLE_META = {
    "fsbl":  (0, 0x000000, "boot.bin",      "boot-bin"),
    "uboot": (0, 0x080000, "u-boot.img",    "u-boot-img"),
    "env1":  (0, 0x700000, "uboot_env.bin", "env-primary"),
    "env2":  (0, 0x720000, "uboot_env.bin", "env-redundant"),
    "fit":   (2, 0x000000, "fit.itb",       "fit-itb"),
}

ALL_PHASE1_LABELS = (
    "boot-bin",
    "u-boot-img",
    "system-bit-gz",
    "system-bit-gz-slot2",
    "env-primary",
    "env-redundant",
    "fit-itb",
)


def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def verify_guest_admission() -> None:
    _need(os.geteuid() == 0, "requires root inside the dedicated disposable VM")
    cmdline = Path("/proc/cmdline").read_text(encoding="utf-8").split()
    _need(
        "dcent.offline_nandsim=1" in cmdline,
        "refusing outside the dedicated VM boot marker",
    )
    net_ifaces = {p.name for p in Path("/sys/class/net").iterdir()}
    _need(net_ifaces == {"lo"}, f"unexpected guest network interfaces: {sorted(net_ifaces)}")


def select_bits_to_clear(page: bytes, count: int, step_bytes: int = ECC_STEP) -> list[tuple[int, int]]:
    """Select `count` distinct 1-bits inside the first ECC step to clear (1 -> 0).

    Physical NAND and Linux nandsim only allow clearing 1->0 without erase, so
    picking set bits inside a single 256-byte Hamming ECC step guarantees a
    1-bit correctable flip (count=1) or 2-bit uncorrectable flip (count=2).
    """
    _need(len(page) == PAGE, f"expected {PAGE}-byte page, got {len(page)}")
    _need(count in (1, 2), f"bit count must be 1 or 2, got {count}")
    chosen: list[tuple[int, int]] = []
    for idx in range(min(step_bytes, len(page))):
        val = page[idx]
        for bit in range(8):
            mask = 1 << bit
            if val & mask:
                chosen.append((idx, mask))
                if len(chosen) == count:
                    return chosen
    raise RuntimeError(f"insufficient set bits in first {step_bytes}-byte ECC step")


def apply_bit_clears(page: bytes, flips: list[tuple[int, int]]) -> bytes:
    buf = bytearray(page)
    for idx, mask in flips:
        _need(bool(buf[idx] & mask), f"bit at offset {idx} mask 0x{mask:02x} is not set")
        buf[idx] &= ~mask & 0xFF
    return bytes(buf)


def build_faulted_stage1(stage1_text: str, inject_command: str) -> str:
    """Insert only the guest fault injection step right before final readback."""
    marker = 'stage "verify_boot_chain_readback"'
    _need(marker in stage1_text, f"generated stage1.sh missing {marker}")
    return stage1_text.replace(marker, f"{inject_command}\n{marker}", 1)


def evaluate_case_outcome(
    *,
    mode: str,
    role: str,
    returncode: int,
    log_text: str,
    injection_receipt: dict | None,
) -> dict:
    """Validate clean control or targeted fault refusal outcome."""
    _need(mode in ("clean", "correctable", "uncorrectable"), f"invalid mode: {mode}")
    if mode == "clean":
        _need(returncode == 0, f"clean control failed with exit {returncode}")
        _need("DCENT_STAGE:complete" in log_text, "clean control did not reach DCENT_STAGE:complete")
        missing = [
            lbl for lbl in ALL_PHASE1_LABELS
            if f"DCENT_STOCK_PHASE1_READBACK_OK label={lbl} " not in log_text
        ]
        _need(not missing, f"clean control missing readback markers: {missing}")
        return {
            "mode": "clean",
            "status": "passed",
            "verified_labels": list(ALL_PHASE1_LABELS),
        }

    _, _, _, label = ROLE_META[role]
    _need(injection_receipt is not None, "missing fault injection receipt (setup failure)")
    assert injection_receipt is not None
    _need(injection_receipt.get("observed") is True, "fault was not independently observed")
    before = injection_receipt["ecc_before"]
    after = injection_receipt["ecc_after"]
    if mode == "correctable":
        _need(
            after["corrected"] > before["corrected"],
            f"expected corrected ECC delta > 0, got before={before} after={after}",
        )
        _need(
            after["failed"] == before["failed"],
            f"correctable fault unexpectedly incremented failed counter: before={before} after={after}",
        )
        _need(
            injection_receipt.get("logical_bytes_matched") is True,
            "correctable fault logical bytes did not match programmed reference",
        )
    else:
        _need(
            after["failed"] > before["failed"],
            f"expected failed ECC delta > 0, got before={before} after={after}",
        )

    _need(
        returncode != 0,
        f"candidate stage1.sh unexpectedly succeeded (exit 0) under {mode} bitflip on {role}",
    )
    _need(
        "DCENT_STAGE:complete" not in log_text and "ready for reboot" not in log_text,
        f"stage1.sh reached completion/reboot-ready under {mode} bitflip on {role}",
    )
    _need(
        f"DCENT_STOCK_PHASE1_READBACK_OK label={label} " not in log_text,
        f"stage1.sh emitted READBACK_OK for faulted region {label}",
    )
    _need(
        "DCENT_ERROR:" in log_text,
        f"stage1.sh failed without an explicit DCENT_ERROR refusal marker on {role}",
    )
    return {
        "mode": mode,
        "role": role,
        "label": label,
        "status": "refused_as_expected",
        "stage1_exit": returncode,
        "injection": injection_receipt,
    }


def _get_ecc_stats(fd: int) -> dict[str, int]:
    buf = bytearray(16)
    fcntl.ioctl(fd, ECCGETSTATS, buf, True)
    corrected, failed, badblocks, bbtblocks = struct.unpack("<IIII", buf)
    return {
        "corrected": corrected,
        "failed": failed,
        "badblocks": badblocks,
        "bbtblocks": bbtblocks,
    }


def _read_oob(fd: int, offset: int) -> bytes:
    oob_buf = (ctypes.c_ubyte * OOB)()
    req = bytearray(struct.pack("<QIIQ", offset, 0, OOB, ctypes.addressof(oob_buf)))
    fcntl.ioctl(fd, MEMREADOOB64, req, True)
    _, _, length, _ = struct.unpack("<QIIQ", req)
    _need(length == OOB, f"short OOB read: {length} != {OOB}")
    return bytes(oob_buf)


def _raw_memwrite(fd: int, offset: int, page: bytes, saved_oob: bytes) -> None:
    _need(len(page) == PAGE and len(saved_oob) == OOB, "invalid raw MEMWRITE lengths")
    data_buf = (ctypes.c_ubyte * PAGE).from_buffer_copy(page)
    oob_buf = (ctypes.c_ubyte * OOB).from_buffer_copy(saved_oob)
    req = bytearray(
        struct.pack(
            "<QQQQQB7x",
            offset,
            PAGE,
            OOB,
            ctypes.addressof(data_buf),
            ctypes.addressof(oob_buf),
            MTD_OPS_RAW,
        )
    )
    fcntl.ioctl(fd, MEMWRITE, req, True)


def _reference_page(reference_file: Path, page_index: int = 0) -> bytes:
    raw = reference_file.read_bytes()
    start = page_index * PAGE
    chunk = raw[start : start + PAGE]
    _need(bool(chunk), f"reference file {reference_file} has no page {page_index}")
    return chunk.ljust(PAGE, b"\xff")


def cmd_inject(args: argparse.Namespace) -> int:
    verify_guest_admission()
    _need(args.mtd in (0, 2), f"refusing unsupported stock3 MTD index {args.mtd}")
    offset = int(args.offset, 0)
    _need(offset >= 0 and offset % PAGE == 0, f"page offset must be {PAGE}-byte aligned: {offset}")
    dev_path = Path(f"/dev/mtd{args.mtd}")
    st = dev_path.stat()
    _need(stat.S_ISCHR(st.st_mode), f"{dev_path} is not a character device")

    ref_page = _reference_page(Path(args.reference_file), page_index=0)
    bit_count = 1 if args.mode == "correctable" else 2

    raw_fd = os.open(str(dev_path), os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        fcntl.ioctl(raw_fd, MTDFILEMODE, MTD_FILE_MODE_RAW)
        oob_before = _read_oob(raw_fd, offset)
        raw_before = os.pread(raw_fd, PAGE, offset)
        _need(
            raw_before == ref_page,
            f"programmed raw page at {dev_path}+0x{offset:x} does not match reference before injection",
        )
        flips = select_bits_to_clear(raw_before, bit_count)
        mutated = apply_bit_clears(raw_before, flips)
        _raw_memwrite(raw_fd, offset, mutated, oob_before)
    finally:
        os.close(raw_fd)

    # Confirm RAW data changed while OOB stayed identical.
    check_fd = os.open(str(dev_path), os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        fcntl.ioctl(check_fd, MTDFILEMODE, MTD_FILE_MODE_RAW)
        raw_after = os.pread(check_fd, PAGE, offset)
        oob_after = _read_oob(check_fd, offset)
        _need(raw_after == mutated, "raw readback after MEMWRITE did not retain bitflip")
        _need(oob_after == oob_before, "raw MEMWRITE altered OOB ECC bytes")
    finally:
        os.close(check_fd)

    # Independently observe kernel ECC counters and logical bytes in NORMAL mode.
    obs_fd = os.open(str(dev_path), os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        fcntl.ioctl(obs_fd, MTDFILEMODE, MTD_FILE_MODE_NORMAL)
        ecc_before = _get_ecc_stats(obs_fd)
        pread_errno = 0
        logical_bytes = b""
        try:
            logical_bytes = os.pread(obs_fd, PAGE, offset)
        except OSError as exc:
            pread_errno = exc.errno or -1
        ecc_after = _get_ecc_stats(obs_fd)
    finally:
        os.close(obs_fd)

    logical_matched = (pread_errno == 0 and logical_bytes == ref_page)
    if args.mode == "correctable":
        _need(
            ecc_after["corrected"] > ecc_before["corrected"]
            and ecc_after["failed"] == ecc_before["failed"]
            and logical_matched,
            f"correctable fault not observed cleanly: errno={pread_errno} "
            f"before={ecc_before} after={ecc_after} matched={logical_matched}",
        )
    else:
        _need(
            ecc_after["failed"] > ecc_before["failed"] or pread_errno == errno.EBADMSG,
            f"uncorrectable fault not observed cleanly: errno={pread_errno} "
            f"before={ecc_before} after={ecc_after}",
        )

    receipt = {
        "schema": "dcent.s9-stock3-bootwrite-fault.v1",
        "mode": args.mode,
        "device": str(dev_path),
        "offset": offset,
        "offset_hex": hex(offset),
        "flips": [{"byte": idx, "mask": f"0x{mask:02x}"} for idx, mask in flips],
        "reference_sha256": hashlib.sha256(ref_page).hexdigest(),
        "raw_mutated_sha256": hashlib.sha256(mutated).hexdigest(),
        "oob_sha256": hashlib.sha256(oob_before).hexdigest(),
        "ecc_before": ecc_before,
        "ecc_after": ecc_after,
        "pread_errno": pread_errno,
        "logical_bytes_matched": logical_matched,
        "observed": True,
    }
    Path(args.record).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(
        f"OFFLINE_FIRST_INSTALL_FAULT_INJECTED mode={args.mode} device={dev_path} "
        f"offset=0x{offset:x} corrected_delta={ecc_after['corrected'] - ecc_before['corrected']} "
        f"failed_delta={ecc_after['failed'] - ecc_before['failed']} "
        f"logical_match={'yes' if logical_matched else 'no'}"
    )
    return 0


def cmd_run_case(args: argparse.Namespace) -> int:
    verify_guest_admission()
    stage1_src = Path(args.stage1)
    staging_dir = Path(args.staging)
    log_path = Path(args.log)
    record_path = Path(args.record)

    stage1_text = stage1_src.read_text(encoding="utf-8")
    run_script = stage1_src
    inject_receipt_path = record_path.with_suffix(".inject.json")

    if args.mode in ("correctable", "uncorrectable"):
        mtd, offset, fname, _ = ROLE_META[args.role]
        ref_file = staging_dir / fname
        _need(ref_file.is_file(), f"staged reference file missing: {ref_file}")
        inject_cmd = " ".join(
            shlex.quote(part)
            for part in (
                sys.executable,
                str(Path(__file__).resolve()),
                "inject",
                "--mtd",
                str(mtd),
                "--offset",
                hex(offset),
                "--mode",
                args.mode,
                "--reference-file",
                str(ref_file),
                "--record",
                str(inject_receipt_path),
            )
        )
        run_script = record_path.with_suffix(".stage1.sh")
        run_script.write_text(build_faulted_stage1(stage1_text, inject_cmd), encoding="utf-8")
        run_script.chmod(0o700)

    proc = subprocess.run(
        ["sh", str(run_script)],
        env=os.environ | {"PATH": os.environ.get("PATH", "") + ":/usr/sbin:/sbin"},
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    combined = proc.stdout + proc.stderr
    log_path.write_text(combined, encoding="utf-8")

    inject_receipt = (
        json.loads(inject_receipt_path.read_text(encoding="utf-8"))
        if inject_receipt_path.is_file()
        else None
    )
    summary = evaluate_case_outcome(
        mode=args.mode,
        role=args.role,
        returncode=proc.returncode,
        log_text=combined,
        injection_receipt=inject_receipt,
    )
    summary["stage1_sha256"] = hashlib.sha256(stage1_text.encode("utf-8")).hexdigest()
    record_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if args.mode == "clean":
        print("OFFLINE_FIRST_INSTALL_BOOTWRITE_CLEAN_OK target=am1-s9 role=all")
    else:
        _, _, _, label = ROLE_META[args.role]
        print(
            f"OFFLINE_FIRST_INSTALL_BOOTWRITE_BITFLIP_REFUSED_OK "
            f"target=am1-s9 mode={args.mode} role={args.role} label={label}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_inj = sub.add_parser("inject", help="Inject a targeted raw nandsim bitflip")
    p_inj.add_argument("--mtd", type=int, required=True, choices=(0, 2))
    p_inj.add_argument("--offset", required=True)
    p_inj.add_argument("--mode", required=True, choices=("correctable", "uncorrectable"))
    p_inj.add_argument("--reference-file", required=True)
    p_inj.add_argument("--record", required=True)
    p_inj.set_defaults(func=cmd_inject)

    p_run = sub.add_parser("run-case", help="Execute clean or targeted-fault phase1 case")
    p_run.add_argument("--mode", required=True, choices=("clean", "correctable", "uncorrectable"))
    p_run.add_argument("--role", default="fsbl", choices=tuple(ROLE_META.keys()))
    p_run.add_argument("--stage1", required=True)
    p_run.add_argument("--staging", required=True)
    p_run.add_argument("--log", required=True)
    p_run.add_argument("--record", required=True)
    p_run.set_defaults(func=cmd_run_case)

    parsed = parser.parse_args(argv)
    return parsed.func(parsed)


if __name__ == "__main__":
    raise SystemExit(main())
