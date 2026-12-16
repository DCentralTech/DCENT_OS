#!/usr/bin/env python3
"""Launch the stock95 capsule write proof in a private, networkless virtme VM.

Host actions read ordinary pinned artifacts and write a new evidence directory.
MTD/module/mount operations belong only to the guest driver, which independently
requires the existing boot-bound private-root receipt and absent MTD/UBI state.
See the guest driver's scope: synthetic daemon health is not mining/board proof.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
INTERPRETER_SHA256 = "d915a5b46ba2aba3d9a08a51d1c3fd429d144d1f7be83b238c50b840d46532c2"
DONOR_SHA256 = "c1cd8a658bd940f9eef5e3372839e037fcd330bbf8f7ced7c9b6b76bd09162ac"


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def pinned_file(path: Path, expected: str) -> dict:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise ValueError(f"input must be one-link ordinary file: {path}")
    observed = digest(path)
    after = path.lstat()

    def identity(info):
        return (
            info.st_dev,
            info.st_ino,
            info.st_mode,
            info.st_nlink,
            info.st_uid,
            info.st_gid,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    if (
        identity(before) != identity(after)
        or observed != expected
        or len(expected) != 64
    ):
        raise ValueError(f"input changed or digest differs: {path}")
    return {"path": str(path.resolve()), "sha256": observed, "size": before.st_size}


def main() -> int:
    if sys.flags.optimize:
        raise SystemExit("stock95 proof requires Python optimization disabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--active-bank", type=int, choices=(1, 2), required=True)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--package-sha256", required=True)
    parser.add_argument("--release-key", type=Path, required=True)
    parser.add_argument("--release-key-sha256", required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--kernel-sha256", required=True)
    parser.add_argument("--interpreter", type=Path, required=True)
    parser.add_argument("--donor-archive", type=Path, required=True)
    parser.add_argument("--toolbox-source", type=Path, required=True)
    parser.add_argument("--env-source-sha256", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--trace-ubi-references", action="store_true")
    parser.add_argument("--hold-target-reference", action="store_true")
    args = parser.parse_args()
    if args.hold_target_reference and args.active_bank != 2:
        parser.error("persistent-borrower refusal proof requires active bank 2")
    if not 60 <= args.timeout <= 3600:
        parser.error("timeout must be 60..3600 seconds")
    for config in (
        Path.home() / ".config/virtme-ng/virtme-ng.conf",
        Path.home() / ".virtme-ng.conf",
        Path("/etc/virtme-ng.conf"),
    ):
        if config.exists() or config.is_symlink():
            parser.error(f"offline proof refuses ambient vng configuration: {config}")
    vng = shutil.which("vng")
    if not vng:
        parser.error("virtme-ng vng is required")
    output_parent = args.output_dir.resolve(strict=True)
    if output_parent.is_relative_to("/tmp") or output_parent.is_relative_to("/run"):
        parser.error(
            "evidence directory must survive the guest's private /tmp and /run"
        )
    driver = SCRIPTS / "s9_stock95_capsule_offline_nandsim.py"
    guest_root = SCRIPTS / "lib/offline_nandsim_guest_root.sh"
    try:
        records = {
            "package": pinned_file(args.package, args.package_sha256),
            "release_key": pinned_file(args.release_key, args.release_key_sha256),
            "kernel": pinned_file(args.kernel, args.kernel_sha256),
            "interpreter": pinned_file(args.interpreter, INTERPRETER_SHA256),
            "donor": pinned_file(args.donor_archive, DONOR_SHA256),
            "environment_source": pinned_file(
                args.toolbox_source / "dcent_toolbox/core/uboot_env.py",
                args.env_source_sha256,
            ),
            "launcher": pinned_file(
                Path(__file__).resolve(), digest(Path(__file__).resolve())
            ),
            "driver": pinned_file(driver, digest(driver)),
            "guest_root": pinned_file(guest_root, digest(guest_root)),
            "arm_udev_fixture": pinned_file(
                SCRIPTS / "lib/offline_arm_udev.py",
                digest(SCRIPTS / "lib/offline_arm_udev.py"),
            ),
            "capsule_contract": pinned_file(
                SCRIPTS / "lib/sysupgrade_stock95_capsule.py",
                digest(SCRIPTS / "lib/sysupgrade_stock95_capsule.py"),
            ),
        }
        for name, path in {
            "simulator_driver": SCRIPTS / "s9_stock95_fpga_offline_nandsim.py",
            "simulator_admission": SCRIPTS / "s9_fpga_window_offline_nandsim.py",
            "nand_layout_source": args.toolbox_source
            / "dcent_toolbox/core/nand_layout.py",
            "toolbox_package": args.toolbox_source / "dcent_toolbox/__init__.py",
            "toolbox_core": args.toolbox_source / "dcent_toolbox/core/__init__.py",
            "native_entropy_source": SCRIPTS.parent
            / "br2_external_dcentos/packages/seed-entropy/src/seed-entropy.c",
        }.items():
            records[name] = pinned_file(path, digest(path))
    except (ValueError, OSError) as error:
        parser.error(str(error))
    evidence = Path(
        tempfile.mkdtemp(
            prefix=f"stock95-active{args.active_bank}-"
            + ("borrower-" if args.hold_target_reference else ""),
            dir=output_parent,
        )
    )
    # Keep the exact script closure with each receipt even when later work
    # updates the checkout. Large immutable artifacts remain digest-pinned at
    # caller-selected paths; no private signing key is read or copied.
    preserved = evidence / "input-sources"
    preserved.mkdir(mode=0o700)
    for name, record in records.items():
        path = Path(record["path"])
        if path.suffix not in (".py", ".sh", ".c"):
            continue
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != record["sha256"]:
            raise ValueError(f"input changed before source preservation: {path}")
        target = preserved / (name + path.suffix)
        with target.open("xb") as handle:
            handle.write(data)
        target.chmod(0o600)
        record["preserved_source"] = str(target.relative_to(evidence))
    command_file = evidence / "guest-command.sh"
    command = [
        "python3",
        "-B",
        str(driver),
        "--active-bank",
        str(args.active_bank),
        "--package",
        records["package"]["path"],
        "--package-sha256",
        args.package_sha256,
        "--release-key",
        records["release_key"]["path"],
        "--release-key-sha256",
        args.release_key_sha256,
        "--interpreter",
        records["interpreter"]["path"],
        "--donor-archive",
        records["donor"]["path"],
        "--toolbox-source",
        str(args.toolbox_source.resolve()),
        "--env-source-sha256",
        args.env_source_sha256,
    ]
    if args.trace_ubi_references:
        command.append("--trace-ubi-references")
    if args.hold_target_reference:
        command.append("--hold-target-reference")
    command_file.write_text("set -eu\n" + shlex.join(command) + "\n")
    command_file.chmod(0o600)
    argv = [
        vng,
        "--run",
        records["kernel"]["path"],
        "--user",
        "root",
        "--memory",
        "3072M",
        "--cpus",
        "2",
        "--append",
        f"dcent.offline_nandsim=1 ubi.mtd={args.active_bank + 6}",
        "--no-dhcp",
        "--qemu-opts=-net none -nic none",
        "--exec",
        shlex.join(["bash", str(guest_root), "--command-file", str(command_file)]),
    ]
    report = {
        "schema": "dcentos-stock95-capsule-offline-proof-v1",
        "active_bank": args.active_bank,
        "proof_case": "persistent-borrower-refusal"
        if args.hold_target_reference
        else "signed-write-success",
        "python_optimize": sys.flags.optimize,
        "ubi_reference_trace": args.trace_ubi_references,
        "inputs": records,
        "argv": argv,
        "scope": "virtual-NAND write path; native Python/shell; exact ARM MTD/helper/lock/env and confined eudev daemon/client/rules/libs; native CPU adapter; synthetic miner health/software stop; no physical or boot commit proof",
        "execution_adapters": {
            "native_udev_controller": {"SYSTEMD_IGNORE_CHROOT": "1"},
            "arm_udev_root": "separate signed ARM root chroot; explicit native CPU loader/dependencies only",
        },
    }
    (evidence / "inputs.json").write_text(json.dumps(report, indent=2) + "\n")
    log = evidence / "guest.log"
    print(f"STOCK95_OFFLINE_EVIDENCE={evidence}", flush=True)
    process = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True
    )
    print(f"STOCK95_OFFLINE_LAUNCHER_PID={process.pid}", flush=True)
    deadline = time.monotonic() + args.timeout
    timed_out = False
    try:
        with log.open("wb") as capture, selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                if time.monotonic() > deadline or capture.tell() > 128 * 1024 * 1024:
                    timed_out = True
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                    break
                for key, _ in selector.select(timeout=1):
                    data = os.read(key.fd, 65536)
                    if not data:
                        selector.unregister(key.fd)
                        continue
                    capture.write(data)
                    capture.flush()
                    sys.stdout.buffer.write(data)
                    sys.stdout.buffer.flush()
        rc = process.wait(timeout=10)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
    body = log.read_bytes()
    required = (
        b"OFFLINE_NANDSIM_GUEST_ROOT_OK backing=tmpfs host_transport=read-only network=none",
        b"OFFLINE_STOCK95_INPUTS_AUTHENTICATED ",
        b"OFFLINE_STOCK95_PROC_EXE_ADAPTER_CONTROLS_OK ",
        b"OFFLINE_STOCK95_ACTUAL_UDEV_QUEUE_BOUND ",
        b"OFFLINE_STOCK95_NATIVE_AWK_CONTROL_OK",
        b"OFFLINE_STOCK95_MATCHED_ARM_UDEVD_READY ",
        b"OFFLINE_STOCK95_ARM_UDEV_QUEUE_PROTOCOL_OK ",
        b"OFFLINE_STOCK95_MATCHED_ARM_UDEVD_CLOSED ",
        b"OFFLINE_STOCK95_EXACT_ARM_UDEVADM_VERSION=",
    )
    if args.hold_target_reference:
        required += (
            b"OFFLINE_STOCK95_PERSISTENT_BORROWER_HELD ",
            b"OFFLINE_STOCK95_PERSISTENT_BORROWER_REFUSAL_PROOF_OK ",
        )
    else:
        required += (
            b"OFFLINE_STOCK95_INDEPENDENT_READBACK_OK ",
            f"OFFLINE_STOCK95_CAPSULE_WRITE_PROOF_OK active={args.active_bank}".encode(),
        )
    if args.trace_ubi_references:
        required += (
            b"OFFLINE_STOCK95_UBI_REFERENCE_TRACE_ARMED ",
            b"OFFLINE_STOCK95_UBI_REFERENCE_TRACE_BEGIN",
            b"OFFLINE_STOCK95_UBI_REFERENCE_TRACE_END",
        )
    unchanged = all(
        digest(Path(row["path"])) == row["sha256"] for row in records.values()
    )
    passed = (
        not timed_out
        and rc == 0
        and unchanged
        and all(item in body for item in required)
    )
    report.update(
        passed=passed,
        guest_returncode=rc,
        timed_out=timed_out,
        inputs_unchanged=unchanged,
        log_sha256=digest(log),
    )
    (evidence / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    print(
        json.dumps(
            {"passed": passed, "evidence": str(evidence), "guest_returncode": rc}
        ),
        flush=True,
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
