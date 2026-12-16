#!/usr/bin/env python3
"""Seal the exact source-owned S9 stock95 update runtime and admitted companions.

Builds only two small static ARM helpers; no full firmware rebuild or external
download. The signed outer manifest authenticates the resulting exact archive.
The optional ``--recovery-fit`` argument is strictly a stock95 companion
artifact (excluded from ordinary S9 OTA packages) bound by its fixed SHA-256.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
REPO = SCRIPTS.parents[2]
sys.path.insert(0, str(SCRIPTS / "lib"))
sys.path.insert(0, str(REPO / "projects/dcent-toolbox/src"))
from sysupgrade_stock95_capsule import CAPSULE_MAX, MEMBERS
from sysupgrade_s9_stock95 import FPGA_BYTES, FPGA_SHA256, RECOVERY_BYTES, RECOVERY_SHA256, recovery_descriptor
from sysupgrade_release_render import render_writer
from dcent_toolbox.core.s9_nand_tool import SOURCE as NAND_SOURCE, _arm_static, resolve_tool

FIRMWARE = SCRIPTS.parent
ZY = FIRMWARE / "br2_external_dcentos/board/zynq/rootfs-overlay"
COMMON = FIRMWARE / "br2_external_dcentos/board/common/rootfs-overlay"
LAUNCH = b'''#!/bin/sh
set -eu
root=$(CDPATH='' cd -P -- "${0%/*}" && pwd -P)
export DCENT_STOCK95_CAPSULE_ROOT="$root"
export DCENT_STOCK95_CAPSULE_ARCHIVE="$root/stock95-updater.tar"
exec "$root/sysupgrade" "$@"
'''


def sources() -> dict[str, Path | bytes]:
    result: dict[str, Path | bytes] = {"launch": LAUNCH, "sysupgrade": ZY / "usr/sbin/sysupgrade"}
    for name in MEMBERS:
        if name in result or name.endswith(("/s9-nand-window", "/dcentos-deploy-lock")):
            continue
        leaf = Path(name).name
        if leaf in ("sysupgrade-archive-admission.sh", "sysupgrade-manifest-json.py",
                    "sysupgrade-zynq-geometry.sh", "sysupgrade-s9-stock95.py"):
            result[name] = SCRIPTS / "lib" / leaf.replace("-", "_")
        elif leaf in ("dcentrald-session-latch.sh", "dcentrald-deploy-upgrade-guard.sh"):
            result[name] = COMMON / "usr/libexec/dcentos" / leaf
        else:
            result[name] = ZY / "usr/libexec/dcentos" / leaf
    # Shell canonical source retains underscores; only installed ABI is hyphens.
    result["libexec/dcentos/sysupgrade-archive-admission.sh"] = SCRIPTS / "lib/sysupgrade_archive_admission.sh"
    result["libexec/dcentos/sysupgrade-zynq-geometry.sh"] = SCRIPTS / "lib/sysupgrade_zynq_geometry.sh"
    return result


def assemble(compiler: str) -> tuple[dict[str, bytes], dict]:
    runtime = {name: value if isinstance(value, bytes) else value.read_bytes()
               for name, value in sources().items()}
    runtime["sysupgrade"] = render_writer(runtime["sysupgrade"].decode()).encode()
    resolved_compiler = shutil.which(compiler)
    if not resolved_compiler:
        raise ValueError("source runtime requires an explicit available ARM compiler")
    provenance = {"schema": "dcentos-stock95-runtime-build-v1", "compiler": {
        "requested": compiler, "resolved": str(Path(resolved_compiler).resolve()),
        "sha256": hashlib.sha256(Path(resolved_compiler).resolve().read_bytes()).hexdigest(),
        "version": subprocess.run([resolved_compiler, "--version"], capture_output=True, text=True, check=True).stdout,
        "target": subprocess.run([resolved_compiler, "-dumpmachine"], capture_output=True, text=True, check=True).stdout.strip(),
    }, "link_inputs": []}
    provenance["nand_source_sha256"] = hashlib.sha256(NAND_SOURCE.read_bytes()).hexdigest()
    provenance["s99_source_sha256"] = hashlib.sha256((ZY / "etc/init.d/S99upgrade").read_bytes()).hexdigest()
    for name in ("ld", "cc1"):
        path = subprocess.run([resolved_compiler, "-print-prog-name=" + name], capture_output=True, text=True, check=True).stdout.strip()
        path = Path(shutil.which(path) or path).resolve()
        if not path.is_file():
            raise ValueError("cannot bind compiler/linker input " + name)
        provenance["link_inputs"].append({"input": name, "resolved": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    for name in ("libc.a", "libgcc.a", "libgcc_eh.a", "crt1.o", "crti.o", "crtn.o", "crtbeginT.o", "crtend.o"):
        path = Path(subprocess.run([resolved_compiler, "-print-file-name=" + name], capture_output=True, text=True, check=True).stdout.strip()).resolve()
        if not path.is_file():
            raise ValueError("cannot bind static-link input " + name)
        provenance["link_inputs"].append({"input": name, "resolved": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    # Reuse an app-reviewed retained binary when supplied, otherwise a small
    # controlled source-bound cross compilation. No unreviewed prebuilt pair.
    runtime["libexec/dcentos/s9-nand-window"] = resolve_tool()
    with tempfile.TemporaryDirectory(prefix="stock95-deploy-lock-") as temporary:
        nand = Path(temporary) / "s9-nand-window"
        nand.write_bytes(runtime["libexec/dcentos/s9-nand-window"])
        nand.chmod(0o700)
        emulator = shutil.which("qemu-arm")
        if not emulator:
            raise ValueError("stock95 publisher requires qemu-arm for helper capability qualification")
        capability = subprocess.run([emulator, str(nand), "--capabilities"], capture_output=True, text=True, check=True)
        if capability.stdout != "stock3-check-write-v1\nstock95-read-verify-inactive-install-v1\n" or capability.stderr:
            raise ValueError("source-bound NAND helper lacks exact stock95 capabilities")
        binary = Path(temporary) / "deploy-lock"
        source = FIRMWARE / "br2_external_dcentos/packages/dcentos-deploy-lock/src/dcentos-deploy-lock.c"
        before = hashlib.sha256(source.read_bytes()).hexdigest()
        flags = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-static",
                 "-march=armv7-a", "-mfpu=vfpv3-d16", "-mfloat-abi=hard"]
        provenance["compile_flags"] = flags
        provenance["deploy_lock_source_sha256"] = before
        subprocess.run([resolved_compiler, *flags, str(source), "-o", str(binary)], check=True, capture_output=True)
        if hashlib.sha256(source.read_bytes()).hexdigest() != before:
            raise ValueError("deploy-lock source changed during compilation")
        runtime["libexec/dcentos/dcentos-deploy-lock"] = binary.read_bytes()
    for leaf in ("s9-nand-window", "dcentos-deploy-lock"):
        _arm_static(runtime["libexec/dcentos/" + leaf])
    if set(runtime) != set(MEMBERS):
        raise ValueError("capsule source runtime closure differs")
    provenance["runtime"] = [{"member": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
                              for name, data in sorted(runtime.items())]
    return runtime, provenance


def install_runtime(target: Path, compiler: str) -> dict:
    runtime, provenance = assemble(compiler)
    for name, data in runtime.items():
        if name == "launch":
            continue
        relative = "usr/sbin/sysupgrade" if name == "sysupgrade" else "usr/" + name
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink():
            raise ValueError("target runtime symlink: " + relative)
        path.write_bytes(data)
        path.chmod(0o755)
    s99 = target / "etc/init.d/S99upgrade"
    s99.parent.mkdir(parents=True, exist_ok=True)
    if s99.is_symlink():
        raise ValueError("target S99 is a symlink")
    s99.write_bytes((ZY / "etc/init.d/S99upgrade").read_bytes())
    s99.chmod(0o755)
    receipt = target / "usr/libexec/dcentos/stock95-runtime-build.json"
    receipt.write_text(json.dumps(provenance, sort_keys=True, indent=2) + "\n")
    receipt.chmod(0o644)
    return provenance


def build(output: Path, fpga: Path, compiler: str, epoch: int, receipt: Path | None = None,
          recovery_fit: Path | None = None) -> dict:
    fabric = fpga.read_bytes()
    if len(fabric) != FPGA_BYTES or hashlib.sha256(fabric).hexdigest() != FPGA_SHA256:
        raise ValueError("FPGA gzip is not the exact admitted BOSP extent/digest")
    recovery = recovery_fit.read_bytes() if recovery_fit is not None else None
    if recovery is not None and (len(recovery) != RECOVERY_BYTES
                                or hashlib.sha256(recovery).hexdigest() != RECOVERY_SHA256):
        raise ValueError("Recovery FIT is not the exact admitted BOSP extent/digest")
    if recovery is not None and (output.with_name("recovery.itb").exists()
                                 or output.with_name("recovery.itb").is_symlink()):
        raise ValueError("Recovery FIT artifact output already exists")
    runtime, provenance = assemble(compiler)
    temporary = output.with_name(output.name + ".new")
    if temporary.exists() or temporary.is_symlink() or output.exists() or output.is_symlink():
        raise ValueError("capsule output already exists")
    try:
        with tarfile.open(temporary, "w:", format=tarfile.USTAR_FORMAT) as archive:
            for name, data in sorted(runtime.items()):
                entry = tarfile.TarInfo(name)
                entry.size, entry.mode, entry.uid, entry.gid, entry.mtime = len(data), 0o700, 0, 0, epoch
                archive.addfile(entry, io.BytesIO(data))
        blob = temporary.read_bytes()
        if len(blob) > CAPSULE_MAX:
            raise ValueError("updater capsule exceeds resource ceiling")
        os.rename(temporary, output)
    finally:
        if temporary.exists():
            temporary.unlink()
    destination = output.with_name("system.bit.gz")
    if destination.exists() or destination.is_symlink():
        raise ValueError("FPGA artifact output already exists")
    with destination.open("xb") as handle:
        handle.write(fabric)
    if receipt is not None:
        with receipt.open("x") as handle:
            handle.write(json.dumps(provenance, sort_keys=True, indent=2) + "\n")
    artifacts = {"updater": {"file": output.name, "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest()},
                 "fpga": {"file": "system.bit.gz", "size": FPGA_BYTES, "sha256": FPGA_SHA256}}
    if recovery is not None:
        with output.with_name("recovery.itb").open("xb") as handle:
            handle.write(recovery)
        artifacts["recovery"] = recovery_descriptor()
    return artifacts


def main() -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--install-runtime", type=Path)
    parser.add_argument("--fpga", type=Path)
    parser.add_argument("--recovery-fit", type=Path,
                        help="Exact admitted recovery FIT; repairs a lost legacy rescue before OTA")
    parser.add_argument("--build-receipt", type=Path)
    parser.add_argument("--compiler", default="arm-linux-gnueabihf-gcc")
    parser.add_argument("--epoch", type=int)
    args = parser.parse_args()
    try:
        if args.install_runtime:
            print(json.dumps(install_runtime(args.install_runtime, args.compiler), sort_keys=True, indent=2))
        else:
            if args.fpga is None:
                raise ValueError("capsule sealing requires --fpga")
            if args.epoch is None:
                raise ValueError("capsule sealing requires an explicit --epoch; no implicit 0")
            print(json.dumps(build(args.output, args.fpga, args.compiler, args.epoch, args.build_receipt,
                                   args.recovery_fit), sort_keys=True, indent=2))
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"stock95 capsule: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
