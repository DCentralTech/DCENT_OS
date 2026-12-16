#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build ordinary S23e U2H Zynq QEMU media using a disposable model FIT key."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

import build_s23e_u2h_idle_runtime as runtime
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.s23e_model_layout import (
    BOOT_OFFSET as BOOT_OFFSET,
    BOOT_START as BOOT_START,
    CARD_BYTES as CARD_BYTES,
    CONTROL_NAME as CONTROL_NAME,
    DATA_OFFSET as DATA_OFFSET,
    DATA_START as DATA_START,
    FIT_CONFIGURATION as FIT_CONFIGURATION,
    FIT_KEY as FIT_KEY,
    FIT_NAME as FIT_NAME,
    IMAGE_NAME as IMAGE_NAME,
    LOADER_NAME as LOADER_NAME,
    MODEL_PINS as MODEL_PINS,
    OUTPUT_FILES as OUTPUT_FILES,
    PUBLIC_KEY_NAME as PUBLIC_KEY_NAME,
    RECEIPT_NAME as RECEIPT_NAME,
    RUNTIME_FILES as RUNTIME_FILES,
    SCHEMA as SCHEMA,
    SECTOR_BYTES as SECTOR_BYTES,
    _capture as _capture,
    _copy_extent as _copy_extent,
    _digest_file as _digest_file,
    _owned as _owned,
    _publish as _publish,
    _run as _run,
    _verify_fit_key as _verify_fit_key,
)

# The compressed EXT2 ramdisk is opaque to U-Boot. Linux decompresses it.
ITS = """\
/dts-v1/;
/ {
    description = "DCENT_OS S23e U2H Zynq QEMU-only signed development FIT";
    #address-cells = <1>;
    images {
        linux {
            description = "Authenticated FR-1.8 ARM zImage";
            data = /incbin/("stock-kernel.zImage");
            type = "kernel"; arch = "arm"; os = "linux"; compression = "none";
            load = <0x02000000>; entry = <0x02000000>;
            hash-1 { algo = "sha256"; };
        };
        board {
            description = "Authenticated FR-1.8 DTB";
            data = /incbin/("devicetree.dtb");
            type = "flat_dt"; arch = "arm"; compression = "none";
            hash-1 { algo = "sha256"; };
        };
        root {
            description = "Signed DCENT_OS thermal model root";
            data = /incbin/("runtime.ext2.gz");
            type = "ramdisk"; arch = "arm"; os = "linux"; compression = "none";
            hash-1 { algo = "sha256"; };
        };
    };
    configurations {
        default = "qemu-model";
        qemu-model {
            description = "Zynq thermal model only";
            kernel = "linux"; fdt = "board"; ramdisk = "root";
            signature-1 {
                algo = "sha256,rsa2048";
                key-name-hint = "s23e-qemu-only";
                sign-images = "kernel", "fdt", "ramdisk";
            };
        };
    };
};
"""


def _fit(work, key_parent):
    control = work / CONTROL_NAME
    original_serial = _run(work, "fdtget", "-ts", control, "/aliases", "serial0").decode().strip()
    model_serial = original_serial.replace("e0001000", "e0000000")
    runtime.need(original_serial != model_serial, "Expected qualified upstream UART1 alias")
    _run(work, "fdtput", "-ts", control, model_serial, "status", "okay")
    _run(work, "fdtput", "-ts", control, "/aliases", "serial0", model_serial)
    _run(work, "fdtput", "-tx", control, "/memory@0", "reg", "0", "10000000")
    (work / "model.its").write_text(ITS)
    key_parent.check()
    with tempfile.TemporaryDirectory(prefix=".s23e-qemu-test-key-", dir=key_parent.path) as temporary:
        keys = Path(temporary)
        key = keys / f"{FIT_KEY}.key"
        cert = keys / f"{FIT_KEY}.crt"
        _run(work, "openssl", "genpkey", "-algorithm", "RSA", "-out", key, "-pkeyopt", "rsa_keygen_bits:2048")
        key.chmod(0o600)
        _run(work, "openssl", "req", "-batch", "-new", "-x509", "-key", key,
             "-subj", "/CN=S23e QEMU Model Only/", "-out", cert)
        (work / PUBLIC_KEY_NAME).write_bytes(_run(work, "openssl", "pkey", "-in", key, "-pubout"))
        _run(work, "mkimage", "-f", "model.its", "-K", control, "-k", keys, "-r", FIT_NAME)
    key_parent.check()
    _verify_fit_key(work)
    checker = work / "fit_check_sign"
    checker.chmod(0o700)
    _run(work, checker, "-f", FIT_NAME, "-k", CONTROL_NAME)
    members = {}
    for index, name in enumerate(RUNTIME_FILES[:3]):
        recovered = work / "fit-member"
        _run(work, "dumpimage", "-T", "flat_dt", "-p", str(index), "-o", recovered, FIT_NAME)
        members[name] = _digest_file(recovered)
        runtime.need(members[name] == _digest_file(work / name), f"FIT readback differs for {name}")
        recovered.unlink()
    with (work / LOADER_NAME).open("xb") as merged, (work / "u-boot-nodtb.bin").open("rb") as loader:
        shutil.copyfileobj(loader, merged)
        merged.write(control.read_bytes())
    return members


def _media(work):
    base = work / "fixture.raw"
    filesystem = work / "boot.vfat"
    image = work / IMAGE_NAME
    with filesystem.open("xb") as fat:
        fat.truncate(DATA_OFFSET - BOOT_OFFSET)
    _run(work, "mkfs.vfat", "-F", "32", "-h", str(BOOT_START), "-i", "5a230e01", "-n", "DCENTMOD", filesystem)
    _run(work, "mcopy", "-i", filesystem, FIT_NAME, f"::/{FIT_NAME}")
    with base.open("rb") as fixture, filesystem.open("rb") as fat, image.open("xb") as output:
        mbr = fixture.read(SECTOR_BYTES)
        runtime.need(mbr[510:] == b"\x55\xaa" and mbr[450] == 0x0c and mbr[466] == 0x83
                     and struct.unpack_from("<II", mbr, 454) == (BOOT_START, DATA_START - BOOT_START)
                     and struct.unpack_from("<II", mbr, 470) == (DATA_START, 16384),
                     "Qualified DOS boot and DATA geometry required")
        fixture.seek(0)
        _copy_extent(fixture, output, BOOT_OFFSET)
        _copy_extent(fat, output, DATA_OFFSET - BOOT_OFFSET)
        fixture.seek(DATA_OFFSET)
        _copy_extent(fixture, output, CARD_BYTES - DATA_OFFSET)
    _run(work, "mcopy", "-i", f"{image}@@{BOOT_OFFSET}", f"::/{FIT_NAME}", "card-fit-readback.itb")
    runtime.need(_digest_file(work / "card-fit-readback.itb") == _digest_file(work / FIT_NAME), "Final FAT FIT readback differs")
    with base.open("rb") as fixture, image.open("rb") as output:
        runtime.need(fixture.read(BOOT_OFFSET) == output.read(BOOT_OFFSET), "Final MBR or pre-BOOT extent differs")
        fixture.seek(DATA_OFFSET)
        output.seek(DATA_OFFSET)
        runtime.need(fixture.read() == output.read() and image.stat().st_size == CARD_BYTES,
                     "Final card changed the qualified DATA partition")


def build_qemu_sd(*, stock_bmu, stock_inputs, runtime_bundle, development_signature,
                  trusted_development_key, model_loader, model_control, model_fit_checker,
                  model_data_fixture, test_key_work_dir, output):
    """Authenticate and prepare signed model inputs without accessing SD devices."""
    ordinary._require_backend()
    output = ordinary._canonical(output)
    runtime.need(not output.exists(), "Select a new ordinary QEMU model output directory")
    sources = {
        "model_loader": (model_loader, "u-boot-nodtb.bin"),
        "model_control": (model_control, CONTROL_NAME),
        "model_fit_checker": (model_fit_checker, "fit_check_sign"),
        "model_data_fixture": (model_data_fixture, "fixture.raw"),
    }
    stock = runtime._authenticated_stock_inputs(stock_bmu, stock_inputs)
    verified = runtime.inspect_bundle(runtime_bundle, development_signature=development_signature,
                                      trusted_development_key=trusted_development_key)
    runtime.need(verified.get("daemon_cohort") == runtime.THERMAL_DAEMON_COHORT
                 and verified.get("runtime_development_signature_verified") is True,
                 "An independently signed S23e thermal model runtime is required")
    for name in RUNTIME_FILES[:2]:
        runtime.need(stock["files"][name] == verified["files"][name],
                     f"Authenticated stock and runtime disagree for {name}")
    with ExitStack() as resources:
        parent = ordinary._Directory(output.parent)
        resources.callback(parent.close)
        _owned(parent)
        keys = ordinary._Directory(test_key_work_dir)
        resources.callback(keys.close)
        _owned(keys)
        work = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix=".s23e-qemu-", dir=parent.path)))
        held = []
        for role, (source, filename) in sources.items():
            size, sha256 = MODEL_PINS[role]
            held.append(_capture(source, {"bytes": size, "sha256": sha256}, work / filename, resources))
        for name in RUNTIME_FILES:
            held.append(_capture(Path(runtime_bundle) / name, verified["files"][name], work / name, resources))
        members = _fit(work, keys)
        _media(work)
        for item in held:
            item.check()
        files = {name: _digest_file(work / name) for name in OUTPUT_FILES}
        report = {
            "schema": SCHEMA, "board_target": "am2-s23e-u2h", "model_only": True,
            "state": "signed_qemu_model_media_prepared", "files": files, "fit": _digest_file(work / FIT_NAME),
            "fit_members": members, "required_model_configuration": FIT_CONFIGURATION,
            "model_loader_entry": "0x04000000", "model_fit_staging": "0x09000000",
            "model_initrd_and_fdt_high": "0x0e800000",
            "stock_bmu": stock["source_bmu"], "stock_authentication": stock["authentication"],
            "runtime_manifest_sha256": verified["manifest_sha256"],
            "runtime_development_public_key_sha256": verified["trusted_development_key_sha256"],
            "fit_key_scope": "fresh_qemu_only_disposable_rsa2048", "fit_required_key_verified": True,
            "first_party_runtime_namespace_verified": True,
            "preserved_fixture_data": True, "mbr_and_final_fat_readback_verified": True,
            "stock_loader_admission_verified": False, "physical_boot_verified": False,
            "permits_hardware_publication": False, "device_contact": "none", "network_contact": "none",
        }
        _publish(parent, output, work, files, report, resources)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("stock-bmu", "stock-inputs", "runtime-bundle", "development-signature",
                   "trusted-development-key", "model-loader", "model-control", "model-fit-checker",
                   "model-data-fixture", "test-key-work-dir", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = build_qemu_sd(**vars(args))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(json.dumps({"state": "qemu_model_preparation_failed", "error": str(error),
                          "model_only": True, "device_contact": "none", "permits_hardware_publication": False}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
