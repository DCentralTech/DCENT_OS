#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build an exact U3S21EXPH idle-management SD and signed FIT for Zynq QEMU."""
from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import struct
import subprocess
import tempfile
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

import build_s23e_u2h_idle_runtime as runtime
import build_s23e_u2h_qemu_sd as model
import export_u3s21exph_stock_boot as stock
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key

ordinary = model.ordinary
need = runtime.need
SCHEMA = "dcentos.u3s21exph-zynq-qemu-signed-idle-sd/v1"
DAEMON = {"bytes": 19010516, "sha256": "e377ededd0fca8be8ddb90c499a3b11ccdf189ff0e69d6dff3c5a87706557527"}
PID1 = {"bytes": 464048, "sha256": "c670ea9ccedfa06fe2f1d9febceaf118e3dc0c8699b6c5cdd6caf254953809bb"}
BOOTARGS = runtime.BOOTARGS + " dcent.model=u3s21exph-idle-v1\n"
MARKER = b"am2-u3s21exph signed idle management model SD\n"
ROOT_UUID = "83210600-2026-5000-8000-000000000001"
DATA_UUID = "83210600-2026-5000-8000-000000000002"
DATA_KIB = 8192
FIT_KEY = "u3s21exph-qemu-only"
FIT_CONFIGURATION = "u3-model"
ITS = (model.ITS.replace("S23e U2H", "U3S21EXPH").replace("FR-1.8", "FR-1.76")
       .replace("thermal model", "idle management model")
       .replace(model.FIT_KEY, FIT_KEY).replace(model.FIT_CONFIGURATION, FIT_CONFIGURATION))
TEXT = {**runtime.TEXT_FILES, "etc/dcentos/board_target": stock.TARGET.encode() + b"\n",
        "etc/dcentrald-model.toml": runtime.CONFIG.replace(b"s23e-u2h-model", b"u3s21exph-idle-model")}


@dataclass(frozen=True)
class IdleModelProfile:
    target: str
    label: str
    schema: str
    state: str
    pid1: dict
    bootargs: str
    marker: bytes
    root_uuid: str
    data_uuid: str
    fit_key: str
    fit_configuration: str
    its: str
    text: dict
    controller_input_target: str | None = None
    model_reference: dict | None = None
    runtime_pin: dict | None = None


U3 = IdleModelProfile(
    target=stock.TARGET,
    label="U3S21EXPH",
    schema=SCHEMA,
    state="signed_u3s21exph_qemu_idle_media_prepared",
    pid1=PID1,
    bootargs=BOOTARGS,
    marker=MARKER,
    root_uuid=ROOT_UUID,
    data_uuid=DATA_UUID,
    fit_key=FIT_KEY,
    fit_configuration=FIT_CONFIGURATION,
    its=ITS,
    text=TEXT,
)


def _format_ext2(work, contents, filesystem, size, uuid):
    for item in (contents, *contents.rglob("*")):
        os.utime(item, (runtime.EPOCH, runtime.EPOCH))
    runtime.run(["mke2fs", "-q", "-t", "ext2", "-b", "1024", "-m", "0", "-F", "-U", uuid,
                 "-E", f"root_owner=0:0,hash_seed={uuid},lazy_itable_init=0",
                 "-d", contents, filesystem, str(size)], work)
    # Host uid/gid from mke2fs -d must not leak into root or model DATA.
    paths = ["/", *(f"/{item.relative_to(contents).as_posix()}" for item in sorted(contents.rglob("*")))]
    commands = work / "ownership.txt"
    commands.write_text("".join(f"set_inode_field {name} uid 0\nset_inode_field {name} gid 0\n" for name in paths))
    runtime.run(["debugfs", "-w", "-f", commands, filesystem], work)
    runtime.run(["e2fsck", "-fn", filesystem], work)


def _root(work, profile=U3):
    tree = work / "root"
    tree.mkdir()
    for name in runtime.DIRECTORIES:
        (tree / name).mkdir(exist_ok=True)
        (tree / name).chmod(0o755)
    copies = {"bin/management-init": work / "management-init", "usr/bin/dcentrald": work / "dcentrald"}
    for name, path in copies.items():
        shutil.copyfile(path, tree / name)
        (tree / name).chmod(0o755)
    for name, text in profile.text.items():
        (tree / name).write_bytes(text)
        (tree / name).chmod(0o644)
    image = work / "first-party.ext2"
    _format_ext2(work, tree, image, runtime.ROOT_BYTES // 1024, profile.root_uuid)
    expected = {**profile.text, **{name: model._digest_file(path) for name, path in copies.items()}}
    report = runtime.inventory(image, work, expected)
    with (work / "runtime.ext2.gz").open("xb") as raw, gzip.GzipFile(fileobj=raw, filename="", mode="wb", mtime=0) as output:
        with image.open("rb") as source:
            shutil.copyfileobj(source, output)
    (work / "BOOTARGS.txt").write_text(profile.bootargs)
    return report


def _fixture(work, profile=U3):
    contents = work / "fixture"
    contents.mkdir()
    (contents / "keys").mkdir(mode=0o700)
    (contents / "dcent").mkdir(mode=0o700)
    (contents / "model-tag").write_bytes(profile.marker)
    data = work / "model-data.ext2"
    _format_ext2(work, contents, data, DATA_KIB, profile.data_uuid)
    need(model._run(work, "debugfs", "-R", "cat /model-tag", data) == profile.marker,
         f"{profile.label} model DATA marker readback differs")
    layout = bytearray(model.SECTOR_BYTES)
    layout[510:] = b"\x55\xaa"
    layout[450], layout[466] = 0x0c, 0x83
    struct.pack_into("<II", layout, 454, model.BOOT_START, model.DATA_START - model.BOOT_START)
    struct.pack_into("<II", layout, 470, model.DATA_START, DATA_KIB * 2)
    with (work / "fixture.raw").open("xb") as card, data.open("rb") as original:
        card.truncate(model.CARD_BYTES)
        card.write(layout)
        card.seek(model.DATA_OFFSET)
        model._copy_extent(original, card, DATA_KIB * 1024)


def _verify_fit(work, checker, expected_members, profile=U3):
    run = model._run
    control = work / model.CONTROL_NAME
    configuration = profile.fit_configuration.encode()
    need(run(work, "fdtget", "-ts", model.FIT_NAME, "/configurations", "default").strip() == configuration
         and run(work, "fdtget", "-l", model.FIT_NAME, "/configurations").split() == [configuration],
         f"Exact single {profile.label} FIT configuration required")
    key_name = "key-" + profile.fit_key
    node = "/signature/" + key_name
    need(run(work, "fdtget", "-l", control, "/signature").split() == [key_name.encode()]
         and run(work, "fdtget", "-ts", control, node, "required").strip() == b"conf",
         f"The sole {profile.label} model key must be required for the FIT configuration")
    key = load_pem_public_key((work / model.PUBLIC_KEY_NAME).read_bytes())
    need(isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048, "RSA-2048 development public key required")
    numbers = key.public_numbers()
    for name, expected in (("modulus", numbers.n), ("exponent", numbers.e)):
        words = run(work, "fdtget", "-tx", control, node, f"rsa,{name}").split()
        readback = int.from_bytes(b"".join(int(word, 16).to_bytes(4, "big") for word in words), "big")
        need(readback == expected, "Required model key differs from exported public key")
    run(work, checker, "-f", model.FIT_NAME, "-k", control)
    members = {}
    for index, name in enumerate(model.RUNTIME_FILES[:3]):
        actual = work / ("verified-" + name)
        run(work, "dumpimage", "-T", "flat_dt", "-p", str(index), "-o", actual, model.FIT_NAME)
        members[name] = model._digest_file(actual)
        need(members[name] == expected_members[name], f"Signed FIT member differs for {name}")
    return members


def _fit(work, key_parent, profile=U3):
    run = model._run
    control = work / model.CONTROL_NAME
    uart1 = run(work, "fdtget", "-ts", control, "/aliases", "serial0").decode().strip()
    uart0 = uart1.replace("e0001000", "e0000000")
    need(uart0 != uart1, "Expected model UART1 alias")
    run(work, "fdtput", "-ts", control, uart0, "status", "okay")
    run(work, "fdtput", "-ts", control, "/aliases", "serial0", uart0)
    run(work, "fdtput", "-tx", control, "/memory@0", "reg", "0", "10000000")
    (work / "model.its").write_text(profile.its)
    key_parent.check()
    with tempfile.TemporaryDirectory(prefix=".zynq-model-test-key-", dir=key_parent.path) as folder:
        keys = Path(folder)
        secret = keys / (profile.fit_key + ".key")
        run(work, "openssl", "genpkey", "-algorithm", "RSA", "-out", secret, "-pkeyopt", "rsa_keygen_bits:2048")
        secret.chmod(0o600)
        common_name = profile.label.translate(str.maketrans({"\\": "\\\\", "/": "\\/", "+": "\\+"}))
        run(work, "openssl", "req", "-batch", "-new", "-x509", "-key", secret,
            "-subj", f"/CN={common_name} QEMU Model Only/", "-out", keys / (profile.fit_key + ".crt"))
        (work / model.PUBLIC_KEY_NAME).write_bytes(run(work, "openssl", "pkey", "-in", secret, "-pubout"))
        run(work, "mkimage", "-f", "model.its", "-K", control, "-k", keys, "-r", model.FIT_NAME)
    key_parent.check()
    checker = work / "fit_check_sign"
    checker.chmod(0o700)
    expected = {name: model._digest_file(work / name) for name in model.RUNTIME_FILES[:3]}
    members = _verify_fit(work, checker, expected, profile)
    with (work / model.LOADER_NAME).open("xb") as loader, (work / "u-boot-nodtb.bin").open("rb") as plain:
        shutil.copyfileobj(plain, loader)
        loader.write(control.read_bytes())
    return members


def build(**inputs):
    return _build(U3, stock.produce, **inputs)


def _build(profile, verify_stock, *, stock_bmu, stock_inputs, daemon, pid1, model_loader, model_control,
           model_fit_checker, test_key_work_dir, output, profile_for_stock=None, daemon_pin=DAEMON,
           stock_receipt_fields=()):
    ordinary._require_backend()
    output = ordinary._canonical(output)
    need(not output.exists(), f"Select a new ordinary {profile.label} model output directory")
    verified = verify_stock(stock_bmu, stock_inputs, "verify")["receipt"]
    need(verified["board_target"] == (profile.controller_input_target or profile.target),
         "Authenticated boot inputs differ from the selected model profile")
    if profile_for_stock is not None:
        profile = profile_for_stock(profile, verified)
    with ExitStack() as resources:
        parent = ordinary._Directory(output.parent)
        resources.callback(parent.close)
        model._owned(parent)
        keys = ordinary._Directory(test_key_work_dir)
        resources.callback(keys.close)
        model._owned(keys)
        work = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix=".zynq-qemu-", dir=parent.path)))
        pins = [("dcentrald", daemon, daemon_pin), ("management-init", pid1, profile.pid1)]
        for name in model.RUNTIME_FILES[:2]:
            pins.append((name, stock_inputs / name, verified["files"][name]))
        for role, filename, origin in (("model_loader", "u-boot-nodtb.bin", model_loader),
                                       ("model_control", model.CONTROL_NAME, model_control),
                                       ("model_fit_checker", "fit_check_sign", model_fit_checker)):
            size, sha = model.MODEL_PINS[role]
            pins.append((filename, origin, {"bytes": size, "sha256": sha}))
        retained = [model._capture(origin, pin, work / name, resources) for name, origin, pin in pins]
        for name in ("dcentrald", "management-init"):
            runtime.static_arm_elf((work / name).read_bytes())
        inventory = _root(work, profile)
        if profile.runtime_pin is not None:
            need(model._digest_file(work / "runtime.ext2.gz") == profile.runtime_pin,
                 "The built runtime differs from the qualified per-hashboard image")
        _fixture(work, profile)
        members = _fit(work, keys, profile)
        model._media(work)
        for source in retained:
            source.check()
        files = {name: model._digest_file(work / name) for name in model.OUTPUT_FILES}
        report = {
            "schema": profile.schema, "state": profile.state, "board_target": profile.target,
            "source_bmu": verified["source_bmu"], "stock_bundled_root": verified["bundled_root"],
            "files": files, "fit": model._digest_file(work / model.FIT_NAME), "fit_members": members,
            "fit_required_key_verified": True, "required_model_configuration": profile.fit_configuration,
            "model_loader_entry": "0x04000000", "model_fit_staging": "0x09000000",
            "model_initrd_and_fdt_high": "0x0e800000", "root": inventory, "model_only": True,
            "boot_mode": "explicit QEMU upstream loader and signed idle root", "daemon_hardware_authority": "none",
            "permits_hardware_publication": False, "resident_loader_admission_verified": False,
            "device_contact": "none", "network_contact": "none",
        }
        report.update({field: verified[field] for field in stock_receipt_fields})
        if profile.model_reference is not None:
            report["model_reference"] = profile.model_reference
        model._publish(parent, output, work, files, report, resources)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("stock-bmu", "stock-inputs", "daemon", "pid1", "model-loader", "model-control",
                   "model-fit-checker", "test-key-work-dir", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = build(**vars(args))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(json.dumps({"state": "u3s21exph_qemu_model_preparation_failed", "error": str(error),
                          "model_only": True, "device_contact": "none", "permits_hardware_publication": False}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
