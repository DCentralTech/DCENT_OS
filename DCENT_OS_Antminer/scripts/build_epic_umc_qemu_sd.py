#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare signed Cortex-A7 SD media for the ePIC UMC QEMU model."""

from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

import build_s23e_u2h_qemu_sd as model
import compose_cv1835_sdboot_media as fat

SCHEMA = "dcentos.epic-umc-signed-sd-qemu/v1"
WITNESS_SCHEMA = "dcentos.epic-umc-cortex-a7-model/v1"
FIT_KEY = "epic-umc-qemu-only"
CONFIGURATION = "epic-umc-qemu"
IMAGE_NAME = "epic-umc-qemu-sd.img"
FIT_ALIGNMENT = 4096
BOOTARGS = "rdinit=/init panic=2 dcent.model=epic-umc-stm32mp153-v1284"
BOOT_COMMANDS = (
    "virtio scan", "part list virtio 0", "fatload virtio 0:1 46000000 sdboot.itb",
    f"bootm 46000000#{CONFIGURATION}",
)
OUTPUT_FILES = (IMAGE_NAME, model.LOADER_NAME, model.CONTROL_NAME, model.PUBLIC_KEY_NAME)

KERNELS = {
    "antminer": ("standard", 7142568, "e69f8ee1311cc7f539a798c8dbed3d344d2f48d37402b193a489c0f5a6358ddd"),
    "legacy-s19": ("legacy-s19", 7142576, "2381457ec3b323a84202d3b42784d8edb73fc4593c7f62d305b51a413b90e978"),
    "dual-antminer": ("dual-antminer", 7142576, "b24d3bfc898b271a2e2eb181a1fd28e639e184cd1ab89cbb29a625f3c74b5962"),
}
INITRD = (10848722, "c98b2dab9d49e3b6f271f309dd90903b7515302db0432ce0470ebc4ebe851a6f")
MANIFEST = (8990, "2d29064eafffcdcb5cdb3abc6bbb8a850b9d7fde9d423e4464f0463efdb87a03")
MANIFEST_SIGNATURE = (64, "253bdb2c4d721b5252954e9390a156efe01202f1785d24165bfa1f4141241b46")
WITNESS_KEY = (113, "475d3165078e193ed42949d7c618866b20723f70e7c22cc393a7956745de30d6")
LOADER = (1294880, "298ed87ae48c5b19e634c65c62fcd22355071ecf916524d68fc660ad5df1045f")
TREE = (1048576, "6d258474c35f8e11ae5f3f94e4ae1f0f27e2e194e4dcb71fdd5d595c1920bd76")
CHECKER = model.MODEL_PINS["model_fit_checker"]

ITS = """\
/dts-v1/;
/ {
    description = "DCENT_OS ePIC UMC QEMU-only signed development FIT";
    #address-cells = <1>;
    images {
        linux {
            description = "Exact ePIC GPL ARM zImage";
            data = /incbin/("zImage");
            type = "kernel"; arch = "arm"; os = "linux"; compression = "none";
            load = <0x42000000>; entry = <0x42000000>;
            hash-1 { algo = "sha256"; };
        };
        root {
            description = "First-party DCENT_OS management initramfs";
            data = /incbin/("initrd.cpio.gz");
            type = "ramdisk"; arch = "arm"; os = "linux"; compression = "none";
            hash-1 { algo = "sha256"; };
        };
        board {
            description = "Cortex-A7 QEMU virt device tree";
            data = /incbin/("model.dtb");
            type = "flat_dt"; arch = "arm"; compression = "none";
            hash-1 { algo = "sha256"; };
        };
    };
    configurations {
        default = "epic-umc-qemu";
        epic-umc-qemu {
            description = "First-party ePIC UMC CPU model";
            kernel = "linux"; ramdisk = "root"; fdt = "board";
            signature-1 {
                algo = "sha256,rsa2048";
                key-name-hint = "epic-umc-qemu-only";
                sign-images = "kernel", "ramdisk", "fdt";
            };
        };
    };
};
"""


def _pin(size, sha256):
    return {"bytes": size, "sha256": sha256}


def _sign_fit(work):
    tree = work / "model.dtb"
    model._run(work, "fdtput", "-ts", tree, "/chosen", "bootargs", BOOTARGS)
    (work / "model.its").write_text(ITS, encoding="ascii")
    with tempfile.TemporaryDirectory(prefix=".fit-key-", dir=work) as temporary:
        keys = Path(temporary)
        key = keys / f"{FIT_KEY}.key"
        cert = keys / f"{FIT_KEY}.crt"
        model._run(work, "openssl", "req", "-batch", "-new", "-newkey", "rsa:2048", "-nodes", "-x509",
                   "-subj", "/CN=DCENT_OS ePIC UMC QEMU Model Only/", "-keyout", key, "-out", cert)
        (work / model.PUBLIC_KEY_NAME).write_bytes(model._run(work, "openssl", "pkey", "-in", key, "-pubout"))
        # ARM Linux reserves the DTB and rounds the initrd region to pages.
        # Give the two in-place payloads separate pages in the loaded FIT.
        model._run(work, "mkimage", "-E", "-B", f"{FIT_ALIGNMENT:x}", "-f", "model.its", "-K",
                   model.CONTROL_NAME, "-k", keys, "-r", fat.FIT_NAME)
    model._verify_fit_key(work, FIT_KEY)
    checker = work / "fit_check_sign"
    checker.chmod(0o700)
    model._run(work, checker, "-f", fat.FIT_NAME, "-k", model.CONTROL_NAME)


def _fit_members(fit, work):
    inventory = fat.inspect_fit(fit)
    configurations = inventory["configurations"]
    roles = {"kernel": ["linux"], "ramdisk": ["root"], "fdt": ["board"]}
    model.runtime.need(len(configurations) == 1 and configurations[0]["name"] == CONFIGURATION
                       and configurations[0]["references"] == roles,
                       "Incorrect ePIC UMC QEMU FIT configuration")
    sources = {"linux": "zImage", "root": "initrd.cpio.gz", "board": "model.dtb"}
    model.runtime.need({entry["name"] for entry in inventory["images"]} == sources.keys(),
                       "Incorrect ePIC UMC QEMU FIT members")
    members = {}
    for entry in inventory["images"]:
        name = sources[entry["name"]]
        members[name] = _pin(entry["bytes"], entry["sha256"])
        model.runtime.need(entry["file_offset"] % FIT_ALIGNMENT == 0 and entry["integrity_verified"]
                           and members[name] == model._digest_file(work / name),
                           f"FIT payload alignment or readback differs for {name}")
    return members


def _media(work, fit, receipt):
    size = fat._fs_bytes_for(len(fit))
    filesystem = fat._build_filesystem(fit, receipt, epoch=fat.FIXED_EPOCH, workdir=work, fs_bytes=size)
    image = work / fat.IMAGE_NAME
    fat._assemble_image(filesystem, epoch=fat.FIXED_EPOCH, destination=image)
    fat._verify_partition(image, size)
    recovered = fat._readback(image, (fat.FIT_NAME, fat.MANIFEST_NAME), partition_one=True, workdir=work)
    model.runtime.need(recovered == {fat.FIT_NAME: fit, fat.MANIFEST_NAME: receipt}, "Final FAT readback differs")
    image.rename(work / IMAGE_NAME)


def build_qemu_sd(*, rail, witness_directory, witness_public_key, model_loader, model_tree,
                  model_fit_checker, output):
    model.ordinary._require_backend()
    output = model.ordinary._canonical(output)
    model.runtime.need(not output.exists(), "Select a new ordinary QEMU model output directory")
    model.runtime.need(rail in KERNELS, "Select a qualified ePIC UMC rail")
    kernel_rail, size, sha256 = KERNELS[rail]
    kernel = f"rails/{kernel_rail}/zImage"
    initrd = "deterministic-model/initrd.cpio.gz"
    witness = Path(witness_directory)
    with ExitStack() as resources:
        parent = model.ordinary._Directory(output.parent)
        resources.callback(parent.close)
        model._owned(parent)
        work = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix=".epic-umc-qemu-", dir=parent.path)))
        held = []
        inputs = (
            (witness / "sealed/MANIFEST.json", "witness.json", MANIFEST),
            (witness / "sealed/MANIFEST.sig", "witness.sig", MANIFEST_SIGNATURE),
            (witness_public_key, "witness.pub", WITNESS_KEY),
            (witness / kernel, "zImage", (size, sha256)),
            (witness / initrd, "initrd.cpio.gz", INITRD),
            (model_loader, model.LOADER_NAME, LOADER),
            (model_tree, model.CONTROL_NAME, TREE),
            (model_tree, "model.dtb", TREE),
            (model_fit_checker, "fit_check_sign", CHECKER),
        )
        for source, name, pin in inputs:
            held.append(model._capture(source, _pin(*pin), work / name, resources))
        model._run(work, "openssl", "pkeyutl", "-verify", "-pubin", "-inkey", "witness.pub", "-rawin",
                   "-in", "witness.json", "-sigfile", "witness.sig")
        manifest = json.loads((work / "witness.json").read_bytes())
        model.runtime.need(manifest["schema"] == WITNESS_SCHEMA, "Unexpected ePIC UMC witness schema")
        for path, pin in ((kernel, (size, sha256)), (initrd, INITRD)):
            model.runtime.need(manifest["files"][path] == {"size": pin[0], "sha256": pin[1]},
                               f"Signed witness differs for {path}")
        _sign_fit(work)
        fit = (work / fat.FIT_NAME).read_bytes()
        report = {
            "schema": SCHEMA, "rail": rail, "model_only": True,
            "state": "signed_qemu_model_media_prepared", "fit": model._digest_file(work / fat.FIT_NAME),
            "fit_members": _fit_members(fit, work), "fit_required_key_verified": True,
            "fit_data_alignment_bytes": FIT_ALIGNMENT,
            "required_model_configuration": CONFIGURATION, "fit_key_scope": "fresh_qemu_only_disposable_rsa2048",
            "witness_manifest": _pin(*MANIFEST), "witness_public_key": _pin(*WITNESS_KEY),
            "witness_signature_verified": True, "uboot_commands": BOOT_COMMANDS,
            "physical_boot_verified": False, "permits_hardware_publication": False, "device_contact": "none",
        }
        _media(work, fit, model.ordinary._encoded(report))
        for item in held:
            item.check()
        report["mbr_and_final_fat_readback_verified"] = True
        report["files"] = {name: model._digest_file(work / name) for name in OUTPUT_FILES}
        model._publish(parent, output, work, report["files"], report, resources)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rail", choices=KERNELS, required=True)
    for option in ("witness-directory", "witness-public-key", "model-loader", "model-tree", "model-fit-checker", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    try:
        report = build_qemu_sd(**vars(parser.parse_args(argv)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"ePIC UMC QEMU SD preparation failed: {error}\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
