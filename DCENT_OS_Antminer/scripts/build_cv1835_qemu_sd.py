#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build signed management SD media for an exact stock Cvitek kernel in QEMU."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import asdict, dataclass
import gzip
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

import build_s23e_u2h_idle_runtime as runtime
import build_s23e_u2h_qemu_sd as ordinary_model
import compose_cv1835_sdboot_media as media
from compose_cv1835_bootstrap import cpio, static_elf
from dcent_toolbox.core import cv1835_stock_boot_inputs as cv
from dcent_toolbox.core import zynq_stock_boot_inputs as stock
from dcent_toolbox.core.cv1835_bcb100_variant_evidence import inspect_cv1835_runtime_archive
from dcent_toolbox.core.cv1835_model_lineage import (
    LINEAGE, S19J_XP_DASHED_TAG, S19J_XP_DASHED_TARGET, U3_MODEL_KERNEL, U3_TARGET, model_witness,
)
from dcent_toolbox.core.flattened_device_tree import FdtLimits, parse_fdt
from dcent_toolbox.core import s19kpro_dashed_reference as s19k_reference
from dcent_toolbox.core.t21_hashboard_reference import CVITEK_TARGET as T21_REFERENCE_TARGET
from dcent_toolbox.core.zynq_stock_boot_inputs import StockBootProfile

ordinary = ordinary_model.ordinary
need = runtime.need
digest = ordinary_model._digest_file
run = ordinary_model._run
DAEMON = {"bytes": 17927624, "sha256": "703e7b3a30111db810d70e26ce46bcfd458a27fa9817ddd21bdb2b6b2d0d71e5"}
CURRENT_MODEL_DAEMON = {"bytes": 17881440, "sha256": "1e83f17e5bf7a69abc5c1904e4884435c5ca7daaf304e1b757b8b24594da3068"}
LOADER = {"bytes": 1527176, "sha256": "99a9791824fb236d03dc116da73b794832d5516e731f292f4338503d3d2e7cb6"}
VIRT_TREE = {"bytes": 1048576, "sha256": "5969684ce859930b349499b5018d12cf587b549d58de49b36f44a9e7b3797027"}
T21_VIRT_TREE = {"bytes": 7321, "sha256": "41118c3cc6075f4a9835e4d70c01416b3d13d2fec6a97e635e856975e2fabc05"}
OUTPUT_FILES = (
    media.IMAGE_NAME, "qemu-model-u-boot.bin", "qemu-model-control.dtb", "qemu-test-only-fit.pub", "BOOTARGS.txt",
)
MODEL_IMAGES = {
    "linux": "kernel.gz",
    "root": "model-initramfs.cpio.gz",
    "board": "model.dtb",
}


@dataclass(frozen=True)
class CvitekModel:
    stock: StockBootProfile
    tag: str
    model: str
    kernel: tuple[int, str]
    pid1: tuple[int, str]
    variant_target: str | None = None
    runtime_evidence_id: str | None = None

    @property
    def board_target(self):
        return self.variant_target or self.stock.target

    @property
    def bootargs(self):
        return f"rdinit=/init panic=-1 dcent.model={self.tag}-{self.stock.release}-idle-v1"

    @property
    def configuration(self):
        return f"{self.tag}-qemu-idle"

    @property
    def key(self):
        return f"{self.tag}-qemu-only"


S21_PLUS_HYDRO = CvitekModel(
    cv.S21_PLUS_HYDRO, "s21-plus-hydro-cv1835", "S21+ Hydro",
    (4585583, "7b7414149a3fcb9ed622c568804cc02d7fa99e6170c0df8ba585e72cb6498937"),
    (597928, "b26eb70df8cf83672a4c98205bde189d83f960c36b4d9d078caf0267416c855c"),
)
S19J_XP = CvitekModel(
    cv.S19J_XP, "s19j-xp-cv1835", "S19j XP",
    (4586481, "031d02727d38ce9438afbf0c6a77b9d2c78d8fd68a3e3ea9bd9cc79b1490d968"),
    (597928, "812523980fc1d2b0b01e9206d09db3d12c5fd6e871805b0eb88df645cdd5bfa5"),
)
S19J_XP_REFERENCE = CvitekModel(
    cv.S19J_XP, S19J_XP_DASHED_TAG, "S19j XP BHB56804-", S19J_XP.kernel,
    (597928, "e8fa8c51cdc044231c100fd4daf7466869f7713a840c2c2370833d0ffc26b2b9"),
    variant_target=S19J_XP_DASHED_TARGET,
)
DECEMBER_2022_CV_KERNEL = (4586067, "12be28047133c3a391d341390a6597334d851d8e14e0598b2627537f33989599")
S19_PRO = CvitekModel(
    cv.S19_PRO, "s19-pro-cv1835", "S19 Pro", DECEMBER_2022_CV_KERNEL,
    (597928, "2210e3e55155472be18a06370b80423273e2d26d3b4e6e13d9d3177f24bf0631"),
)
T21 = CvitekModel(
    cv.T21, "t21-cv1835", "T21", (4585661, "7473313f148f680dd16cf61a277e8606841c2d67470279a10e723dd47ffbf41c"),
    (597928, "f544690af9b2fc7532954fb2de7560df3f4a405898a6f42122967cf8eda16351"),
)
T21_REFERENCE = CvitekModel(
    cv.T21, "t21-cv1835-bhb68701-dash", "T21 BHB68701-", T21.kernel,
    (597928, "e7afeed79fe855b6ff2f31ce310d95eb004337164dfba36b5ea88836f5020533"),
    variant_target=T21_REFERENCE_TARGET,
)
U3S21EXPH = CvitekModel(
    stock.U3S21EXPH, "u3s21exph-cv1835", "U3S21EXPH",
    (U3_MODEL_KERNEL["bytes"], U3_MODEL_KERNEL["sha256"]),
    (597928, "36ea6297e967e327a7534cf059989cbb961004431157a71976d4e31cf658d099"),
    variant_target=U3_TARGET,
)
S19J_PRO_A = CvitekModel(
    cv.S19J_PRO_A, "s19j-pro-a-cv1835", "S19j Pro-A",
    DECEMBER_2022_CV_KERNEL,
    (597928, "e82c7a3336ec6142ce49adc863e63561c516b29572519f657bb347f2e3a092e6"),
)
S19J_PRO = CvitekModel(
    cv.S19J_PRO, "s19j-pro-cv1835", "S19j Pro",
    DECEMBER_2022_CV_KERNEL,
    (597928, "6d2df81f212fa339bbd4c9f5ee06c9e49405f4d6d9bd7f427ef32321899b376a"),
)
S19J_PRO_PLUS = CvitekModel(
    cv.S19J_PRO_PLUS, "s19j-pro-plus-cv1835", "S19j Pro+",
    (4586063, "98b6ae9aa15e3cffd2aa39587f3f9e853a4e1a1bda1446a28f66016d28a8a0be"),
    (597928, "cf882d5dea480ac6c2d07995238d757b41e8dd2d5f79d35c75736aaa090e5379"),
)
NOPIC_MODELS = (
    CvitekModel(cv.S19J_PRO_NOPIC, "s19j-pro-nopic-cv1835", "S19j Pro NoPIC", DECEMBER_2022_CV_KERNEL,
                (597928, "11651da8fdc0bdb672406624f5462a16db39fb9e297225e1a200296b5b9fe320")),
    CvitekModel(cv.S19J_PRO_PLUS_NOPIC, "s19j-pro-plus-nopic-cv1835", "S19j Pro Plus NoPIC", S19J_PRO_PLUS.kernel,
                (597928, "12112b1479d9b6ae6598c85d15476363a6e739fa04d89afe2a0d77e79c6b6407")),
    CvitekModel(cv.S19K_PRO_NOPIC, "s19k-pro-nopic-cv1835", "S19k Pro NoPIC",
                (4586599, "db78ba4701b5ca946cbaa39bbd60a975c6edd6ee1ed2f31b4461fae8f379556a"),
                (597928, "7082cb5640bdd5cda568915a147b2cc92ddc43f66ea9d6e0a99d041891f8f4be")),
    CvitekModel(cv.S19K_PRO_NOPIC, s19k_reference.CVITEK_TAG, "S19k Pro NoPIC BHB56902-",
                (4586599, "db78ba4701b5ca946cbaa39bbd60a975c6edd6ee1ed2f31b4461fae8f379556a"),
                (597928, "8eeb766ec33fd23375f348203a0639702b7a9c68dc627f2f86b9bfb4e0fb1bc7"),
                variant_target=s19k_reference.CVITEK_TARGET),
)
S19_XP_HYDRO = CvitekModel(
    cv.S19_XP_HYDRO, "s19-xp-hydro-cv1835", "S19 XP Hydro",
    (4586148, "d9b41bd2c52b30bc54aa01a8bb1edc8f01d2301949ca1c690fb0391b723571d7"),
    (597928, "a83da6ba8aea3702c3cbdee686702106cac755f96d157406af2558089e7aaa97"),
)
S19_XP_HYDRO_20230908 = CvitekModel(
    cv.S19_XP_HYDRO_20230908, "s19-xp-hydro-cv1835", "S19 XP Hydro",
    (4586068, "a390492f93b94f33082b2108086ceb52a9e66b646919bea939482aac372a9213"),
    (597928, "545a3dd97e6d3de5da875ccfeaf4ca1d35284ca808f6e01981ae375d744feceb"),
)
S19_SERIES_VARIANTS = tuple(
    CvitekModel(
        cv.S19_FAMILY, f"{product}-cv1835", label, DECEMBER_2022_CV_KERNEL, (597928, pid1_sha256),
        variant_target=f"cv1835-{product}", runtime_evidence_id=f"cv-{product}-vnishfarm-1.2.6-rc5-overlay",
    )
    for product, label, pid1_sha256 in (
        ("s19-88", "S19 (88)", "815d947f16fe081685840389e695a8ed96d24bc636256469a8b673063c7cd63e"),
        ("s19-126", "S19 (126)", "323c1fd700ec9b189680c9c5fbe4bacea0855b7621973a1b090a56619c8520c2"),
        ("s19j", "S19j", "9f1a9b97a2b7232740b90a74586bddd3e10cd9657854c3bc705ac3920ad5fb88"),
        ("s19j-plus", "S19j+", "5a4fc3e211ecde97e45681cd852b6679b11ea70c8a1ecc8ce78187e3be54f0dc"),
    )
)
MODELS = {
    model.board_target: (model,)
    for model in (S21_PLUS_HYDRO, S19J_XP, S19J_XP_REFERENCE, S19_PRO, T21, T21_REFERENCE, U3S21EXPH, S19J_PRO_A, S19J_PRO,
                  S19J_PRO_PLUS, S19_XP_HYDRO,
                  *S19_SERIES_VARIANTS, *NOPIC_MODELS)
}
MODELS[S19_XP_HYDRO.stock.target] += (S19_XP_HYDRO_20230908,)


def _its(model):
    kernel_label = ("First-party CV1835 QEMU Linux kernel" if model.board_target == U3_TARGET
                    else f"Exact {model.stock.release} Cvitek GPL Linux kernel")
    return f"""/dts-v1/;
/ {{
    description = "DCENT_OS {model.model} CV1835 QEMU-only idle FIT";
    #address-cells = <1>;
    images {{
        linux {{
            description = "{kernel_label}";
            data = /incbin/("kernel.gz");
            type = "kernel"; arch = "arm64"; os = "linux"; compression = "gzip";
            load = <0x40200000>; entry = <0x40200000>;
            hash-1 {{ algo = "sha256"; }};
        }};
        root {{
            description = "First-party read-only-media model management";
            data = /incbin/("model-initramfs.cpio.gz");
            type = "ramdisk"; arch = "arm64"; os = "linux"; compression = "none";
            hash-1 {{ algo = "sha256"; }};
        }};
        board {{
            description = "Generic arm virt QEMU device tree";
            data = /incbin/("model.dtb");
            type = "flat_dt"; arch = "arm64"; compression = "none";
            hash-1 {{ algo = "sha256"; }};
        }};
    }};
    configurations {{
        default = "{model.configuration}";
        {model.configuration} {{
            description = "{model.model} Cvitek software QEMU model";
            kernel = "linux"; ramdisk = "root"; fdt = "board";
            signature-1 {{
                algo = "sha256,rsa2048";
                key-name-hint = "{model.key}";
                sign-images = "kernel", "ramdisk", "fdt";
            }};
        }};
    }};
}};
"""


def _root(work, model):
    entries = {name: (stat.S_IFDIR | 0o755, b"", 0, 0) for name in (*runtime.DIRECTORIES, "data/dcent")}
    files = {
        "etc/dcentos/board_target": model.board_target.encode() + b"\n",
        "etc/dcentos/platform": b"cvitek\n",
        "etc/dcentos-version": b"0.10.1\n",
        "etc/dcentrald-model.toml": runtime.CONFIG.replace(b"s23e-u2h-model", f"{model.tag}-model".encode()),
    }
    if model.board_target == s19k_reference.CVITEK_TARGET:
        files["etc/dcentos/model_hardware_witness"] = s19k_reference.WITNESS
    elif model.stock in cv.NOPIC_STOCK_INPUTS:
        _, topology = cv.NOPIC_STOCK_INPUTS[model.stock]
        files["etc/dcentos/model_hardware_witness"] = ("stock_hashboards=" + ",".join(topology.hashboards) + "\n").encode()
    elif model.board_target in LINEAGE:
        files["etc/dcentos/model_hardware_witness"] = model_witness(model.board_target)
    for name in ("init", "usr/bin/dcentrald"):
        source = work / ("management-init" if name == "init" else "dcentrald")
        files[name] = source.read_bytes()
        static_elf(files[name], "arm64")
    for name, content in files.items():
        permissions = 0o755 if name in ("init", "usr/bin/dcentrald") else 0o644
        entries[name] = (stat.S_IFREG | permissions, content, 0, 0)
    for name, major, minor in (("console", 5, 1), ("null", 1, 3), ("random", 1, 8), ("urandom", 1, 9)):
        entries["dev/" + name] = (stat.S_IFCHR | 0o600, b"", major, minor)
    (work / MODEL_IMAGES["root"]).write_bytes(gzip.compress(cpio(entries), mtime=0))
    return {name: runtime.pin(body) for name, body in sorted(files.items())}


def _pin_fields(pair):
    size, sha256 = pair
    return {"bytes": size, "sha256": sha256}


def _verified_kernel(held, roles, resources, model):
    profile = model.stock
    source_is_zynq = model.board_target == U3_TARGET
    authenticate = stock._authenticate if source_is_zynq else cv._authenticate
    receipt, members = authenticate(held, profile)
    directory = ordinary._Directory(ordinary._canonical(roles))
    resources.append(directory)
    stock._verify_export(directory, members, receipt, profile.receipt, resources)
    if source_is_zynq:
        return receipt, None
    if profile == cv.S21_PLUS_HYDRO:
        cv._stock_topology(members["BOOT.bin"], cv.S21_PLUS_HYDRO_TOPOLOGY)
    container = members["uImage"]
    tree = parse_fdt(container, limits=FdtLimits(max_total_bytes=5*1024**2, max_property_bytes=5*1024**2))
    kernel = tree.require_property("/images/kernel@1", "data")
    need(runtime.pin(kernel) == _pin_fields(model.kernel), "Exact authenticated Cvitek ARM64 kernel member required")
    return receipt, kernel


def _signed_fit(work, model):
    tree = work / "virt.dtb"
    control = work / "qemu-model-control.dtb"
    guest = work / MODEL_IMAGES["board"]
    shutil.copyfile(tree, control)
    shutil.copyfile(tree, guest)
    run(work, "fdtput", "-ts", guest, "/chosen", "bootargs", model.bootargs)
    (work / "BOOTARGS.txt").write_text(model.bootargs + "\n")
    (work / "model.its").write_text(_its(model))
    fit = work / "signed.itb"
    with tempfile.TemporaryDirectory(prefix="keys-", dir=work) as keys:
        key = Path(keys) / f"{model.key}.key"
        cert = Path(keys) / f"{model.key}.crt"
        run(work, "openssl", "genpkey", "-algorithm", "RSA", "-out", key, "-pkeyopt", "rsa_keygen_bits:2048")
        key.chmod(0o600)
        certificate_model = model.model.replace("+", " Plus")
        run(work, "openssl", "req", "-batch", "-new", "-x509", "-key", key, "-out", cert,
            "-subj", f"/CN=DCENT OS {certificate_model} CV1835 QEMU Model Only")
        (work / "qemu-test-only-fit.pub").write_bytes(run(work, "openssl", "pkey", "-in", key, "-pubout"))
        run(work, "mkimage", "-f", "model.its", "-K", control, "-k", keys, "-r", fit)
    node = "key-" + model.key
    need(run(work, "fdtget", "-l", control, "/signature").split() == [node.encode()]
         and run(work, "fdtget", "-ts", control, "/signature/" + node, "required").strip() == b"conf",
         "The model control tree must require its sole development key")
    checker = work / "fit_check_sign"
    checker.chmod(0o700)
    run(work, checker, "-f", fit, "-k", control)
    report = media.inspect_fit(fit.read_bytes())
    expected = {name: digest(work / filename) for name, filename in MODEL_IMAGES.items()}
    observed = {entry["name"]: {"bytes": entry["bytes"], "sha256": entry["sha256"]}
                for entry in report["images"]}
    need(report["all_image_hashes_verified"] and observed == expected
         and [conf["name"] for conf in report["configurations"]] == [model.configuration],
         "Signed FIT and its exact model member readback differ")
    return fit, observed


def build(*, board_target, stock_bmu, stock_inputs, pid1, daemon, model_loader, model_tree, model_fit_checker,
          output, variant_archive=None, model_kernel=None):
    ordinary._require_backend()
    models = MODELS.get(board_target)
    need(models is not None, "Choose an exact supported Cvitek QEMU model")
    need((board_target == U3_TARGET) == (model_kernel is not None),
         "U3S21EXPH requires the pinned first-party --model-kernel for Cvitek development")
    output = ordinary._canonical(output)
    need(not output.exists(), "Select a new ordinary Cvitek QEMU model directory")
    with ExitStack() as resources:
        stock_handles = resources.enter_context(ordinary._resources())
        profiles = {model.stock: model for model in models}
        held, profile = stock._open_release(stock_bmu, profiles, stock_handles)
        model = profiles[profile]
        need((model.runtime_evidence_id is None) == (variant_archive is None),
             "Select the exact --variant-archive for an S19-series model using the shared stock kernel")
        overlay_evidence = None
        if model.runtime_evidence_id is not None:
            overlay_evidence = inspect_cv1835_runtime_archive(variant_archive, model.runtime_evidence_id)
        receipt, kernel = _verified_kernel(held, stock_inputs, stock_handles, model)
        parent = ordinary._Directory(output.parent)
        resources.callback(parent.close)
        ordinary_model._owned(parent)
        work = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix=".cv1835-qemu-", dir=parent.path)))
        check_size, check_sha = ordinary_model.MODEL_PINS["model_fit_checker"]
        inputs = (
            (pid1, _pin_fields(model.pid1), "management-init"),
            (daemon, CURRENT_MODEL_DAEMON if profile in cv.NOPIC_STOCK_INPUTS or board_target in LINEAGE else DAEMON,
             "dcentrald"),
            (model_tree, T21_VIRT_TREE if profile == cv.T21 else VIRT_TREE, "virt.dtb"),
            (model_loader, LOADER, "qemu-model-u-boot.bin"),
            (model_fit_checker, {"bytes": check_size, "sha256": check_sha}, "fit_check_sign"),
        )
        retained = [ordinary_model._capture(path, pin, work / name, resources) for path, pin, name in inputs]
        kernel_output = work / MODEL_IMAGES["linux"]
        if model_kernel is not None:
            retained.append(ordinary_model._capture(model_kernel, U3_MODEL_KERNEL, kernel_output, resources))
        else:
            kernel_output.write_bytes(kernel)
        root = _root(work, model)
        fit, members = _signed_fit(work, model)
        image = work / media.IMAGE_NAME
        fit_bytes = fit.read_bytes()
        manifest = ordinary._encoded({
            "board_target": board_target, "model_only": True, "fit": digest(fit),
            "resident_loader_admission_verified": False, "permits_hardware_publication": False,
        })
        size = media._fs_bytes_for(len(fit_bytes))
        filesystem = media._build_filesystem(fit_bytes, manifest, epoch=0, workdir=work, fs_bytes=size)
        media._assemble_image(filesystem, epoch=0, destination=image)
        media._verify_partition(image, size)
        readback = media._readback(image, (media.FIT_NAME, media.MANIFEST_NAME), workdir=work, partition_one=True)
        need(readback == {media.FIT_NAME: fit_bytes, media.MANIFEST_NAME: manifest},
             "Verified Cvitek QEMU BOOT FAT readback differs")
        for item in (*retained, *stock_handles):
            item.check()
        files = {name: digest(work / name) for name in OUTPUT_FILES}
        report = {
            "schema": f"dcentos.{model.tag}-{model.stock.release}-qemu-signed-sd/v1",
            "state": f"signed_{model.tag.replace('-', '_')}_qemu_sd_prepared", "board_target": board_target,
            "source_bmu": receipt["source_bmu"], "source_bundled_root": receipt["bundled_root"],
            "fit": digest(fit), "fit_members": members, "files": files, "root": root,
            "required_model_configuration": model.configuration, "fit_required_key_verified": True,
            "model_only": True, "read_only_media": True, "persistent_data": False,
            "resident_loader_admission_verified": False, "permits_hardware_publication": False,
            "daemon_hardware_authority": "none", "device_contact": "none", "network_contact": "none",
        }
        if board_target == U3_TARGET:
            report["source_stock_uimage"] = receipt["files"]["uImage"]
        else:
            report.update(source_signed_inner_bmu=receipt["selected_inner_bmu"], source_stock_fit=receipt["files"]["uImage"])
        if board_target in LINEAGE:
            report["product_stock_lineage"] = LINEAGE[board_target]
        if overlay_evidence is not None:
            report.update(
                stock_kernel_scope="generic Bitmain S19 Cvitek BHB42XXX family donor",
                variant_identity_evidence=asdict(overlay_evidence),
                vendor_overlay_included=False,
                physical_controller_identity_verified=False,
            )
        if "nopic_variant_evidence" in receipt:
            report["nopic_variant_evidence"] = receipt["nopic_variant_evidence"]
        if board_target == s19k_reference.CVITEK_TARGET:
            report["model_reference"] = s19k_reference.model_reference(profile.target)
        ordinary_model._publish(parent, output, work, files, report, resources)
    return report


def main(argv=None, *, default_target=None):
    parser = argparse.ArgumentParser(description=__doc__)
    if default_target is None:
        parser.add_argument("--board-target", choices=tuple(MODELS), required=True)
    else:
        parser.set_defaults(board_target=default_target)
    for option in ("stock-bmu", "stock-inputs", "pid1", "daemon", "model-loader", "model-tree",
                   "model-fit-checker", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--variant-archive", type=Path,
                        help="Exact held model archive required for an S19-series shared-kernel model")
    parser.add_argument("--model-kernel", type=Path,
                        help="Pinned first-party ARM64 kernel for the U3S21EXPH Cvitek development model")
    arguments = parser.parse_args(argv)
    try:
        receipt = build(**vars(arguments))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        target = MODELS[arguments.board_target][0].tag.replace("-", "_")
        print(json.dumps({"state": f"{target}_qemu_preparation_failed", "error": str(error),
                          "model_only": True, "device_contact": "none", "permits_hardware_publication": False}))
        return 2
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
