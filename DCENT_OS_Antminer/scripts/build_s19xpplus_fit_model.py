#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build required-key SD FIT media for the two S19 XP+ air CPU models."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

TOOLBOX = Path(__file__).resolve().parents[2] / "dcent-toolbox/src"
if TOOLBOX.is_dir():
    sys.path.insert(0, str(TOOLBOX))

from cryptography.hazmat.primitives.serialization import load_pem_public_key
from dcent_toolbox.core import am3_bb_volatile_model as media
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core import s19xpplus_fit_media as fit
from dcent_toolbox.core import s23e_model_layout as ordinary_media
from dcent_toolbox.core.flattened_device_tree import parse_fdt


def its(model):
    return f'''/dts-v1/;
/ {{
    description = "{model.description}";
    #address-cells = <1>;
    images {{
        linux {{
            description = "Source-built Linux";
            data = /incbin/("kernel.bin");
            type = "kernel"; arch = "{model.arch}"; os = "linux"; compression = "{model.compression}";
            load = <{model.load_address:#x}>; entry = <{model.load_address:#x}>;
            hash-1 {{ algo = "sha256"; }};
        }};
        board {{
            description = "Emulated machine device tree";
            data = /incbin/("board.dtb");
            type = "flat_dt"; arch = "{model.arch}"; compression = "none";
            hash-1 {{ algo = "sha256"; }};
        }};
        root {{
            description = "First-party volatile CPU model";
            data = /incbin/("root.cpio.gz");
            type = "ramdisk"; arch = "{model.arch}"; os = "linux"; compression = "none";
            hash-1 {{ algo = "sha256"; }};
        }};
    }};
    configurations {{
        default = "{model.configuration}";
        {model.configuration} {{
            kernel = "linux"; fdt = "board"; ramdisk = "root";
            signature-1 {{
                algo = "sha256,rsa2048";
                key-name-hint = "{model.key}";
                sign-images = "kernel", "fdt", "ramdisk";
            }};
        }};
    }};
}};
'''


def build(args):
    ordinary._require_backend()
    destination = ordinary._canonical(args.output)
    model = fit.PROFILES[args.board_target]
    files = ("card.img", "model-control.dtb", "model-public.pem")
    with ExitStack() as resources, ordinary._resources() as held:
        parent = ordinary._Directory(destination.parent)
        resources.callback(parent.close)
        ordinary_media._owned(parent)
        if destination.exists():
            raise ValueError("Choose a new output directory")
        work = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix=".xpplus-fit-", dir=parent.path)))
        for name, path, maximum in (("kernel.bin", args.kernel, fit.FIT_LIMIT),
                                    ("board.dtb", args.dtb, 1024**2),
                                    ("model-control.dtb", args.control_dtb, 1024**2),
                                    ("model-public.pem", args.public_key, 4096)):
            (work / name).write_bytes(media.read_file(path, maximum, held))
        (work / "root.cpio.gz").write_bytes(fit.ramdisk(media.read_file(args.init, 1024**2, held), model))
        (work / "model.its").write_text(its(model))
        run = ordinary_media._run
        if model == fit.XILINX:
            # ZC702/ZC706 defaults describe 1 GiB and UART1. Use the QEMU machine's RAM and UART0.
            for name, bus in (("board.dtb", "/amba"), ("model-control.dtb", "/axi")):
                serial = bus + "/serial@e0000000"
                run(work, "fdtput", "-ts", name, serial, "status", "okay")
                run(work, "fdtput", "-ts", name, "/aliases", "serial0", serial)
                run(work, "fdtput", "-ts", name, "/chosen", "stdout-path", "serial0:115200n8")
                run(work, "fdtput", "-tx", name, "/memory@0", "reg", "0", "10000000")
            run(work, "fdtput", "-ts", "board.dtb", "/amba/serial@e0001000", "status", "disabled")
        run(work, "fdtput", "-p", "-ts", "board.dtb", "/chosen", "dcent,model-target", model.target)
        run(work, "fdtput", "-ts", "board.dtb", "/chosen", "bootargs", model.bootargs)
        run(work, "mkimage", "-f", "model.its", "-K", "model-control.dtb", "-k", args.keys.absolute(), "-r", "sdboot.itb")
        data = (work / "sdboot.itb").read_bytes()
        trust = load_pem_public_key((work / "model-public.pem").read_bytes())
        components = fit.verify_fit(data, trust, model)
        control = parse_fdt((work / "model-control.dtb").read_bytes())
        key_node = "/signature/key-" + model.key
        rsa = trust.public_numbers()
        if ({node.path for node in control.nodes if node.path.startswith("/signature/")} != {key_node}
                or control.ascii_string(key_node, "required") != "conf"
                or int.from_bytes(control.require_property(key_node, "rsa,modulus"), "big") != rsa.n
                or int.from_bytes(control.require_property(key_node, "rsa,exponent"), "big") != rsa.e):
            raise ValueError("Boot control must require the independent XP+ model key")
        image = media.compose_image({fit.FIT_NAME: data}, work, model)
        image.rename(work / files[0])
        pins = {name: ordinary_media._digest_file(work / name) for name in files}
        fit.verify_local_model(model.target, work / files[0], work / files[2], pins[files[0]]["sha256"])
        receipt = {"schema": "dcentos.s19xpplus-fit-model-builder/v1", "board_target": model.target,
                   "model_only": True, "physical_boot_verified": False, "boot_or_install_authority": False,
                   "files": pins, "components": components, "fit": media.pin(data)}
        ordinary_media._publish(parent, destination, work, pins, receipt, resources,
                                receipt_name="MODEL.json")
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board-target", choices=fit.PROFILES, required=True)
    for name in ("kernel", "dtb", "control-dtb", "init", "keys", "public-key", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    try:
        print(json.dumps(build(parser.parse_args(argv)), indent=2, sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"XP+ FIT model refused: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
