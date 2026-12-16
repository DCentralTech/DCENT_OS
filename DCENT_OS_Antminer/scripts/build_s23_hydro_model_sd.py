#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build and prepare authenticated Amlogic management cards for QEMU."""

from __future__ import annotations

import argparse
import json
import subprocess
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

import build_s21_immersion_management_model as management
from build_s19xpplus_fit_model import its
from dcent_toolbox.core import am3_bb_volatile_model as media
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core import s23e_model_layout as staging
from dcent_toolbox.core.s23_hydro_model_media import (
    FIT,
    MANAGEMENT_MEDIA_PROFILES,
    TARGET,
    verify_card,
    verify_fit,
    verify_management,
)

CARD = "card.img"
LOADER_SHA256 = "99a9791824fb236d03dc116da73b794832d5516e731f292f4338503d3d2e7cb6"


def build(args, expected, model=MANAGEMENT_MEDIA_PROFILES[TARGET]):
    ordinary._require_backend()
    destination = ordinary._canonical(args.output)
    control, pubkey, loader = staging.CONTROL_NAME, staging.PUBLIC_KEY_NAME, staging.LOADER_NAME
    with ExitStack() as cleanup, ordinary._resources() as sources:
        parent = ordinary._Directory(destination.parent)
        cleanup.callback(parent.close)
        staging._owned(parent)
        if destination.exists():
            raise ValueError("Choose a new output directory")
        work = Path(cleanup.enter_context(TemporaryDirectory(prefix=f".{model.slug}-model-", dir=parent.path)))
        for name, path, limit in (
            ("kernel.bin", args.model_dir / management.KERNEL, management.LIMIT),
            ("root.cpio.gz", args.model_dir / management.IMAGE, management.LIMIT),
            ("board.dtb", args.dtb, media.MIB), (control, args.dtb, media.MIB),
            (pubkey, args.trusted_key, 4096), (loader, args.loader, 2 * media.MIB),
        ):
            (work / name).write_bytes(media.read_file(path, limit, sources))
        if staging._digest_file(work / loader)["sha256"] != LOADER_SHA256:
            raise ValueError("Pinned open-source ARM64 QEMU U-Boot required")
        (work / "model.its").write_text(its(model))
        run = staging._run
        run(work, "fdtput", "-p", "-ts", "board.dtb", "/chosen", "dcent,model-target", model.target)
        run(work, "fdtput", "-ts", "board.dtb", "/chosen", *model.fit_variant)
        run(work, "fdtput", "-ts", "board.dtb", "/chosen", "bootargs", model.bootargs)
        run(work, "mkimage", "-f", "model.its", "-K", control, "-k", args.keys.absolute(), "-r", "sdboot.itb")
        trust = staging._verify_fit_key(work, model.key)
        data = (work / "sdboot.itb").read_bytes()
        verify_fit(data, trust, expected, model=model)
        media.compose_image({FIT: data}, work, model).rename(work / CARD)
        files = {name: staging._digest_file(work / name) for name in (CARD, control, pubkey, loader)}
        report = verify_card(work / CARD, work / pubkey, files[CARD]["sha256"], expected, model=model)
        receipt = {"schema": f"dcentos.{model.slug}-fit-model-card-builder/v1", "board_target": model.target,
                   **model.identity(), "files": files, "fit": report["fit"], "model_only": True,
                   "physical_boot_verified": False, "boot_or_install_authority": False}
        staging._publish(parent, destination, work, files, receipt, cleanup)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("build", "verify", "prepare"):
        command = actions.add_parser(action, allow_abbrev=False)
        command.add_argument("--board-target", choices=tuple(MANAGEMENT_MEDIA_PROFILES), default=TARGET)
        flags = ["model-dir", "model-public-key", "trusted-key"]
        if action == "build":
            flags.extend(("dtb", "loader", "keys", "output"))
        else:
            flags.append("image")
            command.add_argument("--expected-image-sha256", required=True)
            if action == "prepare":
                flags.append("output")
        for flag in flags:
            command.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    model = MANAGEMENT_MEDIA_PROFILES[args.board_target]
    try:
        expected = verify_management(args.model_dir, args.model_public_key, model=model)
        result = (build(args, expected, model) if args.action == "build" else
                  verify_card(args.image, args.trusted_key, args.expected_image_sha256, expected,
                              output=getattr(args, "output", None), model=model))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(2, f"{model.title} QEMU card refused: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
