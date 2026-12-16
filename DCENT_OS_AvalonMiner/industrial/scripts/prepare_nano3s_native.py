#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""WP-33 offline native Nano 3S preparation from an already seeded private build tree."""
import argparse
import base64
import hashlib
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import textwrap
from uuid import NAMESPACE_OID, uuid4, uuid5

import build_nano3s_sdk as builder
from nano3s_aup_producer import check_profile

PACK = "product/k230/miner/avalon-home/nano3s/scripts/gen-spinand.sh"
VOLUME_CONFIG = "product/k230/miner/avalon-home/nano3s/scripts/genimage-spinand.cfg"
SCRIPTS = Path(__file__).resolve().parent


def fixed_volume_config(config, suffix, epoch):
    for name in ("rootfs", "app", "data"):
        identity = uuid5(NAMESPACE_OID, f"dcent.nano3s/{builder.SDK_REVISION}/{suffix}/{epoch}/{name}")
        sequence = int.from_bytes(identity.bytes[:4], "big") or 1
        for kind, old_options, options in (
            ("ubifs", 'extraargs = "-x zlib -U"', f'extraargs = "-x zlib -U --fixed-image {epoch}:{identity}"'),
            ("ubi", 'extraargs=""', f'extraargs="-Q {sequence}"'),
        ):
            start = config.index(f"image {name}.{kind} {{")
            end = config.index("\n}", start)
            image = config[start:end]
            if image.count(old_options) != 1:
                raise ValueError(f"unexpected {name}.{kind} generator options")
            config = config[:start] + image.replace(old_options, options) + config[end:]
    return config


def prepare_native(sdk, public, suffix, epoch, output):
    if not re.fullmatch(r"dcent[0-9a-f]{12}", suffix) or epoch < 0:
        raise ValueError("expected a fixed timestamp and dcent suffix plus twelve lowercase hex digits")
    if output.exists() or output.is_symlink():
        raise ValueError("output already exists")
    if any(char.isspace() for char in str(public)):
        raise ValueError("public verifier path must have no whitespace for BitBake")
    authority = check_profile(public, "production")
    builder.check_sdk(sdk)
    builder.check_native_host(sdk)
    build = sdk / "build"
    yocto = build / "yocto"
    cache = yocto / "xuantie-build/downloads"
    layers = sdk / ".xuantie-yocto-src" / (builder.XUANTIE_TREE + ".tar.gz")
    inputs = {layers: builder.XUANTIE_LAYER_SHA256,
              **{cache / n: d for n, d in builder.XUANTIE_ARCHIVES.items()}}
    for path, digest in inputs.items():
        if builder.sha256_file(path) != digest:
            raise ValueError(f"cached input checksum mismatch: {path.name}")
    tmpdir = yocto / "xuantie-build/xuantie/tmp-glibc"
    saved = tmpdir / "saved_tmpdir"
    if saved.exists() and saved.read_text().strip() != str(tmpdir):
        raise ValueError("use a native build directory prepared at its current path")
    output.parent.mkdir(parents=True, exist_ok=True)
    with (build / ".dcent-nano3s.lock").open("a") as lock, tempfile.TemporaryDirectory(dir=build) as scratch:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        work = Path(scratch)
        verifier = work / "production-verifier.pub"
        encoded = base64.b64encode(authority).decode("ascii")
        verifier.write_text("-----BEGIN PUBLIC KEY-----\n" + "\n".join(textwrap.wrap(encoded, 64))
                            + "\n-----END PUBLIC KEY-----\n")
        for name in ("build.sh", PACK):
            target = work / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(subprocess.check_output(
                ["git", "-C", sdk, "show", f"{builder.SDK_REVISION}:{name}"]
            ))
            target.chmod(0o755)
        board_config = subprocess.check_output(
            ["git", "-C", sdk, "show", f"{builder.SDK_REVISION}:{VOLUME_CONFIG}"], text=True)
        (work / VOLUME_CONFIG).write_text(fixed_volume_config(board_config, suffix, epoch))
        subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i",
                        SCRIPTS / "producer/nano3s-prepare.patch"], cwd=work, check=True)
        images = build / "images"
        if list(images.glob("*_" + suffix + ".*")):
            raise ValueError("this build root already contains artifacts using the requested suffix")
        env = {
            "PATH": os.defpath + ":/usr/local/bin", "HOME": str(work / "home"),
            "LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8", "TZ": "UTC",
            "CANAAN_EXTRA_LAYERS": str(builder.LAYER), "CANAAN_BUILD_REV_SUFFIX": suffix,
            "CANAAN_IN_CONTAINER": "1", "CANAAN_FW_TYPE": "Release", "CANAAN_IMAGE_TYPE": "release",
            "SOURCE_DATE_EPOCH": str(epoch), "BB_NO_NETWORK": "1",
            "BB_ENV_PASSTHROUGH_ADDITIONS":
                "BB_NO_NETWORK SOURCE_DATE_EPOCH DCENT_NANO3S_AUP_PROFILE DCENT_NANO3S_AUP_PUBLIC",
            "DCENT_NANO3S_AUP_PUBLIC": str(verifier), "DCENT_NANO3S_AUP_PROFILE": "production",
            "DCENT_NANO3S_PRODUCER": str(SCRIPTS / "nano3s_aup_producer.py"),
            "DCENT_NANO3S_PREPARED": str(work / "retained"),
        }
        (work / "home").mkdir()
        # Bind the patched producer scripts and deterministic volume config. The native
        # build directory is writable; checkout files and all other mounts are read-only.
        cmd = ["bwrap", "--unshare-net", "--unshare-pid", "--die-with-parent", "--new-session",
               "--ro-bind", "/", "/", "--bind", build, build, "--tmpfs", "/tmp",
               "--dev", "/dev", "--proc", "/proc", "--chdir", sdk]
        cmd.extend(["--ro-bind", verifier, verifier])
        for name in ("build.sh", PACK, VOLUME_CONFIG):
            cmd.extend(["--ro-bind", work / name, sdk / name])
        subprocess.run([*cmd, "--", "./build.sh", "nano3s"], env=env, check=True)
        flash, = images.glob("*_" + suffix + ".kdimg.gz")
        if list(images.glob("*_" + suffix + ".aup")):
            raise ValueError("unexpected signed AUP during unsigned phase")
        retained = work / "retained"
        manifest = json.loads((retained / "build-inputs.json").read_text())
        if manifest["verifier_spki_sha256"] != hashlib.sha256(authority).hexdigest():
            raise ValueError("build used a different AUP public verifier")
        manifest["kdimg_gz"] = {"name": flash.name, "sha256": builder.sha256_file(flash)}
        manifest["layer"] = {str(p.relative_to(builder.LAYER)): builder.sha256_file(p)
                             for p in sorted(builder.LAYER.rglob("*")) if p.is_file()}
        manifest["genimage_config_sha256"] = builder.sha256_file(work / VOLUME_CONFIG)
        manifest["producer_patch_sha256"] = builder.sha256_file(SCRIPTS / "producer/nano3s-prepare.patch")
        frozen = retained / "build-inputs.json"
        frozen.write_text(json.dumps(manifest, indent=2) + "\n")
        run = {"schema": "dcent.nano3s.native-preparation.v1", "id": str(uuid4()),
               "inputs_sha256": builder.sha256_file(frozen)}
        (retained / "producer-run.json").write_text(json.dumps(run, indent=2) + "\n")
        with tempfile.TemporaryDirectory(dir=output.parent) as folder:
            complete = Path(folder) / "prepared"
            shutil.copytree(retained, complete)
            shutil.copyfile(flash, complete / flash.name)
            complete.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("sdk", "trusted-public", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--epoch", type=int, required=True)
    parser.add_argument("--suffix", required=True)
    args = parser.parse_args()
    try:
        prepare_native(args.sdk.resolve(strict=True), args.trusted_public.resolve(strict=True),
                       args.suffix, args.epoch, args.output.absolute())
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Nano 3S production preparation failed: {exc}\n")


if __name__ == "__main__":
    main()
