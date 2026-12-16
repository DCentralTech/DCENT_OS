# SPDX-License-Identifier: GPL-3.0-only
"""Compare two clean, synthetic volume packs using the producer's actual native mtd-utils."""
import os
from pathlib import Path
import shlex
import subprocess

import build_nano3s_sdk as builder
from prepare_nano3s_native import VOLUME_CONFIG, fixed_volume_config
from qualify_nano3s_ota import LAB, emit_report


def test_native_pack_volume_reproducibility(tmp_path):
    sdk = LAB / "sdk"
    tools = sdk / "build/yocto/xuantie-build/xuantie/tmp-glibc/work/x86_64-linux/mtd-utils-native/2.1.4-r0"
    src, build, native = tools / "git", tools / "build", tools / "recipe-sysroot-native/usr"
    relative = Path("ubifs-utils/mkfs.ubifs/mkfs.ubifs.c")
    edited = tmp_path / relative
    edited.parent.mkdir(parents=True)
    assert builder.sha256_file(src / relative) == "a743c5c07ea1e9adee4c426de014b7bb851fd0a7b5414667ddca3f1158034e5d"
    edited.write_bytes((src / relative).read_bytes())
    patch = builder.LAYER / "recipes-devtools/mtd/files/0001-mkfs-ubifs-fixed-image-option.patch"
    subprocess.run(["patch", "-p1", "--batch", "--fuzz=0", "-i", patch], cwd=tmp_path, check=True)
    objdir = build / relative.parent
    objects = [p for p in sorted(objdir.rglob("mkfs_ubifs-*.o")) if p.name != "mkfs_ubifs-mkfs.ubifs.o"]
    exe = tmp_path / "mkfs.ubifs"
    subprocess.run(["cc", "-D_GNU_SOURCE", "-DHAVE_CONFIG_H", "-DWITHOUT_ZSTD", "-DWITH_GETRANDOM", "-std=gnu99", "-O2",
                    "-include", build / "include/config.h", "-I", src / "include",
                    "-I", src / "ubi-utils/include", "-I", src / relative.parent,
                    "-I", native / "include/uuid", "-I", native / "include",
                    edited, *objects, build / "libmtd.a", build / "libubi.a",
                    "-L", native / "lib", "-llzo2", "-luuid", "-lz", "-lm", "-o", exe], check=True)
    cfg = subprocess.check_output(["git", "-C", sdk, "show", f"{builder.SDK_REVISION}:{VOLUME_CONFIG}"], text=True)
    epoch = 1794000000
    reproducible = fixed_volume_config(cfg, "dcent0123456789ab", epoch)
    receipts = []
    for iteration in (1, 2):
        root = tmp_path / f"tree{iteration}"
        root.mkdir()
        for name in (("logs", "state") if iteration == 1 else ("state", "logs")):
            (root / name).write_text(name + "\n")
            os.utime(root / name, (epoch + iteration, epoch + iteration))
            os.link(root / name, root / (name + "-link"))
        digest = {}
        for name in ("rootfs", "app", "data"):
            def extra(kind):
                block = reproducible.split(f"image {name}.{kind} {{", 1)[1].split("\n}", 1)[0]
                return shlex.split(block.split("extraargs", 1)[1].split('"', 2)[1])
            ubifs = tmp_path / f"{iteration}-{name}.ubifs"
            subprocess.run([exe, "-r", root, "-m", "2048", "-e", "126976", "-c", "80",
                            *extra("ubifs"), "-o", ubifs], check=True)
            ini = tmp_path / f"{name}.ini"
            ini.write_text(f"[volume]\nmode=ubi\nimage={ubifs}\nvol_id=0\nvol_type=dynamic\n"
                           f"vol_name=ubi_{name}_part\nvol_flags=autoresize\nvol_size=10485760\n")
            ubi = tmp_path / f"{iteration}-{name}.ubi"
            subprocess.run([build / "ubinize", "-o", ubi, "-m", "2048", "-p", "131072", "-s", "2048",
                            "-O", "2048", *extra("ubi"), ini], check=True)
            digest[name] = [builder.sha256_file(ubifs), builder.sha256_file(ubi)]
        receipts.append(digest)
    assert receipts[0] == receipts[1]
    assert len({pair[0] for pair in receipts[0].values()}) == 3
    assert len({pair[1] for pair in receipts[0].values()}) == 3
    emit_report("volumes", {"mtd_utils": "2.1.4-r0 native", "patch_sha256": builder.sha256_file(patch),
                            "synthetic_volume_pairs": receipts, "full_native_build": "U"})
