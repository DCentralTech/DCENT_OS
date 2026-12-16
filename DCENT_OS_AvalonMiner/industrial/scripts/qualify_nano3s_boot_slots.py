# SPDX-License-Identifier: GPL-3.0-only
"""Exercise Nano 3S FDT handoff, then compile the changed K230 loader entry paths."""
import hashlib
from pathlib import Path
import re
import subprocess

import build_nano3s_sdk as builder
from qualify_nano3s_ota import LAB, SCRIPTS, emit_report

UBOOT_REV = "e37de002fac3895e8d0b60ae2015e17bb33e2b5b"
PATCH = builder.LAYER / "recipes-bsp/u-boot/files/0300-nano3s-report-loaded-slots.patch"


def test_uboot_slot_handoff(tmp_path):
    sdk = LAB / "sdk"
    retained = (sdk / "build/yocto/xuantie-build/xuantie/tmp-glibc/work/k230_nano3s-oe-linux"
                / "u-boot-k230/1_2025.07-r0/git")
    stage = tmp_path / "edited"
    common = stage / "board/canaan/common"
    common.mkdir(parents=True)
    # Verify the submodule and the SDK patch which creates k230_img.c.
    tree = subprocess.check_output(["git", "-C", sdk, "ls-tree", builder.SDK_REVISION,
                                    "bootloader/u-boot"], text=True)
    assert tree.split()[2] == UBOOT_REV
    srcs = ["arch/riscv/cpu/start.S", "arch/riscv/lib/asm-offsets.c", "arch/riscv/include/asm/global_data.h"]
    for name in srcs:
        dest = stage / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(subprocess.check_output(["git", "-C", sdk / "bootloader/u-boot",
                                                 "show", f"{UBOOT_REV}:{name}"]))
    sdk_patch = "product/k230/common/recipes-bsp/u-boot/files/0007-board-canaan-add-k230-common-board.patch"
    body = subprocess.check_output(["git", "-C", sdk, "show", f"{builder.SDK_REVISION}:{sdk_patch}"], text=True)
    name = "board/canaan/common/k230_img.c"
    section = body.split("+++ b/" + name + "\n", 1)[1].split("\ndiff --git ", 1)[0]
    (stage / name).write_text("".join(line[1:] + "\n" for line in section.splitlines() if line.startswith("+")))
    subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i", PATCH], cwd=stage, check=True)

    # The host program uses libfdt's real builder and parser. An injected stale
    # property, fallback to B, absent SPL evidence and unknown offsets are distinct cases.
    host = tmp_path / "check-fdt"
    subprocess.run(["cc", "-std=c11", "-O2", "-UNDEBUG", f"-I{common}", f"-I{retained}/scripts/dtc/libfdt",
                    SCRIPTS / "fixtures/nano3s_boot_slots.c", "-l:libfdt.so.1", "-o", host], check=True)
    subprocess.run([host], cwd=tmp_path, check=True)

    # Use the native producer's generated Nano board config and public headers,
    # never its compiled objects. Compile into this test's fresh directory.
    cc = sdk / "build/yocto/riscv-toolchain-gcc/bin/riscv64-linux-gcc"
    builtins = subprocess.check_output([cc, "-print-file-name=include"], text=True).strip()
    flags = [cc, "-nostdinc", "-isystem", builtins, "-D__KERNEL__", "-D__UBOOT__", "-fno-builtin",
             "-march=rv64imafdc_zicsr_zifencei", "-mabi=lp64d", "-mcmodel=medlow", "-ffreestanding",
             f"-I{stage}/arch/riscv/include", f"-I{retained}/include", f"-I{retained}/arch/riscv/include",
             f"-I{retained}/dts/upstream/include", f"-I{retained}/arch/riscv/cpu/k230",
             f"-I{retained}/board/canaan/common", "-include", retained / "include/linux/kconfig.h"]
    for profile, extra in (("uboot", []), ("spl", ["-DCONFIG_SPL_BUILD", "-DCONFIG_XPL_BUILD"])):
        out = tmp_path / profile
        out.mkdir()
        generated = out / "generated"
        generated.mkdir()
        extra = [f"-I{out}", *extra]
        # The witness grows arch_global_data. Regenerate both sets of offsets
        # using the actual Kbuild inputs before checking the size assertion.
        for header, inputs in (("generic-asm-offsets", retained / "lib/asm-offsets.c"),
                               ("asm-offsets", stage / srcs[1])):
            output = out / (header + ".s")
            subprocess.run([*flags, *extra, "-DDO_DEPS_ONLY", "-S", inputs, "-o", output], check=True)
            definitions = re.findall(r"->(\w+)\s+[$#]?(-?\d+)\b", output.read_text())
            assert definitions
            (generated / (header + ".h")).write_text("".join(f"#define {k} {v}\n" for k, v in definitions))
        subprocess.run([flags[0], *extra, *flags[1:], "-D__ASSEMBLY__", "-c", stage / srcs[0],
                        "-o", out / "start.o"], check=True)
        subprocess.run([flags[0], *extra, *flags[1:], "-include", retained / "arch/riscv/cpu/k230/k230_compat.h",
                        "-Wno-int-conversion", "-Wno-incompatible-pointer-types",
                        "-Wno-implicit-function-declaration", "-c", common / "k230_img.c",
                        "-o", out / "image.o"], check=True)
    emit_report("boot-slots", {"patch_sha256": builder.sha256_file(PATCH), "uboot_revision": UBOOT_REV,
                               "sdk_revision": builder.SDK_REVISION,
                               "host_libfdt": "fallback, unknown, non-NAND, stale, missing chosen",
                               "objects": {str(p.relative_to(tmp_path)): builder.sha256_file(p)
                                           for p in sorted(tmp_path.glob("*/*.o"))},
                               "whole_boot": "U"})
