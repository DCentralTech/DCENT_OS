#!/usr/bin/env python3
"""Prepare the held AM2 FPGA payload and a hash-checked U-Boot load sequence."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

BITSTREAM_SHA256 = "4e2f7a0bb5d65b8f7ad43bea1290c8646c5f7b49321c768418bdfdc9e04afe22"
BITSTREAM_SIZE = 2_083_859
# Braiins AM2 SYSTEM_BM.BIT.GZ is pinned as compressed bytes in
# native_zynq_sd/boot_assets.py. The digest below covers the decompressed .bit.
# Select this fabric for an S19 image only by the literal am2-s19-hydro
# target. Never infer it from S19 family membership or the Hydro model name.
# The 119-byte .bit header declares 2,083,740 bytes whose word-swapped
# configuration is byte-identical to S19 Hydro BOOT.bin's PL partition,
# apart from its final four-byte boot padding word. See hydro-transport.md.
S19_HYDRO_BOARD_TARGET = "am2-s19-hydro"
S19_HYDRO_BOARD_NAME = "HHB28601"
S19_HYDRO_STOCK_PROFILE = "s19-hydro-stock"
S19_HYDRO_BITSTREAM_SHA256 = "927a635c212dfa5b37e0103435eb325cf6a3fc45f1da30b58fb600e6c0c3f89e"
S19_HYDRO_BITSTREAM_SIZE = 2_083_859
HASH_ADDRESS = 0x01F00000
S17_STOCK_RECOVERY_TARGETS = frozenset({"am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus"})


def bitstream_identity(board_target: str = "") -> tuple[str, int]:
    """Select a packaging identity, never issue a live register capability."""
    if board_target == S19_HYDRO_BOARD_TARGET:
        return S19_HYDRO_BITSTREAM_SHA256, S19_HYDRO_BITSTREAM_SIZE
    return BITSTREAM_SHA256, BITSTREAM_SIZE


def boot_environment(board_target: str = "") -> dict[str, str]:
    bitstream_sha256, bitstream_size = bitstream_identity(board_target)
    digest = bytes.fromhex(bitstream_sha256)
    writes = " && ".join(
        f"mw.l 0x{HASH_ADDRESS + offset:x} 0x{int.from_bytes(digest[offset:offset + 4], 'little'):08x} 1"
        for offset in range(0, 32, 4)
    )
    env = {
        # fdt get addr returns the address of the property, not an interpreted
        # integer. Compare all 32 bytes against the admitted digest in RAM.
        "dcent_fpga_hash_pin": writes,
        "bm_load_bitstream": (
            "setenv verify yes && load mmc 0 ${bm_bitstream_load_addr} am2-fabric.itb"
            " && fdt addr ${bm_bitstream_load_addr}"
            " && fdt get value dcent_hash_algo /images/system-bit/hash-1 algo"
            " && test x${dcent_hash_algo} = xsha256"
            " && fdt get size dcent_hash_size /images/system-bit/hash-1 value"
            " && itest ${dcent_hash_size} == 0x20"
            " && fdt get addr dcent_hash_addr /images/system-bit/hash-1 value"
            " && run dcent_fpga_hash_pin"
            " && cmp.b ${dcent_hash_addr} 0x1f00000 0x20"
            # imxtract performs fit_image_verify with verify=yes before copying.
            " && imxtract ${bm_bitstream_load_addr} system-bit ${bm_bitstream_addr}"
            f" && itest ${{filesize}} == 0x{bitstream_size:x}"
            " && fpga loadb 0 ${bm_bitstream_addr} ${filesize}"
        ),
        "bm_set_bootargs": (
            # panic=5 (RESCUE-PHASE-1, 2026-11-05): a panicking DCENT kernel
            # reboots in 5 s so the next U-Boot pass re-enters the ladder
            # (OTA2-RESCUE-DESIGN §3.1(a)). Applies to the kernels WE boot;
            # the stock-recovery bootargs in dcent_stock_boot keep the held
            # donor shape untouched.
            "setenv bootargs mem=228M console=ttyPS0,115200 root=/dev/mmcblk0p2"
            " rootfstype=squashfs ro rootwait earlyprintk panic=5"
            " dcent.fpga_load_completed=${dcent_fpga_load_completed}"
            f" dcent.fpga_sha256={bitstream_sha256}"
        ),
        "dcent_sd_boot": (
            "setenv dcent_fpga_load_completed 0;"
            " if run bm_load_bitstream; then setenv dcent_fpga_load_completed 1;"
            " echo Exact AM2 FPGA programmed; else echo AM2 FPGA load failed; fi;"
            " run bm_load_sd_images && run bm_set_bootargs"
            " && bootm ${bm_kernel_addr} - ${bm_devicetree_addr}"
        ),
    }
    if board_target == S19_HYDRO_BOARD_TARGET:
        # Load completion is still set only after the actual checked loadb.
        # The separate early-boot observer joins these exact source/profile
        # fields to prog_done and the current kernel boot, not a model alias.
        env["bm_set_bootargs"] += (
            f" dcent.fpga_profile={S19_HYDRO_STOCK_PROFILE}"
            f" dcent.fpga_board_target={S19_HYDRO_BOARD_TARGET}"
            f" dcent.fpga_board_name={S19_HYDRO_BOARD_NAME}"
        )
    # This is the exact fixed-offset S17 stock read tuple in the held Braiins
    # am2-s17 donor uEnv. It is NOT the distinct dual-UBI .139 NAND layout.
    # Never apply its fixed NAND recovery tuple to an S19-family image.
    env.update({
        "dcent_stock_layout": "s17-legacy" if board_target in S17_STOCK_RECOVERY_TARGETS else "unqualified",
        "dcent_boot_stop": "echo DCENT_OS boot stopped - remove SD and restore NAND boot selection; while true; do sleep 1; done",
        "dcent_stock_images": (
            "nand read 0x2000000 0x2000000 0x800000"
            " && nand read 0x3000000 0x1a00000 0x20000"
            " && nand read 0x4000000 0x2800000 0x2000000"
            " && iminfo 0x2000000 && iminfo 0x4000000 && fdt addr 0x3000000"
        ),
        "dcent_stock_fabric": (
            "load mmc 0:1 0x1000000 system_bm.bit.gz"
            " && unzip 0x1000000 0x1800000 && fpga loadb 0 0x1800000 ${filesize}"
        ),
        "dcent_stock_boot": (
            "if test x${dcent_stock_layout} = xs17-legacy; then"
            " echo Trying held S17 legacy stock NAND layout;"
            " if run dcent_stock_images && run dcent_stock_fabric"
            " && setenv bootargs mem=240M console=ttyPS0,115200 ramdisk_size=33554432 root=/dev/ram rw earlyprintk;"
            " then bootm 0x2000000 0x4000000 0x3000000; fi;"
            " else echo Stock recovery layout is not qualified for this image; fi; run dcent_boot_stop"
        ),
        # fatsize success tests existence, including a zero-byte file. The
        # vendor's additional size>0/fatwrite turns its own flag into a one-shot;
        # ours deliberately remains set until the operator removes it.
        "sd_uenvcmd": (
            "if fatsize mmc 0:1 boot_stock; then run dcent_stock_boot;"
            " else run dcent_sd_boot; fi; run dcent_boot_stop"
        ),
        "uenvcmd": (
            "if fatsize mmc 0:1 boot_stock; then run dcent_stock_boot;"
            " else load mmc 0 0x3FFFFC0 u-boot.img"
            " && dcache flush && icache flush && go 0x4000000; fi; run dcent_boot_stop"
        ),
    })
    return env


def compose_environment(original: bytes, board_target: str = "") -> bytes:
    """Render current boot policy from a caller-admitted AM2 input tuple.

    Pure transform; callers admitting retained inputs still check their exact
    legacy/current hashes before calling. Sorting makes the result independent
    of prior helper ordering and preserves no stale comment promises.
    """
    values = {}
    for line in original.decode("utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or key in values:
            raise ValueError("unique AM2 boot environment keys required")
        values[key] = value
    for name in ("bm_load_bitstream", "bm_set_bootargs", "sd_uenvcmd"):
        if name not in values:
            raise ValueError(f"expected exactly one {name} in the AM2 boot environment")
    values.update(boot_environment(board_target))
    header = (
        "# DCENT_OS AM2 SD boot; current recovery/cache policy (2026-11-04).\n"
        "# Card SPL/Braiins 2016.03 runs sd_uenvcmd. Older stock loaders may run\n"
        "# uenvcmd; held .139/2016.03 imports it but never executes it. Stock\n"
        "# NAND entry therefore depends on its existing sd_boot gate/boot selection;\n"
        "# this card does not change persistent environment or install NAND.\n"
        "# boot_stock (empty or nonempty) requests stock and stays set until removed.\n"
        "# Only S17-family images carry the donor's legacy stock-offset recovery;\n"
        "# dual-UBI/S19 stock recovery is unqualified. A failed stock request stops\n"
        "# before DCENT boot. Primary revert: power off, remove card, select NAND.\n"
    )
    return (header + "".join(name + "=" + values[name] + "\n" for name in sorted(values))).encode("utf-8")


# Exact held AM2 dual-UBI geometry, independent of the selected firmware slot.
NAND_MTDPARTS = (
    "mtdparts=pl35x-nand:8m(boot),12m(boot-failover),2m(fpga1),2m(fpga2),"
    "512k(uboot_env),512k(miner_cfg),87m(recovery),57m(firmware1),"
    "57m(firmware2),30m(factory)"
)


def nand_boot_environment(firmware: int, vendor_nandboot: str) -> dict[str, str]:
    """Produce the boot tuple committed with an inactive-slot FPGA FIT.

    The caller preserves and verifies every changed/deleted environment key,
    the exact firmware/FPGA partition pair and the original NAND boot command.
    This function never reads a device or changes a boot environment. The
    commands use the held AM2 v2016.03 U-Boot ABI. The three FCLK writes are
    the exact existing cold-boot sequence in s19j-am2-139/uboot_env.txt.
    """
    if type(firmware) is not int or firmware not in (1, 2):
        raise ValueError("NAND firmware must be exact slot 1 or 2")
    if (not vendor_nandboot or len(vendor_nandboot) > 8192
            or any(c in vendor_nandboot for c in "\r\n\0")
            or "dcent_" in vendor_nandboot):
        raise ValueError("original vendor NAND boot command required; no nested transition")
    env = boot_environment()
    load = env["bm_load_bitstream"].replace(
        "load mmc 0 ${bm_bitstream_load_addr} am2-fabric.itb",
        f"nand read 0x01000000 fpga{firmware} 0x200000",
    ).replace("${bm_bitstream_load_addr}", "0x01000000").replace(
        "${bm_bitstream_addr}", "0x01800000"
    )
    previous = 3 - firmware
    mtd = 6 + firmware
    return {
        "dcent_native_slot": str(firmware),
        "dcent_vendor_nandboot": vendor_nandboot,
        "dcent_fpga_hash_pin": env["dcent_fpga_hash_pin"],
        "dcent_fpga_load": load,
        "dcent_nand_fallback": (
            f"setenv firmware {previous} && setenv upgrade_stage && setenv first_boot"
            " && saveenv && run dcent_vendor_nandboot"
        ),
        "dcent_nandboot": (
            # A prior failed kernel boot invokes the existing auto_recovery
            # before another native boot. FPGA/kernel load failure falls back
            # immediately to the preserved active vendor image. panic=5
            # (RESCUE-PHASE-1) closes the kernel-hang class: a panicking
            # trial kernel resets into the ladder instead of freezing.
            "run auto_recovery;"
            f" if test x${{firmware}} = x{firmware}"
            " && mw.l 0xF8000008 0x0000DF0D"
            " && mw.l 0xF8000170 0x00400400"
            " && mw.l 0xF8000004 0x0000767B"
            " && run dcent_fpga_load"
            f' && setenv bootargs "console=ttyPS0,115200 noinitrd ubi.mtd={mtd}'
            " ubi.block=0,1 root=/dev/ubiblock0_1 ro rootfstype=squashfs rootwait"
            f" {NAND_MTDPARTS} earlyprintk panic=5"
            f" dcent.fpga_load_completed=1"
            f' dcent.fpga_sha256={BITSTREAM_SHA256}"'
            f" && ubi part firmware{firmware} && ubi read 0x02000000 kernel;"
            " then bootm 0x02000000; fi; run dcent_nand_fallback"
        ),
        "nandboot": (
            f"if test x${{firmware}} = x{firmware}; then run dcent_nandboot;"
            " else run dcent_vendor_nandboot; fi"
        ),
    }


def prepare(bitstream_gzip: Path, output_dir: Path, uenv: Path, mkimage: str, board_target: str = "") -> Path:
    # Compression and mkimage are host packaging dependencies. The installed
    # native OTA consumer imports only the pure boot-command producers.
    import gzip
    import subprocess

    bitstream_sha256, bitstream_size = bitstream_identity(board_target)
    with gzip.open(bitstream_gzip, "rb") as source:
        bitstream = source.read(bitstream_size + 1)
    if len(bitstream) != bitstream_size or hashlib.sha256(bitstream).hexdigest() != bitstream_sha256:
        raise ValueError("AM2 FPGA payload does not match the admitted uncompressed donor")
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "am2-system.bit").write_bytes(bitstream)
    its = output_dir / "am2-fabric.its"
    description = (
        "S19 Hydro HHB28601 stock fabric"
        if board_target == S19_HYDRO_BOARD_TARGET else "Braiins AM2 S17 fabric"
    )
    its.write_text(
        '/dts-v1/;\n/ { description = "DCENT AM2 exact FPGA"; #address-cells = <1>;\n'
        f' images {{ system-bit {{ description = "{description}";\n'
        ' data = /incbin/("am2-system.bit"); type = "firmware"; arch = "arm";\n'
        ' compression = "none"; hash-1 { algo = "sha256"; }; }; }; };\n',
        encoding="utf-8",
    )
    fit = output_dir / "am2-fabric.itb"
    subprocess.run([mkimage, "-f", its.name, fit.name], cwd=output_dir, check=True)
    uenv.write_bytes(compose_environment(uenv.read_bytes(), board_target))
    return fit


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bitstream-gzip", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--uenv", type=Path, required=True)
    parser.add_argument("--mkimage", default="mkimage")
    parser.add_argument("--board-target", default="")
    args = parser.parse_args()
    prepare(args.bitstream_gzip, args.output_dir, args.uenv, args.mkimage, args.board_target)
    if args.board_target == S19_HYDRO_BOARD_TARGET:
        print("S19 Hydro loads the FPGA fabric from SD at each boot. Power loss clears the fabric configuration.")


if __name__ == "__main__":
    main()
