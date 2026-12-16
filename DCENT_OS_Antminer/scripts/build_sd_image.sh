#!/bin/bash
#
# build_sd_image.sh -- Build DCENTos SD card boot image for Antminer S9 (Zynq-7010)
# D-Central Technologies, 2026
#
# This script creates a bootable SD card image using:
#   - BraiinsOS boot chain: kernel 4.4.92, FPGA bitstream, device tree
#   - Our DCENTos rootfs: built by Buildroot (ext2.gz or squashfs)
#
# WHY SD card boot instead of NAND flash:
#   - Non-destructive: NAND is never modified, zero brick risk
#   - Fast iteration: rebuild rootfs, copy to SD, reboot (~60s cycle)
#   - Reversible: remove SD card and boot stock/BraiinsOS from NAND
#   - Perfect for the research firmware development phase
#
# WHY BraiinsOS kernel (4.4.92) instead of stock (3.14.0-xilinx):
#   - UIO support eliminates all kernel module dependencies
#   - Kernel, FPGA bitstream, and DTB are a matched, proven set
#   - No bitmain_axi.ko or fpga_mem_driver.ko needed
#
# Two modes (am1 route):
#   Default: standalone SD boot -- current primary S9 tester/development path
#     Files: BOOT.BIN, uEnv.txt, system.bit, uImage, devicetree.dtb, uramdisk.image.gz (FAT32 SD card)
#     Requires: JP4 jumper moved to SD boot position
#
#   --piggyback: BraiinsOS compatibility path -- requires BraiinsOS on NAND
#     Files: uEnv.txt, system.bit, uImage, devicetree.dtb, uramdisk.image.gz (FAT32 SD card)
#     Enable: ssh root@<ip> 'fw_setenv sd_boot yes'
#
# AM2 ROUTE (wave-13 sd-zynq lane, 2026-10-15) — the X17/X19 Zynq SD install
# rail. Selected with DCENTOS_AM2_BOARD_TARGET=am2-s17p|am2-s19|am2-t19
# (see "Phase A0" below). Product: the am2 three-partition native SD geometry
# proven by emu-twin/qemu/make_boot_{s17,s19,am2}.sh and shipped as
# DCENTOS_XIL2_S17/XIL3_S19 (209 MiB: p1 96 MiB FAT32 boot @1 MiB with the
# ten pinned donor boot files, p2 RAW squashfs root @97 MiB, p3 ext4 /data
# @145 MiB) — the same layout the control-board atlas registers for the
# xilinx-zynq-7007s-am2 carrier (BootMedia::NandWithSd, SD-swap channel).
# The am2 route REQUIRES --disk-image (the raw-squashfs p2 cannot be staged
# file-by-file onto a FAT card by hand).
#
# AM2 MODES (wave-14 sd-piggyback-swap lane, 2026-10-15) — the S9
# standalone/piggyback pair generalized to am2. Exact admitted boot inputs
# receive the current target-scoped uEnv policy. Modes share both entry keys
# (resident execution remains vintage dependent) and differ in the
# FAT file set, the manifest target/mode and the signer policy — exactly
# the S9 law where piggyback omits only BOOT.BIN:
#   default / --standalone  (target am2-<t>-sd): the wave-13 product
#     unchanged — all ten pinned files, both uEnv entries.
#   --sd-swap  (target am2-<t>-sd-swap): the atlas sd-swap channel product
#     (BootRailDesc xilinx-zynq-7007s-am2: boot order SD-card-via-jumper
#     first). All ten pinned files incl. boot.bin + u-boot.img: the card is
#     self-sufficient (own SPL chain via sd_uenvcmd) AND the uenvcmd
#     stock-chain entry stays live on the same card. Swap = boot selection
#     to SD; card out + selection back = stock.
#   --piggyback  (target am2-<t>-sd-piggyback): the stock-NAND-coexistence
#     card. NINE files — boot.bin is NOT written (on a NAND-strapped unit
#     the BootROM never reads it; the stock NAND u-boot provides SPL+U-Boot
#     and chain-loads the card via the pinned uenvcmd: load u-boot.img &&
#     go 0x4000000 — ZERO NAND writes, not even the S9 piggyback's
#     fw_setenv env flip). Requires an intact stock/BraiinsOS u-boot on
#     NAND; revert = power off, pull the card.
#
# Usage:
#   ./build_sd_image.sh                # standalone SD boot (default, am1)
#   ./build_sd_image.sh --piggyback    # BraiinsOS compatibility mode (am1)
#   ./build_sd_image.sh --standalone   # explicit standalone mode (am1)
#   ./build_sd_image.sh --sd-swap      # am2 sd-swap channel mode (am2 only)
#   ./build_sd_image.sh --disk-image   # Also create .img file with partition table
#   ./build_sd_image.sh --help
#
# Environment:
#   SOURCE_DATE_EPOCH=<unix-seconds>   Deterministic mode (see the determinism
#                                      contract below). Unset = historical
#                                      build-clock behavior (default).
#
# DETERMINISM CONTRACT (SOURCE_DATE_EPOCH, added 2026-10-13):
#   Set SOURCE_DATE_EPOCH=<unix-seconds> in the environment for byte-
#   reproducible artifacts (two builds from identical inputs -> identical
#   bytes). When set:
#     - uImage / uramdisk.image.gz: mkimage honors SOURCE_DATE_EPOCH natively
#       (verified on host u-boot-tools 2025.10 AND the pinned
#       toolchain-cache u-boot 2026.04 mkimage) -> ih_time == the epoch, so
#       the 64-byte headers (time + dependent header CRC) are stable.
#     - dcentos-sd.img: the MBR disk id is pinned via sfdisk `label-id:` and
#       the FAT32 volume id via `mkfs.vfat -i` (both = epoch mod 2^32, hex);
#       FAT directory-entry times are stamped by mcopy from
#       SOURCE_DATE_EPOCH with TZ=UTC (mtools converts in local time
#       otherwise); the mkfs.vfat volume-label entry is pinned by
#       --invariant (fixed dosfstools sentinel 2015-03-14 09:26:52 -- NOT
#       epoch-derived, only constant). The root/loop assembly path is
#       bypassed in this mode (mount+cp embeds the kernel wall clock in FAT
#       entries and cannot be pinned with tool options); the portable mtools
#       path is used instead, so root and non-root builds agree byte-for-byte.
#     - manifest.json created_utc and BUILD_INFO.txt build date derive from
#       the epoch (the metadata then matches the bytes embedded in the image).
#   What it does NOT cover: the manifest remains the per-build custody record
#   (it binds image_sha256); content hashes are the inputs' hashes; gzip is
#   already `-n` (no name/timestamp) in BOTH modes; BOOT.BIN / system.bit /
#   devicetree.dtb are pure copies of pinned inputs in both modes.
#   Unset (default): exactly the historical behavior -- build-clock
#   timestamps and per-run random MBR/FAT ids. (faketime is NOT used; every
#   pin is a stock tool option or a documented derived value.)
#
# Prerequisites:
#   - Extracted BraiinsOS boot components in extractions/s9/
#     (run: firmware/scripts/extract_boot_components.sh <braiins_miner_ip>)
#   - Built DCENTos rootfs (run: make in firmware/)
#   - Host tools: mkimage, dumpimage (from u-boot-tools), gzip
#   - For --disk-image: mkfs.vfat, sfdisk (from dosfstools, util-linux)
#   - For --disk-image + SOURCE_DATE_EPOCH: dosfstools >= 4.2 (mkfs.vfat
#     --invariant) and mtools (mcopy), regardless of uid
#
#   AM2 route additionally:
#   - DCENTOS_AM2_BOOT_INPUTS=<dir>: the ten staged am2 boot files (the
#     stage_am2_sd_artifacts.py / prepare_release_am2_boot.py output set),
#     donor-pin verified (see Phase A1) with an explicit lab escape
#   - DCENTOS_AM2_ROOTFS=<squashfs> (or firmware/buildroot/output/images/
#     rootfs.squashfs from an am2 defconfig build): the COMPLETE am2 rootfs
#     (squashfs IS p2; the builder never mutates it)
#   - Host tools: mkfs.vfat, sfdisk, mcopy, mke2fs, e2fsck
#
# AM2 DETERMINISM (extends the SOURCE_DATE_EPOCH contract above to the new
# image class): the ten boot inputs are pinned copies (uImage embeds the
# fixed KERNEL_TIMESTAMP 1788821087 — no mkimage run), so the only
# time-derived bytes are the FAT (volume id + directory times), the ext4
# /data (superblock times) and the MBR disk id. In SOURCE_DATE_EPOCH mode:
#   - FAT: mkfs.vfat -i <epoch-id> + --invariant, mcopy under SDE + TZ=UTC
#     (the am1 law, unchanged)
#   - ext4 /data: E2FSPROGS_FAKE_TIME=$SOURCE_DATE_EPOCH (plus the native
#     SDE support of e2fsprogs >= 1.47), UUID + hash_seed pinned per target
#     (the release_native_sd.py data-partition recipe)
#   - MBR disk id: sfdisk label-id = epoch low-32 (the am1 law)
#   - manifest created_utc derives from the epoch
#   Unset: exactly the historical build-clock behavior.
#

set -euo pipefail

# =============================================================================
# Configuration
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIRMWARE_DIR="$(dirname "$SCRIPT_DIR")"
PROJECT_ROOT="$(dirname "$FIRMWARE_DIR")"
WORKSPACE_ROOT="$(dirname "$PROJECT_ROOT")"
EXTRACTIONS_DIR="$PROJECT_ROOT/extractions/s9"
BUILDROOT_OUTPUT="${DCENTOS_BUILDROOT_IMAGES:-$FIRMWARE_DIR/buildroot/output/images}"
SD_OUTPUT_DIR="${DCENTOS_SD_OUTPUT_DIR:-$BUILDROOT_OUTPUT/sd_card}"
S9_BOARD_TARGET="${DCENTOS_S9_BOARD_TARGET:-am1-s9}"

# Fallback extraction location used by this workspace today
KB_EXTRACTIONS_DIR="$WORKSPACE_ROOT/vendor-inputs/extractions/s9"

# FIT image input files (extracted from BraiinsOS recovery FIT)
RECOVERY_FIT="$EXTRACTIONS_DIR/mtd6_recovery.bin"
FPGA_BITSTREAM="$EXTRACTIONS_DIR/mtd2_fpga1.bin"
DEVICE_TREE="$EXTRACTIONS_DIR/s9_devicetree.dtb"
EXTRACTED_KERNEL="$EXTRACTIONS_DIR/kernel.bin"

# For standalone BOOT.BIN (default standalone path)
# Prefer the proven BraiinsOS SD recovery BOOT.BIN (~2.5 MB, contains FSBL+FPGA+U-Boot).
# The trimmed-mtd0 approach (FSBL-only, ~79 KB) does NOT work for SD boot because
# the Zynq BootROM loads FSBL from BOOT.BIN, but FSBL cannot chain-load U-Boot
# without it being embedded in the same boot image.
SD_RECOVERY_BOOTBIN="$EXTRACTIONS_DIR/sd_recovery_BOOT.BIN"
KB_SD_RECOVERY_BOOTBIN="$KB_EXTRACTIONS_DIR/sd_recovery_BOOT.BIN"
FSBL_IMAGE="$EXTRACTIONS_DIR/mtd0_boot.bin"
UBOOT_IMAGE="$EXTRACTIONS_DIR/mtd1_uboot.bin"

# Rootfs candidates (Buildroot names ext2/ext3/ext4 output rootfs.ext2).
ROOTFS_EXT2_GZ="$BUILDROOT_OUTPUT/rootfs.ext2.gz"
ROOTFS_SQUASHFS="$BUILDROOT_OUTPUT/rootfs.squashfs"
ROOTFS_FALLBACK_SQUASHFS="$FIRMWARE_DIR/dcentos_rootfs.squashfs"

ROOTFS_INPUT=""
ROOTFS_STAGE_NAME=""
ROOTFS_BOOTARGS_MODE=""
ROOTFS_FIT_COMPRESSION=""
ROOTFS_DESCRIPTION=""

# Zynq memory map (from BraiinsOS U-Boot env, verified)
KERNEL_LOAD_ADDR="0x00008000"
KERNEL_ENTRY_ADDR="0x00008000"
UBOOT_LOAD_ADDR="0x04000000"
UBOOT_ENTRY_ADDR="0x04000000"

# FSBL binary extraction offsets (verified from mtd0_boot.bin analysis)
# Magic 0x665599AA at 0x20, "XNLX" at 0x24, FSBL data at 0x8C0
FSBL_DATA_OFFSET=2240        # 0x8C0
FSBL_DATA_SIZE=79263         # 0x1359F

# U-Boot binary extraction (64-byte legacy image header)
UBOOT_HEADER_SIZE=64
UBOOT_DATA_SIZE=576788       # 0x8C914

# ARM zImage magic: 0x016F2818 at offset +0x24 from start of kernel.
# xxd prints the raw on-disk byte order, so the expected byte sequence is 18 28 6f 01.
ZIMAGE_MAGIC_OFFSET=36       # 0x24
ZIMAGE_MAGIC_RAW="18286f01"
ZIMAGE_MAGIC_VALUE="016f2818"

# SD card disk image size (only if --disk-image)
DISK_IMAGE_SIZE_MB=64

# Colors
RED='\033[1;31m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
CYAN='\033[1;36m'
BOLD='\033[1m'
NC='\033[0m'

info()    { echo -e "${GREEN}[INFO]${NC} $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }
header()  { echo -e "\n${CYAN}${BOLD}=== $* ===${NC}"; }

# Sidecar emission (wave-15 flash-tool lane, 2026-10-15): after a successful
# image build, emit the operator-verifiable `<image>.sha256` sidecar NEXT TO
# the output image. The manifest already binds image_sha256 (determinism +
# custody contract); the sidecar FILE is the operator-side verify contract
# consumed by tools/dcent-flash (sha256sum -c compatible: "<hash>  <name>").
# Pure addition: no existing output byte changes.
emit_sha256_sidecar() {
    # $1 = image file (must exist — callers run this only after a verified build)
    local img="$1"
    [ -f "$img" ] || error "sidecar emission: image not found: $img"
    sha256sum "$img" > "${img}.sha256"
    info "  sidecar: $(basename "${img}.sha256") (operator verify contract for dcent-flash)"
}

# =============================================================================
# Parse Arguments
# =============================================================================

STANDALONE=true
DISK_IMAGE=false
SD_SWAP=false

usage() {
    echo "Usage: $(basename "$0") [OPTIONS]"
    echo ""
    echo "Build a bootable SD card image for DCENTos on Antminer S9 (am1 route)"
    echo "or for the AM2 X17/X19 Zynq family (am2 route)."
    echo ""
    echo "Options:"
    echo "  --standalone    Explicitly select standalone SD boot (default; am1)"
    echo "  --piggyback     Select legacy BraiinsOS compatibility mode"
    echo "                  (am1: requires BraiinsOS on NAND; am2: the"
    echo "                  stock-NAND-coexistence card without boot.bin)"
    echo "  --sd-swap       Select the am2 sd-swap channel mode (am2 only:"
    echo "                  the atlas BootRailDesc xilinx-zynq-7007s-am2 boot"
    echo "                  order — SD-card-via-jumper; all ten pinned files,"
    echo "                  the card's own SPL chain + the stock chain entry)"
    echo "  --disk-image    Also create a raw .img file with partition table"
    echo "                  (can be flashed with dd, balenaEtcher, or Rufus)."
    echo "                  REQUIRED for the am2 route (raw-squashfs p2)."
    echo "  --help          Show this help message"
    echo ""
    echo "Environment (am1 route):"
    echo "  DCENTOS_S9_BOARD_TARGET=am1-s9|am1-s9i|am1-s9j"
    echo "  SOURCE_DATE_EPOCH=<unix-seconds>"
    echo "                  Deterministic mode: byte-reproducible artifacts"
    echo "                  (fixed uImage/uramdisk/FAT timestamps + fixed MBR/FAT"
    echo "                  ids). Unset (default) = build-clock timestamps."
    echo ""
    echo "Environment (am2 route — the X17/X19 Zynq SD install rail):"
    echo "  DCENTOS_AM2_BOARD_TARGET=am2-s17p|am2-s19|am2-t19"
    echo "                  Select the am2 route for this exact board target."
    echo "  DCENTOS_AM2_BOOT_INPUTS=<dir>"
    echo "                  The ten staged am2 boot files (donor-pin verified;"
    echo "                  DCENT_AM2_ALLOW_NONDONOR_BOOT_INPUTS=1 is the explicit"
    echo "                  lab escape)."
    echo "  DCENTOS_AM2_ROOTFS=<rootfs.squashfs>"
    echo "                  Complete am2 rootfs (squashfs IS partition 2)."
    echo "                  Default: Buildroot rootfs.squashfs."
    echo "  SOURCE_DATE_EPOCH applies to this route too (see header contract)."
    echo ""
    echo "am2 modes (all three share the donor-pinned uEnv; the difference is"
    echo "the FAT file set + the manifest/signer target):"
    echo "  default --standalone  -> am2-<t>-sd        (wave-13 product)"
    echo "  --sd-swap             -> am2-<t>-sd-swap   (all ten files)"
    echo "  --piggyback           -> am2-<t>-sd-piggyback (nine files, no"
    echo "                          boot.bin; stock NAND u-boot chain-loads the"
    echo "                          card via uenvcmd — zero NAND writes)"
    echo ""
    echo "Output: $SD_OUTPUT_DIR/"
    echo ""
    echo "Standalone SD boot (default):"
    echo "  1. Format SD card as FAT32"
    echo "  2. Copy BOOT.BIN, uEnv.txt, system.bit, uImage, devicetree.dtb, uramdisk.image.gz to SD root"
    echo "  3. Direct SD boot: move JP4 jumper to LEFT, insert SD card, power on"
    echo "     (NOTE: the old 'keep JP4 in NAND + insert SD' fallback does NOT work --"
    echo "      stock 2014.01 nandboot never reads the SD; use JP4-LEFT or piggyback below.)"
    echo ""
    echo "Piggyback compatibility mode (--piggyback, BraiinsOS-NAND S9 only):"
    echo "  1. Format SD card as FAT32"
    echo "  2. Copy uEnv.txt, system.bit, uImage, devicetree.dtb, uramdisk.image.gz to SD root"
    echo "  3. On miner: fw_setenv sd_boot yes"
    echo "  4. Insert SD card, reboot"
}

for arg in "$@"; do
    case "$arg" in
        --standalone)  STANDALONE=true ;;
        --piggyback)   STANDALONE=false ;;
        --sd-swap)     SD_SWAP=true ;;
        --disk-image)  DISK_IMAGE=true ;;
        --help|-h)     usage; exit 0 ;;
        *)             echo "Unknown option: $arg"; usage; exit 1 ;;
    esac
done

# =============================================================================
# Deterministic-build environment (SOURCE_DATE_EPOCH)
# =============================================================================
#
# Determinism comes from the ENVIRONMENT only (fixed timestamps + derived
# ids), never from tool changes: mkimage (uImage/uramdisk headers) and mcopy
# (FAT directory-entry times) both read SOURCE_DATE_EPOCH natively, sfdisk
# and mkfs.vfat get explicit ids. Validated fail-loud BEFORE any output is
# written so a typo can never produce a silently-nondeterministic build.
# Unset = exact historical behavior (see the determinism contract in the
# header comment).

SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-}"
DETERMINISTIC_DISK_ID=""
if [ -n "$SOURCE_DATE_EPOCH" ]; then
    case "$SOURCE_DATE_EPOCH" in
        *[!0-9]*|????????????????????*)
            error "SOURCE_DATE_EPOCH must be a non-negative integer (unix seconds), got: '$SOURCE_DATE_EPOCH'"
            ;;
    esac
    # One derived value pins BOTH the MBR disk id (sfdisk label-id) and the
    # FAT32 volume id (mkfs.vfat -i): the low 32 bits of the epoch, hex.
    # Readable (date -u -d @<epoch> explains it) and stable per epoch.
    DETERMINISTIC_DISK_ID=$(printf '%08x' "$((SOURCE_DATE_EPOCH & 0xFFFFFFFF))")
    # Re-export so the dependency is explicit (and survives a caller that set
    # the variable without exporting it): mkimage + mtools read it natively.
    export SOURCE_DATE_EPOCH
    # mtools stamps FAT times converting through LOCAL time; pin the zone so
    # root/non-root and host/TZ variants agree byte-for-byte.
    export TZ=UTC
    info "Deterministic mode: SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH (disk/fat id 0x$DETERMINISTIC_DISK_ID, TZ=UTC)"
fi

# =============================================================================
# AM2 ROUTE — the X17/X19 Zynq SD install rail (wave-13 sd-zynq lane)
# =============================================================================
#
# Board reality (verified per target against the control-board atlas,
# dcentrald-common/src/control_board_desc.rs): am2-s17p / am2-s19 / am2-t19
# are all served by `xilinx-zynq-7007s-am2` (Zynq-7007S, BootMedia::NandWithSd,
# SD-swap install channel). The partition/boot layout is the one proven by
# emu-twin/qemu/make_boot_s17.sh + make_boot_s19.sh (FAT boot partition at
# 1 MiB carrying uImage/devicetree.dtb/uEnv.txt/system.bit.gz; squashfs root
# as raw p2; 209 MiB image == the shipped XIL2_S17/XIL3_S19 geometry) and by
# make_boot_am2.sh (the am2 capsule DTB/boot-input law). Per-target profiles
# (chips, data UUID, partitions) mirror native_zynq_sd/current_release.py —
# a unit test pins the bash tables to the python source of truth.
#
# The card's BraiinsOS SPL runs sd_uenvcmd. Stock-NAND entry depends on the
# resident loader: some older vintages run uenvcmd, while held .139/2016.03
# requires its existing sd_boot gate and runs only sd_uenvcmd. This
# builder ASSEMBLES deterministic media; it grants neither NAND writes nor
# physical qualification (manifest says so, same as the release composer).

AM2_BOARD_TARGET="${DCENTOS_AM2_BOARD_TARGET:-}"

if [ -n "$AM2_BOARD_TARGET" ]; then
    # ---- Phase A0: target + mode resolution -------------------------------
    case "$AM2_BOARD_TARGET" in
        am2-s17p)
            AM2_MODEL_NAME="S17 / S17 Pro"
            AM2_CHIP_CLASS="BM1397 (S17Hybrid runtime)"
            AM2_DATA_UUID="8b894379-3478-5f80-b4e8-3358aaf53076"
            ;;
        am2-s19)
            AM2_MODEL_NAME="S19 (classic)"
            AM2_CHIP_CLASS="BM1398 (Serial native runtime)"
            AM2_DATA_UUID="55c9d40f-7bac-5346-8046-57a8f661ac61"
            ;;
        am2-t19)
            AM2_MODEL_NAME="T19"
            AM2_CHIP_CLASS="BM1398 (Serial native runtime)"
            AM2_DATA_UUID="32fa8733-adf1-5be8-b507-308647b63073"
            ;;
        *)
            error "Unsupported AM2 SD board target: $AM2_BOARD_TARGET (supported: am2-s17p, am2-s19, am2-t19 — each verified against the control-board atlas xilinx-zynq-7007s-am2 row)"
            ;;
    esac
    if [ -n "${DCENTOS_S9_BOARD_TARGET:-}" ] && [ "$S9_BOARD_TARGET" != "am1-s9" ]; then
        error "Ambiguous board targets: DCENTOS_S9_BOARD_TARGET=$S9_BOARD_TARGET and DCENTOS_AM2_BOARD_TARGET=$AM2_BOARD_TARGET are both set. Pick one route."
    fi
    # ---- am2 mode resolution (wave-14 sd-piggyback-swap) ------------------
    # Modes admit exact legacy/current uEnv input bytes and render the current
    # target-scoped SD recovery policy; they differ in the FAT file set,
    # the manifest target/mode and the signer policy — the S9 BOOT.BIN law.
    if $SD_SWAP && ! $STANDALONE; then
        error "Contradictory am2 mode flags: --sd-swap and --piggyback select different products (sd-swap = the full self-sufficient card incl. boot.bin; piggyback = the stock-NAND-coexistence card without it). Pick one."
    fi
    if $SD_SWAP; then
        AM2_MODE="sd-swap"
        AM2_MODE_TARGET_SUFFIX="-sd-swap"
        AM2_OMIT_BOOTBIN=false
    elif ! $STANDALONE; then
        AM2_MODE="piggyback"
        AM2_MODE_TARGET_SUFFIX="-sd-piggyback"
        AM2_OMIT_BOOTBIN=true
    else
        # The wave-13 default product (byte-law back-compat; target <t>-sd).
        AM2_MODE="standalone"
        AM2_MODE_TARGET_SUFFIX="-sd"
        AM2_OMIT_BOOTBIN=false
    fi
    $DISK_IMAGE || error "The am2 route REQUIRES --disk-image: partition 2 is the RAW squashfs root, which cannot be staged file-by-file onto a FAT card by hand."

    # Fixed geometry (current_release.py law; pinned by unit test):
    #   209 MiB total; p1 FAT32 LBA 96 MiB @1 MiB (bootable), p2 Linux 48 MiB
    #   @97 MiB, p3 Linux (ext4 /data) 64 MiB @145 MiB.
    AM2_IMAGE_BYTES=219152384
    AM2_P1_START_SECT=2048
    AM2_P1_COUNT_SECT=196608
    AM2_P2_START_SECT=198656
    AM2_P2_COUNT_SECT=98304
    AM2_P3_START_SECT=296960
    AM2_P3_COUNT_SECT=131072
    AM2_BOOT_MB=96
    AM2_ROOT_MB=48
    AM2_DATA_MB=64

    # The ten exact donor boot pins (native_zynq_sd/boot_assets.py
    # AM2_BOOT_PINS — byte-identical table; pinned by unit test). Format:
    # name|bytes|sha256.
    AM2_BOOT_PIN_TABLE='
    am2-fabric.itb|2084351|21268da09d64ea193d492eef216cc81fb4de746bb13823918356c70f370afe98
    boot.bin|78039|60a60746f4c92d5493bfb6af36c02e3ac9574c46d5718bcb70106563b8e6c654
    devicetree.dtb|16454|51f4d224271b0e2bd4c1bf4f62f88373f50caaa5f184571817f32fa30841ff3b
    miner.btm|2048|a5443fbfebd548332e31e23576bdd62e5c6607724ed344d9b36d76a0e0a017ce
    miner.btm.sig|256|4e81c666b82a0096fff729b32e0bb93a47efc3d21cbc3bf6e3162ecd313d0533
    system.bit.gz|259234|7102a9f204a4be3edfbf2096f68e6a9b24b1a2845c8257e29563ce459a597c8b
    system_bm.bit.gz|365657|e2454a146c196b15bd59b59a1321a289109afefc80f7e7e587ef0e6c96ff5897
    u-boot.img|572780|af8a04e7b108f545eb029f97fb810296e05257425dae93657e5c9d6fa5868f6d
    uEnv.txt|3593|49af2524bee63171a56a11613ded71ff5780bfecc8f1dc0e2c85f9c8f98805f8
    uImage|2827808|1e33ef5177c93e62d50c965dd69552906c81ccc99e8a6e2ef489e59093d28b60
    '
    # Deterministic copy order (C-collation of the ten names; the FAT
    # directory-entry order is part of the reproducible-bytes contract —
    # the release composer sorts the same way).
    AM2_BOOT_FILES="am2-fabric.itb boot.bin devicetree.dtb miner.btm miner.btm.sig system.bit.gz system_bm.bit.gz u-boot.img uEnv.txt uImage"
    # Piggyback copies the same donor-parity set MINUS boot.bin (the S9
    # piggyback law): on a NAND-strapped unit the Zynq BootROM never reads
    # the card's boot.bin — the stock NAND u-boot provides SPL+U-Boot and
    # chain-loads the card via the pinned uenvcmd — so its absence is both
    # honest (the card cannot boot standalone) and the coexistence marker.
    # Same deterministic C-collation order of the reduced set.
    AM2_BOOT_FILES_PIGGYBACK="am2-fabric.itb devicetree.dtb miner.btm miner.btm.sig system.bit.gz system_bm.bit.gz u-boot.img uEnv.txt uImage"
    if [ "$AM2_MODE" = "piggyback" ]; then
        AM2_BOOT_FILES_IN_IMAGE="$AM2_BOOT_FILES_PIGGYBACK"
    else
        AM2_BOOT_FILES_IN_IMAGE="$AM2_BOOT_FILES"
    fi

    header "DCENTos AM2 SD Card Image Builder ($AM2_BOARD_TARGET)"
    echo "Board target:   $AM2_BOARD_TARGET ($AM2_MODEL_NAME, $AM2_CHIP_CLASS)"
    echo "Control board:  xilinx-zynq-7007s-am2 (atlas: nand+sd, sd-swap channel)"
    echo "Mode:           $AM2_MODE (target ${AM2_BOARD_TARGET}${AM2_MODE_TARGET_SUFFIX}; boot files: $(echo $AM2_BOOT_FILES_IN_IMAGE | wc -w) of the ten pinned)"
    echo "Disk image:     Yes (required — raw-squashfs p2)"
    echo "Deterministic:  $(if [ -n "$SOURCE_DATE_EPOCH" ]; then echo "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"; else echo "no (build clock)"; fi)"
    echo ""

    # ---- Phase A1: boot inputs (staged set + donor-pin custody) -----------
    AM2_BOOT_INPUTS="${DCENTOS_AM2_BOOT_INPUTS:-}"
    [ -n "$AM2_BOOT_INPUTS" ] || error "DCENTOS_AM2_BOOT_INPUTS is required for the am2 route: the ten staged am2 boot files (stage via scripts/stage_am2_sd_artifacts.py or reproduce via scripts/prepare_release_am2_boot.py from the admitted donor)."
    [ -d "$AM2_BOOT_INPUTS" ] || error "AM2 boot-inputs directory not found: $AM2_BOOT_INPUTS"

    MISSING_TOOLS=()
    for tool in mkfs.vfat sfdisk mcopy mke2fs e2fsck sha256sum dd cmp od; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            # mke2fs commonly lives in /usr/sbin outside a login PATH.
            if [ "$tool" = "mke2fs" ] && [ -x /usr/sbin/mke2fs ]; then
                continue
            fi
            MISSING_TOOLS+=("$tool")
        fi
    done
    [ ${#MISSING_TOOLS[@]} -eq 0 ] || error "Missing required tools for the am2 route:\n$(printf '  - %s\n' "${MISSING_TOOLS[@]}")\n\nInstall with:\n  sudo apt install dosfstools mtools e2fsprogs util-linux coreutils"

    info "Phase A1: verifying the ten staged AM2 boot inputs..."
    AM2_BOOT_INPUTS_DONOR_PINNED=true
    AM2_PIN_MISMATCHES=""
    while IFS='|' read -r pin_name pin_bytes pin_sha; do
        pin_name="${pin_name#"${pin_name%%[![:space:]]*}"}"   # ltrim
        pin_name="${pin_name%"${pin_name##*[![:space:]]}"}"   # rtrim
        [ -n "$pin_name" ] || continue
        pin_file="$AM2_BOOT_INPUTS/$pin_name"
        if [ ! -f "$pin_file" ]; then
            error "AM2 boot input missing: $pin_file\nThe am2 route requires the exact ten-file staged set (see scripts/stage_am2_sd_artifacts.py)."
        fi
        got_sha=$(sha256sum "$pin_file" | awk '{print $1}')
        got_bytes=$(stat -c%s "$pin_file" 2>/dev/null || stat -f%z "$pin_file")
        # Published predecessor media stays immutable. Its exact admitted uEnv
        # can seed a NEW image, which receives the current recovery policy.
        if [ "$pin_name" = "uEnv.txt" ] && [ "$got_bytes" = 4375 ] && \
            [ "$got_sha" = c88bd40cdb0bab27f68f927aa9a2a2e51c2c749321f1d98b15ed94ebd053f335 ]; then
            continue
        fi
        # RESCUE-PHASE-1 moved the S17 current pin (panic=5 in bm_set_bootargs:
        # 3584/a89bcf68… → 3592/2fb91625…); both the historical and the
        # current S17 predecessor outputs remain admissible seeds — the pure
        # render below recomputes recovery eligibility either way.
        if [ "$pin_name" = "uEnv.txt" ] && [ "$got_bytes" = 3584 ] && \
            [ "$got_sha" = a89bcf68421a2010c3e1c4a2737b3b892da797f30e110431de1a0e483e130a3a ]; then
            # The pure render below recomputes recovery eligibility from the
            # current image target; a prior S17 output cannot authorize S19.
            continue
        fi
        if [ "$pin_name" = "uEnv.txt" ] && [ "$got_bytes" = 3592 ] && \
            [ "$got_sha" = 2fb916257881546bb12142693451e48c3e1a5362171ffd4fdf305eeba3a9c1bf ]; then
            continue
        fi
        if [ "$got_bytes" != "$pin_bytes" ] || [ "$got_sha" != "$pin_sha" ]; then
            AM2_BOOT_INPUTS_DONOR_PINNED=false
            AM2_PIN_MISMATCHES="$AM2_PIN_MISMATCHES $pin_name"
        fi
    done <<< "$AM2_BOOT_PIN_TABLE"

    if [ "$AM2_BOOT_INPUTS_DONOR_PINNED" = "false" ]; then
        if [ "${DCENT_AM2_ALLOW_NONDONOR_BOOT_INPUTS:-0}" != "1" ]; then
            error "AM2 boot inputs do NOT match the pinned donor set (mismatched:$AM2_PIN_MISMATCHES).\nThe am2 SD install rail is built on the ten exact admitted donor components\n(native_zynq_sd/boot_assets.py AM2_BOOT_PINS). For a deliberate lab/experimental\nboot-input set ONLY, re-run with DCENT_AM2_ALLOW_NONDONOR_BOOT_INPUTS=1 (the\nmanifest then records boot_inputs_donor_pinned=false)."
        fi
        warn "LAB ESCAPE ACTIVE (DCENT_AM2_ALLOW_NONDONOR_BOOT_INPUTS=1): boot inputs do not match the donor pins (mismatched:$AM2_PIN_MISMATCHES). The image manifest records boot_inputs_donor_pinned=false — this is NOT a donor-custody-clean release-class card."
    else
        info "  all ten boot inputs match the pinned AM2 donor set (AM2_BOOT_PINS)"
    fi

    # Structural magic checks (independent of the pin outcome — even a lab
    # set must be structurally bootable).
    am2_expect_magic() {
        # $1 file, $2 expected first-bytes hex, $3 label
        got=$(od -An -tx1 -N $(( ${#2} / 2 )) "$1" 2>/dev/null | tr -d ' \n')
        [ "$got" = "$2" ] || error "AM2 boot input $3 has wrong magic: $1 (expected 0x$2, got 0x$got)"
    }
    am2_expect_magic "$AM2_BOOT_INPUTS/uImage"        "27051956" "uImage (legacy U-Boot header)"
    am2_expect_magic "$AM2_BOOT_INPUTS/devicetree.dtb" "d00dfeed" "devicetree.dtb (FDT magic)"
    am2_expect_magic "$AM2_BOOT_INPUTS/am2-fabric.itb" "d00dfeed" "am2-fabric.itb (FIT magic)"
    am2_expect_magic "$AM2_BOOT_INPUTS/system.bit.gz"  "1f8b"     "system.bit.gz (gzip)"
    am2_expect_magic "$AM2_BOOT_INPUTS/system_bm.bit.gz" "1f8b"   "system_bm.bit.gz (gzip)"
    info "  structural magic checks OK (uImage/FDT/FIT/gzip)"

    # ---- Phase A2: rootfs input (squashfs IS partition 2) ------------------
    info "Phase A2: resolving the AM2 rootfs (squashfs IS p2)..."
    AM2_ROOTFS="${DCENTOS_AM2_ROOTFS:-$BUILDROOT_OUTPUT/rootfs.squashfs}"
    if [ ! -f "$AM2_ROOTFS" ]; then
        error "No AM2 rootfs input found: $AM2_ROOTFS\nThe am2 route requires a COMPLETE am2 squashfs root (with /etc/dcentos/platform=zynq-bm3-am2 and\nthe exact board_target stamped — the builder never mutates the rootfs).\nBuild an am2 defconfig rootfs (Buildroot make) or pass DCENTOS_AM2_ROOTFS=<squashfs>.\n(The stale in-tree dcentos_rootfs.squashfs fallback is am1-era and is deliberately\nnot accepted here; the am1 ALLOW_STALE_ROOTFS escape stays am1-only.)"
    fi
    AM2_ROOTFS_MAGIC=$(od -An -tx1 -N 4 "$AM2_ROOTFS" 2>/dev/null | tr -d ' \n')
    [ "$AM2_ROOTFS_MAGIC" = "68737173" ] || error "AM2 rootfs input is not a squashfs (magic 'hsqs'): $AM2_ROOTFS"
    AM2_ROOTFS_BYTES=$(stat -c%s "$AM2_ROOTFS" 2>/dev/null || stat -f%z "$AM2_ROOTFS")
    AM2_ROOT_PART_BYTES=$((AM2_ROOT_MB * 1024 * 1024))
    [ "$AM2_ROOTFS_BYTES" -le "$AM2_ROOT_PART_BYTES" ] || error "AM2 rootfs ($AM2_ROOTFS_BYTES bytes) exceeds the ${AM2_ROOT_MB} MiB p2 partition ($AM2_ROOT_PART_BYTES bytes — the current_release.py layout law; the release composer enforces the same ceiling class)."
    info "  rootfs: $AM2_ROOTFS ($AM2_ROOTFS_BYTES bytes, raw p2 payload)"

    # ---- Phase A3: p1 FAT32 boot partition --------------------------------
    info "Phase A3: building the p1 FAT32 boot partition (${AM2_BOOT_MB} MiB)..."
    mkdir -p "$SD_OUTPUT_DIR"
    AM2_UENV_OUTPUT="$SD_OUTPUT_DIR/.am2-uEnv-current.txt"
    if [ "$AM2_BOOT_INPUTS_DONOR_PINNED" = true ]; then
        python3 - "$SCRIPT_DIR" "$AM2_BOOT_INPUTS/uEnv.txt" "$AM2_UENV_OUTPUT" "$AM2_BOARD_TARGET" <<'AM2_ENV_PY'
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from prepare_am2_fabric_boot import compose_environment
Path(sys.argv[3]).write_bytes(compose_environment(Path(sys.argv[2]).read_bytes(), sys.argv[4]))
AM2_ENV_PY
    else
        cp "$AM2_BOOT_INPUTS/uEnv.txt" "$AM2_UENV_OUTPUT"
    fi
    AM2_BOOTPART="$SD_OUTPUT_DIR/.am2-bootpart.fat"
    rm -f "$AM2_BOOTPART"
    dd if=/dev/zero of="$AM2_BOOTPART" bs=1M count="$AM2_BOOT_MB" 2>/dev/null
    if [ -n "$SOURCE_DATE_EPOCH" ]; then
        mkfs.vfat -F 32 -s 1 -n DCENTOS --invariant -i "$DETERMINISTIC_DISK_ID" "$AM2_BOOTPART" >/dev/null 2>&1
    else
        mkfs.vfat -F 32 -s 1 -n DCENTOS "$AM2_BOOTPART" >/dev/null 2>&1
    fi
    # Copy in the fixed deterministic order (the mode's file set; see
    # AM2_BOOT_FILES_IN_IMAGE). No `-m`: in SOURCE_DATE_EPOCH mode mcopy
    # stamps the FAT directory times from the exported epoch (with TZ=UTC —
    # the am1 law, verified by the wave-10 determinism lane); `-m` would
    # preserve the varying source mtimes instead.
    export MTOOLS_SKIP_CHECK=1
    for f in $AM2_BOOT_FILES_IN_IMAGE; do
        if [ "$f" = uEnv.txt ]; then
            mcopy -i "$AM2_BOOTPART" "$AM2_UENV_OUTPUT" "::$f"
        else
            mcopy -i "$AM2_BOOTPART" "$AM2_BOOT_INPUTS/$f" "::$f"
        fi
    done
    info "  copied the mode's pinned boot files in fixed order ($AM2_MODE: $(echo $AM2_BOOT_FILES_IN_IMAGE | wc -w) files)"
    if [ "$AM2_MODE" = "piggyback" ]; then
        # Fail-loud custody: boot.bin must NOT be in the FAT (the coexistence
        # marker). mdir exit status is checked; a stale/misnamed copy aborts.
        if mdir -i "$AM2_BOOTPART" :: 2>/dev/null | grep -q -i 'boot[.]bin'; then
            error "AM2 piggyback custody violation: boot.bin is present in the FAT (expected the nine-file set without the card SPL — the stock-NAND-coexistence law)."
        fi
        info "  piggyback law verified: no boot.bin on the card (resident NAND loader must already permit SD entry)"
    fi

    # ---- Phase A4: p3 ext4 /data partition --------------------------------
    info "Phase A4: building the p3 ext4 /data partition (${AM2_DATA_MB} MiB, uuid $AM2_DATA_UUID)..."
    AM2_DATAPART="$SD_OUTPUT_DIR/.am2-datapart.ext4"
    rm -f "$AM2_DATAPART"
    dd if=/dev/zero of="$AM2_DATAPART" bs=1M count="$AM2_DATA_MB" 2>/dev/null
    # mke2fs config mirroring native_zynq_sd/prepare_data.py MKFS_CONFIG (a unit
    # test pins the two equal): host mke2fs.conf differences must not leak into
    # the bytes. Feature/option set = the release_native_sd.py data recipe.
    AM2_MKE2FS_CONF="$SD_OUTPUT_DIR/.am2-mke2fs.conf"
    cat > "$AM2_MKE2FS_CONF" << 'MKE2FS_EOF'
[defaults]
    default_mntopts = acl,user_xattr
    enable_periodic_fsck = 0
    blocksize = 4096
    inode_size = 256
    inode_ratio = 16384
[fs_types]
    ext4 = {
        features = has_journal,extent,filetype,sparse_super,large_file,extra_isize
    }
    small = {
        inode_ratio = 4096
    }
MKE2FS_EOF
    AM2_MKE2FS_BIN="$(command -v mke2fs || echo /usr/sbin/mke2fs)"
    if [ -n "$SOURCE_DATE_EPOCH" ]; then
        # Both env names: e2fsprogs >= 1.47 gives SOURCE_DATE_EPOCH precedence,
        # E2FSPROGS_FAKE_TIME covers older trees (the release composer pins both).
        MKE2FS_CONFIG="$AM2_MKE2FS_CONF" E2FSPROGS_FAKE_TIME="$SOURCE_DATE_EPOCH" \
            "$AM2_MKE2FS_BIN" -q -F -t ext4 -b 4096 -I 256 -N 4096 -m 0 \
            -U "$AM2_DATA_UUID" -L DCENT_SD_DATA \
            -O none,has_journal,extent,filetype,sparse_super,large_file,extra_isize \
            -E "lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,nodiscard,hash_seed=$AM2_DATA_UUID" \
            "$AM2_DATAPART"
    else
        MKE2FS_CONFIG="$AM2_MKE2FS_CONF" \
            "$AM2_MKE2FS_BIN" -q -F -t ext4 -b 4096 -I 256 -N 4096 -m 0 \
            -U "$AM2_DATA_UUID" -L DCENT_SD_DATA \
            -O none,has_journal,extent,filetype,sparse_super,large_file,extra_isize \
            -E "lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,nodiscard,hash_seed=$AM2_DATA_UUID" \
            "$AM2_DATAPART"
    fi
    e2fsck -f -n "$AM2_DATAPART" >/dev/null 2>&1 || error "e2fsck -f -n failed on the freshly built /data partition (see $AM2_DATAPART)"
    info "  /data filesystem clean (e2fsck -f -n)"

    # ---- Phase A5: assemble the three-partition image ---------------------
    info "Phase A5: assembling dcentos-am2-sd.img (${AM2_IMAGE_BYTES} bytes, p1 FAT32 + p2 squashfs + p3 ext4)..."
    AM2_IMG="$SD_OUTPUT_DIR/dcentos-am2-sd.img"
    rm -f "$AM2_IMG"
    dd if=/dev/zero of="$AM2_IMG" bs=1M count=$((AM2_IMAGE_BYTES / 1048576)) 2>/dev/null
    if [ -n "$SOURCE_DATE_EPOCH" ]; then
        printf 'label: dos\nunit: sectors\nlabel-id: 0x%s\n\nstart=%s, size=%s, type=0c, bootable\nstart=%s, size=%s, type=83\nstart=%s, size=%s, type=83\n' \
            "$DETERMINISTIC_DISK_ID" \
            "$AM2_P1_START_SECT" "$AM2_P1_COUNT_SECT" \
            "$AM2_P2_START_SECT" "$AM2_P2_COUNT_SECT" \
            "$AM2_P3_START_SECT" "$AM2_P3_COUNT_SECT" | sfdisk "$AM2_IMG" >/dev/null 2>&1
    else
        sfdisk "$AM2_IMG" >/dev/null 2>&1 << SFDISK_EOF
label: dos
unit: sectors

start=$AM2_P1_START_SECT, size=$AM2_P1_COUNT_SECT, type=0c, bootable
start=$AM2_P2_START_SECT, size=$AM2_P2_COUNT_SECT, type=83
start=$AM2_P3_START_SECT, size=$AM2_P3_COUNT_SECT, type=83
SFDISK_EOF
    fi
    # dd each partition in at its MiB offset (p1@1MiB, p2@97MiB, p3@145MiB).
    dd if="$AM2_BOOTPART" of="$AM2_IMG" bs=1M seek=1 conv=notrunc 2>/dev/null
    # p2: the RAW squashfs root (magic-verified above) — never staged inside a
    # filesystem (the "No init found" boot-loop defect law, sd_common).
    dd if="$AM2_ROOTFS" of="$AM2_IMG" bs=1M seek=97 conv=notrunc 2>/dev/null
    dd if="$AM2_DATAPART" of="$AM2_IMG" bs=1M seek=145 conv=notrunc 2>/dev/null

    # ---- Phase A6: integrity verification (readback) ----------------------
    info "Phase A6: verifying the assembled image (full partition readback)..."
    am2_readback_cmp() {
        # $1 start-sector, $2 count-sectors, $3 expected-bytes file, $4 label
        # fail-loud readback: an I/O error (e.g. ENOSPC on the output
        # medium) must surface as THIS build's error, never die silently
        # under set -e (2026-10-15 union bug: tmpfs-full kills dd with
        # stderr silenced and the suite saw a message-less exit 1).
        if ! dd if="$AM2_IMG" of="$SD_OUTPUT_DIR/.am2-rb.bin" bs=512 skip="$1" count="$2" 2>>"$SD_OUTPUT_DIR/.am2-rb.err"; then
            error "AM2 readback dd failed for $4: $(cat "$SD_OUTPUT_DIR/.am2-rb.err" 2>/dev/null || echo 'no stderr captured')"
        fi
        rm -f "$SD_OUTPUT_DIR/.am2-rb.err"
        cmp -s "$SD_OUTPUT_DIR/.am2-rb.bin" "$3" || error "AM2 image readback differs for $4 (assembled bytes != staged partition)"
    }
    am2_readback_cmp "$AM2_P1_START_SECT" "$AM2_P1_COUNT_SECT" "$AM2_BOOTPART" "p1 (FAT32 boot)"
    # p2 expected = squashfs payload zero-padded to the full partition size.
    AM2_P2_PADDED="$SD_OUTPUT_DIR/.am2-p2-padded.bin"
    cp "$AM2_ROOTFS" "$AM2_P2_PADDED"
    truncate -s "$AM2_ROOT_PART_BYTES" "$AM2_P2_PADDED"
    am2_readback_cmp "$AM2_P2_START_SECT" "$AM2_P2_COUNT_SECT" "$AM2_P2_PADDED" "p2 (squashfs root)"
    am2_readback_cmp "$AM2_P3_START_SECT" "$AM2_P3_COUNT_SECT" "$AM2_DATAPART" "p3 (ext4 /data)"
    rm -f "$SD_OUTPUT_DIR/.am2-rb.bin" "$AM2_P2_PADDED"
    AM2_MBR_SIG=$(od -An -tx1 -j 510 -N 2 "$AM2_IMG" 2>/dev/null | tr -d ' \n')
    [ "$AM2_MBR_SIG" = "55aa" ] || error "AM2 image MBR signature missing (expected 55aa)"
    AM2_IMG_GOT_BYTES=$(stat -c%s "$AM2_IMG" 2>/dev/null || stat -f%z "$AM2_IMG")
    [ "$AM2_IMG_GOT_BYTES" = "$AM2_IMAGE_BYTES" ] || error "AM2 image size $AM2_IMG_GOT_BYTES != the pinned $AM2_IMAGE_BYTES (XIL2/XIL3 geometry law)"
    info "  p1 + p2 + p3 readback exact; MBR 55aa; size $AM2_IMAGE_BYTES bytes"

    # ---- Phase A7: manifest + BUILD_INFO + signature admission -------------
    info "Phase A7: manifest + build info + signer admission..."
    if [ -n "$SOURCE_DATE_EPOCH" ]; then
        BUILD_DATE=$(date -u -d "@$SOURCE_DATE_EPOCH" +"%Y-%m-%d %H:%M:%S UTC")
    else
        BUILD_DATE=$(date -u +"%Y-%m-%d %H:%M:%S UTC")
    fi
    AM2_IMG_SHA256=$(sha256sum "$AM2_IMG" | awk '{print $1}')
    AM2_ROOTFS_SHA256=$(sha256sum "$AM2_ROOTFS" | awk '{print $1}')
    AM2_DATA_SHA256=$(sha256sum "$AM2_DATAPART" | awk '{print $1}')
    AM2_BOOTFAT_SHA256=$(sha256sum "$AM2_BOOTPART" | awk '{print $1}')

    # artifacts: the signer's required boolean names (COMMON_ZYNQ_ARTIFACTS —
    # BOOT.bin/uImage/devicetree.dtb/uEnv.txt/bitstream/rootfs) plus the am2
    # extras; pins: the exact custody record for every consumed input. The
    # BOOT.bin boolean is HONEST per mode (false for piggyback — the file is
    # verified as a donor input but not shipped; the piggyback signer policy
    # drops it, S9 parity).
    AM2_ARTIFACT_BOOTBIN=true
    if [ "$AM2_MODE" = "piggyback" ]; then AM2_ARTIFACT_BOOTBIN=false; fi
    AM2_BOOT_FILES_JSON=""
    for f in $AM2_BOOT_FILES_IN_IMAGE; do
        if [ -n "$AM2_BOOT_FILES_JSON" ]; then AM2_BOOT_FILES_JSON="$AM2_BOOT_FILES_JSON, "; fi
        AM2_BOOT_FILES_JSON="$AM2_BOOT_FILES_JSON\"$f\""
    done
    am2_pin_line() { printf '    "%s": {"bytes": %s, "sha256": "%s"}' "$1" "$2" "$3"; }
    {
        echo '{'
        echo '  "schema": "dcentos.am2_sd_image_manifest.v1",'
        echo "  \"target\": \"${AM2_BOARD_TARGET}${AM2_MODE_TARGET_SUFFIX}\","
        echo "  \"board_target\": \"$AM2_BOARD_TARGET\","
        echo "  \"mode\": \"$AM2_MODE\","
        echo '  "control_board_family": "zynq-bm3-am2",'
        echo '  "image": "dcentos-am2-sd.img",'
        echo "  \"image_size_bytes\": $AM2_IMG_GOT_BYTES,"
        echo "  \"image_sha256\": \"$AM2_IMG_SHA256\","
        echo "  \"created_utc\": \"$BUILD_DATE\","
        echo '  "boot_artifacts_complete": true,'
        echo "  \"boot_inputs_donor_pinned\": $AM2_BOOT_INPUTS_DONOR_PINNED,"
        echo "  \"boot_files_in_image\": [$AM2_BOOT_FILES_JSON],"
        echo "  \"partitions\": [[$AM2_P1_START_SECT, $AM2_P1_COUNT_SECT, 12], [$AM2_P2_START_SECT, $AM2_P2_COUNT_SECT, 131], [$AM2_P3_START_SECT, $AM2_P3_COUNT_SECT, 131]],"
        echo "  \"data_uuid\": \"$AM2_DATA_UUID\","
        echo '  "requires_sd_present": true,'
        echo '  "nand_writes": false,'
        echo '  "physical_qualification": "pending",'
        echo '  "artifacts": {'
        echo "    \"BOOT.bin\": $AM2_ARTIFACT_BOOTBIN, \"uImage\": true, \"devicetree.dtb\": true, \"uEnv.txt\": true,"
        echo '    "bitstream": true, "rootfs": true, "am2-fabric.itb": true, "u-boot.img": true,'
        echo '    "system_bm.bit.gz": true, "miner.btm": true, "miner.btm.sig": true'
        echo '  },'
        echo '  "pins": {'
        FIRST=true
        while IFS='|' read -r pin_name pin_bytes _pin_sha; do
            pin_name="${pin_name#"${pin_name%%[![:space:]]*}"}"
            pin_name="${pin_name%"${pin_name##*[![:space:]]}"}"
            [ -n "$pin_name" ] || continue
            pin_output="$AM2_BOOT_INPUTS/$pin_name"
            [ "$pin_name" != uEnv.txt ] || pin_output="$AM2_UENV_OUTPUT"
            f_sha=$(sha256sum "$pin_output" | awk '{print $1}')
            f_bytes=$(stat -c%s "$pin_output" 2>/dev/null || stat -f%z "$pin_output")
            $FIRST || echo ','
            FIRST=false
            printf '    "%s": {"bytes": %s, "sha256": "%s"}' "$pin_name" "$f_bytes" "$f_sha"
        done <<< "$AM2_BOOT_PIN_TABLE"
        echo ','
        printf '    "rootfs.squashfs": {"bytes": %s, "sha256": "%s"}' "$AM2_ROOTFS_BYTES" "$AM2_ROOTFS_SHA256"
        echo ','
        printf '    "data.ext4": {"bytes": %s, "sha256": "%s"}' "$((AM2_DATA_MB * 1024 * 1024))" "$AM2_DATA_SHA256"
        echo ','
        printf '    "boot.vfat": {"bytes": %s, "sha256": "%s"}' "$((AM2_BOOT_MB * 1024 * 1024))" "$AM2_BOOTFAT_SHA256"
        echo ''
        echo '  }'
        echo '}'
    } > "$AM2_IMG.manifest.json"
    info "  manifest: $AM2_IMG.manifest.json (schema dcentos.am2_sd_image_manifest.v1, target ${AM2_BOARD_TARGET}${AM2_MODE_TARGET_SUFFIX}, mode=$AM2_MODE, donor-pinned=$AM2_BOOT_INPUTS_DONOR_PINNED)"

    rm -f "$AM2_BOOTPART" "$AM2_DATAPART" "$AM2_MKE2FS_CONF" "$AM2_UENV_OUTPUT"

    cat > "$SD_OUTPUT_DIR/BUILD_INFO.txt" << EOF
=== DCENT_OS AM2 $AM2_MODEL_NAME SD Card Boot (three-partition native SD) ===
Board target:     $AM2_BOARD_TARGET ($AM2_CHIP_CLASS)
Mode:             $AM2_MODE (manifest target ${AM2_BOARD_TARGET}${AM2_MODE_TARGET_SUFFIX})
Control board:    xilinx-zynq-7007s-am2 (atlas: nand+sd, sd-swap)
Build date:       $BUILD_DATE
Deterministic:    $(if [ -n "$SOURCE_DATE_EPOCH" ]; then echo "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"; else echo "no (build clock)"; fi)
Boot inputs:      $AM2_BOOT_INPUTS (donor-pinned: $AM2_BOOT_INPUTS_DONOR_PINNED)
Rootfs:           $AM2_ROOTFS ($AM2_ROOTFS_BYTES bytes squashfs, raw p2)

=== Geometry (209 MiB, the XIL2/XIL3 layout) ===
p1  FAT32 boot   ${AM2_BOOT_MB} MiB @ 1 MiB   ($AM2_MODE: $(echo $AM2_BOOT_FILES_IN_IMAGE | wc -w) pinned donor boot files)
p2  squashfs     ${AM2_ROOT_MB} MiB @ 97 MiB  (RAW root partition, ro)
p3  ext4 /data   ${AM2_DATA_MB} MiB @ 145 MiB (uuid $AM2_DATA_UUID)

=== Boot model ($AM2_MODE) ===
$(if [ "$AM2_MODE" = "piggyback" ]; then
    echo "Stock-NAND piggyback (the S9 piggyback pattern on am2)."
    echo "The card carries NO boot.bin: the stock NAND u-boot (untouched — the"
    echo "boot selection stays NAND) must already permit SD entry. Older loaders"
    echo "may run uenvcmd; held .139/2016.03 instead runs sd_uenvcmd behind its"
    echo "existing sd_boot gate. A disabled gate needs a separately authorized"
    echo "environment change; this image performs no NAND writes."
    echo "Requires: a compatible resident loader and confirmed SD entry path."
    echo "Revert: power off, pull the card — the unit boots stock from NAND."
else
    echo "Full ten-file card (the card is self-sufficient)."
    echo "SD boot selected (atlas boot order: SD-card via the controller's boot"
    echo "selection): the card's own BraiinsOS SPL chain runs sd_uenvcmd."
    echo "Stock-NAND entry is loader-vintage/gate dependent; uenvcmd is not"
    echo "executed by the held .139/2016.03 loader. Root is mmcblk0p2 squashfs ro."
    echo "boot_stock requests the held S17 legacy stock layout on S17-family"
    echo "images only; incompatible layouts stop without booting DCENT."
    echo "Revert: power off, pull the card, restore the boot selection to NAND."
fi)

=== Checksums ===
dcentos-am2-sd.img SHA256: $AM2_IMG_SHA256
rootfs.squashfs SHA256: $AM2_ROOTFS_SHA256

This image is SD-boot only; it grants no NAND install or firmware-write
capability (nand_writes=false, physical_qualification=pending).
Fund DCENT_OS development: https://d-central.tech/fund/
EOF

    # Ed25519 admission (same closure as the S9 route: sign with a release
    # key, or record an explicit unsigned-lab state; never silently skip).
    SIGN_SD="$SCRIPT_DIR/sign_sd_image.sh"
    if [ ! -x "$SIGN_SD" ]; then
        error "sign_sd_image.sh not executable at $SIGN_SD"
    elif [ -n "${DCENT_RELEASE_SIGNING_KEY:-}" ]; then
        info "Signing dcentos-am2-sd.img (Ed25519, release key)"
        bash "$SIGN_SD" "$AM2_IMG" || error "SD .img signing failed (see sign_sd_image.sh output)"
    else
        info "Recording explicit unsigned-lab SD .img state"
        bash "$SIGN_SD" "$AM2_IMG" --allow-unsigned-lab || error "unsigned-lab SD .img admission failed"
    fi

    # Operator-side verify sidecar (see emit_sha256_sidecar): emitted only
    # after the full build + sign admission succeeded.
    emit_sha256_sidecar "$AM2_IMG"

    echo ""
    echo -e "${BOLD}AM2 SD image ready:${NC} $AM2_IMG"
    echo -e "  Mode:   $AM2_MODE (target ${AM2_BOARD_TARGET}${AM2_MODE_TARGET_SUFFIX})"
    echo -e "  Size: $AM2_IMG_GOT_BYTES bytes ($((AM2_IMG_GOT_BYTES / 1024 / 1024)) MB)"
    echo -e "  SHA256: $AM2_IMG_SHA256"
    echo ""
    echo "  Write to SD card: dd if=dcentos-am2-sd.img of=/dev/sdX bs=4M status=progress"
    echo "  (or balenaEtcher / Rufus in raw-DD mode)"
    echo ""
    if [ "$AM2_MODE" = "piggyback" ]; then
        echo -e "${BOLD}Boot mode: AM2 stock-NAND piggyback (zero NAND writes)${NC}"
        echo "  1. Flash dcentos-am2-sd.img to the SD card (dd/balenaEtcher raw-DD)"
        echo "  2. Power off the $AM2_MODEL_NAME, insert the SD card"
        echo "     (leave the boot selection on NAND — the card carries no SPL)"
        echo "  3. Power on with an already confirmed resident-loader SD entry"
        echo "     (uenvcmd on some older loaders; sd_boot/sd_uenvcmd on .139)"
        echo "  4. Requires a compatible intact resident stock/BraiinsOS loader"
        echo "  5. Keep the SD card inserted while using DCENT_OS"
        echo "     Revert: power off, remove the SD card — stock boots from NAND"
    else
        echo -e "${BOLD}Boot mode: AM2 $AM2_MODE (atlas sd-swap channel; all ten files)${NC}"
        echo "  1. Flash dcentos-am2-sd.img to the SD card (dd/balenaEtcher raw-DD)"
        echo "  2. Power off the $AM2_MODEL_NAME, select SD boot using the exact"
        echo "     controller's boot procedure (quickstart-s17-family-sd-trial.md),"
        echo "     insert the SD card, power on"
        echo "  3. The card's own SPL chain (boot.bin -> u-boot.img -> sd_uenvcmd)"
        echo "     boots DCENT_OS; stock-NAND entry is vintage/gate dependent"
        echo "     and this card does not change the persistent environment"
        echo "  4. Keep the SD card inserted while using DCENT_OS"
        echo "     Revert: power off, remove the card, restore boot selection"
    fi
    echo ""
    exit 0
fi

# Exact sibling builders stage a separate rootfs and select only their own
# identity. Existing S9 invocations retain their original input/output paths.
$SD_SWAP && error "--sd-swap selects the am2 sd-swap channel mode (DCENTOS_AM2_BOARD_TARGET route). The am1/S9 route uses --standalone / --piggyback."
case "$S9_BOARD_TARGET" in
    am1-s9) S9_MODEL_NAME=S9 ;;
    am1-s9i|am1-s9j)
        $STANDALONE || error "$S9_BOARD_TARGET supports standalone SD beta only"
        S9_MODEL_NAME="S9${S9_BOARD_TARGET#am1-s9}"
        ;;
    *) error "Unsupported native BM1387 board target: $S9_BOARD_TARGET" ;;
esac

# =============================================================================
# Phase 1: Validate Prerequisites
# =============================================================================

header "DCENTos SD Card Image Builder"

echo "Mode: $(if $STANDALONE; then echo 'Standalone SD boot (default)'; else echo 'BraiinsOS compatibility piggyback'; fi)"
echo "Disk image: $(if $DISK_IMAGE; then echo 'Yes'; else echo 'No (files only)'; fi)"
echo ""

# Check required host tools
info "Checking host tools..."
MISSING_TOOLS=()

for tool in mkimage dumpimage gzip cmp mktemp; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        case "$tool" in
            mkimage|dumpimage) MISSING_TOOLS+=("$tool (from u-boot-tools)") ;;
            cmp) MISSING_TOOLS+=("cmp (from diffutils)") ;;
            mktemp) MISSING_TOOLS+=("mktemp (from coreutils)") ;;
            *) MISSING_TOOLS+=("$tool") ;;
        esac
    fi
done

if $DISK_IMAGE; then
    for tool in mkfs.vfat sfdisk; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            MISSING_TOOLS+=("$tool (from dosfstools/util-linux)")
        fi
    done
    # mcopy is needed by non-root builds AND by SOURCE_DATE_EPOCH builds
    # (deterministic mode always assembles the FAT via mtools).
    if { [ "$(id -u)" != "0" ] || [ -n "$SOURCE_DATE_EPOCH" ]; } && ! command -v mcopy >/dev/null 2>&1; then
        MISSING_TOOLS+=("mcopy (from mtools)")
    fi
fi

if [ ${#MISSING_TOOLS[@]} -gt 0 ]; then
    error "Missing required tools:\n$(printf '  - %s\n' "${MISSING_TOOLS[@]}")\n\nInstall with:\n  sudo apt install u-boot-tools gzip dosfstools mtools"
fi

# Check extracted boot components
info "Checking extracted boot components..."
if [ ! -d "$EXTRACTIONS_DIR" ] && [ -d "$KB_EXTRACTIONS_DIR" ]; then
    warn "Using vendor-inputs extraction fallback: $KB_EXTRACTIONS_DIR"
    EXTRACTIONS_DIR="$KB_EXTRACTIONS_DIR"
    RECOVERY_FIT="$EXTRACTIONS_DIR/mtd6_recovery.bin"
    FPGA_BITSTREAM="$EXTRACTIONS_DIR/mtd2_fpga1.bin"
    DEVICE_TREE="$EXTRACTIONS_DIR/s9_devicetree.dtb"
    EXTRACTED_KERNEL="$EXTRACTIONS_DIR/kernel.bin"
    SD_RECOVERY_BOOTBIN="$EXTRACTIONS_DIR/sd_recovery_BOOT.BIN"
    FSBL_IMAGE="$EXTRACTIONS_DIR/mtd0_boot.bin"
    UBOOT_IMAGE="$EXTRACTIONS_DIR/mtd1_uboot.bin"
fi

for file in "$FPGA_BITSTREAM" "$RECOVERY_FIT" "$DEVICE_TREE"; do
    if [ ! -f "$file" ]; then
        error "Missing: $file\nRun: firmware/scripts/extract_boot_components.sh <braiins_miner_ip>"
    fi
done

if $STANDALONE; then
    # Resolve the proven SD recovery BOOT.BIN (FSBL+FPGA+U-Boot, ~2.5 MB)
    RESOLVED_SD_BOOTBIN=""
    if [ -f "$SD_RECOVERY_BOOTBIN" ]; then
        RESOLVED_SD_BOOTBIN="$SD_RECOVERY_BOOTBIN"
    elif [ -f "$KB_SD_RECOVERY_BOOTBIN" ]; then
        RESOLVED_SD_BOOTBIN="$KB_SD_RECOVERY_BOOTBIN"
        warn "Using vendor-inputs SD recovery BOOT.BIN: $KB_SD_RECOVERY_BOOTBIN"
    fi

    if [ -z "$RESOLVED_SD_BOOTBIN" ]; then
        error "Missing proven SD recovery BOOT.BIN.\n  Checked: $SD_RECOVERY_BOOTBIN\n           $KB_SD_RECOVERY_BOOTBIN\n\nPlace the BraiinsOS SD recovery BOOT.BIN (~2.5 MB) at one of those paths.\nDo NOT use the trimmed mtd0_boot.bin (FSBL-only, ~79 KB) -- it cannot chain-load U-Boot."
    fi
fi

# Resolve rootfs input
if [ -f "$ROOTFS_EXT2_GZ" ]; then
    ROOTFS_INPUT="$ROOTFS_EXT2_GZ"
    ROOTFS_STAGE_NAME="rootfs.ext2.gz"
    ROOTFS_BOOTARGS_MODE="detect-ext-family"
    ROOTFS_FIT_COMPRESSION="gzip"
    ROOTFS_DESCRIPTION="DCENTos ext-family rootfs (probe pending)"
else
    # Also check for uncompressed rootfs that post-image-ramdisk.sh may have consumed
    if [ -f "$BUILDROOT_OUTPUT/rootfs.ext2" ]; then
        warn "Found rootfs.ext2 but not rootfs.ext2.gz — compressing..."
        gzip -9 -k "$BUILDROOT_OUTPUT/rootfs.ext2"
        ROOTFS_INPUT="$ROOTFS_EXT2_GZ"
        ROOTFS_STAGE_NAME="rootfs.ext2.gz"
        ROOTFS_BOOTARGS_MODE="detect-ext-family"
        ROOTFS_FIT_COMPRESSION="gzip"
        ROOTFS_DESCRIPTION="DCENTos ext-family rootfs (probe pending)"
    elif [ -f "$ROOTFS_SQUASHFS" ]; then
        ROOTFS_INPUT="$ROOTFS_SQUASHFS"
        ROOTFS_STAGE_NAME="rootfs.squashfs"
        ROOTFS_BOOTARGS_MODE="ro rootfstype=squashfs"
        ROOTFS_FIT_COMPRESSION="none"
        ROOTFS_DESCRIPTION="DCENTos squashfs rootfs"
    elif [ -f "$ROOTFS_FALLBACK_SQUASHFS" ] && [ "${ALLOW_STALE_ROOTFS:-0}" = "1" ]; then
        warn "============================================================"
        warn "Using FALLBACK rootfs (ALLOW_STALE_ROOTFS=1): $ROOTFS_FALLBACK_SQUASHFS"
        warn "DANGER: this in-tree base squashfs is the Mar-2026 v0.8.0 build whose"
        warn "dcentrald has NO management-only gate AND whose baked /etc/dcentrald.toml"
        warn "carries a REAL pool (solo.ckpool) + fan_max_pwm=127 (pass-3 NEW-1)."
        warn "A FRESH SD boot will AUTO-MINE + FAN-BLAST. Lab/diagnostic use ONLY."
        warn "============================================================"
        ROOTFS_INPUT="$ROOTFS_FALLBACK_SQUASHFS"
        ROOTFS_STAGE_NAME="rootfs.squashfs"
        ROOTFS_BOOTARGS_MODE="ro rootfstype=squashfs"
        ROOTFS_FIT_COMPRESSION="none"
        ROOTFS_DESCRIPTION="DCENTos squashfs rootfs (STALE/lab-only)"
    elif [ -f "$ROOTFS_FALLBACK_SQUASHFS" ]; then
        error "REFUSING to ship the stale fallback rootfs $ROOTFS_FALLBACK_SQUASHFS (pass-3 NEW-1 safety gate).\n  It is the Mar-2026 v0.8.0 base: its dcentrald has NO management-only gate and its baked\n  /etc/dcentrald.toml has a REAL pool (solo.ckpool) + fan_max_pwm=127 -> a fresh SD boot would\n  AUTO-MINE + FAN-BLAST on an unconfigured unit (forbidden by the PWM-30 home rule + config.rs:1430).\n  Build a FRESH rootfs (Buildroot make) so the card carries the current gated daemon + a safe config\n  (url=\"\" / [mining] enabled=true / fan_max_pwm=30), then re-run.\n  For a deliberate lab/diagnostic card ONLY, re-run with ALLOW_STALE_ROOTFS=1."
    else
        error "No usable rootfs input found. Checked:\n  - $ROOTFS_EXT2_GZ\n  - $BUILDROOT_OUTPUT/rootfs.ext2\n  - $ROOTFS_SQUASHFS\n  - $ROOTFS_FALLBACK_SQUASHFS\n\nBuild the firmware first or provide an existing squashfs artifact."
    fi
fi

# The .ext2 basename is not a filesystem-type contract: Buildroot also uses
# it for ext3/ext4. Probe the exact staged gzip payload below, before mkimage.
if [ "$ROOTFS_BOOTARGS_MODE" = "detect-ext-family" ]; then
    for tool in python3 blkid; do
        command -v "$tool" >/dev/null 2>&1 || error "Missing required ext-family rootfs probe tool: $tool"
    done
    [ -r "$SCRIPT_DIR/sd_ext_rootfs_type.py" ] || error "Missing SD rootfs type detector."
fi

info "All prerequisites satisfied."
info "Resolved rootfs input: $ROOTFS_INPUT"
info "  Stage name: $ROOTFS_STAGE_NAME"
info "  Boot mode:  $ROOTFS_BOOTARGS_MODE"

# =============================================================================
# Phase 2: Extract Kernel from Recovery FIT Image
# =============================================================================
#
# The recovery FIT (mtd6_recovery.bin, ~22 MB) is a U-Boot FIT image containing:
#   Position 0: kernel@1  — Linux 4.4.92 ARM zImage (~2.7 MB)
#   Position 1: ramdisk@1 — BraiinsOS SquashFS rootfs (~3.6 MB) [we REPLACE this]
#   Position 2: fdt@1     — Antminer S9 Device Tree (~12 KB)
#
# We extract only the kernel. The DTB comes from extractions/s9/s9_devicetree.dtb
# (extracted live from /sys/firmware/fdt, which includes U-Boot "chosen" node).
# The ramdisk is our Buildroot rootfs.
#

header "Phase 2: Extract Kernel"

# A filename, zImage prefix and FIT-listed size do not bind a cached kernel:
# an equally sized kernel from another FIT passes those checks. Always extract
# position 0 privately, validate it, then compare the complete cache bytes.
# Only a verified replacement is renamed over a missing/stale cache. A failed
# extraction leaves the old cache untouched and never reaches image wrapping.
_kernel_file_ok() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    local magic size
    magic=$(od -An -tx1 -j "$ZIMAGE_MAGIC_OFFSET" -N 4 "$1" 2>/dev/null | tr -d ' \n') || return 1
    [ "$magic" = "$ZIMAGE_MAGIC_RAW" ] || return 1
    size=$(stat -c%s "$1" 2>/dev/null || stat -f%z "$1") || return 1
    [ "$size" -eq "$2" ] || return 1
}

_prepare_kernel_cache() (
    # Keep the private reference outside the input directory so a correct,
    # read-only cache can still be verified without altering donor inputs.
    _fit_work=$(mktemp -d) || return 1
    _fit_reference="$_fit_work/kernel.from-fit"
    _fit_replacement=
    trap 'rm -f -- "$_fit_reference"; [ -z "$_fit_replacement" ] || rm -f -- "$_fit_replacement"; rmdir -- "$_fit_work" 2>/dev/null || true' EXIT
    _fit_listing=$(dumpimage -l "$RECOVERY_FIT" 2>/dev/null) || return 1
    _fit_size=$(printf '%s\n' "$_fit_listing" | awk '!seen && /Data Size:/ {print $3; seen=1}') || return 1
    case "$_fit_size" in
        ''|0|*[!0-9]*) return 1 ;;
    esac
    if ! dumpimage -T flat_dt -p 0 -o "$_fit_reference" "$RECOVERY_FIT"; then
        echo "Error: could not extract actual FIT position 0; existing kernel cache preserved." >&2
        return 1
    fi
    if ! _kernel_file_ok "$_fit_reference" "$_fit_size"; then
        echo "Error: fresh FIT kernel has invalid zImage magic or differs from its listed size; cache preserved." >&2
        return 1
    fi
    if _kernel_file_ok "$EXTRACTED_KERNEL" "$_fit_size" && cmp -s "$EXTRACTED_KERNEL" "$_fit_reference"; then
        info "Kernel cache matches complete FIT position 0: $EXTRACTED_KERNEL"
    else
        info "Replacing missing or mismatched kernel cache from verified FIT position 0..."
        _fit_replacement=$(mktemp "${EXTRACTED_KERNEL}.tmp.XXXXXX") || return 1
        cp "$_fit_reference" "$_fit_replacement" && chmod 0644 "$_fit_replacement" &&
            cmp -s "$_fit_reference" "$_fit_replacement" &&
            mv -fT -- "$_fit_replacement" "$EXTRACTED_KERNEL" || return 1
        _fit_replacement=
    fi
    # This closeout covers BOTH missing-cache first extraction and repair.
    _kernel_file_ok "$EXTRACTED_KERNEL" "$_fit_size" &&
        cmp -s "$EXTRACTED_KERNEL" "$_fit_reference"
)

_prepare_kernel_cache || error "Kernel custody failed: a complete FIT-position-0 zImage is required before SD image wrapping."
KERNEL_SIZE=$(stat -c%s "$EXTRACTED_KERNEL" 2>/dev/null || stat -f%z "$EXTRACTED_KERNEL")
info "  Verified kernel: $KERNEL_SIZE bytes ($((KERNEL_SIZE / 1024)) KB)"

# Also try to extract kernel description from FIT metadata
info "Checking FIT image metadata..."
FIT_INFO=$(mkimage -l "$RECOVERY_FIT" 2>/dev/null | head -20) || true
if [ -n "$FIT_INFO" ]; then
    echo "$FIT_INFO" | while IFS= read -r line; do
        echo "    $line"
    done
fi

# =============================================================================
# Phase 3: Build DCENTos FIT Image
# =============================================================================
#
# The FIT (Flattened Image Tree) bundles kernel + ramdisk + DTB into one file.
# U-Boot's 'bootm' command parses the FIT and loads each component to the
# correct memory address.
#
# Our FIT contains:
#   kernel@1  — BraiinsOS Linux 4.4.92 ARM zImage (from recovery FIT)
#   ramdisk@1 — DCENTos ext2 rootfs, gzip compressed (from Buildroot)
#   fdt@1     — Antminer S9 device tree (from live system)
#
# The .its (Image Tree Source) is a DTS-like text file that mkimage compiles
# into the .itb (Image Tree Blob) binary.
#

header "Phase 3: Build FIT Image"

mkdir -p "$SD_OUTPUT_DIR"

# CRITICAL (adversarial-pass fix 2026-06-10): the shipped sd_recovery_BOOT.BIN is
# U-Boot 2014.01 (Bitmain lineage) — it has NO `unzip` command and boots LEGACY
# images (uImage + uramdisk + separate DTB via `bootm K R D`), NOT a FIT with
# `unzip`+`fpga loadb`. The DISTRIBUTED 2026-04-15  card uses exactly
# this legacy flow. We
# reproduce that proven, env-coherent flow. A FIT/`unzip` uEnv aborts at the first
# `unzip` -> "Unknown command" -> U-Boot prompt -> card does nothing.

# Kernel as a legacy uImage (load/entry 0x8000)
# Determinism: mkimage reads SOURCE_DATE_EPOCH from the (re-exported)
# environment and stamps ih_time with it; unset, it uses the build clock.
info "Wrapping kernel as legacy uImage..."
mkimage -A arm -O linux -T kernel -C none -a 0x00008000 -e 0x00008000 \
    -n "DCENT_OS Linux 4.4.92" -d "$EXTRACTED_KERNEL" "$SD_OUTPUT_DIR/uImage" >/dev/null
info "  uImage: $(stat -c%s "$SD_OUTPUT_DIR/uImage") bytes"

# Rootfs as a legacy U-Boot ramdisk (uramdisk.image.gz). bootm decompresses this
# gzip ramdisk ONCE into /dev/ram0; the kernel then mounts it ($ROOTFS_BOOTARGS_MODE).
# Determinism: gzip uses -n (no name/timestamp) in BOTH modes; the mkimage
# header time follows SOURCE_DATE_EPOCH when set (see kernel wrap above).
# CRITICAL (pass-2 regression fix 2026-06-10, P2-1): the ramdisk payload must be a
# SINGLE gzip layer. The rootfs resolver can hand us an ALREADY-gzipped input
# (`rootfs.ext2.gz`, the defconfig default) OR a raw squashfs. Gzipping the former
# again → `gzip(gzip(ext2))` → bootm's one `-C gzip` decompress leaves still-gzipped
# bytes in /dev/ram0 → mount panic. So gzip ONLY when the input isn't already gzip.
info "Wrapping rootfs as legacy ramdisk (uramdisk.image.gz)..."
INPUT_MAGIC=$(od -An -tx1 -N 2 "$ROOTFS_INPUT" 2>/dev/null | tr -d ' \n')
if [ "$INPUT_MAGIC" = "1f8b" ]; then
    info "  rootfs input is already gzip — using directly (no double-gzip)"
    cp "$ROOTFS_INPUT" "$SD_OUTPUT_DIR/rootfs.payload.gz"
else
    info "  rootfs input is uncompressed — gzipping once for the -C gzip ramdisk"
    gzip -n -c "$ROOTFS_INPUT" > "$SD_OUTPUT_DIR/rootfs.payload.gz"
fi
if [ "$ROOTFS_BOOTARGS_MODE" = "detect-ext-family" ]; then
    ROOTFS_DETECTED_TYPE=$(python3 "$SCRIPT_DIR/sd_ext_rootfs_type.py" "$SD_OUTPUT_DIR/rootfs.payload.gz") ||
        error "Staged rootfs filesystem type could not be determined; no boot arguments emitted."
    case "$ROOTFS_DETECTED_TYPE" in
        ext2|ext3|ext4) ;;
        *) error "Unexpected SD rootfs type detector result: $ROOTFS_DETECTED_TYPE" ;;
    esac
    ROOTFS_BOOTARGS_MODE="rw rootfstype=$ROOTFS_DETECTED_TYPE"
    ROOTFS_DESCRIPTION="DCENTos $ROOTFS_DETECTED_TYPE rootfs"
    info "  decoded staged rootfs: $ROOTFS_DETECTED_TYPE"
fi
mkimage -A arm -O linux -T ramdisk -C gzip -a 0 -e 0 \
    -n "DCENT_OS rootfs" -d "$SD_OUTPUT_DIR/rootfs.payload.gz" "$SD_OUTPUT_DIR/uramdisk.image.gz" >/dev/null
rm -f "$SD_OUTPUT_DIR/rootfs.payload.gz"
info "  uramdisk.image.gz: $(stat -c%s "$SD_OUTPUT_DIR/uramdisk.image.gz") bytes ($ROOTFS_DESCRIPTION, single gzip layer)"

# Device tree as a standalone file (3rd bootm arg). `install` (not `cp`) so a
# read-only source DTB + a read-only stale dest from a prior run don't EACCES.
install -m 0644 "$DEVICE_TREE" "$SD_OUTPUT_DIR/devicetree.dtb"
info "  devicetree.dtb: $(stat -c%s "$SD_OUTPUT_DIR/devicetree.dtb") bytes"

# =============================================================================
# Phase 4: Copy FPGA Bitstream
# =============================================================================
#
# The FPGA bitstream (system.bit.gz) programs the Zynq PL (Programmable Logic)
# with the design that creates:
#   - UART FIFOs for hash board communication (3 chains on S9)
#   - Hardware CRC5/CRC16 engines
#   - Work dispatch and nonce reception FIFOs
#   - I2C controller for PIC voltage and temperature sensors
#   - 14 UIO devices that userspace can mmap()
#
# The bitstream was extracted from NAND mtd2 on the BraiinsOS S9. The raw NAND
# dump contains a valid gzip member followed by NAND padding. The proven Braiins
# SD image trims that padding, so we re-emit a clean gzip payload here instead
# of copying the padded dump directly.
#
# U-Boot sdboot sequence:
#   load mmc 0 0x2000000 system.bit.gz     # load to RAM
#   unzip 0x2000000 0x2100000              # decompress to 1MB buffer
#   fpga loadb 0 0x2100000 0x200000        # program FPGA (1MB bitstream)
#

header "Phase 4: FPGA Bitstream"

# The proven legacy flow uses uncompressed Xilinx .bit container `system.bit` +
# `fpga loadb 0` (NOT `fpga load 0` — Xilinx `.bit` files carry a header that
# `fpga loadb` parses, while `fpga load` expects a headerless `.bin`; and we
# avoid `system.bit.gz` + `unzip` because `unzip` is absent from the 2014.01
# BOOT.BIN). Decompress the NAND-extracted gzip member to `system.bit`.
info "Decompressing FPGA bitstream to Xilinx .bit system.bit..."
# The NAND-extracted member has trailing pad after the valid gzip stream, so
# `gzip -cd` decompresses the real bitstream then exits non-zero ("trailing
# garbage"). That is expected -> `|| true`; the size check below catches a real
# failure (empty output).
gzip -cd "$FPGA_BITSTREAM" 2>/dev/null > "$SD_OUTPUT_DIR/system.bit" || true

if [ ! -s "$SD_OUTPUT_DIR/system.bit" ]; then
    error "Failed to decompress FPGA bitstream from $FPGA_BITSTREAM"
fi

FPGA_SIZE=$(stat -c%s "$SD_OUTPUT_DIR/system.bit" 2>/dev/null || stat -f%z "$SD_OUTPUT_DIR/system.bit")
info "  system.bit: $((FPGA_SIZE / 1024)) KB ($FPGA_SIZE bytes, Xilinx .bit — for 'fpga loadb 0')"
if [ "$FPGA_SIZE" -lt 1000000 ]; then
    warn "  system.bit is only $FPGA_SIZE bytes — expected ~2 MB for the S9 Zynq-7010 bitstream."
fi

# =============================================================================
# Phase 5: Create uEnv.txt
# =============================================================================
#
# Braiins sdboot sequence (annotated in
# vendor-inputs/research/architecture/SD_CARD_IMAGE_BUILD.md "The sdboot Command"):
#
#   run uenv_load;                          # import uEnv.txt as env vars
#   test -n ${bootargs} || setenv bootargs  # only set defaults if NOT already set
#     console=ttyPS0,115200 root=/dev/ram0 r rootfstype=squashfs ${recovery_mtdparts} earlyprintk;
#   if test -n ${sd_uenvcmd}; then run sd_uenvcmd; fi;
#   load system.bit.gz -> unzip -> fpga loadb -> load fit.itb -> bootm
#
# CRITICAL (SD-boot-defect fix 2026-06-10): we must ALWAYS emit a bootargs= line,
# including for the default squashfs rootfs. The Braiins sdboot DEFAULT bootargs
# carry NO ramdisk_size= -- they were sized for the ~3.6 MB BraiinsOS recovery
# squashfs, while our rootfs.squashfs is ~17-20 MB. Without ramdisk_size= the
# kernel's /dev/ram0 (CONFIG_BLK_DEV_RAM_SIZE default) can be too small to hold
# the FIT ramdisk and rd_load_image fails -> no root -> boot failure. Setting
# ramdisk_size in bootargs is the BraiinsOS-proven idiom (their own NAND boot
# uses "ramdisk_size=33554432 root=/dev/ram", see
# vendor-inputs/research/s19/S19J_PRO_BOOT_CHAIN_FIRMWARE.md:35), and the
# DISTRIBUTED 2026-04-15 S9  card's uEnv.txt carried exactly this
# bootargs line.
# This restores byte-parity with that proven artifact. NOTE: setting bootargs in
# uEnv.txt means ${recovery_mtdparts} from the sdboot default is not appended --
# same as the distributed card; it only affects NAND mtd visibility from the
# SD-booted system, never boot itself.
#
# sd_uenvcmd stays non-squashfs-only: for squashfs the Braiins sdboot load
# sequence itself (system.bit.gz + fit.itb) is the proven path; duplicating it
# in sd_uenvcmd adds no value. uenvcmd is the STOCK-Bitmain-U-Boot override
# (stock U-Boot runs uenvcmd, Braiins sdboot runs sd_uenvcmd).
#

header "Phase 5: U-Boot Environment"

# CRITICAL (adversarial-pass fix 2026-06-10): reproduce the PROVEN distributed-beta
# legacy uEnv exactly.
# The shipped 2014.01 BOOT.BIN has NO `unzip` command and boots LEGACY images, so:
#   - Uncompressed Xilinx .bit `system.bit` via `fpga loadb 0` (NOT `fpga load 0`,
#     which requires a headerless `.bin`, and NOT `system.bit.gz` + `unzip`)
#   - legacy `bootm <uImage> <uramdisk.image.gz> <devicetree.dtb>` (separate images, NOT a FIT)
# uenvcmd  -> run by the 2014.01 standalone BOOT.BIN (the default JP4 card).
# sd_uenvcmd -> run by a BraiinsOS-2016.03 NAND `sdboot` (the piggyback `fw_setenv sd_boot yes` path).
# Both carry the SAME legacy flow, which is valid on BOTH U-Boots. The old FIT/`unzip`
# uEnv aborted at `unzip` -> "Unknown command" -> U-Boot prompt -> card did nothing.
info "Creating uEnv.txt (proven legacy bootm K R D flow)..."
ROOTFS_BOOTARGS_LINE="console=ttyPS0,115200 ramdisk_size=67108864 root=/dev/ram0 $ROOTFS_BOOTARGS_MODE earlyprintk"
SYSTEM_BIT_HEX=$(printf '0x%X' "$FPGA_SIZE")
BOOT_SEQ="dcache off && run fpgacmd && fatload mmc 0 0x2000000 uImage && fatload mmc 0 0x3000000 devicetree.dtb && fatload mmc 0 0x4000000 uramdisk.image.gz && bootm 0x2000000 0x4000000 0x3000000"

cat > "$SD_OUTPUT_DIR/uEnv.txt" << EOF
bootargs=$ROOTFS_BOOTARGS_LINE
fpgacmd=fatload mmc 0 0x2000000 system.bit $SYSTEM_BIT_HEX && fpga loadb 0 0x2000000 $SYSTEM_BIT_HEX
uenvcmd=$BOOT_SEQ
sd_uenvcmd=$BOOT_SEQ
EOF

info "  uEnv.txt created (legacy flow; Xilinx .bit system.bit $SYSTEM_BIT_HEX bytes via 'fpga loadb 0', bootm K R D)"
info "  bootargs: ramdisk_size=64MiB + root=/dev/ram0 $ROOTFS_BOOTARGS_MODE (byte-parity with the distributed beta)"
info "  uenvcmd (2014.01 standalone) + sd_uenvcmd (2016.03 piggyback) — both the legacy no-unzip flow"

# =============================================================================
# Phase 6: Build BOOT.BIN (Standalone Mode Only)
# =============================================================================
#
# BOOT.BIN is only needed for standalone SD card boot. The proven
# BOOT.BIN for standalone SD card boot must be the COMPLETE Zynq Boot Image
# containing FSBL + FPGA bitstream + U-Boot (~2.5 MB). A trimmed mtd0_boot.bin
# (~79 KB) contains only the FSBL and CANNOT chain-load U-Boot -- the Zynq
# BootROM loads FSBL, FSBL has no U-Boot partition to load, and the board
# watchdog-resets in a fan-cycling loop with no LEDs.
#
# The proven BraiinsOS SD recovery BOOT.BIN (SHA256: 4004015bba6ff3...) is
# used by both BraiinsOS and VNish for S9 SD card boot. It is the universal
# known-good artifact for Zynq-7010 SD boot.
#
# Boot sequence with this BOOT.BIN:
#   1. Zynq BootROM reads boot mode pins (JP4=LEFT for SD)
#   2. BootROM reads BOOT.BIN from first FAT partition
#   3. FSBL initializes PS, programs PL with embedded bitstream
#   4. FSBL loads U-Boot from the same boot image
#   5. U-Boot runs 'sdboot': loads system.bit.gz (reprograms FPGA), loads fit.itb
#   6. U-Boot boots kernel from FIT with our rootfs
#

header "Phase 6: BOOT.BIN"

if $STANDALONE; then
    info "Copying proven SD recovery BOOT.BIN (FSBL+FPGA+U-Boot)..."
    cp "$RESOLVED_SD_BOOTBIN" "$SD_OUTPUT_DIR/BOOT.BIN"

    BOOTBIN_SIZE=$(stat -c%s "$SD_OUTPUT_DIR/BOOT.BIN" 2>/dev/null || stat -f%z "$SD_OUTPUT_DIR/BOOT.BIN")
    if [ "$BOOTBIN_SIZE" -lt 500000 ]; then
        error "BOOT.BIN is only $BOOTBIN_SIZE bytes — too small!\n  A proper Zynq SD boot image with FSBL+FPGA+U-Boot should be ~2.5 MB.\n  Source: $RESOLVED_SD_BOOTBIN"
    fi
    info "  BOOT.BIN: $((BOOTBIN_SIZE / 1024)) KB ($BOOTBIN_SIZE bytes)"
    info "  Source: $RESOLVED_SD_BOOTBIN"
else
    info "Skipping BOOT.BIN (explicit piggyback compatibility mode)"
    rm -f "$SD_OUTPUT_DIR/BOOT.BIN"
    info "  To build BOOT.BIN for standalone boot, use: $(basename "$0") --standalone"
fi

# =============================================================================
# Phase 7: Create Disk Image (Optional)
# =============================================================================
#
# When --disk-image is specified, create a raw .img file that can be flashed
# directly to an SD card using dd, balenaEtcher, or Rufus. This avoids the
# manual "format + copy" step on Windows.
#
# Layout:
#   Sector 0:      MBR (partition table)
#   Sector 2048+:  FAT32 partition (1 MB aligned, contains all boot files)
#
# The image is kept minimal -- just large enough for all files plus some
# headroom for FAT32 metadata.
#

header "Phase 7: Disk Image"

if $DISK_IMAGE; then
    info "Creating raw disk image (${DISK_IMAGE_SIZE_MB}MB)..."

    IMG_FILE="$SD_OUTPUT_DIR/dcentos-sd.img"

    # Calculate total size of SD card files
    TOTAL_FILES_SIZE=0
    for f in "$SD_OUTPUT_DIR"/{BOOT.BIN,uEnv.txt,system.bit,uImage,devicetree.dtb,uramdisk.image.gz}; do
        if [ -f "$f" ]; then
            FSIZE=$(stat -c%s "$f" 2>/dev/null || stat -f%z "$f")
            TOTAL_FILES_SIZE=$((TOTAL_FILES_SIZE + FSIZE))
        fi
    done
    info "  Total file payload: $((TOTAL_FILES_SIZE / 1024)) KB"

    # Ensure image is big enough (files + FAT32 overhead + alignment)
    NEEDED_MB=$(( (TOTAL_FILES_SIZE / 1024 / 1024) + 8 ))
    if [ "$NEEDED_MB" -gt "$DISK_IMAGE_SIZE_MB" ]; then
        DISK_IMAGE_SIZE_MB="$NEEDED_MB"
        warn "  Increasing image size to ${DISK_IMAGE_SIZE_MB}MB to fit all files"
    fi

    # Create empty image file
    dd if=/dev/zero of="$IMG_FILE" bs=1M count="$DISK_IMAGE_SIZE_MB" 2>/dev/null
    info "  Created ${DISK_IMAGE_SIZE_MB}MB image: $IMG_FILE"

    # Create MBR partition table with a single FAT32 partition
    # Type 0x0B = Win95 FAT32, bootable flag set
    # Start at sector 2048 (1MB aligned, standard for modern SD cards)
    # Determinism: sfdisk generates a fresh random disk id per run; in
    # SOURCE_DATE_EPOCH mode we pin it with an explicit label-id (derived
    # from the epoch) so byte 440-443 of the MBR is stable.
    info "  Writing partition table..."
    if [ -n "$SOURCE_DATE_EPOCH" ]; then
        printf 'label: dos\nunit: sectors\nlabel-id: 0x%s\n\nstart=2048, type=0b, bootable\n' \
            "$DETERMINISTIC_DISK_ID" | sfdisk "$IMG_FILE" >/dev/null 2>&1
    else
        sfdisk "$IMG_FILE" << 'SFDISK_EOF' 2>/dev/null
label: dos
unit: sectors

start=2048, type=0b, bootable
SFDISK_EOF
    fi

    # Set up loop device for the partition
    # We calculate the partition offset manually: sector 2048 * 512 bytes = 1048576
    PART_OFFSET=$((2048 * 512))
    PART_SIZE=$(( (DISK_IMAGE_SIZE_MB * 1024 * 1024) - PART_OFFSET ))

    # Format the FAT32 partition inside the image
    # Using mtools to avoid requiring root/loop devices
    info "  Formatting FAT32 partition..."
    LOOP_DEV=""

    # Prefer the loop-device method ONLY when running as root AND a loop device is
    # actually attachable. Plain Docker/CI containers run as root but have NO loop
    # devices -> `losetup` fails -> with `set -e` the WHOLE build aborts here. Detect
    # that up front and fall back to the portable mtools method (no root, no loops).
    # SOURCE_DATE_EPOCH mode ALWAYS uses the mtools method: mount+cp embeds the
    # kernel wall clock into FAT directory entries (create times) which no stock
    # tool option can pin, so the loop path is not byte-reproducible. Forcing the
    # mtools path also makes root and non-root deterministic builds agree
    # byte-for-byte. (Default mode keeps the historical root-loop behavior.)
    USE_LOOP=false
    if [ -z "$SOURCE_DATE_EPOCH" ] && [ "$(id -u)" = "0" ] && losetup -f >/dev/null 2>&1; then
        USE_LOOP=true
    fi
    if [ -n "$SOURCE_DATE_EPOCH" ] && [ "$(id -u)" = "0" ]; then
        info "  Deterministic mode: using mtools assembly (loop/mount path embeds wall-clock FAT times)"
    fi

    if $USE_LOOP; then
        info "  Formatting FAT32 partition (loop device method)..."
        if LOOP_DEV=$(losetup --find --show --offset "$PART_OFFSET" --sizelimit "$PART_SIZE" "$IMG_FILE" 2>/dev/null); then
            mkfs.vfat -F 32 -n "DCENTOS" "$LOOP_DEV" >/dev/null 2>&1
            MOUNT_POINT=$(mktemp -d)
            if mount "$LOOP_DEV" "$MOUNT_POINT" 2>/dev/null; then
                for f in BOOT.BIN uEnv.txt system.bit uImage devicetree.dtb uramdisk.image.gz; do
                    [ -f "$SD_OUTPUT_DIR/$f" ] && { cp "$SD_OUTPUT_DIR/$f" "$MOUNT_POINT/"; info "    Copied $f"; }
                done
                umount "$MOUNT_POINT"
                info "  Disk image created successfully (loop device method)"
            else
                warn "  mount failed; falling back to mtools"; USE_LOOP=false
            fi
            rmdir "$MOUNT_POINT" 2>/dev/null || true
            losetup -d "$LOOP_DEV" 2>/dev/null || true
        else
            warn "  losetup failed; falling back to mtools"; USE_LOOP=false
        fi
    fi

    if ! $USE_LOOP; then
        # Portable fallback: mtools (works as root or non-root, no loop devices --
        # the only method that works in Docker/CI). MTOOLS_SKIP_CHECK=1 bypasses
        # geometry warnings.
        # Determinism (SOURCE_DATE_EPOCH mode):
        #   - mkfs.vfat gets `-i <epoch-derived id>`: the FAT32 volume id in
        #     BOTH the primary and backup VBR is time-derived otherwise.
        #   - mkfs.vfat gets `--invariant`: the volume-label root-dir entry
        #     carries a creation time; --invariant pins it to dosfstools'
        #     constant sentinel (2015-03-14 09:26:52) instead of the clock.
        #   - mcopy natively honors SOURCE_DATE_EPOCH (exported above, with
        #     TZ=UTC -- mtools converts through local time) for the FAT
        #     create/write times of every copied file.
        info "  Formatting FAT32 partition (mtools method)..."
        PART_TMP=$(mktemp)
        # bs=1M, NOT bs=1: the partition offset (1 MiB) and size are whole-MB aligned,
        # so block copy is exact. bs=1 copies ~63 MB byte-by-byte and takes minutes.
        dd if="$IMG_FILE" of="$PART_TMP" bs=1M skip=$((PART_OFFSET / 1048576)) count=$((PART_SIZE / 1048576)) 2>/dev/null
        if [ -n "$SOURCE_DATE_EPOCH" ]; then
            mkfs.vfat -F 32 -n "DCENTOS" --invariant -i "$DETERMINISTIC_DISK_ID" "$PART_TMP" >/dev/null 2>&1
        else
            mkfs.vfat -F 32 -n "DCENTOS" "$PART_TMP" >/dev/null 2>&1
        fi

        export MTOOLS_SKIP_CHECK=1
        for f in BOOT.BIN uEnv.txt system.bit uImage devicetree.dtb uramdisk.image.gz; do
            [ -f "$SD_OUTPUT_DIR/$f" ] && { mcopy -i "$PART_TMP" "$SD_OUTPUT_DIR/$f" "::"; info "    Copied $f"; }
        done

        dd if="$PART_TMP" of="$IMG_FILE" bs=1M seek=$((PART_OFFSET / 1048576)) conv=notrunc 2>/dev/null
        rm -f "$PART_TMP"
        info "  Disk image created successfully (mtools method)"
    fi

    IMG_SIZE=$(stat -c%s "$IMG_FILE" 2>/dev/null || stat -f%z "$IMG_FILE")
    info "  dcentos-sd.img: $((IMG_SIZE / 1024 / 1024)) MB ($IMG_SIZE bytes)"
    info "  Flash with: dd if=dcentos-sd.img of=/dev/sdX bs=4M status=progress"
    info "  Or use balenaEtcher / Rufus on Windows"
else
    info "Skipping disk image creation (use --disk-image to enable)"
    info "  Copy files manually to a FAT32-formatted SD card instead"
fi

# =============================================================================
# Phase 8: Generate Build Info and Summary
# =============================================================================

header "Build Summary"

# Generate machine-readable build info
# Determinism: in SOURCE_DATE_EPOCH mode the recorded build date derives from
# the epoch (so the manifest/BUILD_INFO metadata matches the timestamps
# embedded in the image bytes); unset, it is the actual build clock (GNU date
# -d @epoch; this builder already requires Linux coreutils).
if [ -n "$SOURCE_DATE_EPOCH" ]; then
    BUILD_DATE=$(date -u -d "@$SOURCE_DATE_EPOCH" +"%Y-%m-%d %H:%M:%S UTC")
else
    BUILD_DATE=$(date -u +"%Y-%m-%d %H:%M:%S UTC")
fi
ROOTFS_SHA256=$(sha256sum "$ROOTFS_INPUT" | awk '{print $1}')
URAMDISK_SHA256=$(sha256sum "$SD_OUTPUT_DIR/uramdisk.image.gz" | awk '{print $1}')

if [ -f "$SD_OUTPUT_DIR/dcentos-sd.img" ]; then
    S9_SD_IMAGE="$SD_OUTPUT_DIR/dcentos-sd.img"
    S9_SD_MANIFEST="$S9_SD_IMAGE.manifest.json"
    S9_SD_IMAGE_SIZE=$(stat -c%s "$S9_SD_IMAGE" 2>/dev/null || stat -f%z "$S9_SD_IMAGE")
    S9_SD_IMAGE_SHA256=$(sha256sum "$S9_SD_IMAGE" | awk '{print $1}')
    if $STANDALONE; then
        S9_SD_TARGET="$S9_BOARD_TARGET-sd-standalone"
    else
        S9_SD_TARGET="$S9_BOARD_TARGET-sd-piggyback"
    fi
    s9_sd_artifact_bool() {
        if [ -f "$SD_OUTPUT_DIR/$1" ]; then
            printf 'true'
        else
            printf 'false'
        fi
    }
    S9_SD_COMPLETE=true
    for required in uImage devicetree.dtb uEnv.txt system.bit uramdisk.image.gz; do
        [ -f "$SD_OUTPUT_DIR/$required" ] || S9_SD_COMPLETE=false
    done
    if $STANDALONE && [ ! -f "$SD_OUTPUT_DIR/BOOT.BIN" ]; then
        S9_SD_COMPLETE=false
    fi
    cat > "$S9_SD_MANIFEST" <<EOF
{
  "schema": "dcentos.am1_s9_sd_image_manifest.v1",
  "target": "$S9_SD_TARGET",
  "image": "$(basename "$S9_SD_IMAGE")",
  "image_size_bytes": $S9_SD_IMAGE_SIZE,
  "image_sha256": "$S9_SD_IMAGE_SHA256",
  "created_utc": "$BUILD_DATE",
  "boot_artifacts_complete": $S9_SD_COMPLETE,
  "artifacts": {
    "BOOT.bin": $(s9_sd_artifact_bool BOOT.BIN),
    "uImage": $(s9_sd_artifact_bool uImage),
    "devicetree.dtb": $(s9_sd_artifact_bool devicetree.dtb),
    "uEnv.txt": $(s9_sd_artifact_bool uEnv.txt),
    "bitstream": $(s9_sd_artifact_bool system.bit),
    "rootfs": $(s9_sd_artifact_bool uramdisk.image.gz)
  }
}
EOF
fi

cat > "$SD_OUTPUT_DIR/BUILD_INFO.txt" << EOF
=== DCENT_OS $S9_MODEL_NAME SD Card Boot ===
Board target:     $S9_BOARD_TARGET
Build date:       $BUILD_DATE
Build mode:       $(if $STANDALONE; then echo 'Standalone SD boot (default)'; else echo 'BraiinsOS compatibility piggyback'; fi)
Disk image:       $(if $DISK_IMAGE; then echo 'Yes'; else echo 'No'; fi)

=== Component Sizes ===
EOF

for f in BOOT.BIN uEnv.txt system.bit uImage devicetree.dtb uramdisk.image.gz dcentos-sd.img; do
    if [ -f "$SD_OUTPUT_DIR/$f" ]; then
        FSIZE=$(stat -c%s "$SD_OUTPUT_DIR/$f" 2>/dev/null || stat -f%z "$SD_OUTPUT_DIR/$f")
        printf "%-22s %s bytes (%s KB)\n" "$f:" "$FSIZE" "$((FSIZE / 1024))" >> "$SD_OUTPUT_DIR/BUILD_INFO.txt"
    fi
done

cat >> "$SD_OUTPUT_DIR/BUILD_INFO.txt" << EOF

=== Checksums ===
$ROOTFS_STAGE_NAME SHA256: $ROOTFS_SHA256
uramdisk.image.gz SHA256: $URAMDISK_SHA256

=== Boot Chain ===
BOOT.BIN:   Proven BraiinsOS SD recovery image (FSBL+FPGA+U-Boot, ~2.5 MB)
FPGA:       BraiinsOS bitstream v0x00901002 (from mtd2_fpga1.bin)
Kernel:     Linux 4.4.92 OpenWrt/BraiinsOS (from mtd6_recovery.bin)
DTB:        Antminer S9 (from /sys/firmware/fdt)
Rootfs:     $ROOTFS_DESCRIPTION

=== SD Card Instructions ===
$(if $STANDALONE; then
    echo "MODE: Standalone SD boot (default)"
    echo "  1. Format SD card as FAT32 (or use dcentos-sd.img with dd/balenaEtcher)"
    echo "  2. Copy BOOT.BIN, uEnv.txt, system.bit, uImage, devicetree.dtb, uramdisk.image.gz to SD root"
    echo "  3. Power off the $S9_MODEL_NAME, move JP4 LEFT, insert SD, power on"
    echo "  4. Wait ~60-90 seconds"
    echo "  5. Keep the SD card inserted while using DCENT_OS"
    echo "  6. Open http://<miner_ip> and complete dashboard setup"
    echo "  7. SSH uses separately provisioned access; there is no release default password"
    echo ""
    echo "This image is SD-boot only; removing the SD card stops DCENT_OS from booting."
    echo "To revert: power off, remove SD, restore JP4 to RIGHT (NAND boot)"
else
    echo "MODE: BraiinsOS compatibility piggyback"
    echo "  1. Format SD card as FAT32 (or use dcentos-sd.img with dd/balenaEtcher)"
    echo "  2. Copy uEnv.txt, system.bit, uImage, devicetree.dtb, uramdisk.image.gz to SD root"
    echo "  3. Enable SD boot: ssh root@<miner_ip> 'fw_setenv sd_boot yes'"
    echo "  4. Insert SD card into control board slot"
    echo "  5. Reboot: ssh root@<miner_ip> 'reboot'"
    echo "  6. Wait ~60 seconds"
    echo "  7. Keep the SD card inserted while using DCENT_OS"
    echo "  8. Open http://<miner_ip> and complete dashboard setup"
    echo "     SSH uses the access provisioned for this image"
    echo ""
    echo "This path is still SD-boot only; removing the SD card stops DCENT_OS from booting."
    echo "To revert: ssh root@<ip> 'fw_setenv sd_boot' OR remove SD and reboot"
fi)
EOF

# Print summary to terminal
echo ""
echo -e "${BOLD}Output directory:${NC} $SD_OUTPUT_DIR/"
echo ""
echo -e "${BOLD}Files for SD card:${NC}"

TOTAL_SIZE=0
for f in BOOT.BIN uEnv.txt system.bit uImage devicetree.dtb uramdisk.image.gz; do
    if [ -f "$SD_OUTPUT_DIR/$f" ]; then
        FSIZE=$(stat -c%s "$SD_OUTPUT_DIR/$f" 2>/dev/null || stat -f%z "$SD_OUTPUT_DIR/$f")
        TOTAL_SIZE=$((TOTAL_SIZE + FSIZE))
        printf "  ${GREEN}%-22s${NC} %'d bytes (%s KB)\n" "$f" "$FSIZE" "$((FSIZE / 1024))"
    fi
done
echo "  ──────────────────────────────────"
printf "  ${BOLD}%-22s${NC} %'d bytes (%s MB)\n" "TOTAL" "$TOTAL_SIZE" "$((TOTAL_SIZE / 1024 / 1024))"

if [ -f "$SD_OUTPUT_DIR/dcentos-sd.img" ]; then
    IMG_SIZE=$(stat -c%s "$SD_OUTPUT_DIR/dcentos-sd.img" 2>/dev/null || stat -f%z "$SD_OUTPUT_DIR/dcentos-sd.img")
    echo ""
    printf "  ${GREEN}%-22s${NC} %'d bytes (%s MB)\n" "dcentos-sd.img" "$IMG_SIZE" "$((IMG_SIZE / 1024 / 1024))"
fi

# F-6 (Sweep-v3 PR-083): Ed25519-sign the raw S9 SD .img so the *proven*
# S9 card is not the only unsigned DCENT_OS artifact. The sweep doc said
# "wire S9 into build_in_docker.sh Phase-8c" — wrong target: the S9
# Docker arm is BOARD_POST_IMAGE="internal" (tarball, no .img); the
# proven S9 card comes from THIS standalone builder's --disk-image mode. The
# shared signer binds the exact image to a completeness manifest and the
# trusted release public key. Unsigned lab intent is explicit and refuses a
# stale sibling signature.
if [ -f "$SD_OUTPUT_DIR/dcentos-sd.img" ]; then
    SIGN_SD="$SCRIPT_DIR/sign_sd_image.sh"
    if [ ! -x "$SIGN_SD" ]; then
        error "sign_sd_image.sh not executable at $SIGN_SD"
    elif [ -n "${DCENT_RELEASE_SIGNING_KEY:-}" ]; then
        info "Signing dcentos-sd.img (Ed25519, release key)"
        bash "$SIGN_SD" "$SD_OUTPUT_DIR/dcentos-sd.img" \
            || error "SD .img signing failed (see sign_sd_image.sh output)"
    else
        info "Recording explicit unsigned-lab SD .img state"
        bash "$SIGN_SD" "$SD_OUTPUT_DIR/dcentos-sd.img" --allow-unsigned-lab \
            || error "unsigned-lab SD .img admission failed"
    fi
    # Operator-side verify sidecar (see emit_sha256_sidecar): emitted only
    # after the disk image + sign admission succeeded.
    emit_sha256_sidecar "$SD_OUTPUT_DIR/dcentos-sd.img"
fi

echo ""
if $STANDALONE; then
    echo -e "${BOLD}Boot mode: Standalone SD boot (default)${NC}"
    echo "  1. Copy ALL files above to a FAT32-formatted SD card"
    echo "     Or flash dcentos-sd.img directly with dd/balenaEtcher"
    echo "  2. Flash ONLY with raw/DD mode (Rufus DD / Etcher / dd) -- a Windows"
    echo "     'format this disk?' click destroys the squashfs partition."
    echo "  3. Power off the $S9_MODEL_NAME, move JP4 LEFT, insert SD, power on"
    echo "  4. Wait ~60-90 seconds for boot"
    echo "  5. Keep the SD card inserted while using DCENT_OS"
    echo "     Removing the SD card stops DCENT_OS from booting"
else
    echo -e "${BOLD}Boot mode: BraiinsOS compatibility piggyback${NC}"
    echo "  1. Copy uEnv.txt, system.bit, uImage, devicetree.dtb, uramdisk.image.gz to a FAT32-formatted SD card"
    echo "     Or flash dcentos-sd.img directly with dd/balenaEtcher"
    echo "  2. Enable SD boot on the miner (requires BraiinsOS):"
    echo "       ssh root@<miner_ip> 'fw_setenv sd_boot yes'"
    echo "  3. Insert SD card into S9 control board"
    echo "  4. Reboot the miner"
    echo "  5. Wait ~60 seconds for boot"
    echo "  6. Keep the SD card inserted while using DCENT_OS"
    echo "     Removing the SD card stops DCENT_OS from booting"
fi
echo ""
echo -e "  Setup: ${GREEN}http://<miner_ip>${NC}"
echo "  SSH: use separately provisioned access; there is no release default password"
echo ""
echo -e "  Write to SD card: ${CYAN}firmware/scripts/write_sd_card.sh${NC}"
echo ""
