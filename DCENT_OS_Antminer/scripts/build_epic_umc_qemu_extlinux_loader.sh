#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Build the generic Cortex-A7 model loader for ordinary ePIC management cards.
set -eu
umask 077

if [ "$#" -ne 2 ]; then
    printf '%s\n' 'Usage: build_epic_umc_qemu_extlinux_loader.sh U_BOOT_ARCHIVE NEW_OUTPUT_DIRECTORY' >&2
    exit 2
fi

archive=$(realpath "$1")
output=$(realpath -m "$2")
archive_hash=b4f032848e56cc8f213ad59f9132c084dbbb632bc29176d024e58220e0efdf4a
printf '%s  %s\n' "$archive_hash" "$archive" | sha256sum --check --quiet
mkdir "$output"
work=$(mktemp -d "$output/.u-boot-work.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
tar -xjf "$archive" -C "$work"
source=$work/u-boot-2025.10
build=$work/build
mkdir "$build"

export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1793491200
make -C "$source" O="$build" ARCH=arm CROSS_COMPILE=arm-linux-gnueabihf- qemu_arm_defconfig > "$output/BUILD.log" 2>&1
"$source/scripts/config" --file "$build/.config" \
    --enable CMD_SYSBOOT --enable CMD_BOOTZ --enable CMD_EXT4 --enable CMD_PART \
    --enable CMD_VIRTIO --enable BOOTMETH_EXTLINUX --enable HUSH_PARSER \
    --disable ENV_IS_IN_FLASH --enable ENV_IS_NOWHERE --disable EFI_LOADER --disable TOOLS_MKEFICAPSULE \
    --set-str IDENT_STRING '-dcent-epic-model' \
    --set-str BOOTCOMMAND 'setenv boot_targets virtio; setenv fdt_addr_r 0x43000000; bootflow scan -lb'
make -C "$source" O="$build" ARCH=arm CROSS_COMPILE=arm-linux-gnueabihf- olddefconfig >> "$output/BUILD.log" 2>&1
make -C "$source" -j4 O="$build" ARCH=arm CROSS_COMPILE=arm-linux-gnueabihf- u-boot.bin >> "$output/BUILD.log" 2>&1
cp -- "$build/u-boot.bin" "$output/u-boot-qemu.bin"
cp -- "$build/.config" "$output/QEMU-UBOOT.config"
(cd "$output" && sha256sum u-boot-qemu.bin QEMU-UBOOT.config > SHA256SUMS)
