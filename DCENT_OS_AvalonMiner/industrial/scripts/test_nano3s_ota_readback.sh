#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Run the pinned SDK's patched OTA and MTD suites on host fixtures.

set -eu

if [ "$#" -ne 1 ]; then
    printf 'Usage: %s /path/to/pinned-canaan-sdk\n' "$0" >&2
    exit 2
fi

project=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
overlay="$project/meta-dcent-nano3s/recipes-apps/avalon-miner"
revision=$(sed -n 's/^DCENT_NANO3S_MINER_REV = "\([0-9a-f]*\)"$/\1/p' \
    "$overlay/avalon-miner_1.0.bbappend")
if [ "${#revision}" -ne 40 ]; then
    printf 'The Nano 3S miner recipe does not pin a full SDK revision.\n' >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
git -C "$1" archive --format=tar --output="$work/miner.tar" "$revision" apps/miner
mkdir "$work/source"
tar -xf "$work/miner.tar" --strip-components=2 -C "$work/source"
git -C "$work/source" apply \
    "$overlay/files/0001-verify-ota-nand-readback-before-slot-switch.patch"

cd "$work/source"
# The MTD suite interposes open(). With glibc fortification, open() can be
# redirected to __open_2() and miss the fixture.
cc -std=gnu11 -Wall -Wextra -Werror=format -O2 -UNDEBUG -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 \
    -Ihal/platform/linux -Iosif hal/tests/test_mtd_dev.c hal/platform/linux/mtd_dev.c \
    -o "$work/test_mtd_dev"
cc -std=gnu11 -Wall -Wextra -Werror=format -O2 -UNDEBUG \
    -Iapp -Ihal/platform/linux -Iosif -Iminer_mgmt/ota -Icommon/proto -Icommon/log \
    -Icommon/util -Icommon/ini -Iminer_core/stratum -Icommon/pool -Icommon/cfgwr \
    -Iminer_mgmt/net -Ihal/board -Itests/fixtures miner_mgmt/tests/test_mm_ota.c \
    -o "$work/test_mm_ota"

cd "$work"
./test_mtd_dev
./test_mm_ota
