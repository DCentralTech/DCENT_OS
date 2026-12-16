#!/bin/sh
# Distinct program-failure fixture; real NAND/UBI/tools, no positive continuation.
export PATH=/i01/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
mkdir -p /run/lock
exec </dev/console >/dev/console 2>&1
finish() {
    rc=$?; trap - EXIT
    echo "DCENT_ARM_GUEST_EXIT=$rc"
    sync
    poweroff -f
    while :; do sleep 1; done
}
trap finish EXIT
GUARD=/i01/am2_ota_program_failure_guard.py
# Strict original-identity/fault checks run before any proc/name masking.
[ "$(tr '\000' '\n' < /proc/device-tree/compatible | head -n 1)" = linux,dummy-virt ]
[ "$(cat /i01/FIXTURE)" = dcent-i01-arm-kernel-ordinary-identity-v1 ]
[ "$(uname -r)" = 6.1.0-52-armmp ]
insmod /lib/modules/6.1.0-52-armmp/kernel/drivers/mtd/nand/raw/nandsim.ko id_bytes=0x20,0xaa,0x00,0x15 overridesize=11 parts=64,96,16,16,4,4,696,456,456 bch=0 bitflips=0 bbt=0 weakpages=11264:0
python3 "$GUARD" premise
awk 'NR>1 && $0 !~ /NAND simulator/ {exit 1} END {if(NR!=11) exit 1}' /proc/mtd
mount --bind /i01/proc-mtd /proc/mtd
mount --bind /run/am2-program-failure/cmdline-ram /proc/cmdline
mount --bind /i01/net /sys/class/net
i=0
while [ "$i" -lt 10 ]; do
    mount --bind "/i01/name$i" "/sys/class/mtd/mtd$i/name"
    i=$((i+1))
done
insmod /lib/modules/6.1.0-52-armmp/kernel/lib/crc16.ko
insmod /lib/modules/6.1.0-52-armmp/kernel/drivers/mtd/ubi/ubi.ko
insmod /lib/modules/6.1.0-52-armmp/kernel/lib/zstd/zstd_compress.ko
insmod /lib/modules/6.1.0-52-armmp/kernel/crypto/zstd.ko
insmod /lib/modules/6.1.0-52-armmp/kernel/crypto/deflate.ko
insmod /lib/modules/6.1.0-52-armmp/kernel/fs/ubifs/ubifs.ko
HELPER=/usr/libexec/dcentos/am2-nand-window
# Fixture initialization only: source native slot and empty inactive UBI.
"$HELPER" write dual10 fpga1 /i01/am2-fabric.itb
mkdir -p /var/lock /data
printf '/dev/mtd4 0x00000 0x20000 0x20000 1\n/dev/mtd4 0x20000 0x20000 0x20000 1\n' > /etc/fw_env.config
chmod 644 /etc/fw_env.config
fw_setenv -c /etc/fw_env.config -f /i01/env.defaults --script /i01/env.defaults
fw_setenv -c /etc/fw_env.config dcent_fixture_second_copy yes
"$HELPER" verify-env dual10
ubiformat /dev/mtd7 -q -y -O 2048
ubiattach -m 7 -d 0 -O 2048 --max-beb-per1024=20
for row in '0 kernel 2920448' '1 rootfs 22728704' '2 rootfs_data 26664960'; do
    set -- $row
    ubimkvol /dev/ubi0 -n "$1" -N "$2" -s "$3" -t dynamic
done
ubiupdatevol /dev/ubi0_0 /i01/kernel
ubiupdatevol /dev/ubi0_1 /i01/rootfs
mount -t ubifs -o rw ubi0:rootfs_data /data
mkdir -m 700 /data/dcent /data/keys /data/network /data/vendor-first-install
printf '[mining]\nenabled = false\n' > /data/dcentrald.toml
printf 'IP=192.0.2.10\nMASK=255.255.255.0\n' > /data/network/static
printf 'original recovery custody\n' > /data/vendor-first-install/receipt
ubiformat /dev/mtd8 -q -y -O 2048
mount --bind /run/am2-program-failure/cmdline-native1 /proc/cmdline
# Native read-only environment verification must not grant active FPGA writes.
"$HELPER" verify-env dual10
if "$HELPER" write dual10 fpga1 /i01/am2-fabric.itb; then
    echo 'ERROR: native active-FPGA write was admitted' >&2; exit 1
fi
export DCENT_SYSUPGRADE_OFFLINE_HARNESS=1
export DCENT_SYSUPGRADE_OFFLINE_MARKER=/i01/offline-marker
# The non-deployed production updater uses explicit offline forwarding proxies
# only for writer/fw_setenv observation; real helper/tool bytes and device and
# metadata paths are unchanged. The guard retains their full stdout/stderr/exit.
# The collector runs and retains real package admission, then the failing OTA.
python3 "$GUARD" run

# Expected refusal is the end of this fixture: no boot switch, observer or rollback.
