#!/bin/sh
# Exact BM1396 native SD: read-only ext2 root and UUID-bound writable SD data.
# No NAND/UBI nodes, attach, mount, environment update or FPGA/GPIO writes.
set -eu
case "$(cat /etc/dcentos/board_target)" in am2-s17e|am2-t17e) ;; *) exit 80 ;; esac
hostname "$(cat /etc/hostname)"
mount -t proc proc /proc 2>/dev/null || [ -r /proc/mounts ]
mount -t sysfs sysfs /sys 2>/dev/null || [ -d /sys/class ]
mount -t tmpfs -o size=1m,mode=0755 tmpfs /dev
mknod -m 600 /dev/console c 5 1
mknod -m 666 /dev/null c 1 3
mknod -m 666 /dev/zero c 1 5
mknod -m 666 /dev/tty c 5 0
mknod -m 666 /dev/ptmx c 5 2
mknod -m 444 /dev/random c 1 8
mknod -m 444 /dev/urandom c 1 9
mknod -m 600 /dev/mem c 1 1
mknod -m 600 /dev/kmsg c 1 11
mkdir -p /dev/pts /dev/shm
ln -s /proc/self/fd /dev/fd
ln -s fd/0 /dev/stdin
ln -s fd/1 /dev/stdout
ln -s fd/2 /dev/stderr
mount -t devpts -o gid=5,mode=620 devpts /dev/pts
mount -t tmpfs -o size=32m,mode=1777 tmpfs /tmp
mount -t tmpfs -o size=16m,mode=0755 tmpfs /run
mkdir -p /run/dcentos /run/lock /run/dropbear

# Create only the native controller's required char nodes and SD block nodes.
for dcent_node in /sys/class/tty/ttyPS* /sys/class/watchdog/watchdog*; do
    [ -r "$dcent_node/dev" ] || continue
    dcent_name=${dcent_node##*/}
    dcent_numbers=$(cat "$dcent_node/dev")
    mknod -m 600 "/dev/$dcent_name" c "${dcent_numbers%:*}" "${dcent_numbers#*:}"
done
# Kernel4.6 may expose only the legacy misc watchdog class.
if [ ! -e /dev/watchdog ] && [ -r /sys/class/misc/watchdog/dev ]; then
    dcent_numbers=$(cat /sys/class/misc/watchdog/dev)
    mknod -m 600 /dev/watchdog c "${dcent_numbers%:*}" "${dcent_numbers#*:}"
elif [ ! -e /dev/watchdog ] && [ -e /dev/watchdog0 ]; then
    ln -s watchdog0 /dev/watchdog
fi
for dcent_name in mmcblk0 mmcblk0p1 mmcblk0p2 mmcblk0p3; do
    [ -r "/sys/class/block/$dcent_name/dev" ] || continue
    dcent_numbers=$(cat "/sys/class/block/$dcent_name/dev")
    mknod -m 600 "/dev/$dcent_name" b "${dcent_numbers%:*}" "${dcent_numbers#*:}"
done
ip link set lo up
ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true

dcent_root_uuid=$(cat /etc/dcentos/bm1396-root-uuid)
dcent_data_uuid=$(cat /etc/dcentos/bm1396-data-uuid)
# Fixed ext2/ext4 superblock UUID field (1024+104), read-only. The pinned
# BusyBox has dd/hexdump; a standalone blkid binary is not assumed.
dcent_ext_uuid() {
    dd if="$1" bs=1 skip=1128 count=16 2>/dev/null | hexdump -v -e '1/1 "%02x"'
}
[ "$(dcent_ext_uuid /dev/mmcblk0p2)" = "$(printf '%s' "$dcent_root_uuid" | tr -d '-')" ] || exit 81
[ "$(dcent_ext_uuid /dev/mmcblk0p3)" = "$(printf '%s' "$dcent_data_uuid" | tr -d '-')" ] || exit 81
awk '$2 == "/" && $3 == "ext2" { n++; c=split($4,a,","); for(i=1;i<=c;i++) if(a[i]=="ro") r++ }
     END { exit (n==1 && r==1) ? 0 : 1 }' /proc/mounts || exit 81
mount -t ext4 -o rw,nodev,nosuid /dev/mmcblk0p3 /data || exit 82
mkdir -p /data/dcent /data/keys/dropbear /data/config /data/logs
chmod 0700 /data/dcent /data/keys

# Donor kernel has no overlayfs. A small tmpfs copy makes ordinary config,
# resolv.conf and host-key files writable; durable API data stays on SD /data.
mkdir -p /run/bm1396-etc /run/bm1396-root
cp -a /etc/. /run/bm1396-etc/
cp -a /root/. /run/bm1396-root/
mount --bind /run/bm1396-etc /etc
mount --bind /run/bm1396-root /root
chmod 0700 /root
if [ -x /usr/sbin/seed-entropy ]; then
    # The public seed can be absent during a durable rotation. Let the
    # helper reconcile every known transaction name, including dangling links.
    for dcent_seed_state in random-seed .random-seed.consumed .random-seed.credited \
        .random-seed.born .random-seed.born.new .random-seed.new; do
        if [ -e "/data/keys/$dcent_seed_state" ] || [ -L "/data/keys/$dcent_seed_state" ]; then
            if ! /usr/sbin/seed-entropy /data/keys/random-seed; then
                echo "BM1396 saved entropy reconciliation deferred." >&2
            fi
            break
        fi
    done
fi
printf '%s\n' "$dcent_data_uuid" > /run/dcentos/bm1396-sd-data-ready
dcent_write_mining_installed_handoff() {
    _default_route="${1:-sd_trial_boot_only}"
    [ -r /proc/sys/kernel/random/boot_id ] || return 0
    [ -r /etc/dcentos/board_target ] || return 0
    _boot_id=$(tr -cd 'A-Za-z0-9._:-' < /proc/sys/kernel/random/boot_id 2>/dev/null || true)
    _board=$(tr -cd 'A-Za-z0-9._:-' < /etc/dcentos/board_target 2>/dev/null || true)
    [ -n "$_boot_id" ] && [ -n "$_board" ] || return 0
    if [ -d /data ] && [ ! -L /data ]; then
        mkdir -p /data/dcentos 2>/dev/null && chmod 0755 /data/dcentos 2>/dev/null || true
    fi
    _sha=""
    if [ -r /etc/dcentos/image_sha256 ]; then
        _sha=$(tr -cd '0-9a-f' < /etc/dcentos/image_sha256 2>/dev/null || true)
    fi
    if [ "${#_sha}" -ne 64 ] && [ -r /etc/dcentos/runtime-image.json ] && command -v sha256sum >/dev/null 2>&1; then
        _sum=$(sha256sum /etc/dcentos/runtime-image.json 2>/dev/null || true)
        _sha=$(printf '%s' "${_sum%% *}" | tr -cd '0-9a-f')
    fi
    if [ "${#_sha}" -ne 64 ] && [ -r /usr/local/bin/dcentrald ] && command -v sha256sum >/dev/null 2>&1; then
        _sum=$(sha256sum /usr/local/bin/dcentrald 2>/dev/null || true)
        _sha=$(printf '%s' "${_sum%% *}" | tr -cd '0-9a-f')
    fi
    [ "${#_sha}" -eq 64 ] || return 0
    _device=""
    if [ -r /etc/dcentos/device_id ]; then
        _device=$(tr -cd 'A-Za-z0-9._:-' < /etc/dcentos/device_id 2>/dev/null || true)
    elif [ -r /sys/class/net/eth0/address ]; then
        _device=$(tr -cd 'A-Za-z0-9._:-' < /sys/class/net/eth0/address 2>/dev/null || true)
    fi
    if [ -z "$_device" ] && [ -r /etc/hostname ]; then
        _device=$(tr -cd 'A-Za-z0-9._:-' < /etc/hostname 2>/dev/null || true)
    fi
    [ -n "$_device" ] || _device="$_board"
    _rev=""
    if [ -r /etc/dcentos/revision ]; then
        _rev=$(tr -cd 'A-Za-z0-9._+-' < /etc/dcentos/revision 2>/dev/null || true)
    elif [ -r /etc/dcentos-version ]; then
        _rev=$(tr -cd 'A-Za-z0-9._+-' < /etc/dcentos-version 2>/dev/null || true)
    fi
    [ -n "$_rev" ] || _rev="0.11.0"
    _route=""
    if [ -r /etc/dcentos/install_route ]; then
        _route=$(tr -cd 'A-Za-z0-9._:-' < /etc/dcentos/install_route 2>/dev/null || true)
    fi
    [ -n "$_route" ] || _route="$_default_route"
    mkdir -p /run/dcentos 2>/dev/null || return 0
    chmod 0755 /run/dcentos 2>/dev/null || true
    _tmp="/run/dcentos/.mining-installed.json.tmp.$$"
    printf '{"boot_id":"%s","device":"%s","board_target":"%s","revision":"%s","image_sha256":"%s","install_route":"%s"}\n' \
        "$_boot_id" "$_device" "$_board" "$_rev" "$_sha" "$_route" > "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 0; }
    chmod 0644 "$_tmp" 2>/dev/null || true
    mv -f "$_tmp" /run/dcentos/mining-installed.json 2>/dev/null || rm -f "$_tmp"
}
dcent_write_mining_installed_handoff sd_trial_boot_only
echo "BM1396 native SD storage and device nodes ready."
