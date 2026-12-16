#!/bin/sh
#
# AM335x-safe early init for DCENT_OS BB SD/initramfs boots.

PATH=/usr/bin:/bin:/usr/sbin:/sbin

mountpoint_quiet() {
    grep -qs " $1 " /proc/mounts 2>/dev/null
}

mountpoint_quiet /proc || mount -t proc proc /proc 2>/dev/null || true
mountpoint_quiet /sys || mount -t sysfs sysfs /sys 2>/dev/null || true

if [ ! -e /dev/console ]; then
    mount -t devtmpfs devtmpfs /dev 2>/dev/null || mount -t tmpfs -o size=1m,mode=0755 tmpfs /dev 2>/dev/null || true
    [ -e /dev/console ] || mknod -m 600 /dev/console c 5 1 2>/dev/null || true
    [ -e /dev/null ] || mknod -m 666 /dev/null c 1 3 2>/dev/null || true
    [ -e /dev/zero ] || mknod -m 666 /dev/zero c 1 5 2>/dev/null || true
    [ -e /dev/tty ] || mknod -m 666 /dev/tty c 5 0 2>/dev/null || true
    [ -e /dev/random ] || mknod -m 444 /dev/random c 1 8 2>/dev/null || true
    [ -e /dev/urandom ] || mknod -m 444 /dev/urandom c 1 9 2>/dev/null || true
fi

mkdir -p /dev/pts /dev/shm /tmp /run/lock /run/dropbear /var/run /var/log /etc/dropbear /data/dcent
mountpoint_quiet /dev/pts || mount -t devpts devpts /dev/pts -o gid=5,mode=620 2>/dev/null || true
mountpoint_quiet /tmp || mount -t tmpfs -o size=64m,mode=1777 tmpfs /tmp 2>/dev/null || true
mountpoint_quiet /run || mount -t tmpfs -o size=4m,mode=0755 tmpfs /run 2>/dev/null || true

ln -sf /proc/self/fd /dev/fd 2>/dev/null || true
ln -sf fd/0 /dev/stdin 2>/dev/null || true
ln -sf fd/1 /dev/stdout 2>/dev/null || true
ln -sf fd/2 /dev/stderr 2>/dev/null || true
ln -sf ../tmp/log /dev/log 2>/dev/null || true

ip link set lo up 2>/dev/null || true
ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true

for class_dir in /sys/class/mtd/mtd* /sys/class/tty/ttyO* /sys/class/i2c-dev/i2c-* /sys/class/gpio/gpiochip*; do
    [ -e "$class_dir/dev" ] || continue
    name=$(basename "$class_dir")
    dev=$(cat "$class_dir/dev" 2>/dev/null || true)
    [ -n "$dev" ] || continue
    major=${dev%%:*}
    minor=${dev##*:}
    case "$class_dir" in
        /sys/class/mtd/*) mknod -m 660 "/dev/$name" c "$major" "$minor" 2>/dev/null || true ;;
        /sys/class/tty/*) mknod -m 660 "/dev/$name" c "$major" "$minor" 2>/dev/null || true ;;
        /sys/class/i2c-dev/*) mknod -m 660 "/dev/$name" c "$major" "$minor" 2>/dev/null || true ;;
        /sys/class/gpio/*) mknod -m 660 "/dev/$name" c "$major" "$minor" 2>/dev/null || true ;;
    esac
done

touch /tmp/resolv.conf 2>/dev/null || true
[ -e /etc/resolv.conf ] || ln -s /tmp/resolv.conf /etc/resolv.conf 2>/dev/null || true

chmod 0700 /data/dcent 2>/dev/null || true
hostname dcentos-bb 2>/dev/null || true

dcent_write_mining_installed_handoff() {
    _default_route="${1:-operator_staged}"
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
dcent_write_mining_installed_handoff operator_staged

echo "DCENT_OS AM335x early init complete"
