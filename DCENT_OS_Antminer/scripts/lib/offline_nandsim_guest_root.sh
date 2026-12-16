#!/usr/bin/env bash
# Give the NAND harness a writable root entirely inside its disposable VM.
# The QEMU host export stays read-only; /data and all MTD nodes are guest-only.
set -euo pipefail

[ "$#" = 2 ] && [ "$1" = --command-file ] || {
    echo "ERROR: expected --command-file PATH" >&2; exit 2;
}
command_file=$2
case "$command_file" in
    /*) ;;
    *) echo "ERROR: guest command file must be absolute" >&2; exit 1 ;;
esac
[ -f "$command_file" ] && [ ! -L "$command_file" ] || {
    echo "ERROR: guest command file is absent or a symlink" >&2; exit 1;
}
[ "$(id -u)" = 0 ] || { echo "ERROR: NAND guest must run as root" >&2; exit 1; }
grep -Eq '(^| )dcent.offline_nandsim=1( |$)' /proc/cmdline || {
    echo "ERROR: NAND guest-root setup requires the dedicated VM boot marker" >&2
    exit 1
}
awk '$2 == "/" && index("," $4 ",", ",ro,") { found=1 }
     END { exit found ? 0 : 1 }' /proc/mounts || {
    echo "ERROR: NAND guest requires a read-only host root transport" >&2
    exit 1
}
for interface in /sys/class/net/*; do
    [ "${interface##*/}" = lo ] || {
        echo "ERROR: NAND guest unexpectedly has a network interface" >&2
        exit 1
    }
done

guest_root=/run/dcent-nandsim-root
[ ! -e "$guest_root" ] && [ ! -L "$guest_root" ] || {
    echo "ERROR: refusing to reuse an existing NAND guest root" >&2
    exit 1
}
mkdir -m 0700 "$guest_root"
mount -t tmpfs -o mode=0755 tmpfs "$guest_root"

# Read-only host transport remains below these guest namespace binds. Any
# writable overlays virtme supplies are also backed by guest RAM, never --rw.
for directory in usr etc home opt root var; do
    [ -d "/$directory" ] || continue
    mkdir "$guest_root/$directory"
    mount --bind "/$directory" "$guest_root/$directory"
done
for directory in bin sbin lib lib64; do
    if [ -L "/$directory" ]; then
        ln -s "$(readlink "/$directory")" "$guest_root/$directory"
    elif [ -d "/$directory" ]; then
        mkdir "$guest_root/$directory"
        mount --bind "/$directory" "$guest_root/$directory"
    fi
done
for filesystem in dev proc sys; do
    mkdir "$guest_root/$filesystem"
    mount --rbind "/$filesystem" "$guest_root/$filesystem"
done
mkdir "$guest_root/tmp" "$guest_root/run" "$guest_root/data"
chmod 1777 "$guest_root/tmp"
(umask 077; printf '%s\n' 'schema=dcent-nandsim-private-root-v1' \
    "boot_id=$(cat /proc/sys/kernel/random/boot_id)" >"$guest_root/run/dcent-nandsim-private-root")
echo 'OFFLINE_NANDSIM_GUEST_ROOT_OK backing=tmpfs host_transport=read-only network=none'
exec chroot "$guest_root" /bin/bash "$command_file"
