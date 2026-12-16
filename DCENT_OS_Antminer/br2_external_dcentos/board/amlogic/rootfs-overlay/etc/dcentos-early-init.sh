#!/bin/sh
#
# DCENTos Amlogic early init — devtmpfs-aware /dev + writable /tmp and /run.
# D-Central Technologies, 2026.
#
# WHY THIS FILE EXISTS (wave-8 K1 twin defect D2, drop-1 amlogic capsules):
# dcentos-init (the Rust PID 1 that the amlogic post-build installs as
# /sbin/init) runs /etc/dcentos-early-init.sh when one is present and ONLY
# falls back to its built-in minimal environment when the file is absent
# (dcentrald/dcentos-init/src/main.rs run_early_init). That fallback
# unconditionally mounts a bare 512k tmpfs OVER /dev. On amlogic the
# Buildroot /init has already mounted the kernel-populated devtmpfs on /dev
# before exec'ing /sbin/init, so every lane without an early-init script got
# the fallback's tmpfs stacked on top: the kernel device nodes
# (/dev/ttyS1-3, /dev/i2c-*, /dev/mtd*, /dev/gpiochip*, ...) were shadowed
# and never materialized in the final namespace (K1 census 2026-10-08:
# "tmpfs on /dev type tmpfs (rw,relatime,size=512k,mode=755)" over
# "devtmpfs on /dev"). This file makes the script path taken instead.
#
# The tmpfs-on-/dev pattern itself remains LOAD-BEARING only on kernels
# WITHOUT devtmpfs — the BraiinsOS 4.4.0-xilinx Zynq donor, see
# board/zynq/rootfs-overlay/etc/dcentos-early-init.sh. The no-devtmpfs
# branch below preserves that shape (tmpfs + essential mknods + sysfs
# enumeration) as a fail-safe, but the kernel's own devtmpfs is preferred
# whenever it is available — mirroring the AM335x-safe precedent in
# board/beaglebone/am3-bb/rootfs-overlay/etc/dcentos-early-init.sh.
#
# Product overlays that ship their OWN etc/dcentos-early-init.sh (the
# storage admission gates: am3-s19jpro-aml, am3-bm1362-nopic,
# am3-s19kpro-nopic) are applied after the shared overlay and override this
# file; their admission semantics stay authoritative and unchanged.
#
# CONTRACT (dcentos-init run_early_init): a non-zero exit leaves the system
# console-only with no S-services. Every leg below is therefore best-effort
# with at least the tolerance of the built-in fallback it replaces, and the
# script always exits 0. It performs NO admission, mutation-policy, or
# storage decision of its own — those gates live elsewhere and are untouched.
#
# Pinned by scripts/test_early_init_dev_mount.py.

PATH=/usr/bin:/bin:/usr/sbin:/sbin

# Mount-table source. Production default /proc/mounts; the override exists so
# the double-mount guard logic can be exercised against fixture tables in
# scripts/test_early_init_dev_mount.py without a live system.
DCENT_PROC_MOUNTS=${DCENT_PROC_MOUNTS:-/proc/mounts}

dcent_mounted_type() {
    # dcent_mounted_type <mountpoint> <fstype> — exit 0 iff <mountpoint> is
    # already backed by <fstype> per the mount table.
    grep -qs " $1 $2 " "$DCENT_PROC_MOUNTS"
}

# --- /dev: prefer the kernel-populated devtmpfs; never stack over it ---
if ! dcent_mounted_type /dev devtmpfs; then
    if mount -t devtmpfs devtmpfs /dev 2>/dev/null; then
        echo "[OK] devtmpfs mounted on /dev"
    else
        # Kernel without devtmpfs support (not expected on the amlogic donor
        # kernels; the Zynq-shaped fail-safe): writable tmpfs + the essential
        # nodes + sysfs enumeration, so the serial-platform services can run.
        echo "[WARN] no devtmpfs on /dev — falling back to tmpfs + mknod"
        if mount -t tmpfs -o size=512k,mode=0755 tmpfs /dev 2>/dev/null; then
            mknod -m 600 /dev/console c 5 1 2>/dev/null || true
            mknod -m 666 /dev/null c 1 3 2>/dev/null || true
            mknod -m 666 /dev/zero c 1 5 2>/dev/null || true
            mknod -m 666 /dev/tty c 5 0 2>/dev/null || true
            mknod -m 444 /dev/urandom c 1 9 2>/dev/null || true
            mknod -m 444 /dev/random c 1 8 2>/dev/null || true
            mknod -m 600 /dev/kmsg c 1 11 2>/dev/null || true
        else
            echo "[!!] writable /dev setup failed; continuing with the initramfs /dev" >&2
        fi
    fi
fi

# Nodes/dirs devtmpfs does not create itself (same set the dcentos-init
# fallback and the BB early-init provide). All idempotent.
mkdir -p /dev/pts /dev/shm 2>/dev/null || true
dcent_mounted_type /dev/pts devpts || \
    mount -t devpts devpts /dev/pts -o gid=5,mode=620 2>/dev/null || true
[ -e /dev/fd ] || ln -s /proc/self/fd /dev/fd 2>/dev/null || true
[ -e /dev/stdin ] || ln -s fd/0 /dev/stdin 2>/dev/null || true
[ -e /dev/stdout ] || ln -s fd/1 /dev/stdout 2>/dev/null || true
[ -e /dev/stderr ] || ln -s fd/2 /dev/stderr 2>/dev/null || true

# --- Writable runtime areas (the same budgets the fallback provided) ---
mkdir -p /tmp /run/lock 2>/dev/null || true
dcent_mounted_type /tmp tmpfs || \
    mount -t tmpfs -o size=64m,mode=1777 tmpfs /tmp 2>/dev/null || true
dcent_mounted_type /run tmpfs || \
    mount -t tmpfs -o size=1m,mode=0755 tmpfs /run 2>/dev/null || true

# --- Loopback for local DCENT_OS services/API access (zynq + bb parity) ---
ip link set lo up 2>/dev/null || true

# --- Hostname from the image identity, fallback to the family name ---
if [ -r /etc/hostname ]; then
    hostname -F /etc/hostname 2>/dev/null || true
else
    hostname dcentos 2>/dev/null || true
fi

echo "DCENTos amlogic early-init: devtmpfs-aware /dev, /tmp and /run ready"
exit 0
