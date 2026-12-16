#!/bin/sh
#
# DCENTos Early Init — runs from inittab BEFORE /etc/init.d/rcS
# D-Central Technologies — DCENTos v0.4.0
#
# CRITICAL: BraiinsOS 4.4.0-xilinx kernel has CONFIG_DEVTMPFS=not set
# The kernel does NOT auto-populate /dev. We must:
#   1. Mount tmpfs on /dev
#   2. Create essential device nodes with mknod
#   3. Enumerate sysfs to create MTD/UBI/TTY nodes (eudev doesn't on this kernel)
#
# Squashfs rootfs is mounted read-only by kernel (bootargs: root=... r)
# This script sets up writable areas for runtime data.
#

EXTERNAL_MEDIA_POLICY=/usr/libexec/dcentos/zynq-external-media-ephemeral.sh
EXTERNAL_MEDIA_MARKER=${DCENTOS_EXTERNAL_MEDIA_MARKER:-/etc/dcentos/external-media-ephemeral-root}
EXTERNAL_MEDIA_EPHEMERAL=0
# Any marker object, including an unsafe symlink, fails closed into the
# no-MTD/no-UBI posture. The helper later requires an exact regular file before
# it declares the volatile runtime ready.
if [ -e "$EXTERNAL_MEDIA_MARKER" ] || [ -L "$EXTERNAL_MEDIA_MARKER" ]; then
    EXTERNAL_MEDIA_EPHEMERAL=1
fi
if [ "$EXTERNAL_MEDIA_EPHEMERAL" -eq 1 ]; then
    # The external-media producer binds these exact identity files.  Do not
    # infer AM2 from a UIO probe: a missing/misnamed board-control device would
    # otherwise fall through to the AM1 GPIO register map below.
    for identity_file in \
        /etc/dcentos/board_family \
        /etc/dcentos/platform \
        /etc/dcentos/board_target; do
        if [ ! -f "$identity_file" ] || [ -L "$identity_file" ]; then
            echo "[!!] External-media identity is absent or unsafe: $identity_file" >&2
            exit 80
        fi
    done
    [ "$(cat /etc/dcentos/board_family)" = "am2" ] || exit 80
    [ "$(cat /etc/dcentos/platform)" = "zynq-bm3-am2" ] || exit 80
    case "$(cat /etc/dcentos/board_target)" in
        am2-s19j|am2-s19pro) ;;
        *)
            echo "[!!] External-media target is not an admitted AM2 identity" >&2
            exit 80
            ;;
    esac
fi
if [ -r "$EXTERNAL_MEDIA_POLICY" ]; then
    . "$EXTERNAL_MEDIA_POLICY"
elif [ "$EXTERNAL_MEDIA_EPHEMERAL" -eq 1 ]; then
    echo "[!!] External-media policy helper is missing; persistent storage remains barred" >&2
fi

# --- Essential virtual filesystems ---
mount -t proc proc /proc
mount -t sysfs sysfs /sys

# --- Loopback interface (required for local DCENT_OS services and API access) ---
ip link set lo up
ip addr add 127.0.0.1/8 dev lo 2>/dev/null

# --- Writable /dev on tmpfs (NO devtmpfs in kernel!) ---
if ! mount -t tmpfs -o size=512k,mode=0755 tmpfs /dev; then
    echo "[!!] Writable /dev tmpfs mount failed" >&2
    [ "$EXTERNAL_MEDIA_EPHEMERAL" -eq 1 ] && exit 81
fi

# Essential device nodes (minimum for BusyBox init + early scripts)
mknod -m 600 /dev/console c 5 1
mknod -m 666 /dev/null c 1 3
mknod -m 666 /dev/zero c 1 5
mknod -m 666 /dev/tty c 5 0
mknod -m 444 /dev/urandom c 1 9
mknod -m 444 /dev/random c 1 8
if [ "$EXTERNAL_MEDIA_EPHEMERAL" -ne 1 ]; then
    mknod -m 660 /dev/mem c 1 1
    mknod -m 660 /dev/kmem c 1 2
fi
mknod -m 600 /dev/kmsg c 1 11
mkdir -p /dev/pts /dev/shm

# Standard /dev symlinks
ln -s /proc/self/fd /dev/fd
ln -s fd/0 /dev/stdin
ln -s fd/1 /dev/stdout
ln -s fd/2 /dev/stderr
ln -s ../tmp/log /dev/log

# devpts for pseudo-terminals (SSH sessions)
mount -t devpts devpts /dev/pts -o gid=5,mode=620

# --- Create device nodes from sysfs ---
# eudev/udevd on this 4.4.0 kernel doesn't create nodes for MTD/UBI/TTY.
# We enumerate sysfs and create them manually.

if [ "$EXTERNAL_MEDIA_EPHEMERAL" -eq 1 ]; then
    # /dev is a fresh tmpfs, so omitting these nodes removes the automatic
    # userspace path to NAND/UBI for this boot. Do not probe, attach, or mount
    # persistent flash from an external-media candidate.
    echo "[OK] External-media posture: MTD/UBI device-node creation suppressed"
else
# MTD devices (NAND flash partitions)
for mtd in /sys/class/mtd/mtd*; do
    name=$(basename "$mtd")
    dev=$(cat "$mtd/dev" 2>/dev/null)
    if [ -n "$dev" ]; then
        major=${dev%%:*}
        minor=${dev##*:}
        case "$name" in
            *ro) mknod -m 444 "/dev/$name" c "$major" "$minor" 2>/dev/null ;;
            # Writable raw MTD nodes are root-only.  In particular, the
            # evidence-backed redundant U-Boot environment admission requires
            # /dev/mtd4 to remain root:root 0600 before libubootenv can read or
            # mutate it.
            *)   mknod -m 600 "/dev/$name" c "$major" "$minor" 2>/dev/null ;;
        esac
    fi
done

# UBI devices (UBI volumes on NAND)
for ubi in /sys/class/ubi/ubi*; do
    name=$(basename "$ubi")
    dev=$(cat "$ubi/dev" 2>/dev/null)
    if [ -n "$dev" ]; then
        major=${dev%%:*}
        minor=${dev##*:}
        mknod -m 600 "/dev/$name" c "$major" "$minor" 2>/dev/null
    fi
done

# UBI control device
if [ -e /sys/class/misc/ubi_ctrl/dev ]; then
    dev=$(cat /sys/class/misc/ubi_ctrl/dev)
    major=${dev%%:*}
    minor=${dev##*:}
    mknod -m 600 /dev/ubi_ctrl c "$major" "$minor" 2>/dev/null
fi

# UBI block devices
for blk in /sys/class/block/ubiblock*; do
    name=$(basename "$blk")
    dev=$(cat "$blk/dev" 2>/dev/null)
    if [ -n "$dev" ]; then
        major=${dev%%:*}
        minor=${dev##*:}
        mknod -m 660 "/dev/$name" b "$major" "$minor" 2>/dev/null
    fi
done
fi

# TTY devices (serial ports)
for tty_dev in /sys/class/tty/ttyPS*; do
    name=$(basename "$tty_dev")
    dev=$(cat "$tty_dev/dev" 2>/dev/null)
    if [ -n "$dev" ]; then
        major=${dev%%:*}
        minor=${dev##*:}
        mknod -m 660 "/dev/$name" c "$major" "$minor" 2>/dev/null
    fi
done

# I2C/UIO nodes grant direct hardware-control access. External-media recovery
# is SSH-only and deliberately omits them until an exact hardware witness
# promotes this lane beyond host-artifact status.
if [ "$EXTERNAL_MEDIA_EPHEMERAL" -ne 1 ]; then
# I2C devices (for PIC voltage controllers, TMP75 sensors, EEPROM, PSU)
for i2c in /sys/class/i2c-dev/i2c-*; do
    name=$(basename "$i2c")
    dev=$(cat "$i2c/dev" 2>/dev/null)
    if [ -n "$dev" ]; then
        major=${dev%%:*}
        minor=${dev##*:}
        mknod -m 660 "/dev/$name" c "$major" "$minor" 2>/dev/null
    fi
done

# UIO devices (FPGA access — critical for hash board communication)
for uio in /sys/class/uio/uio*; do
    name=$(basename "$uio")
    dev=$(cat "$uio/dev" 2>/dev/null)
    if [ -n "$dev" ]; then
        major=${dev%%:*}
        minor=${dev##*:}
        mknod -m 666 "/dev/$name" c "$major" "$minor" 2>/dev/null
    fi
done
fi

# --- Writable tmpfs for runtime data ---
# /tmp: logs, temp files (squashfs /var/log -> ../tmp)
mount -t tmpfs -o size=64m,mode=1777 tmpfs /tmp

# /run: PID files, lock files (squashfs /var/run -> ../run, /var/lock -> ../run/lock)
mount -t tmpfs -o size=1m,mode=0755 tmpfs /run
mkdir -p /run/lock /run/dropbear

# --- Writable resolv.conf for DHCP/DNS ---
# Bind-mount a tmpfs-backed file over the read-only squashfs placeholder
touch /tmp/resolv.conf
mount --bind /tmp/resolv.conf /etc/resolv.conf

# --- SSH key setup (writable /root) ---
# Copy /root to tmpfs and overlay, so SSH authorized_keys can be written
if [ -d /root ]; then
    cp -a /root /tmp/root-copy 2>/dev/null
    mkdir -p /tmp/root-copy/.ssh
    chmod 700 /tmp/root-copy
    chmod 700 /tmp/root-copy/.ssh
    mount --bind /tmp/root-copy /root
fi

# --- Mount persistent storage, or enforce external-media volatility ---
# rootfs_data is a slot-local dynamic UBI volume on the selected firmware MTD.
# Its size is layout/profile data (the captured AM2 layout has 210 x 126,976
# usable bytes); it is not a universal 72 MB constant.
# UBIFS auto-creates the filesystem on first mount. Data survives reboots
# without modifying the read-only squashfs root image.
mkdir -p /data
if [ "$EXTERNAL_MEDIA_EPHEMERAL" -eq 1 ]; then
    if command -v dcent_external_media_prepare_ephemeral_root >/dev/null 2>&1 \
        && dcent_external_media_prepare_ephemeral_root; then
        :
    else
        echo "[!!] External-media ephemeral root is not ready; NAND/UBI remains barred" >&2
        exit 82
    fi
elif mount -t ubifs ubi0:rootfs_data /data 2>/dev/null; then
    echo "[OK] Persistent storage mounted at /data"
    # Create standard directories
    mkdir -p /data/config /data/profiles /data/keys /data/logs /data/overlay

    # Overlay /etc for persistent config changes
    # Lower = read-only squashfs /etc, Upper = writable NAND-backed overlay
    # Any writes to /etc go to upper layer on NAND, surviving reboots.
    mkdir -p /data/overlay/etc/upper /data/overlay/etc/work
    mount -t overlay overlay \
        -o lowerdir=/etc,upperdir=/data/overlay/etc/upper,workdir=/data/overlay/etc/work \
        /etc
    echo "[OK] Persistent /etc overlay active"

    # Reconcile the persistent saved-seed transaction.  The native helper
    # verifies /dev/urandom identity, mixes trusted saved bytes through the
    # normal write path, and accounts them separately with RNDADDENTROPY.
    # Input-pool accounting is observability only; successor generation is
    # independently gated on nonblocking-CRNG readiness.
    if [ -e /data/keys/random-seed ] || [ -L /data/keys/random-seed ] || \
       [ -e /data/keys/.random-seed.consumed ] || [ -L /data/keys/.random-seed.consumed ] || \
       [ -e /data/keys/.random-seed.credited ] || [ -L /data/keys/.random-seed.credited ] || \
       [ -e /data/keys/.random-seed.born ] || [ -L /data/keys/.random-seed.born ] || \
       [ -e /data/keys/.random-seed.born.new ] || [ -L /data/keys/.random-seed.born.new ] || \
       [ -e /data/keys/.random-seed.new ] || [ -L /data/keys/.random-seed.new ]; then
        _ent_before=$(cat /proc/sys/kernel/random/entropy_avail)
        if [ -x /usr/sbin/seed-entropy ]; then
            if /usr/sbin/seed-entropy /data/keys/random-seed; then
                _rc=0
            else
                _rc=$?
            fi
            _ent_after=$(cat /proc/sys/kernel/random/entropy_avail)
            echo "seed-entropy: ${_ent_before} -> ${_ent_after} bits (rc=${_rc})" > /dev/kmsg 2>/dev/null
            echo "seed-entropy: ${_ent_before} -> ${_ent_after} bits (rc=${_rc})" >> /tmp/seed-debug.log
            if [ "$_rc" -eq 0 ]; then
                echo "[OK] Entropy lifecycle reconciled (${_ent_before} -> ${_ent_after} bits)"
            else
                echo "[!!] Entropy lifecycle incomplete; replay remains blocked (seed-entropy rc=$_rc)"
            fi
        else
            _ent_after=$(cat /proc/sys/kernel/random/entropy_avail)
            echo "seed-entropy: helper missing; seed left untouched" >> /tmp/seed-debug.log
            echo "[!!] Entropy helper missing; refusing uncredited seed fallback"
        fi
    else
        echo "seed-entropy: NO SEED FILE" >> /tmp/seed-debug.log
        echo "[!!] No saved entropy seed; relying on live kernel CRNG initialization"
    fi

    # Ensure /etc/dropbear/ exists (overlayfs whiteout cleanup)
    # On older kernels, overlayfs can create whiteout entries that hide directories.
    # Force-create via the upper layer if the directory isn't visible.
    if [ ! -d /etc/dropbear ]; then
        # Remove any whiteout in upper layer, then create directory
        rm -f /data/overlay/etc/upper/dropbear 2>/dev/null
        mkdir -p /data/overlay/etc/upper/dropbear
        # Remount overlay to pick up the change
        umount /etc 2>/dev/null
        mount -t overlay overlay \
            -o lowerdir=/etc,upperdir=/data/overlay/etc/upper,workdir=/data/overlay/etc/work \
            /etc
    fi

    # Persist SSH host keys (no more regeneration on reboot!)
    if [ -d /data/keys/dropbear ] && [ -d /etc/dropbear ]; then
        # Restore saved keys into the overlayed /etc
        cp /data/keys/dropbear/* /etc/dropbear/ 2>/dev/null
        echo "[OK] SSH host keys restored from persistent storage"
    fi
else
    echo "[!!] Failed to mount persistent storage — running without persistence"
    # CRITICAL FALLBACK: Even without persistent storage, /etc MUST be writable
    # for dropbear SSH host key generation and DHCP resolv.conf updates.
    mkdir -p /tmp/etc-overlay/upper /tmp/etc-overlay/work
    mount -t overlay overlay \
        -o lowerdir=/etc,upperdir=/tmp/etc-overlay/upper,workdir=/tmp/etc-overlay/work \
        /etc
    echo "[OK] Tmpfs /etc overlay active (non-persistent)"
    # Ensure /etc/dropbear exists even without persistent storage
    mkdir -p /etc/dropbear 2>/dev/null
fi

if [ "$EXTERNAL_MEDIA_EPHEMERAL" -eq 1 ]; then
    # Stop before all FPGA GPIO, reset, fan, PIC, I2C, and /dev/mem control.
    # Networking and Dropbear are admitted later by the filtered initramfs
    # service surface; no mining/hardware owner is auto-started.
    echo "[OK] External-media AM2 identity and volatile root verified; hardware writes suppressed"
    exit 0
fi

# --- Export FPGA GPIO pins (platform-dependent) ---
# FIX (2026-04-13, swarm #4): Detect platform before writing GPIO registers.
# S9 (am1-s9) and S19 Pro (am2-s17) have different FPGA GPIO layouts.
IS_AM2=false
if ls /sys/class/uio/*/name 2>/dev/null | xargs cat 2>/dev/null | grep -q "board-control"; then
    IS_AM2=true
fi

if [ "$IS_AM2" = "true" ]; then
    # am2-s17 (S19 Pro / S19j Pro Zynq): board-control register block at
    # 0x42810000 stays UIO-managed by dcentrald. The S9 FPGA GPIO addresses
    # (0x41200000/0x41210000) MUST NOT be written here — wrong peripheral.
    #
    #  Part 3 (RE-engineering review 1, 2026-05-25): the BM1362 hashboard
    # reset lines (HB0..3_RESET) are exposed via kernel gpiochip897 as
    # gpio897..gpio900. BraiinsOS pre-exports these via libgpiod
    # (gpiod-0.2.3 — Phase 13D Ghidra RE) so its bosminer can long-hold
    # them LOW during the 4-second reset dance. DCENT_OS s19j_hybrid_mining
    # Phase 2b-extended drives the same long-hold via the sysfs
    # /sys/class/gpio/gpioN/value path. Without the exports below,
    # those sysfs writes ENOENT silently and the long-hold reaches NOTHING
    # (only the brief ~20 ms devmem pre-pulse fires).  LIVE log
    # captured 8 sysfs WRITE FAILED messages on a lab unit as direct evidence.
    #
    # We do NOT take ownership away from the kernel gpiochip — we only
    # export the individual lines so sysfs writes succeed. Reset polarity
    # is active-LOW for BM1362 (CH0-2 board reset OUT), so value=1 means
    # "released from reset" — chips can communicate. dcentrald's
    # Phase 2b-extended then drives them LOW for the 4 s long-hold and
    # back HIGH to release.
    for gpio in 897 898 899 900; do
        if [ ! -d /sys/class/gpio/gpio${gpio} ]; then
            echo $gpio > /sys/class/gpio/export 2>/dev/null || true
        fi
        if [ -d /sys/class/gpio/gpio${gpio} ]; then
            echo out > /sys/class/gpio/gpio${gpio}/direction 2>/dev/null || true
            echo 1 > /sys/class/gpio/gpio${gpio}/value 2>/dev/null || true
        fi
    done
    echo "[OK] am2 HB_RESET gpio897-900 exported (released; dcentrald owns the long-hold reset dance)"
    echo "[OK] am2-s17 detected — board-control register block managed by dcentrald (skipping S9 GPIO setup)"
else
    # am1-s9: S9-specific FPGA GPIO
    # gpiochip897 (FPGA 0x41200000): pins 902-904 = plug detect (chains 6,7,8)
    # gpiochip884 (FPGA 0x41210000): pins 893-895 = board enable/reset (chains 6,7,8)

    # Plug detect: INPUT
    for gpio in 902 903 904; do
        echo $gpio > /sys/class/gpio/export 2>/dev/null
        echo "in" > /sys/class/gpio/gpio${gpio}/direction 2>/dev/null
    done

    # Board enable/reset: OUTPUT HIGH
    for gpio in 893 894 895; do
        echo $gpio > /sys/class/gpio/export 2>/dev/null
        echo "out" > /sys/class/gpio/gpio${gpio}/direction 2>/dev/null
        echo "1" > /sys/class/gpio/gpio${gpio}/value 2>/dev/null
    done

    if command -v devmem > /dev/null 2>&1; then
        devmem 0x41210000 32 0x00000E01 2>/dev/null
    fi

    echo "[OK] FPGA GPIO pins exported (plug-detect IN, board-enable OUT+HIGH)"

    # --- Hash board reset dance (hold in RESET for dcentrald) ---
    echo "Asserting hash board RESET (held LOW for dcentrald)..."
    for gpio in 893 894 895; do
        echo "0" > /sys/class/gpio/gpio${gpio}/value 2>/dev/null
    done
    if command -v devmem > /dev/null 2>&1; then
        devmem 0x41210000 32 0x00000001 2>/dev/null  # LED on, boards LOW
    fi
    # GPIO keeps RESET asserted while init continues. dcentrald owns the
    # later reset/release dwell; waiting here only delays network and fan setup.
    echo "[OK] Hash boards held in RESET (dcentrald controls release)"
fi

# --- I2C controller ---
# The kernel xiic-i2c driver initializes the AXI IIC controller during probe().
# v0.8.4 FIX: Removed devmem writes to AXI IIC CR (0x41600100) that were
# corrupting the kernel driver's cached register state. The devmem SOFTR reset
# cleared THIGH/TLOW/TBUF to 0 (max I2C speed), causing PICs to NACK and
# making 2/3 hash boards unreachable (0xFF on i2cdetect). This was the ROOT
# CAUSE of the "loses 2 hashboards every time" bug.
# See: axi iic clock rule, i2c rdwr never use rule
echo "[OK] I2C controller managed by kernel xiic-i2c driver"

# --- Set hostname ---
hostname dcentos

# --- Fan control: Quiet Home Mode ---
# DCENTos is designed for home mining. Command a low fan PWM on boot.
# On S9 this maps to a quiet curve; on AM2/XIL the physical fan controller may
# still hold a loud low-PWM/failsafe floor, so tach/RPM is the proof.
# The mining daemon (dcentrald) will manage fans dynamically once it starts.
# Safety rule: if dcentrald crashes or isn't running, hash power is cut before
# fan noise is raised. Powered/thermal-unknown failure paths use the home cap
# (PWM 30); a proven powered-off/parked unit uses idle PWM 10.
FAN_BASE=0x42800000
FAN_IDLE_PWM=10
# Platform dispatch (am2 fan control devmem unreliable use uio mmap rule):
# the am2 (S19/S19j Pro Zynq) fan-control IP @ 0x42800000 is UIO-bound, so
# devmem reads/writes are a proven NO-OP on am2 (a /dev/mem shadow — fans
# stay at hardware default). Reliable am2 fan control is the fan-control UIO mmap path,
# exposed as the `dcentrald --set-fan <PWM>` one-shot (R2; fan-register-only,
# clamped <= 30, synchronous). am1-s9 keeps the devmem path (correct there;
# IS_AM2 is set ~line 233 by the board-control UIO probe). If dcentrald is
# not present yet at this early-init point we fall back to devmem and note it
# (am2 devmem is a no-op, but dcentrald's own quiet-boot/park sets the real
# fan-control UIO PWM once it starts).
if [ "$IS_AM2" = "true" ]; then
    if [ -x /usr/local/bin/dcentrald ]; then
        /usr/local/bin/dcentrald --set-fan $FAN_IDLE_PWM
        echo "[OK] am2 fans commanded to home idle via fan-control UIO (PWM $FAN_IDLE_PWM)"
    else
        echo "[!!] am2: dcentrald absent at early-init — fans at hardware default until dcentrald starts (devmem is a no-op on am2)"
    fi
elif command -v devmem > /dev/null 2>&1; then
    devmem $((FAN_BASE + 0x10)) 32 $FAN_IDLE_PWM 2>/dev/null
    devmem $((FAN_BASE + 0x14)) 32 $FAN_IDLE_PWM 2>/dev/null
    echo "[OK] Fans commanded to quiet mode (PWM $FAN_IDLE_PWM; S9 curve ~1260 RPM)"
else
    echo "[!!] devmem not available — fans at hardware default"
fi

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
    if [ -f /run/dcentos/mining-installed.json ] && [ ! -L /run/dcentos/mining-installed.json ] \
        && grep -Fq "\"boot_id\":\"${_boot_id}\"" /run/dcentos/mining-installed.json 2>/dev/null; then
        return 0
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
    elif [ -f /etc/dcentos/native-sd-profile.json ] || [ -f /etc/dcentos/c43-root-uuid ] \
        || [ -f /etc/dcentos/bm1396-root-uuid ] || [ -f /etc/dcentos/bm1391-root-uuid ]; then
        _route="sd_trial_boot_only"
    else
        case "$_board" in
            am1-s9) _route="first_install_and_self_update" ;;
            am2-s19j) _route="self_update_only" ;;
            *) _route="$_default_route" ;;
        esac
    fi
    mkdir -p /run/dcentos 2>/dev/null || return 0
    chmod 0755 /run/dcentos 2>/dev/null || true
    _tmp="/run/dcentos/.mining-installed.json.tmp.$$"
    printf '{"boot_id":"%s","device":"%s","board_target":"%s","revision":"%s","image_sha256":"%s","install_route":"%s"}\n' \
        "$_boot_id" "$_device" "$_board" "$_rev" "$_sha" "$_route" > "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 0; }
    chmod 0644 "$_tmp" 2>/dev/null || true
    mv -f "$_tmp" /run/dcentos/mining-installed.json 2>/dev/null || rm -f "$_tmp"
}
dcent_write_mining_installed_handoff operator_staged

echo "DCENTos early-init: /dev /tmp /run mounted, devices created"
