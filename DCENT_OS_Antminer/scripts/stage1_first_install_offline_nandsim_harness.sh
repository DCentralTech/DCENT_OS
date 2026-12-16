#!/usr/bin/env bash
#
# Offline S9 first-install stage1.sh write-path proof harness.
#
# This complements sysupgrade_offline_nandsim_harness.sh. It runs toolbox-
# generated stage1.sh scripts, not the on-device /usr/sbin/sysupgrade writer:
#   - braiinsos-am1-s9-ubi_replace
#   - stock-am1-s9-stock_phase1
#   - stock-am1-s9-stock_phase2
#   - stock-am1-s9-persistent (phase1 -> phase2 journey on ONE physical
#     nandsim device: the stock3 view runs phase1, then the SAME cached NAND
#     is re-projected as the Braiins 10-partition map for phase2; the env
#     written by phase1 must fw_printenv-decode identically after the map
#     transition, the fallback FIT at absolute 0x0b000000 and both FPGA
#     extents must survive phase2 byte-exact, and the merged phase2 env must
#     retain every unknown key)
#
# Success prints OFFLINE_FIRST_INSTALL_PROOF_OK only after the generated
# stage1.sh has run against nandsim-backed MTD/UBI devices and this harness has
# read back the written bytes from those device nodes.
#
# The stock phase1 stage1 executes the bounded s9-nand-window helper for both
# FPGA windows. The helper admits the exact named stock3 map, so phase1 runs
# inside a private mount namespace whose /proc/mtd and per-partition sysfs
# name views carry the stock names; the REAL simulator rows are validated
# (sizes, erase, writesize, character devices) BEFORE that projection, and the
# projection never touches device nodes — /dev/mtdN authority stays with the
# kernel-issued simulator identity. Phase2's own exact-map gate sees the named
# ten-row view the same way.
#
# This harness is intentionally S9-only. AM2 vendor-source first install has no
# authenticated, versioned capsule with source-runtime dependency closure and
# persistent-state migration. The AM2 on-device sysupgrade writer is covered by
# sysupgrade_offline_nandsim_harness.sh only as a DCENT_OS-source A/B update.

set -euo pipefail

SCRIPT_DIR=$(CDPATH='' cd "$(dirname "$0")" && pwd)
PROJECT_DIR=$(CDPATH='' cd "$SCRIPT_DIR/.." && pwd)
ROOT_DIR=$(CDPATH='' cd "$PROJECT_DIR/../.." && pwd)
TOOLBOX_DIR="$ROOT_DIR/projects/dcent-toolbox"

TARGET=am1-s9
ROUTE=both
PACKAGE="$PROJECT_DIR/output/beta-xil-20260617/DCENTOS_XIL1_S9_beta20260617.tar"
BRAIINS_PACKAGE="$TOOLBOX_DIR/packages/braiins-os_am1-s9_ssh_22.08.1-plus.tar.gz"
WORKDIR=
PROBE_ONLY=0
WP41_CUT_CASE=""
WP41_OBSERVER=""
WP41_CAPTURE_DIR=""
REQUIRE_NANDSIM=${DCENT_REQUIRE_NANDSIM:-0}
PYTHON_BIN=${PYTHON:-python3}
NANDSIM_ID_BYTES=${DCENT_NANDSIM_ID_BYTES:-0x20,0xaa,0x00,0x15}
NANDSIM_OVERRIDESIZE=${DCENT_NANDSIM_OVERRIDESIZE:-11}
NANDSIM_ERASESIZE_HEX=00020000
HELPER_SOURCE="$TOOLBOX_DIR/src/dcent_toolbox/_s9_install/s9_nand_window.c"
# WP-39 stock3 boot-path write hardening source pin (s9_nand_window.c).
HELPER_SOURCE_SHA256=2e41faa02d45ab0033e2c91bdfb15acfc21c46042212bbcf3bd962ed6ed4b481
# The phase2 environment transaction uses the HELD BOSP fw_setenv batch ABI
# (key SPACE value; bare key deletes). The guest's modern fw_setenv is NOT a
# substitute: its script syntax differs AND its libubootenv refuses this env
# pair on MTD (libuboot_set_env EINVAL). The harness therefore runs the HELD
# static BOSP ARM tool itself — the exact device writer — under the immutable
# qualified QEMU MTD adapter (typed MEMGETINFO/MEMERASE forwarding, kernel
# ENOTTY preserved), with the held musl loader as sysroot and a dependency-
# free libgcc_s built from Zig's compiler_rt for the __aeabi_* helpers the
# SSH package does not ship. Every input digest is pinned.
FW_TOOLS_DIR=
FW_INTERPRETER=
FW_INTERPRETER_SHA256=d915a5b46ba2aba3d9a08a51d1c3fd429d144d1f7be83b238c50b840d46532c2
FW_ARM_TOOL_SHA256=73345c5e7ee51856f13d442937e4a32ba027c83d833cefff0735167c5ab41df5
FW_ARM_LOADER_SHA256=1f6d68de7efaf77f38849db4a18cf04a57a6e1fae3bae95a95fb1bc7bc4f73e6

# BraiinsOS S9 10-partition layout, in 128 KiB eraseblocks:
# 512k, 2560k, 2m, 2m, 512k, 512k, 22m, 95m, 95m, 36m.
BRAIINS_PARTS=${DCENT_STAGE1_BRAIINS_NANDSIM_PARTS:-4,20,16,16,4,4,176,760,760,288}
# Exact stock three-partition map (S9_STOCK_LIVE_PROBE.md): mtd0 32 MiB
# "BOOT.bin-env-dts-kernel", mtd1 144 MiB "angstram-rootfs", mtd2 80 MiB
# "upgrade-rootfs". The helper's layout() admits exactly these rows, and the
# fallback FIT at mtd2 offset 0 sits at absolute 0x0b000000 inside future
# firmware2 — the byte contract the ten-partition projection must preserve.
STOCK_PARTS=${DCENT_STAGE1_STOCK_NANDSIM_PARTS:-256,1152,640}
STOCK3_NAMES=("BOOT.bin-env-dts-kernel" "angstram-rootfs" "upgrade-rootfs")
BRAIINS_NAMES=(boot uboot fpga1 fpga2 uboot_env miner_cfg recovery firmware1 firmware2 factory)
DATA_TMPFS_MOUNTED=0
NANDSIM_OWNED=0
NANDSIM_MTD_NUMBERS=


usage() {
    cat <<'EOF'
Usage: stage1_first_install_offline_nandsim_harness.sh --package TAR --workdir DIR [options]

Options:
  --target TARGET          am1-s9 (the only admitted first-install target)
  --route ROUTE            both, braiinsos-am1-s9-ubi_replace, stock-am1-s9-stock_phase1, stock-am1-s9-stock_phase2, stock-am1-s9-persistent, or stock-am1-s9-stock3_bootwrite
  --package TAR            Signed S9 beta sysupgrade tar
  --braiins-package TAR    Bundled BraiinsOS SSH package for stock_phase1
  --workdir DIR            Clean work directory
  --python PATH            Python executable used to call stage1_builder
  --helper-source PATH     s9_nand_window.c source (default: toolbox _s9_install)
  --helper-source-sha256 H Required source digest pin (default: the QA-frozen stock95 pair)
  --probe-only             Only check kernel/tool availability
  --require-nandsim        Missing nandsim/UBI support exits 1 instead of 77
  --wp41-cut-case CASE     Opt-in WP-41 stock3 phase-1 cut case (s9-stock-mid-mtd0-erase or s9-stock-mid-fsbl-write)
  --wp41-observer PATH     Opt-in WP-41 guest cut observer script/binary wrapping projected stage1.sh
  --wp41-capture-dir DIR   Opt-in WP-41 guest /tmp/dcent-wp41-* raw damaged-NAND capture directory
  -h, --help               Show this help
EOF
}

skip_unavailable() {
    echo "SKIP_NANDSIM_UNAVAILABLE: $*" >&2
    if [ "$REQUIRE_NANDSIM" = "1" ]; then
        exit 1
    fi
    exit 77
}

die() {
    echo "ERROR: $*" >&2
    exit 1
}

need_tool() {
    command -v "$1" >/dev/null 2>&1 || skip_unavailable "missing tool: $1"
}

need_root() {
    [ "$(id -u)" = "0" ] || skip_unavailable "must run as root in a privileged disposable Linux VM"
}

path_is_mounted() {
    awk -v required="$1" '$5 == required { found=1 } END { exit found ? 0 : 1 }' \
        /proc/self/mountinfo
}

validate_requested_workdir() {
    case "$WORKDIR" in
        /tmp/dcent-first-install-*) ;;
        *) die "--workdir must be a direct /tmp/dcent-first-install-* disposable path" ;;
    esac
    local name=${WORKDIR#/tmp/}
    case "$name" in
        ""|*/*) die "--workdir contains an unsafe disposable-base name" ;;
    esac
    printf '%s\n' "$name" | LC_ALL=C grep -Eq '^[A-Za-z0-9._-]+$' || \
        die "--workdir contains an unsafe disposable-base name"
    path_is_mounted "$WORKDIR" && die "--workdir is a mountpoint; refusing reuse"
    [ ! -e "$WORKDIR" ] && [ ! -L "$WORKDIR" ] || \
        die "--workdir must not already exist (including symlinks)"
}

admit_private_guest() {
    [ "${DCENT_SYSUPGRADE_OFFLINE_CONTAINER:-0}" = 1 ] || \
        skip_unavailable "refusing outside the dedicated disposable guest"
    need_root
    grep -Eq '(^| )dcent.offline_nandsim=1( |$)' /proc/cmdline || \
        skip_unavailable "dedicated VM boot marker is absent; a container is not kernel-module isolation"
    awk '$2 == "/" && $3 == "tmpfs" { found=1 } END { exit found ? 0 : 1 }' /proc/mounts || \
        skip_unavailable "private guest root must be tmpfs"
    local receipt=/run/dcent-nandsim-private-root boot_id
    [ -f "$receipt" ] && [ ! -L "$receipt" ] || \
        skip_unavailable "private guest-root admission receipt is absent"
    [ "$(stat -c '%u:%g:%a:%h:%F' "$receipt")" = '0:0:600:1:regular file' ] || \
        skip_unavailable "private guest-root receipt metadata differs"
    [ "$(stat -c '%d' "$receipt")" = "$(stat -c '%d' /)" ] || \
        skip_unavailable "private guest-root receipt is on a different filesystem"
    boot_id=$(cat /proc/sys/kernel/random/boot_id)
    [ "$(cat "$receipt")" = "$(printf '%s\n' 'schema=dcent-nandsim-private-root-v1' "boot_id=$boot_id")" ] || \
        skip_unavailable "private guest-root receipt is not bound to this kernel boot"
    local entry
    for entry in /sys/class/net/*; do
        [ "${entry##*/}" = lo ] || skip_unavailable "guest unexpectedly has networking"
    done
    [ ! -e /sys/module/nandsim ] || skip_unavailable "refusing pre-existing simulator ownership"
    for entry in /sys/class/mtd/mtd[0-9]* /sys/class/ubi/ubi[0-9]*; do
        [ ! -e "$entry" ] || skip_unavailable "refusing pre-existing MTD/UBI devices"
    done
}

load_module() {
    local module=$1
    if grep -q "^${module} " /proc/modules 2>/dev/null; then
        return 0
    fi
    modprobe "$module" >/tmp/dcent-stage1-nandsim-modprobe.out 2>&1 || {
        cat /tmp/dcent-stage1-nandsim-modprobe.out >&2 || true
        skip_unavailable "cannot load kernel module: $module"
    }
}

unload_nandsim() {
    [ "$NANDSIM_OWNED" = 1 ] || return 0
    local dev mtd
    for dev in 1 0; do
        [ -e "/sys/class/ubi/ubi$dev" ] || continue
        mtd=$(cat "/sys/class/ubi/ubi$dev/mtd_num") || return 1
        case " $NANDSIM_MTD_NUMBERS " in
            *" $mtd "*) ubidetach -d "$dev" >/dev/null || return 1 ;;
            *) echo "ERROR: refusing to detach unowned ubi$dev" >&2; return 1 ;;
        esac
    done
    modprobe -r nandsim >/dev/null || return 1
    NANDSIM_OWNED=0
    NANDSIM_MTD_NUMBERS=
}

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    if [ "$DATA_TMPFS_MOUNTED" = "1" ]; then
        umount /data >/dev/null 2>&1 || status=1
    fi
    unload_nandsim || status=1
    # Keep owned diagnostic files until the disposable VM exits. Never walk or
    # recursively delete a caller-selected path, especially across bind mounts.
    exit "$status"
}

prepare_data_staging_root() {
    if [ ! -d /data ]; then
        mkdir -p /data 2>/dev/null || true
    fi
    if touch /data/.dcent_stage1_nandsim_probe 2>/dev/null; then
        rm -f /data/.dcent_stage1_nandsim_probe
        return 0
    fi
    mount -t tmpfs -o size=96m dcent-stage1-data /data >/tmp/dcent-stage1-data-mount.out 2>&1 || {
        cat /tmp/dcent-stage1-data-mount.out >&2 || true
        skip_unavailable "cannot provide writable /data staging root inside disposable VM"
    }
    DATA_TMPFS_MOUNTED=1
}

verify_nandsim_geometry() {
    local erasesize
    erasesize=$(awk -v expected="$NANDSIM_ERASESIZE_HEX" '
        /NAND simulator|nandsim|NAND 256MiB/ {
            if ($3 == expected) {
                print $3;
                exit;
            }
        }
    ' /proc/mtd 2>/dev/null)
    [ "$erasesize" = "$NANDSIM_ERASESIZE_HEX" ] || {
        awk '/NAND simulator|nandsim|NAND/ {print}' /proc/mtd >&2 2>/dev/null || true
        skip_unavailable "nandsim must use 128KiB eraseblocks for S9 first-install proof"
    }
}

load_nandsim_parts() {
    local parts=$1
    unload_nandsim || die "cannot release owned simulator before changing its layout"
    [ ! -e /sys/module/nandsim ] || die "refusing simulator owned by another caller"
    modprobe nandsim "id_bytes=$NANDSIM_ID_BYTES" "overridesize=$NANDSIM_OVERRIDESIZE" \
        "parts=$parts" \
        >/tmp/dcent-stage1-nandsim-modprobe.out 2>&1 || {
        cat /tmp/dcent-stage1-nandsim-modprobe.out >&2 || true
        skip_unavailable "cannot load kernel module: nandsim"
    }
    NANDSIM_OWNED=1
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    NANDSIM_MTD_NUMBERS=$(awk '/^mtd[0-9]+:/ { n=$1; sub(/^mtd/, "", n); sub(/:$/, "", n); printf "%s ", n }' /proc/mtd)
    verify_nandsim_geometry
}

# Validate the kernel-issued simulator identity BEFORE any private name
# projection: every row must be simulator-named with the expected size/erase
# for the loaded map, the char nodes must exist, and the page size must match.
# A named view built from these rows is a projection, never device authority.
verify_simulator_identity() {
    local parts=$1 row=0 count
    local IFS=,
    for size_blocks in $parts; do
        awk -v mtd="mtd$row:" -v size="$(printf '%08x' "$((size_blocks * 0x20000))")" \
            -v erase="$NANDSIM_ERASESIZE_HEX" '
            $1 == mtd && $2 == size && $3 == erase && index($0, "\"NAND simulator partition ") { found=1 }
            END { exit found ? 0 : 1 }' /proc/mtd 2>/dev/null || {
            awk -v mtd="mtd$row:" '$1 == mtd { print }' /proc/mtd >&2 2>/dev/null || true
            skip_unavailable "simulator row mtd$row is not the kernel-issued identity for this map"
        }
        [ -c "/dev/mtd$row" ] || skip_unavailable "missing real MTD character device /dev/mtd$row"
        row=$((row + 1))
    done
    count=$(printf '%s\n' "$parts" | tr ',' '\n' | wc -l)
    [ "$row" -eq "$count" ] || skip_unavailable "simulator partition count differs from the loaded map"
    [ "$(awk '/^mtd[0-9]+:/ { count++ } END { print count }' /proc/mtd)" -eq "$count" ] || \
        skip_unavailable "unexpected extra simulator partitions"
    [ "$(cat /sys/class/mtd/mtd0/writesize)" = "2048" ] || \
        skip_unavailable "simulator page size differs"
}

require_nandsim_partition() {
    local mtd=$1 expected_size=${2:-} label="NAND simulator partition $1"
    if [ -n "$expected_size" ]; then
        awk -v mtd="mtd${mtd}:" -v size="$expected_size" -v erase="$NANDSIM_ERASESIZE_HEX" -v label="$label" '
            $1 == mtd && $2 == size && $3 == erase && index($0, label) { found=1 }
            END { exit found ? 0 : 1 }
        ' /proc/mtd 2>/dev/null || {
            awk -v mtd="mtd${mtd}:" '$1 == mtd { print }' /proc/mtd >&2 2>/dev/null || true
            skip_unavailable "mtd$mtd is not the expected nandsim partition '$label'"
        }
    else
        awk -v mtd="mtd${mtd}:" -v erase="$NANDSIM_ERASESIZE_HEX" -v label="$label" '
            $1 == mtd && $3 == erase && index($0, label) { found=1 }
            END { exit found ? 0 : 1 }
        ' /proc/mtd 2>/dev/null || {
            awk -v mtd="mtd${mtd}:" '$1 == mtd { print }' /proc/mtd >&2 2>/dev/null || true
            skip_unavailable "mtd$mtd is not the expected nandsim partition '$label'"
        }
    fi
    [ -c "/dev/mtd$mtd" ] || skip_unavailable "missing real MTD character device /dev/mtd$mtd for nandsim"
}

create_ubi_device_nodes() {
    local ubi_path name dev major minor
    for ubi_path in /sys/class/ubi/ubi*; do
        [ -d "$ubi_path" ] || continue
        name=$(basename "$ubi_path")
        dev=$(cat "$ubi_path/dev" 2>/dev/null || true)
        [ -n "$dev" ] || continue
        major=${dev%%:*}
        minor=${dev##*:}
        [ -e "/dev/$name" ] || mknod -m 660 "/dev/$name" c "$major" "$minor" 2>/dev/null || true
    done
}

ceil_div() {
    local value=$1 divisor=$2
    printf '%s\n' "$(( (value + divisor - 1) / divisor ))"
}

prepare_braiins_ubi0() {
    local rootfs_src=$1 leb_size rootfs_lebs rootfs_size
    require_nandsim_partition 4 00080000
    require_nandsim_partition 7 05f00000
    ubidetach -m 7 >/dev/null 2>&1 || true
    ubidetach -d 0 >/dev/null 2>&1 || true
    ubiformat /dev/mtd7 -y >/dev/null
    ubiattach /dev/ubi_ctrl -m 7 -d 0 >/dev/null
    leb_size=$(cat /sys/class/ubi/ubi0/eraseblock_size 2>/dev/null || true)
    case "$leb_size" in
        *[!0-9]*|"") skip_unavailable "cannot read UBI LEB size for first-install fixture" ;;
    esac
    rootfs_size=$(wc -c < "$rootfs_src" | tr -d '[:space:]')
    rootfs_lebs=$(ceil_div "$rootfs_size" "$leb_size")
    [ "$rootfs_lebs" -lt 160 ] && rootfs_lebs=160
    ubimkvol /dev/ubi0 -N kernel -s "$((64 * leb_size))" -t dynamic >/dev/null
    ubimkvol /dev/ubi0 -N rootfs -s "$((rootfs_lebs * leb_size))" -t dynamic >/dev/null
    ubimkvol /dev/ubi0 -N rootfs_data -s "$((32 * leb_size))" -t dynamic >/dev/null
    create_ubi_device_nodes
}

copy_staging() {
    local fixture=$1
    prepare_data_staging_root
    rm -rf /data/dcent_install
    mkdir -p /data/dcent_install
    cp "$fixture"/staging/* /data/dcent_install/
}

run_stage1() {
    local fixture=$1 log=$2
    copy_staging "$fixture"
    PATH="$PATH:/usr/sbin:/sbin" sh "$fixture/stage1.sh" >"$log" 2>&1 || {
        cat "$log" >&2 || true
        die "stage1.sh failed; log=$log"
    }
    grep -Fq "DCENT_STAGE:complete" "$log" || {
        cat "$log" >&2 || true
        die "stage1.sh did not reach complete stage; log=$log"
    }
    grep -E "DCENT_STOCK_PHASE[12]_READBACK_OK|DCENT_STAGE:complete" "$log" || true
}

# Compile the QA-frozen bounded window helper for THIS guest (the device ships
# the static ARM build; the guest proves the same reviewed source natively).
# The source digest is pinned before compilation; drift refuses.
compile_nand_window_helper() {
    local destination=$1
    [ -f "$HELPER_SOURCE" ] || die "helper source not found: $HELPER_SOURCE"
    [ "$(sha256sum "$HELPER_SOURCE" | awk '{print $1}')" = "$HELPER_SOURCE_SHA256" ] || \
        die "helper source digest does not match the QA-frozen pin"
    cc -std=c11 -O2 -Wall -Wextra -Werror "$HELPER_SOURCE" -o "$destination" || \
        die "helper compilation failed"
    chmod 0755 "$destination"
}

# Build the private named identity view (proc-mtd + per-partition sysfs name
# files) for a given parts list + name list. run_projected_stage1 bind-mounts
# them inside a private mount namespace for the stage1 run only; the harness's
# own verification always reads the kernel-issued view.
# Names are passed as individual arguments after the parts list.
make_identity_view() {
    local viewdir=$1 parts=$2 row=0 size_hex
    shift 2
    local names=("$@")
    mkdir -p "$viewdir"
    {
        echo "dev:    size   erasesize  name"
        local IFS=,
        for size_blocks in $parts; do
            size_hex=$(printf '%08x' "$((size_blocks * 0x20000))")
            printf 'mtd%s: %s %s "%s"\n' "$row" "$size_hex" "$NANDSIM_ERASESIZE_HEX" "${names[$row]}"
            row=$((row + 1))
        done
    } >"$viewdir/proc-mtd"
    row=0
    local IFS=,
    for _ in $parts; do
        printf '%s\n' "${names[$row]}" >"$viewdir/mtd$row-name"
        row=$((row + 1))
    done
    chmod 0444 "$viewdir"/proc-mtd "$viewdir"/mtd*-name
}

# Stage the held BOSP env tools for the phase2 transaction: the static ARM
# binary from the pinned package, the held musl loader as its sysroot, a
# compiler_rt-built libgcc_s for its __aeabi_* imports, and PATH shims that
# run it under the qualified QEMU MTD adapter (argv[0] selects printenv vs
# setenv; LD_LIBRARY_PATH resolves libgcc inside the sysroot).
prepare_bosp_fw_tools() {
    [ -n "$FW_INTERPRETER" ] || die "phase2 needs --fw-interpreter (the qualified QEMU MTD adapter)"
    [ -x "$FW_INTERPRETER" ] || die "fw interpreter not executable: $FW_INTERPRETER"
    [ "$(sha256sum "$FW_INTERPRETER" | awk '{print $1}')" = "$FW_INTERPRETER_SHA256" ] || \
        die "fw interpreter digest is not the qualified adapter pin"
    command -v /opt/zig/zig >/dev/null 2>&1 || die "/opt/zig/zig is required to build compiler_rt"
    command -v arm-linux-gnueabihf-gcc >/dev/null 2>&1 || die "arm-linux-gnueabihf-gcc is required"
    FW_TOOLS_DIR="$WORKDIR/fw-tools"
    mkdir -p "$FW_TOOLS_DIR/sysroot/lib"
    # The held tool serializes writers through /var/lock/fw_printenv.lock.
    # The guest's /var/lock is typically a DANGLING symlink into a private
    # read-only /run, and mkdir -p through it silently fails — replace it
    # with a real directory on the writable /var overlay.
    if [ -L /var/lock ] && [ ! -d /var/lock/ ]; then
        rm -f /var/lock
    fi
    mkdir -p /var/lock
    "$PYTHON_BIN" - "$BRAIINS_PACKAGE" "$FW_TOOLS_DIR" <<'PYFW' || die "cannot extract the held BOSP fw tools"
import sys, tarfile
src, out = sys.argv[1:3]
want = {"/system/fw_printenv": "fw.arm", "/system/ld-musl-armhf.so.1": "sysroot/lib/ld-musl-armhf.so.1"}
found = {}
with tarfile.open(src, "r:gz") as archive:
    for member in archive.getmembers():
        for suffix, relative in want.items():
            if member.name.endswith(suffix):
                found[relative] = archive.extractfile(member).read()
if set(found) != set(want.values()):
    raise SystemExit(f"missing members: {sorted(set(want.values()) - set(found))}")
import pathlib
for relative, data in found.items():
    path = pathlib.Path(out) / relative
    path.write_bytes(data)
    path.chmod(0o555)
PYFW
    [ "$(sha256sum "$FW_TOOLS_DIR/fw.arm" | awk '{print $1}')" = "$FW_ARM_TOOL_SHA256" ] || \
        die "held BOSP fw tool digest differs from the pin"
    [ "$(sha256sum "$FW_TOOLS_DIR/sysroot/lib/ld-musl-armhf.so.1" | awk '{print $1}')" = "$FW_ARM_LOADER_SHA256" ] || \
        die "held musl loader digest differs from the pin"
    /opt/zig/zig build-obj /opt/zig/lib/compiler_rt.zig \
        -target arm-linux-musleabihf -O ReleaseSmall \
        -femit-bin="$FW_TOOLS_DIR/compiler_rt.o" || die "compiler_rt build failed"
    arm-linux-gnueabihf-gcc -marm -shared -nostdlib -fPIC \
        -Wl,-soname,libgcc_s.so.1 "$FW_TOOLS_DIR/compiler_rt.o" \
        -o "$FW_TOOLS_DIR/sysroot/lib/libgcc_s.so.1" || die "libgcc_s assembly failed"
    chmod 0555 "$FW_TOOLS_DIR/sysroot/lib/libgcc_s.so.1"
    rm -f "$FW_TOOLS_DIR/compiler_rt.o"
    for name in fw_printenv fw_setenv; do
        {
            printf '#!/bin/sh\n'
            printf 'LD_LIBRARY_PATH="%s/sysroot/lib"\n' "$FW_TOOLS_DIR"
            printf 'export LD_LIBRARY_PATH\n'
            printf '# The held tool locks /var/lock/fw_printenv.lock; the guest /var/lock\n'
            printf '# is typically a dangling symlink into a read-only /run. Fix it here,\n'
            printf '# idempotently, immediately before every tool invocation.\n'
            printf '[ -L /var/lock ] && [ ! -d /var/lock/ ] && rm -f /var/lock\n'
            printf '[ -d /var/lock ] || mkdir -p /var/lock || ls -ld /var/lock >&2\n'
            printf 'exec "%s" ${FW_TRACE:+-strace} -L "%s/sysroot" -0 %s "%s/fw.arm" "$@"\n' \
                "$FW_INTERPRETER" "$FW_TOOLS_DIR" "$name" "$FW_TOOLS_DIR"
        } >"$FW_TOOLS_DIR/$name"
        chmod 0555 "$FW_TOOLS_DIR/$name"
    done
}

fw_tools_path() {
    [ -n "$FW_TOOLS_DIR" ] || die "BOSP fw tools were not prepared"
    printf '%s' "$FW_TOOLS_DIR"
}

run_projected_stage1() {
    local fixture=$1 log=$2 viewdir=$3 script binds=()
    copy_staging "$fixture"
    script="$fixture/stage1.sh-projected"
    {
        echo 'set -eu'
        echo "mount --bind '$viewdir/proc-mtd' /proc/mtd"
        for namefile in "$viewdir"/mtd*-name; do
            index=${namefile##*mtd}; index=${index%-name}
            echo "mount --bind '$namefile' /sys/class/mtd/mtd$index/name"
        done
        # Evidence line: the projected identity the stage1 (and its bounded
        # helper) actually observed, captured inside the namespace.
        echo "echo OFFLINE_FIRST_INSTALL_PROJECTED_VIEW_BEGIN; cat /proc/mtd; echo OFFLINE_FIRST_INSTALL_PROJECTED_VIEW_END"
        echo "export PATH='$(fw_tools_path)':\$PATH"
        echo "exec sh '$fixture/stage1.sh'"
    } >"$script"
    chmod 0700 "$script"
    unshare --propagation private -m sh "$script" >"$log" 2>&1 || {
        cat "$log" >&2 || true
        # The retained env-transaction evidence is guest-private tmpfs; surface
        # it on stderr before the VM exits so a failed commit is diagnosable.
        { echo "OFFLINE_FIRST_INSTALL_ENV_TXN_EVIDENCE_BEGIN"
          cat /data/dcent_install/env-transaction/apply.stderr \
              /data/dcent_install/env-transaction/rollback.stderr 2>/dev/null || true
          echo "OFFLINE_FIRST_INSTALL_ENV_TXN_EVIDENCE_END"; } >&2
        die "projected stage1.sh failed; log=$log"
    }
    grep -Fq "DCENT_STAGE:complete" "$log" || {
        cat "$log" >&2 || true
        die "projected stage1.sh did not reach complete stage; log=$log"
    }
    grep -E "DCENT_STOCK_PHASE[12]_READBACK_OK|DCENT_STAGE:complete" "$log" || true
}

# Five-byte redundant donor ABI: byte[4] is the flags word (0x01), CRC32 covers
# bytes[5:] and is stored little-endian in bytes[0:4]. A four-byte standard
# header is refused here — that is the BA-10 negative control.
verify_redundant_env_image() {
    local route=$1 label=$2 file=$3
    "$PYTHON_BIN" - "$route" "$label" "$file" <<'PY'
import binascii, struct, sys
route, label, path = sys.argv[1:4]
data = open(path, "rb").read()
if len(data) < 6 or data[4] != 1:
    raise SystemExit(f"ERROR: {label} env image is not the five-byte flag01 redundant header ABI")
stored = struct.unpack("<I", data[:4])[0]
if binascii.crc32(data[5:]) & 0xFFFFFFFF != stored:
    raise SystemExit(f"ERROR: {label} env CRC over bytes[5:] does not match the stored header")
print(f"OFFLINE_FIRST_INSTALL_ENV_ABI_OK target=am1-s9 route={route} label={label} bytes={len(data)} crc={stored:08x}")
PY
}

# Read the complete environment through the REAL libubootenv tools against the
# persistent mtd4 redundant pair (donor fw_env.config contract: offset 0 /
# 0x20000, record/erase 0x20000). Warning-free output is mandatory: an
# invalid-CRC fallback to defaults must never read as success.
verify_env_readback_inventory() {
    local route=$1 label=$2 envfile=$3 work
    work=$(mktemp -d "${TMPDIR:-/tmp}/dcent-env-readback.XXXXXX")
    printf '/dev/mtd4 0x0 0x20000 0x20000\n/dev/mtd4 0x20000 0x20000 0x20000\n' >"$work/fw_env.config"
    PATH="$(fw_tools_path):$PATH:/usr/sbin:/sbin" fw_printenv -c "$work/fw_env.config" >"$work/actual.txt" 2>"$work/stderr.txt" || {
        cat "$work/stderr.txt" >&2 || true
        { echo "FWTOOL-DIAG resolved=$(PATH="$(fw_tools_path):$PATH:/usr/sbin:/sbin" command -v fw_printenv)"
          head -2 "$(PATH="$(fw_tools_path):$PATH:/usr/sbin:/sbin" command -v fw_printenv)" 2>/dev/null || true
          ls -ld /var/lock 2>&1; ls -la /var/lock/ 2>&1 | head -3; } >&2
        die "$label: fw_printenv refused the persistent redundant pair"
    }
    [ ! -s "$work/stderr.txt" ] || die "$label: fw_printenv emitted diagnostics over the persistent pair"
    TOOLBOX_SRC="$TOOLBOX_DIR/src" "$PYTHON_BIN" - "$route" "$label" "$envfile" "$work/actual.txt" <<'PY'
import os, sys
sys.path.insert(0, os.environ["TOOLBOX_SRC"])
from dcent_toolbox.core.uboot_env import parse_uboot_env
route, label, env_path, actual_path = sys.argv[1:5]
expected, _ = parse_uboot_env(open(env_path, "rb").read())
actual = {}
for line in open(actual_path, encoding="utf-8").read().splitlines():
    key, _, value = line.partition("=")
    if key in actual:
        raise SystemExit(f"ERROR: {label}: duplicate key {key} in fw_printenv output")
    actual[key] = value
if actual != expected:
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    changed = sorted(k for k in set(actual) & set(expected) if actual[k] != expected[k])
    raise SystemExit(f"ERROR: {label}: env inventory differs (missing={missing} extra={extra} changed={changed})")
print(f"OFFLINE_FIRST_INSTALL_ENV_READBACK_OK target=am1-s9 route={route} label={label} keys={len(actual)}")
PY
    rm -rf "$work"
}

# After the phase2 fw_setenv batch commit, the complete merged inventory must
# equal the authored desired record plus every retained unknown source key —
# verified through the real tools, not binary equality of env copies.
verify_env_committed_inventory() {
    local route=$1 expected_merged=$2 work count
    work=$(mktemp -d "${TMPDIR:-/tmp}/dcent-env-committed.XXXXXX")
    printf '/dev/mtd4 0x0 0x20000 0x20000\n/dev/mtd4 0x20000 0x20000 0x20000\n' >"$work/fw_env.config"
    PATH="$(fw_tools_path):$PATH:/usr/sbin:/sbin" fw_printenv -c "$work/fw_env.config" >"$work/actual.txt" 2>"$work/stderr.txt" || {
        cat "$work/stderr.txt" >&2 || true
        die "phase2 commit: fw_printenv refused the committed redundant pair"
    }
    [ ! -s "$work/stderr.txt" ] || die "phase2 commit: fw_printenv emitted diagnostics"
    sort "$work/actual.txt" >"$work/actual.sorted"
    sort "$expected_merged" >"$work/expected.sorted"
    cmp -s "$work/actual.sorted" "$work/expected.sorted" || {
        diff -u "$work/expected.sorted" "$work/actual.sorted" >&2 || true
        die "phase2 committed env inventory differs from the authored merged record"
    }
    count=$(wc -l < "$work/actual.sorted" | tr -d '[:space:]')
    echo "OFFLINE_FIRST_INSTALL_ENV_MERGED_OK target=am1-s9 route=$route keys=$count unknown_keys_retained=yes"
    rm -rf "$work"
}

# Redundant-pair integrity after the commit: BOTH mtd4 copies must be complete
# five-byte-header images with valid CRCs, and the copy carrying the newer
# flags word must decode to exactly the merged inventory. libubootenv would
# silently serve the one good copy if the other were stale or corrupt — this
# check refuses that ambiguity instead of inheriting it.
verify_env_redundant_pair_postcommit() {
    local route=$1 expected_merged=$2 work
    work=$(mktemp -d "${TMPDIR:-/tmp}/dcent-env-pair.XXXXXX")
    nanddump -f "$work/copy0.bin" --omitoob -s 0 -l 0x20000 /dev/mtd4 >/dev/null 2>&1
    nanddump -f "$work/copy1.bin" --omitoob -s 0x20000 -l 0x20000 /dev/mtd4 >/dev/null 2>&1
    TOOLBOX_SRC="$TOOLBOX_DIR/src" "$PYTHON_BIN" - "$route" "$expected_merged" "$work" <<'PY'
import binascii, os, struct, sys
sys.path.insert(0, os.environ["TOOLBOX_SRC"])
from dcent_toolbox.core.uboot_env import parse_uboot_env
route, expected_path, work = sys.argv[1:4]
expected = "".join(sorted(open(expected_path, encoding="utf-8").read().splitlines(keepends=True)))
copies = []
for name in ("copy0.bin", "copy1.bin"):
    data = open(os.path.join(work, name), "rb").read()
    if len(data) < 6 or data[4] == 0xFF:
        raise SystemExit(f"ERROR: {route}: mtd4 {name} is not a complete five-byte env image")
    if binascii.crc32(data[5:]) & 0xFFFFFFFF != struct.unpack("<I", data[:4])[0]:
        raise SystemExit(f"ERROR: {route}: mtd4 {name} CRC invalid after the commit")
    inventory, _ = parse_uboot_env(data)
    rendered = "".join(f"{key}={inventory[key]}\n" for key in sorted(inventory))
    copies.append((data[4], rendered, name))
newer = max(copies, key=lambda item: item[0] % 256)
if newer[1] != expected:
    raise SystemExit(f"ERROR: {route}: the newer redundant copy ({newer[2]}) does not decode to the merged inventory")
print(f"OFFLINE_FIRST_INSTALL_ENV_PAIR_OK target=am1-s9 route={route} flags={copies[0][0]:02x},{copies[1][0]:02x}")
PY
    rm -rf "$work"
}

verify_written_volume() {
    local route=$1 label=$2 dev=$3 source=$4 work=$5
    local size expected actual tmp blocks
    size=$(wc -c < "$source" | tr -d '[:space:]')
    expected=$(sha256sum "$source" | awk '{print $1}')
    tmp="$work/readback-$label.bin"
    blocks=$(( (size + 1048575) / 1048576 ))
    [ "$blocks" -gt 0 ] || blocks=1
    dd if="$dev" of="$tmp" bs=1048576 count="$blocks" >/dev/null 2>&1
    actual=$(head -c "$size" "$tmp" | sha256sum | awk '{print $1}')
    [ "$actual" = "$expected" ] || die "$label readback hash mismatch from $dev"
    echo "OFFLINE_FIRST_INSTALL_READBACK_OK target=$TARGET route=$route label=$label bytes=$size sha256=$actual device=$dev"
}

verify_mtd_region() {
    local route=$1 label=$2 mtd=$3 offset=$4 source=$5 work=$6
    local size expected actual tmp
    size=$(wc -c < "$source" | tr -d '[:space:]')
    expected=$(sha256sum "$source" | awk '{print $1}')
    tmp="$work/readback-$label.bin"
    nanddump -f "$tmp" --omitoob -s "$offset" -l "$size" "/dev/mtd$mtd" >/dev/null 2>&1
    actual=$(sha256sum "$tmp" | awk '{print $1}')
    [ "$actual" = "$expected" ] || die "$label readback hash mismatch from mtd$mtd offset=$offset"
    echo "OFFLINE_FIRST_INSTALL_READBACK_OK target=$TARGET route=$route label=$label bytes=$size sha256=$actual device=/dev/mtd$mtd offset=$offset"
}

generate_fixture() {
    local route=$1 fixture=$2
    mkdir -p "$fixture"
    ROUTE="$route" \
    FIXTURE_DIR="$fixture" \
    PACKAGE="$PACKAGE" \
    BRAIINS_PACKAGE="$BRAIINS_PACKAGE" \
    TOOLBOX_SRC="$TOOLBOX_DIR/src" \
    "$PYTHON_BIN" - <<'PY'
import hashlib
import os
import sys
from pathlib import Path

sys.path.insert(0, os.environ["TOOLBOX_SRC"])

from dcent_toolbox.core.braiins_installer import _extract_package
from dcent_toolbox.core.install_intent import build_install_intent
from dcent_toolbox.core.install_package import InstallPackage
from dcent_toolbox.core.stage1_builder import (
    InstallMethod,
    build_stage1,
    validate_stage1_safety,
)
from dcent_toolbox.core.uboot_env import (
    build_install_env,
    build_stock_transition_env,
    parse_uboot_env,
)

route = os.environ["ROUTE"]
fixture = Path(os.environ["FIXTURE_DIR"])
staging = fixture / "staging"
expected = fixture / "expected"
staging.mkdir(parents=True, exist_ok=True)
expected.mkdir(parents=True, exist_ok=True)

package = InstallPackage.load(os.environ["PACKAGE"])

if route == "braiinsos-am1-s9-ubi_replace":
    install_intent = build_install_intent(
        install_origin="braiinsos",
        bootstrap_transport="ssh",
        install_method=InstallMethod.UBI_REPLACE.value,
        target_ip="offline-nandsim",
        model="Antminer S9",
        hostname="offline",
        mac="02:dc:00:00:00:09",
        hwid="02:dc:00:00:00:09",
        package_version=package.manifest.version,
        package_model=package.manifest.model,
        board_family=package.manifest.board_family,
        board_target=package.manifest.board_target,
        package_type=package.manifest.package_type,
    )
    script = build_stage1(
        method=InstallMethod.UBI_REPLACE,
        rootfs_sha256=package.rootfs_sha256,
        install_intent_sha256=hashlib.sha256(install_intent).hexdigest(),
        has_kernel=False,
        has_uboot_env=False,
        has_install_intent=True,
        board_family="am1",
    )
    violations = validate_stage1_safety(script, method=InstallMethod.UBI_REPLACE)
    if violations:
        raise SystemExit("stage1 safety violations: " + "; ".join(violations))
    (staging / "rootfs.squashfs").write_bytes(package.rootfs)
    (staging / "install_intent.json").write_bytes(install_intent)
    (expected / "rootfs.squashfs").write_bytes(package.rootfs)

elif route == "stock-am1-s9-stock_phase1":
    bos = _extract_package(Path(os.environ["BRAIINS_PACKAGE"]))
    names = ("boot.bin", "u-boot.img", "system.bit.gz", "fit.itb")
    env_bin = build_stock_transition_env(
        mac="02:dc:00:00:00:09",
        hwid="02:dc:00:00:00:09",
        miner_model="Antminer S9",
        bitstream_size=len(bos.firmware["system.bit.gz"]),
        kernel_size=len(bos.firmware["fit.itb"]),
    )
    files = {name: bos.firmware[name] for name in names}
    files["uboot_env.bin"] = env_bin
    boot_hashes = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    script = build_stage1(
        method=InstallMethod.STOCK_PHASE1,
        rootfs_sha256="",
        env_sha256=hashlib.sha256(env_bin).hexdigest(),
        has_uboot_env=True,
        boot_sha256s=boot_hashes,
        board_family="am1",
    )
    violations = validate_stage1_safety(script, method=InstallMethod.STOCK_PHASE1)
    if violations:
        raise SystemExit("stage1 safety violations: " + "; ".join(violations))
    for name, data in files.items():
        (staging / name).write_bytes(data)
        (expected / name).write_bytes(data)

elif route == "stock-am1-s9-stock_phase2":
    if package.kernel is None:
        raise SystemExit("signed S9 package is missing kernel payload")
    install_intent = build_install_intent(
        install_origin="stock",
        bootstrap_transport="ssh",
        install_method=InstallMethod.STOCK_PHASE2.value,
        target_ip="offline-nandsim",
        model="Antminer S9",
        hostname="offline",
        mac="02:dc:00:00:00:09",
        hwid="02:dc:00:00:00:09",
        package_version=package.manifest.version,
        package_model=package.manifest.model,
        board_family=package.manifest.board_family,
        board_target=package.manifest.board_target,
        package_type=package.manifest.package_type,
    )
    # The phase2 environment transaction is authored exactly as the production
    # stock_installer does: the source record is the complete inventory the
    # phase1 transition env committed (five-byte redundant ABI on mtd4), the
    # desired record is the final install env, and the stage1 preflight proves
    # the PERSISTENT phase1 env still reads back identical through real
    # fw_printenv before any UBI mutation.
    bos = _extract_package(Path(os.environ["BRAIINS_PACKAGE"]))
    env_bin = build_stock_transition_env(
        mac="02:dc:00:00:00:09",
        hwid="02:dc:00:00:00:09",
        miner_model="Antminer S9",
        bitstream_size=len(bos.firmware["system.bit.gz"]),
        kernel_size=len(bos.firmware["fit.itb"]),
    )
    recovery_fit = bos.firmware["fit.itb"]
    final_env = build_install_env(
        firmware_slot=1,
        mac="02:dc:00:00:00:09",
        hwid="02:dc:00:00:00:09",
        recovery_fit_size=len(recovery_fit),
        recovery_fit_sha256=hashlib.sha256(recovery_fit).hexdigest(),
    )
    env_source, _ = parse_uboot_env(env_bin)
    env_updates, _ = parse_uboot_env(final_env)
    script = build_stage1(
        method=InstallMethod.STOCK_PHASE2,
        rootfs_sha256=package.rootfs_sha256,
        kernel_sha256=package.kernel_sha256,
        env_sha256=hashlib.sha256(env_bin).hexdigest(),
        install_intent_sha256=hashlib.sha256(install_intent).hexdigest(),
        has_kernel=True,
        has_uboot_env=True,
        has_install_intent=True,
        board_family="am1",
        env_source=env_source,
        env_updates=env_updates,
    )
    violations = validate_stage1_safety(script, method=InstallMethod.STOCK_PHASE2)
    if violations:
        raise SystemExit("stage1 safety violations: " + "; ".join(violations))
    files = {
        "rootfs.squashfs": package.rootfs,
        "kernel.bin": package.kernel,
        "uboot_env.bin": env_bin,
        "install_intent.json": install_intent,
    }
    for name, data in files.items():
        (staging / name).write_bytes(data)
        (expected / name).write_bytes(data)
    # Expected post-commit merged inventory: desired keys win, every other
    # phase1 source key is retained, and only the optional stock sd_boot
    # override is dropped (the exact preflight merge law).
    merged = dict(env_source)
    merged.update(env_updates)
    merged.pop("sd_boot", None)
    (expected / "merged-env.txt").write_text(
        "".join(f"{key}={merged[key]}\n" for key in sorted(merged)), encoding="utf-8"
    )
    (expected / "uboot_env_final.bin").write_bytes(final_env)
else:
    raise SystemExit(f"unsupported route: {route}")

(fixture / "stage1.sh").write_text(script, encoding="utf-8")
(fixture / "stage1.sh").chmod(0o755)
(fixture / "fixture.sha256").write_text(
    "\n".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(fixture)}"
        for path in sorted(staging.iterdir())
        if path.is_file()
    )
    + "\n",
    encoding="utf-8",
)
PY
}

run_ubi_replace() {
    local route fixture log
    route=braiinsos-am1-s9-ubi_replace
    fixture="$WORKDIR/$route"
    log="$WORKDIR/$route.log"
    generate_fixture "$route" "$fixture"
    load_nandsim_parts "$BRAIINS_PARTS"
    prepare_braiins_ubi0 "$fixture/expected/rootfs.squashfs"
    run_stage1 "$fixture" "$log"
    verify_written_volume "$route" rootfs /dev/ubi0_1 "$fixture/expected/rootfs.squashfs" "$fixture"
    echo "OFFLINE_FIRST_INSTALL_PROOF_OK target=am1-s9 route=$route"
}

seed_distinguishable_stock_mtd0() {
    local capture_dir=$1 seed_file="$1/pre-erase-mtd0-seed.bin" readback_file="$1/pre-erase-mtd0-readback.bin"
    # Seed 8 MiB (64 x 128 KiB eraseblocks) covering boot.bin, u-boot.img,
    # both FPGA windows, and the redundant env pair at 0x700000/0x720000 with
    # distinguishable non-0xFF stock bytes so any partial erase or partial FSBL
    # write leaves unmistakable byte evidence (an unseeded 0xFF mtd0 could not
    # distinguish partial erase from untouched flash).
    "$PYTHON_BIN" - "$seed_file" <<'PYSEED'
import hashlib, pathlib, sys
out = pathlib.Path(sys.argv[1])
eb = 128 * 1024
buf = bytearray()
for idx in range(64):
    hdr = f"DCENT-WP41-STOCK3-PRE-ERASE-EB{idx:04d}:".encode("ascii")
    tile = hashlib.sha256(hdr).digest()
    block = bytearray((hdr + tile * ((eb // len(tile)) + 1))[:eb])
    for i, b in enumerate(block):
        if b == 0xFF:
            block[i] = 0xA5
    buf.extend(block)
out.write_bytes(bytes(buf))
PYSEED
    flash_erase /dev/mtd0 0 64 >/dev/null
    nandwrite -p -s 0 /dev/mtd0 "$seed_file" >/dev/null
    nanddump -f "$readback_file" --omitoob -s 0 -l $((64 * 131072)) /dev/mtd0 >/dev/null 2>&1
    cmp -s "$seed_file" "$readback_file" || die "pre-erase stock mtd0 seed readback mismatch"
    sha256sum "$seed_file" | awk '{print $1}' >"$capture_dir/pre-erase-mtd0.sha256"
}

run_stock_phase1_wp41_cut() {
    local route=$1 fixture=$2 log=$3 viewdir=$4 capture_dir script rc
    capture_dir="${WP41_CAPTURE_DIR:-$WORKDIR/wp41-capture}"
    case "$capture_dir" in
        /tmp/dcent-wp41-*|"$WORKDIR"/wp41-capture) ;;
        *) die "--wp41-capture-dir must be a direct /tmp/dcent-wp41-* path" ;;
    esac
    case "$capture_dir" in
        *..*) die "--wp41-capture-dir must not contain '..'" ;;
    esac
    [ ! -L "$capture_dir" ] || die "--wp41-capture-dir must not be a symlink"
    mkdir -p -m 0700 "$capture_dir"

    seed_distinguishable_stock_mtd0 "$capture_dir"

    "$PYTHON_BIN" - "$fixture" "$PACKAGE" "$BRAIINS_PACKAGE" "$capture_dir/donor-hashes.json" <<'PYHASH'
import hashlib, json, pathlib, sys
fixture = pathlib.Path(sys.argv[1])
pkg = pathlib.Path(sys.argv[2])
bos = pathlib.Path(sys.argv[3])
out = pathlib.Path(sys.argv[4])
def sha(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
expected = fixture / "expected"
staging = fixture / "staging"
components = {}
for name in ("boot.bin", "u-boot.img", "system.bit.gz", "uboot_env.bin", "fit.itb"):
    p = expected / name
    if p.is_file():
        components[name] = {"bytes": p.stat().st_size, "sha256": sha(p)}
for extra_name, p in (
    ("stage1.sh", fixture / "stage1.sh"),
    ("s9-nand-window", staging / "s9-nand-window"),
    ("candidate_package", pkg),
    ("braiins_donor_package", bos),
):
    if p.is_file():
        components[extra_name] = {"bytes": p.stat().st_size, "sha256": sha(p)}
out.write_text(json.dumps(components, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PYHASH

    copy_staging "$fixture"
    script="$fixture/stage1.sh-wp41-cut"
    {
        echo 'set -eu'
        echo "mount --bind '$viewdir/proc-mtd' /proc/mtd"
        for namefile in "$viewdir"/mtd*-name; do
            index=${namefile##*mtd}; index=${index%-name}
            echo "mount --bind '$namefile' /sys/class/mtd/mtd$index/name"
        done
        if [ -n "$FW_TOOLS_DIR" ]; then
            echo "export PATH='$(fw_tools_path)':\$PATH:/usr/sbin:/sbin"
        else
            echo 'export PATH="$PATH:/usr/sbin:/sbin"'
        fi
        echo "export DCENT_WP41_CUT_CASE='$WP41_CUT_CASE'"
        echo "export DCENT_WP41_CAPTURE_DIR='$capture_dir'"
        if [ -n "$WP41_OBSERVER" ]; then
            case "$WP41_OBSERVER" in
                *.py)
                    echo "exec '$PYTHON_BIN' -I '$WP41_OBSERVER' -- /bin/sh '$fixture/stage1.sh'"
                    ;;
                *)
                    echo "exec '$WP41_OBSERVER' -- /bin/sh '$fixture/stage1.sh'"
                    ;;
            esac
        else
            local stop_op
            if [ "$WP41_CUT_CASE" = "s9-stock-mid-mtd0-erase" ]; then
                stop_op="flash_erase:interior-erase"
            else
                # STOCK_PHASE1 writes boot.bin through the bounded s9-nand-window
                # helper (`stock3-boot-program fsbl`), with nandwrite kept as alias.
                stop_op="s9-nand-window:interior-write,nandwrite:interior-write"
            fi
            echo "exec '$PYTHON_BIN' -I '$SCRIPT_DIR/virtme/am2-ubi/trace_boundaries.py' --output '$capture_dir/trace-events.json' --stop-at '$stop_op' -- /bin/sh '$fixture/stage1.sh'"
        fi
    } >"$script"
    chmod 0700 "$script"
    set +e
    unshare --propagation private -m /bin/sh "$script" >"$log" 2>&1
    rc=$?
    set -e

    # Capture raw damaged NAND state BEFORE any cleanup unloads nandsim,
    # even when the observer fails so forensics are preserved.
    nanddump -f "$capture_dir/damaged-mtd0.bin" --omitoob /dev/mtd0 >/dev/null 2>&1
    save_chip_image "$capture_dir/damaged-chip.bin" >/dev/null
    local mtd0_sha chip_sha
    mtd0_sha=$(sha256sum "$capture_dir/damaged-mtd0.bin" | awk '{print $1}')
    chip_sha=$(sha256sum "$capture_dir/damaged-chip.bin" | awk '{print $1}')
    if ! "$PYTHON_BIN" - "$capture_dir" "$WP41_CUT_CASE" "$rc" "$mtd0_sha" "$chip_sha" "$fixture/expected/boot.bin" "${WP41_OBSERVER:-}" <<'PYCAP'
import hashlib, json, pathlib, sys
cap = pathlib.Path(sys.argv[1])
case_id, rc, mtd0_sha, chip_sha, boot_path, custom_obs = (
    sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], pathlib.Path(sys.argv[6]), sys.argv[7]
)
pre_sha = (cap / "pre-erase-mtd0.sha256").read_text(encoding="utf-8").strip()
damaged_mtd0 = (cap / "damaged-mtd0.bin").read_bytes()
boot_bin = boot_path.read_bytes()
eb = 128 * 1024
erased_ebs = sum(1 for i in range(64) if damaged_mtd0[i*eb:(i+1)*eb] == b"\xff" * eb)
prefix_len = 0
for a, b in zip(damaged_mtd0[:len(boot_bin)], boot_bin):
    if a == b:
        prefix_len += 1
    else:
        break
tail_all_ff = damaged_mtd0[prefix_len:len(boot_bin)] == b"\xff" * max(0, len(boot_bin) - prefix_len)
trace_file = cap / "trace-events.json"
stopped_on_target = None
if trace_file.is_file():
    trace_doc = json.loads(trace_file.read_text(encoding="utf-8"))
    stopped_on_target = bool(trace_doc.get("stopped_on_target"))
manifest = {
    "schema": "dcentos-wp41-s9-cut-capture/v1",
    "case_id": case_id,
    "observer_rc": rc,
    "stopped_on_target": stopped_on_target,
    "pre_erase_mtd0_sha256": pre_sha,
    "damaged_mtd0_sha256": mtd0_sha,
    "damaged_chip_sha256": chip_sha,
    "erased_ebs_in_seeded_span": erased_ebs,
    "seeded_ebs": 64,
    "boot_bin_bytes": len(boot_bin),
    "boot_bin_matching_prefix_bytes": prefix_len,
    "boot_bin_tail_unprogrammed": tail_all_ff,
}
(cap / "capture-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

errors = []
if rc != 0:
    errors.append(f"observer exited nonzero (rc={rc})")
if not custom_obs and stopped_on_target is not True:
    errors.append("default trace observer did not stop on requested cut target")
if mtd0_sha == pre_sha:
    errors.append("damaged mtd0 equals pre-erase stock seed (no cut mutation occurred)")
if case_id == "s9-stock-mid-mtd0-erase":
    if not (0 < erased_ebs < 64):
        errors.append(f"expected partial erase (0 < erased_ebs < 64), observed {erased_ebs}")
elif case_id == "s9-stock-mid-fsbl-write":
    if not (0 < prefix_len < len(boot_bin)) or not tail_all_ff:
        errors.append(
            f"expected partial FSBL prefix (0 < {prefix_len} < {len(boot_bin)}) with unprogrammed tail ({tail_all_ff})"
        )
if errors:
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    raise SystemExit(1)
PYCAP
    then
        cat "$log" >&2 || true
        die "WP-41 cut capture verification failed for case=$WP41_CUT_CASE (observer_rc=$rc); log=$log"
    fi
    echo "OFFLINE_FIRST_INSTALL_WP41_CUT_CAPTURE_OK target=am1-s9 case=$WP41_CUT_CASE mtd0_sha256=$mtd0_sha chip_sha256=$chip_sha capture_dir=$capture_dir"
}

run_stock_phase1() {
    local route fixture log viewdir
    route=stock-am1-s9-stock_phase1
    fixture="$WORKDIR/$route"
    log="$WORKDIR/$route.log"
    generate_fixture "$route" "$fixture"
    compile_nand_window_helper "$fixture/staging/s9-nand-window"
    printf '%s  %s\n' "$(sha256sum "$fixture/staging/s9-nand-window" | awk '{print $1}')" "s9-nand-window" \
        >>"$fixture/fixture.sha256"
    load_nandsim_parts "$STOCK_PARTS"
    verify_simulator_identity "$STOCK_PARTS"
    require_nandsim_partition 0 02000000
    require_nandsim_partition 1 09000000
    require_nandsim_partition 2 05000000
    viewdir="$WORKDIR/$route-identity-view"
    make_identity_view "$viewdir" "$STOCK_PARTS" "${STOCK3_NAMES[@]}"
    if [ -n "$WP41_CUT_CASE" ]; then
        run_stock_phase1_wp41_cut "$route" "$fixture" "$log" "$viewdir"
        return 0
    fi
    run_projected_stage1 "$fixture" "$log" "$viewdir"
    verify_mtd_region "$route" boot-bin 0 0x0 "$fixture/expected/boot.bin" "$fixture"
    verify_mtd_region "$route" u-boot-img 0 0x80000 "$fixture/expected/u-boot.img" "$fixture"
    verify_mtd_region "$route" system-bit-gz 0 0x300000 "$fixture/expected/system.bit.gz" "$fixture"
    verify_mtd_region "$route" system-bit-gz-slot2 0 0x500000 "$fixture/expected/system.bit.gz" "$fixture"
    verify_redundant_env_image "$route" env-primary "$fixture/expected/uboot_env.bin"
    verify_redundant_env_image "$route" env-redundant "$fixture/expected/uboot_env.bin"
    verify_mtd_region "$route" env-primary 0 0x700000 "$fixture/expected/uboot_env.bin" "$fixture"
    verify_mtd_region "$route" env-redundant 0 0x720000 "$fixture/expected/uboot_env.bin" "$fixture"
    verify_mtd_region "$route" fit-itb 2 0x0 "$fixture/expected/fit.itb" "$fixture"
    echo "OFFLINE_FIRST_INSTALL_PROOF_OK target=am1-s9 route=$route"
}

run_stock3_bootwrite_projected_case() {
    local mode=$1 role=$2 fixture=$3 viewdir=$4 log=$5 record=$6 runner_script
    copy_staging "$fixture"
    runner_script="$fixture/run-bootwrite-${mode}-${role}.sh"
    {
        echo 'set -eu'
        echo "mount --bind '$viewdir/proc-mtd' /proc/mtd"
        for namefile in "$viewdir"/mtd*-name; do
            index=${namefile##*mtd}; index=${index%-name}
            echo "mount --bind '$namefile' /sys/class/mtd/mtd$index/name"
        done
        echo "exec '$PYTHON_BIN' '$SCRIPT_DIR/s9_stock3_bootwrite_faults.py' run-case --mode '$mode' --role '$role' --stage1 '$fixture/stage1.sh' --staging /data/dcent_install --log '$log' --record '$record'"
    } >"$runner_script"
    chmod 0700 "$runner_script"
    unshare --propagation private -m sh "$runner_script" || {
        cat "$log" >&2 2>/dev/null || true
        die "stock3 bootwrite case failed (mode=$mode role=$role); log=$log"
    }
}

run_stock3_bootwrite() {
    local route fixture viewdir
    route=stock-am1-s9-stock3_bootwrite
    fixture="$WORKDIR/$route"
    [ -f "$SCRIPT_DIR/s9_stock3_bootwrite_faults.py" ] || \
        die "missing guest fault driver: $SCRIPT_DIR/s9_stock3_bootwrite_faults.py"
    generate_fixture stock-am1-s9-stock_phase1 "$fixture"
    compile_nand_window_helper "$fixture/staging/s9-nand-window"
    printf '%s  %s\n' "$(sha256sum "$fixture/staging/s9-nand-window" | awk '{print $1}')" "s9-nand-window" \
        >>"$fixture/fixture.sha256"
    viewdir="$WORKDIR/$route-identity-view"
    make_identity_view "$viewdir" "$STOCK_PARTS" "${STOCK3_NAMES[@]}"

    # 1. Clean control: fault-free completion + independent seven-region readbacks.
    load_nandsim_parts "$STOCK_PARTS"
    verify_simulator_identity "$STOCK_PARTS"
    require_nandsim_partition 0 02000000
    require_nandsim_partition 1 09000000
    require_nandsim_partition 2 05000000
    run_stock3_bootwrite_projected_case clean fsbl "$fixture" "$viewdir" \
        "$WORKDIR/$route-clean.log" "$WORKDIR/$route-clean.json"
    verify_mtd_region "$route" boot-bin 0 0x0 "$fixture/expected/boot.bin" "$fixture"
    verify_mtd_region "$route" u-boot-img 0 0x80000 "$fixture/expected/u-boot.img" "$fixture"
    verify_mtd_region "$route" system-bit-gz 0 0x300000 "$fixture/expected/system.bit.gz" "$fixture"
    verify_mtd_region "$route" system-bit-gz-slot2 0 0x500000 "$fixture/expected/system.bit.gz" "$fixture"
    verify_redundant_env_image "$route" env-primary "$fixture/expected/uboot_env.bin"
    verify_redundant_env_image "$route" env-redundant "$fixture/expected/uboot_env.bin"
    verify_mtd_region "$route" env-primary 0 0x700000 "$fixture/expected/uboot_env.bin" "$fixture"
    verify_mtd_region "$route" env-redundant 0 0x720000 "$fixture/expected/uboot_env.bin" "$fixture"
    verify_mtd_region "$route" fit-itb 2 0x0 "$fixture/expected/fit.itb" "$fixture"

    # 2. Decisive case: observed 1-bit correctable bitflip with matching logical bytes.
    load_nandsim_parts "$STOCK_PARTS"
    verify_simulator_identity "$STOCK_PARTS"
    require_nandsim_partition 0 02000000
    require_nandsim_partition 1 09000000
    require_nandsim_partition 2 05000000
    run_stock3_bootwrite_projected_case correctable fsbl "$fixture" "$viewdir" \
        "$WORKDIR/$route-correctable.log" "$WORKDIR/$route-correctable.json"

    # 3. Uncorrectable 2-bit physical bitflip on freshly programmed env bank.
    load_nandsim_parts "$STOCK_PARTS"
    verify_simulator_identity "$STOCK_PARTS"
    require_nandsim_partition 0 02000000
    require_nandsim_partition 1 09000000
    require_nandsim_partition 2 05000000
    run_stock3_bootwrite_projected_case uncorrectable env1 "$fixture" "$viewdir" \
        "$WORKDIR/$route-uncorrectable.log" "$WORKDIR/$route-uncorrectable.json"

    echo "OFFLINE_FIRST_INSTALL_PROOF_OK target=am1-s9 route=$route"
}

run_stock_phase2() {
    local route fixture log viewdir
    route=stock-am1-s9-stock_phase2
    fixture="$WORKDIR/$route"
    log="$WORKDIR/$route.log"
    prepare_bosp_fw_tools
    generate_fixture "$route" "$fixture"
    load_nandsim_parts "$BRAIINS_PARTS"
    verify_simulator_identity "$BRAIINS_PARTS"
    require_nandsim_partition 4 00080000
    require_nandsim_partition 7 05f00000
    # Seed the persistent env contract the phase2 preflight demands: the exact
    # phase1 transition env, written raw through the five-byte donor ABI onto
    # the redundant mtd4 pair.
    flash_erase /dev/mtd4 0 0 >/dev/null
    nandwrite -p -s 0x0 /dev/mtd4 "$fixture/expected/uboot_env.bin" >/dev/null
    nandwrite -p -s 0x20000 /dev/mtd4 "$fixture/expected/uboot_env.bin" >/dev/null
    viewdir="$WORKDIR/$route-identity-view"
    make_identity_view "$viewdir" "$BRAIINS_PARTS" "${BRAIINS_NAMES[@]}"
    run_projected_stage1 "$fixture" "$log" "$viewdir"
    verify_written_volume "$route" kernel /dev/ubi0_0 "$fixture/expected/kernel.bin" "$fixture"
    verify_written_volume "$route" rootfs /dev/ubi0_1 "$fixture/expected/rootfs.squashfs" "$fixture"
    verify_env_committed_inventory "$route" "$fixture/expected/merged-env.txt"
    verify_env_redundant_pair_postcommit "$route" "$fixture/expected/merged-env.txt"
    echo "OFFLINE_FIRST_INSTALL_PROOF_OK target=am1-s9 route=$route"
}

# Physical-media persistence across the map re-projection. nandsim's
# cache_file cannot serve this: its written-pages bitmap is volatile, so a
# reloaded module reads every page as erased regardless of file contents
# (kernel drivers/mtd/nand/raw/nandsim.c ns_read_page/pages_written). The
# honest model of "the physical NAND retains its bytes while the kernel
# re-projects the partition map" is an explicit whole-chip image roundtrip
# through the real MTD tools: dump every partition of the current map in
# order (they tile the device exactly), reload, erase+rewrite each new-map
# partition's slice. The post-restore FIT/env checks below then prove the
# roundtrip carried the bytes, not the reload.
save_chip_image() {
    local image=$1 row=0
    rm -f "$image"
    while [ -e "/dev/mtd$row" ]; do
        nanddump -f "$image.part$row" --omitoob "/dev/mtd$row" >/dev/null 2>&1
        cat "$image.part$row" >>"$image"
        rm -f "$image.part$row"
        row=$((row + 1))
    done
    echo "OFFLINE_FIRST_INSTALL_CHIP_SAVED bytes=$(wc -c < "$image" | tr -d '[:space:]')"
}

restore_chip_image() {
    local image=$1 row=0 offset=0 size
    while [ -e "/dev/mtd$row" ]; do
        size=$(awk -v mtd="mtd$row:" '$1 == mtd { print $2 }' /proc/mtd)
        size=$((16#$size))
        flash_erase "/dev/mtd$row" 0 0 >/dev/null 2>&1
        dd if="$image" of="$image.slice$row" bs=131072             skip=$((offset / 131072)) count=$((size / 131072)) status=none
        nandwrite -p "/dev/mtd$row" "$image.slice$row" >/dev/null 2>&1 \
            || die "physical image restore failed at mtd$row"
        rm -f "$image.slice$row"
        offset=$((offset + size))
        row=$((row + 1))
    done
    [ "$offset" -eq "$(wc -c < "$image" | tr -d '[:space:]')" ] || \
        die "physical image size does not tile the loaded map"
    echo "OFFLINE_FIRST_INSTALL_CHIP_RESTORED bytes=$offset"
}

# The full first-install journey on ONE physical device: stock3 phase1, then
# the same cached NAND re-projected as the ten-partition map for phase2. Proves
# what separate per-route runs cannot: phase2's exact-map gate passes over
# real persisted phase1 bytes, the phase1 env fw_printenv-decodes identically
# after the map transition, the fallback FIT at 0x0b000000 (inside future
# firmware2) and both FPGA extents survive phase2 byte-exact, and the merged
# final env retains every unknown phase1 key.
run_stock_persistent() {
    local route fixture1 fixture2 log viewdir fit_size fit_sha fit_off fit_abs
    route=stock-am1-s9-persistent
    fixture1="$WORKDIR/$route-phase1"
    fixture2="$WORKDIR/$route-phase2"
    log="$WORKDIR/$route.log"
    prepare_bosp_fw_tools
    generate_fixture stock-am1-s9-stock_phase1 "$fixture1"
    compile_nand_window_helper "$fixture1/staging/s9-nand-window"
    printf '%s  %s\n' "$(sha256sum "$fixture1/staging/s9-nand-window" | awk '{print $1}')" "s9-nand-window" \
        >>"$fixture1/fixture.sha256"
    generate_fixture stock-am1-s9-stock_phase2 "$fixture2"

    load_nandsim_parts "$STOCK_PARTS"
    verify_simulator_identity "$STOCK_PARTS"
    require_nandsim_partition 0 02000000
    require_nandsim_partition 1 09000000
    require_nandsim_partition 2 05000000

    viewdir="$WORKDIR/$route-stock3-view"
    make_identity_view "$viewdir" "$STOCK_PARTS" "${STOCK3_NAMES[@]}"
    run_projected_stage1 "$fixture1" "$log" "$viewdir"
    verify_mtd_region "$route" boot-bin 0 0x0 "$fixture1/expected/boot.bin" "$fixture1"
    verify_mtd_region "$route" u-boot-img 0 0x80000 "$fixture1/expected/u-boot.img" "$fixture1"
    verify_mtd_region "$route" system-bit-gz 0 0x300000 "$fixture1/expected/system.bit.gz" "$fixture1"
    verify_mtd_region "$route" system-bit-gz-slot2 0 0x500000 "$fixture1/expected/system.bit.gz" "$fixture1"
    verify_redundant_env_image "$route" env-primary "$fixture1/expected/uboot_env.bin"
    verify_redundant_env_image "$route" env-redundant "$fixture1/expected/uboot_env.bin"
    verify_mtd_region "$route" env-primary 0 0x700000 "$fixture1/expected/uboot_env.bin" "$fixture1"
    verify_mtd_region "$route" env-redundant 0 0x720000 "$fixture1/expected/uboot_env.bin" "$fixture1"
    verify_mtd_region "$route" fit-itb 2 0x0 "$fixture1/expected/fit.itb" "$fixture1"

    # Record the protected-region facts phase2 must preserve: the fallback FIT
    # bytes and the erase-aligned tail from FIT end to device end (all 0xff:
    # future firmware2 tail + the entire factory partition).
    fit_size=$(wc -c < "$fixture1/expected/fit.itb" | tr -d '[:space:]')
    fit_sha=$(sha256sum "$fixture1/expected/fit.itb" | awk '{print $1}')
    fit_align=$(( (fit_size + 0x1ffff) / 0x20000 * 0x20000 ))
    nanddump -f "$WORKDIR/$route-fit-before.bin" --omitoob -s 0 -l "$fit_size" /dev/mtd2 >/dev/null 2>&1
    nanddump -f "$WORKDIR/$route-tail-before.bin" --omitoob \
        -s "$fit_align" -l "$(( 640 * 0x20000 - fit_align ))" /dev/mtd2 >/dev/null 2>&1
    # The future-firmware2 prefix below the FIT (absolute [0x07D00000,
    # 0x0B000000), inside old mtd1) must also survive phase2 untouched.
    nanddump -f "$WORKDIR/$route-fw2prefix-before.bin" --omitoob \
        -s 0x5d00000 -l 0x3300000 /dev/mtd1 >/dev/null 2>&1

    # Re-project the SAME physical device as the ten-partition Braiins map:
    # save the whole-chip image, reload the simulator with the new map, then
    # restore the physical bytes through the real erase/write path.
    save_chip_image "$WORKDIR/$route-chip-before.bin"
    unload_nandsim
    load_nandsim_parts "$BRAIINS_PARTS"
    verify_simulator_identity "$BRAIINS_PARTS"
    restore_chip_image "$WORKDIR/$route-chip-before.bin"

    # Persistence identity before any new write: the FIT bytes at absolute
    # 0x0b000000 (mtd8 offset 0x03300000 in the ten-row map) must still be the
    # exact phase1-written fallback image read through the new projection.
    nanddump -f "$WORKDIR/$route-fit-after-reproject.bin" --omitoob \
        -s 0x3300000 -l "$fit_size" /dev/mtd8 >/dev/null 2>&1
    [ "$(sha256sum "$WORKDIR/$route-fit-after-reproject.bin" | awk '{print $1}')" = "$fit_sha" ] || \
        die "fallback FIT did not persist across the map re-projection"

    # The phase1 env must read back identically through real fw_printenv under
    # the ten-row projection (the mtd4 redundant pair at 0x700000/0x720000).
    verify_env_readback_inventory stock-am1-s9-persistent phase1-env \
        "$fixture2/expected/uboot_env.bin"

    viewdir="$WORKDIR/$route-braiins-view"
    make_identity_view "$viewdir" "$BRAIINS_PARTS" "${BRAIINS_NAMES[@]}"
    run_projected_stage1 "$fixture2" "$log" "$viewdir"

    verify_written_volume "$route" kernel /dev/ubi0_0 "$fixture2/expected/kernel.bin" "$fixture2"
    verify_written_volume "$route" rootfs /dev/ubi0_1 "$fixture2/expected/rootfs.squashfs" "$fixture2"
    verify_env_committed_inventory "$route" "$fixture2/expected/merged-env.txt"
    verify_env_redundant_pair_postcommit "$route" "$fixture2/expected/merged-env.txt"

    # Protected regions survived phase2: the fallback FIT inside firmware2,
    # both FPGA gzip copies (now mtd2/mtd3 of the ten-row view), and the
    # erase-aligned tail to device end (mtd8 tail + the whole factory mtd9).
    verify_mtd_region "$route" fit-preserved 8 0x3300000 "$fixture1/expected/fit.itb" "$fixture2"
    verify_mtd_region "$route" system-bit-gz-preserved 2 0x0 "$fixture1/expected/system.bit.gz" "$fixture2"
    verify_mtd_region "$route" system-bit-gz-slot2-preserved 3 0x0 "$fixture1/expected/system.bit.gz" "$fixture2"
    local tail_off_in_mtd8=$(( 0x3300000 + fit_align ))
    nanddump -f "$WORKDIR/$route-tail8-after.bin" --omitoob \
        -s "$tail_off_in_mtd8" -l "$(( 95 * 0x100000 - tail_off_in_mtd8 ))" /dev/mtd8 >/dev/null 2>&1
    nanddump -f "$WORKDIR/$route-factory-after.bin" --omitoob \
        -s 0 -l "$(( 36 * 0x100000 ))" /dev/mtd9 >/dev/null 2>&1
    cat "$WORKDIR/$route-tail8-after.bin" "$WORKDIR/$route-factory-after.bin" >"$WORKDIR/$route-tail-after.bin"
    cmp -s "$WORKDIR/$route-tail-before.bin" "$WORKDIR/$route-tail-after.bin" || \
        die "erase-aligned tail beyond the FIT changed across phases"
    nanddump -f "$WORKDIR/$route-fw2prefix-after.bin" --omitoob \
        -s 0 -l 0x3300000 /dev/mtd8 >/dev/null 2>&1
    cmp -s "$WORKDIR/$route-fw2prefix-before.bin" "$WORKDIR/$route-fw2prefix-after.bin" || \
        die "the future-firmware2 prefix below the FIT changed across phases"
    echo "OFFLINE_FIRST_INSTALL_PERSIST_OK target=am1-s9 fit_bytes=$fit_size fit_sha256=$fit_sha"
    echo "OFFLINE_FIRST_INSTALL_PROOF_OK target=am1-s9 route=$route"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --target) TARGET=${2:-}; shift 2 ;;
        --target=*) TARGET=${1#--target=}; shift ;;
        --route) ROUTE=${2:-}; shift 2 ;;
        --route=*) ROUTE=${1#--route=}; shift ;;
        --package) PACKAGE=${2:-}; shift 2 ;;
        --package=*) PACKAGE=${1#--package=}; shift ;;
        --braiins-package) BRAIINS_PACKAGE=${2:-}; shift 2 ;;
        --braiins-package=*) BRAIINS_PACKAGE=${1#--braiins-package=}; shift ;;
        --workdir) WORKDIR=${2:-}; shift 2 ;;
        --workdir=*) WORKDIR=${1#--workdir=}; shift ;;
        --python) PYTHON_BIN=${2:-}; shift 2 ;;
        --python=*) PYTHON_BIN=${1#--python=}; shift ;;
        --helper-source) HELPER_SOURCE=${2:-}; shift 2 ;;
        --helper-source=*) HELPER_SOURCE=${1#--helper-source=}; shift ;;
        --helper-source-sha256) HELPER_SOURCE_SHA256=${2:-}; shift 2 ;;
        --helper-source-sha256=*) HELPER_SOURCE_SHA256=${1#--helper-source-sha256=}; shift ;;
        --fw-interpreter) FW_INTERPRETER=${2:-}; shift 2 ;;
        --fw-interpreter=*) FW_INTERPRETER=${1#--fw-interpreter=}; shift ;;
        --probe-only) PROBE_ONLY=1; shift ;;
        --require-nandsim) REQUIRE_NANDSIM=1; shift ;;
        --wp41-cut-case) WP41_CUT_CASE=${2:-}; shift 2 ;;
        --wp41-cut-case=*) WP41_CUT_CASE=${1#--wp41-cut-case=}; shift ;;
        --wp41-observer) WP41_OBSERVER=${2:-}; shift 2 ;;
        --wp41-observer=*) WP41_OBSERVER=${1#--wp41-observer=}; shift ;;
        --wp41-capture-dir) WP41_CAPTURE_DIR=${2:-}; shift 2 ;;
        --wp41-capture-dir=*) WP41_CAPTURE_DIR=${1#--wp41-capture-dir=}; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[ "$TARGET" = "am1-s9" ] || die "unsupported --target '$TARGET' (expected am1-s9)"
case "$ROUTE" in
    both|braiinsos-am1-s9-ubi_replace|stock-am1-s9-stock_phase1|stock-am1-s9-stock_phase2|stock-am1-s9-persistent|stock-am1-s9-stock3_bootwrite) ;;
    *) die "unsupported --route '$ROUTE'" ;;
esac
if [ -n "$WP41_CUT_CASE" ]; then
    case "$WP41_CUT_CASE" in
        s9-stock-mid-mtd0-erase|s9-stock-mid-fsbl-write) ;;
        *) die "unsupported --wp41-cut-case '$WP41_CUT_CASE'" ;;
    esac
    [ "$ROUTE" = "stock-am1-s9-stock_phase1" ] || \
        die "--wp41-cut-case requires --route stock-am1-s9-stock_phase1"
fi

if [ "$PROBE_ONLY" != 1 ]; then
    [ -n "$WORKDIR" ] || die "--workdir is required"
    validate_requested_workdir
fi
admit_private_guest
# Positive identity of the executing harness bytes (stale-file forensics).
echo "OFFLINE_FIRST_INSTALL_HARNESS_ID sha256=$(sha256sum "$0" | awk '{print $1}')"
if [ "$PROBE_ONLY" != 1 ]; then
    mkdir -m 0700 "$WORKDIR" || die "cannot create exclusively owned workdir"
    WORKDIR_REAL=$(CDPATH='' cd -P "$WORKDIR" && pwd -P)
    [ "$WORKDIR_REAL" = "$WORKDIR" ] || die "workdir escaped canonical /tmp containment"
fi

probe_capabilities() {
    need_root
    for tool in awk basename cat chmod cmp cp dd diff grep head id mkdir mktemp modprobe mount rm sed sha256sum sort tar tr umount unshare wc cc \
        flash_erase nanddump nandwrite fw_printenv fw_setenv ubidetach ubiformat ubiattach ubimkvol ubiupdatevol "$PYTHON_BIN"; do
        need_tool "$tool"
    done
    TOOLBOX_SRC="$TOOLBOX_DIR/src" "$PYTHON_BIN" -c \
        'import os,sys; sys.path.insert(0, os.environ["TOOLBOX_SRC"]); from dcent_toolbox.core.stage1_builder import build_stage1' \
        >/tmp/dcent-stage1-generator-probe.out 2>&1 || {
            cat /tmp/dcent-stage1-generator-probe.out >&2
            skip_unavailable "stage1 generator cannot be imported by the selected Python"
        }
    load_module ubi
    load_module ubifs
    load_nandsim_parts "$BRAIINS_PARTS"
    verify_simulator_identity "$BRAIINS_PARTS"
}

probe_capabilities
if [ "$PROBE_ONLY" = "1" ]; then
    echo "FIRST_INSTALL_NANDSIM_PROBE_OK: kernel modules, userspace tools, and stage1 generator are available"
    exit 0
fi

[ -f "$PACKAGE" ] || die "S9 package not found: $PACKAGE"
[ -f "$BRAIINS_PACKAGE" ] || die "BraiinsOS package not found: $BRAIINS_PACKAGE"

case "$ROUTE" in
    both)
        run_ubi_replace
        run_stock_phase1
        run_stock_phase2
        run_stock_persistent
        ;;
    braiinsos-am1-s9-ubi_replace)
        run_ubi_replace
        ;;
    stock-am1-s9-stock_phase1)
        run_stock_phase1
        ;;
    stock-am1-s9-stock_phase2)
        run_stock_phase2
        ;;
    stock-am1-s9-persistent)
        run_stock_persistent
        ;;
    stock-am1-s9-stock3_bootwrite)
        run_stock3_bootwrite
        ;;
esac

unload_nandsim
