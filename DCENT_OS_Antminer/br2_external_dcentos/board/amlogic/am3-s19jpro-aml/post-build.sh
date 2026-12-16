#!/bin/sh
#
# DCENTos post-build script â€” am3-s19jpro-aml (S19j Pro Amlogic classic fw89 variant)
# D-Central Technologies, Phase 4B (2026-05-15)
#
# Sibling of board/amlogic/am3-s21/post-build.sh. Same overlay-on-overlay
# pattern, same aarch64 toolchain, same shared `board/amlogic/rootfs-overlay/`
# base layer. Differs only in product identity (BM1362 + fw89 application voltage
# controller, vs S21's BM1368 + NoPic TAS5782M).
#
# Overlay-on-overlay (see defconfig): Buildroot applies the shared
# board/amlogic/rootfs-overlay/ FIRST, then this board's rootfs-overlay on
# top, then this script runs LAST.
#
# CRITICAL â€” :
#   The overlay MUST NOT ship a stale dcentrald binary. This script installs
#   the fresh cross-compiled aarch64 binary AFTER Buildroot copies overlays,
#   so the compiled daemon always wins over anything checked in. Refuses to
#   build if the binary is missing.
#
# CRITICAL â€” :
#   board_target MUST be "am3-s19jpro-aml" here. Sysupgrade tarball prefix is
#   "sysupgrade-am3-s19jpro-aml/". Wrong name = silent failure on flash.
#
set -e
TARGET_DIR=$1

mkdir -p "${TARGET_DIR}/etc"
mkdir -p "${TARGET_DIR}/proc"
mkdir -p "${TARGET_DIR}/sys"
mkdir -p "${TARGET_DIR}/tmp"
mkdir -p "${TARGET_DIR}/root"
mkdir -p "${TARGET_DIR}/root/tools"
mkdir -p "${TARGET_DIR}/root/.ssh"
mkdir -p "${TARGET_DIR}/lib/modules"
mkdir -p "${TARGET_DIR}/usr/local/bin"
mkdir -p "${TARGET_DIR}/var/log"
mkdir -p "${TARGET_DIR}/data"
mkdir -p "${TARGET_DIR}/etc/dcentos"

# BEGIN Classic ramdisk init
# Pin the first userspace handoff as well as later startup scripts. An
# inherited /init may mount devtmpfs without the Storage owner's nosuid flag.
CLASSIC_INIT_SRC="${BR2_EXTERNAL_DCENTOS_PATH}/board/amlogic/am3-s19jpro-aml/rootfs-overlay/init"
if [ ! -f "$CLASSIC_INIT_SRC" ] || [ -L "$CLASSIC_INIT_SRC" ] || [ "$(stat -c %h "$CLASSIC_INIT_SRC")" != 1 ]; then
    echo "ERROR: required direct Classic ramdisk init is missing" >&2
    exit 1
fi
install -m0755 "$CLASSIC_INIT_SRC" "${TARGET_DIR}/init"
# END Classic ramdisk init

# W1.5 (2026-05-07): pre-create /data/dcent/ with tight perms (auth.json holder).
mkdir -p "${TARGET_DIR}/data/dcent"
chmod 0700 "${TARGET_DIR}/data/dcent"
chown 0:0 "${TARGET_DIR}/data/dcent" 2>/dev/null || true

chmod +x "${TARGET_DIR}"/etc/init.d/* 2>/dev/null || true

# SSH/dashboard/MCP only. Do not ship BusyBox telnet on am3 images.
rm -f "${TARGET_DIR}/etc/init.d/S50telnet" "${TARGET_DIR}/usr/sbin/telnetd"
rm -f "${TARGET_DIR}/usr/sbin/in.telnetd" "${TARGET_DIR}/usr/bin/telnet"
rm -f "${TARGET_DIR}/etc/default/telnet" 2>/dev/null || true

# These are mandatory startup owners, not optional overlay decorations.
for required in etc/dcentos-early-init.sh etc/init.d/S45persistent \
    usr/libexec/dcentos/classic-aml-storage.py \
    usr/libexec/dcentos/classic-native-boot.py usr/sbin/ubiattach; do
    [ -f "${TARGET_DIR}/$required" ] && [ ! -L "${TARGET_DIR}/$required" ] || {
        echo "ERROR: required Classic persistent startup file missing/indirect: $required" >&2
        exit 1
    }
    chmod 0755 "${TARGET_DIR}/$required"
done
# Native namespace verification uses the common fragment's actual target
# CPython/OpenSSL programs. Do not silently ship a nonfunctional publisher.
for required in usr/bin/python3 usr/bin/openssl; do
    [ -x "${TARGET_DIR}/$required" ] || {
        echo "ERROR: Classic native publication runtime missing: $required" >&2
        exit 1
    }
done
chmod +x "${TARGET_DIR}"/root/tools/*.py 2>/dev/null || true
chmod +x "${TARGET_DIR}"/root/tools/*.sh 2>/dev/null || true
chmod +x "${TARGET_DIR}"/usr/bin/dcent-shell 2>/dev/null || true
chmod +x "${TARGET_DIR}"/usr/sbin/sysupgrade 2>/dev/null || true
# W1.1 default-credential lockdown: SSH gate helper must be mode 0755.
chmod 0755 "${TARGET_DIR}"/usr/sbin/dcent-enable-ssh 2>/dev/null || true
chmod +x "${TARGET_DIR}"/root/web/server.py 2>/dev/null || true
chmod +x "${TARGET_DIR}"/root/web/mcp_server.py 2>/dev/null || true

# W5.1 (2026-05-07): install the dashboard SPA at the canonical location
# served by server.py. Single source of truth is dashboard/dist/index.html
# (`cd DCENT_OS_Antminer/dashboard && npm run build`).
DASHBOARD_SRC="${BR2_EXTERNAL_DCENTOS_PATH}/../dashboard/dist/index.html"
DASHBOARD_GZ_SRC="${DASHBOARD_SRC}.gz"
DASHBOARD_SHA_SRC="${DASHBOARD_SRC}.sha256"
DASHBOARD_DEST_DIR="${TARGET_DIR}/usr/share/dcentos-dashboard"
if [ -f "$DASHBOARD_SRC" ]; then
    mkdir -p "$DASHBOARD_DEST_DIR"
    cp "$DASHBOARD_SRC" "$DASHBOARD_DEST_DIR/index.html"
    chmod 644 "$DASHBOARD_DEST_DIR/index.html"
    if [ ! -f "$DASHBOARD_GZ_SRC" ] || [ "$DASHBOARD_SRC" -nt "$DASHBOARD_GZ_SRC" ]; then
        gzip -9 -c "$DASHBOARD_SRC" > "$DASHBOARD_DEST_DIR/index.html.gz"
    else
        cp "$DASHBOARD_GZ_SRC" "$DASHBOARD_DEST_DIR/index.html.gz"
    fi
    if [ ! -f "$DASHBOARD_SHA_SRC" ] || [ "$DASHBOARD_SRC" -nt "$DASHBOARD_SHA_SRC" ]; then
        sha256sum "$DASHBOARD_SRC" | awk '{print $1}' > "$DASHBOARD_DEST_DIR/index.html.sha256"
    else
        cp "$DASHBOARD_SHA_SRC" "$DASHBOARD_DEST_DIR/index.html.sha256"
    fi
    chmod 644 "$DASHBOARD_DEST_DIR/index.html.gz" "$DASHBOARD_DEST_DIR/index.html.sha256"
    DASHBOARD_SIZE=$(stat -c%s "$DASHBOARD_SRC" 2>/dev/null || stat -f%z "$DASHBOARD_SRC")
    echo "DCENTos post-build (am3-s19jpro-aml): installed dashboard SPA ($DASHBOARD_SIZE bytes) at /usr/share/dcentos-dashboard/index.html"
    if [ "$DASHBOARD_SIZE" -lt 100000 ]; then
        echo "DCENTos post-build (am3-s19jpro-aml): ERROR: dashboard appears truncated ($DASHBOARD_SIZE bytes < 100 KB floor)" >&2
        echo "  Run: cd DCENT_OS_Antminer/dashboard && npm run build" >&2
        exit 1
    fi
else
    echo "DCENTos post-build (am3-s19jpro-aml): ERROR: dashboard not found at $DASHBOARD_SRC" >&2
    echo "  Run: cd DCENT_OS_Antminer/dashboard && npm run build" >&2
    exit 1
fi

DCENTOS_INIT="${BR2_EXTERNAL_DCENTOS_PATH}/../dcentrald/target/aarch64-unknown-linux-musl/release/dcentos-init"
if [ -f "$DCENTOS_INIT" ]; then
    rm -f "${TARGET_DIR}/sbin/init" 2>/dev/null || true
    cp "$DCENTOS_INIT" "${TARGET_DIR}/sbin/init"
    chmod 755 "${TARGET_DIR}/sbin/init"
    echo "DCENTos post-build (am3-s19jpro-aml): installed dcentos-init as /sbin/init"
else
    echo "DCENTos post-build (am3-s19jpro-aml): ERROR: dcentos-init not found at $DCENTOS_INIT" >&2
    exit 1
fi

DCENTRALD_BIN="${BR2_EXTERNAL_DCENTOS_PATH}/../dcentrald/target/aarch64-unknown-linux-musl/release/dcentrald"
if [ -f "$DCENTRALD_BIN" ]; then
    STAGED_BIN="${TARGET_DIR}/usr/local/bin/dcentrald"
    cp "$DCENTRALD_BIN" "$STAGED_BIN"
    chmod 755 "$STAGED_BIN"
    DCENTRALD_SIZE=$(stat -c%s "$DCENTRALD_BIN" 2>/dev/null || stat -f%z "$DCENTRALD_BIN")
    echo "DCENTos post-build (am3-s19jpro-aml): installed dcentrald ($DCENTRALD_SIZE bytes)"
else
    echo "DCENTos post-build (am3-s19jpro-aml): ERROR: dcentrald not found at $DCENTRALD_BIN" >&2
    exit 1
fi

STAGED_BIN="${TARGET_DIR}/usr/local/bin/dcentrald"
if [ ! -f "$STAGED_BIN" ]; then
    echo "DCENTos post-build (am3-s19jpro-aml): ERROR: dcentrald missing from $STAGED_BIN" >&2
    exit 1
fi
. "${BR2_EXTERNAL_DCENTOS_PATH}/../scripts/lib/dcentrald_version_gate.sh"
dcent_require_dcentrald_version_match \
    "$TARGET_DIR" \
    "$STAGED_BIN" \
    "DCENTos post-build (am3-s19jpro-aml)" \
    "${BR2_EXTERNAL_DCENTOS_PATH}/../dcentrald/Cargo.toml"

if command -v md5sum > /dev/null 2>&1; then
    md5sum "$STAGED_BIN" | cut -d' ' -f1 > "${TARGET_DIR}/etc/dcentos/dcentrald.md5"
    echo "DCENTos post-build (am3-s19jpro-aml): md5 $(cat "${TARGET_DIR}/etc/dcentos/dcentrald.md5")"
fi

if [ ! -f "${TARGET_DIR}/etc/dcentrald.toml" ]; then
    echo "DCENTos post-build (am3-s19jpro-aml): ERROR: /etc/dcentrald.toml missing from rootfs." >&2
    echo "  Expected board/amlogic/am3-s19jpro-aml/rootfs-overlay/etc/dcentrald.toml" >&2
    exit 1
fi

# F-9 (Sweep-v3 PR-086): board_family must match the S99verify
# detect_platform() `am3-aml*` classifier glob. Bare "am3" hit the
# `*) PLATFORM=unknown` arm â€” and because board_family was set (not
# "unknown"/empty) the board_target fallback never ran â€” silently
# disabling the per-family V5/V6/V7/V11/V12/V13 cold-boot-proof
# overrides. Stamp the SKU-qualified `am3-aml-*` form (same value as
# the platform file below; documented BOARD_FAMILY vocabulary;
# classifier-correct; preserves SKU granularity).
echo "am3-aml-s19jpro"   > "${TARGET_DIR}/etc/dcentos/board_family"

# BEGIN Classic protected boot metadata
classic_boot_metadata() {
    # The early Storage owner reads these as root-owned, non-writable inputs.
    # Inherited files and a builder umask of 002 must produce the same contract.
    for classic_relative in etc/dcentos/board_target etc/dcentos-platform \
        etc/dcentos/platform etc/dcentos/rail_gpio etc/hostname; do
        classic_marker="${TARGET_DIR}/$classic_relative"
        case "$classic_relative" in
            etc/dcentos/board_target|etc/dcentos/platform)
                # These two values are generated here on a fresh Buildroot
                # target. Refuse aliases before any literal identity write.
                if [ ! -e "$classic_marker" ] && [ ! -L "$classic_marker" ]; then
                    (umask 077; set -C; : > "$classic_marker") || return 1
                fi
                ;;
        esac
        if [ ! -f "$classic_marker" ] || [ -L "$classic_marker" ] || [ "$(stat -c %h "$classic_marker")" != 1 ]; then
            echo "ERROR: missing or indirect Classic boot identity: $classic_relative" >&2
            return 1
        fi
        chmod 0644 "$classic_marker" || return 1
    done
    echo "am3-s19jpro-aml" > "${TARGET_DIR}/etc/dcentos/board_target" || return 1
    echo "am3-aml-s19jpro" > "${TARGET_DIR}/etc/dcentos/platform" || return 1
    classic_baseline="${TARGET_DIR}/etc/init.d/S37board_setup"
    if [ ! -f "$classic_baseline" ] || [ -L "$classic_baseline" ] || [ "$(stat -c %h "$classic_baseline")" != 1 ]; then
        echo "ERROR: missing or indirect Classic board startup owner" >&2
        return 1
    fi
    chmod 0755 "$classic_baseline" || return 1
    if [ ! -d "${TARGET_DIR}/tmp" ] || [ -L "${TARGET_DIR}/tmp" ]; then
        echo "ERROR: Classic temporary mountpoint must be a direct directory" >&2
        return 1
    fi
    chmod 1777 "${TARGET_DIR}/tmp" || return 1

    # The inherited image used this volatile alias. Remove only that alias;
    # leave its target and every existing key byte untouched. The Storage
    # owner requires a direct directory for its persistent-key bind mount.
    classic_ssh_directory="${TARGET_DIR}/etc/dropbear"
    if [ -L "$classic_ssh_directory" ]; then
        if [ "$(readlink "$classic_ssh_directory")" != /var/run/dropbear ]; then
            echo "ERROR: foreign Classic SSH-key directory alias" >&2
            return 1
        fi
        rm -f "$classic_ssh_directory" || return 1
    elif [ -e "$classic_ssh_directory" ] && [ ! -d "$classic_ssh_directory" ]; then
        echo "ERROR: Classic SSH-key mountpoint is not a directory" >&2
        return 1
    fi
    mkdir -p "$classic_ssh_directory" || return 1
    chmod 0755 "$classic_ssh_directory" || return 1
}
classic_boot_metadata
# END Classic protected boot metadata

# The AM3 revert helpers source lib/am3_geometry.sh beside /usr/sbin.
AM3_GEOMETRY_SRC="${BR2_EXTERNAL_DCENTOS_PATH}/../scripts/lib/am3_geometry.sh"
if [ -f "$AM3_GEOMETRY_SRC" ]; then
    mkdir -p "${TARGET_DIR}/usr/sbin/lib"
    cp "$AM3_GEOMETRY_SRC" "${TARGET_DIR}/usr/sbin/lib/am3_geometry.sh"
    chmod 644 "${TARGET_DIR}/usr/sbin/lib/am3_geometry.sh" 2>/dev/null || true
    echo "DCENTos post-build (am3-s19jpro-aml): installed am3_geometry.sh for revert helpers"
else
    echo "DCENTos post-build (am3-s19jpro-aml): WARNING: am3_geometry.sh not found at $AM3_GEOMETRY_SRC" >&2
fi

# The exact restore helper is a required image dependency.
REVERT_S19JPRO_SRC="${BR2_EXTERNAL_DCENTOS_PATH}/../scripts/revert_to_stock_am3_aml_s19jpro.sh"
if [ -f "$REVERT_S19JPRO_SRC" ]; then
    install -m0755 "$REVERT_S19JPRO_SRC" "${TARGET_DIR}/usr/sbin/revert_to_stock_am3_aml_s19jpro.sh"
    echo "DCENTos post-build (am3-s19jpro-aml): installed revert_to_stock_am3_aml_s19jpro.sh from scripts/"
else
    echo "DCENTos post-build (am3-s19jpro-aml): ERROR: required restore helper not found at $REVERT_S19JPRO_SRC" >&2
    exit 1 >&2
fi

# Stock-Bitmain manifest (parity with zynq board post-build). The daemon
# probes /etc/dcentos/ first.
MANIFEST_SRC="${BR2_EXTERNAL_DCENTOS_PATH}/../../../vendor-inputs/firmware-archive/stock-bitmain-manifest.json"
if [ -f "$MANIFEST_SRC" ]; then
    cp "$MANIFEST_SRC" "${TARGET_DIR}/etc/dcentos/stock-bitmain-manifest.json"
    chmod 644 "${TARGET_DIR}/etc/dcentos/stock-bitmain-manifest.json" 2>/dev/null || true
    echo "DCENTos post-build (am3-s19jpro-aml): installed stock-bitmain-manifest.json"
fi

if [ -n "${DCENT_RELEASE_PUBKEY_FILE:-}" ]; then
    if [ ! -f "${DCENT_RELEASE_PUBKEY_FILE}" ]; then
        echo "DCENTos post-build (am3-s19jpro-aml): ERROR: release public key not found at ${DCENT_RELEASE_PUBKEY_FILE}" >&2
        exit 1
    fi
    # A2 (round-5 v2 revision): the anchor prefers the registry-derived
# multi-block PEM (all listed keys, current first) when composed.
if [ -n "${DCENT_RELEASE_ANCHOR_FILE:-}" ] && [ -f "${DCENT_RELEASE_ANCHOR_FILE}" ]; then
    cp "${DCENT_RELEASE_ANCHOR_FILE}" "${TARGET_DIR}/etc/dcentos/release_ed25519.pub"
else
    cp "${DCENT_RELEASE_PUBKEY_FILE}" "${TARGET_DIR}/etc/dcentos/release_ed25519.pub"
fi
    chmod 644 "${TARGET_DIR}/etc/dcentos/release_ed25519.pub"
elif [ "${DCENT_REQUIRE_RELEASE_KEY:-0}" = "1" ]; then
    echo "DCENTos post-build (am3-s19jpro-aml): ERROR: DCENT_REQUIRE_RELEASE_KEY=1 but DCENT_RELEASE_PUBKEY_FILE is not set" >&2
    exit 1
else
    echo "DCENTos post-build (am3-s19jpro-aml): WARNING: no release public key embedded (lab-only image)"
fi

echo "DCENTos post-build (am3-s19jpro-aml): directories, permissions, and board identity set."

# Production-readiness matrix Â§7 #1 (public-image trust boundary): release-image
# marker + first-boot SSH posture on the RELEASE posture â€” the DEFAULT since
# WS-A4 (2026-09-01; canonical resolution scripts/lib/release_posture.sh).
# NO-OP on an explicit DEV/LAB opt-out (DCENT_DEV_IMAGE=1).
. "${BR2_EXTERNAL_DCENTOS_PATH}/../scripts/lib/release_image_provision.sh"
python3 "${BR2_EXTERNAL_DCENTOS_PATH}/../scripts/provision_runtime_policy.py" "$TARGET_DIR"
dcent_provision_release_image "$TARGET_DIR" "am3-s19jpro-aml"
