#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# DCENT_OS Buildroot post-image script for Sophgo CV1835 targets.
#
# Emits BOTH brick-proof packaging layers without ever touching fip.bin,
# gpt.img, ramboot.itb, or RSA-locked /dev/mmcblk0p1 (boot.emmc FIT):
#   Layer A: Universal /nvdata userspace service bundle manifest (and signed
#            dcentos-<product>-cv-service.tar when DCENT_CV_SERVICE_SIG is set)
#            via scripts/cv1835_release/produce.py (dcentos-cv-service/v1).
#   Layer B: Reversible backup-first /dev/mmcblk0p3 (minerfs, 32 MiB @ LBA 43008)
#            overlay archive + manifest compatible with
#            cv1835_emmc_install_transaction.py.

set -eu

BINARIES_DIR="${BINARIES_DIR:-${1:?BINARIES_DIR required}}"
BOARD_TARGET="${2:-}"
if [ -z "$BOARD_TARGET" ] && [ -r "${TARGET_DIR:-}/etc/dcentos/board_target" ]; then
    BOARD_TARGET=$(sed -n 's/^[[:space:]]*//;s/[[:space:]]*$//;/^$/!{p;q;}' \
        "${TARGET_DIR}/etc/dcentos/board_target" 2>/dev/null || true)
fi

case "$BOARD_TARGET" in
    cv1835-s19jpro)
        DEFAULT_M1_PRODUCT="cv1835-s19jpro-bhb42601"
        DEFAULT_ORIGIN="vnish-anthillos-1.2.6"
        SUBTYPE="CVCtrl_BHB42XXX"
        ;;
    cv1835-s19kpro)
        DEFAULT_M1_PRODUCT="cv1835-s19kpro-nopic-bhb56902"
        DEFAULT_ORIGIN="awesome-1.2.6"
        SUBTYPE="CVCtrl_BHB56XXX"
        ;;
    cv1835-s19xp)
        DEFAULT_M1_PRODUCT="cv1835-s19xp-bhb56801"
        DEFAULT_ORIGIN="awesome-1.2.6"
        SUBTYPE="CVCtrl_BHB56XXX"
        ;;
    cv1835-s19jxp)
        DEFAULT_M1_PRODUCT="cv1835-s19jxp-bhb56804"
        DEFAULT_ORIGIN="awesome-1.2.6"
        SUBTYPE="CVCtrl_BHB56XXX"
        ;;
    cv1835-t21)
        DEFAULT_M1_PRODUCT=""
        DEFAULT_ORIGIN=""
        SUBTYPE="CVCtrl_BHB6870X"
        ;;
    cv1835-s21plus-hydro)
        DEFAULT_M1_PRODUCT=""
        DEFAULT_ORIGIN=""
        SUBTYPE="CVCtrl_H6HB70701"
        ;;
    *)
        echo "ERROR: unsupported CV1835 post-image board_target '${BOARD_TARGET}'" >&2
        exit 1
        ;;
esac

# Held p3 (minerfs) GPT partition geometry: LBA 43008, 65536 sectors = 33554432 B.
P3_START_LBA=43008
P3_SIZE_LBAS=65536
P3_MAX_BYTES=33554432

SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
PROJECT_ROOT=$(CDPATH= cd "${SCRIPT_DIR}/../../.." && pwd)
PRODUCE_PY="${PROJECT_ROOT}/scripts/cv1835_release/produce.py"
VALIDATE_PY="${PROJECT_ROOT}/scripts/cv1835_release/validate_overlay.py"

ROOTFS_CPIO="${BINARIES_DIR}/rootfs.cpio.gz"
if [ ! -f "$ROOTFS_CPIO" ]; then
    echo "ERROR: rootfs.cpio.gz not found in ${BINARIES_DIR}" >&2
    exit 1
fi

CPIO_SIZE=$(stat -c%s "$ROOTFS_CPIO")
if [ "$CPIO_SIZE" -le 0 ] || [ "$CPIO_SIZE" -gt "$P3_MAX_BYTES" ]; then
    echo "ERROR: rootfs.cpio.gz (${CPIO_SIZE} bytes) exceeds CV1835 p3 minerfs window (${P3_MAX_BYTES} bytes)" >&2
    exit 1
fi

# Audit rootfs service surface before emitting Layer A or Layer B outputs.
ROOTFS_LIST="${BINARIES_DIR}/ROOTFS_FILELIST.txt"
gzip -dc "$ROOTFS_CPIO" | cpio -it --quiet | sed 's#^\./##' | sort -u > "$ROOTFS_LIST"

for req in \
    etc/dcentrald.toml \
    etc/dcentos-platform \
    etc/dcentos/board_target \
    etc/init.d/S82dcentrald; do
    if ! grep -qx "$req" "$ROOTFS_LIST"; then
        echo "ERROR: CV1835 rootfs audit missing required path: ${req}" >&2
        exit 1
    fi
done

if grep -Eiq '(^|/)(S50telnet|in\.telnetd|telnetd|telnet)$|etc/fw_env\.config|fip\.bin|gpt\.img|boot\.emmc' "$ROOTFS_LIST"; then
    echo "ERROR: CV1835 rootfs audit found forbidden artifact (telnet, fw_env.config, or boot-chain payload)" >&2
    exit 1
fi

# Layer B: reversible backup-first p3 (minerfs) overlay staging archive + manifest.
P3_OVERLAY="${BINARIES_DIR}/dcentos-${BOARD_TARGET}-p3-overlay.cpio.gz"
P3_MANIFEST="${BINARIES_DIR}/dcentos-${BOARD_TARGET}-p3-overlay-manifest.json"
cp -f "$ROOTFS_CPIO" "$P3_OVERLAY"
P3_SHA256=$(sha256sum "$P3_OVERLAY" | awk '{print $1}')

cat > "$P3_MANIFEST" <<EOF
{
  "schema": "dcentos.cv1835-p3-reversible-overlay/v1",
  "board_target": "${BOARD_TARGET}",
  "subtype": "${SUBTYPE}",
  "version": "0.11.0",
  "target_partition": "p3",
  "target_window": "minerfs",
  "start_lba": ${P3_START_LBA},
  "size_lbas": ${P3_SIZE_LBAS},
  "capacity_bytes": ${P3_MAX_BYTES},
  "overlay_filename": "dcentos-${BOARD_TARGET}-p3-overlay.cpio.gz",
  "overlay_bytes": ${CPIO_SIZE},
  "overlay_sha256": "${P3_SHA256}",
  "reversible_backup_required": true,
  "fip_untouched": true,
  "gpt_untouched": true,
  "p1_kernel_fit_untouched": true,
  "forbidden_targets": ["fip.bin", "gpt.img", "boot.emmc", "ramboot.itb", "mmcblk0boot0", "mmcblk0boot1", "mmcblk0p1"]
}
EOF

if [ -x "$VALIDATE_PY" ] && command -v python3 >/dev/null 2>&1; then
    python3 "$VALIDATE_PY" check-p3-overlay "$P3_MANIFEST" >/dev/null
fi

# Layer A: emit dcentos-cv-service/v1 manifest (and signed cv-service-tar when
# an external detached Ed25519 signature is provided via DCENT_CV_SERVICE_SIG).
CV_PRODUCT="${DCENT_CV_SERVICE_PRODUCT:-$DEFAULT_M1_PRODUCT}"
CV_ORIGIN="${DCENT_CV_SERVICE_ORIGIN:-$DEFAULT_ORIGIN}"
CV_CHANNEL="${DCENT_CV_SERVICE_CHANNEL:-lab-preview}"
DAEMON_BIN="${TARGET_DIR:-}/usr/sbin/dcentrald"
[ -f "$DAEMON_BIN" ] || DAEMON_BIN="${TARGET_DIR:-}/usr/local/bin/dcentrald"

if [ -n "$CV_PRODUCT" ] && [ -n "$CV_ORIGIN" ] && [ -f "$DAEMON_BIN" ] && [ -f "$PRODUCE_PY" ]; then
    SERVICE_MANIFEST="${BINARIES_DIR}/dcentos-${CV_PRODUCT}-cv-service-manifest.json"
    rm -f "$SERVICE_MANIFEST"
    python3 "$PRODUCE_PY" \
        --product "$CV_PRODUCT" \
        --starting-firmware "$CV_ORIGIN" \
        --channel "$CV_CHANNEL" \
        --daemon "$DAEMON_BIN" \
        --output "$SERVICE_MANIFEST"
    if [ -n "${DCENT_CV_SERVICE_SIG:-}" ] && [ -f "${DCENT_CV_SERVICE_SIG}" ]; then
        SERVICE_TAR="${BINARIES_DIR}/dcentos-${CV_PRODUCT}-cv-service.tar"
        rm -f "$SERVICE_TAR"
        python3 "$PRODUCE_PY" \
            --product "$CV_PRODUCT" \
            --starting-firmware "$CV_ORIGIN" \
            --channel "$CV_CHANNEL" \
            --daemon "$DAEMON_BIN" \
            --signature "${DCENT_CV_SERVICE_SIG}" \
            --output "$SERVICE_TAR"
    fi
fi

echo "CV1835 post-image complete: board_target=${BOARD_TARGET} p3_overlay=${P3_OVERLAY} (${CPIO_SIZE} B)"
