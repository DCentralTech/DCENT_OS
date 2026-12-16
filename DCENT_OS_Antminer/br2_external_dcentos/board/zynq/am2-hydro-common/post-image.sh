#!/bin/sh
#
# DCENTos post-image script — Zynq-7007S am2-hydro-common family
# D-Central Technologies
#
# Parameterized via BR2_ROOTFS_POST_SCRIPT_ARGS:
#   --board-target <am2-*-hydro*> [--chip <BM13xx>] [--voltage-mv <mv>] [--freq-mhz <mhz>]
#
# Outputs in $BINARIES_DIR:
#   - dcentos-sysupgrade-<board_target>.tar   (signed when DCENT_RELEASE_SIGNING_KEY is set)
#   - dcentos-sd-<board_target>.img           (when DCENT_NATIVE_SD_BOOT_INPUTS or DCENT_BUILD_SD_IMAGE=1)
#   - BUILD_INFO.txt
#
set -e

IMAGES_DIR="$1"
shift || true

BOARD_TARGET=""
CHIP_FAMILY=""
while [ $# -gt 0 ]; do
    case "$1" in
        --board-target)
            BOARD_TARGET="$2"
            shift 2
            ;;
        --chip)
            CHIP_FAMILY="$2"
            shift 2
            ;;
        --voltage-mv|--freq-mhz)
            shift 2
            ;;
        *)
            shift
            ;;
    esac
done

if [ -z "$BOARD_TARGET" ]; then
    echo "DCENTos post-image (am2-hydro-common): ERROR: --board-target is required" >&2
    exit 1
fi

case "$BOARD_TARGET" in
    am2-s19pro-hydro-120)
        echo "DCENTos post-image (am2-hydro-common): ERROR: BM1360 ($BOARD_TARGET) is honestly gated; refusing packaging" >&2
        exit 1
        ;;
    am2-s19-hydro|am2-t19-hydro|am2-s19pro-hydro|am2-s19pro-plus-hydro|\
    am2-s19xp-hydro|am2-s19exp-hydro|am2-t19pro-hydro|am2-s21-hydro|\
    am2-s21xp-hydro|am2-s21xp-hydro-hv|am2-s21plus-hydro|\
    am2-s21plus-hydro-hv|am2-s21e-hydro|am2-s21e-xp-hydro)
        ;;
    *)
        echo "DCENTos post-image (am2-hydro-common): ERROR: unsupported Zynq hydro target '$BOARD_TARGET'" >&2
        exit 1
        ;;
esac

BINARIES_DIR="${BINARIES_DIR:-${IMAGES_DIR:-${BASE_DIR}/images}}"
BOARD_NAME="$BOARD_TARGET"
BOARD_FAMILY="am2"
OUTPUT_TAR="${BINARIES_DIR}/dcentos-sysupgrade-${BOARD_NAME}.tar"

echo "=== DCENTos Post-Image Builder (${BOARD_NAME}, Zynq-7007S Hydro) ==="

ROOTFS="${BINARIES_DIR}/rootfs.squashfs"
if [ ! -f "$ROOTFS" ]; then
    echo "ERROR: rootfs.squashfs not found in ${BINARIES_DIR}" >&2
    exit 1
fi
ROOTFS_SIZE=$(stat -c%s "$ROOTFS")
ROOTFS_SHA256=$(sha256sum "$ROOTFS" | awk '{print $1}')

PROJECT_ROOT="$(cd "${BR2_EXTERNAL_DCENTOS_PATH}/.." && pwd)"
REPO_ROOT="$(cd "${PROJECT_ROOT}/../.." && pwd)"
. "${PROJECT_ROOT}/scripts/lib/sysupgrade_package_common.sh"
. "${PROJECT_ROOT}/scripts/lib/sysupgrade_archive_admission.sh"
ZYNQ_GEOMETRY_HELPER="${PROJECT_ROOT}/scripts/lib/sysupgrade_zynq_geometry.sh"
if [ -r "$ZYNQ_GEOMETRY_HELPER" ]; then
    # shellcheck source=/dev/null
    . "$ZYNQ_GEOMETRY_HELPER"
fi

# Verify payload fits standard AM2 Zynq-7007S UBI slot geometry:
#   kernel <= 23 LEBs (2,920,448 B), rootfs <= 179 LEBs (22,728,704 B), LEB = 126,976 B.
AM2_KERNEL_MAX_BYTES=$((23 * 126976))
AM2_ROOTFS_MAX_BYTES=$((179 * 126976))

check_hydro_payload_fit() {
    _kind="$1"
    _size="$2"
    if command -v dcent_zynq_geometry_require_payload_fit >/dev/null 2>&1 \
        && dcent_zynq_geometry_select "$BOARD_NAME" >/dev/null 2>&1; then
        dcent_zynq_geometry_require_payload_fit "$BOARD_NAME" "$_kind" "$_size"
        return $?
    fi
    case "$_kind" in
        kernel) _limit="$AM2_KERNEL_MAX_BYTES" ;;
        rootfs) _limit="$AM2_ROOTFS_MAX_BYTES" ;;
        *) return 1 ;;
    esac
    if [ "$_size" -gt "$_limit" ]; then
        echo "ERROR: ${BOARD_NAME} ${_kind} (${_size} B) exceeds AM2 Zynq limit (${_limit} B)" >&2
        return 1
    fi
    return 0
}

check_hydro_payload_fit rootfs "$ROOTFS_SIZE" || exit 1

read_first_nonempty_line() {
    sed -n 's/^[[:space:]]*//;s/[[:space:]]*$//;/^$/!{p;q;}' "$1"
}

infer_package_version() {
    if [ -n "${DCENT_PACKAGE_VERSION:-}" ]; then
        printf '%s\n' "${DCENT_PACKAGE_VERSION}"
        return 0
    fi
    for candidate in \
        "${TARGET_DIR:-}/etc/dcentos-version" \
        "${PROJECT_ROOT}/br2_external_dcentos/board/zynq/rootfs-overlay/etc/dcentos-version"
    do
        if [ -n "$candidate" ] && [ -f "$candidate" ]; then
            val=$(read_first_nonempty_line "$candidate")
            if [ -n "$val" ]; then
                printf '%s\n' "$val"
                return 0
            fi
        fi
    done
    return 1
}

PACKAGE_VERSION=$(infer_package_version || true)
if [ -z "$PACKAGE_VERSION" ]; then
    echo "ERROR: unable to infer package version; set DCENT_PACKAGE_VERSION or ship /etc/dcentos-version" >&2
    exit 1
fi

# Locate verified Zynq-7007S kernel (never fall back to S9 kernel).
KERNEL=""
KERNEL_SRC=""
VENDOR_BOOT="${DCENT_VENDOR_SOC_BOOT:-${PROJECT_ROOT}/vendor/soc-boot}/zynq-hydro"
VENDOR_S19J="${DCENT_VENDOR_SOC_BOOT:-${PROJECT_ROOT}/vendor/soc-boot}/s19j"
if [ -n "${DCENT_AM2_HYDRO_KERNEL:-}" ] && [ -f "${DCENT_AM2_HYDRO_KERNEL}" ]; then
    KERNEL="${DCENT_AM2_HYDRO_KERNEL}"
    KERNEL_SRC="env override (DCENT_AM2_HYDRO_KERNEL)"
elif [ -f "${VENDOR_BOOT}/kernel.bin" ]; then
    KERNEL="${VENDOR_BOOT}/kernel.bin"
    KERNEL_SRC="vendor/soc-boot/zynq-hydro"
elif [ -f "${VENDOR_S19J}/kernel.bin" ]; then
    KERNEL="${VENDOR_S19J}/kernel.bin"
    KERNEL_SRC="vendor/soc-boot/s19j"
elif [ -f "${REPO_ROOT}/vendor-inputs/extractions/s19j/kernel.bin" ]; then
    KERNEL="${REPO_ROOT}/vendor-inputs/extractions/s19j/kernel.bin"
    KERNEL_SRC="private-lab:s19j"
fi

if [ -z "$KERNEL" ]; then
    echo "ERROR: no Zynq-7007S kernel.bin found for ${BOARD_NAME} sysupgrade packaging." >&2
    echo "  Set DCENT_AM2_HYDRO_KERNEL or stage vendor/soc-boot/zynq-hydro/kernel.bin." >&2
    exit 1
fi

cp "$KERNEL" "${BINARIES_DIR}/kernel"
KERNEL_SIZE=$(stat -c%s "${BINARIES_DIR}/kernel")
KERNEL_SHA256=$(sha256sum "${BINARIES_DIR}/kernel" | awk '{print $1}')
check_hydro_payload_fit kernel "$KERNEL_SIZE" || exit 1

BITSTREAM=""
if [ -n "${DCENT_AM2_HYDRO_BITSTREAM:-}" ] && [ -f "${DCENT_AM2_HYDRO_BITSTREAM}" ]; then
    BITSTREAM="${DCENT_AM2_HYDRO_BITSTREAM}"
elif [ -f "${VENDOR_BOOT}/fpga_bitstream.bit" ]; then
    BITSTREAM="${VENDOR_BOOT}/fpga_bitstream.bit"
elif [ -f "${VENDOR_S19J}/fpga_bitstream.bit" ]; then
    BITSTREAM="${VENDOR_S19J}/fpga_bitstream.bit"
elif [ -f "${REPO_ROOT}/vendor-inputs/extractions/s19j/fpga_bitstream.bit" ]; then
    BITSTREAM="${REPO_ROOT}/vendor-inputs/extractions/s19j/fpga_bitstream.bit"
fi

STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT
SUP_DIR="${STAGING}/sysupgrade-${BOARD_NAME}"
mkdir -p "$SUP_DIR"

cp "${BINARIES_DIR}/kernel" "$SUP_DIR/kernel"
cp "$ROOTFS" "$SUP_DIR/root"

BITSTREAM_SIZE=0
BITSTREAM_SHA256=""
DCENT_EXTRA_PAYLOAD_BLOCK=""
if [ -n "$BITSTREAM" ]; then
    cp "$BITSTREAM" "$SUP_DIR/fpga_bitstream.bit"
    BITSTREAM_SIZE=$(stat -c%s "$SUP_DIR/fpga_bitstream.bit")
    BITSTREAM_SHA256=$(sha256sum "$SUP_DIR/fpga_bitstream.bit" | awk '{print $1}')
    DCENT_EXTRA_PAYLOAD_BLOCK=",
    \"bitstream\": {
      \"path\": \"sysupgrade-${BOARD_NAME}/fpga_bitstream.bit\",
      \"size\": ${BITSTREAM_SIZE},
      \"sha256\": \"${BITSTREAM_SHA256}\"
    }"
fi

cat > "$SUP_DIR/METADATA" << EOF
DCENT_OS
D-Central Technologies
Build: $(date -u +"%Y-%m-%d %H:%M:%S UTC")
Board: ${BOARD_NAME}
Family: ${BOARD_FAMILY}
Cooling: hydro
ASIC: ${CHIP_FAMILY:-unknown}
Rootfs: DCENTos (Buildroot)
EOF
METADATA_SHA256=$(sha256sum "$SUP_DIR/METADATA" | awk '{print $1}')
METADATA_SIZE=$(stat -c%s "$SUP_DIR/METADATA")

{
    echo "${KERNEL_SHA256}  kernel"
    echo "${ROOTFS_SHA256}  root"
    echo "${METADATA_SHA256}  METADATA"
    [ -n "$BITSTREAM" ] && echo "${BITSTREAM_SHA256}  fpga_bitstream.bit"
} > "$SUP_DIR/SHA256SUMS"

DCENT_TOOLBOX_INSTALL_COMMAND="dcent install <ip> -f dcentos-sysupgrade-${BOARD_NAME}.tar --artifact-dir <restore_verified_dir> --accept-am2-persistent-lab --i-have-recovery"
DCENT_TOOLBOX_UPDATE_COMMAND="$DCENT_TOOLBOX_INSTALL_COMMAND"
DCENT_TOOLBOX_REQUIRES_INACTIVE_SLOT=true
DCENT_TOOLBOX_INSTALL_MODE=target_sysupgrade
DCENT_TARGET_SIDE_SYSUPGRADE=true
DCENT_PACKAGE_STATUS="${DCENT_PACKAGE_STATUS:-unvalidated_target_sysupgrade}"

dcent_stage_release_key
dcent_write_sysupgrade_manifest
dcent_sign_sysupgrade_manifest

(cd "$STAGING" && tar cf "$OUTPUT_TAR" "sysupgrade-${BOARD_NAME}/")
dcent_sysupgrade_archive_admit "$OUTPUT_TAR" "$BOARD_NAME" "$STAGING" || {
    echo "ERROR: generated sysupgrade archive failed canonical admission" >&2
    exit 1
}
OUTPUT_SIZE=$(stat -c%s "$OUTPUT_TAR")
OUTPUT_SHA256=$(sha256sum "$OUTPUT_TAR" | awk '{print $1}')

# Optional SD recovery/trial artifact assembly (when native SD inputs are supplied)
SD_IMAGE_PATH=""
if [ -n "${DCENT_NATIVE_SD_BOOT_INPUTS:-}" ] || [ "${DCENT_BUILD_SD_IMAGE:-0}" = "1" ]; then
    SD_SCRIPT="${PROJECT_ROOT}/scripts/release_native_sd.py"
    if [ -f "$SD_SCRIPT" ] && [ -n "${DCENT_NATIVE_SD_BOOT_INPUTS:-}" ]; then
        if [ -z "${TARGET_DIR:-}" ] || [ ! -d "$TARGET_DIR" ]; then
            echo "ERROR: release_native_sd.py assemble requires TARGET_DIR rootfs directory" >&2
            exit 1
        fi
        /usr/bin/python3 "$SD_SCRIPT" assemble \
            --rootfs "$TARGET_DIR" \
            --images "$BINARIES_DIR" \
            --board-target "$BOARD_NAME" \
            --boot-inputs "$DCENT_NATIVE_SD_BOOT_INPUTS"
        SD_IMAGE_PATH="${BINARIES_DIR} (assembled via release_native_sd.py)"
    elif [ -f "${BINARIES_DIR}/rootfs.ext4" ] && command -v dd >/dev/null 2>&1; then
        # Stage reproducible ext4 rootfs copy alongside kernel for SD assembly
        cp "${BINARIES_DIR}/rootfs.ext4" "${BINARIES_DIR}/dcentos-sd-${BOARD_NAME}.rootfs.ext4"
        SD_IMAGE_PATH="${BINARIES_DIR}/dcentos-sd-${BOARD_NAME}.rootfs.ext4"
    fi
fi

cat > "${BINARIES_DIR}/BUILD_INFO.txt" << EOF
=== DCENTos ${BOARD_NAME} (Zynq-7007S Hydro) Build Info ===
Build date:   $(date -u +"%Y-%m-%d %H:%M:%S UTC")
Board:        ${BOARD_NAME}
Board family: ${BOARD_FAMILY}
Cooling:      hydro
ASIC:         ${CHIP_FAMILY:-unknown}
Version:      ${PACKAGE_VERSION}

Sysupgrade tarball:
  File:   $(basename "${OUTPUT_TAR}")
  Size:   ${OUTPUT_SIZE} bytes
  SHA256: ${OUTPUT_SHA256}

Kernel: ${KERNEL_SRC}
  Size:   ${KERNEL_SIZE} bytes
  SHA256: ${KERNEL_SHA256}

Rootfs: rootfs.squashfs
  Size:   ${ROOTFS_SIZE} bytes
  SHA256: ${ROOTFS_SHA256}

SD Artifact: ${SD_IMAGE_PATH:-not-requested (set DCENT_NATIVE_SD_BOOT_INPUTS or DCENT_BUILD_SD_IMAGE=1)}
EOF

echo "=== Build Complete (${BOARD_NAME}) ==="
