#!/bin/sh
#
# DCENTos post-image script — am2-s19j-classic (Antminer S19j Classic (BHB42701, Zynq am2, BM1362 3x108 retail APW12))
# D-Central Technologies, 2026.
#
# Emits a signed target_sysupgrade tarball (`dcentos-sysupgrade-am2-s19j-classic.tar`,
# prefix `sysupgrade-am2-s19j-classic/`) with AM2 lab-gate metadata and supports native
# SD assembly when `DCENT_NATIVE_SD_BOOT_INPUTS` is supplied.
#
set -e

BOARD_DIR="$(dirname "$0")"
BINARIES_DIR="${BINARIES_DIR:-${BASE_DIR}/images}"

BOARD_NAME="am2-s19j-classic"
BOARD_FAMILY="am2"
GEOMETRY_BOARD="am2-s19j"
OUTPUT_BASENAME="dcentos-sysupgrade-am2-s19j-classic.tar"
OUTPUT_TAR="${BINARIES_DIR}/${OUTPUT_BASENAME}"

# Strict target pin: refuse cross-target or cross-carrier packaging.
if [ -n "${DCENT_BOARD_TARGET:-}" ] && [ "${DCENT_BOARD_TARGET}" != "${BOARD_NAME}" ]; then
    echo "ERROR: DCENT_BOARD_TARGET='${DCENT_BOARD_TARGET}' does not match strict target '${BOARD_NAME}'" >&2
    exit 1
fi

PROJECT_ROOT="$(cd "${BR2_EXTERNAL_DCENTOS_PATH}/.." && pwd)"
REPO_ROOT="$(cd "${PROJECT_ROOT}/../.." && pwd)"

# Native SD boot-media rail when boot inputs are explicitly supplied.
if [ -n "${DCENT_NATIVE_SD_BOOT_INPUTS:-}" ]; then
    exec /usr/bin/python3 "$PROJECT_ROOT/scripts/release_native_sd.py" assemble \
        --rootfs "$TARGET_DIR" --images "$BINARIES_DIR" \
        --board-target "$BOARD_NAME" --boot-inputs "$DCENT_NATIVE_SD_BOOT_INPUTS"
fi

echo "=== DCENTos Post-Image Builder (am2-s19j-classic) ==="
echo "    Antminer S19j Classic (BHB42701, Zynq am2, BM1362 3x108 retail APW12); target_sysupgrade (AM2 lab-gated)."
echo ""

ROOTFS="${BINARIES_DIR}/rootfs.squashfs"
if [ ! -f "$ROOTFS" ]; then
    echo "ERROR: rootfs.squashfs not found in ${BINARIES_DIR}" >&2
    echo "  Enable BR2_TARGET_ROOTFS_SQUASHFS=y in the am2-s19j-classic defconfig." >&2
    exit 1
fi

ROOTFS_SIZE=$(stat -c%s "$ROOTFS")
ROOTFS_SHA256=$(sha256sum "$ROOTFS" | awk '{print $1}')
echo "Rootfs:  $(basename "$ROOTFS") ($((ROOTFS_SIZE / 1024)) KB)"
echo "  SHA256: ${ROOTFS_SHA256}"

. "${PROJECT_ROOT}/scripts/lib/sysupgrade_package_common.sh"
. "${PROJECT_ROOT}/scripts/lib/sysupgrade_archive_admission.sh"
ZYNQ_GEOMETRY_HELPER="${PROJECT_ROOT}/scripts/lib/sysupgrade_zynq_geometry.sh"
[ -r "$ZYNQ_GEOMETRY_HELPER" ] || {
    echo "ERROR: canonical Zynq geometry helper is missing: $ZYNQ_GEOMETRY_HELPER" >&2
    exit 1
}
# shellcheck source=/dev/null
. "$ZYNQ_GEOMETRY_HELPER"
dcent_zynq_geometry_require_payload_fit "$GEOMETRY_BOARD" rootfs "$ROOTFS_SIZE" || exit 1
echo "Geometry: $(dcent_zynq_geometry_receipt "$GEOMETRY_BOARD")"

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
        "${PROJECT_ROOT}/br2_external_dcentos/board/zynq/am2-s19j-classic/rootfs-overlay/etc/dcentos-version" \
        "${PROJECT_ROOT}/br2_external_dcentos/board/zynq/rootfs-overlay/etc/dcentos-version"
    do
        if [ -n "$candidate" ] && [ -f "$candidate" ]; then
            value=$(read_first_nonempty_line "$candidate")
            if [ -n "$value" ]; then
                printf '%s\n' "$value"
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
case "$PACKAGE_VERSION" in
    *[!A-Za-z0-9._+:-]*)
        echo "ERROR: package version contains unsupported characters: $PACKAGE_VERSION" >&2
        exit 1
        ;;
esac
echo "Version: ${PACKAGE_VERSION}"

KERNEL=""
VENDOR_BOOT="${DCENT_VENDOR_SOC_BOOT:-${PROJECT_ROOT}/vendor/soc-boot}/s19j"
VENDOR_S19J="${DCENT_VENDOR_SOC_BOOT:-${PROJECT_ROOT}/vendor/soc-boot}/s19j"
if [ -n "${DCENT_AM2_S19J_CLASSIC_KERNEL:-}" ] && [ -f "${DCENT_AM2_S19J_CLASSIC_KERNEL}" ]; then
    KERNEL="${DCENT_AM2_S19J_CLASSIC_KERNEL}"
    KERNEL_SRC="env override (DCENT_AM2_S19J_CLASSIC_KERNEL)"
elif [ -f "${VENDOR_BOOT}/kernel.bin" ]; then
    KERNEL="${VENDOR_BOOT}/kernel.bin"
    KERNEL_SRC="vendor/soc-boot/s19j"
elif [ -f "${VENDOR_S19J}/kernel.bin" ]; then
    KERNEL="${VENDOR_S19J}/kernel.bin"
    KERNEL_SRC="vendor/soc-boot/s19j"
elif [ -f "${REPO_ROOT}/vendor-inputs/extractions/s19j/kernel.bin" ]; then
    echo "WARN: using private lab vendor-inputs/extractions/s19j/kernel.bin (not a public build input)." >&2
    KERNEL="${REPO_ROOT}/vendor-inputs/extractions/s19j/kernel.bin"
    KERNEL_SRC="private-lab:s19j"
elif [ -f "${REPO_ROOT}/vendor-inputs/extractions/s19j/kernel.bin" ]; then
    echo "WARN: using private lab vendor-inputs/extractions/s19j/kernel.bin (not a public build input)." >&2
    KERNEL="${REPO_ROOT}/vendor-inputs/extractions/s19j/kernel.bin"
    KERNEL_SRC="private-lab:s19j"
fi

if [ -z "$KERNEL" ]; then
    echo "ERROR: no AM2 kernel.bin found for am2-s19j-classic sysupgrade packaging." >&2
    echo "  Set \$DCENT_AM2_S19J_CLASSIC_KERNEL or populate ${VENDOR_BOOT}/kernel.bin." >&2
    echo "  Refusing to package am2-s19j-classic with an S9 kernel placeholder." >&2
    exit 1
fi

cp "$KERNEL" "${BINARIES_DIR}/kernel"
KERNEL_SIZE=$(stat -c%s "${BINARIES_DIR}/kernel")
KERNEL_SHA256=$(sha256sum "${BINARIES_DIR}/kernel" | awk '{print $1}')
dcent_zynq_geometry_require_payload_fit "$GEOMETRY_BOARD" kernel "$KERNEL_SIZE" || exit 1
echo "Kernel:  kernel ($((KERNEL_SIZE / 1024)) KB) from ${KERNEL_SRC}"
echo "  SHA256: ${KERNEL_SHA256}"

BITSTREAM=""
if [ -n "${DCENT_AM2_NATIVE_BITSTREAM:-}" ] && [ -f "${DCENT_AM2_NATIVE_BITSTREAM}" ]; then
    BITSTREAM="${DCENT_AM2_NATIVE_BITSTREAM}"
elif [ -n "${DCENT_AM2_S19J_CLASSIC_BITSTREAM:-}" ] && [ -f "${DCENT_AM2_S19J_CLASSIC_BITSTREAM}" ]; then
    BITSTREAM="${DCENT_AM2_S19J_CLASSIC_BITSTREAM}"
elif [ -f "${VENDOR_BOOT}/fpga_bitstream.bit" ]; then
    BITSTREAM="${VENDOR_BOOT}/fpga_bitstream.bit"
elif [ -f "${VENDOR_S19J}/fpga_bitstream.bit" ]; then
    BITSTREAM="${VENDOR_S19J}/fpga_bitstream.bit"
elif [ -f "${REPO_ROOT}/vendor-inputs/extractions/s19j/fpga_bitstream.bit" ]; then
    echo "WARN: using private lab vendor-inputs/extractions/s19j/fpga_bitstream.bit (not a public build input)." >&2
    BITSTREAM="${REPO_ROOT}/vendor-inputs/extractions/s19j/fpga_bitstream.bit"
elif [ -f "${REPO_ROOT}/vendor-inputs/extractions/s19j/fpga_bitstream.bit" ]; then
    echo "WARN: using private lab vendor-inputs/extractions/s19j/fpga_bitstream.bit (not a public build input)." >&2
    BITSTREAM="${REPO_ROOT}/vendor-inputs/extractions/s19j/fpga_bitstream.bit"
fi

STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT
SUP_DIR="$STAGING/sysupgrade-${BOARD_NAME}"
mkdir -p "$SUP_DIR"

cp "${BINARIES_DIR}/kernel" "$SUP_DIR/kernel"
cp "$ROOTFS"                "$SUP_DIR/root"

DCENT_EXTRA_PAYLOAD_BLOCK=""
BITSTREAM_BLOCK=""
if [ -n "$BITSTREAM" ]; then
    if [ -f "$PROJECT_ROOT/scripts/lib/am2_ota_boot.py" ]; then
        python3 "$PROJECT_ROOT/scripts/lib/am2_ota_boot.py" verify-payload "$BITSTREAM" || exit 1
    fi
    cp "$BITSTREAM" "$SUP_DIR/fpga_bitstream.bit"
    BITSTREAM_SIZE=$(stat -c%s "$SUP_DIR/fpga_bitstream.bit")
    BITSTREAM_SHA256=$(sha256sum "$SUP_DIR/fpga_bitstream.bit" | awk '{print $1}')
    echo "Bitstream: fpga_bitstream.bit ($((BITSTREAM_SIZE / 1024)) KB)"
    echo "  SHA256:  ${BITSTREAM_SHA256}"
    BITSTREAM_BLOCK=",
    \"bitstream\": {
      \"path\": \"sysupgrade-${BOARD_NAME}/fpga_bitstream.bit\",
      \"size\": ${BITSTREAM_SIZE},
      \"sha256\": \"${BITSTREAM_SHA256}\"
    }"
    DCENT_EXTRA_PAYLOAD_BLOCK="$BITSTREAM_BLOCK"
fi

cat > "$SUP_DIR/METADATA" << EOF
DCENT_OS
D-Central Technologies
Build: $(date -u +"%Y-%m-%d %H:%M:%S UTC")
Board: ${BOARD_NAME}
Kernel: AM2 Zynq (Antminer S19j Classic (BHB42701, Zynq am2, BM1362 3x108 retail APW12), BM1362)
Rootfs: DCENTos (Buildroot)
EOF
METADATA_SIZE=$(stat -c%s "$SUP_DIR/METADATA")
METADATA_SHA256=$(sha256sum "$SUP_DIR/METADATA" | awk '{print $1}')

{
    echo "${KERNEL_SHA256}  kernel"
    echo "${ROOTFS_SHA256}  root"
    echo "${METADATA_SHA256}  METADATA"
    [ -n "$BITSTREAM" ] && echo "${BITSTREAM_SHA256}  fpga_bitstream.bit"
} > "$SUP_DIR/SHA256SUMS"

cat > "$SUP_DIR/MANIFEST.json" << EOF
{
  "schema": 1,
  "product": "DCENT_OS",
  "family": "antminer",
  "package_type": "sysupgrade",
  "board_family": "${BOARD_FAMILY}",
  "board": "${BOARD_NAME}",
  "board_target": "${BOARD_NAME}",
  "version": "${PACKAGE_VERSION}",
  "created_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "payloads": {
    "kernel": {
      "path": "sysupgrade-${BOARD_NAME}/kernel",
      "size": ${KERNEL_SIZE},
      "sha256": "${KERNEL_SHA256}"
    },
    "rootfs": {
      "path": "sysupgrade-${BOARD_NAME}/root",
      "size": ${ROOTFS_SIZE},
      "sha256": "${ROOTFS_SHA256}"
    },
    "metadata": {
      "path": "sysupgrade-${BOARD_NAME}/METADATA",
      "size": ${METADATA_SIZE},
      "sha256": "${METADATA_SHA256}"
    }${BITSTREAM_BLOCK}
  },
  "toolbox": {
    "install_command": "dcent install <ip> -f ${OUTPUT_BASENAME} --artifact-dir <restore_verified_dir> --accept-am2-persistent-lab --i-have-recovery",
    "update_command": "dcent install <ip> -f ${OUTPUT_BASENAME} --artifact-dir <restore_verified_dir> --accept-am2-persistent-lab --i-have-recovery",
    "upload_endpoint": null,
    "board_target_header": null,
    "requires_inactive_slot": true
  }
}
EOF

DCENT_TOOLBOX_INSTALL_COMMAND="dcent install <ip> -f ${OUTPUT_BASENAME} --artifact-dir <restore_verified_dir> --accept-am2-persistent-lab --i-have-recovery"
DCENT_TOOLBOX_UPDATE_COMMAND="$DCENT_TOOLBOX_INSTALL_COMMAND"
DCENT_TOOLBOX_REQUIRES_INACTIVE_SLOT=true
DCENT_TOOLBOX_INSTALL_MODE=target_sysupgrade
DCENT_TARGET_SIDE_SYSUPGRADE=true
DCENT_PACKAGE_INSTALLABLE=true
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

echo ""
echo "Sysupgrade tarball:"
echo "  Path:   ${OUTPUT_TAR}"
echo "  Size:   $((OUTPUT_SIZE / 1024)) KB"
echo "  SHA256: ${OUTPUT_SHA256}"
echo ""
tar tf "$OUTPUT_TAR" | sed 's/^/  /'

cat > "${BINARIES_DIR}/BUILD_INFO.txt" << EOF
=== DCENTos am2-s19j-classic Build Info ===
Build date: $(date -u +"%Y-%m-%d %H:%M:%S UTC")
Board:      ${BOARD_NAME} (Antminer S19j Classic (BHB42701, Zynq am2, BM1362 3x108 retail APW12))
Board family: ${BOARD_FAMILY}
Version:    ${PACKAGE_VERSION}

Sysupgrade tarball:
  File:   ${OUTPUT_BASENAME}
  Size:   ${OUTPUT_SIZE} bytes
  SHA256: ${OUTPUT_SHA256}
EOF

echo ""
echo "=== Build Complete (am2-s19j-classic — AM2 target_sysupgrade) ==="
