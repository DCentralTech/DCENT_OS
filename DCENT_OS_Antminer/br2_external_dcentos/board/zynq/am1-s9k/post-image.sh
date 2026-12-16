#!/bin/sh
#
# DCENTos post-image script — am1-s9k (Antminer S9k, Zynq am1 family)
# D-Central Technologies, 2026.
#
# 2026-08-29 S9k/S9 SE packaging-lane wave — the 2026-08-28 full-line
# campaign's missing S9k install artifact body. The held S9k binaries
# (cgminer + bitmain_axi.ko + poweroff_hashboard) are the am1 Zynq FPGA
# stack — the am1-s9 board family — so this lane reuses the proven am1-s9
# SoC boot inputs (vendor/soc-boot/s9) and the shared Zynq packaging
# helpers. S9k stays a DISTINCT 3x60 interval-4 identity (not S9 SE).
#
# ## C43 ZYNQ TARGET_SYSUPGRADE + NATIVE SD PACKAGING ########################
# Unlocks `target_sysupgrade` and native SD install (`DCENT_NATIVE_SD_BOOT_INPUTS`)
# for C43 Zynq ARMv7 `am1-s9k` (BM1393 3x60, interval 4, native runtime in
# `c43_bm1393_mining.rs`).
#
# HARD CROSS-CARRIER INVARIANT: `bitmain-bm1880-s9k` is a RISC-V (`rv64`)
# carrier. Strict `DCENT_BOARD_TARGET` pinning MUST refuse any BM1880/rv64
# target so C43 Zynq ARMv7 images can NEVER be matched or flashed onto BM1880.
#############################################################################

set -e

BOARD_DIR="$(dirname "$0")"
BINARIES_DIR="${BINARIES_DIR:-${BASE_DIR}/images}"

BOARD_NAME="am1-s9k"
BOARD_FAMILY="am1"
OUTPUT_TAR="${BINARIES_DIR}/dcentos-sysupgrade-am1-s9k.tar"

# Strict carrier/target pin: NEVER allow C43 Zynq ARMv7 am1-s9k images to match
# bitmain-bm1880-s9k (RISC-V rv64) or any other foreign board target.
if [ -n "${DCENT_BOARD_TARGET:-}" ]; then
    case "${DCENT_BOARD_TARGET}" in
        bitmain-bm1880-s9k|*bm1880*|*rv64*|*riscv*)
            echo "ERROR: cross-carrier refusal: C43 Zynq ARMv7 ${BOARD_NAME} image cannot target RISC-V BM1880 ('${DCENT_BOARD_TARGET}')" >&2
            exit 1
            ;;
        "${BOARD_NAME}") ;;
        *)
            echo "ERROR: DCENT_BOARD_TARGET='${DCENT_BOARD_TARGET}' does not match strict target '${BOARD_NAME}'" >&2
            exit 1
            ;;
    esac
fi

PROJECT_ROOT="$(cd "${BR2_EXTERNAL_DCENTOS_PATH}/.." && pwd)"
REPO_ROOT="$(cd "${PROJECT_ROOT}/../.." && pwd)"

# Native SD boot-media rail (primary safe C43 Zynq install path when supplied).
if [ -n "${DCENT_NATIVE_SD_BOOT_INPUTS:-}" ]; then
    exec /usr/bin/python3 "$PROJECT_ROOT/scripts/release_native_sd.py" assemble \
        --rootfs "$TARGET_DIR" --images "$BINARIES_DIR" \
        --board-target "$BOARD_NAME" --boot-inputs "$DCENT_NATIVE_SD_BOOT_INPUTS"
fi

echo "=== DCENTos Post-Image Builder (am1-s9k) ==="
echo "    am1 C43 Zynq ARMv7 boot inputs; target_sysupgrade + native SD enabled (distinct from bitmain-bm1880-s9k RISC-V)."
echo ""

# -----------------------------------------------------------------------------
# Locate the rootfs produced by Buildroot
# -----------------------------------------------------------------------------
ROOTFS="${BINARIES_DIR}/rootfs.squashfs"
if [ ! -f "$ROOTFS" ]; then
    echo "ERROR: rootfs.squashfs not found in ${BINARIES_DIR}" >&2
    echo "  Enable BR2_TARGET_ROOTFS_SQUASHFS=y in the am1-s9k defconfig." >&2
    exit 1
fi
ROOTFS_SIZE=$(stat -c%s "$ROOTFS")
ROOTFS_SHA256=$(sha256sum "$ROOTFS" | awk '{print $1}')
echo "Rootfs:  rootfs.squashfs ($((ROOTFS_SIZE / 1024)) KB)"
echo "  SHA256: ${ROOTFS_SHA256}"

. "${PROJECT_ROOT}/scripts/lib/sysupgrade_package_common.sh"
. "${PROJECT_ROOT}/scripts/lib/sysupgrade_archive_admission.sh"
. "${PROJECT_ROOT}/scripts/lib/sysupgrade_zynq_geometry.sh"

dcent_zynq_geometry_require_payload_fit "am1-s9" rootfs "$ROOTFS_SIZE" \
    "DCENTos post-image (${BOARD_NAME})"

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
        "${PROJECT_ROOT}/br2_external_dcentos/board/zynq/am1-s9k/rootfs-overlay/etc/dcentos-version" \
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

# -----------------------------------------------------------------------------
# SoC boot inputs: the am1-s9 vendor set (fail-closed when absent).
# -----------------------------------------------------------------------------
VENDOR_S9="${DCENT_VENDOR_SOC_BOOT:-$PROJECT_ROOT/vendor/soc-boot}/s9"
if [ -n "${DCENT_EXTRACTIONS_DIR:-}" ] && [ -d "$DCENT_EXTRACTIONS_DIR" ]; then
    EXTRACTIONS_DIR="$DCENT_EXTRACTIONS_DIR"
elif [ -d "$VENDOR_S9" ]; then
    EXTRACTIONS_DIR="$VENDOR_S9"
elif [ -d "$REPO_ROOT/vendor-inputs/extractions/s9" ]; then
    echo "WARN: using private lab vendor-inputs/extractions/s9 (not a public build input)." >&2
    EXTRACTIONS_DIR="$REPO_ROOT/vendor-inputs/extractions/s9"
else
    echo "ERROR: No SoC boot inputs for am1-s9k. Set \$DCENT_EXTRACTIONS_DIR or populate vendor/soc-boot/s9/ (see vendor/soc-boot/README.md)." >&2
    exit 1
fi

KERNEL=""
for candidate in "$EXTRACTIONS_DIR/kernel.bin" "$EXTRACTIONS_DIR/uImage"; do
    if [ -f "$candidate" ]; then
        KERNEL="$candidate"
        break
    fi
done
[ -n "$KERNEL" ] || {
    echo "ERROR: no kernel input (kernel.bin/uImage) in $EXTRACTIONS_DIR" >&2
    exit 1
}
DTB=""
for candidate in "$EXTRACTIONS_DIR/s9_devicetree.dtb" "$EXTRACTIONS_DIR/devicetree.dtb"; do
    if [ -f "$candidate" ]; then
        DTB="$candidate"
        break
    fi
done
[ -n "$DTB" ] || {
    echo "ERROR: no device tree input (s9_devicetree.dtb/devicetree.dtb) in $EXTRACTIONS_DIR" >&2
    exit 1
}

MKIMAGE=""
if [ -n "${HOST_DIR:-}" ] && [ -x "${HOST_DIR}/bin/mkimage" ]; then
    MKIMAGE="${HOST_DIR}/bin/mkimage"
else
    MKIMAGE=$(command -v mkimage || true)
fi
[ -n "$MKIMAGE" ] && [ -x "$MKIMAGE" ] || {
    echo "ERROR: host mkimage with FIT support is required" >&2
    exit 1
}

FIT_WORKDIR=$(mktemp -d)
trap 'rm -rf "$FIT_WORKDIR"' EXIT HUP INT TERM
cp "$KERNEL" "$FIT_WORKDIR/kernel.bin"
cp "$DTB" "$FIT_WORKDIR/board.dtb"
cat > "$FIT_WORKDIR/s9k-kernel.its" << 'EOF'
/dts-v1/;

/ {
    description = "DCENT_OS S9k (C43 Zynq ARMv7) kernel FIT";
    #address-cells = <1>;

    images {
        kernel@1 {
            description = "DCENT_OS S9k (C43 Zynq ARMv7) kernel";
            data = /incbin/("kernel.bin");
            type = "kernel";
            arch = "arm";
            os = "linux";
            compression = "none";
            load = <0x00008000>;
            entry = <0x00008000>;
            hash@1 { algo = "crc32"; };
            hash@2 { algo = "sha1"; };
        };

        fdt@1 {
            description = "Antminer S9-family Zynq device tree";
            data = /incbin/("board.dtb");
            type = "flat_dt";
            arch = "arm";
            compression = "none";
            hash@1 { algo = "crc32"; };
            hash@2 { algo = "sha1"; };
        };
    };

    configurations {
        default = "config@1";
        config@1 {
            description = "DCENT_OS S9k (C43 Zynq ARMv7)";
            kernel = "kernel@1";
            fdt = "fdt@1";
        };
    };
};
EOF
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1740171698}" "$MKIMAGE" \
    -f "$FIT_WORKDIR/s9k-kernel.its" "$FIT_WORKDIR/kernel" >/dev/null
KERNEL_FILE="$FIT_WORKDIR/kernel"

KERNEL_SIZE=$(stat -c%s "$KERNEL_FILE")
KERNEL_SHA256=$(sha256sum "$KERNEL_FILE" | awk '{print $1}')
echo "Kernel:  kernel ($((KERNEL_SIZE / 1024)) KB) from am1-s9 vendor SoC boot inputs"
echo "  SHA256: ${KERNEL_SHA256}"
dcent_zynq_geometry_require_payload_fit "am1-s9" kernel "$KERNEL_SIZE" \
    "DCENTos post-image (${BOARD_NAME})"

# -----------------------------------------------------------------------------
# Stage sysupgrade-am1-s9k/ and build tarball
# -----------------------------------------------------------------------------
STAGING=$(mktemp -d)
trap 'rm -rf "$STAGING" "$FIT_WORKDIR"' EXIT HUP INT TERM
SUP_DIR="$STAGING/sysupgrade-${BOARD_NAME}"
mkdir -p "$SUP_DIR"

cp "$KERNEL_FILE" "$SUP_DIR/kernel"
cp "$ROOTFS"       "$SUP_DIR/root"

cat > "$SUP_DIR/METADATA" << EOF
DCENT_OS
D-Central Technologies
Build: $(date -u +"%Y-%m-%d %H:%M:%S UTC")
Board: ${BOARD_NAME}
Kernel: am1-s9 vendor SoC boot inputs + S9-family DTB FIT (C43 Zynq ARMv7)
Rootfs: DCENTos (Buildroot)
EOF
METADATA_SIZE=$(stat -c%s "$SUP_DIR/METADATA")
METADATA_SHA256=$(sha256sum "$SUP_DIR/METADATA" | awk '{print $1}')

{
    echo "${KERNEL_SHA256}  kernel"
    echo "${ROOTFS_SHA256}  root"
    echo "${METADATA_SHA256}  METADATA"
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
      "sha256": "${METADATA_SHA256}"
    }
  },
  "toolbox": {
    "install_command": "dcent install <ip> -f dcentos-sysupgrade-am1-s9k.tar",
    "update_command": "dcent install <ip> -f dcentos-sysupgrade-am1-s9k.tar",
    "upload_endpoint": null,
    "board_target_header": null,
    "requires_inactive_slot": true
  }
}
EOF

# Final manifest/signature rewrite through the shared helper: target_sysupgrade
# enabled for C43 Zynq ARMv7 am1-s9k (NEVER compatible with bitmain-bm1880-s9k).
DCENT_TOOLBOX_INSTALL_COMMAND="dcent install <ip> -f dcentos-sysupgrade-${BOARD_NAME}.tar"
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
=== DCENTos am1-s9k Build Info (C43 Zynq ARMv7) ===
Build date: $(date -u +"%Y-%m-%d %H:%M:%S UTC")
Board:      ${BOARD_NAME} (Antminer S9k, C43 Zynq am1 ARMv7)
Board family: ${BOARD_FAMILY}
Status:     target_sysupgrade + native SD enabled for C43 Zynq ARMv7 am1-s9k
            (BM1393 3x60, interval 4, c43_bm1393_mining.rs). Strictly bound to
            board_target=am1-s9k; RISC-V bitmain-bm1880-s9k is unconditionally refused.

Sysupgrade tarball:
  File:   $(basename "${OUTPUT_TAR}")
  Size:   ${OUTPUT_SIZE} bytes
  SHA256: ${OUTPUT_SHA256}
EOF

echo ""
echo "=== Build Complete (am1-s9k — C43 Zynq target_sysupgrade) ==="
