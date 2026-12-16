#!/bin/bash
#
# package_sysupgrade.sh — Package DCENTos for the validated S9 sysupgrade/update path
# D-Central Technologies, 2026
#
# Creates a signed firmware package for the validated S9 sysupgrade/update path.
# It may be used via:
#   1. This script with --upload
#   2. SSH upload + on-target sysupgrade verification
#   3. BraiinsOS web interface compatibility upload
#
# BraiinsOS uses OpenWrt's sysupgrade mechanism. The expected tar format is:
#   sysupgrade-<board>/
#     kernel   — raw kernel image (zImage)
#     root     — rootfs image (squashfs)
#
# The web interface performs these checks:
#   1. Valid tar archive
#   2. Contains sysupgrade-* directory
#   3. Contains kernel and root files
#   4. Optional: signature verification (if configured)
#
# IMPORTANT: Live upload should use a signed package. Unsigned packages are for
# controlled lab workflows only, behind explicit overrides.
#
# Prerequisites:
#   - BraiinsOS boot components in extractions/s9/ (kernel)
#   - DCENTos rootfs.squashfs from Buildroot
#   - Release invocations must supply source-bound SOURCE_DATE_EPOCH,
#     DCENT_SOURCE_COMMIT[_EPOCH], clean tree state, build arch and toolchain id.
#     scripts/build_in_docker.sh derives and validates these centrally.
#
# Usage:
#   ./package_sysupgrade.sh                           # Default paths
#   ./package_sysupgrade.sh --output dcentos.tar      # Custom output
#   ./package_sysupgrade.sh --upload <miner_ip>       # Package + upload + sysupgrade request
#

set -euo pipefail

# =============================================================================
# Configuration
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIRMWARE_DIR="$(dirname "$SCRIPT_DIR")"
PROJECT_ROOT="$(dirname "$FIRMWARE_DIR")"
IMAGES_DIR="$FIRMWARE_DIR/buildroot/output/images"
. "$SCRIPT_DIR/lib/dcentrald_version_gate.sh"
. "$SCRIPT_DIR/lib/release_envelope.sh"
. "$SCRIPT_DIR/lib/sysupgrade_archive_admission.sh"
. "$SCRIPT_DIR/lib/sysupgrade_zynq_geometry.sh"
. "$SCRIPT_DIR/lib/sysupgrade_package_common.sh"
. "$SCRIPT_DIR/lib/am1_s9_first_install_capacity.sh"

# WS-A4 (2026-09-01): RELEASE is the default image posture. Resolve the
# canonical posture once and materialize it as an explicit
# DCENT_RELEASE_IMAGE for every downstream read (gates, metadata, child
# processes). DCENT_DEV_IMAGE=1 (or an explicit DCENT_RELEASE_IMAGE=0)
# selects the DEV/LAB posture; an explicitly-set DCENT_RELEASE_IMAGE always
# wins over the alias.
DCENT_RELEASE_IMAGE="$(dcent_release_posture_value)"
export DCENT_RELEASE_IMAGE

OUTPUT_FILE=""
UPLOAD_IP=""
# CRITICAL (2026-03-24): Board name MUST match platform exactly.
# BraiinsOS sysupgrade extracts from sysupgrade-{board_name}/.
# Wrong name = silent failure = empty UBI = brick.
#   S9: am1-s9 (14 UIO, chain6-8, 95MB firmware slots)
# AM2 targets use their dedicated Buildroot post-image producers. This
# S9-specific packager must never wrap an AM2 kernel with the S9 device tree.
BOARD_NAME="am1-s9"
BOARD_EXPLICIT=0
EXTRACTIONS_DIR=""
BOARD_FAMILY=""
SIGNING_KEY="${DCENT_RELEASE_SIGNING_KEY:-}"
VERIFY_PUBKEY="${DCENT_RELEASE_PUBKEY_FILE:-}"
REQUIRE_RELEASE_KEY="${DCENT_REQUIRE_RELEASE_KEY:-0}"
ALLOW_UNSIGNED_UPLOAD=false
PACKAGE_PUBKEY=""
PACKAGE_PUBKEY_HASH=""
PACKAGE_PUBKEY_SIZE=""
PACKAGE_VERSION="${DCENT_PACKAGE_VERSION:-}"
PACKAGE_VERSION_SOURCE=""
PACKAGE_STATUS="${DCENT_PACKAGE_STATUS:-release}"
S9_STORAGE_PROFILE=legacy
S9_STOCK95_FPGA=""
S9_STOCK95_RECOVERY=""
S9_CAPSULE_COMPILER=""
FIT_WORKDIR=""

# Colors
RED='\033[1;31m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
CYAN='\033[1;36m'
BOLD='\033[1m'
NC='\033[0m'

info()   { echo -e "${GREEN}[INFO]${NC} $*"; }
warn()   { echo -e "${YELLOW}[WARN]${NC} $*"; }
error()  { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }
header() { echo -e "\n${CYAN}${BOLD}=== $* ===${NC}"; }

is_truthy() {
    case "${1:-}" in
        1|true|TRUE|yes|YES|y|Y) return 0 ;;
        *) return 1 ;;
    esac
}

is_release_status() {
    case "${1:-release}" in
        release|production|stable) return 0 ;;
        *) return 1 ;;
    esac
}

# Read the first 4 bytes of a file as a lowercase hex string (no spaces).
# Used to classify the kernel member: a bare ARM zImage starts with the ARM
# branch/nop stream "0000a0e1..." (the zImage magic 0x016f2818 lives at byte
# offset 0x24, NOT 0x00). A FIT image starts with the DTB magic d00dfeed.
# A legacy U-Boot uImage starts with 27051956.
file_magic_hex() {
    od -An -N4 -tx1 "$1" 2>/dev/null | tr -d ' \n'
}

# Return 0 if the file is already a U-Boot-bootable kernel container that
# `bootm` accepts (FIT d00dfeed or legacy uImage 27051956). Return 1 for a
# bare zImage / anything else (which `bootm` REJECTS on the S9 Zynq path,
# bricking the unit — this is what bricked .135).
kernel_is_bootm_ready() {
    case "$(file_magic_hex "$1")" in
        d00dfeed|27051956) return 0 ;;
        *) return 1 ;;
    esac
}

# Wrap a BARE zynq kernel (ARM zImage) into a NAND-boot FIT (kernel + S9 DTB,
# NO ramdisk — the rootfs comes from the UBI volume, not an initramfs). This
# mirrors the proven SD build's dcentos-sd.its MINUS the ramdisk node, and is
# byte-for-byte the recipe behind the hand-built nand-kernel-fit-118 artifact
# (kernel 4.4.92 + s9 dtb, load/entry 0x8000). Emits the .itb path on stdout.
#
# Args: $1 = bare kernel (zImage) path
#       $2 = S9 device tree (.dtb) path
#       $3 = newly allocated private temporary root (caller owns cleanup)
#       $4 = FIT description string
build_nand_kernel_fit() {
    bnkf_kernel="$1"
    bnkf_dtb="$2"
    bnkf_workroot="$3"
    bnkf_workdir="$bnkf_workroot/work"
    bnkf_desc="$4"

    command -v mkimage >/dev/null 2>&1 \
        || error "mkimage not found (u-boot-tools) — required to wrap the bare zImage into a bootable FIT kernel. Install: sudo apt install u-boot-tools"
    [ -f "$bnkf_kernel" ] \
        || error "Bare kernel not found at '$bnkf_kernel'." >&2
    [ -f "$bnkf_dtb" ] \
        || error "S9 device tree not found at '$bnkf_dtb' — required to build the NAND kernel FIT (mirrors the SD build's fdt node)."

    # Bash clears errexit inside command substitution. Every operation that
    # supplies mkimage must therefore refuse explicitly; stale donor bytes
    # must never survive a failed copy and get sealed into a new package.
    [ -d "$bnkf_workroot" ] && [ ! -L "$bnkf_workroot" ] \
        || error "FIT temporary root is absent or unsafe: $bnkf_workroot" >&2
    mkdir -- "$bnkf_workdir" \
        || error "Could not create the exclusive FIT staging directory." >&2
    # mkimage reads /incbin/ paths relative to the .its location; stage local
    # copies with stable names so the .its is self-contained and reproducible.
    cp -- "$bnkf_kernel" "$bnkf_workdir/kernel.bin" \
        || error "Could not stage the bare kernel for FIT wrapping." >&2
    cp -- "$bnkf_dtb" "$bnkf_workdir/s9_devicetree.dtb" \
        || error "Could not stage the S9 device tree for FIT wrapping." >&2
    cmp -s -- "$bnkf_kernel" "$bnkf_workdir/kernel.bin" \
        || error "Staged bare kernel differs from its source." >&2
    cmp -s -- "$bnkf_dtb" "$bnkf_workdir/s9_devicetree.dtb" \
        || error "Staged S9 device tree differs from its source." >&2

    if ! cat > "$bnkf_workdir/nand-kernel.its" << ITS_EOF
/dts-v1/;
/ {
    description = "$bnkf_desc";
    #address-cells = <1>;
    images {
        kernel {
            description = "Linux 4.4.92 (BraiinsOS preserved)";
            data = /incbin/("./kernel.bin");
            type = "kernel";
            arch = "arm";
            os = "linux";
            compression = "none";
            load = <0x00008000>;
            entry = <0x00008000>;
            hash-1 {
                algo = "sha256";
            };
        };
        fdt {
            description = "Antminer S9 Device Tree (BraiinsOS)";
            data = /incbin/("./s9_devicetree.dtb");
            type = "flat_dt";
            arch = "arm";
            compression = "none";
            hash-1 {
                algo = "sha256";
            };
        };
    };
    configurations {
        default = "config";
        config {
            description = "DCENT_OS S9 NAND boot (kernel + fdt, rootfs from UBI)";
            kernel = "kernel";
            fdt = "fdt";
        };
    };
};
ITS_EOF
    then
        error "Could not write the FIT source description." >&2
    fi

    ( cd "$bnkf_workdir" && mkimage -f nand-kernel.its nand-kernel.itb >/dev/null ) \
        || error "mkimage failed to build the NAND kernel FIT from the bare zImage."

    # Defensive: the emitted FIT must actually carry the FIT magic.
    if [ ! -f "$bnkf_workdir/nand-kernel.itb" ] || \
       [ -L "$bnkf_workdir/nand-kernel.itb" ] || \
       [ "$(file_magic_hex "$bnkf_workdir/nand-kernel.itb")" != d00dfeed ]; then
        error "Built FIT '$bnkf_workdir/nand-kernel.itb' does not carry FIT magic (d00dfeed) — refusing to package a non-bootable kernel."
    fi
    printf '%s\n' "$bnkf_workdir/nand-kernel.itb"
}

cleanup_nand_fit_workspace() {
    local fit_cleanup_status=$?
    trap - EXIT HUP INT TERM
    # Only the fixed leaves created by this producer are owned. Unknown
    # entries are retained; no recursive or mounted-tree traversal occurs.
    if [ -d "$FIT_WORKDIR" ] && [ ! -L "$FIT_WORKDIR" ]; then
        if [ -d "$FIT_WORKDIR/work" ] && [ ! -L "$FIT_WORKDIR/work" ]; then
            for fit_leaf in kernel.bin s9_devicetree.dtb nand-kernel.its nand-kernel.itb nand-kernel.itb.tmp; do
                rm -f -- "$FIT_WORKDIR/work/$fit_leaf" || fit_cleanup_status=1
            done
            rmdir -- "$FIT_WORKDIR/work" || fit_cleanup_status=1
        elif [ -e "$FIT_WORKDIR/work" ] || [ -L "$FIT_WORKDIR/work" ]; then
            fit_cleanup_status=1
        fi
        rm -f -- "$FIT_WORKDIR/recovery-kernel.bin" || fit_cleanup_status=1
        rmdir -- "$FIT_WORKDIR" || fit_cleanup_status=1
    else
        fit_cleanup_status=1
    fi
    [ "$fit_cleanup_status" -eq 0 ] || \
        echo "FIT producer exited with failure or incomplete temporary-workspace cleanup." >&2
    exit "$fit_cleanup_status"
}

ensure_nand_fit_workspace() {
    if [ -n "${FIT_WORKDIR:-}" ]; then
        [ -d "$FIT_WORKDIR" ] && [ ! -L "$FIT_WORKDIR" ] \
            || error "FIT temporary workspace changed identity or disappeared." >&2
        return 0
    fi
    FIT_WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/dcent-nand-fit.XXXXXXXX") \
        || error "Could not allocate a private FIT wrapping workspace."
    trap cleanup_nand_fit_workspace EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
}

require_unsigned_lab_override() {
    local reason="$1"

    if is_release_status "$PACKAGE_STATUS"; then
        error "Production release package requires trusted release keys/signatures; refusing ${reason}. Set DCENT_PACKAGE_STATUS to a non-release lab value and DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1 only for lab packages."
    fi

    if ! is_truthy "${DCENT_ALLOW_UNSIGNED_SYSUPGRADE:-0}"; then
        error "${reason} requires explicit lab override DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1."
    fi
}

require_canonical_unsigned_lab_status() {
    require_unsigned_lab_override "unsigned package generation"
    if [ "$PACKAGE_STATUS" != "lab_unsigned" ]; then
        error "Unsigned sysupgrade profile requires exact DCENT_PACKAGE_STATUS=lab_unsigned (found '$PACKAGE_STATUS')."
    fi
}

require_canonical_authority_status() {
    case "$PACKAGE_STATUS" in
        ''|[[:space:]]*|*[[:space:]])
            error "Signed authority profile requires a non-empty DCENT_PACKAGE_STATUS with no surrounding whitespace."
            ;;
    esac
    if [ "$PACKAGE_STATUS" = "lab_unsigned" ]; then
        error "Signed authority profile forbids DCENT_PACKAGE_STATUS=lab_unsigned."
    fi
}

# =============================================================================
# Parse Arguments
# =============================================================================

usage() {
    echo "Usage: $(basename "$0") [OPTIONS]"
    echo ""
    echo "Package DCENTos as a versioned S9 sysupgrade/update tar."
    echo ""
    echo "Options:"
    echo "  --output <file>     Output tar file (default: dcentos-sysupgrade.tar)"
    echo "  --upload <ip>       Upload and stage sysupgrade on a validated am1-s9 target via SSH"
    echo "  --board <name>      Board name for sysupgrade dir (currently safe: am1-s9)"
    echo "  --version <value>   Package version (default: infer from build/rootfs/Cargo metadata)"
    echo "  --signing-key <pem> Ed25519 private key for MANIFEST.sig generation"
    echo "  --verify-pubkey <pem>  Ed25519 public key used to verify MANIFEST.sig locally"
    echo "  --allow-unsigned-upload  Allow unsigned package upload in lab workflows"
    echo "  --images-dir <dir>  Path to Buildroot output (default: buildroot/output/images)"
    echo "  --storage-profile <profile>  legacy (default) or am1-s9-stock95-v1"
    echo "  --stock95-fpga <file>  Exact admitted BOSP system.bit.gz for signed stock95 artifact"
    echo "  --stock95-recovery-fit <file>  Include exact signed rescue FIT for firmware2-source OTA"
    echo "  --capsule-compiler <cc>  ARM cross compiler for the small static update owner"
    echo "  --help              Show this help"
    echo ""
    echo "The output tar can be used with:"
    echo "  1. This script: --upload <ip>"
    echo "  2. SSH: scp dcentos.tar root@<ip>:/data/ && ssh root@<ip> sysupgrade /data/dcentos.tar"
    echo "  3. BraiinsOS web UI compatibility upload"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --output)      OUTPUT_FILE="$2"; shift 2 ;;
        --upload)      UPLOAD_IP="$2"; shift 2 ;;
        --board)       BOARD_NAME="$2"; BOARD_EXPLICIT=1; shift 2 ;;
        --version)     PACKAGE_VERSION="$2"; PACKAGE_VERSION_SOURCE="--version"; shift 2 ;;
        --signing-key) SIGNING_KEY="$2"; shift 2 ;;
        --verify-pubkey) VERIFY_PUBKEY="$2"; shift 2 ;;
        --allow-unsigned-upload) ALLOW_UNSIGNED_UPLOAD=true; shift ;;
        --images-dir)  IMAGES_DIR="$2"; shift 2 ;;
        --storage-profile) S9_STORAGE_PROFILE="$2"; shift 2 ;;
        --stock95-fpga) S9_STOCK95_FPGA="$2"; shift 2 ;;
        --stock95-recovery-fit) S9_STOCK95_RECOVERY="$2"; shift 2 ;;
        --capsule-compiler) S9_CAPSULE_COMPILER="$2"; shift 2 ;;
        --help|-h)     usage; exit 0 ;;
        *)             error "Unknown option: $1" ;;
    esac
done
drop2_prepare=0
if [ "${DCENT_DROP2_PREPARE:-0}" = 1 ]; then
    [ -z "$SIGNING_KEY" ] && [ -z "$UPLOAD_IP" ] && [ "$VERIFY_PUBKEY" = /inputs/release_ed25519.pub ] ||
        error "Private post-image capture requires a keyless offline build"
    dcent_release_run_python "$SCRIPT_DIR/drop2_build_inputs.py" check "$BOARD_NAME" ||
        error "Invalid private build context"
    drop2_prepare=1
fi
case "$S9_STORAGE_PROFILE" in
    legacy)
        [ -z "$S9_STOCK95_RECOVERY" ] || error "--stock95-recovery-fit requires am1-s9-stock95-v1"
        ;;
    am1-s9-stock95-v1)
        [ "$BOARD_NAME" = am1-s9 ] && { [ -n "$SIGNING_KEY" ] || [ "$drop2_prepare" = 1 ]; } || error "stock95 requires S9 and a detached release signing key"
        [ -z "$UPLOAD_IP" ] || error "stock95 uses the authenticated toolbox install/fleet capsule route; --upload cannot bootstrap an old writer"
        [ -f "$S9_STOCK95_FPGA" ] || error "stock95 requires --stock95-fpga with the exact admitted gzip artifact"
        [ -z "$S9_STOCK95_RECOVERY" ] || [ -f "$S9_STOCK95_RECOVERY" ] || error "stock95 recovery FIT input is missing"
        [ -f "$VERIFY_PUBKEY" ] || error "stock95 requires the independently selected --verify-pubkey"
        ;;
    *) error "Unknown storage profile: $S9_STORAGE_PROFILE" ;;
esac
if [ -z "$S9_CAPSULE_COMPILER" ]; then
    for candidate in "$IMAGES_DIR/../host/bin"/arm*-gcc; do
        [ -x "$candidate" ] || continue
        S9_CAPSULE_COMPILER=$candidate
        break
    done
    S9_CAPSULE_COMPILER=${S9_CAPSULE_COMPILER:-arm-linux-gnueabihf-gcc}
fi

# Default output
if [ -z "$OUTPUT_FILE" ]; then
    OUTPUT_FILE="$IMAGES_DIR/dcentos-sysupgrade.tar"
fi

if [ "$REQUIRE_RELEASE_KEY" = "1" ] && [ -z "$SIGNING_KEY" ] && [ "$drop2_prepare" = 0 ]; then
    error "DCENT_REQUIRE_RELEASE_KEY=1 but no signing key was provided. Use --signing-key or DCENT_RELEASE_SIGNING_KEY."
fi

case "$BOARD_NAME" in
    am1-s9)
        # Probe public-safe vendor boot inputs first. Private vendor-inputs/
        # paths remain a last-resort lab fallback (never documented as required).
        # Honor DCENT_EXTRACTIONS_DIR / DCENT_VENDOR_SOC_BOOT overrides first.
        REPO_ROOT="$(dirname "$PROJECT_ROOT")"
        VENDOR_S9="${DCENT_VENDOR_SOC_BOOT:-$PROJECT_ROOT/vendor/soc-boot}/s9"
        if [ -n "${DCENT_EXTRACTIONS_DIR:-}" ] && [ -d "$DCENT_EXTRACTIONS_DIR" ]; then
            EXTRACTIONS_DIR="$DCENT_EXTRACTIONS_DIR"
        elif [ -d "$VENDOR_S9" ]; then
            EXTRACTIONS_DIR="$VENDOR_S9"
        elif [ -d "$FIRMWARE_DIR/extractions/s9" ]; then
            EXTRACTIONS_DIR="$FIRMWARE_DIR/extractions/s9"
        elif [ -d "$PROJECT_ROOT/extractions/s9" ]; then
            EXTRACTIONS_DIR="$PROJECT_ROOT/extractions/s9"
        elif [ -d "$REPO_ROOT/vendor-inputs/extractions/s9" ]; then
            echo "WARN: using private lab vendor-inputs/extractions/s9 (not a public build input)." >&2
            EXTRACTIONS_DIR="$REPO_ROOT/vendor-inputs/extractions/s9"
        else
            error "No SoC boot inputs for am1-s9. Set \$DCENT_EXTRACTIONS_DIR or populate vendor/soc-boot/s9/ (see vendor/soc-boot/README.md)."
        fi
        BOARD_FAMILY="am1"
        ;;
    *)
        error "Unsupported board: $BOARD_NAME (accepted: am1-s9). Use the target's dedicated Buildroot post-image producer."
        ;;
esac

# =============================================================================
# Version metadata
# =============================================================================

read_first_nonempty_line() {
    sed -n 's/^[[:space:]]*//;s/[[:space:]]*$//;/^$/!{p;q;}' "$1"
}

infer_package_version() {
    for candidate in \
        "$FIRMWARE_DIR/buildroot/output/target/etc/dcentos-version" \
        "$FIRMWARE_DIR/br2_external_dcentos/board/zynq/rootfs-overlay/etc/dcentos-version"
    do
        if [ -f "$candidate" ]; then
            value=$(read_first_nonempty_line "$candidate")
            if [ -n "$value" ]; then
                PACKAGE_VERSION="$value"
                PACKAGE_VERSION_SOURCE="$candidate"
                return 0
            fi
        fi
    done

    if [ -f "$FIRMWARE_DIR/dcentrald/Cargo.toml" ]; then
        value=$(awk '
            /^\[workspace.package\]/ { in_pkg = 1; next }
            /^\[/ { in_pkg = 0 }
            in_pkg && /^[[:space:]]*version[[:space:]]*=/ {
                gsub(/"/, "", $0)
                sub(/.*=[[:space:]]*/, "", $0)
                sub(/[[:space:]]*$/, "", $0)
                print $0
                exit
            }
        ' "$FIRMWARE_DIR/dcentrald/Cargo.toml")
        if [ -n "$value" ]; then
            PACKAGE_VERSION="$value"
            PACKAGE_VERSION_SOURCE="$FIRMWARE_DIR/dcentrald/Cargo.toml workspace.package.version"
            return 0
        fi
    fi

    return 1
}

if [ -z "$PACKAGE_VERSION" ]; then
    infer_package_version || true
elif [ -z "$PACKAGE_VERSION_SOURCE" ]; then
    PACKAGE_VERSION_SOURCE="DCENT_PACKAGE_VERSION"
fi

if [ -z "$PACKAGE_VERSION" ]; then
    error "Package version is required for fail-closed release manifests. Use --version or DCENT_PACKAGE_VERSION."
fi

case "$PACKAGE_VERSION" in
    *[!A-Za-z0-9._+:-]*)
        error "Package version contains unsupported characters: $PACKAGE_VERSION"
        ;;
esac

# F5: the OTA rollback gate (dcentrald_api_types::ota_rollback_protection::assess_rollback)
# compares versions by splitting on '.'/'-' and reading the LEADING numeric
# components. A non-semver version (e.g. a date tag "2026-07-02" or a git hash)
# parses to garbage numeric parts, so a firmware shipped with such a version
# poisons every future OTA comparison — a later legit semver OTA looks like a
# DOWNGRADE and is spuriously denied (availability). Require the leading semver
# core to be MAJOR.MINOR[.PATCH] with decimal-integer parts (optional leading
# 'v', optional '-'/'+' pre-release/build suffix), matching what assess_rollback
# can actually compare. The auto-inferred defaults (Cargo workspace version /
# dcentos-version) are already semver; this only rejects a bad --version override.
version_core=${PACKAGE_VERSION#v}
version_core=${version_core%%[-+]*}
case "$version_core" in
    "" | .* | *. | *..* | *[!0-9.]*)
        error "Package version '$PACKAGE_VERSION' is not a valid semver: the leading core must be MAJOR.MINOR[.PATCH] with decimal-integer parts (e.g. 0.9.0). assess_rollback compares numeric components, so a non-semver version can spuriously deny a legit OTA."
        ;;
esac
case "$version_core" in
    *.*) : ;;
    *)
        error "Package version '$PACKAGE_VERSION' must have at least MAJOR.MINOR (e.g. 0.9) so the OTA rollback numeric compare has two or more fields."
        ;;
esac

case "$PACKAGE_STATUS" in
    *[!A-Za-z0-9._+:-]*)
        error "Package status contains unsupported characters: $PACKAGE_STATUS"
        ;;
esac

# CE-183: a release-status package must not decouple from release-image
# hardening (root SSH lockdown + /etc/dcentos/release-image marker).
if is_release_status "$PACKAGE_STATUS" && ! is_truthy "${DCENT_RELEASE_IMAGE:-0}"; then
    error "release-status package requires DCENT_RELEASE_IMAGE=1 (release-image hardening); release-root signatures are reserved for fully hardened release profiles (CE-183)."
fi
# Public/customer tarball gate (DESK_NOW 2026-08-19): also fail when
# DCENT_PUBLIC_ARTIFACT/DCENT_CUSTOMER_IMAGE is set without RELEASE.
# Lab/DEV (`lab_unsigned`, flags unset) is a no-op.
DCENT_PACKAGE_STATUS="$PACKAGE_STATUS"
. "$SCRIPT_DIR/lib/public_artifact_release_gate.sh"
dcent_require_release_image_for_public_artifact \
    || error "public/customer firmware artifact requires DCENT_RELEASE_IMAGE=1"

DCENT_BUILD_TARGET="${DCENT_BUILD_TARGET:-$BOARD_NAME}"
dcent_release_require_signed_authority_profile "$SIGNING_KEY" ||
    error "Invalid release-root signing authority profile."
dcent_release_provenance_init || error "Invalid or missing release provenance."
CANONICAL_BUILD_TIME=$(printf '%s' "$DCENT_CREATED_AT_UTC" | sed 's/T/ /; s/Z/ UTC/')

# =============================================================================
# Validate Prerequisites
# =============================================================================

header "DCENTos Sysupgrade Package Builder"

# Find rootfs
ROOTFS=""
for name in rootfs.squashfs; do
    if [ -f "$IMAGES_DIR/$name" ]; then
        ROOTFS="$IMAGES_DIR/$name"
        break
    fi
done
[ -n "$ROOTFS" ] || error "rootfs.squashfs not found in $IMAGES_DIR. Build firmware first."

# Find kernel
KERNEL=""
if [ -f "$EXTRACTIONS_DIR/kernel.bin" ]; then
    KERNEL="$EXTRACTIONS_DIR/kernel.bin"
elif [ -f "$EXTRACTIONS_DIR/mtd6_recovery.bin" ]; then
    # Need to extract kernel from recovery FIT
    info "Extracting kernel from recovery FIT image..."
    if command -v dumpimage >/dev/null 2>&1; then
        ensure_nand_fit_workspace || error "Could not allocate recovery-kernel scratch space."
        KERNEL="$FIT_WORKDIR/recovery-kernel.bin"
        dumpimage -T flat_dt -p 0 -o "$KERNEL" "$EXTRACTIONS_DIR/mtd6_recovery.bin" \
            || error "Could not extract the kernel from the recovery FIT."
        [ -f "$KERNEL" ] && [ ! -L "$KERNEL" ] && [ -s "$KERNEL" ] \
            || error "Recovery FIT extraction did not produce a nonempty regular kernel."
    else
        error "dumpimage not found. Install u-boot-tools: sudo apt install u-boot-tools"
    fi
fi
[ -n "$KERNEL" ] || error "Kernel not found. Run extract_boot_components.sh first."

# =============================================================================
# BUG 1 (build) fix: emit a bootable FIT kernel, never a bare zImage.
# =============================================================================
#
# The BraiinsOS-extracted kernel.bin is a BARE ARM zImage (its first bytes are
# the ARM nop/branch stream, e.g. "0000a0e1..."; the zImage magic 0x016f2818
# sits at byte offset 0x24, not 0x00). U-Boot's `bootm` on the S9/Zynq NAND
# path CANNOT boot a raw zImage — it expects a FIT (d00dfeed) or a legacy
# uImage (27051956). Copying the raw zImage straight into sysupgrade-<board>/
# kernel is exactly what bricked .135.
#
# The proven SD build (buildroot/output/images/sd_card/dcentos-sd.its) wraps
# this same kernel as a FIT. Here we wrap it into a NAND-boot FIT that mirrors
# that recipe MINUS the ramdisk node (NAND rootfs comes from the UBI volume,
# not an initramfs) — kernel + S9 DTB, load/entry 0x8000 — so the manual
# mkimage step that produced nand-kernel-fit-118 is never needed again.
#
# Idempotent: if the located kernel is ALREADY a FIT/uImage (e.g. a future
# extraction or a pre-wrapped artifact), we use it as-is.
case "$BOARD_NAME" in
    am1-s9)
        if kernel_is_bootm_ready "$KERNEL"; then
            info "Kernel '$(basename "$KERNEL")' is already a bootable container (magic=$(file_magic_hex "$KERNEL")) — using as-is."
        else
            info "Kernel '$(basename "$KERNEL")' is a bare zImage (magic=$(file_magic_hex "$KERNEL")) — wrapping into a bootable FIT (kernel + S9 DTB, no ramdisk)..."
            FIT_DTB="$EXTRACTIONS_DIR/s9_devicetree.dtb"
            # Wrapping reads input images without mutating their directory.
            # A private unique root also prevents an old FIT/DTB from being
            # reused after any failed staging operation.
            ensure_nand_fit_workspace || error "Could not allocate FIT wrapping scratch space."
            FIT_KERNEL=$(build_nand_kernel_fit \
                "$KERNEL" \
                "$FIT_DTB" \
                "$FIT_WORKDIR" \
                "DCENT_OS $BOARD_NAME NAND kernel (Linux 4.4.92 BraiinsOS + S9 DTB, no ramdisk)") \
                || error "NAND FIT wrapping failed; refusing to package."
            KERNEL="$FIT_KERNEL"
            info "  Wrapped FIT kernel: $KERNEL (magic=$(file_magic_hex "$KERNEL"))"
        fi
        ;;
    *)
        # No other board reaches this builder (the case statement above only
        # accepts am1-s9), but fail closed rather than silently
        # shipping an unvalidated kernel container if that ever changes.
        kernel_is_bootm_ready "$KERNEL" \
            || error "Kernel for board '$BOARD_NAME' is not a bootable FIT/uImage (magic=$(file_magic_hex "$KERNEL")) and no FIT-wrap recipe is defined for it."
        ;;
esac

ROOTFS_SIZE=$(stat -c%s "$ROOTFS" 2>/dev/null || stat -f%z "$ROOTFS" 2>/dev/null)
KERNEL_SIZE=$(stat -c%s "$KERNEL" 2>/dev/null || stat -f%z "$KERNEL" 2>/dev/null)

# Route-scoped geometry admission (AM1-A Drop-1; owner adjudication
#
# Option A, ratified 2026-09-15). The AM1_S9 windows in
# scripts/lib/sysupgrade_zynq_geometry.sh are the live-sysupgrade (self-update)
# volume plan — evidence-backed, operator-ratified hardware truth this script
# must not widen or reinterpret. Payloads that FIT keep exactly the historical
# dual-route package. A payload that EXCEEDS its window no longer kills the
# producer (Drop-1 scoping): the package is still built for the FIRST-INSTALL
# route — the stock two-reboot installer transaction, which is self-validating
# against the real stock NAND layout — and its MANIFEST must then carry the
# typed first-install-only contract that explicitly DENIES self-update
# (toolbox.install_mode=first_install_only + update_command=null, enforced
# below through dcent_require_toolbox_{install,update}_contract). The
# on-device self-update path independently refuses an oversized rootfs before
# any NAND write (br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin/
# sysupgrade: dcent_zynq_geometry_require_payload_fit on rootfs+kernel), so
# the denial is fail-closed on both the host and the target.
AM1_S9_SELF_UPDATE_FITS=1
AM1_S9_WINDOW_OVERSIZED_NOTES=""
if ! AM1_S9_ROOTFS_FIT=$(dcent_zynq_geometry_require_storage_payload_fit "$BOARD_NAME" "$S9_STORAGE_PROFILE" rootfs "$ROOTFS_SIZE" 2>&1); then
    AM1_S9_SELF_UPDATE_FITS=0
    AM1_S9_WINDOW_OVERSIZED_NOTES="$AM1_S9_WINDOW_OVERSIZED_NOTES$AM1_S9_ROOTFS_FIT
"
fi
if ! AM1_S9_KERNEL_FIT=$(dcent_zynq_geometry_require_storage_payload_fit "$BOARD_NAME" "$S9_STORAGE_PROFILE" kernel "$KERNEL_SIZE" 2>&1); then
    AM1_S9_SELF_UPDATE_FITS=0
    AM1_S9_WINDOW_OVERSIZED_NOTES="$AM1_S9_WINDOW_OVERSIZED_NOTES$AM1_S9_KERNEL_FIT
"
fi
if [ "$S9_STORAGE_PROFILE" = am1-s9-stock95-v1 ] && [ "$AM1_S9_SELF_UPDATE_FITS" = 0 ]; then
    error "stock95 package exceeds its explicit 8MiB/20MiB payload capacities"
fi
if [ "$AM1_S9_SELF_UPDATE_FITS" -eq 0 ]; then
    warn "am1-s9 payload exceeds the live-sysupgrade (self-update) window;"
    warn "the measured refusal(s) from the canonical geometry helper:"
    printf '%s' "$AM1_S9_WINDOW_OVERSIZED_NOTES" | sed 's/^/  [WARN] /' >&2
    warn "Drop-1 scoping (adjudication Option A, 2026-09-15): this package is"
    warn "built FIRST-INSTALL-ONLY; the live-sysupgrade artifact is deferred to"
    warn "Drop-2 (rootfs trims land meanwhile). The manifest will carry the"
    warn "typed self-update denial contract toolbox.install_mode=first_install_only."
else
    info "am1-s9 kernel+rootfs fit the live-sysupgrade windows; dual-route"
    info "(first-install and self-update) package contract retained."
fi

info "Kernel: $(basename "$KERNEL") ($((KERNEL_SIZE / 1024)) KB)"
info "Rootfs: $(basename "$ROOTFS") ($((ROOTFS_SIZE / 1024)) KB)"
info "Board:  $BOARD_NAME"
info "Version: $PACKAGE_VERSION (${PACKAGE_VERSION_SOURCE:-DCENT_PACKAGE_VERSION})"
info "Status: $PACKAGE_STATUS"

# =============================================================================
# Build Sysupgrade Tar
# =============================================================================

header "Building Sysupgrade Package"

# Create temp directory with sysupgrade structure
STAGING=$(mktemp -d)
SYSUPGRADE_SUBDIR="sysupgrade-$BOARD_NAME"
ARTIFACT_FILENAME=${OUTPUT_FILE##*/}
case "$ARTIFACT_FILENAME" in
    ""|"."|".."|*..*|*[!A-Za-z0-9._-]*)
        error "Output artifact basename '$ARTIFACT_FILENAME' is unsafe for manifest install metadata."
        ;;
esac
SYSUPGRADE_DIR="$STAGING/$SYSUPGRADE_SUBDIR"
mkdir -p "$SYSUPGRADE_DIR"

# Typed operator-route contract derived from the route-scoped geometry
# admission above. Fitting payloads keep the historical dual-route
# (target_sysupgrade) contract byte-for-byte in behavior; oversized payloads
# carry the explicit first-install-only self-update denial.
S9_TOOLBOX_INSTALL_COMMAND="dcent install <ip> -f $ARTIFACT_FILENAME"
if [ "$AM1_S9_SELF_UPDATE_FITS" -eq 1 ]; then
    S9_TOOLBOX_INSTALL_MODE=target_sysupgrade
    S9_TOOLBOX_UPDATE_COMMAND_PLAIN="$S9_TOOLBOX_INSTALL_COMMAND"
    S9_TOOLBOX_UPDATE_COMMAND_JSON="\"$S9_TOOLBOX_INSTALL_COMMAND\""
    S9_REQUIRES_INACTIVE_SLOT=true
else
    S9_TOOLBOX_INSTALL_MODE=first_install_only
    S9_TOOLBOX_UPDATE_COMMAND_PLAIN=""
    S9_TOOLBOX_UPDATE_COMMAND_JSON=null
    S9_REQUIRES_INACTIVE_SLOT=false
    # First-install capacity admission (merge-critic follow-up, both
    # critics): the first-install route is the stock two-reboot transaction,
    # whose phase-2 creates HARD-SIZED UBI volumes (kernel -s 8MiB, rootfs
    # -s 20MiB — stage1_builder.py:640/:642). A payload beyond those would
    # only fail at ubiupdatevol INSIDE phase 2 (after the phase-1 flash +
    # reboot), aborting mid-transaction. Refuse at seal time: an over-window
    # AND over-capacity payload has no installable route at all.
    if ! AM1_S9_FIRST_INSTALL_CAPACITY_FIT=$(dcent_am1_s9_require_first_install_capacity "$KERNEL_SIZE" "$ROOTFS_SIZE" 2>&1); then
        printf '%s\n' "$AM1_S9_FIRST_INSTALL_CAPACITY_FIT" | sed 's/^/  [ERROR] /' >&2
        error "am1-s9 payload exceeds BOTH the live-sysupgrade window and the first-install stock-transaction capacity (scripts/lib/am1_s9_first_install_capacity.sh) — no installable route; refusing to seal"
    fi
fi
# Fail-closed adversarial guard: a package that CLAIMS the self-update route
# (any mode other than first_install_only) while a payload exceeds the
# live-sysupgrade window must never be packaged.
if [ "$S9_TOOLBOX_INSTALL_MODE" != "first_install_only" ] && [ "$AM1_S9_SELF_UPDATE_FITS" -eq 0 ]; then
    error "am1-s9 package would claim the self-update route (install_mode=$S9_TOOLBOX_INSTALL_MODE) while a payload exceeds the live-sysupgrade window — refusing to seal a self-update contract for an oversized package"
fi
# The emitted contract must satisfy the same shared typed-contract machinery
# every other producer's MANIFEST is held to (scripts/lib/sysupgrade_package_common.sh).
dcent_require_toolbox_install_contract "$S9_TOOLBOX_INSTALL_COMMAND" "$S9_TOOLBOX_INSTALL_MODE" \
    || error "am1-s9 toolbox install contract is not admissible (mode=$S9_TOOLBOX_INSTALL_MODE)"
dcent_require_toolbox_update_contract "$S9_TOOLBOX_UPDATE_COMMAND_PLAIN" "$S9_TOOLBOX_INSTALL_MODE" \
    || error "am1-s9 toolbox update contract is not admissible (mode=$S9_TOOLBOX_INSTALL_MODE)"
info "Toolbox route contract: install_mode=$S9_TOOLBOX_INSTALL_MODE"

# Copy kernel and rootfs with expected names
cp "$KERNEL" "$SYSUPGRADE_DIR/kernel"
cp "$ROOTFS" "$SYSUPGRADE_DIR/root"

# Inspect the bytes that will be signed, including --images-dir inputs. A
# buildroot/output/target check can inspect an unrelated build or silently
# disappear when only the completed images were retained. A mismatched version
# installs successfully but can never satisfy the host's expected-version proof.
python3 "$SCRIPT_DIR/lib/rootfs_package_version.py" \
    --rootfs "$SYSUPGRADE_DIR/root" --version "$PACKAGE_VERSION" || \
    error "Package version does not match the actual packaged runtime; refusing to seal"

S9_STORAGE_FIELDS=""
if [ "$S9_STORAGE_PROFILE" = am1-s9-stock95-v1 ]; then
    S9_RECOVERY_ARGS=()
    if [ -n "$S9_STOCK95_RECOVERY" ]; then
        S9_RECOVERY_ARGS=(--recovery-fit "$S9_STOCK95_RECOVERY")
    fi
    S9_ARTIFACTS_JSON=$(python3 "$SCRIPT_DIR/build_stock95_capsule.py" \
        --output "$SYSUPGRADE_DIR/stock95-updater.tar" --fpga "$S9_STOCK95_FPGA" \
        --compiler "$S9_CAPSULE_COMPILER" --epoch "$SOURCE_DATE_EPOCH" \
        "${S9_RECOVERY_ARGS[@]}" \
        --build-receipt "$STAGING/stock95-runtime-build.json") || error "stock95 owner/artifact sealing failed"
    S9_TARGET_RUNTIME=$(python3 "$SCRIPT_DIR/lib/stock95_target_runtime.py" \
        --rootfs "$ROOTFS" --capsule "$SYSUPGRADE_DIR/stock95-updater.tar" \
        --pubkey "${DCENT_RELEASE_ANCHOR_FILE:-$VERIFY_PUBKEY}" --s99 "$FIRMWARE_DIR/br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S99upgrade" \
        --build-receipt "$STAGING/stock95-runtime-build.json") || error "stock95 target source/runtime/key admission failed"
    S9_STORAGE_FIELDS='"storage_profile": "am1-s9-stock95-v1",
  "initialize_inactive": true,
  "artifacts": '"$S9_ARTIFACTS_JSON"',
  "target_runtime": '"$S9_TARGET_RUNTIME"','
else
    # Ordinary S9 OTA staging must never carry stock95 companions.
    for forbidden_stock95 in stock95-updater.tar system.bit.gz recovery.itb; do
        [ ! -e "$SYSUPGRADE_DIR/$forbidden_stock95" ] || error "ordinary legacy OTA staging forbids stock95 companion $forbidden_stock95"
    done
fi

# Brick-safety gate: the staged kernel member MUST be a bootm-ready container
# (FIT d00dfeed or legacy uImage 27051956). A bare zImage here is the .135
# brick. This is the last line of defense before the tar is sealed.
kernel_is_bootm_ready "$SYSUPGRADE_DIR/kernel" \
    || error "Staged sysupgrade kernel is not bootm-ready (magic=$(file_magic_hex "$SYSUPGRADE_DIR/kernel")). A bare zImage WILL brick the unit — refusing to package."
info "Kernel member is bootm-ready (magic=$(file_magic_hex "$SYSUPGRADE_DIR/kernel"))."

KERNEL_SHA256=$(sha256sum "$SYSUPGRADE_DIR/kernel" | awk '{print $1}')
ROOTFS_SHA256=$(sha256sum "$SYSUPGRADE_DIR/root" | awk '{print $1}')

info "Staging directory:"
info "  $SYSUPGRADE_SUBDIR/"
info "    kernel  ($((KERNEL_SIZE / 1024)) KB)"
info "    root    ($((ROOTFS_SIZE / 1024)) KB)"

# Create metadata file (some OpenWrt builds check this)
cat > "$SYSUPGRADE_DIR/METADATA" << EOF
DCENT_OS
D-Central Technologies
Build: $CANONICAL_BUILD_TIME
Board: $BOARD_NAME
Kernel: BraiinsOS 4.4.x (preserved)
Rootfs: DCENTos (Buildroot)
EOF

METADATA_SIZE=$(stat -c%s "$SYSUPGRADE_DIR/METADATA" 2>/dev/null || stat -f%z "$SYSUPGRADE_DIR/METADATA" 2>/dev/null)
METADATA_SHA256=$(sha256sum "$SYSUPGRADE_DIR/METADATA" | awk '{print $1}')

if [ -n "$SIGNING_KEY" ] || [ "$drop2_prepare" = 1 ]; then
    require_canonical_authority_status
    MANIFEST_PROFILE="dcentos.sysupgrade-authority/v1"
else
    require_canonical_unsigned_lab_status
    MANIFEST_PROFILE="dcentos.sysupgrade-unsigned-lab/v1"
fi

cat > "$SYSUPGRADE_DIR/SHA256SUMS" << EOF
$KERNEL_SHA256  kernel
$ROOTFS_SHA256  root
$METADATA_SHA256  METADATA
EOF

cat > "$SYSUPGRADE_DIR/MANIFEST.json" << EOF
{
  "schema": 1,
  "manifest_profile": "$MANIFEST_PROFILE",
  "product": "DCENT_OS",
  "family": "antminer",
  "package_type": "sysupgrade",
  "installable": true,
  "artifact_maturity": "experimental",
  "board_family": "$BOARD_FAMILY",
  "board": "$BOARD_NAME",
  "board_target": "$BOARD_NAME",
  "version": "$PACKAGE_VERSION",
  "created_at_utc": "$DCENT_CREATED_AT_UTC",
  "status": "$PACKAGE_STATUS",
  "provenance": {
    "source_commit": "$DCENT_SOURCE_COMMIT",
    "source_tree_state": "$DCENT_SOURCE_TREE_STATE",
    "source_date_epoch": $SOURCE_DATE_EPOCH,
    "source_commit_epoch": $DCENT_SOURCE_COMMIT_EPOCH,
    "build_target": "$DCENT_BUILD_TARGET",
    "build_arch": "$DCENT_BUILD_ARCH",
    "toolchain_id": "$DCENT_TOOLCHAIN_ID"
  },
  "payloads": {
    "kernel": {
      "path": "$SYSUPGRADE_SUBDIR/kernel",
      "size": $KERNEL_SIZE,
      "sha256": "$KERNEL_SHA256"
    },
    "rootfs": {
      "path": "$SYSUPGRADE_SUBDIR/root",
      "size": $ROOTFS_SIZE,
      "sha256": "$ROOTFS_SHA256"
    },
    "metadata": {
      "path": "$SYSUPGRADE_SUBDIR/METADATA",
      "size": $METADATA_SIZE,
      "sha256": "$METADATA_SHA256"
    }
  },
  $S9_STORAGE_FIELDS
  "toolbox": {
    "install_command": "dcent install <ip> -f $ARTIFACT_FILENAME",
    "update_command": $S9_TOOLBOX_UPDATE_COMMAND_JSON,
    "upload_endpoint": null,
    "board_target_header": null,
    "requires_inactive_slot": $S9_REQUIRES_INACTIVE_SLOT,
    "install_mode": "$S9_TOOLBOX_INSTALL_MODE"
  }
}
EOF

SIGNED_PACKAGE=false
if [ -n "$SIGNING_KEY" ] || [ "$drop2_prepare" = 1 ]; then
    command -v openssl >/dev/null 2>&1 || error "openssl is required to sign MANIFEST.json"
    [ "$drop2_prepare" = 1 ] || [ -f "$SIGNING_KEY" ] || error "Signing key not found: $SIGNING_KEY"
    if [ -n "$VERIFY_PUBKEY" ]; then
        [ -f "$VERIFY_PUBKEY" ] || error "Verification public key not found: $VERIFY_PUBKEY"
        PACKAGE_PUBKEY="$VERIFY_PUBKEY"
    else
        error "Release-root signing requires --verify-pubkey or DCENT_RELEASE_PUBKEY_FILE; the package must never derive its trust root from the signing key."
    fi
    cp "$PACKAGE_PUBKEY" "$SYSUPGRADE_DIR/release_ed25519.pub"
    PACKAGE_PUBKEY_SIZE=$(stat -c%s "$SYSUPGRADE_DIR/release_ed25519.pub" 2>/dev/null || stat -f%z "$SYSUPGRADE_DIR/release_ed25519.pub" 2>/dev/null)
    PACKAGE_PUBKEY_HASH=$(sha256sum "$SYSUPGRADE_DIR/release_ed25519.pub" | awk '{print $1}')
    printf '%s  %s\n' "$PACKAGE_PUBKEY_HASH" "release_ed25519.pub" >> "$SYSUPGRADE_DIR/SHA256SUMS"

    cat > "$SYSUPGRADE_DIR/MANIFEST.json" << EOF
{
  "schema": 1,
  "manifest_profile": "dcentos.sysupgrade-authority/v1",
  "product": "DCENT_OS",
  "family": "antminer",
  "package_type": "sysupgrade",
  "installable": true,
  "artifact_maturity": "experimental",
  "board_family": "$BOARD_FAMILY",
  "board": "$BOARD_NAME",
  "board_target": "$BOARD_NAME",
  "version": "$PACKAGE_VERSION",
  "created_at_utc": "$DCENT_CREATED_AT_UTC",
  "status": "$PACKAGE_STATUS",
  "provenance": {
    "source_commit": "$DCENT_SOURCE_COMMIT",
    "source_tree_state": "$DCENT_SOURCE_TREE_STATE",
    "source_date_epoch": $SOURCE_DATE_EPOCH,
    "source_commit_epoch": $DCENT_SOURCE_COMMIT_EPOCH,
    "build_target": "$DCENT_BUILD_TARGET",
    "build_arch": "$DCENT_BUILD_ARCH",
    "toolchain_id": "$DCENT_TOOLCHAIN_ID"
  },
  "payloads": {
    "kernel": {
      "path": "$SYSUPGRADE_SUBDIR/kernel",
      "size": $KERNEL_SIZE,
      "sha256": "$KERNEL_SHA256"
    },
    "rootfs": {
      "path": "$SYSUPGRADE_SUBDIR/root",
      "size": $ROOTFS_SIZE,
      "sha256": "$ROOTFS_SHA256"
    },
    "metadata": {
      "path": "$SYSUPGRADE_SUBDIR/METADATA",
      "size": $METADATA_SIZE,
      "sha256": "$METADATA_SHA256"
    },
    "verification_key": {
      "path": "$SYSUPGRADE_SUBDIR/release_ed25519.pub",
      "size": $PACKAGE_PUBKEY_SIZE,
      "sha256": "$PACKAGE_PUBKEY_HASH"
    }
  },
  $S9_STORAGE_FIELDS
  "toolbox": {
    "install_command": "dcent install <ip> -f $ARTIFACT_FILENAME",
    "update_command": $S9_TOOLBOX_UPDATE_COMMAND_JSON,
    "upload_endpoint": null,
    "board_target_header": null,
    "requires_inactive_slot": $S9_REQUIRES_INACTIVE_SLOT,
    "install_mode": "$S9_TOOLBOX_INSTALL_MODE"
  }
}
EOF
    if [ "$drop2_prepare" = 1 ]; then
        dcent_release_run_python "$SCRIPT_DIR/drop2_build_inputs.py" package "$BOARD_NAME" "$SYSUPGRADE_DIR" ||
            error "S9 unsigned post-image capture failed"
        exit 0
    fi
    [ -f "$SCRIPT_DIR/sign_release_artifact.py" ] \
        || error "Exact release artifact signer is missing: $SCRIPT_DIR/sign_release_artifact.py"
    dcent_release_run_python "$SCRIPT_DIR/sign_release_artifact.py" \
        "$SYSUPGRADE_DIR/MANIFEST.json" \
        --key "$SIGNING_KEY" \
        --pubkey "$SYSUPGRADE_DIR/release_ed25519.pub" \
        --output-sig "$SYSUPGRADE_DIR/MANIFEST.sig" >/dev/null \
        || error "Failed to sign exact MANIFEST.json bytes"
    SIGNED_PACKAGE=true
    info "Signed MANIFEST.json -> MANIFEST.sig"
    info "Embedded release_ed25519.pub (sha256: $PACKAGE_PUBKEY_HASH)"
else
    require_canonical_unsigned_lab_status
    for forbidden_leaf in MANIFEST.sig release_ed25519.pub; do
        [ ! -e "$SYSUPGRADE_DIR/$forbidden_leaf" ] \
            || error "Unsigned lab package contains forbidden $forbidden_leaf."
    done
    if grep -Eq '"(verification_key|ota_intermediate_cert|ota_revoked_intermediates)"[[:space:]]*:' "$SYSUPGRADE_DIR/MANIFEST.json"; then
        error "Unsigned lab manifest contains forbidden authority material."
    fi
    warn "No signing key configured — package is unsigned and lab-only."
fi

# Build the tar archive
# OpenWrt sysupgrade expects a plain tar (no compression) with the
# sysupgrade-<board>/ directory at the top level.
info "Creating sysupgrade tar..."
dcent_create_deterministic_tar \
    "$OUTPUT_FILE" "$STAGING" "$SYSUPGRADE_SUBDIR" \
    "$SCRIPT_DIR/release_envelope_archive.py"
dcent_sysupgrade_archive_admit "$OUTPUT_FILE" "${SYSUPGRADE_SUBDIR#sysupgrade-}" "$STAGING" \
    || error "Generated package failed canonical archive admission"

# Cleanup staging
rm -rf "$STAGING"

OUTPUT_SIZE=$(stat -c%s "$OUTPUT_FILE" 2>/dev/null || stat -f%z "$OUTPUT_FILE" 2>/dev/null)
info "Output: $OUTPUT_FILE"
info "Size:   $((OUTPUT_SIZE / 1024)) KB ($OUTPUT_SIZE bytes)"

# Verify tar contents
info "Verifying tar contents..."
tar tf "$OUTPUT_FILE" | while read -r line; do
    echo "  $line"
done

# Drain the complete listing: grep -q can close its pipe after an early
# match, making tar die with SIGPIPE under pipefail despite a valid archive.
tar tf "$OUTPUT_FILE" | grep -Fx "$SYSUPGRADE_SUBDIR/MANIFEST.json" >/dev/null || \
    error "Manifest missing from sysupgrade tar"
if $SIGNED_PACKAGE; then
    tar tf "$OUTPUT_FILE" | grep -Fx "$SYSUPGRADE_SUBDIR/MANIFEST.sig" >/dev/null || \
        error "Signature missing from signed sysupgrade tar"
    tar tf "$OUTPUT_FILE" | grep -Fx "$SYSUPGRADE_SUBDIR/release_ed25519.pub" >/dev/null || \
        error "Verification key missing from signed sysupgrade tar"
fi

# Generate checksums
SHA256=$(sha256sum "$OUTPUT_FILE" | awk '{print $1}')
MD5=$(md5sum "$OUTPUT_FILE" | awk '{print $1}')
info "SHA256: $SHA256"
info "MD5:    $MD5"

# =============================================================================
# Upload and Flash (Optional)
# =============================================================================

if [ -n "$UPLOAD_IP" ]; then
    header "Uploading to $UPLOAD_IP"

    # AM1-A Drop-1 route scoping: --upload drives the LIVE sysupgrade rail
    # (stage on /data + target sysupgrade), which the first-install-only
    # contract explicitly denies. Refuse host-side; the on-device sysupgrade
    # would refuse the over-window rootfs independently, but the packager
    # must not even offer this rail for such a package.
    if [ "$S9_TOOLBOX_INSTALL_MODE" = "first_install_only" ]; then
        error "Refusing --upload of a first-install-only package: the live sysupgrade rail is the self-update route this package's manifest explicitly denies (Drop-1 scoping, adjudication Option A). Install from stock via the toolbox first-install route instead."
    fi

    SSH_OPTS="-o StrictHostKeyChecking=no -o ConnectTimeout=10"
    SSH_CMD="ssh $SSH_OPTS root@$UPLOAD_IP"
    SCP_CMD="scp -O $SSH_OPTS"

    # Test connection
    info "Testing SSH connection..."
    $SSH_CMD "echo OK" >/dev/null 2>&1 || \
        error "Cannot SSH to root@$UPLOAD_IP (BraiinsOS default: empty password)"

    # Verify it's BraiinsOS
    FW_TYPE=$($SSH_CMD "
        if [ -f /etc/bos_version ]; then echo braiinsos;
        elif [ -f /etc/dcentos-version ]; then echo dcentos;
        else echo unknown; fi
    " 2>/dev/null)

    if [ "$FW_TYPE" != "braiinsos" ]; then
        error "Target does not appear to be running BraiinsOS (detected: $FW_TYPE). This sysupgrade packager only supports the validated BraiinsOS sysupgrade path."
    fi

    REMOTE_INFO=$($SSH_CMD '
        MODEL="$(cat /config/CONF_MINER_TYPE 2>/dev/null || echo)"
        HWID="$(cat /config/CONF_HARDWARE_ID 2>/dev/null || echo)"
        SOC="$(cat /sys/devices/soc0/soc_id 2>/dev/null || echo unknown)"
        UIO_COUNT=$(find /sys/class/uio -maxdepth 1 -name "uio*" 2>/dev/null | wc -l)
        echo "MODEL=$MODEL"
        echo "HWID=$HWID"
        echo "SOC=$SOC"
        echo "UIO_COUNT=$UIO_COUNT"
    ' 2>/dev/null) || true
    eval "$REMOTE_INFO" 2>/dev/null || true
    MODEL_LC=$(printf '%s' "${MODEL:-}" | tr '[:upper:]' '[:lower:]')
    HWID_LC=$(printf '%s' "${HWID:-}" | tr '[:upper:]' '[:lower:]')
    case "$BOARD_NAME" in
        am1-s9)
            if [[ "$MODEL_LC" != *"s9"* ]] && [[ "$HWID_LC" != *"am1"* ]] && [ "${UIO_COUNT:-0}" -gt 16 ]; then
                error "Remote target does not look like validated am1-s9 hardware (model=${MODEL:-unknown}, hwid=${HWID:-unknown}, uio=${UIO_COUNT:-0})."
            fi
            ;;
    esac

    if ! $SIGNED_PACKAGE && ! $ALLOW_UNSIGNED_UPLOAD; then
        error "Refusing live upload of an unsigned package. Re-run with --signing-key <pem> or --allow-unsigned-upload for a controlled lab workflow."
    fi

    if $SIGNED_PACKAGE; then
        REMOTE_OPENSSL=$($SSH_CMD "command -v openssl >/dev/null 2>&1 && echo yes || echo no" 2>/dev/null)
        [ "$REMOTE_OPENSSL" = "yes" ] || error "Remote target is missing openssl, so it cannot verify MANIFEST.sig. Rebuild the image with the release verifier first."
        REMOTE_RELEASE_KEY=$($SSH_CMD "[ -f /etc/dcentos/release_ed25519.pub ] && echo yes || echo no" 2>/dev/null)
        [ "$REMOTE_RELEASE_KEY" = "yes" ] || error "Remote target is missing /etc/dcentos/release_ed25519.pub. Rebuild the image with DCENT_RELEASE_PUBKEY_FILE first."
    fi

    # /data free-space preflight — sysupgrade tarballs (~22 MB) plus the
    # extracted squashfs blow the 64 MB tmpfs at /tmp on S9. Stage on /data
    # (per-slot UBI, ~120-500 MB free typically) instead. Refuse upload if
    # /data is missing, not writable, or under 50 MB free.
    info "Checking /data free space (sysupgrade tarball + extraction)..."
    DATA_FREE_KB=$($SSH_CMD "df -Pk /data 2>/dev/null | awk 'NR==2 {print \$4}'" 2>/dev/null) || DATA_FREE_KB=""
    if [ -z "$DATA_FREE_KB" ] || ! printf '%s' "$DATA_FREE_KB" | grep -Eq '^[0-9]+$'; then
        error "Could not determine /data free space on $UPLOAD_IP. /data is required for sysupgrade staging."
    fi
    info "  /data free: $((DATA_FREE_KB / 1024)) MB"
    if [ "$DATA_FREE_KB" -lt 51200 ]; then
        error "/data has only $((DATA_FREE_KB / 1024)) MB free; need at least 50 MB for sysupgrade staging. Clear /data/dcentos-sysupgrade.tar or other staged artifacts first."
    fi
    DATA_WRITABLE=$($SSH_CMD "touch /data/.dcent_stage_check 2>/dev/null && rm -f /data/.dcent_stage_check && echo yes || echo no" 2>/dev/null)
    if [ "$DATA_WRITABLE" != "yes" ]; then
        error "/data is not writable on $UPLOAD_IP. sysupgrade staging requires a writable /data."
    fi

    # Upload to /data (NOT /tmp) —.
    info "Uploading sysupgrade package ($((OUTPUT_SIZE / 1024)) KB) to /data..."
    $SCP_CMD "$OUTPUT_FILE" "root@$UPLOAD_IP:/data/dcentos-sysupgrade.tar"

    # Verify upload
    REMOTE_SIZE=$($SSH_CMD "stat -c%s /data/dcentos-sysupgrade.tar 2>/dev/null || echo 0" 2>/dev/null)
    if [ "$REMOTE_SIZE" != "$OUTPUT_SIZE" ]; then
        error "Upload size mismatch! Local: $OUTPUT_SIZE, Remote: $REMOTE_SIZE"
    fi
    info "Upload size verified."

    # Check if sysupgrade exists
    HAS_SYSUPGRADE=$($SSH_CMD "command -v sysupgrade >/dev/null 2>&1 && echo yes || echo no" 2>/dev/null)

    if [ "$HAS_SYSUPGRADE" = "yes" ]; then
        info "Running target-side sysupgrade verification..."
        $SSH_CMD "sysupgrade --test /data/dcentos-sysupgrade.tar" >/dev/null 2>&1 || \
            error "Target-side sysupgrade verification failed. Refusing to request sysupgrade."

        echo ""
        echo -e "${YELLOW}${BOLD}Ready to request sysupgrade on the validated S9/BraiinsOS path.${NC}"
        echo ""
        echo "This will:"
        echo "  1. Stop bosminer"
        echo "  2. Ask the target sysupgrade flow to stage/write the inactive firmware slot"
        echo "  3. Request reboot into the staged DCENTos image"
        echo ""
        echo "BraiinsOS settings are intentionally NOT carried across this one-time"
        echo "vendor transition (foreign config would be unpacked into the Buildroot"
        echo "DCENT_OS rootfs where nothing consumes it); after this transition,"
        echo "DCENT->DCENT updates preserve operator settings — see the preserve"
        echo "list in this script's post-build summary."
        echo ""
        echo -e "${RED}The miner will be unreachable during sysupgrade/reboot (~2 minutes).${NC}"
        echo ""

        read -p "Start sysupgrade now? (yes/no): " FLASH
        if [ "$FLASH" = "yes" ]; then
            info "Stopping bosminer..."
            $SSH_CMD "killall bosminer 2>/dev/null; sleep 1" 2>/dev/null || true

            info "Requesting sysupgrade (this will disconnect SSH)..."
            # sysupgrade -n = no config preservation across the ONE-TIME
            # BraiinsOS -> DCENT_OS vendor transition.
            #
            # EA-01 adjudication (adversarial campaign 2026-11-03): this
            # leg is verified-BraiinsOS-only (FW_TYPE check above), so the
            # RUNNING sysupgrade is BraiinsOS's OpenWrt-style one; -n
            # prevents foreign BraiinsOS config (OpenWrt /etc/config,
            # bosminer settings) being packed into sysupgrade.tgz and
            # unpacked into the Buildroot DCENT_OS rootfs where nothing
            # consumes it. It is NOT a settings-discard on DCENT updates:
            # the DCENT am1-s9 writer (/usr/sbin/sysupgrade in the S9
            # rootfs overlay) preserves operator settings unconditionally
            # via the dcent_persist_* contract and REFUSES -n outright
            # ("Unknown option: -n"). Do not copy this -n onto the
            # DCENT->DCENT self-update path.
            $SSH_CMD "sysupgrade -n /data/dcentos-sysupgrade.tar" 2>/dev/null || true

            echo ""
            info "Sysupgrade initiated. The miner will reboot automatically."
            info "Wait ~120 seconds, then reconnect:"
            echo ""
            echo -e "  ${GREEN}ssh root@$UPLOAD_IP${NC}  (bootstrap password: ${BOLD}dcentral${NC})"
            echo "  Then open http://$UPLOAD_IP/ and set the dashboard owner password."
            echo ""

            sleep 120
            # Try connecting
            for i in 1 2 3; do
                RESULT=$(ssh $SSH_OPTS -o ConnectTimeout=5 root@$UPLOAD_IP \
                    "echo ALIVE; cat /etc/dcentos-version 2>/dev/null" 2>/dev/null) || true
                if echo "$RESULT" | grep -q "ALIVE"; then
                    echo ""
                    echo -e "${GREEN}${BOLD}=== MANAGEMENT REACHABLE ===${NC}"
                    echo "Target answered SSH after the sysupgrade request."
                    echo "$RESULT"
                    echo "Management reachability only; package version, rollback commitment, and mining are not proven here."
                    exit 0
                fi
                echo "  Retry $i/3... (waiting 15s)"
                sleep 15
            done

            warn "Could not confirm management reachability. The target may still be booting."
        fi
    else
        warn "sysupgrade command not found on target. Refusing to print unsafe manual active-slot flash commands."
        echo ""
        echo "Install/update a target that already provides /usr/sbin/sysupgrade,"
        echo "or use an SD-card migration path that preserves A/B slot safety."
    fi
fi

# =============================================================================
# Summary
# =============================================================================

if [ -z "$UPLOAD_IP" ]; then
    header "Package Ready"

    echo ""
    echo -e "${BOLD}Output:${NC} $OUTPUT_FILE ($((OUTPUT_SIZE / 1024)) KB)"
    echo -e "${BOLD}Integrity:${NC} MANIFEST.json + SHA256SUMS embedded in package"
    echo ""
    if [ "$S9_TOOLBOX_INSTALL_MODE" = "first_install_only" ]; then
        echo -e "${YELLOW}${BOLD}Drop-1 FIRST-INSTALL-ONLY package${NC} (install_mode=first_install_only)"
        echo ""
        echo "  A payload exceeds the live-sysupgrade (self-update) window, so this"
        echo "  package's manifest explicitly DENIES the self-update route"
        echo "  (owner adjudication Option A, 2026-09-15:"
        echo "  docs/dev/2026-09-13-dcentos-full-line-beta-army/owner-adjudications/AM1_S9_ROOTFS_WINDOW_ADJUDICATION.md)."
        echo "  The live-sysupgrade artifact is deferred to Drop-2."
        echo ""
        echo "  Permitted install route (stock unit, two-reboot transaction):"
        echo "    1. Toolbox first-install leg / stock installer:"
        echo "       dcent install <miner_ip> -f $(basename "$OUTPUT_FILE")"
        echo ""
        echo "  REFUSED for this package (manifest carries the typed denial):"
        echo "    - sysupgrade onto an already-converted unit (SSH or web UI)"
        echo "    - toolbox/OTA update flows (update_command is null)"
        echo ""
    else
        echo -e "${BOLD}Installation methods:${NC}"
        echo ""
        echo "  1. This script with --upload (S9 / am1-s9 only):"
        echo "     $(basename "$0") --upload <miner_ip>"
        echo ""
        echo "  2. SSH + sysupgrade, settings preserved by default"
        echo "     (stage on /data — /tmp is 64 MB tmpfs on S9):"
        echo "     scp -O $OUTPUT_FILE root@<miner_ip>:/data/"
        echo "     ssh root@<miner_ip> 'sysupgrade /data/$(basename "$OUTPUT_FILE")'"
        echo ""
        echo "     Do NOT pass -n: the DCENT am1-s9 sysupgrade preserves"
        echo "     operator settings on every update and REFUSES -n with"
        echo "     'Unknown option: -n' (there is no discard mode)."
        echo ""
        echo "     PRESERVE LIST (am1-s9 self-update; carried across by the"
        echo "     on-target dcent_persist_* contract, verified after staging):"
        echo "       /data/keys            SSH host keys + authorized_keys +"
        echo "                             entropy seed (seed itself rotates)"
        echo "       /data/config          miner configuration"
        echo "       /data/profiles        tuning profiles"
        echo "       /data/dcent           dashboard auth.json + authorized_keys"
        echo "       /data/network         network configuration"
        echo "       /data/vendor-first-install   first-install bookkeeping"
        echo "       /data/dcentrald.toml  daemon configuration"
        echo "       /data/dcentos-compat compatibility state"
        echo ""
        echo "     Clean slate (opt-OUT, advanced): there is no -n on the"
        echo "     DCENT writer — reset settings from the dashboard/API after"
        echo "     the update, or move the listed /data entries aside BEFORE"
        echo "     updating (a bare /data wipe loses the rollback identity)."
        echo ""
        echo "  3. BraiinsOS Web UI compatibility upload (one-time vendor"
        echo "     transition, BraiinsOS -> DCENT_OS):"
        echo "     Open http://<miner_ip> → System → Firmware → Flash Image"
        echo "     Upload: $(basename "$OUTPUT_FILE")"
        echo "     Check 'Do not preserve settings' → Flash"
        echo ""
        echo "     The checkbox matters ONLY on this transition: the running"
        echo "     sysupgrade is BraiinsOS's, and leaving 'preserve' checked"
        echo "     would unpack foreign BraiinsOS config (OpenWrt /etc/config,"
        echo "     bosminer settings) into the Buildroot DCENT_OS rootfs where"
        echo "     nothing consumes it. DCENT->DCENT updates (method 2) preserve"
        echo "     per the list above."
        echo ""
        echo -e "  After target reboot and management reachability: ${GREEN}ssh root@<miner_ip>${NC} (bootstrap password: ${BOLD}dcentral${NC})"
        echo "  First reachable boot: open the dashboard and set the owner password before using the API."
        echo ""
    fi

    # Note about signature verification
     echo -e "${YELLOW}NOTE:${NC} This package path is currently validated only for am1-s9."
     if $SIGNED_PACKAGE; then
          echo -e "${GREEN}Signing:${NC} MANIFEST.sig included (signed package)"
          echo "Verification key: release_ed25519.pub embedded in package"
      else
          echo -e "${YELLOW}Signing:${NC} unsigned lab-only package"
      fi
     echo "AM2 and Amlogic install flows remain blocked until board-specific artifacts, recovery,"
     echo "and rollback semantics are validated."
     echo ""
fi
