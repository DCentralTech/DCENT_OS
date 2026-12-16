#!/bin/sh
#
# pre_flash_validate.sh - 8-gate pre-flight before sysupgrade to NAND on am2-s19jpro.
#
# Runs all 8 Phase 3 gates before we commit to flashing DCENT_OS into the
# inactive NAND slot. Any gate failure exits 1 and prints why. Gates are
# intentionally paranoid - a wrong tarball prefix or stale binary is how
# we brick miners.
#
# Usage:
#   scripts/pre_flash_validate.sh <miner-ip> <tarball>
#   scripts/pre_flash_validate.sh --package-only <tarball> [sysupgrade-prefix|board]
#   example: scripts/pre_flash_validate.sh 203.0.113.139 output/dcentos-sysupgrade-am2-s19j.tar
#   example: scripts/pre_flash_validate.sh --package-only output/dcentos-sysupgrade-am3-s19kpro.tar am3-s19k
#
# Exit codes:
#   0  All 8 gates passed - safe to run sysupgrade.
#   1  At least one gate failed - do NOT flash.
#
# This script performs ONE optional mutating operation: temporary ubiattach
# of the INACTIVE NAND slot (read-only mount-style attach) followed by
# immediate ubidetach. The active slot is never touched.
#
# Phase 5B. D-Central Technologies, 2026.

set -eu

SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
AM3_GEOMETRY_HELPER=${AM3_GEOMETRY_HELPER:-"$SCRIPT_DIR/lib/am3_geometry.sh"}
ZYNQ_GEOMETRY_HELPER="$SCRIPT_DIR/lib/sysupgrade_zynq_geometry.sh"
[ -r "$ZYNQ_GEOMETRY_HELPER" ] || {
    echo "FAIL: canonical Zynq geometry helper is missing: $ZYNQ_GEOMETRY_HELPER" >&2
    exit 1
}
# shellcheck source=/dev/null
. "$ZYNQ_GEOMETRY_HELPER"
# First-install capacity admission for the am1-s9 first-install-only waiver
# (stock two-reboot transaction hard volumes; see the lib header).
AM1_S9_FIRST_INSTALL_CAPACITY_HELPER="$SCRIPT_DIR/lib/am1_s9_first_install_capacity.sh"
[ -r "$AM1_S9_FIRST_INSTALL_CAPACITY_HELPER" ] || {
    echo "FAIL: am1-s9 first-install capacity helper is missing: $AM1_S9_FIRST_INSTALL_CAPACITY_HELPER" >&2
    exit 1
}
# shellcheck source=/dev/null
. "$AM1_S9_FIRST_INSTALL_CAPACITY_HELPER"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

ARCHIVE_ADMISSION_HELPER="$SCRIPT_DIR/lib/sysupgrade_archive_admission.sh"
MANIFEST_JSON_HELPER="$SCRIPT_DIR/lib/sysupgrade_manifest_json.py"
[ -r "$ARCHIVE_ADMISSION_HELPER" ] || fail "canonical sysupgrade archive-admission helper is missing: $ARCHIVE_ADMISSION_HELPER"
[ -r "$MANIFEST_JSON_HELPER" ] || fail "canonical semantic manifest helper is missing: $MANIFEST_JSON_HELPER"
PYTHON3=${PYTHON3:-python3}
command -v "$PYTHON3" >/dev/null 2>&1 || fail "python3 is required for semantic manifest admission"
# shellcheck source=lib/sysupgrade_archive_admission.sh
. "$ARCHIVE_ADMISSION_HELPER"
command -v dcent_sysupgrade_archive_admit >/dev/null 2>&1 \
    || fail "canonical sysupgrade archive-admission helper did not provide its required API"

pass() {
    echo "PASS: $1"
}

is_truthy() {
    case "${1:-}" in
        1|true|TRUE|yes|YES|y|Y) return 0 ;;
        *) return 1 ;;
    esac
}

is_release_status() {
    case "${1:-}" in
        release|production|stable) return 0 ;;
        *) return 1 ;;
    esac
}

manifest_string_field() {
    key=$1
    file=$2
    sed -n 's/.*"'"$key"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$file" | head -n 1
}

manifest_key_count() {
    file=$1
    key=$2
    awk -v needle="\"$key\"" '
        {
            line = $0
            while ((position = index(line, needle)) > 0) {
                count++
                line = substr(line, position + length(needle))
            }
        }
        END { print count + 0 }
    ' "$file"
}

manifest_boolean_field() {
    key=$1
    file=$2
    [ "$(manifest_key_count "$file" "$key")" = "1" ] || return 1
    sed -n 's/.*"'"$key"'"[[:space:]]*:[[:space:]]*\(true\|false\)[[:space:]]*[,}].*/\1/p' "$file" | head -n 1
}

manifest_integer_field() {
    key=$1
    file=$2
    [ "$(manifest_key_count "$file" "$key")" = "1" ] || return 1
    sed -n 's/.*"'"$key"'"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\)[[:space:]]*[,}].*/\1/p' "$file" | head -n 1
}

payload_magic() {
    od -An -N4 -tx1 "$1" 2>/dev/null | tr -d ' \n'
}

# The Linux arm64 boot Image header carries the ASCII magic "ARM\x64" at
# byte offset 0x38 (41524d64 as hex bytes). Every Amlogic lane ships the
# donor vmlinux.bin raw -- a uImage-wrapped kernel has never been produced
# or consumed on these targets (see require-exact-build-inputs.sh pins).
payload_magic_at() {
    _pm_file=$1
    _pm_offset=$2
    od -An -N4 -tx1 -j "$_pm_offset" "$_pm_file" 2>/dev/null | tr -d ' \n'
}

assert_payload_fits_window() {
    label=$1
    size=$2
    max_size=$3
    window_name=$4

    case "$size" in ''|*[!0-9]*|0) fail "$label payload has invalid size (size=$size)" ;; esac
    case "$max_size" in ''|*[!0-9]*|0) fail "$label payload has invalid window (max=$max_size)" ;; esac
    [ "$size" -le "$max_size" ] \
        || fail "$label payload exceeds $window_name (${size}B > ${max_size}B)"
    pass "$label payload fits $window_name (${size}B <= ${max_size}B)"
}

validate_board_payload_profile() {
    board=$1
    kernel_path=$2
    root_path=$3
    root_size=$4
    kernel_size=$5
    install_mode=${6:-absent}
    storage_profile=${7:-legacy}

    case "$board" in
        # Amlogic targets with an evidence-backed host-driven rootfs-window
        # contract. Package-shape admission still does not authorize a write.
        am3-s19k|am3-s21|am3-s21pro)
            [ -r "$AM3_GEOMETRY_HELPER" ] \
                || fail "canonical AM3 geometry helper is missing: $AM3_GEOMETRY_HELPER"
            # shellcheck source=/dev/null
            . "$AM3_GEOMETRY_HELPER"
            ROOT_MAGIC=$(payload_magic "$root_path")
            KERNEL_ARM64=$(payload_magic_at "$kernel_path" 56)
            [ "$ROOT_MAGIC" = "27051956" ] || fail "AM3 root payload is not a uImage (magic=$ROOT_MAGIC)"
            [ "$KERNEL_ARM64" = "41524d64" ] || fail "AM3 kernel payload is not a raw arm64 Image (magic@0x38=$KERNEL_ARM64)"
            pass "AM3 root uImage + kernel arm64 Image magic valid"
            [ "$root_size" -le "$DCENT_AM3_ROOTFS_WINDOW_DEC" ] \
                || fail "AM3 root payload exceeds am3 rootfs window (${root_size}B > ${DCENT_AM3_ROOTFS_WINDOW_DEC}B)"
            pass "AM3 root payload fits am3 rootfs window (${root_size}B <= ${DCENT_AM3_ROOTFS_WINDOW_DEC}B)"
            ;;
        # Denied-contract boards: magic-only admission. These emit
        # package_only_denied (PACKAGE_ONLY_DENIED_TARGETS) -- no storage
        # window or flash authority is claimed, so none is imported.
        am3-s19xp|am3-s19jxp|am3-s21xp|am3-t21|am3-s19jproa|am3-s19jproplus|am3-s19jpro-aml|am3-s19kpro)
            ROOT_MAGIC=$(payload_magic "$root_path")
            KERNEL_ARM64=$(payload_magic_at "$kernel_path" 56)
            [ "$ROOT_MAGIC" = "27051956" ] || fail "$board root payload is not a uImage (magic=$ROOT_MAGIC)"
            [ "$KERNEL_ARM64" = "41524d64" ] || fail "$board kernel payload is not a raw arm64 Image (magic@0x38=$KERNEL_ARM64)"
            pass "$board root uImage + kernel arm64 Image magic valid; no storage window or flash authority implied"
            ;;
        #  s17-update (2026-10-17): am2-s17plus|am2-t17|am2-t17plus
        # join the Zynq squashfs+FIT profile. Their device writers are
        # fw_setenv-model clones of the am2-s17p writer, the geometry helper
        # resolves them to the am2-s17p 23/179/210 inherited template, and
        # their manifests now carry the target_sysupgrade installable
        # contract (post-image-17-family.sh per-board route). Same admission
        # rules as the siblings: squashfs root magic, bootm-ready kernel
        # container, unconditional AM2 payload windows.
        am1-s9|am2-s19j|am2-s19jpro|am2-s19pro|am2-s17p|am2-s17plus|am2-t17|am2-t17plus)
            ROOT_MAGIC=$(payload_magic "$root_path")
            case "$ROOT_MAGIC" in
                68737173|73717368)
                    pass "squashfs-style root payload magic valid for $board"
                    ;;
                *)
                    fail "root payload for $board is not squashfs-style (magic=$ROOT_MAGIC)"
                    ;;
            esac
            pass "AM3 uImage/rootfs-window checks skipped for squashfs-style $board package"
            # Zynq kernel-container gate (BUG 1 fix, 2026-06-05): the S9/Zynq
            # NAND boot path uses U-Boot `bootm`, which boots ONLY a FIT
            # (d00dfeed) or a legacy uImage (27051956). A BARE ARM zImage
            # (first bytes "0000a0e1...", zImage magic 0x016f2818 at offset
            # 0x24) bricks the unit -- this is what bricked .135. The packager
            # now wraps the bare zImage into a FIT; this gate makes sure a
            # pre-FIT-fix (or hand-assembled) bare-zImage tarball can NEVER
            # reach a live flash.
            KERNEL_MAGIC=$(payload_magic "$kernel_path")
            case "$KERNEL_MAGIC" in
                d00dfeed)
                    pass "$board kernel payload is a bootable FIT (magic=$KERNEL_MAGIC)"
                    ;;
                27051956)
                    pass "$board kernel payload is a legacy uImage (magic=$KERNEL_MAGIC)"
                    ;;
                *)
                    fail "$board kernel payload is NOT a bootm-ready FIT/uImage (magic=$KERNEL_MAGIC) -- a bare zImage will brick the unit"
                    ;;
            esac
            if ! dcent_zynq_geometry_select_storage "$board" "$storage_profile"; then
                fail "no canonical Zynq payload geometry for board '$board'"
            fi
            # AM1-A Drop-1 route scoping (owner adjudication
            #
            # Option A, ratified 2026-09-15): for am1-s9 the package windows
            # are the live-sysupgrade (self-update) volume plan. A manifest
            # carrying the typed first-install-only contract has explicitly
            # DENIED self-update, so the self-update window admission is
            # waived for that package (the first-install route's containment
            # is the stock installer's own self-validating write path). Every
            # other shape -- including a legacy manifest with NO install_mode
            # or one claiming target_sysupgrade -- still fails closed here
            # when oversized. The squashfs/FIT brick-safety magic checks
            # above stay unconditional. AM2 boards are unchanged:
            # unconditional windows.
            ZYNQ_WINDOW_ADMISSION_ENFORCED=1
            if [ "$board" = "am1-s9" ] && [ "$install_mode" = "first_install_only" ]; then
                # The waiver is BOUNDED (merge-critic follow-up, both
                # critics): the first-install route is the stock two-reboot
                # transaction with HARD-SIZED phase-2 volumes (kernel -s
                # 8MiB / rootfs -s 20MiB -- stage1_builder.py:640/:642). A
                # payload beyond those aborts MID-TRANSACTION (phase-1 flash
                # + reboot already done), so an over-capacity payload keeps
                # NO installable route and must fail closed here too.
                if ! dcent_am1_s9_require_first_install_capacity "$kernel_size" "$root_size"; then
                    fail "am1-s9 first-install-only waiver is bounded by the stock phase-2 hard volumes (8MiB kernel / 20MiB rootfs): payload has no installable route (self-update denied by contract, first-install transaction cannot take the payload)"
                fi
                ZYNQ_WINDOW_ADMISSION_ENFORCED=0
                pass "am1-s9 first-install-only contract: self-update window admission waived (self-update explicitly denied; Drop-2 deferral per adjudication Option A)"
            fi
            if [ "$ZYNQ_WINDOW_ADMISSION_ENFORCED" = "1" ]; then
                assert_payload_fits_window "$board kernel" "$kernel_size" "$ZYNQ_KERNEL_MAX_BYTES" "zynq kernel window"
                assert_payload_fits_window "$board root" "$root_size" "$ZYNQ_ROOTFS_MAX_BYTES" "zynq rootfs window"
            fi
            ;;
        *)
            fail "no package payload profile for board '$board'"
            ;;
    esac
}

validate_package_only() {
    PACKAGE_TARBALL="${1:?usage: pre_flash_validate.sh --package-only <tarball> [sysupgrade-prefix|board]}"
    EXPECTED="${2:-sysupgrade-am3-s19k}"

    case "$EXPECTED" in
        sysupgrade-*) EXPECTED_PREFIX="$EXPECTED" ;;
        *) EXPECTED_PREFIX="sysupgrade-$EXPECTED" ;;
    esac
    EXPECTED_BOARD=${EXPECTED_PREFIX#sysupgrade-}

    echo "=== package-only sysupgrade validation: $PACKAGE_TARBALL (expected $EXPECTED_PREFIX/) ==="
    echo ""

    [ -f "$PACKAGE_TARBALL" ] || fail "tarball '$PACKAGE_TARBALL' not found on this host"
    command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required for package-only validation"

    TMPDIR_P=$(mktemp -d 2>/dev/null || echo "/tmp/preflash-package.$$")
    mkdir -p "$TMPDIR_P"
    trap 'rm -rf "$TMPDIR_P"' EXIT

    TAR_LIST="$TMPDIR_P/tar.list"
    UNSAFE_LIST="$TMPDIR_P/unsafe-tar-paths.txt"
    tar tf "$PACKAGE_TARBALL" > "$TAR_LIST" 2>/dev/null || fail "could not list package tarball"

    if awk '$0 == "" || $0 ~ /^\// || $0 ~ /(^|\/)\.\.(\/|$)/ { print; bad=1 } END { exit bad }' "$TAR_LIST" > "$UNSAFE_LIST"; then
        pass "tar entry paths are relative and traversal-free"
    else
        sed 's/^/  /' "$UNSAFE_LIST" >&2
        fail "tarball contains unsafe path(s)"
    fi

    TAR_TYPES="$TMPDIR_P/tar.types"
    UNSAFE_TYPES="$TMPDIR_P/unsafe-tar-types.txt"
    tar tvf "$PACKAGE_TARBALL" > "$TAR_TYPES" 2>/dev/null || fail "could not inspect package tar entry types"
    if awk '{ t = substr($1, 1, 1); if (t != "-" && t != "d") { print; bad=1 } } END { exit bad }' "$TAR_TYPES" > "$UNSAFE_TYPES"; then
        pass "tar entry types are regular files/directories only"
    else
        sed 's/^/  /' "$UNSAFE_TYPES" >&2
        fail "tarball contains unsupported entry type(s)"
    fi

    PREFIX=$(sed -n '1p' "$TAR_LIST" | cut -d/ -f1)
    if [ "$PREFIX" = "$EXPECTED_PREFIX" ]; then
        pass "tarball prefix = $EXPECTED_PREFIX/"
    else
        fail "tarball prefix '$PREFIX' != '$EXPECTED_PREFIX' - wrong package for this validation"
    fi

    if awk -v p="$EXPECTED_PREFIX/" '$0 !~ "^" p { bad=1 } END { exit bad }' "$TAR_LIST"; then
        pass "all tar entries stay under $EXPECTED_PREFIX/"
    else
        fail "tarball contains entries outside $EXPECTED_PREFIX/"
    fi

    dcent_sysupgrade_archive_admit "$PACKAGE_TARBALL" "$EXPECTED_BOARD" "$TMPDIR_P" \
        || fail "package failed canonical pre-extraction archive admission"
    tar -xf "$PACKAGE_TARBALL" -C "$TMPDIR_P" || fail "could not extract package"
    SUP_DIR="$TMPDIR_P/$EXPECTED_PREFIX"
    [ -d "$SUP_DIR" ] || fail "expected package directory missing: $EXPECTED_PREFIX"

    for entry in kernel root METADATA MANIFEST.json SHA256SUMS; do
        [ -f "$SUP_DIR/$entry" ] && [ ! -L "$SUP_DIR/$entry" ] || fail "package is missing regular file $entry"
    done
    pass "required sysupgrade payload files present"

    (cd "$SUP_DIR" && sha256sum -c SHA256SUMS >/dev/null) || fail "SHA256SUMS verification failed"
    pass "SHA256SUMS verifies kernel/root/METADATA"

    MANIFEST="$SUP_DIR/MANIFEST.json"
    "$PYTHON3" "$MANIFEST_JSON_HELPER" validate "$MANIFEST" \
        || fail "MANIFEST.json failed semantic/canonical JSON admission"
    for authority_key in schema manifest_profile product package_type installable artifact_maturity board board_target version; do
        [ "$(manifest_key_count "$MANIFEST" "$authority_key")" = "1" ] \
            || fail "MANIFEST.json must contain exactly one '$authority_key' authority field"
    done
    for payload_key in kernel rootfs metadata; do
        [ "$(manifest_key_count "$MANIFEST" "$payload_key")" = "1" ] \
            || fail "MANIFEST.json must contain exactly one '$payload_key' payload"
    done
    MANIFEST_STATUS_COUNT=$(manifest_key_count "$MANIFEST" status)
    [ "$MANIFEST_STATUS_COUNT" = "1" ] \
        || fail "MANIFEST.json must contain exactly one 'status' authority field"
    MANIFEST_PROFILE=$(manifest_string_field manifest_profile "$MANIFEST" || echo)
    MANIFEST_STATUS=$(manifest_string_field status "$MANIFEST" || echo)
    [ -n "$MANIFEST_STATUS" ] \
        || fail "MANIFEST.json status must be a non-empty string"
    MANIFEST_STATUS_TRIMMED=$(printf '%s' "$MANIFEST_STATUS" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    [ "$MANIFEST_STATUS" = "$MANIFEST_STATUS_TRIMMED" ] \
        || fail "MANIFEST.json status must not contain surrounding whitespace"
    for unsupported_chain_key in ota_intermediate_cert ota_revoked_intermediates; do
        [ "$(manifest_key_count "$MANIFEST" "$unsupported_chain_key")" = "0" ] \
            || fail "MANIFEST.json profile '$MANIFEST_PROFILE' forbids '$unsupported_chain_key'; certificate validity has no trusted-time authority on Zynq"
    done
    case "$MANIFEST_PROFILE" in
        dcentos.sysupgrade-authority/v1)
            [ "$MANIFEST_STATUS" != "lab_unsigned" ] \
                || fail "MANIFEST.json authority-v1 forbids status=lab_unsigned"
            [ "$(manifest_key_count "$MANIFEST" verification_key)" = "1" ] \
                || fail "MANIFEST.json authority-v1 must contain exactly one verification_key payload"
            [ -f "$SUP_DIR/MANIFEST.sig" ] \
                || fail "MANIFEST.json authority-v1 requires MANIFEST.sig"
            [ -f "$SUP_DIR/release_ed25519.pub" ] \
                || fail "MANIFEST.json authority-v1 requires release_ed25519.pub"
            ;;
        dcentos.sysupgrade-unsigned-lab/v1)
            is_truthy "${DCENT_ALLOW_UNSIGNED_SYSUPGRADE:-0}" \
                || fail "MANIFEST.json unsigned-lab/v1 requires DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1"
            [ "$MANIFEST_STATUS" = "lab_unsigned" ] \
                || fail "MANIFEST.json unsigned-lab/v1 requires exactly one status=lab_unsigned field"
            [ "$(manifest_key_count "$MANIFEST" verification_key)" = "0" ] \
                || fail "MANIFEST.json unsigned-lab/v1 forbids a verification_key payload"
            [ ! -e "$SUP_DIR/MANIFEST.sig" ] \
                || fail "MANIFEST.json unsigned-lab/v1 forbids MANIFEST.sig"
            [ ! -e "$SUP_DIR/release_ed25519.pub" ] \
                || fail "MANIFEST.json unsigned-lab/v1 forbids release_ed25519.pub"
            ;;
        *)
            fail "MANIFEST.json profile '$MANIFEST_PROFILE' is unsupported"
            ;;
    esac
    [ "$(manifest_integer_field schema "$MANIFEST" || echo)" = "1" ] \
        || fail "MANIFEST.json schema must be integer 1"
    case "$MANIFEST_PROFILE" in
        dcentos.sysupgrade-authority/v1|dcentos.sysupgrade-unsigned-lab/v1) ;;
        *) fail "MANIFEST.json lacks a supported sysupgrade mutation profile" ;;
    esac
    [ "$(manifest_string_field product "$MANIFEST" || echo)" = "DCENT_OS" ] \
        || fail "MANIFEST.json product must be DCENT_OS"
    [ "$(manifest_string_field package_type "$MANIFEST" || echo)" = "sysupgrade" ] \
        || fail "MANIFEST.json package_type must be sysupgrade"
    "$PYTHON3" "$MANIFEST_JSON_HELPER" verify-package-authority "$MANIFEST" "$EXPECTED_BOARD" \
        || fail "MANIFEST.json package authority is inconsistent with $EXPECTED_BOARD"
    # Typed operator-route contract (AM1-A Drop-1 route scoping): the
    # semantic helper admits exactly the known install_mode values and
    # validates the first_install_only denial shape (update_command must be
    # JSON null). "absent" keeps legacy manifests (no toolbox block) valid --
    # they claim the historical dual route and the geometry windows below
    # stay fully enforced for them.
    PACKAGE_INSTALL_MODE=$("$PYTHON3" "$MANIFEST_JSON_HELPER" query-install-mode "$MANIFEST" 2>/dev/null || echo)
    case "$PACKAGE_INSTALL_MODE" in
        absent|target_sysupgrade|host_driven_rootfs_window_lab|host_driven_7mtd_nvdata_ubifs|first_install_only) ;;
        package_only_denied)
            # Denial is a typed contract here, not a contradiction: boards
            # whose persistent-writer authority is unproven or incompatible
            # (the PACKAGE_ONLY_DENIED_TARGETS set -- am3-s19xp/s19jxp/
            # s21xp/t21/s19jproa/s19jproplus) ship inspection-only
            # archives through this same structural validation, pinned by
            # the gates on their post-image scripts. The contradiction rule
            # is a denied route paired with installable=true (the semantic
            # helper enforces it first), and callers that need install
            # authority demand it with DCENT_REQUIRE_INSTALLABLE_PACKAGE.
            ;;
        *)
            fail "MANIFEST.json toolbox.install_mode '$PACKAGE_INSTALL_MODE' is not an admitted route contract"
            ;;
    esac
    pass "MANIFEST.json toolbox route contract admitted (install_mode=$PACKAGE_INSTALL_MODE)"
    PACKAGE_STORAGE_PROFILE=$("$PYTHON3" "$MANIFEST_JSON_HELPER" query-storage-profile "$MANIFEST" 2>/dev/null) \
        || fail "MANIFEST.json storage profile is not an admitted typed contract"
    if [ "$PACKAGE_STORAGE_PROFILE" = am1-s9-stock95-v1 ]; then
        "$PYTHON3" "$SCRIPT_DIR/lib/sysupgrade_s9_stock95.py" contract --manifest "$MANIFEST" >/dev/null \
            || fail "signed stock95 artifacts differ from their exact admitted descriptors/bytes"
    fi
    PACKAGE_INSTALLABLE=$(manifest_boolean_field installable "$MANIFEST" || echo)
    case "$PACKAGE_INSTALLABLE" in
        true|false) ;;
        *) fail "MANIFEST.json installable must be one exact JSON boolean" ;;
    esac
    if [ "$PACKAGE_INSTALL_MODE" = "package_only_denied" ] && [ "$PACKAGE_INSTALLABLE" != false ]; then
        # Defense-in-depth: the semantic helper at verify-package-authority
        # already refuses this contradiction; keep the invariant visible at
        # the shell layer in case admission order ever changes.
        fail "MANIFEST.json package_only_denied must declare installable=false"
    fi
    if is_truthy "${DCENT_REQUIRE_INSTALLABLE_PACKAGE:-0}" && \
       [ "$PACKAGE_INSTALLABLE" != true ]; then
        fail "caller requires installable=true; inspection-only package is not install authority"
    fi
    [ "$(manifest_string_field artifact_maturity "$MANIFEST" || echo)" = "experimental" ] \
        || fail "MANIFEST.json artifact_maturity must be experimental"
    MANIFEST_VERSION=$(manifest_string_field version "$MANIFEST" || echo)
    [ -n "$MANIFEST_VERSION" ] \
        || fail "MANIFEST.json version must be a non-empty string"
    MANIFEST_VERSION_TRIMMED=$(printf '%s' "$MANIFEST_VERSION" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    [ "$MANIFEST_VERSION" = "$MANIFEST_VERSION_TRIMMED" ] \
        || fail "MANIFEST.json version must not contain surrounding whitespace"
    pass "MANIFEST.json carries a typed install or package-only denial contract"

    [ "$(manifest_string_field board "$MANIFEST" || echo)" = "$EXPECTED_BOARD" ] \
        || fail "MANIFEST.json board does not match $EXPECTED_BOARD"
    [ "$(manifest_string_field board_target "$MANIFEST" || echo)" = "$EXPECTED_BOARD" ] \
        || fail "MANIFEST.json board_target does not match $EXPECTED_BOARD"
    pass "MANIFEST.json board/board_target match $EXPECTED_BOARD"

    ROOT_SIZE=$(stat -c%s "$SUP_DIR/root" 2>/dev/null || stat -f%z "$SUP_DIR/root" 2>/dev/null || echo 0)
    KERNEL_SIZE=$(stat -c%s "$SUP_DIR/kernel" 2>/dev/null || stat -f%z "$SUP_DIR/kernel" 2>/dev/null || echo 0)
    case "$ROOT_SIZE:$KERNEL_SIZE" in
        *[!0-9:]*|0:*|*:0) fail "package payload sizes are invalid (kernel=$KERNEL_SIZE root=$ROOT_SIZE)" ;;
    esac
    pass "payload sizes are non-zero (kernel=${KERNEL_SIZE}B root=${ROOT_SIZE}B)"

    # NOTE (merge-critic LOW-5, deliberately left as-is): the payload-profile
    # admission -- including the first-install-only waiver PASS lines -- prints
    # BEFORE the signature verification at the end of this function. Output
    # order is not a behavior contract, and reordering the signature check
    # ahead of the profile admission would change which failure surfaces
    # first for a doubly-invalid package (e.g. bad signature + oversized
    # payload); not a risk worth taking for cosmetics.
    validate_board_payload_profile "$EXPECTED_BOARD" "$SUP_DIR/kernel" "$SUP_DIR/root" "$ROOT_SIZE" "$KERNEL_SIZE" "$PACKAGE_INSTALL_MODE" "$PACKAGE_STORAGE_PROFILE"

    KERNEL_SHA=$(sha256sum "$SUP_DIR/kernel" | awk '{ print $1 }')
    ROOT_SHA=$(sha256sum "$SUP_DIR/root" | awk '{ print $1 }')
    METADATA_SHA=$(sha256sum "$SUP_DIR/METADATA" | awk '{ print $1 }')
    METADATA_SIZE=$(stat -c%s "$SUP_DIR/METADATA" 2>/dev/null || stat -f%z "$SUP_DIR/METADATA" 2>/dev/null || echo 0)
    "$PYTHON3" "$MANIFEST_JSON_HELPER" verify-payload "$MANIFEST" kernel \
        "$EXPECTED_PREFIX/kernel" "$KERNEL_SIZE" "$KERNEL_SHA" \
        || fail "MANIFEST.json kernel payload object does not match the exact file"
    "$PYTHON3" "$MANIFEST_JSON_HELPER" verify-payload "$MANIFEST" rootfs \
        "$EXPECTED_PREFIX/root" "$ROOT_SIZE" "$ROOT_SHA" \
        || fail "MANIFEST.json rootfs payload object does not match the exact file"
    "$PYTHON3" "$MANIFEST_JSON_HELPER" verify-payload "$MANIFEST" metadata \
        "$EXPECTED_PREFIX/METADATA" "$METADATA_SIZE" "$METADATA_SHA" \
        || fail "MANIFEST.json metadata payload object does not match the exact file"
    pass "MANIFEST.json payload paths/sizes/hashes match actual files"

    case "$MANIFEST_PROFILE" in
        dcentos.sysupgrade-authority/v1)
            [ -n "${DCENT_RELEASE_PUBKEY_FILE:-}" ] \
                || fail "DCENT_RELEASE_PUBKEY_FILE is required for authority-v1 package validation"
            # Denied-contract boards carry release-signed inspection-only
            # manifests: pass the verifier its non-installable mode instead
            # of the installable=true demand.
            if [ "$PACKAGE_INSTALL_MODE" = "package_only_denied" ]; then
                sh "$SCRIPT_DIR/verify_sysupgrade_signature.sh" \
                    --package-only-noninstallable \
                    "$PACKAGE_TARBALL" "$DCENT_RELEASE_PUBKEY_FILE" "$EXPECTED_BOARD" >/dev/null \
                    || fail "release signature verification failed"
            else
                sh "$SCRIPT_DIR/verify_sysupgrade_signature.sh" \
                    "$PACKAGE_TARBALL" "$DCENT_RELEASE_PUBKEY_FILE" "$EXPECTED_BOARD" >/dev/null \
                    || fail "release signature verification failed"
            fi
            pass "release signature verified against trusted key"
            ;;
        dcentos.sysupgrade-unsigned-lab/v1)
            pass "unsigned-lab/v1 package accepted only because DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1"
            ;;
    esac

    if [ "$PACKAGE_STORAGE_PROFILE" = am1-s9-stock95-v1 ]; then
        "$PYTHON3" "$SCRIPT_DIR/lib/stock95_target_runtime.py" \
            --rootfs "$SUP_DIR/root" --capsule "$SUP_DIR/stock95-updater.tar" \
            --pubkey "$DCENT_RELEASE_PUBKEY_FILE" --manifest "$MANIFEST" >/dev/null \
            || fail "stock95 target runtime/key/ABI differs from signed source declaration"
        pass "stock95 target/capsule/source ABI and installed authority match"
    fi

    echo ""
    echo "PACKAGE-ONLY VALIDATION PASSED"
    exit 0
}

if [ "${1:-}" = "--package-only" ]; then
    validate_package_only "${2:-}" "${3:-sysupgrade-am3-s19k}"
fi

# -----------------------------------------------------------------------------
# AM1 (S9) backup-floor gate.
#
# am1-s9 was previously the only NAND-flashing platform without a backup
# ritual gate (am2 has 5 backup scripts, am3-bb has 4). Phase 1D of the
# DCENT_OS preparedness sweep adds 4 am1 backup scripts and requires the
# operator to run them (or explicitly skip with --skip-am1-backup) before
# any am1 NAND flash is authorized.
#
# This gate runs ONLY when the target is detected as am1-s9 (platform
# string "zynq-bm1-s9" or "am1-s9"). The existing am2 path below is
# untouched for backward compatibility.
# -----------------------------------------------------------------------------
SKIP_AM1_BACKUP=0
for arg in "$@"; do
    if [ "$arg" = "--skip-am1-backup" ]; then
        SKIP_AM1_BACKUP=1
        break
    fi
done

validate_am1_backup_floor() {
    miner="$1"
    echo "=== am1-s9 backup-floor gate ==="

    if [ "$SKIP_AM1_BACKUP" = "1" ]; then
        echo "WARN: --skip-am1-backup is set - am1 backup floor BYPASSED (lab override)"
        echo "      DO NOT use this on production fleets."
        return 0
    fi

    # Look for a fresh result manifest for this exact target IP.
    backup_root="$SCRIPT_DIR/../output/am1-backups"
    safe_ip=$(printf '%s' "$miner" | tr -c 'A-Za-z0-9_.=-' '-')
    latest_manifest=""
    latest_manifest_mtime=-1
    for candidate in \
        "$backup_root"/"${safe_ip}-"*/"am1_nand_backup_${safe_ip}_"*.manifest.json \
        "$backup_root"/"${safe_ip}-"*/am1_nand_backup.manifest.json
    do
        [ -f "$candidate" ] || continue
        candidate_mtime=$(stat -c %Y "$candidate" 2>/dev/null || \
            stat -f %m "$candidate" 2>/dev/null || echo 0)
        case "$candidate_mtime" in
            ""|*[!0-9]*) continue ;;
        esac
        if [ "$candidate_mtime" -gt "$latest_manifest_mtime" ]; then
            latest_manifest="$candidate"
            latest_manifest_mtime="$candidate_mtime"
        fi
    done

    if [ -z "$latest_manifest" ] || [ ! -f "$latest_manifest" ]; then
        suggested_backup_dir="$backup_root/${safe_ip}-$(date -u +%Y%m%dT%H%M%SZ)"
        fail "am1-backup-floor: no result manifest found for $miner under $backup_root.
        Run:  DCENT_NAND_BACKUP_AUTHORIZED=1 scripts/am1_nand_backup_execute.sh \\
              --target $miner --plan <plan.json> --local-backup-dir \"$suggested_backup_dir\" \\
              --known-hosts \"$KNOWN_HOSTS\" --expected-host-key-sha256 \"$EXPECTED_HOST_KEY_SHA256\" \\
              --operator-authorized-backup --readback-verify
        Or pass --skip-am1-backup for lab-only override (NOT for production)."
    fi

    observed_mac=$(ssh_target \
        'tr "A-F" "a-f" </sys/class/net/eth0/address 2>/dev/null | tr -d "\r\n"' \
        2>/dev/null || echo)
    observed_hwid=$(ssh_target \
        'cat /config/CONF_HARDWARE_ID 2>/dev/null | tr -d "\r\n"' \
        2>/dev/null || echo)
    observed_model=$(ssh_target \
        '(cat /proc/device-tree/model 2>/dev/null || cat /sys/firmware/devicetree/base/model 2>/dev/null) | tr "\000" "\n" | sed "s/ /_/g" | sed -n "1p"' \
        2>/dev/null || echo)
    observed_compatible=$(ssh_target \
        '(cat /proc/device-tree/compatible 2>/dev/null || cat /sys/firmware/devicetree/base/compatible 2>/dev/null) | tr "\000" "\n" | sed "s/,/_/g" | sed -n "1p"' \
        2>/dev/null || echo)
    observed_board_target=$(ssh_target \
        'cat /etc/dcentos/board_target 2>/dev/null | tr -d "[:space:]"' \
        2>/dev/null || echo)
    if ! printf '%s\n' "$observed_mac" | \
            grep -Eq '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$'; then
        fail "am1-backup-floor: could not establish the target's physical MAC"
    fi
    case "$observed_hwid" in
        ""|*[!A-Za-z0-9_.:-]*)
            fail "am1-backup-floor: could not establish a safe target HWID"
            ;;
    esac
    for observed_identity in "$observed_model" "$observed_compatible" "$observed_board_target"; do
        case "$observed_identity" in
            ""|*[!A-Za-z0-9_.:-]*)
                fail "am1-backup-floor: could not establish exact model/compatible/board identity"
                ;;
        esac
    done

    # Validate local evidence, then compare its canonical geometry with a
    # fresh query over the already pinned SSH transport.
    validation_output=$(bash "$SCRIPT_DIR/am1_nand_backup_manifest.sh" --validate \
            --manifest "$latest_manifest" \
            --expected-target "$miner" \
            --expected-mac "$observed_mac" \
            --expected-hwid "$observed_hwid" \
            --expected-model "$observed_model" \
            --expected-compatible "$observed_compatible" \
            --expected-board-target "$observed_board_target" \
            --expected-host-key-sha256 "$EXPECTED_HOST_KEY_SHA256" \
            --max-age-seconds 86400 2>&1) || {
        fail "am1-backup-floor: manifest $latest_manifest failed validation. Re-run the am1 backup ritual."
    }
    manifest_geometry=$(printf '%s\n' "$validation_output" | sed -n 's/^partition_geometry=//p' | tail -n 1)
    live_geometry=$(ssh_target 'cat /proc/mtd 2>/dev/null' 2>/dev/null | awk '
        /^mtd[0-9]+:/ {
            node=$1; sub(/:$/, "", node); name=$4; gsub(/"/, "", name)
            printf "%s%s:%s:%s:%s", (seen ? " " : ""), tolower(node), tolower($2), tolower($3), name
            seen=1
        }
    ')
    [ -n "$manifest_geometry" ] && [ "$live_geometry" = "$manifest_geometry" ] || {
        fail "am1-backup-floor: live MTD geometry does not match validated backup evidence"
    }

    echo "PASS am1-backup-floor: validated fresh manifest $latest_manifest"
}

MINER="${1:?usage: pre_flash_validate.sh <miner-ip> <tarball>}"
TARBALL="${2:?missing tarball argument}"

KNOWN_HOSTS=${DCENT_SSH_KNOWN_HOSTS:-}
EXPECTED_HOST_KEY_SHA256=${DCENT_EXPECTED_HOST_KEY_SHA256:-}
[ -n "$KNOWN_HOSTS" ] && [ -f "$KNOWN_HOSTS" ] && [ ! -L "$KNOWN_HOSTS" ] || \
    fail "DCENT_SSH_KNOWN_HOSTS must name a regular pinned known_hosts file"
printf '%s\n' "$EXPECTED_HOST_KEY_SHA256" | grep -Eq '^SHA256:[A-Za-z0-9+/]{43}$' || \
    fail "DCENT_EXPECTED_HOST_KEY_SHA256 must be an OpenSSH SHA256 fingerprint"
command -v ssh-keygen >/dev/null 2>&1 || fail "ssh-keygen is required for host-key admission"
PINNED_FINGERPRINTS=$(
    ssh-keygen -F "$MINER" -f "$KNOWN_HOSTS" 2>/dev/null |
        awk '!/^#/ && NF >= 3 {print}' |
        while IFS= read -r key; do
            printf '%s\n' "$key" | ssh-keygen -lf - -E sha256 2>/dev/null | awk '{print $2}'
        done
)
[ "$(printf '%s\n' "$PINNED_FINGERPRINTS" | sed '/^$/d' | wc -l | awk '{print $1}')" = 1 ] && \
    [ "$PINNED_FINGERPRINTS" = "$EXPECTED_HOST_KEY_SHA256" ] || \
    fail "known_hosts must contain exactly the expected key for $MINER"
ssh_target() {
    ssh -o StrictHostKeyChecking=yes \
        -o "UserKnownHostsFile=$KNOWN_HOSTS" \
        -o GlobalKnownHostsFile=/dev/null \
        -o ConnectTimeout=8 -o LogLevel=ERROR "root@$MINER" "$@"
}

echo "=== pre-flash validation: $MINER <- $TARBALL ==="
echo ""

# -----------------------------------------------------------------------------
# Gate 0: Tarball file exists locally (before we even touch the miner).
# Not one of the 8 numbered gates, but a cheap sanity check.
# -----------------------------------------------------------------------------
[ -f "$TARBALL" ] || fail "tarball '$TARBALL' not found on this host"

# -----------------------------------------------------------------------------
# Gate 1: SSH reachable.
# -----------------------------------------------------------------------------
if ssh_target 'echo ok' >/dev/null 2>&1; then
    echo "PASS 1/8: SSH reachable to root@$MINER"
else
    fail "1/8 SSH unreachable to root@$MINER - check network, credentials, and that miner is powered on"
fi

# -----------------------------------------------------------------------------
# Gate 2: Platform identity must be zynq-bm3-am2 (Phase 5 auto-route trigger).
#
# am1-s9 short-circuit (Phase 1D, 2026-05-15): if the platform reports as
# am1-s9 / zynq-bm1-s9, we run the dedicated am1 backup-floor gate INSTEAD
# of failing here, but we still don't run the am2-specific gates 3-8 (the
# am1 NAND layout has different mtd numbers and no UBI A/B that we can
# probe with this script's am2-specific LEB template).
# -----------------------------------------------------------------------------
PLATFORM=$(ssh_target 'cat /etc/bos_platform 2>/dev/null' 2>/dev/null || echo 'missing')
case "$PLATFORM" in
    zynq-bm3-am2)
        echo "PASS 2/8: /etc/bos_platform = zynq-bm3-am2"
        ;;
    zynq-bm1-s9|am1-s9)
        echo "DETECTED: am1-s9 target (/etc/bos_platform=$PLATFORM)"
        validate_am1_backup_floor "$MINER"
        echo ""
        echo "=============================================================="
        echo "  AM1-S9 BACKUP-FLOOR GATE PASSED"
        echo "  miner:   $MINER  (platform=$PLATFORM)"
        echo "  tarball: $TARBALL"
        echo "=============================================================="
        echo "  This script's am2-specific gates 3-8 do not apply to am1-s9."
        echo "  CE-352: validating the am1-s9 package before declaring pre-flash"
        echo "  success (fail-closed precondition, not a manual afterthought)."
        echo "=============================================================="
        # validate_package_only re-derives the sysupgrade-am1-s9/ prefix from
        # "am1-s9" and fails closed (exit 1 via fail()) on wrong prefix / unsafe
        # tar paths or entry types / missing payload files / SHA256SUMS or
        # MANIFEST mismatch / non-FIT/uImage kernel magic / non-squashfs root /
        # oversized kernel-or-rootfs / unsigned-or-untrusted signature. It exits 0
        # only after every am1-s9 package gate passes. Same signature contract as
        # the am2 gate 8a (DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1 + DCENT_RELEASE_PUBKEY_FILE
        # for lab overrides).
        validate_package_only "$TARBALL" "am1-s9"
        ;;
    *)
        fail "2/8 platform '$PLATFORM' != zynq-bm3-am2 - wrong miner, wrong firmware, or not an am2 S19j Pro"
        ;;
esac

# -----------------------------------------------------------------------------
# Gate 3: Identify active firmware slot.
# BraiinsOS/DCENT_OS stores the active slot in the U-Boot env var `firmware`
# (value "1" or "2"). mtd7 = slot 1, mtd8 = slot 2.
# -----------------------------------------------------------------------------
ACTIVE=$(ssh_target 'fw_printenv firmware 2>/dev/null | cut -d= -f2' 2>/dev/null || echo '')
case "$ACTIVE" in
    1) ACTIVE_MTD=7; INACTIVE=2; INACTIVE_MTD=8 ;;
    2) ACTIVE_MTD=8; INACTIVE=1; INACTIVE_MTD=7 ;;
    *) fail "3/8 could not identify active firmware slot (fw_printenv firmware='$ACTIVE')" ;;
esac
echo "PASS 3/8: active slot=$ACTIVE (mtd$ACTIVE_MTD), inactive=$INACTIVE (mtd$INACTIVE_MTD)"

# -----------------------------------------------------------------------------
# Gate 4: Attach inactive UBI slot read-only and confirm it parses.
# We detach immediately - this is a sanity probe, not a mount. If the inactive
# slot is corrupted, sysupgrade will write into it anyway, but we want to warn
# the operator if something looks suspicious first.
# -----------------------------------------------------------------------------
# ubiattach returns 0 on success. We tolerate "already attached" by detaching
# first. UBI device numbers are arbitrary but we use 3 to avoid collisions
# with the active runtime (usually ubi0/ubi1).
UBI_PROBE_NUM=3
ssh_target "ubidetach -d $UBI_PROBE_NUM 2>/dev/null || true" >/dev/null 2>&1
ATTACH_OUT=$(ssh_target "ubiattach -m $INACTIVE_MTD -d $UBI_PROBE_NUM 2>&1" 2>/dev/null || echo 'attach failed')
if echo "$ATTACH_OUT" | grep -q 'UBI device number'; then
    echo "PASS 4/8: inactive UBI (mtd$INACTIVE_MTD) attached as ubi$UBI_PROBE_NUM"
    # Read volume layout while attached (gate 5 needs this).
    VOL_LIST=$(ssh_target "ls /sys/class/ubi/ubi${UBI_PROBE_NUM}_* 2>/dev/null | wc -l" 2>/dev/null || echo 0)
    # Capture LEB counts and usable LEB size for each volume for gate 5.
    LEB_REPORT=$(ssh_target "for v in /sys/class/ubi/ubi${UBI_PROBE_NUM}_*; do [ -d \"\$v\" ] && printf '%s:%s:%s ' \"\$(cat \$v/name 2>/dev/null)\" \"\$(cat \$v/reserved_ebs 2>/dev/null)\" \"\$(cat \$v/usable_eb_size 2>/dev/null)\"; done" 2>/dev/null || echo '')
    ssh_target "ubidetach -d $UBI_PROBE_NUM 2>/dev/null || true" >/dev/null 2>&1
else
    fail "4/8 ubiattach -m $INACTIVE_MTD failed: $ATTACH_OUT"
fi

# -----------------------------------------------------------------------------
# Gate 5: UBI volume layout matches 23/179/210 LEB template for am2-s19j.
# Reference values documented in memory: S9 is 25/166/525; am2-s19j is
# 23/179/210 (kernel/rootfs/rootfs_data). Tolerate +/-2 LEBs per volume
# since BraiinsOS versions have shifted by 1-2 LEBs historically.
# -----------------------------------------------------------------------------
if [ -z "$LEB_REPORT" ]; then
    fail "5/8 could not read inactive UBI volume layout"
fi

get_ebs() {
    printf '%s\n' "$LEB_REPORT" | tr ' ' '\n' | awk -F: -v name="$1" '$1 == name { print $2; exit }'
}

get_leb_size() {
    printf '%s\n' "$LEB_REPORT" | tr ' ' '\n' | awk -F: -v name="$1" '$1 == name { print $3; exit }'
}

require_uint() {
    case "$2" in
        ''|*[!0-9]*) fail "5/8 $1 is not numeric ('$2')" ;;
    esac
}

check_leb_range() {
    NAME="$1"
    VALUE="$2"
    EXPECTED="$3"
    TOLERANCE="$4"
    require_uint "$NAME reserved_ebs" "$VALUE"
    MIN=$((EXPECTED - TOLERANCE))
    MAX=$((EXPECTED + TOLERANCE))
    if [ "$VALUE" -lt "$MIN" ] || [ "$VALUE" -gt "$MAX" ]; then
        fail "5/8 inactive UBI $NAME reserved_ebs=$VALUE outside expected range ${MIN}-${MAX}"
    fi
}

KERNEL_EBS=$(get_ebs kernel)
[ -n "$KERNEL_EBS" ] || KERNEL_EBS=$(get_ebs boot)
ROOTFS_EBS=$(get_ebs rootfs)
ROOTFS_LEB_SIZE=$(get_leb_size rootfs)
DATA_EBS=$(get_ebs rootfs_data)
[ -n "$DATA_EBS" ] || DATA_EBS=$(get_ebs fwupdate)

check_leb_range "kernel" "$KERNEL_EBS" 23 2
check_leb_range "rootfs" "$ROOTFS_EBS" 179 2
check_leb_range "rootfs_data" "$DATA_EBS" 210 2
require_uint "rootfs usable_eb_size" "$ROOTFS_LEB_SIZE"

PACKAGE_ROOT_ENTRY=$(tar tf "$TARBALL" 2>/dev/null | awk '/\/root$/ { print; exit }')
[ -n "$PACKAGE_ROOT_ENTRY" ] || fail "5/8 sysupgrade package is missing root payload"
PACKAGE_ROOT_SIZE=$(tar tvf "$TARBALL" "$PACKAGE_ROOT_ENTRY" 2>/dev/null | awk '{ print $3; exit }')
require_uint "packaged rootfs size" "$PACKAGE_ROOT_SIZE"

ROOTFS_CAPACITY=$((ROOTFS_EBS * ROOTFS_LEB_SIZE))
if [ "$PACKAGE_ROOT_SIZE" -gt "$ROOTFS_CAPACITY" ]; then
    fail "5/8 packaged rootfs ($PACKAGE_ROOT_SIZE bytes) exceeds inactive rootfs capacity ($ROOTFS_CAPACITY bytes)"
fi

echo "PASS 5/8: inactive UBI volumes: $LEB_REPORT"
echo "        rootfs payload ${PACKAGE_ROOT_SIZE}B <= inactive capacity ${ROOTFS_CAPACITY}B"
# -----------------------------------------------------------------------------
# Gate 6: Tarball prefix matches `sysupgrade-am2-s19j/`.
# This is the single most important sanity check before flashing - an am1
# or am3 tarball flashed into an am2 slot bricks the unit.
# -----------------------------------------------------------------------------
PREFIX=$(tar tf "$TARBALL" 2>/dev/null | head -1 | cut -d/ -f1)
if [ "$PREFIX" = "sysupgrade-am2-s19j" ]; then
    echo "PASS 6/8: tarball prefix = sysupgrade-am2-s19j/"
else
    fail "6/8 tarball prefix '$PREFIX' != sysupgrade-am2-s19j - WRONG PLATFORM, do NOT flash"
fi

# -----------------------------------------------------------------------------
# Gate 7: Tarball mtime freshness. If it's more than 6 hours old the operator
# probably forgot to rebuild after a code change - warn hard.
# -----------------------------------------------------------------------------
NOW=$(date +%s)
MTIME=$(stat -c %Y "$TARBALL" 2>/dev/null || stat -f %m "$TARBALL" 2>/dev/null || echo 0)
if [ "$MTIME" -eq 0 ]; then
    echo "WARN 7/8: could not stat tarball mtime - skipping freshness check"
else
    AGE_HR=$(( (NOW - MTIME) / 3600 ))
    if [ "$AGE_HR" -lt 6 ]; then
        echo "PASS 7/8: tarball mtime ${AGE_HR}h old (<6h)"
    else
        fail "7/8 tarball is ${AGE_HR}h old - obtain a fresh capsule-built or independently approved signed artifact"
    fi
fi

# -----------------------------------------------------------------------------
# Gate 8: Ed25519 manifest signature + dcentrald binary freshness.
#
# Two sub-checks:
#   (8a) Ed25519 signature on MANIFEST.json - wired through to mirror the
#        existing AM3 signing flow per DevOps Q1 finding 4I (2026-05-15).
#        Uses the same DCENT_ALLOW_UNSIGNED_SYSUPGRADE / DCENT_RELEASE_PUBKEY_FILE
#        contract as `validate_package_only` above.
#   (8b) Dcentrald binary freshness - the original Gate 8 check.
# -----------------------------------------------------------------------------
# gate_8a_package_signed() - Ed25519 sysupgrade signature check.
#
# Phase 1E (2026-05-15) refactor: the inline block that was here before is
# now a named function so Phase 1E's planner gate has a corresponding
# in-script gate to point at. Behavior unchanged.
#
# Args: $1 = tarball path, $2 = prefix dir name (e.g. "sysupgrade-am2-s19j"),
#       $3 = board identifier (e.g. "am2-s19j") for verify_sysupgrade_signature.sh.
gate_8a_package_signed() {
    g8a_tarball="$1"
    g8a_prefix="$2"
    g8a_board="$3"
    echo "Gate 8a: ${g8a_board} sysupgrade Ed25519 signature"
    SIG_TMPDIR=$(mktemp -d 2>/dev/null || echo "/tmp/preflash-sig.$$")
    mkdir -p "$SIG_TMPDIR"
    if ! tar -xf "$g8a_tarball" -C "$SIG_TMPDIR" 2>/dev/null; then
        rm -rf "$SIG_TMPDIR"
        fail "8a/8 could not extract tarball for signature inspection"
    fi
    SIG_DIR="$SIG_TMPDIR/$g8a_prefix"
    if [ ! -d "$SIG_DIR" ]; then
        rm -rf "$SIG_TMPDIR"
        fail "8a/8 sysupgrade prefix dir missing after extract: $g8a_prefix"
    fi
    G8A_MANIFEST="$SIG_DIR/MANIFEST.json"
    [ -f "$G8A_MANIFEST" ] || {
        rm -rf "$SIG_TMPDIR"
        fail "8a/8 MANIFEST.json is missing"
    }
    "$PYTHON3" "$MANIFEST_JSON_HELPER" validate "$G8A_MANIFEST" || {
        rm -rf "$SIG_TMPDIR"
        fail "8a/8 manifest failed semantic/canonical JSON admission"
    }
    for authority_key in schema manifest_profile product package_type installable artifact_maturity board board_target version; do
        [ "$(manifest_key_count "$G8A_MANIFEST" "$authority_key")" = "1" ] || {
            rm -rf "$SIG_TMPDIR"
            fail "8a/8 manifest must contain exactly one '$authority_key' authority field"
        }
    done
    for payload_key in kernel rootfs metadata; do
        [ "$(manifest_key_count "$G8A_MANIFEST" "$payload_key")" = "1" ] || {
            rm -rf "$SIG_TMPDIR"
            fail "8a/8 manifest must contain exactly one '$payload_key' payload"
        }
    done
    G8A_PROFILE=$(manifest_string_field manifest_profile "$G8A_MANIFEST" 2>/dev/null || echo)
    G8A_STATUS_COUNT=$(manifest_key_count "$G8A_MANIFEST" status)
    [ "$G8A_STATUS_COUNT" = "1" ] || {
        rm -rf "$SIG_TMPDIR"
        fail "8a/8 manifest must contain exactly one 'status' authority field"
    }
    G8A_STATUS=$(manifest_string_field status "$G8A_MANIFEST" 2>/dev/null || echo)
    [ -n "$G8A_STATUS" ] || {
        rm -rf "$SIG_TMPDIR"
        fail "8a/8 manifest status must be a non-empty string"
    }
    G8A_STATUS_TRIMMED=$(printf '%s' "$G8A_STATUS" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    [ "$G8A_STATUS" = "$G8A_STATUS_TRIMMED" ] || {
        rm -rf "$SIG_TMPDIR"
        fail "8a/8 manifest status must not contain surrounding whitespace"
    }
    for forbidden_cert_field in ota_intermediate_cert ota_revoked_intermediates; do
        [ "$(manifest_key_count "$G8A_MANIFEST" "$forbidden_cert_field")" = "0" ] || {
            rm -rf "$SIG_TMPDIR"
            fail "8a/8 profile '$G8A_PROFILE' forbids '$forbidden_cert_field'"
        }
    done
    [ "$(manifest_integer_field schema "$G8A_MANIFEST" 2>/dev/null || echo)" = "1" ] &&
    [ "$(manifest_string_field product "$G8A_MANIFEST" 2>/dev/null || echo)" = "DCENT_OS" ] &&
    [ "$(manifest_string_field package_type "$G8A_MANIFEST" 2>/dev/null || echo)" = "sysupgrade" ] &&
    [ "$(manifest_boolean_field installable "$G8A_MANIFEST" 2>/dev/null || echo)" = "true" ] &&
    [ "$(manifest_string_field artifact_maturity "$G8A_MANIFEST" 2>/dev/null || echo)" = "experimental" ] &&
    [ "$(manifest_string_field board "$G8A_MANIFEST" 2>/dev/null || echo)" = "$g8a_board" ] &&
    [ "$(manifest_string_field board_target "$G8A_MANIFEST" 2>/dev/null || echo)" = "$g8a_board" ] || {
        rm -rf "$SIG_TMPDIR"
        fail "8a/8 manifest typed target contract is invalid for $g8a_board"
    }
    G8A_VERSION=$(manifest_string_field version "$G8A_MANIFEST" 2>/dev/null || echo)
    [ -n "$G8A_VERSION" ] || {
        rm -rf "$SIG_TMPDIR"
        fail "8a/8 manifest version must be a non-empty string"
    }
    G8A_VERSION_TRIMMED=$(printf '%s' "$G8A_VERSION" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    [ "$G8A_VERSION" = "$G8A_VERSION_TRIMMED" ] || {
        rm -rf "$SIG_TMPDIR"
        fail "8a/8 manifest version must not contain surrounding whitespace"
    }

    case "$G8A_PROFILE" in
        dcentos.sysupgrade-authority/v1)
            [ "$G8A_STATUS" != "lab_unsigned" ] || {
                rm -rf "$SIG_TMPDIR"
                fail "8a/8 authority-v1 forbids status=lab_unsigned"
            }
            [ "$(manifest_key_count "$G8A_MANIFEST" verification_key)" = "1" ] || {
                rm -rf "$SIG_TMPDIR"
                fail "8a/8 authority-v1 requires exactly one verification_key payload"
            }
            [ -f "$SIG_DIR/MANIFEST.sig" ] && [ -f "$SIG_DIR/release_ed25519.pub" ] || {
                rm -rf "$SIG_TMPDIR"
                fail "8a/8 authority-v1 requires MANIFEST.sig and release_ed25519.pub"
            }
            [ -n "${DCENT_RELEASE_PUBKEY_FILE:-}" ] || {
                rm -rf "$SIG_TMPDIR"
                fail "8a/8 DCENT_RELEASE_PUBKEY_FILE is required for authority-v1 validation"
            }
            if sh "$SCRIPT_DIR/verify_sysupgrade_signature.sh" "$g8a_tarball" \
                    "$DCENT_RELEASE_PUBKEY_FILE" "$g8a_board" >/dev/null 2>&1; then
                echo "PASS 8a/8: release signature verified against trusted key (${g8a_board})"
            else
                rm -rf "$SIG_TMPDIR"
                fail "8a/8 ${g8a_board} sysupgrade signature verification failed (trusted key)"
            fi
            ;;
        dcentos.sysupgrade-unsigned-lab/v1)
            is_truthy "${DCENT_ALLOW_UNSIGNED_SYSUPGRADE:-0}" || {
                rm -rf "$SIG_TMPDIR"
                fail "8a/8 unsigned-lab/v1 requires DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1"
            }
            [ "$G8A_STATUS" = "lab_unsigned" ] || {
                rm -rf "$SIG_TMPDIR"
                fail "8a/8 unsigned-lab/v1 requires exactly one status=lab_unsigned field"
            }
            [ "$(manifest_key_count "$G8A_MANIFEST" verification_key)" = "0" ] || {
                rm -rf "$SIG_TMPDIR"
                fail "8a/8 unsigned-lab/v1 forbids a verification_key payload"
            }
            [ ! -e "$SIG_DIR/MANIFEST.sig" ] && [ ! -e "$SIG_DIR/release_ed25519.pub" ] || {
                rm -rf "$SIG_TMPDIR"
                fail "8a/8 unsigned-lab/v1 forbids MANIFEST.sig and release_ed25519.pub"
            }
            echo "PASS 8a/8: unsigned-lab/v1 ${g8a_board} package accepted by explicit local override"
            ;;
        *)
            rm -rf "$SIG_TMPDIR"
            fail "8a/8 unsupported manifest profile '$G8A_PROFILE'"
            ;;
    esac
    rm -rf "$SIG_TMPDIR"
}

# Phase 1E (2026-05-15) - call the named gate_8a_package_signed function
# between gate 7 (tarball mtime freshness) and gate 8b (binary freshness).
gate_8a_package_signed "$TARBALL" "$PREFIX" "am2-s19j"

echo "Gate 8b: dcentrald binary freshness"
BIN_PATH_IN_TAR=$(tar tf "$TARBALL" 2>/dev/null | grep -E 'usr/local/bin/dcentrald$' | head -1 || true)
if [ -z "$BIN_PATH_IN_TAR" ]; then
    fail "8b/8 dcentrald binary not found in tarball at usr/local/bin/dcentrald"
fi
TMPDIR_P=$(mktemp -d 2>/dev/null || echo "/tmp/preflash.$$")
mkdir -p "$TMPDIR_P"
# Extract just the binary. tar -C changes dir; --strip-components=0 keeps path.
if tar -xf "$TARBALL" -C "$TMPDIR_P" "$BIN_PATH_IN_TAR" 2>/dev/null; then
    BIN_MTIME=$(stat -c %Y "$TMPDIR_P/$BIN_PATH_IN_TAR" 2>/dev/null || stat -f %m "$TMPDIR_P/$BIN_PATH_IN_TAR" 2>/dev/null || echo 0)
    if [ "$BIN_MTIME" -eq 0 ]; then
        echo "WARN 8b/8: could not stat extracted binary mtime"
    else
        BIN_AGE_HR=$(( (NOW - BIN_MTIME) / 3600 ))
        if [ "$BIN_AGE_HR" -lt 24 ]; then
            echo "PASS 8b/8: dcentrald binary mtime ${BIN_AGE_HR}h old (<24h)"
        else
            rm -rf "$TMPDIR_P"
            fail "8b/8 dcentrald binary is ${BIN_AGE_HR}h old - rebuild triggered stale overlay copy (see feedback_buildroot_post_build_dcentrald_hook.md)"
        fi
    fi
    rm -rf "$TMPDIR_P"
else
    rm -rf "$TMPDIR_P"
    fail "8b/8 could not extract $BIN_PATH_IN_TAR from tarball"
fi

echo ""
echo "=============================================================="
echo "  ALL 8 PRE-FLASH GATES PASSED"
echo "  miner:   $MINER  (platform=$PLATFORM)"
echo "  active:  slot $ACTIVE (mtd$ACTIVE_MTD)"
echo "  target:  slot $INACTIVE (mtd$INACTIVE_MTD)"
echo "  tarball: $TARBALL"
echo "=============================================================="
echo "  Safe to run: sysupgrade $TARBALL on $MINER"
echo "=============================================================="
exit 0
