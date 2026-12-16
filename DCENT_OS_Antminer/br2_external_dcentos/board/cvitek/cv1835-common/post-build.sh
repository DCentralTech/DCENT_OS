#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# DCENT_OS Buildroot post-build script for Sophgo CV1835 targets.
#
# Stamps exact board identity, installs /etc/dcentrald.toml from the shipped
# /etc/dcentrald-default.toml template (keeping mining.enabled = true, empty
# owner pool, Home PWM-30 cap, and fan_min_pwm >= 10), and verifies that no
# forbidden telnet or boot-chain mutation artifacts enter TARGET_DIR.

set -eu

TARGET_DIR="${1:?TARGET_DIR required}"
BOARD_TARGET="${2:-}"

case "$BOARD_TARGET" in
    cv1835-s19jpro|cv1835-s19kpro|cv1835-s19xp|cv1835-s19jxp|cv1835-t21|cv1835-s21plus-hydro)
        ;;
    *)
        echo "ERROR: unsupported CV1835 post-build board_target '${BOARD_TARGET}'" >&2
        exit 1
        ;;
esac

mkdir -p "${TARGET_DIR}/etc/dcentos"
printf '%s\n' "$BOARD_TARGET" > "${TARGET_DIR}/etc/dcentos/board_target"
printf '%s\n' "cvitek-cv1835" > "${TARGET_DIR}/etc/dcentos/platform"
printf '%s\n' "0.11.0" > "${TARGET_DIR}/etc/dcentos/revision"
printf '%s\n' "cv_nvdata_service_or_p3_overlay" > "${TARGET_DIR}/etc/dcentos/install_route"

# Install shipped /etc/dcentrald.toml from /etc/dcentrald-default.toml.
if [ ! -f "${TARGET_DIR}/etc/dcentrald-default.toml" ]; then
    echo "ERROR: missing /etc/dcentrald-default.toml in CV1835 overlay" >&2
    exit 1
fi
cp -f "${TARGET_DIR}/etc/dcentrald-default.toml" "${TARGET_DIR}/etc/dcentrald.toml"
chmod 0644 "${TARGET_DIR}/etc/dcentrald.toml"

if [ -f "${TARGET_DIR}/etc/init.d/S82dcentrald" ]; then
    chmod 0755 "${TARGET_DIR}/etc/init.d/S82dcentrald"
fi

# Reject telnet or guessed volatile U-Boot env config from CV1835 rootfs.
for forbidden in \
    "${TARGET_DIR}/etc/init.d/S50telnet" \
    "${TARGET_DIR}/usr/sbin/telnetd" \
    "${TARGET_DIR}/etc/fw_env.config"; do
    if [ -e "$forbidden" ] || [ -L "$forbidden" ]; then
        echo "ERROR: forbidden CV1835 rootfs artifact present: ${forbidden}" >&2
        exit 1
    fi
done

# Release posture & runtime policy provisioning
if [ -n "${BR2_EXTERNAL_DCENTOS_PATH:-}" ]; then
    . "${BR2_EXTERNAL_DCENTOS_PATH}/../scripts/lib/release_image_provision.sh"
    python3 "${BR2_EXTERNAL_DCENTOS_PATH}/../scripts/provision_runtime_policy.py" "$TARGET_DIR"
    dcent_provision_release_image "$TARGET_DIR" "$BOARD_TARGET"
fi

echo "CV1835 post-build complete: board_target=${BOARD_TARGET}"
