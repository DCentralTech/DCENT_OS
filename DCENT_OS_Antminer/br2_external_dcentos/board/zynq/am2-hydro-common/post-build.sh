#!/bin/sh
#
# DCENTos post-build script — Zynq-7007S am2-hydro-common family
# D-Central Technologies
#
# Parameterized via BR2_ROOTFS_POST_SCRIPT_ARGS:
#   --board-target <am2-*-hydro*> --chip <BM1398|BM1362|BM1366|BM1368|BM1370>
#   --voltage-mv <17000..21600> --freq-mhz <MHz>
#
# Installs /etc/dcentrald-default.toml -> /etc/dcentrald.toml with exact
# per-SKU hydro defaults, stamps /etc/dcentos/{board_target,board_family,
# platform,cooling_medium,asic_family}, installs fresh dcentrald + dcentos-init
# + dashboard SPA, and enforces hard safety ceilings (dangerous_temp_c <= 90,
# thermal.hydro.enabled = true, mining.enabled = true, APW11 17.0..21.6V).
#
set -e

TARGET_DIR="$1"
shift || true

BOARD_TARGET=""
CHIP_FAMILY=""
VOLTAGE_MV="19600"
FREQ_MHZ="500"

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
        --voltage-mv)
            VOLTAGE_MV="$2"
            shift 2
            ;;
        --freq-mhz)
            FREQ_MHZ="$2"
            shift 2
            ;;
        *)
            shift
            ;;
    esac
done

if [ -z "$BOARD_TARGET" ]; then
    echo "DCENTos post-build (am2-hydro-common): ERROR: --board-target is required" >&2
    exit 1
fi

case "$BOARD_TARGET" in
    am2-s19pro-hydro-120)
        echo "DCENTos post-build (am2-hydro-common): ERROR: BM1360 ($BOARD_TARGET) is honestly gated; refusing build" >&2
        exit 1
        ;;
    am2-s19-hydro|am2-t19-hydro|am2-s19pro-hydro|am2-s19pro-plus-hydro|\
    am2-s19xp-hydro|am2-s19exp-hydro|am2-t19pro-hydro|am2-s21-hydro|\
    am2-s21xp-hydro|am2-s21xp-hydro-hv|am2-s21plus-hydro|\
    am2-s21plus-hydro-hv|am2-s21e-hydro|am2-s21e-xp-hydro)
        ;;
    *)
        echo "DCENTos post-build (am2-hydro-common): ERROR: unsupported Zynq hydro target '$BOARD_TARGET'" >&2
        exit 1
        ;;
esac

if [ "$VOLTAGE_MV" -lt 17000 ] || [ "$VOLTAGE_MV" -gt 21600 ]; then
    echo "DCENTos post-build ($BOARD_TARGET): ERROR: voltage_mv=$VOLTAGE_MV outside APW11 17000..21600 mV envelope" >&2
    exit 1
fi

mkdir -p "${TARGET_DIR}/etc" \
         "${TARGET_DIR}/etc/dcentos" \
         "${TARGET_DIR}/proc" \
         "${TARGET_DIR}/sys" \
         "${TARGET_DIR}/tmp" \
         "${TARGET_DIR}/root" \
         "${TARGET_DIR}/root/tools" \
         "${TARGET_DIR}/root/.ssh" \
         "${TARGET_DIR}/lib/modules" \
         "${TARGET_DIR}/usr/local/bin" \
         "${TARGET_DIR}/usr/libexec/dcentos" \
         "${TARGET_DIR}/var/log" \
         "${TARGET_DIR}/data/dcent"

chmod 0700 "${TARGET_DIR}/data/dcent"
chown 0:0 "${TARGET_DIR}/data/dcent" 2>/dev/null || true

# Install canonical sysupgrade helpers
for pair in \
    "sysupgrade_archive_admission.sh:sysupgrade-archive-admission.sh:0644" \
    "sysupgrade_manifest_json.py:sysupgrade-manifest-json.py:0755" \
    "sysupgrade_zynq_geometry.sh:sysupgrade-zynq-geometry.sh:0644"
do
    src_name=$(printf '%s' "$pair" | cut -d: -f1)
    dst_name=$(printf '%s' "$pair" | cut -d: -f2)
    mode=$(printf '%s' "$pair" | cut -d: -f3)
    src="${BR2_EXTERNAL_DCENTOS_PATH}/../scripts/lib/${src_name}"
    [ -r "$src" ] || {
        echo "DCENTos post-build ($BOARD_TARGET): ERROR: missing helper $src" >&2
        exit 1
    }
    cp "$src" "${TARGET_DIR}/usr/libexec/dcentos/${dst_name}"
    chmod "$mode" "${TARGET_DIR}/usr/libexec/dcentos/${dst_name}"
done

# Executable permissions on init scripts & tools
chmod +x "${TARGET_DIR}"/etc/init.d/* 2>/dev/null || true
chmod 0755 "${TARGET_DIR}"/usr/sbin/dcent-enable-ssh 2>/dev/null || true
chmod +x "${TARGET_DIR}"/etc/dcentos-early-init.sh 2>/dev/null || true
chmod +x "${TARGET_DIR}"/root/tools/*.py "${TARGET_DIR}"/root/tools/*.sh 2>/dev/null || true
chmod +x "${TARGET_DIR}"/usr/bin/dcent-shell "${TARGET_DIR}"/usr/sbin/sysupgrade 2>/dev/null || true
chmod +x "${TARGET_DIR}"/root/web/server.py "${TARGET_DIR}"/root/web/mcp_server.py 2>/dev/null || true

# Restore-to-stock parity with sibling AM2 images
REVERT_S19_AM2_SRC="${BR2_EXTERNAL_DCENTOS_PATH}/../scripts/revert_to_stock_s19_am2.sh"
if [ -f "$REVERT_S19_AM2_SRC" ]; then
    cp "$REVERT_S19_AM2_SRC" "${TARGET_DIR}/usr/sbin/revert_to_stock_s19_am2.sh"
    chmod +x "${TARGET_DIR}/usr/sbin/revert_to_stock_s19_am2.sh" 2>/dev/null || true
fi
MANIFEST_SRC="${BR2_EXTERNAL_DCENTOS_PATH}/../../../vendor-inputs/firmware-archive/stock-bitmain-manifest.json"
if [ -f "$MANIFEST_SRC" ]; then
    cp "$MANIFEST_SRC" "${TARGET_DIR}/etc/dcentos/stock-bitmain-manifest.json"
    chmod 644 "${TARGET_DIR}/etc/dcentos/stock-bitmain-manifest.json" 2>/dev/null || true
fi

# Install dashboard SPA
DASHBOARD_SRC="${BR2_EXTERNAL_DCENTOS_PATH}/../dashboard/dist/index.html"
DASHBOARD_DEST_DIR="${TARGET_DIR}/usr/share/dcentos-dashboard"
if [ -f "$DASHBOARD_SRC" ]; then
    mkdir -p "$DASHBOARD_DEST_DIR"
    cp "$DASHBOARD_SRC" "$DASHBOARD_DEST_DIR/index.html"
    chmod 644 "$DASHBOARD_DEST_DIR/index.html"
    gzip -9 -c "$DASHBOARD_SRC" > "$DASHBOARD_DEST_DIR/index.html.gz"
    sha256sum "$DASHBOARD_SRC" | awk '{print $1}' > "$DASHBOARD_DEST_DIR/index.html.sha256"
    chmod 644 "$DASHBOARD_DEST_DIR/index.html.gz" "$DASHBOARD_DEST_DIR/index.html.sha256"
else
    echo "DCENTos post-build ($BOARD_TARGET): ERROR: dashboard not found at $DASHBOARD_SRC" >&2
    exit 1
fi

# Install dcentos-init PID 1
DCENTOS_INIT="${BR2_EXTERNAL_DCENTOS_PATH}/../dcentrald/target/armv7-unknown-linux-musleabihf/release/dcentos-init"
if [ -f "$DCENTOS_INIT" ]; then
    rm -f "${TARGET_DIR}/sbin/init" 2>/dev/null || true
    cp "$DCENTOS_INIT" "${TARGET_DIR}/sbin/init"
    chmod 755 "${TARGET_DIR}/sbin/init"
    sha256sum "$DCENTOS_INIT" | cut -d' ' -f1 > "${TARGET_DIR}/etc/dcentos/dcentos-init.sha256"
else
    echo "DCENTos post-build ($BOARD_TARGET): ERROR: dcentos-init not found at $DCENTOS_INIT" >&2
    exit 1
fi

# Install fresh cross-compiled dcentrald
DCENTRALD_BIN="${BR2_EXTERNAL_DCENTOS_PATH}/../dcentrald/target/armv7-unknown-linux-musleabihf/release/dcentrald"
if [ -f "$DCENTRALD_BIN" ]; then
    STAGED_BIN="${TARGET_DIR}/usr/local/bin/dcentrald"
    cp "$DCENTRALD_BIN" "$STAGED_BIN"
    chmod 755 "$STAGED_BIN"
else
    echo "DCENTos post-build ($BOARD_TARGET): ERROR: dcentrald not found at $DCENTRALD_BIN" >&2
    exit 1
fi

. "${BR2_EXTERNAL_DCENTOS_PATH}/../scripts/lib/dcentrald_version_gate.sh"
dcent_require_dcentrald_version_match \
    "$TARGET_DIR" \
    "$STAGED_BIN" \
    "DCENTos post-build (${BOARD_TARGET})" \
    "${BR2_EXTERNAL_DCENTOS_PATH}/../dcentrald/Cargo.toml"

if command -v md5sum >/dev/null 2>&1; then
    md5sum "$STAGED_BIN" | cut -d' ' -f1 > "${TARGET_DIR}/etc/dcentos/dcentrald.md5"
fi

# Install /etc/dcentrald.toml from the hydro overlay template (/etc/dcentrald-default.toml)
TEMPLATE_CFG="${TARGET_DIR}/etc/dcentrald-default.toml"
if [ ! -f "$TEMPLATE_CFG" ]; then
    echo "DCENTos post-build ($BOARD_TARGET): ERROR: missing hydro config template $TEMPLATE_CFG" >&2
    exit 1
fi
sed -e "s/^voltage_mv = .*/voltage_mv = ${VOLTAGE_MV}/" \
    -e "s/^frequency_mhz = .*/frequency_mhz = ${FREQ_MHZ}/" \
    -e "s/^hostname = .*/hostname = \"dcentos-${BOARD_TARGET#am2-}\"/" \
    "$TEMPLATE_CFG" > "${TARGET_DIR}/etc/dcentrald.toml"
chmod 0644 "${TARGET_DIR}/etc/dcentrald.toml"

# Re-verify critical baked safety invariants in /etc/dcentrald.toml
BAKED_CFG="${TARGET_DIR}/etc/dcentrald.toml"
DANGEROUS_C=$(awk '
    /^\[/ { in_t = ($0 == "[thermal]") ? 1 : 0; next }
    in_t && /^[[:space:]]*dangerous_temp_c[[:space:]]*=/ {
        sub(/^[^=]*=[[:space:]]*/, "", $0); sub(/[[:space:]]*#.*$/, "", $0); print $0; exit
    }
' "$BAKED_CFG")
if [ -z "$DANGEROUS_C" ] || [ "$DANGEROUS_C" -gt 90 ]; then
    echo "DCENTos post-build ($BOARD_TARGET): ERROR: dangerous_temp_c=${DANGEROUS_C:-unset} exceeds <= 90 C cutoff" >&2
    exit 1
fi

HYDRO_ENABLED=$(awk '
    /^\[/ { in_h = ($0 == "[thermal.hydro]") ? 1 : 0; next }
    in_h && /^[[:space:]]*enabled[[:space:]]*=/ {
        sub(/^[^=]*=[[:space:]]*/, "", $0); sub(/[[:space:]]*#.*$/, "", $0); print $0; exit
    }
' "$BAKED_CFG")
if [ "$HYDRO_ENABLED" != "true" ]; then
    echo "DCENTos post-build ($BOARD_TARGET): ERROR: [thermal.hydro] enabled must be true" >&2
    exit 1
fi

MINING_ENABLED=$(awk '
    /^\[/ { in_m = ($0 == "[mining]") ? 1 : 0; next }
    in_m && /^[[:space:]]*enabled[[:space:]]*=/ {
        sub(/^[^=]*=[[:space:]]*/, "", $0); sub(/[[:space:]]*#.*$/, "", $0); print $0; exit
    }
' "$BAKED_CFG")
if [ "$MINING_ENABLED" != "true" ]; then
    echo "DCENTos post-build ($BOARD_TARGET): ERROR: [mining] enabled must be true" >&2
    exit 1
fi

FAN_MIN_PWM=$(awk '
    /^\[/ { in_t = ($0 == "[thermal]") ? 1 : 0; next }
    in_t && /^[[:space:]]*fan_min_pwm[[:space:]]*=/ {
        sub(/^[^=]*=[[:space:]]*/, "", $0); sub(/[[:space:]]*#.*$/, "", $0); print $0; exit
    }
' "$BAKED_CFG")
FAN_MAX_PWM=$(awk '
    /^\[/ { in_t = ($0 == "[thermal]") ? 1 : 0; next }
    in_t && /^[[:space:]]*fan_max_pwm[[:space:]]*=/ {
        sub(/^[^=]*=[[:space:]]*/, "", $0); sub(/[[:space:]]*#.*$/, "", $0); print $0; exit
    }
' "$BAKED_CFG")
if [ -z "$FAN_MIN_PWM" ] || [ "$FAN_MIN_PWM" -lt 10 ] || [ -z "$FAN_MAX_PWM" ] || [ "$FAN_MAX_PWM" -gt 30 ]; then
    echo "DCENTos post-build ($BOARD_TARGET): ERROR: baked fan_min_pwm=${FAN_MIN_PWM:-unset} / fan_max_pwm=${FAN_MAX_PWM:-unset} outside 10..30 floor/ceiling" >&2
    exit 1
fi

# Stamp exact board identity
printf '%s\n' "am2" > "${TARGET_DIR}/etc/dcentos/board_family"
printf '%s\n' "$BOARD_TARGET" > "${TARGET_DIR}/etc/dcentos/board_target"
printf '%s\n' "zynq-bm3-am2-hydro" > "${TARGET_DIR}/etc/dcentos/platform"
printf '%s\n' "hydro" > "${TARGET_DIR}/etc/dcentos/cooling_medium"
if [ -n "$CHIP_FAMILY" ]; then
    printf '%s\n' "$CHIP_FAMILY" > "${TARGET_DIR}/etc/dcentos/asic_family"
fi

# Embed release public key when supplied
if [ -n "${DCENT_RELEASE_PUBKEY_FILE:-}" ]; then
    [ -f "${DCENT_RELEASE_PUBKEY_FILE}" ] || {
        echo "DCENTos post-build ($BOARD_TARGET): ERROR: release pubkey not found" >&2
        exit 1
    }
    if [ -n "${DCENT_RELEASE_ANCHOR_FILE:-}" ] && [ -f "${DCENT_RELEASE_ANCHOR_FILE}" ]; then
        cp "${DCENT_RELEASE_ANCHOR_FILE}" "${TARGET_DIR}/etc/dcentos/release_ed25519.pub"
    else
        cp "${DCENT_RELEASE_PUBKEY_FILE}" "${TARGET_DIR}/etc/dcentos/release_ed25519.pub"
    fi
    chmod 644 "${TARGET_DIR}/etc/dcentos/release_ed25519.pub"
elif [ "${DCENT_REQUIRE_RELEASE_KEY:-0}" = "1" ]; then
    echo "DCENTos post-build ($BOARD_TARGET): ERROR: DCENT_REQUIRE_RELEASE_KEY=1 without DCENT_RELEASE_PUBKEY_FILE" >&2
    exit 1
fi

# Release posture & runtime policy provisioning
. "${BR2_EXTERNAL_DCENTOS_PATH}/../scripts/lib/release_image_provision.sh"
python3 "${BR2_EXTERNAL_DCENTOS_PATH}/../scripts/provision_runtime_policy.py" "$TARGET_DIR"
dcent_provision_release_image "$TARGET_DIR" "$BOARD_TARGET"

echo "DCENTos post-build (${BOARD_TARGET}): hydro rootfs prepared (chip=${CHIP_FAMILY:-unset}, ${VOLTAGE_MV}mV, ${FREQ_MHZ}MHz)."
