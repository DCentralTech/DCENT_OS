#!/bin/sh
# Host-safe proof that every historical CV1835 mutation/recovery route is retired.

set -eu

SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
PROJECT_DIR=$(CDPATH= cd "$SCRIPT_DIR/.." && pwd)
REPO_ROOT=$(CDPATH= cd "$PROJECT_DIR/../.." && pwd)
BOARD_DIR="$PROJECT_DIR/br2_external_dcentos/board/cvitek/cv1835-s19jpro"
OVERLAY="$BOARD_DIR/rootfs-overlay"
API_SOURCE="$PROJECT_DIR/dcentrald/dcentrald-api/src/routes/restore_to_stock.rs"
API_TEST="$PROJECT_DIR/dcentrald/dcentrald-api/tests/restore_to_stock_routes.rs"
BUILD_DRIVER="$SCRIPT_DIR/build_in_docker.sh"
STANDALONE_BUILD="$SCRIPT_DIR/build_cv1835_s19jpro.sh"
OVERLAY_PLANNER="$SCRIPT_DIR/cv1835_overlay_plan.py"
NAME_TEST="$SCRIPT_DIR/test_firmware_release_name.sh"
UPDATER="$SCRIPT_DIR/safe_sysupgrade_cv_emmc.sh"
REVERT="$SCRIPT_DIR/revert_to_stock_cv1835.sh"
POST_BUILD="$BOARD_DIR/post-build.sh"
POST_IMAGE="$BOARD_DIR/post-image.sh"
BOARD_README="$BOARD_DIR/README.md"
DEFCONFIG="$PROJECT_DIR/br2_external_dcentos/configs/dcentos_cv1835_s19jpro_defconfig"
BOOTCMD="$BOARD_DIR/uboot-bootcmd.txt"
S99VERIFY="$OVERLAY/etc/init.d/S99verify"
LINUX_FRAGMENT="$BOARD_DIR/linux-config-fragment.cfg"
HAL_FACTORY="$PROJECT_DIR/dcentrald/dcentrald-hal/src/platform/mod.rs"
HAL_CVITEK="$PROJECT_DIR/dcentrald/dcentrald-hal/src/platform/cvitek.rs"
DAEMON_MAIN="$PROJECT_DIR/dcentrald/dcentrald/src/main.rs"
CARGO_BUILDER="$SCRIPT_DIR/build-dcentrald.sh"
SOURCE_CLOSURE="$SCRIPT_DIR/source_closure.py"
MATRIX_JSON="$PROJECT_DIR/docs/architecture/hardware_enablement_matrix.json"
SCHEMA_HARDWARE="$REPO_ROOT/projects/dcent-schema/src/hardware.rs"
SCHEMA_CAPABILITY="$REPO_ROOT/projects/dcent-schema/src/capability.rs"
TOOLBOX="$REPO_ROOT/projects/dcent-toolbox/src/dcent_toolbox"
TOOLBOX_INSTALLER="$TOOLBOX/core/installer.py"
TOOLBOX_CLI="$TOOLBOX/cli/commands/install.py"
TOOLBOX_ROUTES="$TOOLBOX/tui/install/routes.py"
TOOLBOX_READINESS="$TOOLBOX/core/flash_readiness.py"
TOOLBOX_REVERT="$TOOLBOX/tui/widgets/revert_to_stock_wizard.py"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/dcent-cv1835-retirement.XXXXXX")
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

PASS=0
FAIL=0

ok() {
    PASS=$((PASS + 1))
    printf 'ok %d - %s\n' "$PASS" "$1"
}

not_ok() {
    FAIL=$((FAIL + 1))
    printf 'not ok - %s\n' "$1" >&2
}

assert_file() {
    if [ -f "$2" ]; then ok "$1"; else not_ok "$1 (missing $2)"; fi
}

assert_absent() {
    if [ ! -e "$2" ] && [ ! -L "$2" ]; then
        ok "$1"
    else
        not_ok "$1 (unexpected $2)"
    fi
}

assert_matches() {
    if grep -Eq -- "$2" "$3"; then ok "$1"; else not_ok "$1"; fi
}

assert_not_matches() {
    if grep -En -- "$2" "$3" >"$WORK/unexpected.out" 2>/dev/null; then
        not_ok "$1"
        cat "$WORK/unexpected.out" >&2
    else
        ok "$1"
    fi
}

assert_eq() {
    if [ "$2" = "$3" ]; then
        ok "$1"
    else
        not_ok "$1 (expected=$2 actual=$3)"
    fi
}

assert_builtin_refusal() {
    label=$1
    script=$2
    expected_messages=$3

    assert_file "$label exists" "$script"
    if sh -n "$script"; then ok "$label parses"; else not_ok "$label parses"; fi
    unexpected=$(awk '
        /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
        $1 != "printf" && $1 != "exit" { print NR ":" $0 }
    ' "$script")
    assert_eq "$label executable grammar is printf plus exit" "" "$unexpected"
    assert_eq "$label message count" "$expected_messages" "$(grep -Ec '^printf ' "$script")"
    assert_eq "$label has one unconditional refusal exit" 1 "$(grep -Ec '^exit 78$' "$script")"

    set +e
    PATH="$WORK/empty-path" /bin/sh "$script" --help ignored >"$WORK/refusal.out" 2>&1
    rc=$?
    set -e
    assert_eq "$label refuses every argument without external commands" 78 "$rc"
}

assert_builtin_refusal 'CV updater' "$UPDATER" 3
assert_builtin_refusal 'CV stock revert' "$REVERT" 3
assert_builtin_refusal 'standalone CV build entry point' "$STANDALONE_BUILD" 3
assert_file 'CV overlay planner exists' "$OVERLAY_PLANNER"
assert_matches 'CV overlay planner is not_implemented' \
    'DENIED_EXECUTION = "not_implemented"' "$OVERLAY_PLANNER"
assert_matches 'CV overlay planner exits EX_UNAVAILABLE' \
    'EX_UNAVAILABLE = 78' "$OVERLAY_PLANNER"
assert_not_matches 'CV overlay planner has no storage-mutation API' \
    'nandwrite|flash_erase|nanddump|/dev/mtd|/dev/mmc' "$OVERLAY_PLANNER"
assert_matches 'updater pins the held FIP digest' \
    '874efb83b18a5cfbf76f1a9b514438813ced1aa279a115678c3cd9c50a66fd2e' "$UPDATER"
assert_matches 'updater records BuiltInVolatile mutation denial' \
    'BuiltInVolatile/mutation-denied' "$UPDATER"
assert_matches 'updater records p2 selector geometry without implementing it' \
    'LBA 40960 \(0xa000\), 2048 sectors' "$UPDATER"

assert_absent 'guessed fw_env.config is absent' "$OVERLAY/etc/fw_env.config"
assert_absent 'retired CV board directory is absent' "$BOARD_DIR"
assert_absent 'retired CV runtime is absent' "$HAL_CVITEK"
assert_file 'held stock ABI remains available' "$PROJECT_DIR/br2_external_dcentos/board/cvitek/r16-stock-evidence/ABI_INVENTORY.md"
assert_file 'CV retirement decision is documented' "$PROJECT_DIR/docs/CV1835_STATUS.md"

# Clean kernel-ABI CV1835 overlay and 6 userspace-only defconfigs must remain
# strictly free of every retired brick vector (no 0x0500D000 devmem UART,
# no 0x43C0xxxx fake FPGA, no 0x03005D00/04 reboot reg, no kernel/FIP/p1/GPT write).
CV_COMMON="$PROJECT_DIR/br2_external_dcentos/board/cvitek/cv1835-common"
assert_file 'clean CV1835 common post-build exists' "$CV_COMMON/post-build.sh"
assert_file 'clean CV1835 common post-image exists' "$CV_COMMON/post-image.sh"
assert_file 'clean CV1835 common S82dcentrald exists' "$CV_COMMON/rootfs-overlay/etc/init.d/S82dcentrald"
assert_file 'clean CV1835 common default config exists' "$CV_COMMON/rootfs-overlay/etc/dcentrald-default.toml"
assert_absent 'clean CV1835 overlay ships no fw_env.config' "$CV_COMMON/rootfs-overlay/etc/fw_env.config"
assert_matches 'clean CV1835 default config enforces Home PWM-30 cap' \
    '^fan_max_pwm[[:space:]]*=[[:space:]]*30$' "$CV_COMMON/rootfs-overlay/etc/dcentrald-default.toml"
assert_matches 'clean CV1835 default config enforces thermal floor' \
    '^fan_min_pwm[[:space:]]*=[[:space:]]*10$' "$CV_COMMON/rootfs-overlay/etc/dcentrald-default.toml"
for script_check in \
    "$CV_COMMON/post-build.sh" \
    "$CV_COMMON/post-image.sh" \
    "$CV_COMMON/rootfs-overlay/etc/init.d/S82dcentrald"; do
    if sh -n "$script_check"; then
        ok "clean CV1835 script parses: $(basename "$script_check")"
    else
        not_ok "clean CV1835 script parses: $(basename "$script_check")"
    fi
    assert_not_matches "clean CV1835 script free of brick-vector MMIO/raw-eMMC writes: $(basename "$script_check")" \
        '0x0500[dD]000|0x43[cC]0|0x03005[dD]0[04]|devmem|dd[[:space:]]+.*mmcblk0p1|blkdiscard[[:space:]]+/dev/mmcblk0p1|/dev/mmcblk0boot[01]|fw_setenv' \
        "$script_check"
done
for cv_defconfig in \
    dcentos_cv1835_s19jpro_defconfig \
    dcentos_cv1835_s19kpro_defconfig \
    dcentos_cv1835_s19xp_defconfig \
    dcentos_cv1835_s19jxp_defconfig \
    dcentos_cv1835_t21_defconfig \
    dcentos_cv1835_s21plus_hydro_defconfig; do
    cfg="$PROJECT_DIR/br2_external_dcentos/configs/$cv_defconfig"
    assert_file "clean CV1835 defconfig exists: $cv_defconfig" "$cfg"
    assert_not_matches "clean CV1835 defconfig builds no kernel/bootloader/fw_env: $cv_defconfig" \
        'BR2_LINUX_KERNEL=y|BR2_TARGET_UBOOT=y|fw_env\.config|board/cvitek/cv1835-s19jpro|safe_sysupgrade_cv_emmc' \
        "$cfg"
done

set +e
bash "$BUILD_DRIVER" --target cv1835-u3s19xph >"$WORK/build-driver.out" 2>&1
build_rc=$?
set -e
assert_eq 'generic build driver refuses unadmitted CV targets before Docker/build work' 78 "$build_rc"
assert_matches 'generic build refusal denies unadmitted CV artifact lane' \
    'has no firmware, sysupgrade, or supported artifact build lane' "$WORK/build-driver.out"
assert_not_matches 'generic build driver contains no raw-eMMC CV sysupgrade tarball authority' \
    'TARBALL_NAME="dcentos-sysupgrade-cv1835' "$BUILD_DRIVER"
assert_not_matches 'generic build driver does not redirect around its own refusal' \
    'use scripts/build_cv1835_s19jpro\.sh' "$BUILD_DRIVER"
assert_not_matches 'source-closure target set grants no CV build membership' \
    '^[[:space:]]*"cv1835-s19jpro":[[:space:]]*\(' "$SOURCE_CLOSURE"
assert_not_matches 'standalone Cargo builder advertises no CV target' \
    '^[[:space:]]*cvitek\)|Valid targets:.*cvitek|^[#[:space:]]*cvitek[[:space:]]+-' \
    "$CARGO_BUILDER"
assert_matches 'shared matrix binds promoted CV1835 strictly to reversible nvdata overlay (never raw eMMC)' \
    '"board_target":"cv1835-s19jpro".*"update_mechanism":"cv1835_nvdata_overlay"' \
    "$MATRIX_JSON"
assert_matches 'shared matrix keeps unadmitted CV1835 target with no artifact' \
    '"board_target":"cv1835-u3s19xph".*"artifact_kind":"none".*"artifact_maturity":"not_implemented"' \
    "$MATRIX_JSON"
assert_matches 'hardware enablement matrix uses current schema 4' \
    '^[[:space:]]*"schema":[[:space:]]*4,' "$MATRIX_JSON"
assert_matches 'shared schema has a typed absent-artifact kind' \
    '^[[:space:]]*None,[[:space:]]*$' "$SCHEMA_HARDWARE"
assert_matches 'shared schema has typed not-implemented artifact maturity' \
    '^[[:space:]]*NotImplemented,[[:space:]]*$' "$SCHEMA_HARDWARE"
assert_not_matches 'capability schema contains no CV deployment unlock' \
    'cv1835-emmc-proven|Cv1835EmmcProven' "$SCHEMA_CAPABILITY"

assert_matches 'automatic detection checks controller identity before construction' \
    'cv1835_retirement::require_supported_controller' "$HAL_FACTORY"
assert_not_matches 'factory contains no retired runtime module or constructor' \
    'mod cvitek;|mod cvitek_cold_boot;|mod cvitek_pinmux;|CViTekPlatform::new' "$HAL_FACTORY"
assert_matches 'retained stock evidence remains test-only' \
    '^mod cvitek_stock_evidence;' "$HAL_FACTORY"
assert_not_matches 'retirement guard has no environment override' \
    'std::env::(var|var_os|vars|vars_os)|lab_env|ACCEPT_INFERRED|EXPERIMENTAL_RUNTIME' \
    "$PROJECT_DIR/dcentrald/dcentrald-hal/src/platform/cv1835_retirement.rs"
assert_not_matches 'daemon safe-off exposes no CV power mutation' \
    'CvitekDisablePsu|platform::cvitek::disable_psu' "$DAEMON_MAIN"
assert_matches 'safe-off leaves fans unchanged when power cut is unproven' \
    'if rc != 0 \{' "$DAEMON_MAIN"
assert_matches 'safe-off failure returns before fan mutation' \
    'power cut was not proven; fans are left unchanged' "$DAEMON_MAIN"
awk '
    /^(async )?fn run_safe_off_oneshot\(\)/ { in_safe_off = 1 }
    in_safe_off { print }
    in_safe_off && /^fn run_verify_bundle_oneshot\(/ { exit }
' "$DAEMON_MAIN" > "$WORK/safe-off-function.rs"
safe_off_failure_guard_line=$(grep -nF 'if rc != 0 {' "$WORK/safe-off-function.rs" | head -n 1 | cut -d: -f1)
safe_off_fan_mutation_line=$(grep -nF 'let quiet_pwm =' "$WORK/safe-off-function.rs" | head -n 1 | cut -d: -f1)
if [ -n "$safe_off_failure_guard_line" ] &&
   [ -n "$safe_off_fan_mutation_line" ] &&
   [ "$safe_off_failure_guard_line" -lt "$safe_off_fan_mutation_line" ]; then
    ok 'safe-off failure guard precedes every quiet-fan mutation'
else
    not_ok 'safe-off failure guard must precede every quiet-fan mutation'
fi

assert_file 'toolbox retains the read-only CV artifact classifier' \
    "$TOOLBOX/core/cv1835_artifact_state.py"
assert_matches 'toolbox CV artifact classifier declares its read-only boundary' \
    'classifier is \*\*read-only\*\*' "$TOOLBOX/core/cv1835_artifact_state.py"
assert_not_matches 'toolbox CV artifact observations cannot claim install authorization' \
    'Persistent install is unlocked|unlock persistent install' \
    "$TOOLBOX/core/cv1835_artifact_state.py"
assert_not_matches 'toolbox planner registers no CV install fact or unlock' \
    'board_family="cv1835"|cv1835-emmc-proven|DCENT_CV1835_EMMC_PROVEN' \
    "$TOOLBOX_INSTALLER"
assert_not_matches 'toolbox CLI exposes no CV install unlock' \
    'accept-cv1835-emmc-lab|accept_cv1835_emmc_lab|DCENT_CV1835_EMMC_PROVEN' \
    "$TOOLBOX_CLI"
assert_not_matches 'toolbox TUI exposes no CV route or env unlock' \
    'cv1835-runtime-only-lab|emmc-lab|DCENT_CV1835_EMMC_PROVEN' \
    "$TOOLBOX_ROUTES"
assert_not_matches 'toolbox readiness advertises no CV artifact or route' \
    'dcentos-sysupgrade-cv1835|cv1835-[a-z0-9-]*emmc-lab|DCENT_CV1835_EMMC_PROVEN' \
    "$TOOLBOX_READINESS"
assert_not_matches 'toolbox revert wizard exposes no CV executable route' \
    '^[[:space:]]*"cv1835(-[^"]*)?":[[:space:]]*"scripts/' "$TOOLBOX_REVERT"

if sh "$NAME_TEST" >"$WORK/name-test.out"; then
    ok 'firmware release-name suite rejects CV and retains other families'
else
    not_ok 'firmware release-name suite rejects CV and retains other families'
    cat "$WORK/name-test.out" >&2
fi

assert_not_matches 'restore API contains no guessed CV signature/device/helper' \
    'cv1835-bm1362|/dev/mmcblk0boot0|/dev/mmcblk0p2|revert_to_stock_cv1835_s19j\.sh' \
    "$API_SOURCE"
assert_matches 'restore tests pin CV profile absence' \
    'profile_for\("cv1835-bm1362"\)\.is_none\(\)' "$API_TEST"
assert_matches 'restore tests prevent speculative CV contract regression' \
    'fn cv1835_speculative_restore_profile_cannot_reappear\(\)' "$API_TEST"

printf 'CV1835 brick-vector retirement tests: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
