#!/bin/bash
# Blocking offline behavior and safety tests. Every suite has an explicit call.
# No full Cargo workspace build, restricted-input cross build, or receipt corpus.
#
# Scheduling (2026-10-11, lane R9): the tier must hold the ten-minute budget on
# a 2.0 GHz 16-vCPU host. Suites whose fixtures are isolated (mktemp /
# tempfile.TemporaryDirectory / PID-suffixed directories) or that only read
# source run in a bounded parallel pool (DCENT_BLOCKING_JOBS, default 4). The
# cargo suites share the dcentrald target directory and CARGO_HOME, so
# they form one internally serialized lane (group "cargo", concurrency 1) that
# runs alongside the main pool; nothing in the main pool touches cargo state
# (audited 2026-10-11: no main-group suite invokes cargo, flocks a shared lock
# or writes outside its own sandbox). FAIL_FAST=1 keeps the historical strictly
# serial semantics: roster order, stop at the first failure. PASS/FAIL lines
# are always emitted in roster order and keep their historical one-line
# formats for the pre-commit hook, ~/bin/dcent-gates-as-root and PROJECT_LOG
# evidence. Each suite runs under `timeout` (hang guard,
# DCENT_BLOCKING_SUITE_TIMEOUT, default 900 s) so one wedged suite can no
# longer wedge the whole tier past the budget; the 600 s wall check at the end
# is unchanged, and a final scheduler invariant proves every roster entry was
# reported exactly once.
#
# The roster heredoc is load-bearing beyond execution:
#   * check_test_gate_reachability.py proves every scripts/test_*.sh has an
#     active gate path by scanning these literal command lines; each line must
#     keep interpreter + target in shell command position (the trailing
#     "## G=... L=..." scheduling metadata parses as a shell comment to it).
#   * test_blocking_gate_runner.py parses the same roster to build its
#     behavioral fixtures (dispatch, failure propagation, skip refusal,
#     fail-fast, prerequisites, ten-minute budget).
#
# No set -e: a scheduler must observe nonzero child exits as data, never die
# on them. Every internal failure path exits explicitly.
# umask 022 (2026-10-14): direct dcentos-user invocations inherit the login
# profile's 0002, which makes guarded fixtures (no group/other write) fail
# with confusing per-suite errors; the root wrapper's environment never
# showed this. Pin the mode-creating environment so both run identically.
umask 022
set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR/.." || { echo "ERROR: cannot enter project directory" >&2; exit 1; }
FAIL_FAST=${1:-0}
case "$FAIL_FAST" in 0|1) ;; *) echo "Usage: $0 [0|1 (fail fast)]" >&2; exit 2 ;; esac
[ "$#" -le 1 ] || { echo "ERROR: unexpected blocking arguments" >&2; exit 2; }
started=$(date +%s)
passed=0
failures=0
failed_suites=''

die() {
    printf 'ERROR: %s\n' "$1" >&2
    exit 1
}

# Some legacy children exit zero when a prerequisite is absent. A blocking
# suite must execute its tests; never turn their skip/zero-test summaries
# into a green gate just because the child returned zero.
suite_did_not_execute() {
    if printf '%s\n' "$1" | grep -Eq '(^SKIP:|^OK \(skipped=[1-9]|(^|, )[1-9][0-9]* skipped|^PASS: .*\(skipped\)|^Ran 0 tests|^test result: ok\. [0-9]+ passed; [0-9]+ failed; [1-9][0-9]* ignored;)'; then
        return 0
    fi
    # Guard Rust `cargo test` suites: a blocking roster entry can never pass
    # when 0 Rust tests executed (`running 0 tests` / `0 passed; ... filtered out`).
    if printf '%s\n' "$1" | grep -Eq '(^running 0 tests$|^test result: ok\. 0 passed;)' \
        && ! printf '%s\n' "$1" | grep -Eq '^test result: ok\. [1-9][0-9]* passed;'; then
        return 0
    fi
    return 1
}

# Required behavior must execute: a missing utility is an error, never a skip.
[ "$(uname -s)" = Linux ] || { echo "ERROR: blocking gates require Linux (WSL on Windows)." >&2; exit 1; }
for prerequisite in python3 sh bash cc cargo rustup flock openssl busybox fw_setenv fw_printenv git awk sed grep tar sha256sum od tail mktemp timeout sleep mv mksquashfs unsquashfs mkimage dumpimage arm-linux-gnueabihf-gcc mkfs.fat mke2fs mcopy debugfs; do
    command -v "$prerequisite" >/dev/null 2>&1 || {
        printf 'ERROR: blocking prerequisite is missing: %s\n' "$prerequisite" >&2
        exit 1
    }
done
busybox ash -c ':' || exit 1
python3 -c 'import sys, pytest; assert sys.version_info >= (3, 10)' || exit 1

# ---------------------------------------------------------------------------
# Suite roster. One suite per line: <literal command> ## G=<group> L=<label>.
# The command text is exactly what executes (under the hang-guard timeout).
# Groups: main = isolated/read-only suites, run in the parallel pool;
#         cargo = suites sharing dcentrald's target directory.
# (read -d '' is the pure-builtin way to slurp the heredoc; it returns 1 at
# EOF because no NUL delimiter exists, hence the explicit guard.)
IFS= read -r -d '' ROSTER <<'DCENT_BLOCKING_ROSTER' || true
python3 -I scripts/check_release_gates.py --self-test ## G=main L=check_release_gates.py
python3 scripts/test_release_build_identity.py ## G=main L=test_release_build_identity.py
python3 scripts/test_release_dashboard.py ## G=main L=test_release_dashboard.py
python3 scripts/test_release_input_profiles.py ## G=main L=test_release_input_profiles.py
python3 scripts/test_release_producer.py ## G=main L=test_release_producer.py
python3 scripts/test_release_runtime_exports.py ## G=main L=test_release_runtime_exports.py
python3 scripts/test_release_capsule_registry_admission.py ## G=main L=test_release_capsule_registry_admission.py
python3 scripts/test_rootfs_package_version.py ## G=main L=test_rootfs_package_version.py
python3 scripts/test_package_nand_fit_workspace.py ## G=main L=test_package_nand_fit_workspace.py
python3 scripts/test_prepare_release_am2_boot.py ## G=main L=test_prepare_release_am2_boot.py
python3 scripts/test_release_stage_boot.py ## G=main L=test_release_stage_boot.py
sh scripts/test_release_am2_boot_reproduction.sh ## G=main L=test_release_am2_boot_reproduction.sh
python3 scripts/test_current_bm1398_sd_profiles.py ## G=main L=test_current_bm1398_sd_profiles.py
python3 scripts/test_native_s19j_sd.py ## G=main L=test_native_s19j_sd.py
python3 scripts/test_native_s19j_idle_manifest.py ## G=main L=test_native_s19j_idle_manifest.py
python3 scripts/test_native_s19j_idle_supervisor.py ## G=main L=test_native_s19j_idle_supervisor.py
python3 scripts/test_native_s19j_idle_process_stop.py ## G=main L=test_native_s19j_idle_process_stop.py
python3 scripts/test_sd_image_determinism.py ## G=main L=test_sd_image_determinism.py
python3 scripts/test_sd_image_am2_targets.py ## G=main L=test_sd_image_am2_targets.py
python3 scripts/test_sd_media_soak.py ## G=main L=test_sd_media_soak.py
python3 scripts/test_shared_post_image.py ## G=main L=test_shared_post_image.py
python3 scripts/test_runtime_policy_provision.py ## G=main L=test_runtime_policy_provision.py
python3 scripts/test_runtime_image_manifest.py ## G=main L=test_runtime_image_manifest.py
sh scripts/test_sd_signing_gate_static.sh ## G=main L=test_sd_signing_gate_static.sh
sh scripts/test_sign_sd_image.sh ## G=main L=test_sign_sd_image.sh
sh scripts/test_sign_release_artifact.sh ## G=main L=test_sign_release_artifact.sh
sh scripts/test_sign_stock_manifest.sh ## G=main L=test_sign_stock_manifest.sh
sh scripts/test_release_signing_authority.sh ## G=main L=test_release_signing_authority.sh
sh scripts/test_host_path_text.sh ## G=main L=test_host_path_text.sh
sh scripts/test_verify_sysupgrade_signature.sh ## G=main L=test_verify_sysupgrade_signature.sh
sh scripts/test_release_image_provision.sh ## G=main L=test_release_image_provision.sh
sh scripts/test_release_posture_default.sh ## G=main L=test_release_posture_default.sh
sh scripts/test_public_artifact_release_gate.sh ## G=main L=test_public_artifact_release_gate.sh
bash scripts/test_release_train.sh ## G=main L=test_release_train.sh
bash scripts/test_release_capsule_target_policy.sh ## G=main L=test_release_capsule_target_policy.sh
python3 scripts/test_shipped_watchdogs.py ## G=main L=test_shipped_watchdogs.py
# Ledger artifact-integrity tripwire (armed 2026-10-15, wave-15 ledger-restore):
# the wave-12/13/14 cherry-pick unions silently dropped parts of lanes while
# other parts landed (AUDIT: ).
# This suite pins every ledger-claimed durable artifact in
#  (exists + non-empty,
# no duplicate paths, restoration-set coverage floor) and ratchets the
# SUPERIORITY-MATRIX.md headline counts to matrix.json. Read-only, <1 s,
# offline, no cargo/network state. Battery 97 -> 98.
python3 scripts/test_ledger_artifact_integrity.py ## G=main L=test_ledger_artifact_integrity.py
# CV1835 eMMC containment-journey pin (armed 2026-10-16, wave-19 cv1835-emmc):
# the honesty tripwire for the first end-to-end route evidence on the
# cv1835 board class — pins the refusal-stub bytes + live rc-78 behavior,
# the banked twin transcripts (six/six invocation classes, zero mutation
# across both boots, pinned GPT topology + all-zero marker selector), the
# guard-suite verdicts, the per-model evidence capsule through all five
# capsule-rail gates, and the install_matrix cv1835 rows NOT moving
# (containment evidence moves no maturity word). Read-only, <1 s, offline,
# hermetic (only executes the refusal script itself in a temp dir).
# Battery 103 -> 104 (wave-19 cv1835-emmc +1).
python3 scripts/test_cv1835_emmc_journey.py ## G=main L=test_cv1835_emmc_journey.py
# Registry/surface tripwire tier (armed 2026-10-14, wave-12): these 19 suites
# are the drift detectors for every pinned registry (module/source/effect/
# integration censuses). They sat OUTSIDE the battery since inception, which
# is how daemon_surface drifted 53 commits and api_surface failed on clean
# main without any gate noticing. All are read-only python suites (2-5 s
# each, hermetic fixtures, no cargo/network state) so they join the main
# parallel pool. Regeneration is manual (--write-registry / --update) and
# MUST carry per-delta attribution per the drift-repin convention.
python3 scripts/test_dcentos_init_surface_registry.py ## G=main L=test_dcentos_init_surface_registry.py
python3 scripts/test_dcentrald_api_grpc_surface_registry.py ## G=main L=test_dcentrald_api_grpc_surface_registry.py
python3 scripts/test_dcentrald_api_surface_registry.py ## G=main L=test_dcentrald_api_surface_registry.py
python3 scripts/test_dcentrald_api_types_module_registry.py ## G=main L=test_dcentrald_api_types_module_registry.py
python3 scripts/test_dcentrald_asic_module_registry.py ## G=main L=test_dcentrald_asic_module_registry.py
python3 scripts/test_dcentrald_autotuner_module_registry.py ## G=main L=test_dcentrald_autotuner_module_registry.py
python3 scripts/test_dcentrald_bridge_surface_registry.py ## G=main L=test_dcentrald_bridge_surface_registry.py
python3 scripts/test_dcentrald_chip_analysis_surface_registry.py ## G=main L=test_dcentrald_chip_analysis_surface_registry.py
python3 scripts/test_dcentrald_common_surface_registry.py ## G=main L=test_dcentrald_common_surface_registry.py
python3 scripts/test_dcentrald_daemon_surface_registry.py ## G=main L=test_dcentrald_daemon_surface_registry.py
python3 scripts/test_dcentrald_diagnostics_module_registry.py ## G=main L=test_dcentrald_diagnostics_module_registry.py
python3 scripts/test_dcentrald_fabric_lease_surface_registry.py ## G=main L=test_dcentrald_fabric_lease_surface_registry.py
python3 scripts/test_dcentrald_hal_module_registry.py ## G=main L=test_dcentrald_hal_module_registry.py
python3 scripts/test_dcentrald_re_catalog_surface_registry.py ## G=main L=test_dcentrald_re_catalog_surface_registry.py
python3 scripts/test_dcentrald_silicon_profiles_module_registry.py ## G=main L=test_dcentrald_silicon_profiles_module_registry.py
python3 scripts/test_dcentrald_stratum_module_registry.py ## G=main L=test_dcentrald_stratum_module_registry.py
python3 scripts/test_dcentrald_thermal_module_registry.py ## G=main L=test_dcentrald_thermal_module_registry.py
python3 scripts/test_evidence_registry_ledger_convergence.py ## G=main L=test_evidence_registry_ledger_convergence.py
python3 scripts/test_foundational_registry_ledger_convergence.py ## G=main L=test_foundational_registry_ledger_convergence.py
# Install-guide sync tripwire (armed 2026-10-15, wave-15 install-ux): re-renders the operator INSTALL-GUIDE/QUICKSTART from the four machine sources and byte-compares; read-only, <1 s (verified standalone 8/8 from DCENT_OS_Antminer).
python3 scripts/test_install_guide_sync.py ## G=main L=test_install_guide_sync.py
# Support-matrix drift tripwire (armed 2026-10-15, wave-14 support-matrix-gate):
# the root install-routing truth gate. It sat OUTSIDE the battery while
# skus.conf grew 70 registry-reconciled rows and model.rs gained the shared
# S9i/S9j arm the old parser died on, so ~65 errors accumulated silently.
# Read-only, fast (<2 s), offline, no cargo/network state. Two entries, the
# house pattern from check_i2c_transaction_labeling: the gate itself
# (--quiet still prints the unconditional coverage census line) and its
# --self-test negative controls (parser shapes, bidirectional baseline law,
# explicit-unknown chip tokens).
python3 ../../scripts/check_support_matrix_drift.py --quiet ## G=main L=check_support_matrix_drift.py
python3 ../../scripts/check_support_matrix_drift.py --self-test ## G=main L=check_support_matrix_drift.py self-test
# Gate-selector resolution (WP-03/RG-05, 0.11.0): every cargo-test selector the gates use must match the tests it pins; static source parse, read-only, ~14 s, no cargo/network state.
python3 -I scripts/check_gate_selectors.py --self-test ## G=main L=check_gate_selectors.py self-test
python3 -I scripts/check_gate_selectors.py --strict ## G=main L=check_gate_selectors.py
cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-common --lib -- --skip held_bosminer_binary_pins_complete_nonce_code_path ## G=cargo L=dcentrald-common full library
cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-common --lib runtime_policy ## G=cargo L=dcentrald-common runtime_policy
cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-common --lib mutation_disposition:: ## G=cargo L=dcentrald-common mutation_disposition
sh scripts/test_amlogic_identity_guard.sh ## G=main L=test_amlogic_identity_guard.sh
sh scripts/test_dcentrald_crash_restart_policy.sh ## G=main L=test_dcentrald_crash_restart_policy.sh
python3 scripts/test_dcentrald_wrapper_identity.py ## G=main L=test_dcentrald_wrapper_identity.py
sh scripts/test_amlogic_boot_safe_state.sh ## G=main L=test_amlogic_boot_safe_state.sh
python3 scripts/test_amlogic_gpio437_policy.py ## G=main L=test_amlogic_gpio437_policy.py
cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-common --lib amlogic_gpio437:: ## G=cargo L=dcentrald-common amlogic_gpio437
cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-api-types --lib fpga_bitstream ## G=cargo L=dcentrald-api-types fpga_bitstream
# A8 restored assertions, FU-49 checks, and W1-D17 stock media controls (0-Rust-tests guarded, WP-01r).
python3 scripts/test_run_required_cargo_tests.py ## G=main L=test_run_required_cargo_tests.py
python3 scripts/run_required_cargo_tests.py --require-test bm1393::tests::issue2_captured_vil_read_is_crc5_32 -- cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-asic --lib bm1393::tests::issue2_captured_vil_read_is_crc5_32 -- --exact ## G=cargo L=WP-01r issue2_captured_vil_read_is_crc5_32
python3 scripts/run_required_cargo_tests.py --require-test bm1387::tests::pr054_s9_family_disambiguation::bm1393_command_crc_is_crc5_not_crc8_tbd -- cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-asic --lib bm1387::tests::pr054_s9_family_disambiguation::bm1393_command_crc_is_crc5_not_crc8_tbd -- --exact ## G=cargo L=WP-01r bm1393_command_crc_is_crc5_not_crc8_tbd
python3 scripts/run_required_cargo_tests.py --require-test drivers::bm1393::tests::crc5_reproduces_the_issue2_capture_and_stock_bit_counts -- cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-asic --lib drivers::bm1393::tests::crc5_reproduces_the_issue2_capture_and_stock_bit_counts -- --exact ## G=cargo L=WP-01r crc5_reproduces_the_issue2_capture_and_stock_bit_counts
python3 scripts/run_required_cargo_tests.py --require-test protocol::tests::telemetry_has_no_value_c_field -- cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-bridge --lib protocol::tests::telemetry_has_no_value_c_field -- --exact ## G=cargo L=WP-01r telemetry_has_no_value_c_field
python3 scripts/run_required_cargo_tests.py --require-test s9se_gauntlet::tests::wave0_issue2_crc5_and_geometry -- cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-common --lib s9se_gauntlet::tests::wave0_issue2_crc5_and_geometry -- --exact ## G=cargo L=WP-01r wave0_issue2_crc5_and_geometry
python3 scripts/run_required_cargo_tests.py --require-test s9se_gauntlet::tests::wave2_vil_frames_match_issue2_and_stock -- cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-common --lib s9se_gauntlet::tests::wave2_vil_frames_match_issue2_and_stock -- --exact ## G=cargo L=WP-01r wave2_vil_frames_match_issue2_and_stock
python3 scripts/run_required_cargo_tests.py --require-test s9se_vil::tests::issue2_capture_uses_32_bit_crc5_and_keeps_the_register_byte -- cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-common --lib s9se_vil::tests::issue2_capture_uses_32_bit_crc5_and_keeps_the_register_byte -- --exact ## G=cargo L=WP-01r issue2_capture_uses_32_bit_crc5_and_keeps_the_register_byte
python3 scripts/run_required_cargo_tests.py --require-test s9se_vil::tests::issue2_capture_crc_cannot_choose_between_readings -- cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-common --lib s9se_vil::tests::issue2_capture_crc_cannot_choose_between_readings -- --exact ## G=cargo L=WP-01r issue2_capture_crc_cannot_choose_between_readings
python3 scripts/run_required_cargo_tests.py --require-test v2::client::tests::submit_accounting_only_successful_send_commit_creates_capacity -- cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-stratum --lib v2::client::tests::submit_accounting_only_successful_send_commit_creates_capacity -- --exact ## G=cargo L=WP-01r submit_accounting_only_successful_send_commit_creates_capacity
python3 scripts/run_required_cargo_tests.py --require-test v1::client::tests::bip310_session_regression::handshake_notify_before_authorize_uses_final_configure_mask -- cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-stratum --lib v1::client::tests::bip310_session_regression::handshake_notify_before_authorize_uses_final_configure_mask -- --exact ## G=cargo L=WP-01r handshake_notify_before_authorize_uses_final_configure_mask
python3 scripts/run_required_cargo_tests.py --require-test v1::client::tests::bip310_session_regression::handshake_mask_update_before_authorize_applies_to_first_published_work -- cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald-stratum --lib v1::client::tests::bip310_session_regression::handshake_mask_update_before_authorize_applies_to_first_published_work -- --exact ## G=cargo L=WP-01r handshake_mask_update_before_authorize_applies_to_first_published_work
python3 scripts/run_required_pytest_cases.py ../dcent-toolbox/tests/test_am2_sysupgrade_preflip_readback.py::test_am2_sysupgrade_preflip_readback_precedes_env_flip ../dcent-toolbox/tests/test_am3_bb_install_evidence.py::test_s19j_plus_profile_binds_both_exact_vendor_host_sources ../dcent-toolbox/tests/test_am3_bb_install_evidence.py::test_report_is_exclusive_and_preserves_authority_flags ../dcent-toolbox/tests/test_ota_fleet_s21_rootfs_window.py::test_fleet_dry_run_amlogic_copy_mentions_rootfs_window ../dcent-toolbox/tests/test_sdcard_install_exit_status.py::test_state_census_tracks_core_enum ../dcent-toolbox/tests/test_antminer_coverage_doc.py::test_s23_scope_is_stated_honestly ../dcent-toolbox/tests/test_amlogic_sd_burn_card.py::test_target_matrix_covers_the_public_amlogic_set ../dcent-toolbox/tests/test_amlogic_sd_burn_card.py::test_cli_list_matrix ../dcent-toolbox/tests/test_amlogic_sd_burn_card.py::test_cli_plan_and_compose_round_trip ## G=main L=WP-01r Toolbox assertions
python3 scripts/run_required_pytest_cases.py scripts/test_amlogic_native_package_targets.py::AmlogicNativePackageTargetsTest::test_package_metadata_is_experimental_and_identity_gated scripts/test_dcent_rollback_tool.py::TestListClasses::test_real_matrix_renders_all_four_classes scripts/test_compose_cv1835_sdboot_media.py::AssembleImageTests::test_mbr_signature_uses_dos_byte_order ## G=main L=WP-01r firmware assertions
python3 scripts/test_s21_boot_polarity.py ## G=main L=test_s21_boot_polarity.py
python3 -m pytest -q scripts/test_s19k_aml_install_safety.py -k 'not test_held_78_bad_blocks_intersect_the_planned_root_window and not test_held_mtd_utils_proves_padbad_nandwrite_mismatch' ## G=main L=test_s19k_aml_install_safety.py
python3 scripts/test_media_gate_delegates.py ## G=main L=test_media_gate_delegates.py
sh scripts/test_s99_health_verdict.sh ## G=main L=test_s99_health_verdict.sh
sh scripts/test_s99upgrade_failed_health_no_commit.sh ## G=main L=test_s99upgrade_failed_health_no_commit.sh
sh scripts/test_s99upgrade_commit_refusals.sh ## G=main L=test_s99upgrade_commit_refusals.sh
sh scripts/test_s99upgrade_ssh_soft_pass.sh ## G=main L=test_s99upgrade_ssh_soft_pass.sh
sh scripts/test_s99upgrade_env_flip_mirror.sh ## G=main L=test_s99upgrade_env_flip_mirror.sh
sh scripts/test_ota_version_monotonicity.sh ## G=main L=test_ota_version_monotonicity.sh
sh scripts/test_legacy_boot_env_writer_containment.sh ## G=main L=test_legacy_boot_env_writer_containment.sh
sh scripts/test_s9_restore_containment.sh ## G=main L=test_s9_restore_containment.sh
sh scripts/test_amlogic_uninstall_containment.sh ## G=main L=test_amlogic_uninstall_containment.sh
sh scripts/test_sysupgrade_packaging_static.sh --blocking ## G=main L=test_sysupgrade_packaging_static.sh
sh scripts/test_sysupgrade_resource_ledger.sh ## G=main L=test_sysupgrade_resource_ledger.sh
sh scripts/test_rollback_owned_ubi.sh ## G=main L=test_rollback_owned_ubi.sh
sh scripts/test_sysupgrade_mount_identity.sh ## G=main L=test_sysupgrade_mount_identity.sh
sh scripts/test_sysupgrade_ubi_volume_plan.sh ## G=main L=test_sysupgrade_ubi_volume_plan.sh
sh scripts/test_sysupgrade_package_input.sh ## G=main L=test_sysupgrade_package_input.sh
sh scripts/test_sysupgrade_persistent_state.sh ## G=main L=test_sysupgrade_persistent_state.sh
sh scripts/test_sysupgrade_transaction_lock.sh ## G=main L=test_sysupgrade_transaction_lock.sh
sh scripts/test_sysupgrade_transaction_workspace.sh ## G=main L=test_sysupgrade_transaction_workspace.sh
sh scripts/test_sysupgrade_ubi_identity.sh ## G=main L=test_sysupgrade_ubi_identity.sh
sh scripts/test_sysupgrade_ubi_node.sh ## G=main L=test_sysupgrade_ubi_node.sh
sh scripts/test_sysupgrade_uboot_env_admission.sh ## G=main L=test_sysupgrade_uboot_env_admission.sh
sh scripts/test_sysupgrade_signal_exit.sh ## G=main L=test_sysupgrade_signal_exit.sh
sh scripts/test_zynq_sysupgrade_geometry.sh ## G=main L=test_zynq_sysupgrade_geometry.sh
python3 scripts/test_am2_native_ota.py NativeTransactionTests PreparedJobBindingTests ExecutedEnvironmentCommitTests ExecutedNativeBootTests ## G=main L=test_am2_native_ota.py
python3 scripts/test_am2_recovery_gate.py ## G=main L=test_am2_recovery_gate.py
python3 scripts/test_release_channel_feed.py ## G=main L=test_release_channel_feed.py
python3 scripts/test_release_recovery_media.py ## G=main L=test_release_recovery_media.py
sh scripts/test_recovery_media_publication.sh ## G=main L=test_recovery_media_publication.py
python3 scripts/test_channel_build_config.py ## G=main L=test_channel_build_config.py
sh scripts/test_channel_feed.sh ## G=main L=test_channel_feed.py
python3 scripts/test_reset_settings.py ## G=main L=test_reset_settings.py
python3 scripts/test_provision_recovery_defaults.py ## G=main L=test_provision_recovery_defaults.py
python3 scripts/test_am3_rootfs_dhcp.py ## G=main L=test_am3_rootfs_dhcp.py
python3 scripts/check_lab_env_reads.py ## G=main L=check_lab_env_reads.py
python3 scripts/test_lab_env_reads.py ## G=main L=test_lab_env_reads.py
python3 scripts/test_blocking_source_guards.py ## G=main L=test_blocking_source_guards.py
python3 scripts/check_i2c_transaction_labeling.py --self-test ## G=main L=check_i2c_transaction_labeling.py
python3 scripts/check_no_orphan_power_backends.py ## G=main L=check_no_orphan_power_backends.py
python3 scripts/check_no_orphan_power_backends.py --self-test ## G=main L=check_no_orphan_power_backends.py
python3 scripts/check_never_regress_trace.py ## G=main L=check_never_regress_trace.py
sh scripts/test_bip320_bangate_negative_control.sh ## G=main L=test_bip320_bangate_negative_control.sh
python3 scripts/test_blocking_gate_runner.py ## G=main L=test_blocking_gate_runner.py
python3 tools/whitepaper/test_whitepaper_integrity.py ## G=main L=test_whitepaper_integrity.py
python3 tools/whitepaper/test_security_txt_staged.py ## G=main L=test_security_txt_staged.py
# AML route-program tripwire (armed 2026-10-16, wave-19 aml-route): pins the
# per-target journey table grammar + the committed transcript verdict lines +
# the matrix/census only-as-far-as-evidence sync for the 14+1 Amlogic route
# targets. Hermetic/read-only sections run
# anywhere; the remint-capsule section skips without lane scratch. Battery
# +1 suite (wave-19 aml-route).
python3 scripts/test_am3_route_program.py ## G=main L=test_am3_route_program.py
# AML geometry-verdict tripwire (armed 2026-10-17, wave-20 aml-geometry): pins
# the five unknown-topology boards' PARKED-SEALED-STOCK verdicts, the evidence
# doc's park notes + operator acquisition list, the geometry-lib verdict block,
# the unknown/none matrix honesty for all six none rows, the four am3-s21xp
# census rows at class c with the dated note, and the real-drop-1 capsule pin
# for the wave-20 journey leg (skips without lane scratch). Battery +1 suite
# (wave-20 aml-geometry).
python3 scripts/test_am3_geometry_program.py ## G=main L=test_am3_geometry_program.py
# am2 long-tail route tripwire (armed 2026-10-17, wave-20 am2-longtail):
# pins the 19-target program (48 census rows b->c at the final union b=3
# c=150), the per-target table grammar, the remint media builder contract,
# the signed-medium legs' evidence, and the media-only matrix facet law for
# s19a/s19plus. Battery +1 suite (wave-20 am2-longtail).
python3 scripts/test_am2_longtail_program.py ## G=main L=test_am2_longtail_program.py
# noPIC capsule-variant tripwire (armed 2026-10-17, wave-20 nopic-capsule):
# pins the G-016 profile/capsule pair — the variant table law, the
# cross-language refusal-constant pin (Rust SSOT <-> builder), the registry
# row, the hermetic builder proof, the refusal cross-proofs, and the real
# drop-1-derived variant capsules (integration legs skip without lane
# scratch). Battery +1 suite (wave-20 nopic-capsule).
python3 scripts/test_nopic_capsule_variant.py ## G=main L=test_nopic_capsule_variant.py
python3 scripts/test_overlay_thermal_floors.py ## G=main L=test_overlay_thermal_floors.py
python3 scripts/test_sysupgrade_ladder_classification.py ## G=main L=test_sysupgrade_ladder_classification.py
# Trust & OTA RG-12/RG-37 offline verification (WP-11/WP-12/WP-13).
python3 scripts/generate_release_trust.py --check ## G=main L=generate_release_trust.py --check
python3 scripts/test_sysupgrade_anchor_rotation.py ## G=main L=test_sysupgrade_anchor_rotation.py
python3 scripts/test_release_bridge_mode.py ## G=main L=test_release_bridge_mode.py
python3 scripts/test_sysupgrade_release_ladder.py ## G=main L=test_sysupgrade_release_ladder.py
python3 scripts/test_boot_recovery_admission.py ## G=main L=test_boot_recovery_admission.py
python3 scripts/test_sysupgrade_release_render.py ## G=main L=test_sysupgrade_release_render.py
python3 scripts/test_s9_stock95_gate.py ## G=main L=test_s9_stock95_gate.py
python3 scripts/test_publish_channel_feed.py ## G=main L=test_publish_channel_feed.py
python3 scripts/test_release_key_registry.py ## G=main L=test_release_key_registry.py
python3 scripts/test_era_a_ramdisk_replace_gate.py ## G=main L=test_era_a_ramdisk_replace_gate.py
DCENT_BLOCKING_ROSTER

JOBS=${DCENT_BLOCKING_JOBS:-4}
case "$JOBS" in ''|*[!0-9]*) die "DCENT_BLOCKING_JOBS must be an integer (1-16), got: $JOBS" ;; esac
[ "$JOBS" -ge 1 ] && [ "$JOBS" -le 16 ] || die "DCENT_BLOCKING_JOBS must be within 1-16, got: $JOBS"
SUITE_TIMEOUT=${DCENT_BLOCKING_SUITE_TIMEOUT:-900}
case "$SUITE_TIMEOUT" in ''|*[!0-9]*) die "DCENT_BLOCKING_SUITE_TIMEOUT must be an integer of seconds, got: $SUITE_TIMEOUT" ;; esac
[ "$SUITE_TIMEOUT" -ge 60 ] || die "DCENT_BLOCKING_SUITE_TIMEOUT must be at least 60 s"
POLL=0.2

declare -a S_CMD=() S_G=() S_L=() MAIN_IDX=() CARGO_IDX=()
while IFS= read -r roster_line; do
    case "$roster_line" in ''|'#'*) continue ;; esac
    case "$roster_line" in
        *" ## G=main L="*|*" ## G=cargo L="*) ;;
        *) die "malformed roster line (needs ' ## G=<main|cargo> L=<label>'): $roster_line" ;;
    esac
    cmd=${roster_line%%" ## "*}
    meta=${roster_line#*" ## "}
    g=${meta%% *}; g=${g#G=}
    label=${meta#*"L="}
    [ -n "$cmd" ] && [ -n "$label" ] || die "empty command or label in roster line: $roster_line"
    S_CMD+=("$cmd"); S_G+=("$g"); S_L+=("$label")
done <<< "$ROSTER"
N=${#S_CMD[@]}
[ "$N" -gt 0 ] || die "empty blocking roster"
for i in "${!S_G[@]}"; do
    if [ "${S_G[$i]}" = cargo ]; then CARGO_IDX+=("$i"); else MAIN_IDX+=("$i"); fi
done

WORK=$(mktemp -d "${TMPDIR:-/tmp}/dcent-blocking.XXXXXXXX") || die "cannot create scheduler work directory"
trap 'rm -rf "$WORK"' EXIT

epoch_us() {
    local t=${EPOCHREALTIME:-}
    printf '%s' "${t/./}"
}

run_suite_job() {
    # $1 = roster index. Runs the literal roster command under the hang-guard
    # timeout, capturing output + exit status the way the serial runner did.
    local i=$1 out rc t0 t1
    out="$WORK/out.$i"
    t0=$(epoch_us); [ -n "$t0" ] || t0=0
    ( eval "timeout $SUITE_TIMEOUT ${S_CMD[$i]}" ) >"$out" 2>&1
    rc=$?
    t1=$(epoch_us); [ -n "$t1" ] || t1=$t0
    # rc.$i is the completion marker: it must be the last file written — and
    # it must APPEAR atomically. Publishing it (and dur.$i, which readers
    # consume right after the marker) via rename closes a poll race where a
    # tight or unlucky poller sees the created-but-empty file between the
    # redirection's open(O_TRUNC) and the write, reads an empty rc, and the
    # [ -eq ] tests in report_result error out with "integer expected"
    # (observed once under load 2026-10-11, cert run of the hook/lock lane).
    printf '%s\n' "$((t1 - t0))" >"$WORK/dur.$i.tmp"
    printf '%s\n' "$rc" >"$WORK/rc.$i.tmp"
    mv -f "$WORK/dur.$i.tmp" "$WORK/dur.$i"
    mv -f "$WORK/rc.$i.tmp" "$WORK/rc.$i"
}

report_result() {
    # $1 = roster index; consumes rc/out/dur files. Prints the historical
    # BLOCKING PASS/FAIL lines in roster order; the [blocking i/N] progress
    # line goes to stderr only.
    local i=$1 rc dur suite_output seconds
    rc=$(<"$WORK/rc.$i")
    dur=$(<"$WORK/dur.$i")
    seconds=$((dur / 1000000)).$(( (dur % 1000000) / 100000 ))
    suite_output=$(<"$WORK/out.$i")
    if [ "$rc" -eq 0 ] && ! suite_did_not_execute "$suite_output"; then
        passed=$((passed + 1))
        printf 'BLOCKING PASS: %s\n' "${S_L[$i]}"
        printf '[blocking %d/%d] %ss %s\n' "$((i + 1))" "$N" "$seconds" "${S_L[$i]}" >&2
        return 0
    fi
    if [ "$rc" -eq 0 ]; then
        printf 'ERROR: blocking suite did not execute all selected tests: %s\n' "${S_L[$i]}" >&2
    elif [ "$rc" -eq 124 ]; then
        printf 'ERROR: blocking suite exceeded its %ss hang-guard timeout: %s\n' "$SUITE_TIMEOUT" "${S_L[$i]}" >&2
    fi
    failures=$((failures + 1))
    failed_suites="$failed_suites ${S_L[$i]}"
    printf '%s\n' "$suite_output" >&2
    printf 'BLOCKING FAIL: %s\n' "${S_L[$i]}" >&2
    [ "$FAIL_FAST" -eq 0 ] || exit 1
}

emit_next=0
emit_ready() {
    # Ordered streaming: emit every result whose roster predecessors are done.
    while [ "$emit_next" -lt "$N" ] && [ -f "$WORK/rc.$emit_next" ]; do
        report_result "$emit_next"
        emit_next=$((emit_next + 1))
    done
}

run_serial() {
    # Historical fail-fast semantics: roster order, one at a time, first
    # failure exits (report_result exits when FAIL_FAST=1).
    local i
    for ((i = 0; i < N; i++)); do
        run_suite_job "$i"
        report_result "$i"
    done
}

run_pool() {
    # $1 = emit flag (1: foreground pool, streams ordered results; 0: silent
    # background lane), $2 = concurrency cap, rest = roster indices of the
    # group. Runs them with at most that many concurrent jobs, polling finished
    # rc files; an emitting pool also streams results whose roster
    # predecessors are done (results other lanes already parked in $WORK).
    local emit=$1 cap=$2
    shift 2
    local total=$# launched=0 completed=0 scanned running
    local indices=("$@")
    while [ "$completed" -lt "$total" ]; do
        running=$((launched - completed))
        while [ "$launched" -lt "$total" ] && [ "$running" -lt "$cap" ]; do
            run_suite_job "${indices[$launched]}" &
            launched=$((launched + 1))
            running=$((running + 1))
        done
        sleep "$POLL"
        completed=0
        for scanned in "${indices[@]}"; do
            [ -f "$WORK/rc.$scanned" ] && completed=$((completed + 1))
        done
        [ "$emit" -eq 0 ] || emit_ready
    done
}

if [ "$FAIL_FAST" -eq 1 ]; then
    run_serial
else
    # The cargo lane (shared target directory => concurrency 1) runs alongside
    # the isolated-suite main pool; it never reports, so `passed`/`failures`
    # stay owned by this shell. Ordered emission straddles both lanes.
    cargo_lane_pid=
    if [ "${#CARGO_IDX[@]}" -gt 0 ]; then
        run_pool 0 1 "${CARGO_IDX[@]}" &
        cargo_lane_pid=$!
    fi
    run_pool 1 "$JOBS" "${MAIN_IDX[@]}"
    [ -z "$cargo_lane_pid" ] || wait "$cargo_lane_pid"
    emit_ready
    if [ "$emit_next" -ne "$N" ]; then
        printf 'ERROR: blocking scheduler reported %d of %d suites.\n' "$emit_next" "$N" >&2
        exit 1
    fi
fi

elapsed=$(($(date +%s) - started))
printf 'Blocking gates: %s passed, %s failed, %ss elapsed.\n' "$passed" "$failures" "$elapsed"
if [ "$failures" -ne 0 ]; then
    printf 'Failed blocking suites:%s\n' "$failed_suites" >&2
fi
[ "$failures" -eq 0 ] || exit 1
if [ "$elapsed" -ge 600 ]; then
    echo "ERROR: blocking gates exceeded the ten-minute budget." >&2
    exit 1
fi
