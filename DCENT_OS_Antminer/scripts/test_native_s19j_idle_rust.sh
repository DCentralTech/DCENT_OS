#!/bin/sh
# Exact signed-native-SD child lifecycle tests. Caller owns the heavy-build lock.
# Device access is absent; root views are refused by the loopback API fixture.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR/../dcentrald"
for tool in bwrap strip timeout; do command -v "$tool" >/dev/null 2>&1 || { echo "Missing private protocol test tool: $tool" >&2; exit 1; }; done
sh ../scripts/run_exact_cargo_test.sh mutation_disposition::native_sd_idle::tests::linux_symbolic_flags_keep_regular_reads_and_refuse_symlink_open --locked --offline -p dcentrald-common --lib
sh ../scripts/run_exact_cargo_test.sh mutation_disposition::native_sd_idle::tests::validated_activated_v1_retires_handoff_for_a_new_supervisor_token --locked --offline -p dcentrald-common --lib
sh ../scripts/run_exact_cargo_test.sh mutation_disposition::native_sd_idle::tests::new_receipt_and_ordinary_v1_are_not_interchangeable --locked --offline -p dcentrald-common --lib
sh ../scripts/run_exact_cargo_test.sh mutation_disposition::native_sd_idle::tests::canonical_schema_and_exact_child_media_fields_are_required --locked --offline -p dcentrald-common --lib
sh ../scripts/run_exact_cargo_test.sh mutation_disposition::native_sd_idle::tests::exclusive_claim_never_reclaims_stale_or_replaced_owner --locked --offline -p dcentrald-common --lib
sh ../scripts/run_exact_cargo_test.sh mutation_disposition::native_sd_idle::tests::symlink_hardlink_modes_and_nonregular_records_refuse --locked --offline -p dcentrald-common --lib
sh ../scripts/run_exact_cargo_test.sh mutation_disposition::native_sd_idle::tests::handoff_and_cancel_are_bound_to_same_live_owner_and_inode --locked --offline -p dcentrald-common --lib
sh ../scripts/run_exact_cargo_test.sh mutation_disposition::native_sd_idle::tests::stopped_acknowledgment_is_distinct_session_keyed_and_not_replayable --locked --offline -p dcentrald-common --lib
sh ../scripts/run_exact_cargo_test.sh mutation_disposition::native_sd_idle::tests::foreign_state_is_never_treated_as_absent --locked --offline -p dcentrald-common --lib
sh ../scripts/run_exact_cargo_test.sh runtime::native_s19j_sd_idle::tests::exact_context_accepts_api_writes_without_promoting_physical_state --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::native_s19j_sd_idle::tests::unsigned_or_foreign_profile_types_and_fields_refuse --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::native_s19j_sd_idle::tests::foreign_boot_root_card_geometry_and_filesystem_refuse --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::native_s19j_sd_idle::tests::actual_mount_identity_is_required_and_custody_changes_are_visible --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::native_s19j_sd_idle::tests::inherited_ephemeral_alternate_routes_and_enabled_config_are_not_initial_idle --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::cold_activation::tests::cancelled_initial_idle_observes_both_tasks_before_closeout --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::cold_activation::tests::idle_success_without_shutdown_has_no_closeout_authority --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::cold_activation::tests::failed_idle_api_task_cannot_mint_closeout --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::cold_activation::tests::pending_idle_api_task_cannot_mint_closeout --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::cold_activation::tests::activation_fence_keeps_disabled_and_cancelled_configuration_in_idle --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::cold_activation::tests::linux_activation_exec_preserves_pid_and_start_time --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::cold_activation::tests::cold_activation_arguments_preserve_engine_and_use_persisted_config --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::cold_activation::tests::cold_activation_is_exact_idle_native_and_without_inherited_custody --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::cold_activation::tests::bm1398_cold_activation_preserves_all_admission_conditions --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::cold_activation::tests::cold_activation_linux_exec_preserves_pid_and_closes_listener --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime_image::tests::runtime_image_native_sd_binding_is_optional_signed_and_exactly_scoped --locked --offline -p dcentrald-api --lib
sh ../scripts/run_exact_cargo_test.sh runtime::api::initial_idle_api_tests::s19j_native_sd_idle_api_declares_identity_with_closed_hardware_gate --locked --offline -p dcentrald --bin dcentrald
sh ../scripts/run_exact_cargo_test.sh runtime::api::initial_idle_api_tests::bm1398_initial_idle_api_refuses_neighbors_and_near_aliases_before_composition --locked --offline -p dcentrald --bin dcentrald
