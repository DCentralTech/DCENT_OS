#!/bin/sh
set -eu
cd "$(dirname "$0")"
# Per-checkout heavy lock (same derivation as the pre-commit hook): serialize
# with this checkout's gate battery, not with every parallel lane on the desk.
DCENT_GUARD_ABI_REQUIRE_TOOLS=1 DCENT_MANAGED_ROOT_REQUIRE_TOOLS=1 flock "/tmp/dcent-heavy.$(printf '%s' "$(cd ../../.. && pwd)" | sha256sum | cut -c1-16).lock" \
    python3 -m unittest -q test_amlogic_seven_mtd_package test_classic_aml_signed_entry test_classic_aml_sd_fit test_classic_aml_native_boot test_classic_native_publication test_classic_aml_native_sd test_classic_boot_metadata test_classic_init_contract test_vnish_bm1362_voltage test_classic_aml_guard_abi.FixedGuardPlatformAbiTest test_classic_aml_native_fdt test_modern_amlogic_console_sd.ModernPureFormatTest test_classic_aml_native_commands test_modern_amlogic_update_sd.ModernUpdateFormatTest test_modern_amlogic_managed_root.ManagedRootPublicTest test_modern_amlogic_managed_sd.ManagedSdFormatTest
bash -n ../br2_external_dcentos/board/amlogic/am3-bm1362-nopic/post-image.sh
bash -n ../br2_external_dcentos/board/amlogic/am3-s19jpro-aml/post-image.sh
