"""RG-35 source inventory. Pair with the daemon's autotune_is_off_unless_explicitly_requested.

The producer fixtures that omit [autotuner] inherit the Rust default. Their
effective value is verified by the strict-loader test, not by the TOML parser.
"""
from pathlib import Path

import pytest

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


ROOT = Path(__file__).resolve().parents[1]
BOARD = ROOT / "br2_external_dcentos/board"
DAEMON = ROOT / "dcentrald"
CONFIGS = DAEMON / "configs"
FIXTURES = ROOT / "scripts/fixtures"

OVERLAYS = (
    "zynq", "beaglebone/am3-bb", "beaglebone/am3-bb-s19jpro",
    "amlogic/am3-s19jpro-aml", "amlogic/am3-s19jproa", "amlogic/am3-s19jproplus",
    "amlogic/am3-s19jxp", "amlogic/am3-s19kpro", "amlogic/am3-s19kpro-nopic",
    "amlogic/am3-s19xp", "amlogic/am3-s21", "amlogic/am3-s21pro",
    "amlogic/am3-s21xp", "amlogic/am3-t21",
)
BETA_TARGETS = (
    "am1-s9", "am1-s9i", "am1-s9j", "am1-s9k", "am1-s9se", "am1-s15",
    "am1-t15", "am2-s17e", "am2-t17e",
)
# Alternate sources selected by the native SD, Buildroot and model producers.
EXPLICIT_SOURCES = (
    BOARD / "beaglebone/am3-bb-s19jpro/rootfs-overlay/etc/dcentrald.management-only.toml",
    *(DAEMON / name for name in (
        "dcentrald.toml", "dcentrald_s19k.toml", "dcentrald_s19.toml",
        "dcentrald_stock.toml", "dcentrald_coldboot.toml", "dcentrald-s19pro.toml",
        "dcentrald_s19jpro_am2.toml",
    )),
    *(CONFIGS / f"dcentrald_{model}_am2_baked_default.toml" for model in (
        "s17pro", "s19", "s19a", "s19jpro", "s19plus", "s19pro", "t19",
    )),
    *(CONFIGS / f"dcentrald_s19jpro_{suffix}.toml" for suffix in (
        "sd_idle_default", "xil_baked_default", "xil_override", "xil25_seed", "xil25_seed_mgmt",
    )),
)
INHERITED_FIXTURES = {
    f"{target}_management.toml" for target in (
        "s19_126_amlogic", "s19_88_amlogic", "s19_classic_amlogic", "s19_pro_amlogic",
        "s19_xp_plus_air", "s19j_plus_amlogic", "s19j_pro_plus_nopic_amlogic",
        "s19jpro_nopic_bhb42603", "s19jpro_nopic_bhb42631", "s19jpro_nopic_bhb42651",
        "s21_immersion", "s21_plus_air", "s21_plus_plus", "s21_pro_plus",
        "s21_xp_immersion", "s23_hydro", "u3s23h",
    )
} | {"t21_amlogic_management_model.toml"}


def read_config(path):
    with path.open("rb") as source:
        return tomllib.load(source)


def require_explicit_off(paths):
    for path in paths:
        enabled = read_config(path).get("autotuner", {}).get("enabled")
        assert enabled is False, f"{path}: [autotuner].enabled = {enabled!r}"


def test_shipped_autotuner_is_explicitly_off(tmp_path):
    overlays = [BOARD / target / "rootfs-overlay/etc/dcentrald.toml" for target in OVERLAYS]
    assert set(overlays) == set(BOARD.glob("**/rootfs-overlay/etc/dcentrald.toml"))
    require_explicit_off(overlays)
    baked = [CONFIGS / "beta" / f"{target}-baked-default.toml" for target in BETA_TARGETS]
    assert set(baked) == set((CONFIGS / "beta").glob("*-baked-default.toml"))
    require_explicit_off(baked)
    s9_sources = [BOARD / "zynq/rootfs-overlay/etc/dcentrald.toml"]
    s9_sources.extend(path for path in baked if path.name.startswith("am1-s9"))
    for path in s9_sources:
        settings = read_config(path)["autotuner"]
        for key in ("voltage_optimization", "dvfs_enabled", "power_target_voltage_actuation"):
            assert settings.get(key, False) is False, f"{path}: S9 opt-in must leave {key} off"

    missing = tmp_path / "dcentrald.toml"
    with pytest.raises(FileNotFoundError):
        require_explicit_off([missing])
    missing.write_text("[autotuner]\nenabled = true\n[led]\nenabled = false\n", encoding="utf-8")
    with pytest.raises(AssertionError, match=r"\[autotuner\].enabled = True"):
        require_explicit_off([missing])


def test_alternative_config_sources_follow_d19():
    require_explicit_off(EXPLICIT_SOURCES)
    assert {path.name for path in FIXTURES.glob("*_management*.toml")} == INHERITED_FIXTURES
    inherited = [FIXTURES / name for name in sorted(INHERITED_FIXTURES)]
    inherited.extend(DAEMON / name for name in (
        "dcentrald_s19j.toml", "dcentrald_s19j_hybrid.toml", "dcentrald_s19k_install_custody.toml",
    ))
    for path in inherited:
        assert "autotuner" not in read_config(path), f"{path.relative_to(ROOT)}: expected Rust default"
