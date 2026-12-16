#!/usr/bin/env python3
"""WP-26b wiring regression tests for DS4432U voltage math and VCORE honesty.

Executable under both `python3 scripts/test_ds4432u_wiring.py` (stdlib unittest)
and `pytest scripts/test_ds4432u_wiring.py`.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_checked_voltage_reaches_every_hash_path() -> None:
    """Every DS4432U voltage programming path uses revision-bound checked math + ADC readback."""
    power_rs = _read("dcentaxe-hal/src/power.rs")
    ds_rail_rs = _read("dcentaxe-hal/src/ds4432u_rail.rs")
    power_convert_rs = _read("dcentaxe-hal/src/power_convert.rs")
    main_rs = _read("dcentaxe/src/main.rs")
    hal_cargo = _read("dcentaxe-hal/Cargo.toml")
    app_cargo = _read("dcentaxe/Cargo.toml")

    # 1. Production Ds4432u / PowerManager must NOT call legacy 4700/4700 ds4432u_dac_code.
    ds_impl = power_rs.split("impl Ds4432u {", 1)[1].split("// INA260 driver", 1)[0]
    assert "power_convert::ds4432u_dac_code(" not in ds_impl, (
        "Ds4432u live path still calls legacy 4700/4700 ds4432u_dac_code()"
    )
    assert ".out0(" in ds_impl, "Ds4432u::set_voltage_mv must use revision-bound Network::out0"

    # 2. PowerManager DS4432U paths require revision-bound network, RailState::program, and fresh ADC readback.
    pm_impl = power_rs.split("impl PowerManager {", 1)[1]
    assert "pub fn acknowledged_ds4432u(" in pm_impl
    assert "network: crate::ds4432u_rail::Network" in pm_impl
    assert "pub fn preload_ds4432u(" in pm_impl
    assert "self.ds4432u_rail" in pm_impl
    assert "self.sample_ds4432u_vcore_mv()?" in pm_impl
    assert "PowerError::VcoreReadbackFault" in power_rs

    # 3. Runtime ADC mismatch threshold is strictly > 50_000 uV (±50 mV inclusive).
    assert "50_000" in ds_rail_rs
    assert "measured_uv(" in ds_rail_rs

    # 4. Legacy math + assertions remain preserved in power_convert.rs alongside checked revision networks.
    assert "pub fn ds4432u_dac_code(" in power_convert_rs
    assert "pub fn ds4432u_dac_code_checked(" in power_convert_rs
    assert "DS4432U_NET_MAX_REV2" in power_convert_rs
    assert "DS4432U_NET_ULTRA_205" in power_convert_rs
    assert "DS4432U_NET_UPSTREAM_REF" in power_convert_rs

    # 5. upstream-math is declared and default-off (excluded from default/board feature sets).
    assert "upstream-math" in hal_cargo
    assert "upstream-math" in app_cargo
    default_line = re.search(r"(?m)^default\s*=\s*\[([^\]]*)\]", app_cargo)
    assert default_line and "upstream-math" not in default_line.group(1)
    for line in app_cargo.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, _, val = line.partition("=")
            key = key.strip()
            if key not in ("upstream-math", "ds4432u-upstream-math"):
                assert "upstream-math" not in val, (
                    f"feature {key!r} must not pull in lab-only upstream-math"
                )

    # 6. main.rs binds ADC1_CH1 VCORE reader and preloads DS4432U before buck enable,
    #    and routes runtime/live/autotuner VCORE faults through fail_closed_power_off.
    assert "mod vcore_adc;" in main_rs
    assert "mod vcore_wire;" in main_rs
    assert "vcore_adc::open(" in main_rs
    assert "preload_ds4432u(" in main_rs
    assert "PowerManager::acknowledged_ds4432u(" in main_rs
    assert main_rs.count("fail_closed_power_off(") >= 15


def test_unavailable_vcore_never_becomes_requested_voltage() -> None:
    """Unavailable/stale/faulted VCORE never falls back to commanded setpoint or INA260 VIN."""
    power_rs = _read("dcentaxe-hal/src/power.rs")
    api_rs = _read("dcentaxe/src/api.rs")
    api_sys_rs = _read("dcentaxe/src/api_system_info.rs")
    vcore_wire_rs = _read("dcentaxe/src/vcore_wire.rs")
    dashboard_rs = _read("dcentaxe/src/dashboard.rs")
    shared_rs = _read("dcentaxe/src/shared.rs")

    # Never fabricate actual VCORE from last_set_voltage_mv or INA260 bus voltage.
    assert "return Ok(self.last_set_voltage_mv as f32)" not in power_rs
    assert "core_voltage_actual: Some(config.target_voltage_mv)" not in api_rs
    assert "d.coreVoltageActual||d.coreVoltage" not in dashboard_rs
    assert "VCORE unavailable" in dashboard_rs

    # SystemInfoResponse must serialize coreVoltageActual + coreVoltageActualValid from one sample.
    assert 'serialize_with = "crate::vcore_wire::serialize"' in api_sys_rs
    assert "core_voltage_actual: Option<u16>" in api_sys_rs
    assert "core_voltage_actual_valid: sample_mv.is_some()" in vcore_wire_rs
    assert "Duration::from_secs(10)" in vcore_wire_rs
    assert "voltage_mv: None," in shared_rs

    # Dashboard must gate measured VCORE rendering on coreVoltageActualValid !== false.
    assert "coreVoltageActualValid" in dashboard_rs


class Ds4432uWiringTests(unittest.TestCase):
    def test_checked_voltage_reaches_every_hash_path(self) -> None:
        test_checked_voltage_reaches_every_hash_path()

    def test_unavailable_vcore_never_becomes_requested_voltage(self) -> None:
        test_unavailable_vcore_never_becomes_requested_voltage()


if __name__ == "__main__":
    unittest.main()
