"""Actual held AM1 boot tuple, corrected current loader and frozen history."""
import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT / "DCENT_OS_Antminer/scripts"),
               str(ROOT / "projects/dcent-toolbox/src")]
from held_assets import held_root
from native_zynq_sd import boot_assets, current_release


@pytest.fixture(scope="module")
def held_inputs():
    assets = held_root(ROOT)
    names = {"BOOT.BIN": "sd_recovery_BOOT.BIN", "devicetree.dtb": "s9_devicetree.dtb",
             "kernel.bin": "kernel.bin", "mtd2_fpga1.bin": "mtd2_fpga1.bin"}
    return {name: (assets / "extractions/s9" / path).read_bytes()
            for name, path in names.items()}


@pytest.mark.parametrize("target", ("am1-s9", "am1-s9i", "am1-s9j"))
def test_current_card_uses_bit_container_loader_for_actual_wrapped_bit(target, held_inputs):
    # Before the correction, the current producer directly selects this
    # historical function. Retaining that exact fallback exposes its real
    # raw-load command as RED while preserving historical media independently.
    compose = getattr(current_release, "am1_boot_assets", boot_assets.s9_static_assets)
    files = compose(target, held_inputs)
    assert files["system.bit"][:2] == b"\x00\x09"
    assert b" && fpga loadb 0 0x2000000 0x1FCC12\n" in files["uEnv.txt"]
    assert (len(files["uEnv.txt"]), hashlib.sha256(files["uEnv.txt"]).hexdigest()) == (
        581, "16fbd56403a7c12294a081caaf11603457de2c995ce751cbf5f0cb8f973e6e88")


@pytest.mark.parametrize("target", ("am1-s9", "am1-s9i", "am1-s9j"))
def test_independent_reader_accepts_corrected_real_static_tuple(target, held_inputs):
    from dcent_toolbox.core import current_am1_sd_boot as reader

    current = current_release.am1_boot_assets(target, held_inputs)
    reader.check_boot_assets(target, current)
    assert reader.BOOT_PROFILE == current_release.AM1_BOOT_PROFILE
    for name, expected in reader.BOOT_PINS.items():
        assert (len(current[name]), hashlib.sha256(current[name]).hexdigest()) == expected


@pytest.mark.parametrize("target", ("am1-s9i", "am1-s9j"))
def test_historical_bytes_stay_exact_and_current_reader_does_not_accept_raw_load(target, held_inputs):
    from dcent_toolbox.core import current_am1_sd_boot as reader
    from dcent_toolbox.core import zynq_native_sd_card as historical

    previous = boot_assets.s9_static_assets(target, held_inputs)
    current = current_release.am1_boot_assets(target, held_inputs)
    assert historical.AM1_BOOT["uEnv.txt"] == (
        580, "2c445e07bde6cc9e0094060d37ab5761cfc988d89682549ded4d9fc887fc2d01")
    assert {name: value for name, value in previous.items() if name != "uEnv.txt"} == {
        name: value for name, value in current.items() if name != "uEnv.txt"}
    assert current["uEnv.txt"].replace(b" && fpga loadb 0 ", b" && fpga load 0 ", 1) == previous["uEnv.txt"]
    assert {name: (len(value), hashlib.sha256(value).hexdigest())
            for name, value in previous.items()} == historical.AM1_BOOT
    with pytest.raises(ValueError, match="bit-container.*uEnv.txt"):
        reader.check_boot_assets(target, previous)


@pytest.mark.parametrize("name", ("BOOT.BIN", "devicetree.dtb", "system.bit", "uImage", "uEnv.txt"))
def test_independent_reader_rejects_changed_current_component(name, held_inputs):
    from dcent_toolbox.core import current_am1_sd_boot as reader

    files = current_release.am1_boot_assets("am1-s9i", held_inputs)
    changed = bytearray(files[name])
    changed[len(changed) // 2] ^= 1
    files[name] = bytes(changed)
    with pytest.raises(ValueError, match="boot component differs: " + name.replace(".", r"\.")):
        reader.check_boot_assets("am1-s9i", files)


@pytest.mark.parametrize("name", ("BOOT.BIN", "devicetree.dtb", "kernel.bin", "mtd2_fpga1.bin"))
def test_current_producer_keeps_exact_held_input_checks(name, held_inputs):
    files = dict(held_inputs)
    changed = bytearray(files[name])
    changed[-1] ^= 1
    files[name] = bytes(changed)
    with pytest.raises(ValueError, match="exact held boot"):
        current_release.am1_boot_assets("am1-s9i", files)


@pytest.mark.parametrize("target", ("am1-s9-prototype", "am1-s9i\n", "am2-s17p"))
def test_current_profile_does_not_borrow_another_target(target, held_inputs):
    from dcent_toolbox.core import current_am1_sd_boot as reader

    with pytest.raises(ValueError, match="exact current AM1"):
        current_release.am1_boot_assets(target, held_inputs)
    with pytest.raises(ValueError, match="exact current AM1"):
        reader.check_boot_assets(target, {})
