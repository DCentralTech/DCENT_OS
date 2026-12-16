"""Generic S9 current-media composition; historical sibling media stay frozen."""
from pathlib import Path
import importlib.util
import json
import sys
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT / "DCENT_OS_Antminer/scripts"), str(ROOT / "projects/dcent-toolbox/src")]
from held_assets import held_root
from native_zynq_sd import boot_assets, current_release, profiles
from dcent_toolbox.core import current_am1_sd_boot as reader
from dcent_toolbox.core import current_native_release, native_sd_journey, zynq_native_sd_card
import release_producer
import release_runtime_exports


@pytest.fixture(scope="module")
def held():
    base = held_root(ROOT) / "extractions/s9"
    return {name: (base / source).read_bytes() for name, source in {
        "BOOT.BIN": "sd_recovery_BOOT.BIN", "devicetree.dtb": "s9_devicetree.dtb",
        "kernel.bin": "kernel.bin", "mtd2_fpga1.bin": "mtd2_fpga1.bin"}.items()}


def test_generic_S9_has_own_current_geometry_and_UUID_without_historical_promotion():
    layout = current_release.profile("am1-s9")
    observed = reader.geometry("am1-s9")
    assert layout["board_target"] == "am1-s9" and layout["model"] == "s9"
    assert layout["chips_per_chain"] == 63 and layout["chain_count"] == 3
    assert layout["platform"] == "zynq-am1" and layout["root_source"] == "/dev/ram0"
    assert layout["partitions"] == observed["partitions"] == [(2048, 196608, 0x0c), (198656, 131072, 0x83)]
    assert layout["image_bytes"] == observed["image_bytes"] == 161 * 1024**2
    assert layout["data_uuid"] == observed["data_uuid"] == str(uuid.uuid5(uuid.NAMESPACE_URL, "https://d-cent.local/native-sd/v1/am1-s9"))
    assert observed["am1"] is True and observed["data_offset"] == 97 * 1024**2
    assert "am1-s9" not in profiles.TARGETS and "am1-s9" not in zynq_native_sd_card.ROOTS
    for historic in (profiles.profile, zynq_native_sd_card.geometry):
        with pytest.raises(ValueError):
            historic("am1-s9")


def test_generic_config_and_source_overlay_are_actual_S9_and_native_idle():
    plan = current_release.source_assets(ROOT, "am1-s9")
    raw = plan["etc/dcentrald.toml"].content
    current_release.validate_s9_config(raw)
    config = current_release.assets.tomllib.loads(raw.decode())
    reader.validate_s9_config(config, mining_enabled=True)
    assert config["mining"]["model"] == "s9" and config["mining"]["serial_chip_count"] == 63
    assert config["mining"]["serial_chip_type"] == "BM1387"
    assert config["mining"]["enabled"] is True and config["pool"]["url"] == ""
    storage = json.loads(plan["etc/dcentos/native-zynq-sd.json"].content)
    assert storage["board_target"] == "am1-s9" and storage["data_uuid"] == reader.geometry("am1-s9")["data_uuid"]
    assert plan["etc/dcentos/board_target"].content == b"am1-s9\n"
    assert b'DAEMON="/usr/local/bin/dcentrald"' in plan["etc/init.d/S82dcentrald"].content


@pytest.mark.parametrize("field,value", [("model", "s9i"), ("serial_chip_count", 62),
    ("serial_chip_count", True), ("serial_chip_type", "BM1393"), ("enabled", False),
    ("passthrough", True), ("frequency_mhz", 700), ("voltage_mv", 12000)])
def test_wrong_generic_default_is_rejected_by_independent_config_contracts(field, value):
    raw = current_release.source_assets(ROOT, "am1-s9")["etc/dcentrald.toml"].content
    config = current_release.assets.tomllib.loads(raw.decode())
    config["mining"][field] = value
    with pytest.raises(ValueError):
        reader.validate_s9_config(config, mining_enabled=True)
    text = raw.decode().replace(f'{field} = ' + ({"model": '"s9"', "serial_chip_type": '"BM1387"'}.get(field, str(current_release.assets.tomllib.loads(raw.decode())["mining"][field]).lower())),
        f'{field} = ' + (json.dumps(value) if isinstance(value, (str, bool)) else str(value)), 1)
    with pytest.raises(ValueError):
        current_release.validate_s9_config(text.encode())


def test_generic_boot_is_actual_held_S9_tuple_and_container_loader(held):
    boot = current_release.am1_boot_assets("am1-s9", held)
    reader.check_boot_assets("am1-s9", boot)
    assert b" && fpga loadb 0 " in boot["uEnv.txt"] and boot["system.bit"][:2] == b"\x00\x09"
    assert boot == current_release.am1_boot_assets("am1-s9i", held)
    with pytest.raises(ValueError):
        boot_assets.s9_static_assets("am1-s9", held)
    broken = dict(held);broken["kernel.bin"] = broken["kernel.bin"][:-1] + bytes([broken["kernel.bin"][-1] ^ 1])
    with pytest.raises(ValueError):
        current_release.am1_boot_assets("am1-s9", broken)


def test_generic_media_is_explicit_without_replacing_existing_NAND_product():
    default = release_runtime_exports.producer_for("am1-s9")
    media = release_runtime_exports.producer_for("am1-s9", artifact_kind="native-sd-image")
    assert default.producer == "s9" and default.artifact_kind == "sysupgrade-tar"
    assert media.producer == "am1-s9-sd" and media.runtime_root == "fat-ramdisk"
    assert media.install_route == "sd_trial_boot_only" and media.build_target == "am1-s9-native-sd"
    assert "am1-s9" in current_native_release.TARGETS and media in release_producer.list_producers(include_media=True)


def test_generic_storage_and_SSH_admit_exact_own_native_profile():
    base = ROOT / "DCENT_OS_Antminer/br2_external_dcentos/board/zynq/native-sd/rootfs-overlay"
    loaded = {}
    for name in ("storage", "ssh"):
        path = base / ("usr/libexec/dcentos/native-zynq-sd-" + name + ".py")
        spec = importlib.util.spec_from_file_location("generic_s9_" + name, path)
        module = importlib.util.module_from_spec(spec);spec.loader.exec_module(module);loaded[name] = module
    profile = loaded["storage"].expected_profile("am1-s9")
    assert loaded["storage"].profile_from_bytes(json.dumps(profile).encode()) == profile
    assert profile["data_uuid"] == reader.geometry("am1-s9")["data_uuid"]
    assert b"am1-s9\n" in loaded["ssh"].TARGETS
    early = (base / "etc/dcentos-early-init.sh").read_text()
    assert "am1-s9|am1-s9i|am1-s9j|" in early


def test_generic_file_journey_selects_current_authenticated_media(tmp_path):
    chosen = native_sd_journey.selection(board_target="am1-s9", action="inspect", image=tmp_path / "s9.img", release_version="0.10.0")
    assert chosen["board_target"] == "am1-s9" and native_sd_journey.MODELS["S9"] == "am1-s9"
