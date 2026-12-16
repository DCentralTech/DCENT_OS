"""Current signed SD compositions; historical native28 admission stays frozen.

The four additional BM1398 profiles use the qualified AM2 controller boot
inputs and independent exact idle defaults from L07. This declares removable
media layout only; it grants neither NAND writes nor physical qualification.
"""
from pathlib import Path
from types import MappingProxyType
import uuid
import zlib

from . import assets, boot_assets, s19j_boot
from .profiles import TARGETS as HISTORICAL_TARGETS, profile as historical_profile

BM1398_TARGETS = MappingProxyType({
    "am2-s19": ("Antminer S19", "s19", 76),
    "am2-t19": ("Antminer T19", "t19", 76),
    "am2-s19a": ("Antminer S19a", "s19a", 72),
    "am2-s19plus": ("Antminer S19+", "s19plus", 80),
})
BM1397_COMPACT_TARGETS = frozenset({"am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus"})
BM1397_COMPACT_PARTITIONS = (
    (2048, 67584, 0x0C),    # 33 MiB FAT32
    (69632, 49152, 0x83),   # 24 MiB SquashFS extent
    (118784, 131072, 0x83), # 64 MiB DATA
)
S19J_TARGETS = frozenset({"am2-s19j"})
S9_TARGETS = frozenset({"am1-s9"})
TARGETS = frozenset(HISTORICAL_TARGETS) | frozenset(BM1398_TARGETS) | S19J_TARGETS | S9_TARGETS
AM1_BOOT_PROFILE = "am1-s9-2014.01-bit-container/v1"
AM1_CURRENT_UENV_PIN = (
    581, "16fbd56403a7c12294a081caaf11603457de2c995ce751cbf5f0cb8f973e6e88"
)
# Captured AM2 payload ceiling, canonical scripts/lib/sysupgrade_zynq_geometry.sh.
# A size comparison does not grant a NAND route or inherit its physical geometry.
BM1398_ROOTFS_MAX_BYTES = 179 * 126976

# Exact shipped native owner defaults, not a range of operator tuning values.
# Tuple: model, chips, native MHz, native rail mV, generic PSU metadata mV.
# S19 Pro's generic PSU field remains 15200; its native PIC owner uses 12800.
BM1398_DEFAULTS = MappingProxyType({
    "am2-s19pro": ("s19pro", 114, 500, 12800, 15200),
    "am2-s19": ("s19", 76, 650, 13800, 13800),
    "am2-t19": ("t19", 76, 550, 14200, 14200),
    "am2-s19a": ("s19a", 72, 660, 12800, 12800),
    "am2-s19plus": ("s19plus", 80, 645, 14000, 14000),
})


def validate_bm1398_config(target: str, raw: bytes) -> None:
    """Require exact idle defaults before composing or assembling current media."""
    if target not in BM1398_DEFAULTS:
        raise ValueError("exact current BM1398 config target required")
    model, chips, mhz, rail, psu_metadata = BM1398_DEFAULTS[target]
    config = assets.tomllib.loads(raw.decode("utf-8"))
    expected = {
        "mining.model": model, "mining.serial_chip_type": "BM1398",
        "mining.serial_chip_count": chips, "mining.frequency_mhz": mhz,
        "mining.voltage_mv": rail, "mining.enabled": True,
        "mining.passthrough": False, "mining.am2_pll_ramp": False,
        "mining.am2_no_nonce_timeout_s": 90, "mining.skip_fifo_reset": False,
        "mining.skip_board_temp": False, "mining.version_rolling": False,
        "mining.serial_device": "/dev/ttyS1", "mining.fpga_chain_base": "0x43C00000",
        "mining.fpga_chain_id": 1, "pool.url": "", "pool.worker": "",
        "pool.protocol": "sv1", "power.psu_bypass": False,
        "power.psu_override.enabled": False, "psu.voltage_mv": psu_metadata,
        "psu.watchdog_enabled": True, "psu.heartbeat_hz": 1,
        "psu.i2c_address": 16, "psu.transport": "gpio_bitbang",
        "psu.pwr_control_gpio": "gpio:907", "watchdog.enabled": True,
        "watchdog.kick_interval_s": 5, "thermal.target_temp_c": 60,
        "thermal.hot_temp_c": 70, "thermal.dangerous_temp_c": 80,
        "thermal.fan_min_pwm": 10, "thermal.fan_max_pwm": 30,
        "thermal.supervisor.enabled": True, "thermal.supervisor.min_fans": 3,
        "autotuner.enabled": False, "hash_on_disconnect.enabled": False,
        "mode.active": "standard", "api.http_port": 8080,
        "api.cgminer_bind_lan": True, "api.cgminer_lan_writes": False,
        "api.metrics_require_auth": True,
    }
    for field, wanted in expected.items():
        value = config
        for key in field.split("."):
            value = value.get(key) if isinstance(value, dict) else None
        if type(value) is not type(wanted) or value != wanted:
            raise ValueError(f"exact BM1398 {target} default differs: {field}")


def check_rootfs_size(target: str, size: int) -> None:
    profile(target)
    if type(size) is not int or size <= 0:
        raise ValueError("positive exact native rootfs byte count required")
    if target in S19J_TARGETS and size > 48 * 1024**2:
        raise ValueError("S19j SD rootfs exceeds its exact48MiB root partition")
    if target in BM1398_TARGETS or target == "am2-s19pro":
        if size > BM1398_ROOTFS_MAX_BYTES:
            raise ValueError(f"BM1398 rootfs {size} bytes exceeds the 179-LEB AM2 payload ceiling ({BM1398_ROOTFS_MAX_BYTES} bytes)")


def profile(target: str) -> dict:
    if target in S9_TARGETS:
        return {
            "schema": "dcentos.native_zynq_release_profile.v1",
            "board_target": target, "label": "Antminer S9", "model": "s9",
            "board_family": "am1", "platform": "zynq-am1",
            "chips_per_chain": 63, "chain_count": 3,
            "root_source": "/dev/ram0", "root_fstype": "squashfs",
            "data_device": "/dev/mmcblk0p2",
            "data_uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://d-cent.local/native-sd/v1/" + target)),
            "data_bytes": 64 * 1024**2, "data_label": "DCENT_SD_DATA",
            "partitions": [(2048, 196608, 0x0c), (198656, 131072, 0x83)],
            "image_bytes": 161 * 1024**2,
            "physical_qualification": "pending", "nand_writes": False,
        }
    if target not in BM1398_TARGETS and target not in S19J_TARGETS:
        return historical_profile(target)
    label, model, chips = (("Antminer S19j Pro", "s19jpro", 126) if target in S19J_TARGETS else BM1398_TARGETS[target])
    return {
        "schema": "dcentos.native_zynq_release_profile.v1",
        "board_target": target, "label": label, "model": model,
        "board_family": "am2", "platform": "zynq-bm3-am2",
        "chips_per_chain": chips, "chain_count": 3,
        "root_source": "/dev/mmcblk0p2", "root_fstype": "squashfs",
        "data_device": "/dev/mmcblk0p3",
        "data_uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://d-cent.local/native-sd/v1/" + target)),
        "data_bytes": 64 * 1024**2, "data_label": "DCENT_SD_DATA",
        "partitions": [(2048, 196608, 0x0c), (198656, 98304, 0x83), (296960, 131072, 0x83)],
        "image_bytes": 209 * 1024**2,
        "physical_qualification": "pending", "nand_writes": False,
    }


def compact_profile(target: str) -> dict:
    if target not in BM1397_COMPACT_TARGETS:
        raise ValueError("compact 128 MB media requires an exact BM1397 target")
    last_start, last_count, _ = BM1397_COMPACT_PARTITIONS[-1]
    return {
        **profile(target),
        "partitions": BM1397_COMPACT_PARTITIONS,
        "image_bytes": (last_start + last_count) * 512,
    }


def source_assets(root: Path, target: str, *, compact_128mb: bool = False) -> dict[str, assets.Asset]:
    if compact_128mb:
        selected = compact_profile(target)
        return assets._source_assets(root, target, selected, assets.render_config(root, target))
    selected = profile(target)
    if target in S9_TARGETS:
        config = assets.normalized_asset(root, assets.CONFIGS + "beta/am1-s9-baked-default.toml", 0o644)
        validate_s9_config(config.content)
        return assets._source_assets(root, target, selected, config)
    if target in S19J_TARGETS:
        config = assets.normalized_asset(root, assets.CONFIGS + "dcentrald_s19jpro_sd_idle_default.toml", 0o644)
        validate_s19j_config(config.content)
        return assets._source_assets(root, target, selected, config)
    if target not in BM1398_TARGETS:
        plan = assets.source_assets(root, target)
        if target in BM1398_DEFAULTS:
            validate_bm1398_config(target, plan["etc/dcentrald.toml"].content)
        return _select_native_runtime(plan, target)
    source = assets.CONFIGS + "dcentrald_" + selected["model"] + "_am2_baked_default.toml"
    config = assets._render_config(root, target, selected, source)
    validate_bm1398_config(target, config.content)
    return _select_native_runtime(assets._source_assets(root, target, selected, config), target)


def _select_native_runtime(plan: dict[str, assets.Asset], target: str) -> dict[str, assets.Asset]:
    """Select the declared BM1398 executor without granting mining authority."""
    if target not in BM1398_DEFAULTS:
        return plan
    name = "etc/init.d/S82dcentrald"
    original = plan[name]
    anchor = (
        "        else\n"
        '            DCENTOS_SESSION_WRAPPER_PIDFILE="$PIDFILE" \\\n'
        '                /bin/sh "$SESSION_LATCH_HELPER" supervise "$SESSION_TOKEN" \\\n'
    )
    if original.content.count(anchor.encode()) != 1:
        raise ValueError("exact single ordinary native supervisor invocation required")
    replacement = (
        "        else\n"
        "            # The exact signed BM1398 composition uses its native executor.\n"
        '            set -- "$@" --serial-mining\n'
        + anchor.partition("        else\n")[2]
    )
    return {**plan, name: assets.Asset(original.content.replace(anchor.encode(), replacement.encode(), 1),
                                      original.mode, original.source, original.source_sha256)}


def am1_boot_assets(target: str, inputs: dict[str, bytes]) -> dict[str, bytes]:
    """Select the actual 2014.01 .bit-container loader for new current cards.

    The historical composer remains byte-identical. Its other four assets,
    kernel arguments and K/R/D sequence are reused without broadening pins.
    """
    if target in S9_TARGETS:
        # These are the actual held S9 controller inputs. The historical
        # sibling composer keeps its original target set and raw-load bytes.
        if set(inputs) != set(boot_assets.S9_INPUTS):
            raise ValueError("exact held S9 boot input set required")
        for name, expected in boot_assets.S9_INPUTS.items():
            boot_assets._check(inputs[name], expected, name)
        decoder = zlib.decompressobj(31)
        bitstream = decoder.decompress(inputs["mtd2_fpga1.bin"], boot_assets.S9_FPGA[0] + 1)
        if (not decoder.eof or decoder.unconsumed_tail or not decoder.unused_data
                or decoder.unused_data.strip(b"\xff")):
            raise ValueError("exact single S9 fabric gzip with NAND padding required")
        boot_assets._check(bitstream, boot_assets.S9_FPGA, "raw system.bit")
        sequence = (
            "dcache off && run fpgacmd && fatload mmc 0 0x2000000 uImage"
            " && fatload mmc 0 0x3000000 devicetree.dtb"
            " && fatload mmc 0 0x4000000 uramdisk.image.gz"
            " && bootm 0x2000000 0x4000000 0x3000000"
        )
        size = f"0x{len(bitstream):X}"
        environment = (
            "bootargs=console=ttyPS0,115200 ramdisk_size=67108864 root=/dev/ram0 rootfstype=squashfs ro earlyprintk\n"
            f"fpgacmd=fatload mmc 0 0x2000000 system.bit {size} && fpga loadb 0 0x2000000 {size}\n"
            f"uenvcmd={sequence}\nsd_uenvcmd={sequence}\n"
        ).encode("ascii")
        boot_assets._check(environment, AM1_CURRENT_UENV_PIN, "current S9 bit-container uEnv")
        return {"BOOT.BIN": inputs["BOOT.BIN"], "devicetree.dtb": inputs["devicetree.dtb"],
                "system.bit": bitstream, "uEnv.txt": environment,
                "uImage": boot_assets._legacy(inputs["kernel.bin"], 2, 0, 0x8000, b"DCENT_OS Linux 4.4.92")}
    if target not in ("am1-s9i", "am1-s9j"):
        raise ValueError("exact current AM1 native target required")
    boot = boot_assets.s9_static_assets(target, inputs)
    previous = boot["uEnv.txt"]
    raw_command = b" && fpga load 0 "
    if previous.count(raw_command) != 1:
        raise ValueError("exact historical AM1 FPGA command required")
    current = previous.replace(raw_command, b" && fpga loadb 0 ", 1)
    boot_assets._check(current, AM1_CURRENT_UENV_PIN, "current AM1 bit-container uEnv")
    return {**boot, "uEnv.txt": current}


def validate_s9_config(raw: bytes) -> None:
    """Keep the generic S9's real 63-chip BM1387 native idle composition."""
    config = assets.tomllib.loads(raw.decode("utf-8"))
    expected = {"mining.model": "s9", "mining.serial_chip_type": "BM1387",
                "mining.serial_chip_count": 63, "mining.enabled": True,
                "mining.passthrough": False, "mining.frequency_mhz": 500,
                "mining.voltage_mv": 9100, "pool.url": "", "pool.worker": "",
                "thermal.fan_max_pwm": 30, "autotuner.enabled": False,
                "api.http_port": 8080, "api.cgminer_bind_lan": True,
                "api.cgminer_lan_writes": False, "api.metrics_require_auth": True}
    for field, wanted in expected.items():
        value = config
        for key in field.split("."):
            value = value.get(key) if isinstance(value, dict) else None
        if type(value) is not type(wanted) or value != wanted:
            raise ValueError("exact S9 idle default differs: " + field)


def am2_boot_assets(target: str, inputs: dict[str, bytes]) -> dict[str, bytes]:
    if profile(target)["board_family"] != "am2":
        raise ValueError("exact current AM2 native release target required")
    if target in S19J_TARGETS:
        return s19j_boot.checked_assets(inputs)
    return boot_assets._checked_am2_inputs(inputs, target)


def am2_input_pins(target: str) -> dict:
    if profile(target)["board_family"] != "am2":
        raise ValueError("exact current AM2 target required")
    return dict(s19j_boot.INPUT_PINS if target in S19J_TARGETS else boot_assets.AM2_BOOT_PINS)


def validate_s19j_config(raw: bytes) -> None:
    """Require the exact idle composition without borrowing .25 PSU authority."""
    config = assets.tomllib.loads(raw.decode("utf-8"))
    expected = {
        "mining.enabled": True, "mining.model": "s19jpro", "mining.serial_chip_type": "BM1362",
        "mining.serial_chip_count": 126, "mining.am2_boot_origin": "native_cold",
        "mining.frequency_mhz": 525, "mining.voltage_mv": 13700, "mining.passthrough": False,
        "mining.am2_pll_ramp": False, "mining.am2_no_nonce_timeout_s": 90,
        "mining.skip_fifo_reset": False, "mining.skip_board_temp": False, "mining.version_rolling": True,
        "mining.serial_device": "/dev/ttyS1", "mining.fpga_chain_base": "0x43C00000", "mining.fpga_chain_id": 1,
        "pool.url": "", "pool.worker": "", "pool.protocol": "sv1",
        "power.psu_bypass": False, "power.psu_override.enabled": False,
        "psu.voltage_mv": 15200, "psu.heartbeat_hz": 1, "psu.watchdog_enabled": True,
        "psu.i2c_address": 16, "psu.transport": "gpio_bitbang", "psu.pwr_control_gpio": "gpio:907",
        "watchdog.enabled": True, "watchdog.kick_interval_s": 5,
        "thermal.target_temp_c": 60, "thermal.hot_temp_c": 70, "thermal.dangerous_temp_c": 80,
        "thermal.fan_min_pwm": 10, "thermal.fan_max_pwm": 30, "thermal.fan_idle_pwm": 10,
        "thermal.supervisor.enabled": True, "thermal.supervisor.min_fans": 3,
        "autotuner.enabled": False, "hash_on_disconnect.enabled": False,
        "api.http_port": 8080, "api.cgminer_bind_lan": True, "api.cgminer_lan_writes": False,
        "api.metrics_require_auth": True, "mode.active": "standard",
    }
    for field, wanted in expected.items():
        actual = config
        for name in field.split("."):
            actual = actual.get(name) if isinstance(actual, dict) else None
        if type(actual) is not type(wanted) or actual != wanted:
            raise ValueError("exact S19j idle SD default differs: " + field)
