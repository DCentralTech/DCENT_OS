#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compose offline ePIC hashboard expectations and inspect the held controller tree."""

import argparse
import json
from collections.abc import Iterable
from hashlib import sha256
from pathlib import Path

from dcent_toolbox.core.flattened_device_tree import parse_fdt

CONTROLLER = "epic-antminer-umc"
FDT_BYTES = 62623
FDT_SHA256 = "eb0b8e48ce43ab3138e315ae438466f228d054eecc0b36bf2f2a055ee00143ec"
CONFIG_BYTES = 148712
CONFIG_SHA256 = "591337de97d74ecbc48adb3858cdf72a5d2c07d74bb0e001f0d05771e1b61cf2"
TOPOLOGY = Path(__file__).resolve().parent.parent / "dcentrald/dcentrald-silicon-profiles/src"
TOPOLOGY_FILES = ("hashboard_topology_v1_22_0.json", "hashboard_topology_v1_24_0_delta.json")
SENSOR_BANKS = ("board_sensors", "ctrl_board_sensors", "switch_sensors")
KERNEL_CAPABILITIES = ("SERIAL_STM32", "GPIO_CDEV", "I2C_GPIO", "I2C_CHARDEV", "PWM_STM32", "SENSORS_PWM_FAN", "SENSORS_LM75")


def _read(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise ValueError(f"Expected an ordinary evidence file: {path}")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Input exceeds {limit} bytes: {path}")
    return data


def _exact_input(path: Path, size: int, digest: str) -> bytes:
    data = _read(path, size)
    if len(data) != size or sha256(data).hexdigest() != digest:
        raise ValueError(f"Held ePIC hardware evidence differs: {path.name}")
    return data


def _controller(tree_bytes: bytes, kernel_config: bytes) -> dict:
    tree = parse_fdt(tree_bytes)
    aliases = tree.require_node("/aliases")
    nodes = {node.path: node for node in tree.nodes}

    def enabled(path):
        while path:
            if nodes[path].property("status") not in (None, b"okay\0", b"ok\0"):
                return False
            path = path.rpartition("/")[0]
        return True

    serial_aliases = {prop.name: tree.ascii_string("/aliases", prop.name) for prop in aliases.properties
                      if prop.name.startswith("serial")}
    stdout = tree.ascii_string("/chosen", "stdout-path")
    uart_nodes = [node.path for node in tree.nodes if "/serial@" in node.path and enabled(node.path)]
    chosen_alias = stdout.partition(":")[0]
    console_node = serial_aliases.get(chosen_alias)
    if console_node not in uart_nodes:
        raise ValueError("Held ePIC tree does not bind its chosen console to an enabled UART")
    active = [node for node in tree.nodes if enabled(node.path)]
    configs = set(kernel_config.decode().splitlines())
    return {
        "compatibles": tree.string_list("/", "compatible"),
        "console": {"stdout_path": stdout, "node": console_node},
        "serial_aliases": serial_aliases,
        "enabled_uart_nodes_outside_console": [path for path in uart_nodes if path != console_node],
        "enabled_pwm_providers": [node.path for node in active if node.property("#pwm-cells") is not None],
        "enabled_pwm_fan_nodes": [node.path for node in active
                                  if b"pwm-fan" in (node.property("compatible") or b"").split(b"\0")],
        "gpio_line_name_nodes": [node.path for node in active if node.property("gpio-line-names") is not None],
        "enabled_gpio_i2c_nodes": [node.path for node in active
                                  if b"i2c-gpio" in (node.property("compatible") or b"").split(b"\0")],
        "kernel_builtin_capabilities": [key for key in KERNEL_CAPABILITIES if f"CONFIG_{key}=y" in configs],
    }


def _board_index(descriptors: Iterable[dict]) -> dict:
    boards = {}
    for board in descriptors:
        key = board["sku"]
        if key in boards:
            raise ValueError(f"Ambiguous exact hashboard ID: {key}")
        boards[key] = board
    return boards


def _expectations(audit: dict, descriptors: Iterable[dict]) -> list:
    boards = _board_index(descriptors)
    rows = [row for row in audit["rows"] if row["controller"] == CONTROLLER]
    groups = []
    for row in rows:
        exact = []
        missing = []
        for sku in row["competitor_hashboard_ids"]:
            entry = boards.get(sku)
            if entry is None:
                missing.append(sku)
                continue
            exact.append({
                "hashboard_id": sku, "chip_family": entry["chip"]["name"], "chip_id": entry["chip"]["chip_id"],
                "chips_per_chain": entry["chain"]["chips_per_chain"],
                "jig_chain_slots_reference": entry["chain"]["chains_per_unit"],
                "descriptor_provenance": entry["provenance"],
                "sensor_banks": {bank: [
                    {field: sensor[field] for field in ("device", "i2c_addr", "index")} for sensor in entry[bank]
                ] for bank in SENSOR_BANKS},
            })
        groups.append({"model_key": row["model_key"], "model": row["model"], "hashboards": exact,
                       "hashboard_ids_without_descriptors": missing})
    if not groups:
        raise ValueError("Audit contains no ePIC replacement-controller model groups")
    return groups


def _check_observation(groups: list, observation: dict) -> dict:
    """Compare an ordinary observation document without granting runtime permission."""
    if not isinstance(observation, dict):
        raise TypeError("Observation must be a JSON object")
    matching = [board for group in groups if group["model_key"] == observation.get("model_key")
                for board in group["hashboards"] if board["hashboard_id"] == observation.get("hashboard_id")]
    if len(matching) != 1:
        raise ValueError("Supply a model and exact hashboard ID listed together in the audit")
    board = matching[0]
    failures = [field for field in ("chip_family", "chip_id", "chips_per_chain") if observation.get(field) != board[field]]
    banks = observation.get("sensor_banks")
    if not isinstance(banks, dict) or set(SENSOR_BANKS) != set(banks):
        raise ValueError("Observation must describe each separate sensor bank")

    def canonical(rows):
        return sorted(json.dumps(row, sort_keys=True) for row in rows)

    for bank in SENSOR_BANKS:
        samples = banks[bank]
        if not isinstance(samples, list):
            raise TypeError(f"Observation bank {bank} must be a list")
        if canonical(samples) != canonical(board["sensor_banks"][bank]):
            failures.append(bank)
    return {"model_key": observation["model_key"], "hashboard_id": board["hashboard_id"],
            "matches_offline_expectations": not failures, "mismatched_fields": failures}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit", required=True, type=Path, help="Ordinary compatibility audit JSON output")
    parser.add_argument("--dtb", required=True, type=Path, help="Exact held ePIC UMC v1.28.4 Linux board tree")
    parser.add_argument("--kernel-config", required=True, type=Path, help="Configuration extracted from the held kernel")
    parser.add_argument("--observation", type=Path, help="Optional local model and hashboard observation in JSON")
    args = parser.parse_args(argv)
    try:
        tree = _exact_input(args.dtb, FDT_BYTES, FDT_SHA256)
        config = _exact_input(args.kernel_config, CONFIG_BYTES, CONFIG_SHA256)
        audit = _read(args.audit, 16 * 1024 * 1024)
        topologies = {name: _read(TOPOLOGY / name, 2 * 1024 * 1024) for name in TOPOLOGY_FILES}
        boards = (board for source in topologies.values() for board in json.loads(source)["boards"])
        groups = _expectations(json.loads(audit), boards)
        result = {
            "schema": "dcentos.epic-umc-runtime-expectations/v1", "controller": _controller(tree, config),
            "board_tree_sha256": FDT_SHA256, "kernel_config_sha256": CONFIG_SHA256,
            "audit_sha256": sha256(audit).hexdigest(),
            "first_party_topology_sha256": {name: sha256(content).hexdigest() for name, content in topologies.items()},
            "model_group_count": len(groups), "exact_hashboard_rows": sum(len(group["hashboards"]) for group in groups),
            "model_groups": groups, "carrier_route_verified": False, "physical_runtime_verified": False,
            "authorizes_execution": False, "device_contact": "none",
        }
        if args.observation is not None:
            observation = json.loads(_read(args.observation, 64 * 1024))
            result["observation"] = _check_observation(groups, observation)
    except (OSError, TypeError, ValueError, KeyError) as error:
        parser.exit(2, f"ePIC UMC runtime inspection failed: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("observation", {}).get("matches_offline_expectations", True) else 2


if __name__ == "__main__":
    raise SystemExit(main())
