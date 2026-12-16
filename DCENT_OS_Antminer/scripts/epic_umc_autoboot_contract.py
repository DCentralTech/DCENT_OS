# SPDX-License-Identifier: GPL-3.0-only
"""Removable SD identity and boot commands for the ePIC UMC development loader."""

import re
from pathlib import Path

from build_epic_umc_source_sd import model
from dcent_toolbox.core.epic_umc_root_handoff import (
    ALIASES, BOARD_FILENAME, EMMC_CONTROLLER, MOUNT_ARGS, ROOT_BYTES, ROOT_GUID,
    ROOT_IMAGE, SD_CONTROLLER, boot_command,
)
from dcent_toolbox.core.flattened_device_tree import parse_fdt

SOURCE_COMMIT = "f8917a01b48e0f3bc4595cb39e2d5431774004d5"
SOURCE_PIN = {"bytes": 25_608_821, "sha256": "7a2951176066f8aa7e669549ffff6819402c13663497e76dbb7d881b044e1590"}


def configure_control_tree(work: Path, original: Path, updated: Path) -> None:
    """Use the two verified board nodes to assign the profile's driver-model sequences."""
    tree = parse_fdt(original.read_bytes())
    old_aliases = tree.require_node("/aliases")
    model.runtime.need(not any(re.fullmatch(r"mmc[0-9]+", prop.name) for prop in old_aliases.properties),
                       "Unexpected preexisting MMC alias in the pinned UMC control tree")
    for path, width, fixed in ((SD_CONTROLLER, 4, False), (EMMC_CONTROLLER, 8, True)):
        node = tree.require_node(path)
        model.runtime.need(tree.ascii_string(path, "status") == "okay"
                           and tree.u32_cells(path, "bus-width") == (width,)
                           and (node.property("non-removable") is not None) is fixed,
                           f"Unexpected storage role for {path}")

    updated.write_bytes(original.read_bytes())
    for alias, path in ALIASES.items():
        model._run(work, "fdtput", "-t", "s", updated, "/aliases", alias, path)
    result = parse_fdt(updated.read_bytes())
    expected = {node.path: {prop.name: prop.value for prop in node.properties} for node in tree.nodes}
    expected["/aliases"].update({name: path.encode() + b"\0" for name, path in ALIASES.items()})
    actual = {node.path: {prop.name: prop.value for prop in node.properties} for node in result.nodes}
    model.runtime.need(actual == expected and tree.reservations == result.reservations,
                       "Only explicit MMC sequencing aliases may change in the control tree")



def qemu_management_boot_command(report):
    return boot_command(report, qemu=True)
