# SPDX-License-Identifier: GPL-3.0-only
"""Cut/reopen checks on ordinary files. Slot values in this file are synthetic."""

import hashlib
import json
from pathlib import Path
import subprocess

import pytest

from rehearse_nano3s_sdk_ota import COMPONENTS, TrialSelection, validate_reopened_media


@pytest.mark.parametrize("active,inactive", [("A", "B"), ("B", "A")])
@pytest.mark.parametrize("cut", [0, 4, 5, 512, 32768])
def test_torn_selector_copy(tmp_path, active, inactive, cut):
    primary, spare = tmp_path / "primary", tmp_path / "spare"
    seed, config, changes = (tmp_path / name for name in ("seed", "config", "changes"))
    selectors = [component + "_partition" for component in COMPONENTS]

    def tuple_text(slot):
        return "".join(f"{key}={slot}\n" for key in selectors)

    def read_tuple():
        result = subprocess.check_output(["fw_printenv", "-c", config, *selectors], text=True)
        return dict(line.split("=", 1) for line in result.splitlines())

    seed.write_text(tuple_text(active))
    subprocess.run(["mkenvimage", "-r", "-s", "0x10000", "-o", primary, seed], check=True)
    before = primary.read_bytes()
    spare.write_bytes(before)
    config.write_text("".join(f"{path} 0 0x10000 0x10000\n" for path in (primary, spare)))
    assert read_tuple() == dict.fromkeys(selectors, active)
    changes.write_text(tuple_text(inactive))
    subprocess.run(["fw_setenv", "-c", config, "-s", changes], check=True)
    assert read_tuple() == dict.fromkeys(selectors, inactive)
    newest, = [p for p in (primary, spare) if p.read_bytes() != before]
    # An interrupted erase + program leaves the unwritten tail at 0xff.
    newest.write_bytes(newest.read_bytes()[:cut].ljust(len(before), b"\xff"))
    assert read_tuple() == dict.fromkeys(selectors, active)
    _, attempted = TrialSelection(active, inactive).start_boot()
    with pytest.raises(ValueError, match="attempted pending slot"):
        attempted.accept(active)


@pytest.mark.parametrize("fault,expected", [
    ("selector", "selection changed"), ("protected", "reopened bytes differ in data"),
])
def test_reopen_observer_rejects_protected_change(tmp_path, fault, expected):
    nand, selector = tmp_path / "nand", tmp_path / "selector"
    nand.write_bytes(b"protected")
    selector.write_text(json.dumps(dict.fromkeys(COMPONENTS, "A")))
    digest = {"data": hashlib.sha256(nand.read_bytes()).digest()}
    if fault == "protected":
        nand.write_bytes(b"corrupted")
    else:
        selector.write_text(json.dumps(dict.fromkeys(COMPONENTS, "B")))
    with pytest.raises(ValueError, match=expected):
        validate_reopened_media(nand, selector, "A", digest, {"data": (0, 9)})
