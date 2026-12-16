# SPDX-License-Identifier: GPL-3.0-only
"""B8-10 artifact identity rehearsal on the older, pre-F installed SDK service."""
from copy import deepcopy
import json
import sys

import pytest

from nano3s_installed_identity import check_observations, identify
from qualify_nano3s_ota import LAB, NEXT, SCRIPTS
from build_nano3s_sdk import SDK_LAB_PUBLIC


def test_retained_app_and_launcher_identity(monkeypatch):
    # The archived producer has a pure-Python ubi_reader and its abi3 LZO decoder.
    pack = LAB / "sdk/build/.pack-venv/lib/python3.10/site-packages"
    monkeypatch.syspath_prepend(str(pack))
    identity = identify(NEXT, SDK_LAB_PUBLIC, "lab")
    executed = {p: row["sha256"] for p, row in identity["installed"].items()}
    assert len(executed) == 4
    modeled = {"executed_files": executed, "artifact_identity": identity}
    assert check_observations(identity, modeled)["matched_installed_files"] == 4
    for field in ("aup_sha256", "kdimg_gz_sha256", "volumes", "installed", "executed_files"):
        swapped = deepcopy(modeled)
        if field == "executed_files":
            del swapped[field]["/mntapp/release/asic/asic_miner"]
        elif field == "volumes":
            swapped["artifact_identity"][field]["app"] = "0" * 64
        elif field == "installed":
            swapped["artifact_identity"][field]["/mntapp/release/linux/app/core_miner"]["mode"] = "0o644"
        else:
            swapped["artifact_identity"][field] = "0" * 64
        with pytest.raises(ValueError):
            check_observations(identity, swapped)
    out = SCRIPTS.parents[2] / ".b8/10"
    out.mkdir(parents=True, exist_ok=True)
    (out / "retained-artifact-binding.json").write_text(json.dumps({
        "scope": "retained lab binary and launcher extraction; modeled observation matching only",
        "identity": identity}, indent=2) + "\n")
