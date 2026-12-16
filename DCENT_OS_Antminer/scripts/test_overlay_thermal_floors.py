#!/usr/bin/env python3
"""Blocking gate: every shipped board overlay floors [thermal] fan_min_pwm >= 10.

Law (round-5 MODEL-MATRIX-DIFF finding, 2026-11-05): the am3-bb overlay
shipped ``fan_min_pwm = 0`` — the only overlay violating the floor rule
(every sibling overlay floors at 10; VNish floors every air model at 10; the
thermal T5 table says 10). A zero floor lets the thermal controller command
fully-stopped fans on a supervisor-disabled boot — a thermal-safety class
defect found by competitor comparison. This suite walks every
``rootfs-overlay/etc/dcentrald*.toml`` under the board tree so the class
can never regress silently.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
BOARDS = SCRIPTS.parent / "br2_external_dcentos" / "board"
FAN_FLOOR_MIN = 10


def overlay_configs() -> list[Path]:
    return sorted(
        path
        for path in BOARDS.rglob("rootfs-overlay/etc/dcentrald*.toml")
        if path.is_file()
    )


def main() -> int:
    configs = overlay_configs()
    assert configs, "no board overlays found — the glob drifted"
    failures: list[str] = []
    checked = 0
    for path in configs:
        text = path.read_text(encoding="utf-8")
        if "fan_min_pwm" not in text:
            continue  # overlays without a fan law own no floor contract here
        try:
            parsed = tomllib.loads(text)
        except tomllib.TOMLDecodeError as error:
            failures.append(f"{path.relative_to(BOARDS.parent)}: unparsable TOML: {error}")
            continue
        thermal = parsed.get("thermal")
        if not isinstance(thermal, dict):
            failures.append(f"{path.relative_to(BOARDS.parent)}: fan_min_pwm present but no [thermal] table")
            continue
        floor = thermal.get("fan_min_pwm")
        checked += 1
        if not isinstance(floor, int) or floor < FAN_FLOOR_MIN:
            failures.append(
                f"{path.relative_to(BOARDS.parent)}: fan_min_pwm = {floor!r} "
                f"violates the >= {FAN_FLOOR_MIN} floor (sibling overlays and every "
                "VNish air model floor at 10; a lower floor can command stopped fans "
                "on a supervisor-disabled boot)"
            )
        # The floor must also be sane relative to the ceiling when both exist.
        ceiling = thermal.get("fan_max_pwm")
        if isinstance(ceiling, int) and isinstance(floor, int) and floor > ceiling:
            failures.append(
                f"{path.relative_to(BOARDS.parent)}: fan_min_pwm {floor} > fan_max_pwm {ceiling}"
            )
    # Guard against a rename making this suite vacuous: the corpus of overlays
    # carrying a fan law is pinned by discovery count, not by name.
    assert checked >= 12, f"only {checked} fan-law overlays found — the sweep went vacuous"
    if failures:
        for line in failures:
            print(f"FAIL: {line}")
        return 1
    print(f"PASS: {checked} fan-law overlays all floor fan_min_pwm >= {FAN_FLOOR_MIN}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
