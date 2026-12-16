"""Check a retained ESP32-S3 rollback trace against a separately pinned manifest."""
from __future__ import annotations

import hashlib
import json
import re
import struct
import zlib
from pathlib import Path

SCENARIOS = {
    "healthy": (("A", "valid"), ("B", "pending"), ("B", "valid")),
    "panic": (("A", "valid"), ("B", "pending"), ("A", "valid")),
    "failed": (("A", "valid"), ("B", "pending"), ("A", "valid")),
    "reset-before-validation": (("A", "valid"), ("B", "pending"), ("A", "valid")),
}
# ESP-IDF esp_ota_img_states_t
STATES = {"pending": 1, "valid": 2}


def verify(manifest: dict, trace: dict, root: Path) -> str:
    """Return the evidence scope. Synthetic input can only qualify the checker."""
    for field in ("machine", "fork", "rom", "loader", "revision", "factory", "ota", "partition_table"):
        if not manifest.get(field) or trace.get(field) != manifest[field]:
            raise ValueError(f"mismatched {field}")
    if manifest["machine"] != "esp32s3" or manifest.get("profile") != "normal":
        raise ValueError("wrong machine or build profile")
    if manifest.get("source") != "synthetic":
        raise ValueError("exact-image producer format awaits independent qualification")
    if manifest.get("bootloader_rollback_enabled") is not True:
        raise ValueError("rollback disabled or unknown for the supplied loader")
    if set(trace.get("scenarios", {})) != set(SCENARIOS):
        raise ValueError("missing scenario")

    def read_file(record: dict, digest: str) -> bytes:
        path = (root / record["path"]).resolve()
        if not path.is_relative_to(root.resolve()):
            raise ValueError("unexpected artifact location")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("artifact digest mismatch")
        return data

    for scenario, expected in SCENARIOS.items():
        steps = trace["scenarios"][scenario]
        if len(steps) != len(expected):
            raise ValueError("wrong reset count")
        previous_seq = None
        trial_seq = None
        for i, (step, (slot, state)) in enumerate(zip(steps, expected)):
            pins = manifest["evidence"][scenario][i]
            if (step["slot"], step["state"]) != (slot, state):
                raise ValueError("incorrect running partition or state")
            for label in ("A", "B"):
                read_file(step["flash"][label], manifest["images"][label])
            serial = read_file(step["serial"], pins["serial"]).decode("ascii")
            offset = manifest["offsets"][slot]
            pattern = rf"^BOOT {re.escape(scenario)} {i} offset={offset:#x} image={manifest['images'][slot]} state={state}$"
            if re.search(pattern, serial, flags=re.MULTILINE) is None:
                raise ValueError("serial boot observation mismatch")
            if scenario == "panic" and i == 1:
                panic_line = f"PANIC slot=B image={manifest['images']['B']}"
                if panic_line not in serial.splitlines():
                    raise ValueError("missing trial panic observation")
            if scenario in ("failed", "reset-before-validation") and i == 1:
                cause = f"TRIAL slot=B image={manifest['images']['B']} cause={scenario}"
                if cause not in serial.splitlines():
                    raise ValueError("missing trial termination cause")
            otadata = read_file(step["otadata"], pins["otadata"])
            if len(otadata) != 8192:
                raise ValueError("invalid otadata snapshot")
            selected = []
            states = {}
            for page in (0, 4096):
                seq, status, crc = struct.unpack_from("<I20xII", otadata, page)
                if seq not in (0, 0xffffffff) and crc == zlib.crc32(struct.pack("<I", seq), 0xffffffff):
                    if seq in states:
                        raise ValueError("duplicate OTA selection sequence")
                    states[seq] = status
                    if status in (0, 1, 2):
                        selected.append((seq, status))
            if scenario != "healthy" and i == 2 and states.get(trial_seq) not in (3, 4):
                raise ValueError("rollback has no invalid or aborted trial entry")
            if not selected:
                raise ValueError("no eligible slot")
            seq, status = max(selected)
            if ("A", "B")[(seq - 1) % 2] != slot or status != STATES[state]:
                raise ValueError("otadata disagrees with serial")
            if i == 0:
                previous_seq = seq
            elif i == 1:
                trial_seq = seq
                if trial_seq <= previous_seq or states.get(previous_seq) != STATES["valid"]:
                    raise ValueError("pending upload lost the prior valid slot")
            elif seq != (trial_seq if scenario == "healthy" else previous_seq):
                raise ValueError("final selection does not match the observed trial or fallback")
    return "synthetic verifier qualification"
