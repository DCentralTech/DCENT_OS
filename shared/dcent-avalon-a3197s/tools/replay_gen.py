#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline generator for `src/replay/table.rs` (plan NANO3S-UART3-BRINGUP
§2.2 / PR-3: "reads the held blob (path passed in, never committed), emits
replay.rs + sha receipt. Desk-only.").

Extracts the 943 x 108-byte `stock_init_frames` blob from the held TNA-OS
v0.4.7 `asic_miner` ELF (or accepts the already-extracted blob file), verifies
its sha256 against the pin in `src/tna_evidence.rs` (REPLAY_BLOB_SHA256), and
emits the transcription table. The Rust side reconstructs the blob bytes from
the table at test time and re-verifies the sha, so the generated table can
never silently drift from the held artifact.

Usage:
    python3 tools/replay_gen.py --elf <path-to-asic_miner> [-o src/replay/table.rs]
    python3 tools/replay_gen.py --blob <path-to-replay_blob.bin> [-o src/replay/table.rs]

Nothing is executed from the ELF; this is a static byte read (the same DESK-TNA
discipline as every fact in tna_evidence.rs). The knowledge-base is read-only.
"""

import argparse
import hashlib
import struct
import sys
from datetime import date

# Pins from src/tna_evidence.rs (REPLAY_* constants) -- the generator refuses
# to emit a table whose source does not match the characterization.
BLOB_VADDR = 0x200024470          # REPLAY_PROVENANCE (stock_init_frames)
ELF_LOAD_VADDR = 0x200000000      # program-header LOAD VirtAddr of the held ELF
ELF_LOAD_OFFSET = 0xF0            # program-header LOAD Offset of the held ELF
ELF_SHA256 = (
    "0f93be0f7d07c7c1a6c2c4e10be8e1deaf878fe40f4800268ae8132fd08bb0e9"
)
FRAME_COUNT = 943                 # REPLAY_FRAME_COUNT
FRAME_BYTES = 108                 # REPLAY_FRAME_BYTES
BLOB_SHA256 = (
    "cbd20c51f7080c5a730927aa1e8927a532ce21e9951906aff68b8d6436f29983"
)
MODE0_ROWS = 692                  # REPLAY_MODE0_ROWS
MODE1_ROWS = 251                  # REPLAY_MODE1_ROWS
TOTAL_DELAY_US = 8_507_673        # REPLAY_TOTAL_DELAY_US
MAX_DELAY_US = 61_600             # REPLAY_MAX_DELAY_US


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--elf", help="path to the held asic_miner ELF (static read only)")
    src.add_argument("--blob", help="path to an already-extracted 943x108 B blob")
    ap.add_argument("-o", "--out", default="src/replay/table.rs", help="output .rs path")
    return ap.parse_args()


def load_blob(args: argparse.Namespace) -> bytes:
    if args.blob:
        with open(args.blob, "rb") as f:
            return f.read()
    with open(args.elf, "rb") as f:
        elf = f.read()
    got = hashlib.sha256(elf).hexdigest()
    if got != ELF_SHA256:
        sys.exit(f"ELF sha256 mismatch: {got} != pinned {ELF_SHA256} -- refusing")
    off = BLOB_VADDR - ELF_LOAD_VADDR + ELF_LOAD_OFFSET
    return elf[off : off + FRAME_COUNT * FRAME_BYTES]


def parse_records(blob: bytes):
    recs = []
    for i in range(FRAME_COUNT):
        r = blob[i * FRAME_BYTES : (i + 1) * FRAME_BYTES]
        chip, = struct.unpack_from("<H", r, 0)
        mode = r[2]
        reg, = struct.unpack_from("<H", r, 4)
        pn = r[6]
        delay, = struct.unpack_from("<H", r, 8)
        payload = struct.unpack_from("<24I", r, 12)
        # The DWARF layout's alignment padding (offsets 3, 7, 10, 11) is zero
        # across all 943 records -- verified at generation time so the Rust
        # reconstruction (which zero-fills the pads) is byte-exact.
        assert r[3] == 0 and r[7] == 0 and r[10] == 0 and r[11] == 0, f"pad row {i}"
        assert mode in (0, 1), f"row {i}: unexpected mode {mode}"
        assert all(w == 0 for w in payload[pn:]), f"row {i}: payload beyond pn nonzero"
        recs.append((chip, mode, reg, pn, delay, payload))
    return recs


def verify_characterization(recs) -> None:
    m0 = sum(1 for r in recs if r[1] == 0)
    m1 = sum(1 for r in recs if r[1] == 1)
    total = sum(r[4] for r in recs)
    mx = max(r[4] for r in recs)
    checks = [
        (m0 == MODE0_ROWS, f"mode0 rows {m0} != {MODE0_ROWS}"),
        (m1 == MODE1_ROWS, f"mode1 rows {m1} != {MODE1_ROWS}"),
        (total == TOTAL_DELAY_US, f"total delay {total} != {TOTAL_DELAY_US}"),
        (mx == MAX_DELAY_US, f"max delay {mx} != {MAX_DELAY_US}"),
    ]
    for ok, why in checks:
        if not ok:
            sys.exit(f"characterization mismatch: {why} -- refusing to emit")


def emit(recs, out_path: str) -> None:
    lines = []
    a = lines.append
    a("// SPDX-License-Identifier: GPL-3.0-or-later")
    a("//")
    a("// GENERATED FILE -- DO NOT EDIT BY HAND (regenerate with")
    a("// `tools/replay_gen.py`). The 943-row transcription of the stock")
    a("// PHASE-B LA replay blob, verbatim.")
    a("//")
    a(f"// Source artifact : TNA-OS v0.4.7 `asic_miner` ELF (sha256 {ELF_SHA256[:16]}…),")
    a(f"//                   `stock_init_frames` @ vaddr 0x{BLOB_VADDR:X}")
    a(f"//                   ({FRAME_COUNT} x {FRAME_BYTES} B, LE, DWARF struct")
    a("//                   `stock_init_frame`; see tna_evidence::REPLAY_RECORD_LAYOUT).")
    a(f"// Blob sha256     : {BLOB_SHA256}")
    a("// Characterized  : mode split 692/251, delay sum 8_507_673 us, max delay")
    a("//                   61_600 us -- reproduced from THIS table by the KATs in")
    a("//                   tests/replay_kats.rs (reconstruct_blob() re-hashes the")
    a("//                   table back to the pinned blob sha; drift is a test fail).")
    a(f"// Generated       : {date.today().isoformat()} by tools/replay_gen.py (static read,")
    a("//                   nothing executed; knowledge-base read-only).")
    a("")
    a("use super::ReplayFrame;")
    a("")
    a(f"pub const TABLE: [ReplayFrame; {FRAME_COUNT}] = [")
    for chip, mode, reg, pn, delay, payload in recs:
        words = ", ".join(f"0x{w:08X}" for w in payload)
        a(
            f"    ReplayFrame {{ chip: 0x{chip:X}, mode: {mode}, reg: 0x{reg:X}, "
            f"pn: {pn}, delay_us: {delay}, payload: [{words}] }},"
        )
    a("];")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def main() -> None:
    args = parse_args()
    blob = load_blob(args)
    if len(blob) != FRAME_COUNT * FRAME_BYTES:
        sys.exit(f"blob is {len(blob)} B, expected {FRAME_COUNT * FRAME_BYTES} -- refusing")
    got = hashlib.sha256(blob).hexdigest()
    if got != BLOB_SHA256:
        sys.exit(f"blob sha256 mismatch: {got} != pinned {BLOB_SHA256} -- refusing")
    recs = parse_records(blob)
    verify_characterization(recs)
    emit(recs, args.out)
    print(f"wrote {args.out}: {FRAME_COUNT} rows, blob sha {BLOB_SHA256[:16]}… verified")


if __name__ == "__main__":
    main()
