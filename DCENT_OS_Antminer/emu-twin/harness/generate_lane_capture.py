"""Generate the committed emu-twin lane-true capture for daemon-side tests.

E6 (2026-10-11) T1-T3 twin -> lane A1 end-to-end proof: this harness runs
the REAL twin search (lane-true emission + ground-truth ledger + geometry-
aware HW-error injection) and records the exact 11-byte nonce frames the
chain would put on the wire, together with the ledger ground truth, into a
small JSON fixture the Rust test suites consume:

  * dcentrald-asic: `bm1362/twin_lane_capture.json` decode-level proof
    (`parse_bm1362_serial_nonce` attribution vs the ledger);
  * dcentrald: `Am2SerialChainState::ingest_rx` daemon-loop proof
    (per-chip bins + `HwErrTracker` EWMA vs the ledger).

Because a live daemon<->chain_server BM1362-serial harness does not exist
yet (the qemu am2_session bridge boots a full guest), the proof is at the
LIBRARY BOUNDARY: decode function vs a recorded twin capture that THIS
generator produces from the twin's own emission code path. The twin-side
invariants are separately pinned live by tests/test_nonce_attribution.py.

Usage (from DCENT_OS_Antminer/emu-twin):
    python3 harness/generate_lane_capture.py \
        --out ../dcentrald/dcentrald-asic/src/bm1362/twin_lane_capture.json

License: GPL-3.0 (DCENT_OS emu-twin).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import chain_server as cs  # noqa: E402
import nonce_engine as ne  # noqa: E402
import protocol as wire  # noqa: E402

# Deterministic profile (no TWIN_FAST dependency — the fixture must be
# byte-stable across regenerations on any host).
DIFFICULTY = 2e-6
NOMINAL_CHIPS = 126
ADDR_INTERVAL = 2
JOB_IDS = (24, 40, 56)  # multiples of 8: round-trip the 7-bit echo slot
# Fault chips: free-mode corruption stays on the TRUE chip (T3a/T4d);
# field-mode corruption moves the identity (T3b).
FREE_FAULT_CHIPS = (12, 87)
FIELD_FAULT_CHIPS = (40,)
RNG_SEED = 0xA1_E6_2026_1011


def _fields(job_id: int) -> wire.JobFields:
    rng = random.Random(0xD1CE + job_id)
    return wire.JobFields(
        job_id=job_id,
        num_midstates=1,
        starting_nonce=rng.randrange(1 << 17),
        nbits=0x1D00_FFFF,
        ntime=0x6802_AB6E,
        merkle_root=bytes(rng.randrange(256) for _ in range(32)),
        prev_block_hash=bytes(rng.randrange(256) for _ in range(32)),
        version=0x2000_0000,
    )


# Per-job header material (internal byte order — exactly the bytes the twin
# hashed) so the daemon-side test can rebuild the same 80-byte headers via
# `build_block_header(version, prev_hash, merkle, ntime, nbits, nonce)`
# (identical LE-word/raw-32B conventions — dcentrald-stratum v1::job vs
# protocol.JobFields.header_prefix).
JOB_MATERIAL = {
    job_id: _fields(job_id) for job_id in JOB_IDS
}


def _job_material_json() -> dict:
    out = {}
    for job_id, fields in JOB_MATERIAL.items():
        out[str(job_id)] = {
            "version": fields.version,
            "ntime": fields.ntime,
            "nbits": fields.nbits,
            "prev_block_hash_hex": fields.prev_block_hash.hex(),
            "merkle_root_hex": fields.merkle_root.hex(),
            # 32-byte big-endian share target — the daemon's
            # validate_full_header compares exactly this view.
            "share_target_hex": ne.target_from_difficulty(DIFFICULTY)
            .to_bytes(32, "big")
            .hex(),
        }
    return out


def _force_error_rates(chain: cs.SimChain, fault: set) -> None:
    """Deterministic injection pins: fault chips always corrupt, all others
    never do (the sigmoid stays for real twin runs)."""
    for i, chip in enumerate(chain.chips):
        chip.error_rate = (lambda t: 1.0) if i in fault else (lambda t: 0.0)


def _capture_chain(mode: str, fault: set) -> list:
    chain = cs.SimChain(
        n_chips=NOMINAL_CHIPS,
        difficulty=DIFFICULTY,
        hw_error_injection=True,
        hw_error_mode=mode,
        rng_seed=RNG_SEED,
    )
    chain.chain_inactive()
    for i in range(NOMINAL_CHIPS):
        assert chain.set_chip_address(i * ADDR_INTERVAL)
    _force_error_rates(chain, fault)
    frames = []
    for job_id in JOB_IDS:
        fields = JOB_MATERIAL[job_id]
        responses = chain.dispatch_job(fields)
        assert responses, f"job {job_id}: every chip should find shares"
        assert len(responses) == len(chain.nonce_ledger)
        # Pair each wire frame with its ledger entry: dispatch_job emits
        # responses and ledger entries 1:1 in the same order.
        for frame, entry in zip(responses, chain.nonce_ledger):
            assert wire.parse_nonce_response(frame).nonce == entry["nonce"]
            frames.append(
                {
                    "hex": frame.hex(),
                    "chip": entry["chip"],
                    "core": entry["big_core"],
                    "small_core": entry["small_core"],
                    "job_id": entry["job_id"],
                    "nonce": f"0x{entry['nonce']:08x}",
                    "corrupted": entry["corrupted"],
                }
            )
        chain.nonce_ledger.clear()  # per-job pairing above; keep memory flat
    return frames


def _self_check(chains: dict) -> None:
    """Generator-side gates (fail loud before writing anything)."""
    for mode, frames in chains.items():
        seen = set()
        for f in frames:
            nonce = int(f["nonce"], 16)
            # (job, nonce) uniqueness WITHIN one chain stream: the daemon
            # dedups per-chain on exactly this triple (vbits always 0 here),
            # so a collision would silently drop a ledgered event from the
            # ingest proof. Cross-chain collisions are fine (independent
            # per-chain state).
            key = (f["job_id"], nonce)
            assert key not in seen, f"duplicate (job,nonce): {key}"
            seen.add(key)
            chip, core, _ = cs.decode_nonce_attribution(nonce)
            if f["corrupted"] != "field":
                # Clean + free-corrupted: decode MUST equal the ledger
                # ground truth exactly (T4a / T3a).
                assert chip == f["chip"], (
                    f"{f['corrupted']} nonce {nonce:#010x} decoded {chip}, "
                    f"ledger {f['chip']}"
                )
                assert core == f["core"]
            else:
                # Field: decode differs from the true chip; undoing the
                # mask recovers it.
                undo = cs.decode_nonce_attribution(nonce ^ cs.HW_ERR_FIELD_MASK)
                assert undo[0] == f["chip"]
    modes = {f["corrupted"] for frames in chains.values() for f in frames}
    assert "free" in modes and "field" in modes and "none" in modes, modes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        required=True,
        help="output JSON path (the committed dcentrald-asic fixture)",
    )
    args = parser.parse_args()

    chains = {
        "free": _capture_chain("free", set(FREE_FAULT_CHIPS)),
        "field": _capture_chain("field", set(FIELD_FAULT_CHIPS)),
    }
    _self_check(chains)

    fixture = {
        "format": 1,
        "provenance": (
            "emu-twin lane-true capture (E6 2026-10-11 T1/T2/T3): REAL twin "
            "sha256d search over chip lanes; ledger is ground truth. "
            "Generated by DCENT_OS_Antminer/emu-twin/harness/generate_lane_capture.py "
            f"(rng_seed={RNG_SEED:#x}, difficulty={DIFFICULTY}, "
            f"jobs={JOB_IDS}, free_fault={FREE_FAULT_CHIPS}, "
            f"field_fault={FIELD_FAULT_CHIPS}). Twin-side invariants are "
            "pinned live by tests/test_nonce_attribution.py; this file is "
            "the recorded twin capture the daemon-side library-boundary "
            "proofs decode."
        ),
        "chip_count": NOMINAL_CHIPS,
        "addr_interval": ADDR_INTERVAL,
        "difficulty": DIFFICULTY,
        "job_ids": list(JOB_IDS),
        "job_material": _job_material_json(),
        "free_fault_chips": list(FREE_FAULT_CHIPS),
        "field_fault_chips": list(FIELD_FAULT_CHIPS),
        "chains": [
            {"hw_error_mode": mode, "frames": frames}
            for mode, frames in chains.items()
        ],
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(fixture, indent=1) + "\n", encoding="utf-8")
    total = sum(len(frames) for frames in chains.values())
    print(f"wrote {out} ({out.stat().st_size} bytes, {total} frames)")
    for mode, frames in chains.items():
        clean = sum(1 for f in frames if f["corrupted"] == "none")
        corrupted = len(frames) - clean
        print(f"  {mode}: {len(frames)} frames ({clean} clean, {corrupted} corrupted)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
