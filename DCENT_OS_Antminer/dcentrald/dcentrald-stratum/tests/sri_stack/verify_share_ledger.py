"""Reconcile one captured SRI connection per required route, entirely offline.

The capture adapter supplies pool job fields in Bitcoin serialization order,
SetTarget as an unsigned big-endian hex integer indexed by the first submit
sequence after the observed change, decoded client submits, and
individual pool verdicts. Aggregated successes must have a single unambiguous
submission. The required route/target mapping comes from a separate receipt.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def octets(value, size=None):
    if not isinstance(value, str) or len(value) % 2 or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise ValueError("malformed hex bytes")
    raw = bytes.fromhex(value)
    if size is not None and len(raw) != size:
        raise ValueError(f"expected {size} bytes")
    return raw


def uint32(value):
    if type(value) is not int or not 0 <= value <= 0xffffffff:
        raise ValueError("invalid uint32")
    return value


def target(value):
    number = int.from_bytes(octets(value, 32), "big")
    if not number:
        raise ValueError("zero target")
    return number


def index(rows, fields, required):
    result = {}
    for row in rows:
        route = row["route"]
        if route not in required:
            raise ValueError(f"unregistered route {route}")
        key = (route, *(uint32(row[field]) for field in fields))
        if key in result:
            raise ValueError(f"duplicate {key}")
        result[key] = row
    return result


def verify(ledger, required):
    if not required or set(required) - {"standard", "extended"}:
        raise ValueError("declare the required mining routes")
    ceilings = {route: target(value) for route, value in required.items()}
    jobs = index(ledger["pool_jobs"], ("channel", "job"), required)
    changes = index(ledger["wire_targets"], ("channel", "first_sequence"), required)
    targets = {}
    for (route, channel, first_sequence), record in sorted(changes.items()):
        observed = target(record["target"])
        if observed > ceilings[route]:
            raise ValueError("observed pool target is easier than registered")
        targets.setdefault((route, channel), []).append((first_sequence, observed))
    submits = index(ledger["client_submits"], ("channel", "sequence"), required)
    verdicts = index(ledger["pool_verdicts"], ("channel", "sequence"), required)
    if submits.keys() != verdicts.keys():
        raise ValueError("unmatched pool verdict or client submission")
    counts = dict.fromkeys(required, 0)
    for key, submit in submits.items():
        route, channel, sequence = key
        job = jobs.get((route, channel, uint32(submit["job"])))
        if job is None:
            raise ValueError("unknown pool job")
        verdict = verdicts[key]
        if verdict["accepted"] is not True or uint32(verdict["new_submits_accepted_count"]) != 1:
            raise ValueError("missing individual pool acceptance")
        assigned = next((value for first, value in reversed(targets.get((route, channel), []))
                         if first <= sequence), None)
        if assigned is None:
            raise ValueError("missing observed target before submission")
        version = uint32(submit["version"])
        if (version ^ uint32(job["version"])) & ~uint32(job["version_mask"]):
            raise ValueError("submitted version changes disallowed bits")
        ntime = uint32(submit["ntime"])
        if ntime < uint32(job["min_ntime"]):
            raise ValueError("submitted time below job minimum")
        if route == "standard":
            merkle = octets(job["merkle_root"], 32)
        else:
            extranonce = octets(submit["extranonce"], uint32(job["extranonce_size"]))
            merkle = sha256d(octets(job["coinbase_prefix"]) + octets(job["extranonce_prefix"])
                            + extranonce + octets(job["coinbase_suffix"]))
            for branch in job["merkle_path"]:
                merkle = sha256d(merkle + octets(branch, 32))
        header = (struct.pack("<I", version) + octets(job["prev_hash"], 32) + merkle
                  + struct.pack("<III", ntime, uint32(job["nbits"]), uint32(submit["nonce"])))
        if int.from_bytes(sha256d(header), "little") > assigned:
            raise ValueError("reconstructed share exceeds assigned target")
        counts[route] += 1
    if not all(counts.values()):
        raise ValueError("no verified submission for a required route")
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registration", type=Path, help="predeclared route -> maximum target mapping")
    parser.add_argument("ledger", type=Path)
    args = parser.parse_args()
    try:
        counts = verify(json.loads(args.ledger.read_text()), json.loads(args.registration.read_text()))
    except (KeyError, ValueError, TypeError, OSError) as exc:
        parser.exit(1, f"invalid ledger: {exc}\n")
    print(json.dumps(counts, sort_keys=True))
