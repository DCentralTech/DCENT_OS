"""Offline join of one BM1362 TX/RX observation to a validating peer's header.

The caller selects the retained dispatch from the same boot and generation.
Pool header, notify version/mask and both targets come from independent
observers. This component neither searches for nonces nor submits shares.
"""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import struct
import re
import sys

# The wire codec is part of the adjacent emu-twin source tree.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from protocol import (VERSION_ROLLING_FIELD_MASK, parse_job_frame, parse_nonce_response,
                      crc5)


def verify_share(tx: bytes, rx: bytes, *, pool_header: bytes, notify_version: int,
                 negotiated_mask: int, ticket_target: int, pool_target: int) -> str:
    """Return the display-order hash after the wire, header and target checks."""
    job = parse_job_frame(tx)
    if tx[3] != 0x56 or job.num_midstates != 1 or len(rx) != 11 or len(pool_header) != 80:
        raise ValueError("unexpected XIL frame or header geometry")
    nonce = parse_nonce_response(rx)
    if not nonce.is_job_response or nonce.flags & 0x60 or crc5(rx[2:]) != 0:
        raise ValueError("invalid nonce trailer")
    if nonce.midstate_idx != 0 or nonce.job_id != job.job_id & 0x78:
        raise ValueError("return does not identify the issued work")
    if negotiated_mask & ~VERSION_ROLLING_FIELD_MASK:
        raise ValueError("invalid negotiated mask")
    rolled = nonce.rolled_version(job.version)
    if not 0 <= notify_version <= 0xffffffff or (rolled ^ notify_version) & ~negotiated_mask:
        raise ValueError("returned version changes a fixed notify bit")
    if (job.version ^ notify_version) & ~negotiated_mask:
        raise ValueError("issued version changes a fixed notify bit")
    header = (struct.pack("<I", rolled) + job.prev_block_hash + job.merkle_root
              + struct.pack("<III", job.ntime, job.nbits, nonce.nonce))
    if header != pool_header:
        raise ValueError("wire and independently reconstructed pool headers differ")
    digest = sha256(sha256(header).digest()).digest()[::-1]
    for name, target in (("ticket", ticket_target), ("pool", pool_target)):
        if not 0 < target < 1 << 256 or int.from_bytes(digest, "big") > target:
            raise ValueError(f"hash misses {name} target")
    return digest.hex()


def verify_cold_trace(events, *, boot_id, image_sha256, elf_sha256):
    """Join one ordered external observation tape. Trust and capture provenance are upstream.

    The peer supplies its reconstructed header, notify and targets. The hardware observer
    supplies raw frames. All records carry the same independently supplied boot/image/ELF.
    """
    if not boot_id or not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in (image_sha256, elf_sha256)):
        raise ValueError("missing external run identity")
    configured = False
    idle_observed = False
    peer_policy = None
    peer_session = None
    accepted_jobs = {}
    rejected_control = False
    jobs, replies, pending, hashes = {}, set(), {}, set()
    returns = {}
    last_generation = {}
    saw_roll = False
    for record in events:
        if (record["boot_id"], record["image_sha256"], record["elf_sha256"]) != (boot_id, image_sha256, elf_sha256):
            raise ValueError("crossed run identity")
        kind = record["kind"]
        for field in ("chain", "generation"):
            if field in record and (type(record[field]) is not int or record[field] < 0):
                raise ValueError("invalid wire " + field)
        for field in ("submit_id", "source_submit_id"):
            if field in record and not ((type(record[field]) is int and record[field] >= 0)
                                        or (isinstance(record[field], str) and record[field])):
                raise ValueError("invalid peer request identifier")
        if kind == "idle-window" and not idle_observed and not configured:
            start, end = record["start_ns"], record["end_ns"]
            if (type(start) is not int or type(end) is not int or not 0 <= start < end
                    or any(type(record[k]) is not int or record[k] != 0
                           for k in ("jobs_written", "nonce_returns", "submits"))):
                raise ValueError("pre-pool observation is empty or contains work")
            idle_observed = True
        elif kind == "pool-configured" and idle_observed and not configured:
            configured = True
        elif kind == "notify-policy" and configured:
            peer_policy = {k: record[k] for k in ("session", "notify_version", "negotiated_mask",
                                                  "ticket_target", "pool_target")}
            if (not isinstance(peer_policy["session"], str) or not peer_policy["session"]
                    or peer_session not in (None, peer_policy["session"])
                    or any(type(peer_policy[k]) is not int or not 0 < peer_policy[k] < (1 << 256) - 1
                           for k in ("ticket_target", "pool_target"))
                    or type(peer_policy["notify_version"]) is not int
                    or not 0 <= peer_policy["notify_version"] <= 0xffffffff
                    or type(peer_policy["negotiated_mask"]) is not int
                    or peer_policy["negotiated_mask"] & ~VERSION_ROLLING_FIELD_MASK):
                raise ValueError("invalid independently observed notify policy")
            peer_session = peer_policy["session"]
        elif kind == "clean-notify" and configured:
            jobs.clear()
            # A response for a request already sent still belongs to its
            # original job and target. Clean revokes future returns.
            accepted_jobs.clear()
            peer_policy = None
        elif kind == "tx" and peer_policy is not None:
            tx = record["tx"]
            slot = parse_job_frame(tx).job_id & 0x78
            chain, generation = record["chain"], record["generation"]
            key = (chain, slot)
            if generation <= last_generation.get(key, -1):
                raise ValueError("dispatch generation reused for a slot")
            last_generation[key] = generation
            jobs[key] = (generation, tx, peer_policy)
        elif kind == "rx" and configured:
            rx = record["rx"]
            if len(rx) != 11:
                raise ValueError("unexpected RX geometry")
            slot = (record["chain"], parse_nonce_response(rx).job_id)
            job = jobs.get(slot)
            if job is None or job[0] != record["generation"]:
                raise ValueError("return has no live dispatch generation")
            request = record["submit_id"]
            if request in replies:
                raise ValueError("submit identifier reused")
            replies.add(request)
            returns[request] = (slot, record["generation"], rx)
        elif kind == "pool-submit" and configured:
            request = record["submit_id"]
            returned = returns.pop(request, None)
            if returned is None:
                raise ValueError("peer submit has no corresponding raw return")
            slot, generation, rx = returned
            job = jobs.get(slot)
            if (job is None or job[0] != generation or record["generation"] != generation
                    or job[2]["session"] != record["session"]):
                raise ValueError("stale or crossed peer submit")
            if type(record["version_bits"]) is not int or len(record["header"]) != 80:
                raise ValueError("invalid peer submit header or version bits")
            pending[request] = (job[1], rx, generation, job[2], record["header"], record["version_bits"])
        elif kind == "pool-reply" and configured:
            pending_share = pending.pop(record["submit_id"], None)
            if (pending_share is None or pending_share[2] != record["generation"]
                    or record["accepted"] is not True):
                raise ValueError("unmatched or rejected submit")
            tx, rx, _, issued_policy, submitted_header, submitted_bits = pending_share
            peer = record["peer"]
            if (record["session"] != issued_policy["session"] or peer["pool_header"] != submitted_header or
                    any(peer[k] != v for k, v in issued_policy.items() if k != "session")):
                raise ValueError("reply differs from the policy captured before dispatch")
            digest = verify_share(tx, rx, **peer)
            if digest in hashes:
                raise ValueError("duplicate accepted header")
            hashes.add(digest)
            version = struct.unpack_from("<I", peer["pool_header"])[0]
            # Require an actual negotiated nonzero submitted mask field, joined
            # to the returned header. An unmasked notify bit earns no roll.
            submitted = record["version_bits"]
            if type(submitted) is not int or submitted != submitted_bits or submitted != version & peer["negotiated_mask"]:
                raise ValueError("peer submit version bits differ from header")
            notify_bits = issued_policy["notify_version"] & peer["negotiated_mask"]
            saw_roll |= submitted != 0 and submitted != notify_bits
            accepted_jobs[record["submit_id"]] = (record["session"], peer["pool_header"], peer["pool_target"])
        elif kind == "pool-negative-control" and configured:
            template = accepted_jobs.get(record["source_submit_id"])
            request, header = record["submit_id"], record["header"]
            if (template is None or request in replies or record["accepted"] is not False
                    or record["session"] != template[0] or len(header) != 80
                    or header[:76] != template[1][:76]
                    or int.from_bytes(sha256(sha256(header).digest()).digest(), "little") <= template[2]):
                raise ValueError("missing independent above-target rejection on the same job")
            replies.add(request)
            rejected_control = True
        else:
            raise ValueError("unexpected event or work before pool configuration")
    if returns or pending or len(hashes) < 3 or not saw_roll or not rejected_control:
        raise ValueError("incomplete independent pool observations")
    return sorted(hashes)


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path, help="observer JSONL, raw frames/headers in hex")
    parser.add_argument("--boot-id", required=True)
    parser.add_argument("--image-sha256", required=True)
    parser.add_argument("--elf-sha256", required=True)
    args = parser.parse_args()

    def records():
        with args.events.open("r", encoding="utf-8") as stream:
            for line in stream:
                row = json.loads(line)
                for field in ("tx", "rx", "header"):
                    if field in row:
                        row[field] = bytes.fromhex(row[field])
                if "peer" in row:
                    peer = row["peer"]
                    peer["pool_header"] = bytes.fromhex(peer["pool_header"])
                    for field in ("ticket_target", "pool_target"):
                        peer[field] = int(peer[field], 16)
                if row["kind"] == "notify-policy":
                    for field in ("ticket_target", "pool_target"):
                        row[field] = int(row[field], 16)
                yield row

    hashes = verify_cold_trace(records(), boot_id=args.boot_id,
                               image_sha256=args.image_sha256, elf_sha256=args.elf_sha256)
    print(json.dumps({"evidence_class": "S", "boot_id": args.boot_id, "image_sha256": args.image_sha256,
                      "elf_sha256": args.elf_sha256, "verified_headers": hashes}, sort_keys=True))
