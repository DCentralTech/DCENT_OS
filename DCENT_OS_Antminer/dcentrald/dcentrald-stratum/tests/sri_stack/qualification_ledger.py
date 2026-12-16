"""Reconstruct the registered Standard route from the received SRI mining wire."""
import json
from pathlib import Path
import re
import struct
import sys

# Bitcoin's 0x1d00ffff difficulty-one target, divided by 2^-18 bdiff.
MAX_TARGET = f"{(0xffff << 208) << 18:064x}"
REGISTRATION = {"standard": MAX_TARGET}
MARKER = re.compile(r"WP21_(RX|TX) ([0-9a-f]{2}) ([0-9a-f]+)$")


def decode(lines):
    ledger = {key: [] for key in ("pool_jobs", "wire_targets", "client_submits", "pool_verdicts")}
    pending, active = {}, {}
    seen = set()
    channel = tip = None
    sequence = 0
    target = None
    for line in lines:
        line = line.rstrip()
        if "WP21_RX " not in line and "WP21_TX " not in line:
            continue
        match = MARKER.search(line)
        if not match:
            raise ValueError("incomplete mining capture")
        direction, kind, raw = match.groups()
        raw = bytes.fromhex(raw)
        if (direction == "TX") != (kind == "1a"):
            raise ValueError("wrong mining frame direction")
        if kind == "11":
            if channel is not None or len(raw) < 45 or len(raw) != 45 + raw[40]:
                raise ValueError("ambiguous Standard channel open")
            channel = struct.unpack_from("<I", raw, 4)[0]
            group = struct.unpack_from("<I", raw, len(raw)-4)[0]
            next_target = raw[8:40][::-1].hex()
        else:
            wire_channel = struct.unpack_from("<I", raw)[0]
            if channel is None or wire_channel != channel and not (wire_channel == group and kind in ("20", "21")):
                raise ValueError("mining frame outside registered channel")
            next_target = None
        if kind == "21":
            if len(raw) != 36:
                raise ValueError("invalid SetTarget")
            next_target = raw[4:][::-1].hex()
        if next_target is not None:
            if int(next_target, 16) > int(MAX_TARGET, 16) or int(next_target, 16) == 0:
                raise ValueError("pool target outside registered difficulty")
            target = next_target
            continue
        if kind == "15":
            job_id = struct.unpack_from("<I", raw, 4)[0]
            option = raw[8]
            if option not in (0, 1) or len(raw) != 45 + 4*option or job_id in seen:
                raise ValueError("invalid or reused Standard job")
            offset = 9 + 4*option
            seen.add(job_id)
            job = dict(route="standard", channel=channel, job=job_id,
                       version=struct.unpack_from("<I", raw, offset)[0], version_mask=0,
                       merkle_root=raw[offset+4:].hex())
            if option == 0:
                pending[job_id] = job
            elif tip:
                minimum = struct.unpack_from("<I", raw, 9)[0]
                if minimum >= tip["min_ntime"]:
                    active[job_id] = dict(job, **tip)
                    active[job_id]["min_ntime"] = minimum
        elif kind == "20":
            if len(raw) != 48:
                raise ValueError("invalid SetNewPrevHash")
            job_id = struct.unpack_from("<I", raw, 4)[0]
            minimum, bits = struct.unpack_from("<II", raw, 40)
            tip = dict(prev_hash=raw[8:40].hex(), min_ntime=minimum, nbits=bits)
            active.clear()
            if job_id in pending:
                active[job_id] = dict(pending[job_id], **tip)
            pending.clear()
        elif kind == "1a":
            ch, seq, job_id, nonce, ntime, version = struct.unpack("<6I", raw)
            if seq != sequence + 1 or job_id not in active or target is None:
                raise ValueError("submission lacks current pool work or target")
            sequence = seq
            # The registered workload sends precisely one share. Require the
            # corresponding individual success before accepting the receipt.
            if ledger["client_submits"]:
                raise ValueError("more than one qualifying submission")
            ledger["pool_jobs"].append(active[job_id])
            ledger["wire_targets"].append(dict(route="standard", channel=ch, first_sequence=seq, target=target))
            ledger["client_submits"].append(dict(route="standard", channel=ch, sequence=seq, job=job_id,
                                                  nonce=nonce, ntime=ntime, version=version))
        elif kind == "1c":
            ch, seq, count, _total = struct.unpack("<IIIQ", raw)
            if seq != sequence or not ledger["client_submits"]:
                raise ValueError("verdict precedes its submission")
            ledger["pool_verdicts"].append(dict(route="standard", channel=ch, sequence=seq, accepted=True,
                                                new_submits_accepted_count=count))
        else:
            raise ValueError("unexpected or rejected mining frame")
    return ledger


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from verify_share_ledger import verify
    source, destination = map(Path, sys.argv[1:])
    with source.open() as stream:
        ledger = decode(stream)
    counts = verify(ledger, REGISTRATION)
    destination.write_text(json.dumps({"registration": REGISTRATION, **ledger}, indent=2) + "\n")
    print(json.dumps(counts))
