#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay a signed Nano 3S installed-service run with the independent WP-23 pool verifier.

The signing and observation digest arguments come from the release custodian and
independent execution recorder, respectively. A hash supplied by the trace
cannot establish either authority. Run in the combined tree with WP-23.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
from nano3s_installed_identity import PATHS, check_observations, identify
from build_nano3s_sdk import SDK_LAB_PUBLIC

TUPLE = "k230-nano3s"
MAX_CHIPS = 12  # Pinned Nano 3S boardconf.ini, MAX_ASIC_ON_SINGLE_HASH.
EVIDENCE = ("pool.jsonl", "control.json", "chip.jsonl", "service.json")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned_json(path, expected):
    data = path.read_bytes()
    require(sha(data) == expected, "independently pinned evidence digest mismatch")
    return json.loads(data)


def data_words(frame, command):
    """Decode the separately checksummed A3197S command and 32-bit words."""
    raw = bytes.fromhex(frame)
    require(raw[:5] == b"\x5a" * 5 and len(raw) >= 10 and len(raw) % 5 == 0, "UART framing")
    words = []
    for at in range(5, len(raw), 5):
        word = raw[at:at + 4]
        crc = 0
        for octet in reversed(word):
            crc ^= octet
            for _ in range(8):
                crc = ((crc << 1) ^ (0xd5 if crc & 0x80 else 0)) & 255
        require(crc == raw[at + 4], "UART checksum")
        words.append(word)
    require(words[0] == command, "UART command")
    return words[1:]


def chip_command(chip, opcode, address, size):
    return bytes([chip & 255, opcode | ((chip >> 8) & 3), address, size])


def check_chip(directory, run, shares, asic_pid):
    # Each accepted header must have an observed live TX, nonce poll and FIFO response.
    live, hits = {}, {}
    for line in (directory / "chip.jsonl").read_text().splitlines():
        row = json.loads(line)
        require(row["run"] == run and row["pid"] == asic_pid, "mixed UART observer run or process")
        chip, seq, n2 = row["chip"], row["seq"], row["nonce2"]
        require(type(chip) is int and 0 <= chip < MAX_CHIPS and type(seq) is int and 0 < seq <= 0xffffffff
                and type(n2) is int and 0 <= n2 <= 0xffffffff, "invalid chip or generation")
        key = chip, seq, n2
        note = struct.pack("<II", n2, seq) + struct.pack(">HHI", 0, chip, 0)
        if row["kind"] == "dispatch":
            words = data_words(row["frame"], chip_command(chip, 0x84, 0, 23))
            require(len(words) == 23 and words[0] == bytes(4) and b"".join(words[-4:]) == note,
                    "dispatched work metadata")
            require(key not in live, "duplicate live dispatch")
            live[key] = (row["job"], words, note)
        elif row["kind"] == "retire":
            require(key in live, "retire missing work")
            del live[key]
        elif row["kind"] == "rx":
            require(key in live, "stale UART response")
            job, words, sent_note = live[key]
            require(not data_words(row["poll"], chip_command(chip, 0x80, 2, 24)), "nonce poll")
            fifo = b"".join(data_words(row["frame"], chip_command(chip, 0x80, 2, 7)))
            require(len(fifo) == 28 and fifo[:16] == sent_note, "nonce metadata")
            nonce, version = struct.unpack(">II", fifo[16:24])
            tag = (job, n2, nonce, version)
            require(tag not in hits, "duplicate observed nonce")
            hits[tag] = (words, fifo[24])
        else:
            raise ValueError("unknown UART observation")
    # WP-23 replays target and version independently. The A3197S FIFO also returns
    # a one-byte roll relative to the ntime in the pool's original job.
    job_times, accepted_times = {}, {}
    for line in (directory / "pool.jsonl").read_text().splitlines():
        row = json.loads(line)
        require(row["run"] == run, "mixed pool run")
        sid = row["session"]
        if row["kind"] in ("subscribe", "disconnect"):
            job_times[sid] = {}
        elif row["kind"] == "notify":
            notify = row["params"]
            if notify[8]:
                job_times[sid].clear()
            job_times[sid][notify[0]] = int(notify[7], 16)
        elif row["kind"] == "submit" and row["reply"]["result"] is True:
            accepted_times[row["proof"]["header_hex"]] = job_times[sid][row["fields"][0]]
    unique, rolled = set(), False
    for fields, proof, base in shares:
        header = bytes.fromhex(proof["header_hex"])
        version, = struct.unpack_from("<I", header)
        key = fields[0], int(fields[1], 16), int(fields[3], 16), version
        require(key in hits, "accepted share lacks corresponding chip response")
        words, delta = hits.pop(key)
        ntime = int.from_bytes(header[68:72], "little") - delta
        require(ntime == accepted_times[proof["header_hex"]], "returned ntime disagrees with pool job")
        sent = header[:68] + ntime.to_bytes(4, "little") + header[72:]
        expected = [sent[i:i+4][::-1] for i in range(0, 80, 4)]
        require(words[1:19] == expected[16:19] + expected[15:0:-1], "chip job header mismatch")
        require(header not in unique, "duplicate header")
        unique.add(header)
        rolled |= len(fields) == 5 and int(fields[4], 16) != 0 and version != base
    require(len(unique) >= 3 and rolled, "need three distinct accepted headers and an actual negotiated roll")
    return len(unique)


def signed_roles(data, signature, public_der, identity, custody):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key = load_der_public_key(public_der)
    require(isinstance(key, Ed25519PublicKey), "unexpected release authority")
    try:
        key.verify(signature, data)
    except InvalidSignature as error:
        raise ValueError("outer release manifest signature mismatch") from error
    require(sha(data) == custody["manifest_sha256"], "custodian manifest digest mismatch")
    manifest = json.loads(data)
    require(manifest["board_target"] == TUPLE and all(
        manifest["payloads"][role]["sha256"] == identity[field]
        for role, field in (("aup","aup_sha256"),("kdimg.gz","kdimg_gz_sha256"))
    ), "outer signed manifest artifact roles")


def check_trace(identity, trace, custody, observer, directory, replay_pool):
    require(identity["profile"] == "production", "requires a production image identity")
    require(trace["schema"] == "dcentos.mining-trace.v1" and trace["identity"] == "signed"
            and trace["tuple"] == TUPLE and trace["evidence"] == "simulated"
            and trace["oracle"] == "sha256d-bdiff-v1", "signed Nano 3S trace profile")
    roles = {"aup": identity["aup_sha256"], "kdimg.gz": identity["kdimg_gz_sha256"]}
    require(custody["tuple"] == TUPLE and custody["roles"] == roles and
            custody["signature_verified"] is True, "independent signing role mismatch")
    return check_installed(identity, roles, trace, observer, directory, replay_pool)


def check_installed(identity, roles, trace, observer, directory, replay_pool):
    require(set(identity["volumes"]) == set(PATHS) and all(
        re.fullmatch("[0-9a-f]{64}", digest) for digest in [*roles.values(), *identity["volumes"].values()]
    ), "candidate artifact or volume digest")
    expected = {path for group in PATHS.values() for path in group.values()}
    require(set(identity["installed"]) == expected, "incomplete executable inventory")
    run = trace["run"]
    require(isinstance(run, str) and run and trace["artifact_identity"] == identity
            and observer["run"] == run and observer["tuple"] == TUPLE and observer["roles"] == roles
            and observer["kind"] == "installed-service" and observer["volumes"] == identity["volumes"],
            "installed run or artifact mismatch")
    actual = {name: sha((directory / name).read_bytes()) for name in EVIDENCE}
    require(actual == trace["files"] == observer["files"], "observer and trace capture differ")
    service = json.loads((directory / "service.json").read_bytes())
    require(service["run"] == run and service["entry"] == "/etc/init.d/avalon-miner", "service launch")
    records = service["exec"]
    require(len(records) == 4, "missing or extra process observations")
    executed = {entry["path"]: entry["sha256"] for entry in records}
    check_observations(identity, {"artifact_identity":trace["artifact_identity"], "executed_files":executed})
    processes = {Path(entry["path"]).name:entry for entry in records}
    pids = [entry["pid"] for entry in records]
    require(all(type(pid) is int and pid > 0 for pid in pids) and len(set(pids)) == 4, "invalid process IDs")
    mm = processes["mm_miner"]
    require(mm["ppid"] == processes["avalon-miner"]["pid"] and
            all(processes[k]["ppid"] == mm["pid"] for k in ("asic_miner","core_miner")), "miner process lineage")
    require(service["pool_client_pid"] == processes["core_miner"]["pid"], "pool transport process")
    shares = replay_pool(directory, run, trace["difficulty"])
    count = check_chip(directory, run, shares, processes["asic_miner"]["pid"])
    return {"run":run, "accepted":count, "nonzero_roll":True}


def check_rehearsal(identity, trace, producer, observer, directory, replay_pool):
    require(identity["profile"] == "lab", "requires a pre-freeze lab image identity")
    require(trace["schema"] == "dcentos.mining-trace.v1" and trace["identity"] == "pre-freeze-lab"
            and trace["tuple"] == TUPLE and trace["evidence"] == "simulated"
            and trace["oracle"] == "sha256d-bdiff-v1", "pre-freeze Nano 3S trace profile")
    require(producer["schema"] == "dcentos.nano3s.pre-freeze-producer.v1" and
            producer["tuple"] == TUPLE and producer["artifact_identity"] == identity,
            "independent pre-freeze producer or installed identity mismatch")
    commit = producer["source_commit"]
    require(isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit) and
            trace["source_commit"] == commit and observer["source_commit"] == commit and
            observer["schema"] == "dcentos.nano3s.pre-freeze-observer.v1" and
            observer["artifact_identity"] == identity, "pre-freeze execution provenance")
    roles = {"aup": identity["aup_sha256"], "kdimg.gz": identity["kdimg_gz_sha256"]}
    return check_installed(identity, roles, trace, observer, directory, replay_pool)


def rehearsal_main(argv):
    parser = argparse.ArgumentParser(description="Validate a pre-freeze Nano 3S installed lab rehearsal")
    for option in ("bundle", "trace", "producer-receipt", "observation-receipt"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--producer-sha256", required=True)
    parser.add_argument("--observation-sha256", required=True)
    args = parser.parse_args(argv)
    producer = pinned_json(args.producer_receipt, args.producer_sha256)
    observer = pinned_json(args.observation_receipt, args.observation_sha256)
    identity = identify(args.bundle, SDK_LAB_PUBLIC, "lab")
    trace = json.loads(args.trace.read_bytes())
    sys.path.insert(0, str(SCRIPTS.parents[1] / "dcentos/scripts"))
    from verify_mining_trace import replay_pool
    result = check_rehearsal(identity, trace, producer, observer, args.trace.parent, replay_pool)
    print(json.dumps(dict(result, tuple=TUPLE, evidence_class="S", scope="pre-freeze-lab-rehearsal",
                          producer_sha256=args.producer_sha256, observation_sha256=args.observation_sha256,
                          aup_sha256=identity["aup_sha256"], kdimg_gz_sha256=identity["kdimg_gz_sha256"],
                          source_commit=producer["source_commit"])))


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else list(argv)
    if arguments[:1] == ["pre-freeze-rehearsal"]:
        return rehearsal_main(arguments[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("bundle","trusted-public","trace","signing-receipt","observation-receipt","signed-manifest","manifest-signature"):
        parser.add_argument("--" + option, type=Path, required=True)
    for option in ("signing-sha256","observation-sha256"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args(arguments)
    custody = pinned_json(args.signing_receipt, args.signing_sha256)
    observer = pinned_json(args.observation_receipt, args.observation_sha256)
    identity = identify(args.bundle, args.trusted_public, "production")
    sys.path.insert(0, str(SCRIPTS.parents[1] / "dcentos/scripts"))
    from mining_candidate import PUBLIC_DER
    from verify_mining_trace import replay_pool
    signed_roles(args.signed_manifest.read_bytes(), args.manifest_signature.read_bytes(), PUBLIC_DER,
                 identity, custody)
    trace = json.loads(args.trace.read_bytes())
    result = check_trace(identity, trace, custody, observer, args.trace.parent, replay_pool)
    print(json.dumps(dict(result, tuple=TUPLE, evidence_class="S", scope="signed-installed-service",
                          roles=custody["roles"], manifest_sha256=custody["manifest_sha256"],
                          observation_sha256=args.observation_sha256)))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, IndexError, ImportError) as exc:
        sys.exit(f"Nano 3S mining trace refused: {exc}")
