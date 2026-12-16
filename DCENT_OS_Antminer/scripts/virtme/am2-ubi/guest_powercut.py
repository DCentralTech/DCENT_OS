#!/usr/bin/env python3
"""Disposable-guest half of the actual AM2 logical-boundary crash rehearsal.

After raw replay, verify_transaction reads BOTH raw redundant U-Boot environment
copies from /dev/mtd4, checks per-copy CRC32 + redundant flags + active-copy
selection against decoded fw_printenv output, and verifies protected partitions
and selected payload readback with digests.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import zlib

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from guest_nand import guard, replay, runtime_binding
from nandsim_snapshot import SnapshotError, regular, sha
from trace_boundaries import trace


ENV_COPY_BYTES = 131072


def publish(directory: Path, name: str, value):
    raw = json.dumps(value, sort_keys=True).encode() + b"\n"
    if len(raw) > 1024*1024:
        raise SnapshotError("guest control message exceeds bound")
    pending = directory / (name + ".next")
    with pending.open("xb") as stream:
        stream.write(raw)
    pending.rename(directory / name)
    # This is host-side correlation over a private shared control directory.
    # Never issue sync/fsync here: that would change the simulated cut state.


def hold():
    # Only the owning host may release this state, by discarding the VM. A
    # timeout is failure; it must not resume the transaction to manufacture a
    # successful receipt or flush its pending UBI/UBIFS buffers.
    time.sleep(1800)
    raise SnapshotError("host did not discard the stopped logical-boundary guest")


def _parse_env_lines(raw_bytes: bytes, *, separator: bytes = b"\n") -> dict[str, str]:
    rows = raw_bytes.split(separator) if separator == b"\0" else raw_bytes.decode().splitlines()
    result: dict[str, str] = {}
    for row in rows:
        if isinstance(row, bytes):
            if not row:
                continue
            row_str = row.decode("utf-8", errors="strict")
        else:
            row_str = row
        key, sep, value = row_str.partition("=")
        if not sep or not key or key in result:
            raise SnapshotError("complete unique environment readback required")
        result[key] = value
    return result


def verify_raw_redundant_env(
    raw_pair: bytes,
    decoded_current: dict[str, str],
    *,
    block_size: int = ENV_COPY_BYTES,
) -> dict:
    """Validate BOTH raw redundant U-Boot env copies (CRC32, flags, active copy).

    Rejects two invalid raw CRCs even when decoded fields look plausible.
    Admits one CRC-valid active copy paired with a torn peer, or two CRC-valid
    copies where U-Boot's redundant flag selects the copy matching decoded_current.
    """
    if len(raw_pair) != 2 * block_size:
        raise SnapshotError(f"expected {2 * block_size}-byte raw redundant env pair, got {len(raw_pair)}")

    copies = []
    for idx in (0, 1):
        block = raw_pair[idx * block_size:(idx + 1) * block_size]
        stored_crc = int.from_bytes(block[:4], "little")
        computed_crc = zlib.crc32(block[5:]) & 0xFFFFFFFF
        flag = block[4]
        crc_valid = stored_crc == computed_crc
        parsed = None
        if crc_valid:
            body, sep, _ = block[5:].partition(b"\0\0")
            if not sep:
                raise SnapshotError(f"CRC-valid raw env copy {idx} lacks NUL-NUL terminator")
            parsed = _parse_env_lines(body, separator=b"\0")
        copies.append({
            "index": idx,
            "flag": flag,
            "crc_valid": crc_valid,
            "sha256": sha(block),
            "fields": parsed,
        })

    valid = [c for c in copies if c["crc_valid"]]
    if not valid:
        raise SnapshotError("both raw redundant U-Boot environment copies failed CRC")

    if len(valid) == 1:
        active = valid[0]
    else:
        f0, f1 = copies[0]["flag"], copies[1]["flag"]
        if f0 == 255 and f1 == 0:
            active = copies[1]
        elif f1 == 255 and f0 == 0:
            active = copies[0]
        elif f1 > f0:
            active = copies[1]
        else:
            active = copies[0]

    if active["fields"] != decoded_current:
        raise SnapshotError("active CRC-valid raw environment copy differs from decoded selection")

    return {
        "active_copy": active["index"],
        "valid_copies": len(valid),
        "copies": [
            {"index": c["index"], "flag": c["flag"], "crc_valid": c["crc_valid"], "sha256": c["sha256"]}
            for c in copies
        ],
    }


def trace_install(args):
    guard(args.token)
    transaction = args.root / "tmp/transaction"
    expected = args.control / "expected"
    expected.mkdir(mode=0o700)
    paths = {name: transaction / name for name in (
        "kernel", "rootfs", "dcentrald.toml", "am2-fabric.itb", "ssh-host-ed25519", "ssh-authorized_keys")}
    paths.update({"env.before": args.work / "env.before",
                  "pools.conf": args.root / "overlay/pools.conf"})
    manifest = {}
    for name, path in paths.items():
        raw = regular(path, 4*1024**2)
        (expected / name).write_bytes(raw)
        manifest[name] = {"size": len(raw), "sha256": sha(raw)}
    protected = {name: regular(args.work / (name + ".before"), 128).decode().split()[0]
                 for name in ("active", "factory", "fpga-active")}
    publish(args.control, "expected.json", {"files": manifest, "protected": protected})
    events = []
    def checkpoint(row):
        events.append(row)
        if len(events) > 512:
            raise SnapshotError("logical write census exceeds bound")
        if args.cut == len(events)-1:
            publish(args.control, "cut.json", {"binding": runtime_binding(args.token), "events": events})
            hold()
    checkpoint({"operation": "install:before-first-write", "writes": 0, "roles": []})
    trace([shutil.which("chroot"), str(args.root), "/bin/sh", "/tmp/transaction/stage1.sh",
           "install", "/tmp/transaction", args.request_sha], checkpoint)
    if args.cut >= 0:
        raise SnapshotError("requested cut was not reached by the real transaction")
    publish(args.control, "trace-complete.json", {"binding": runtime_binding(args.token), "events": events})


def run(*arguments, **kwargs):
    result = subprocess.run(arguments, capture_output=True, timeout=120, **kwargs)
    if result.returncode:
        raise SnapshotError("fresh guest readback command failed: " + result.stderr.decode(errors="replace")[-2048:])
    return result.stdout


def verify_transaction(args):
    """Check flash selection, raw redundant env CRCs, and payload readback after replay."""
    guard(args.token)
    expected = json.loads(regular(args.control / "expected.json", 16384))
    retained = {}
    for name, record in expected["files"].items():
        if name not in {"kernel", "rootfs", "dcentrald.toml", "am2-fabric.itb", "ssh-host-ed25519",
                        "ssh-authorized_keys", "env.before", "pools.conf"}:
            raise SnapshotError("unexpected retained transaction fixture")
        raw = regular(args.control / "expected" / name, 4*1024**2)
        if record != {"size": len(raw), "sha256": sha(raw)}:
            raise SnapshotError("retained transaction fixture differs")
        retained[name] = raw
    protected_digests = {}
    for name, index in (("active", 7), ("factory", 9), ("fpga-active", 2)):
        raw = run("nanddump", "-q", "--omitoob", "--bb=padbad", f"/dev/mtd{index}")
        digest = sha(raw)
        if digest != expected["protected"][name]:
            raise SnapshotError("power cut altered protected " + name)
        protected_digests[name] = digest

    env_config = Path("/tmp/dcent-replay-fw-env.config")
    env_config.write_text("/dev/mtd4 0x00000 0x20000 0x20000\n/dev/mtd4 0x20000 0x20000 0x20000\n")
    environment = run("fw_printenv", "-c", str(env_config))
    raw_env_pair = run("nanddump", "-q", "--omitoob", "--bb=padbad", "-s", "0", "-l", str(2 * ENV_COPY_BYTES), "/dev/mtd4")

    current = _parse_env_lines(environment)
    previous = _parse_env_lines(retained["env.before"])
    raw_env_report = verify_raw_redundant_env(raw_env_pair, current)

    if current == previous:
        return {
            "selection": "original-complete-environment",
            "protected_partitions": "unchanged",
            "protected_digests": protected_digests,
            "raw_environment": raw_env_report,
        }

    # A changed selector is acceptable only if the real environment is the
    # complete intended commit and the newly selected files all read back.
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from prepare_am2_fabric_boot import nand_boot_environment
    wanted = dict(previous)
    wanted.update(nand_boot_environment(2, previous["nandboot"]))
    wanted.update(firmware="2", upgrade_stage="0", first_boot="yes")
    if current != wanted:
        raise SnapshotError("torn, partial or foreign persistent boot environment")

    payload_digests = {}
    with Path("/dev/mtd3").open("rb", buffering=0) as stream:
        fpga_raw = stream.read(len(retained["am2-fabric.itb"]))
        if fpga_raw != retained["am2-fabric.itb"]:
            raise SnapshotError("new selector precedes complete FPGA readback")
        payload_digests["am2-fabric.itb"] = sha(fpga_raw)

    run("ubiattach", "-m", "8", "-d", "1", "-O", "2048", "--max-beb-per1024=20")
    for name, index in (("kernel", 0), ("rootfs", 1)):
        with Path(f"/dev/ubi1_{index}").open("rb", buffering=0) as stream:
            vol_raw = stream.read(len(retained[name]))
            if vol_raw != retained[name]:
                raise SnapshotError("new selector precedes complete " + name)
            payload_digests[name] = sha(vol_raw)
        if Path(f"/sys/class/ubi/ubi1_{index}/corrupted").read_text().strip() != "0":
            raise SnapshotError("selected UBI update is incomplete")

    destination = Path("/tmp/dcent-replay-verify")
    destination.mkdir(mode=0o700, exist_ok=True)
    run("mount", "-t", "ubifs", "-o", "ro", "ubi1:rootfs_data", str(destination))
    for name, relative in (("dcentrald.toml", "dcentrald.toml"), ("env.before", "vendor-first-install/env.before"),
                           ("ssh-host-ed25519", "keys/dropbear/dropbear_ed25519_host_key"),
                           ("ssh-authorized_keys", "dcent/authorized_keys")):
        data = regular(destination / relative, 4*1024**2)
        if data != retained[name]:
            raise SnapshotError("new selector precedes complete protected data: " + name)
        payload_digests[name] = sha(data)
    if not (destination / "dcent/.ssh-enabled").is_file():
        raise SnapshotError("new selector precedes SSH enablement state")
    if run("tar", "-xOf", str(destination / "vendor-first-install/overlay.tar"), "./pools.conf") != retained["pools.conf"]:
        raise SnapshotError("new selector lost original vendor configuration")
    return {
        "selection": "new-complete-environment-and-payload",
        "protected_partitions": "unchanged",
        "protected_digests": protected_digests,
        "raw_environment": raw_env_report,
        "payload_digests": payload_digests,
    }


def replay_guest(args):
    report = replay(args.snapshot, args.token)
    publish(args.control, "replayed.json", {"binding": runtime_binding(args.token), "report": report})
    # Host independently compares the new simulator's allocation map and BBT
    # before allowing a UBI attachment to touch the restored flash.
    deadline = time.monotonic() + 600
    while not (args.control / "verify-request.json").exists():
        if time.monotonic() >= deadline:
            raise SnapshotError("host did not authenticate the fresh raw memory replay")
        time.sleep(.05)
    request = json.loads(regular(args.control / "verify-request.json", 256))
    if request != {"token": args.token, "action": "verify-transaction"}:
        raise SnapshotError("foreign fresh-guest verification request")
    report.update(verify_transaction(args))
    publish(args.control, "verified.json", report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("trace", "replay"))
    parser.add_argument("--control", type=Path, required=True)
    parser.add_argument("--token", required=True)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--root", type=Path)
    parser.add_argument("--request-sha")
    parser.add_argument("--cut", type=int, default=-1)
    parser.add_argument("--snapshot", type=Path)
    args = parser.parse_args()
    try:
        (trace_install if args.mode == "trace" else replay_guest)(args)
    except (SnapshotError, OSError, ValueError) as error:
        publish(args.control, "failed.json", {"error": str(error)})
        raise


if __name__ == "__main__":
    main()
