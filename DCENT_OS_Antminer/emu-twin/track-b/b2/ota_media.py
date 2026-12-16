"""Compare exported AM2 nandsim media at an OTA cut and an observed cold reopen."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts/virtme/am2-ubi"))
from nandsim_snapshot import SnapshotError, allocated_pages, load_snapshot, regular


def compare_cut(before, interrupted, reopened, *, kernel_sha256, module_sha256,
                boundary, writable_pages):
    """writable_pages is a half-open extent derived by the caller from authenticated geometry.

    A match proves exported bytes and allocation. The external observer separately
    supplies guest identity, writer execution, cold-boot and package provenance.
    """
    dirs = [Path(x) for x in (before, interrupted, reopened)]
    if len({path.resolve() for path in dirs}) != 3:
        raise SnapshotError("three distinct observation directories required")
    first, stop, cold = [load_snapshot(path, kernel_sha256=kernel_sha256,
                                       module_sha256=module_sha256) for path in dirs]
    start, end = writable_pages
    if not (type(start) is int and type(end) is int and 0 <= start < end <= first[0]["geometry"]["page_count"]):
        raise SnapshotError("invalid update extent")
    if [row[0]["boundary"] for row in (first, stop, cold)] != ["before", boundary, "cold-reopen"]:
        raise SnapshotError("observed boundary does not match requested cut")
    if boundary in ("before", "cold-reopen"):
        raise SnapshotError("ambiguous cut boundary")
    for field in ("base_btf_sha256", "module_btf_sha256", "bad_blocks", "bbt_sha256"):
        if first[0][field] != stop[0][field] or stop[0][field] != cold[0][field]:
            raise SnapshotError("snapshot provenance or bad-block state differs")
    if stop[1:] != cold[1:]:
        raise SnapshotError("cold reopen differs from interrupted NAND")
    # Keep allocation, data and OOB in the comparison, including allocated
    # pages whose contents happen to equal the erased value.
    del cold
    left = dict(allocated_pages(first[1], memoryview(first[2])))
    right = dict(allocated_pages(stop[1], memoryview(stop[2])))
    changed = sorted(n for n in left.keys() | right.keys() if left.get(n) != right.get(n))
    if not changed:
        raise SnapshotError("interrupted medium is indistinguishable from initial media")
    if any(not start <= page < end for page in changed):
        raise SnapshotError("write outside authenticated extent")
    return {"evidence_class": "S", "boundary": boundary, "changed_pages": changed,
            "original": {key: first[0][key] for key in (
                "allocation_sha256", "pages_sha256", "bbt_sha256", "base_btf_sha256", "module_btf_sha256")},
            "allocation_sha256": stop[0]["allocation_sha256"], "pages_sha256": stop[0]["pages_sha256"],
            "bbt_sha256": stop[0]["bbt_sha256"]}


def _env_banks(snapshot, first_page):
    """Read only the two configured 128 KiB records from the simulator export."""
    import hashlib
    import zlib

    meta, allocation, raw, _ = snapshot
    page_size, pages_per_bank = 2048, 64
    if any(block in meta["bad_blocks"] for block in (first_page // 64, first_page // 64 + 1)):
        raise SnapshotError("environment eraseblock is marked bad")
    data = bytearray(b"\xff" * (page_size * pages_per_bank * 2))
    for page, body in allocated_pages(allocation, memoryview(raw)):
        relative = page - first_page
        if 0 <= relative < 2 * pages_per_bank:
            start = relative * page_size
            data[start:start + page_size] = body[:page_size]

    banks = []
    record_size = page_size * pages_per_bank
    for offset in (0, record_size):
        record = bytes(data[offset:offset + record_size])
        valid = int.from_bytes(record[:4], "little") == zlib.crc32(record[5:])
        bank = {"crc_valid": valid, "record_sha256": hashlib.sha256(record).hexdigest()}
        if valid:
            content, terminator, _ = record[5:].partition(b"\0\0")
            fields = content.split(b"\0")
            pairs = [entry.partition(b"=") for entry in fields]
            if (not terminator or any(not key or not separator for key, separator, _ in pairs)
                    or len({key for key, _, _ in pairs}) != len(pairs)):
                raise SnapshotError("invalid fields in a CRC-valid environment record")
            values = {key: value for key, _, value in pairs}
            if values.get(b"firmware") not in (b"1", b"2"):
                raise SnapshotError("missing firmware slot in a CRC-valid environment record")
            bank.update(generation=record[4], slot=int(values[b"firmware"]),
                        logical_sha256=hashlib.sha256(b"\0".join(sorted(fields)) + b"\0\0").hexdigest())
        banks.append(bank)
    return banks


def compare_redundant_env_cut(before, interrupted, reopened, *, board, partition_map,
                              fw_env_config, baseline_events, observed_prefix, active_slot,
                              previous_sha256, next_sha256, cold_logical_sha256,
                              kernel_sha256, module_sha256):
    """Verify an exported XIL fw_setenv boundary against the cold reader's full logical digest.

    The caller supplies independently authenticated geometry, expected states and
    observations. Logical digests cover sorted complete KEY=VALUE entries joined
    by NUL with a final double NUL. Results expose only slot, generation and digests.
    """
    import re
    from dcent_toolbox.core.am2_first_install_executor import (
        EXPECTED_PARTITIONS, validate_fw_env_config, validate_partition_map,
    )

    if board != "am2-s19j" or type(active_slot) is not int or active_slot not in (1, 2):
        raise SnapshotError("unqualified selector or slot")
    validate_partition_map(partition_map.decode("ascii"))
    validate_fw_env_config(fw_env_config)
    if (any(not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v)
            for v in (previous_sha256, next_sha256, cold_logical_sha256))
            or previous_sha256 == next_sha256):
        raise SnapshotError("expected distinct complete old and new logical states")
    if (not isinstance(baseline_events, list) or not isinstance(observed_prefix, list)
            or not 1 <= len(observed_prefix) <= len(baseline_events) <= 512
            or baseline_events[:len(observed_prefix)] != observed_prefix):
        raise SnapshotError("cut differs from the observed baseline event prefix")
    from powercut_runner import check_events
    check_events(baseline_events)
    check_events(observed_prefix)
    event = observed_prefix[-1]
    if (not isinstance(event, dict) or event.get("operation") not in
            ("fw_setenv:syscall-1", "fw_setenv:syscall-16", "fw_setenv:syscall-18")
            or type(event.get("writes")) is not int or event["writes"] != 1
            or event.get("roles") != ["device:mtd4"]):
        raise SnapshotError("cut was not inside a recorded fw_setenv MTD4 write")
    boundary = f"canonical:{len(observed_prefix)-1}:{event['operation']}"
    # The validated XIL dual10 map puts both environment copies in MTD4.
    assert EXPECTED_PARTITIONS[4][0] == "uboot_env"
    first_page = sum(size for _, size in EXPECTED_PARTITIONS[:4]) // 2048
    pins = dict(kernel_sha256=kernel_sha256, module_sha256=module_sha256)
    original = load_snapshot(Path(before), **pins)
    original_pins = {key: original[0][key] for key in (
        "allocation_sha256", "pages_sha256", "bbt_sha256", "base_btf_sha256", "module_btf_sha256")}
    banks = _env_banks(original, first_page)
    del original
    valid = [i for i, bank in enumerate(banks) if bank["crc_valid"]]
    if len(valid) == 2:
        # A single standard NAND commit increments the other copy modulo 256.
        valid = [i for i in valid if (banks[i]["generation"] - banks[1-i]["generation"]) % 256 == 1]
    if len(valid) != 1:
        raise SnapshotError("no unambiguous current CRC-valid environment copy")
    current = valid[0]
    old = banks[current]
    if (old["slot"], old["logical_sha256"]) != (active_slot, previous_sha256):
        raise SnapshotError("original environment differs from the authenticated source")
    inactive = 1 - current
    start = first_page + inactive * 64
    cut = compare_cut(before, interrupted, reopened, boundary=boundary,
                      writable_pages=(start, start + 64), **pins)
    cold = load_snapshot(Path(reopened), **pins)
    if (original_pins != cut["original"] or cold[0]["boundary"] != "cold-reopen"
            or any(cold[0][key] != cut[key] for key in ("allocation_sha256", "pages_sha256", "bbt_sha256"))
            or any(cold[0][key] != original_pins[key] for key in ("base_btf_sha256", "module_btf_sha256"))):
        raise SnapshotError("raw snapshots changed between comparison and decoding")
    after = _env_banks(cold, first_page)
    if after[current] != old:
        raise SnapshotError("surviving old environment changed")
    updated = after[inactive]
    selected = current
    if updated["crc_valid"] and updated != banks[inactive]:
        if (updated["generation"], updated["slot"], updated["logical_sha256"]) != (
                (old["generation"] + 1) % 256, 3 - active_slot, next_sha256):
            raise SnapshotError("new CRC-valid copy differs from the expected commit")
        selected = inactive
    if after[selected]["logical_sha256"] != cold_logical_sha256:
        raise SnapshotError("cold logical reader disagrees with the surviving record")
    return {"evidence_class": "S", "board": board, "cold_selected_copy": selected,
            "cold_slot": after[selected]["slot"], "before_copies": banks, "cold_copies": after, "cut": cut}


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Verify an exported XIL dual10 fw_setenv cut.")
    for argument in ("before", "interrupted", "reopened", "partition_map", "fw_env_config", "observations"):
        parser.add_argument(argument, type=Path)
    args = parser.parse_args()
    # The offline verifier runs directly from the combined worktree under -I.
    sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "dcent-toolbox/src"))
    facts = json.loads(regular(args.observations, 1024 * 1024))
    expected = {"board", "baseline_events", "observed_prefix", "active_slot", "previous_sha256",
                "next_sha256", "cold_logical_sha256", "kernel_sha256", "module_sha256"}
    if not isinstance(facts, dict) or set(facts) != expected:
        raise SnapshotError("incomplete or unknown redundant-store observation fields")
    result = compare_redundant_env_cut(
        args.before, args.interrupted, args.reopened, partition_map=regular(args.partition_map, 16384),
        fw_env_config=regular(args.fw_env_config, 4096), **facts,
    )
    print(json.dumps(result, sort_keys=True))
