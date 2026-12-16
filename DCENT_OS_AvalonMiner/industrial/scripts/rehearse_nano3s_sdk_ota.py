#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Rehearse Nano 3S SDK upgrades against ordinary files and simulated resets."""

from __future__ import annotations

import argparse
import ctypes
import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from build_nano3s_sdk import (
    AUP_MAX_BYTES,
    FLASH_FILENAME,
    KDIMG_MAX_BYTES,
    NAND_SLOTS,
    SDK_LAB_PUBLIC,
    SDK_REVISION,
    parse_k230_aup,
    parse_kdimg,
    verify_bundle,
    verify_sdk_signature,
)
from dcent_toolbox.core.k230_secure_image import K230_DATA_OFFSET, K230_ENC_HASH, parse_k230_secure_image

COMPONENTS = ("uboot", "linux", "rootfs", "app")
ERASED_BLOCK = b"\xff" * (1024 * 1024)


@dataclass(frozen=True)
class TrialSelection:
    """State recorded by the proposed one-attempt boot policy."""

    committed: str
    pending: str | None = None
    attempted: bool = False

    def __post_init__(self) -> None:
        if self.committed not in ("A", "B") or self.pending not in (None, "A", "B"):
            raise ValueError("trial requires canonical A/B slot selectors")
        if self.committed == self.pending or (self.attempted and self.pending is None):
            raise ValueError("trial requires an alternate pending slot before it can be attempted")

    def start_boot(self) -> tuple[str, TrialSelection]:
        if self.pending is None:
            return self.committed, self
        if self.attempted:
            return self.committed, TrialSelection(self.committed)
        return self.pending, TrialSelection(self.committed, self.pending, attempted=True)

    def accept(self, running_slot: str) -> TrialSelection:
        if not self.attempted or self.pending != running_slot:
            raise ValueError("boot health can confirm only the attempted pending slot")
        return TrialSelection(running_slot)


def read_bundle(bundle: Path, trusted_public: Path, profile: str = "lab") -> tuple[dict[str, str], str, bytes, dict[str, bytes]]:
    """Use the full verifier, then bind the AUP bytes consumed by the rehearsal."""
    receipt_path = bundle / "build.json"
    receipt_bytes = receipt_path.read_bytes()
    verify_bundle(bundle, trusted_public, profile)
    if receipt_bytes != receipt_path.read_bytes():
        raise ValueError("bundle receipt changed during verification")
    artifacts = json.loads(receipt_bytes)["artifacts"]
    flash_name = next(name for name in artifacts if FLASH_FILENAME.fullmatch(name))
    ota_name = flash_name.removesuffix(".kdimg.gz") + ".aup"
    with (bundle / ota_name).open("rb") as handle:
        ota = handle.read(AUP_MAX_BYTES + 1)
    digest = hashlib.sha256(ota).hexdigest()
    if len(ota) > AUP_MAX_BYTES or digest != artifacts[ota_name]:
        raise ValueError("bundle AUP changed after validation")
    verify_sdk_signature(ota, trusted_public)
    package = parse_k230_aup(ota)
    return artifacts, digest, ota, {item.name: item.payload(ota) for item in package.items}


def read_factory_payloads(bundle: Path, artifacts: dict[str, str]) -> dict[str, bytes]:
    flash_name = next(name for name in artifacts if FLASH_FILENAME.fullmatch(name))
    with (bundle / flash_name).open("rb") as handle:
        packed = handle.read(KDIMG_MAX_BYTES + 1)
    if len(packed) > KDIMG_MAX_BYTES or hashlib.sha256(packed).hexdigest() != artifacts[flash_name]:
        raise ValueError("bundle KDIMG changed after validation or exceeds the image limit")
    with gzip.GzipFile(fileobj=io.BytesIO(packed)) as archive:
        raw = archive.read(KDIMG_MAX_BYTES + 1)
    if len(raw) > KDIMG_MAX_BYTES:
        raise ValueError("decompressed KDIMG exceeds the image limit")
    image = parse_kdimg(raw)
    return {
        part.name: raw[part.content_offset:part.content_offset + part.content_size]
        for part in image.partitions
    }


def compile_pinned_parser(sdk: Path, work: Path, public_header: Path | None = None) -> Path:
    miner = work / "miner"
    ota, sha, osif = miner / "miner_mgmt/ota", miner / "common/sha", miner / "osif"
    # Materialize only the parser, its dependencies and their headers from
    # the pinned object. Verification does not depend on SDK checkout state.
    for relative in (
        "miner_mgmt/ota/ota_state.c", "miner_mgmt/ota/ota_state.h",
        "miner_mgmt/ota/aup.c", "miner_mgmt/ota/aup.h", "miner_mgmt/ota/aup_verify.c",
        "common/sha/sha256.c", "common/sha/sha256.h", "osif/osif.h",
        "osif/osif_logpath.h", "osif/linux/osif_log_linux.c",
    ):
        target = miner / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(subprocess.check_output(
            ["git", "-C", sdk, "show", f"{SDK_REVISION}:apps/miner/{relative}"]
        ))
    verifier = work / "libcanaan-ota-rehearsal.so"
    flags = [f'-DAUP_PUBKEY_HEADER="{public_header}"'] if public_header else []
    subprocess.run([
        "cc", "-O2", "-fPIC", "-shared", "-Wl,--no-undefined", *flags,
        "-I", ota, "-I", sha, "-I", osif, "-o", verifier,
        ota / "ota_state.c", ota / "aup.c", ota / "aup_verify.c",
        sha / "sha256.c", osif / "linux/osif_log_linux.c", "-lcrypto",
    ], check=True, timeout=60)
    return verifier


def rehearse_sdk_stream(sdk: Path, baseline: bytes, candidate: bytes) -> dict:
    """Use the pinned SDK's C stream parser and RSA/SHA checks without an MTD sink."""
    with tempfile.TemporaryDirectory() as directory:
        verifier = compile_pinned_parser(sdk, Path(directory))
        lib = ctypes.CDLL(str(verifier))
        lib.ota_state_size.argtypes = []
        lib.ota_state_size.restype = ctypes.c_size_t
        lib.ota_reset.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.ota_reset.restype = None
        lib.ota_feed.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int8),
        ]
        lib.ota_feed.restype = ctypes.c_int

        def feed(chunks: list[bytes], chunk_size: int) -> dict[str, int]:
            state = ctypes.create_string_buffer(lib.ota_state_size())
            lib.ota_reset(state, None)
            progress = ctypes.c_int8()
            result = 0
            for data in chunks:
                for start in range(0, len(data), chunk_size):
                    chunk = data[start:start + chunk_size]
                    result = lib.ota_feed(state, chunk, len(chunk), ctypes.byref(progress))
                    if result < 0:
                        return {"result": result, "percent": progress.value}
            return {"result": result, "percent": progress.value}

        # The signature starts after the pinned SDK's signed fixed header prefix.
        signature = 1192
        split_size = 4093
        cases = (
            ("baseline", [baseline], 257, 1),
            ("candidate", [candidate], split_size, 1),
            ("bad_signature", [candidate[:signature], bytes([candidate[signature] ^ 1]),
                               candidate[signature + 1:]], split_size, -4),
            ("bad_app_payload", [candidate[:-1], bytes([candidate[-1] ^ 1])], split_size, -6),
            ("truncated_app_payload", [candidate[:-1]], split_size, 0),
        )
        results = {}
        for name, chunks, chunk_size, expected in cases:
            result = feed(chunks, chunk_size)
            if result["result"] != expected or (result["percent"] == 100) != (expected == 1):
                raise ValueError(f"SDK stream rehearsal {name} returned {result}")
            results[name] = result
        return results


def program(file: BinaryIO, offset: int, data: bytes) -> None:
    file.seek(offset)
    if file.write(data) != len(data):
        raise OSError("short virtual NAND write")


def read_digest(file: BinaryIO, offset: int, size: int) -> bytes:
    digest = hashlib.sha256()
    file.seek(offset)
    while size:
        block = file.read(min(size, len(ERASED_BLOCK)))
        if not block:
            raise OSError("short virtual NAND read")
        digest.update(block)
        size -= len(block)
    return digest.digest()


def erase(file: BinaryIO, offset: int, size: int) -> None:
    for start in range(0, size, len(ERASED_BLOCK)):
        program(file, offset + start, ERASED_BLOCK[:min(size - start, len(ERASED_BLOCK))])


def programmed_digest(payload: bytes, partition_size: int) -> bytes:
    digest = hashlib.sha256(payload)
    remaining = partition_size - len(payload)
    while remaining:
        block = ERASED_BLOCK[:min(remaining, len(ERASED_BLOCK))]
        digest.update(block)
        remaining -= len(block)
    return digest.digest()


def same_uboot_image(running: bytes, candidate: bytes) -> bool:
    if running == candidate:
        return True

    def without_kdimg_padding(data: bytes) -> bytes:
        if len(data) < K230_DATA_OFFSET:
            raise ValueError("incomplete K230 U-Boot envelope")
        image = parse_k230_secure_image(data)
        image.verify()
        end = K230_DATA_OFFSET + image.data_len
        if image.enc_type != K230_ENC_HASH or not image.data_len or data[end:].strip(b"\0"):
            raise ValueError("unexpected bytes outside the K230 U-Boot envelope")
        return data[:end]

    try:
        return without_kdimg_padding(running) == without_kdimg_padding(candidate)
    except ValueError:
        return False


def seed_nand(file: BinaryIO, factory: dict[str, bytes], partitions: dict[str, tuple[int, int]]) -> None:
    if factory.keys() != partitions.keys():
        raise ValueError("full SDK image does not supply every virtual partition")
    file.truncate(max(offset + size for offset, size in partitions.values()))
    for name, (offset, size) in partitions.items():
        payload = factory[name]
        if not 0 < len(payload) <= size:
            raise ValueError(f"{name} does not fit its virtual partition")
        erase(file, offset, size)
        program(file, offset, payload)
        if read_digest(file, offset, size) != programmed_digest(payload, size):
            raise ValueError(f"initial SDK installation readback differs for {name}")


CUTS = ("erased", "program-interrupted", "programmed", "readback-mismatch", "readback-verified")


def apply_cut(file: BinaryIO, region: tuple[int, int], payload: bytes, cut: str) -> bytes:
    offset, size = region
    if not 0 < len(payload) <= size:
        raise ValueError("payload does not fit its virtual partition")
    erase(file, offset, size)
    if cut == "erased":
        written = b""
    elif cut == "program-interrupted":
        written = payload[:len(payload) // 2]
    else:
        written = payload
    program(file, offset, written)
    if cut == "readback-mismatch":
        written = bytes([payload[0] ^ 1]) + payload[1:]
        program(file, offset, written[:1])
        if read_digest(file, offset, size) == programmed_digest(payload, size):
            raise ValueError("corrupt inactive component passed writer readback")
    if cut == "readback-verified" and read_digest(file, offset, size) != programmed_digest(payload, size):
        raise ValueError("completed inactive component failed writer readback")
    return programmed_digest(written, size)


def validate_reopened_media(
    nand: Path, selector: Path, active: str, expected: dict[str, bytes],
    partitions: dict[str, tuple[int, int]],
) -> dict:
    selected = json.loads(selector.read_text())
    if selected != dict.fromkeys(COMPONENTS, active):
        raise ValueError("selection changed before final verification")
    with nand.open("rb") as file:
        for region, digest in expected.items():
            if read_digest(file, *partitions[region]) != digest:
                raise ValueError(f"reopened bytes differ in {region}")
    return {"selected": active, "verified_regions": len(expected)}


def selector_config(work: Path, nand: Path) -> Path:
    # Only a regular-file NAND created for this rehearsal may reach these tools.
    if nand.is_symlink() or not nand.is_file() or nand.parent != work:
        raise ValueError("selector model requires its own regular-file NAND")
    config = work / "selector.config"
    config.write_text("".join(
        f"{nand} {NAND_SLOTS['uboot_env_' + slot][0]:#x} 0x10000 0x10000\n"
        for slot in ("a", "b")
    ))
    return config


def require_media_selection(config: Path, running: str) -> None:
    keys = [name + "_partition" for name in COMPONENTS]
    result = subprocess.run(["fw_printenv", "-c", config, *keys], text=True, capture_output=True)
    # The normal fallback on an unreadable copy must never establish a running
    # selection. Only named selectors are requested and their raw output stays local.
    if result.returncode or result.stderr or dict(line.split("=", 1) for line in
            result.stdout.splitlines()) != dict.fromkeys(keys, running):
        raise ValueError("stored NAND selection differs from the independent running slot")


def independent_cuts(
    work: Path, factory: dict[str, bytes], candidate: dict[str, bytes],
) -> list[dict]:
    """Start each cut from a fresh copy, stop the writer, reopen and verify every region."""
    partitions = NAND_SLOTS
    seed = work / "seed.nand"
    with seed.open("x+b") as file:
        seed_nand(file, factory, partitions)
    original = {name: programmed_digest(data, partitions[name][1]) for name, data in factory.items()}
    seed_config = selector_config(work, seed)
    require_media_selection(seed_config, "A")
    results = []
    for active, inactive in (("A", "b"), ("B", "a")):
        if active == "B":
            # Model a prior successful switch on the seeded A/B SDK installation.
            edits = work / "next-slot"
            edits.write_text("".join(f"{name}_partition=B\n" for name in COMPONENTS))
            subprocess.run(["fw_setenv", "-c", seed_config, "-s", edits], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        require_media_selection(seed_config, active)
        with seed.open("rb") as source:
            for name, region in partitions.items():
                observed = read_digest(source, *region)
                if active == "B" and name in ("uboot_env_a", "uboot_env_b"):
                    original[name] = observed
                elif observed != original[name]:
                    raise ValueError(f"preparing the requested running slot changed {name}")
        for index, name in enumerate(COMPONENTS):
            for cut in CUTS:
                with tempfile.TemporaryDirectory(dir=work) as folder:
                    nand, selector = Path(folder) / "flash", Path(folder) / "selector.json"
                    shutil.copyfile(seed, nand)
                    selector.write_text(json.dumps(dict.fromkeys(COMPONENTS, active)))
                    expected = original.copy()
                    with nand.open("r+b") as writer:
                        for previous in COMPONENTS[:index]:
                            region = f"{previous}_{inactive}"
                            expected[region] = apply_cut(
                                writer, partitions[region], candidate[previous], "readback-verified"
                            )
                        region = f"{name}_{inactive}"
                        expected[region] = apply_cut(writer, partitions[region], candidate[name], cut)
                        writer.flush()
                        os.fsync(writer.fileno())
                    require_media_selection(selector_config(Path(folder), nand), active)
                    observed = validate_reopened_media(nand, selector, active, expected, partitions)
                    observed["persisted_selector"] = "fw_printenv, both in-NAND redundant copies"
                    results.append({"component": name, "cut": cut, "inactive_region": region,
                                    "inactive_region_sha256": expected[region].hex(), **observed})
    return results


def rehearse(
    file: BinaryIO, factory: dict[str, bytes], candidate: dict[str, bytes], active: str,
    *, partitions: dict[str, tuple[int, int]] = NAND_SLOTS,
) -> dict:
    """Install a complete SDK image and stage an upgrade, checking each virtual write."""
    inactive = {"A": "B", "B": "A"}[active]
    seed_nand(file, factory, partitions)
    for name in COMPONENTS:
        _, size = partitions[f"{name}_{inactive.lower()}"]
        if not 0 < len(candidate[name]) <= size:
            raise ValueError(f"{name} does not fit its virtual partition")
    inactive_regions = {f"{name}_{inactive.lower()}" for name in COMPONENTS}
    untouched = {name: region for name, region in partitions.items() if name not in inactive_regions}
    untouched_before = {name: read_digest(file, *region) for name, region in untouched.items()}

    checkpoints = []
    committed = TrialSelection(active)
    for name in COMPONENTS:
        offset, size = partitions[f"{name}_{inactive.lower()}"]
        payload = candidate[name]
        expected = programmed_digest(payload, size)
        erase(file, offset, size)
        checkpoints.append({"cut": f"{name}:erased", "boot_slot": committed.start_boot()[0]})
        halfway = len(payload) // 2
        program(file, offset, payload[:halfway])
        checkpoints.append({"cut": f"{name}:program-interrupted", "boot_slot": committed.start_boot()[0]})
        program(file, offset + halfway, payload[halfway:])
        checkpoints.append({"cut": f"{name}:programmed", "boot_slot": committed.start_boot()[0]})

        # Inject a successful-looking write with a wrong byte before selector publication.
        program(file, offset, bytes([payload[0] ^ 1]))
        if read_digest(file, offset, size) == expected:
            raise ValueError(f"virtual NAND verification accepted corrupt {name}")
        checkpoints.append({"cut": f"{name}:readback-mismatch", "boot_slot": committed.start_boot()[0]})
        erase(file, offset, size)
        program(file, offset, payload)
        if read_digest(file, offset, size) != expected:
            raise ValueError(f"virtual NAND readback differs for {name}")
        checkpoints.append({"cut": f"{name}:readback-verified", "boot_slot": committed.start_boot()[0]})

    if untouched_before != {name: read_digest(file, *region) for name, region in untouched.items()}:
        raise ValueError("OTA rehearsal changed a region outside the inactive payloads")
    if any(point["boot_slot"] != active for point in checkpoints):
        raise ValueError("OTA rehearsal selected the candidate before the last verified readback")

    if same_uboot_image(factory[f"uboot_{active.lower()}"], candidate["uboot"]):
        trial = TrialSelection(active, inactive)
        booting, attempted = trial.start_boot()
        retry, reverted = attempted.start_boot()
        confirmed = attempted.accept(booting)
        trial_report = {
            "first_boot": booting,
            "after_reset_without_health_confirmation": retry,
            "subsequent_boot_after_revert": reverted.start_boot()[0],
            "subsequent_boot_after_health_confirmation": confirmed.start_boot()[0],
        }
    else:
        # SPL selects U-Boot before a trial-aware U-Boot can act. The model
        # cannot offer the Linux-only rollback guarantee for this transition.
        trial_report = {"state": "refused_changed_uboot", "committed_slot": active}
    return {
        "initial_slot": active,
        "update_slot": inactive,
        "initial_image_readback_regions": sorted(factory),
        "cut_points": checkpoints,
        "unchanged_regions": sorted(untouched),
        "pinned_sdk_after_candidate_boot_failure": inactive,
        "proposed_trial_policy": trial_report,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, help="pinned Canaan SDK checkout for --sdk-stream-check")
    parser.add_argument("--baseline", type=Path, required=True, help="verified local baseline SDK bundle")
    parser.add_argument("--candidate", type=Path, required=True, help="verified local candidate SDK bundle")
    parser.add_argument("--sdk-stream-check", action="store_true",
                        help="compile the pinned C verifier and check both AUP streams and corrupt variants")
    parser.add_argument("--trusted-public", type=Path, default=SDK_LAB_PUBLIC,
                        help="independently trusted AUP public verifier")
    parser.add_argument("--independent-cuts", action="store_true",
                        help="reopen and check fresh regular-file media at all 40 precommit cuts")
    parser.add_argument("--profile", choices=["lab", "production"], default="lab")
    args = parser.parse_args()
    if args.profile == "production" and args.sdk_stream_check:
        parser.error("--sdk-stream-check runs the historical lab verifier only")
    if args.sdk_stream_check and not args.sdk:
        parser.error("--sdk-stream-check requires --sdk")
    try:
        artifacts, baseline_hash, baseline_aup, baseline = read_bundle(args.baseline, args.trusted_public, args.profile)
        _, candidate_hash, candidate_aup, candidate = read_bundle(args.candidate, args.trusted_public, args.profile)
        if baseline_hash == candidate_hash:
            raise ValueError("baseline and candidate AUP digests must differ")
        if all(baseline[name] == candidate[name] for name in COMPONENTS):
            raise ValueError("baseline and candidate must differ in at least one staged payload")
        factory = read_factory_payloads(args.baseline, artifacts)
        runs = []
        for slot in ("A", "B"):
            with tempfile.TemporaryFile() as file:
                runs.append(rehearse(file, factory, candidate, slot))
        report = {
            "schema": "dcent.nano3s.sdk-ota-rehearsal.v1",
            "baseline_aup_sha256": baseline_hash,
            "candidate_aup_sha256": candidate_hash,
            "bootloader_payload_changed": not same_uboot_image(baseline["uboot"], candidate["uboot"]),
            "scope": "file-backed payload and boot-selection model",
            "runs": runs,
        }
        if args.independent_cuts:
            with tempfile.TemporaryDirectory() as work:
                report["independent_cuts"] = independent_cuts(Path(work), factory, candidate)
        if args.sdk_stream_check:
            report["sdk_c_stream_verification"] = rehearse_sdk_stream(args.sdk, baseline_aup, candidate_aup)
        print(json.dumps(report, indent=2))
    except (OSError, ValueError, EOFError, subprocess.CalledProcessError) as exc:
        print(f"Nano 3S SDK OTA rehearsal: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
