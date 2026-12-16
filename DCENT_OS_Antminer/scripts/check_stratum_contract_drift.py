#!/usr/bin/env python3
"""Host-only guard for the current cross-family Stratum migration contract."""

from __future__ import annotations

import re
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[3]


def read(rel: str) -> str:
    path = REPO_ROOT / rel
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise SystemExit(f"missing required file: {rel}") from None


def item_body(source: str, keyword: str, name: str) -> str:
    marker = f"pub {keyword} {name}"
    match = re.search(rf"\bpub\s+{keyword}\s+{name}\s*{{", source)
    if match is None:
        raise SystemExit(f"missing item: {marker}")

    brace_start = match.end() - 1

    depth = 0
    for idx in range(brace_start, len(source)):
        char = source[idx]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[brace_start + 1 : idx]

    raise SystemExit(f"unterminated item: {marker}")


def enum_variants(source: str, name: str) -> list[str]:
    body = item_body(source, "enum", name)
    variants: list[str] = []
    depth = 0
    for raw_line in body.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if depth == 0:
            match = re.match(r"([A-Z][A-Za-z0-9_]*)\s*(?:[({,]|$)", line)
            if match:
                variants.append(match.group(1))
        depth += raw_line.count("{") - raw_line.count("}")
    return variants


def struct_fields(source: str, name: str) -> list[str]:
    body = item_body(source, "struct", name)
    fields: list[str] = []
    depth = 0
    for raw_line in body.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if depth == 0:
            match = re.match(r"pub\s+([a-z][A-Za-z0-9_]*)\s*:", line)
            if match:
                fields.append(match.group(1))
        depth += raw_line.count("{") - raw_line.count("}")
    return fields


def require_exact(label: str, actual: list[str], expected: list[str]) -> None:
    if actual != expected:
        raise SystemExit(
            f"{label} drifted:\n  actual={actual}\n  expected={expected}"
        )


def require_set(label: str, actual: list[str], expected: set[str]) -> None:
    actual_set = set(actual)
    if actual_set != expected:
        missing = sorted(expected - actual_set)
        extra = sorted(actual_set - expected)
        raise SystemExit(f"{label} drifted: missing={missing} extra={extra}")


def require_contains(label: str, haystack: str, needle: str) -> None:
    if needle not in haystack:
        raise SystemExit(f"{label} missing required text: {needle}")


def main() -> int:
    esp_types = read("DCENT_OS_ESP/dcentaxe-stratum/src/types.rs")
    esp_work = read("DCENT_OS_ESP/dcentaxe-stratum/src/work.rs")
    ant_types = read("DCENT_OS_Antminer/dcentrald/dcentrald-stratum/src/types.rs")
    ant_work = read("DCENT_OS_Antminer/dcentrald/dcentrald-stratum/src/work.rs")

    require_exact(
        "ESP/Avalon StratumEvent variants",
        enum_variants(esp_types, "StratumEvent"),
        [
            "NewJob",
            "DifficultyChanged",
            "VersionMaskChanged",
            "ExtranonceChanged",
            "PrebuiltWork",
            "Disconnected",
            "Reconnected",
        ],
    )
    require_exact(
        "ESP/Avalon MiningEvent variants",
        enum_variants(esp_types, "MiningEvent"),
        ["SubmitShare"],
    )

    require_set(
        "ESP/Avalon StratumJob fields",
        struct_fields(esp_types, "StratumJob"),
        {
            # WP-27: process-local V1 generation stamped by StratumClient after
            # authorization and advanced on clean jobs, reseed, or prev_hash
            # change so stale queued shares with reused job IDs are dropped.
            "v1_work_epoch",
            "job_id",
            "prev_hash",
            "coinbase1",
            "coinbase2",
            "merkle_branches",
            "version",
            "nbits",
            "block_height",
            "ntime",
            "clean_jobs",
        },
    )
    require_set(
        "Antminer JobTemplate fields",
        struct_fields(ant_types, "JobTemplate"),
        {
            "job_id",
            "prev_block_hash",
            "coinbase1",
            "coinbase2",
            "merkle_branches",
            "version",
            "nbits",
            "ntime",
            "clean_jobs",
            "share_target",
            "extranonce1",
            "extranonce2_size",
            "version_mask",
            "merkle_root",
            "pool_difficulty",
            # Work-domain allocation (acknowledged 2026-08-02). Both fields are
            # deliberate and doc-commented at their definitions in
            # dcentrald-stratum/src/types.rs: ``work_generation`` stamps the
            # generation a template belongs to, and ``v1_work_domain`` is the
            # single shared finite allocator for Stratum V1 jobs that every
            # clone and every parallel chain draws from. They are pinned here
            # so a LATER change to this shape still trips the gate.
            "work_generation",
            "v1_work_domain",
        },
    )
    require_set(
        "ESP/Avalon ShareSubmission fields",
        struct_fields(esp_types, "ShareSubmission"),
        {
            # WP-27: local V1 work generation carried from job -> work -> share
            # and verified at handle_mining_share before mining.submit (never on wire).
            "v1_work_epoch",
            "job_id",
            "extranonce2",
            "ntime",
            "nonce",
            "version",
            "version_bits",
            "difficulty",
        },
    )
    require_set(
        "Antminer ValidShare fields",
        struct_fields(ant_types, "ValidShare"),
        {
            "worker_name",
            "job_id",
            "extranonce2",
            "ntime",
            "nonce",
            "version_bits",
            "version",
            "achieved_difficulty",
            "pool_target_difficulty",
            # Work-domain allocation (acknowledged 2026-08-02): a share carries
            # the generation of the template it was mined against, so a stale
            # generation can be rejected instead of submitted. Same deliberate
            # change as JobTemplate.work_generation above.
            "work_generation",
        },
    )

    shared_work_fields = {
        "midstates",
        "merkle4",
        "ntime",
        "nbits",
        "job_id",
        "extranonce2",
        "version",
        "version_mask",
        "share_target",
        "merkle_root",
        "prev_block_hash",
    }
    # ESP-only extension, deliberately NOT shared with the Antminer daemon.
    #
    # `algorithm` (PowAlgorithm: Sha256d | Scrypt1024) exists because DCENT_OS-for-ESP
    # gained a second proof-of-work family for the Hammer DC0x boards, which are Scrypt
    # (Litecoin + Dogecoin merged) rather than SHA-256. The Antminer daemon has no Scrypt
    # path, so mirroring the field there would add a permanently-Sha256d dead field.
    #
    # This is an ENUMERATED allowance, not a relaxation: any field other than these still
    # fails the gate on either side, and the Antminer side stays exactly the shared set.
    #
    # 2026-08-29 additions (coinbase interface extension): `coinbase`,
    # `merkle_branches`, `nonce2_offset`, `nonce2_size` carry the serialized
    # coinbase and extranonce2 geometry next_work already computes, exposed
    # for chain-side splicing drivers — the Avalon mm_work SET_JOB path
    # (both Avalon lines consume dcentaxe-stratum, see the dependency pins
    # below). The Antminer daemon's BM-family drivers splice nothing
    # chain-side, so mirroring would add dead fields there; when an
    # Antminer path ever needs coinbase carriage, mirror the set properly
    # instead of extending this allowance.
    # WP-27 addition: `v1_work_epoch` carries the local ESP/Avalon V1 work
    # generation from StratumJob -> MiningWork -> ShareSubmission so queued
    # shares from superseded epochs are dropped before `mining.submit`.
    esp_only_work_fields = {
        "v1_work_epoch",
        "algorithm",
        "coinbase",
        "merkle_branches",
        "nonce2_offset",
        "nonce2_size",
    }
    # Antminer-only extension, deliberately NOT mirrored into the ESP crate
    # (acknowledged 2026-08-02).
    #
    # `work_generation` belongs to the Stratum V1 work-domain allocator: work
    # carries the generation of the template it derives from so a stale
    # generation can be refused rather than submitted. The ESP firmware has no
    # V1WorkDomain and no parallel-chain allocator to guard, so mirroring the
    # field there would add a permanently-zero dead field.
    #
    # Same discipline as `esp_only_work_fields`: an ENUMERATED allowance, not a
    # relaxation. Any field other than these still fails the gate on either
    # side, and each side stays exactly the shared set plus its own listed
    # extension.
    # `pool_target_difficulty` (doc-commented in dcentrald-stratum/src/work.rs)
    # carries the raw pool target for the exact Antminer job alongside
    # ValidShare.pool_target_difficulty, independent of hash-target clamping.
    antminer_only_work_fields = {"work_generation", "pool_target_difficulty"}
    require_set(
        "ESP/Avalon MiningWork fields",
        struct_fields(esp_work, "MiningWork"),
        shared_work_fields | esp_only_work_fields,
    )
    require_set(
        "Antminer MiningWork fields",
        struct_fields(ant_work, "MiningWork"),
        shared_work_fields | antminer_only_work_fields,
    )

    wm_cargo = read("DCENT_OS_WhatsMiner/dcentrald/dcentrald/Cargo.toml")
    if re.search(r"^\s*dcentaxe-stratum\s*=", wm_cargo, re.MULTILINE):
        raise SystemExit("Whatsminer must not depend on dcentaxe-stratum")
    if re.search(r"^\s*dcentrald-stratum\s*=", wm_cargo, re.MULTILINE):
        require_contains(
            "Whatsminer Stratum dependency",
            wm_cargo,
            'dcentrald-stratum = { path = "../../../dcentos/dcentrald/dcentrald-stratum"',
        )
        wm_stratum = "dcentrald-stratum"
    else:
        wm_stratum = "none"

    for label, rel in [
        (
            "industrial Avalon Stratum dependency",
            "DCENT_OS_AvalonMiner/dcentrald/dcentrald/Cargo.toml",
        ),
        ("home Avalon Stratum dependency", "projects/dcentaxe-avalon/dcentaxe-nano3s/Cargo.toml"),
    ]:
        cargo = read(rel)
        require_contains(label, cargo, "dcentaxe-stratum")
        require_contains(label, cargo, "dcentaxe-mining")
        if re.search(r"^\s*dcentrald-stratum\s*=", cargo, re.MULTILINE):
            raise SystemExit(f"{label} must not silently switch to dcentrald-stratum")

    print(
        "STRATUM_CONTRACT_DRIFT_OK "
        "esp_events=7 esp_mining_events=1 "
        f"shared_work_fields={len(shared_work_fields)} "
        f"esp_only_work_fields={len(esp_only_work_fields)} "
        f"whatsminer={wm_stratum} avalon=dcentaxe-stratum"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
