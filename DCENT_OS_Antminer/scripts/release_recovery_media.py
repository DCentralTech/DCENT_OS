#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Emit and verify the signed per-rail recovery-media index (E4 parity).

ePIC's September 2026 download page publishes a per-rail ``sdrecovery``
artifact next to every update zip (EPIC-SEPT2026-ACQUISITION.md §6 E4).
The DCENT answer is this signed index: the canonical projection of the
toolbox recovery-media catalog (``dcent_toolbox.core.recovery_media_publication``)
over the canonical release-producer table, published as one verifiable
document an operator can consult per rail.

Laws
====
* The catalog roster lives in the toolbox and is the single source of
  truth; this script never invents a rail.
* Emission refuses on ANY staged/producer drift (the bidirectional
  cross-check runs before signing).
* The signature covers the exact canonical payload bytes; verification
  re-reads and re-checks everything offline.
* Output is exclusive-create (``xb``) + fsync: a published index name is
  immutable, exactly like the channel feed.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent
TOOLBOX = SCRIPT.parents[1] / "dcent-toolbox/src"
sys.path.insert(0, str(TOOLBOX))
sys.path.insert(0, str(SCRIPT))

from dcent_toolbox.core.recovery_media_publication import (  # noqa: E402
    INDEX_PROFILE,
    RecoveryMediaCatalogError,
    canonical_index_bytes,
    recovery_media_index,
    verify_recovery_media_index,
)
from dcent_toolbox.core import channel_feed as feed  # noqa: E402
from release_producer import list_producers  # noqa: E402
import sign_release_artifact  # noqa: E402

ENVELOPE_PROFILE = "dcentos.signed-recovery-media-index/v1"
INDEX_NAME = "recovery-index.json"
MAX_INDEX_BYTES = 512 * 1024


def producer_rows() -> list[dict]:
    return [
        {
            "board_target": p.board_target,
            "artifact_kind": p.artifact_kind,
            "artifact_filename": p.primary_artifact,
        }
        for p in list_producers()
    ]


def build_document(source_commit: str | None = None) -> dict:
    document = recovery_media_index()
    if source_commit:
        # Binds the signature to the code that produced the roster (ADV-S17
        # M1: without it an older roster replays as verifiable with no way
        # to tell which checkout emitted it).
        document["source_commit"] = source_commit
    # Raises on any staged/producer drift; the catalog is the only rail source.
    verify_recovery_media_index(document, producer_rows())
    return document


def _git_commit() -> str | None:
    import subprocess

    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True,
            check=True, cwd=SCRIPT.parents[1],
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def emit(output: Path, key: Path, pubkey: Path, expect_commit: str | None = None) -> dict:
    commit = _git_commit()
    if expect_commit is not None and commit != expect_commit:
        raise RecoveryMediaCatalogError(
            f"working tree commit {commit!r} != expected {expect_commit!r}"
        )
    document = build_document(commit)
    signed_bytes = canonical_index_bytes(document)
    with tempfile.TemporaryDirectory(prefix=".recovery-index-", dir=output.parent) as temporary:
        source = Path(temporary) / "index.json"
        signed = Path(temporary) / "index.sig"
        source.write_bytes(signed_bytes)
        sign_release_artifact.sign_artifact(argparse.Namespace(
            artifact=str(source), output_sig=str(signed),
            key=str(key), pubkey=str(pubkey),
        ))
        envelope = {
            "profile": ENVELOPE_PROFILE,
            "payload": signed_bytes.decode("utf-8"),
            "signature": signed.read_bytes().hex(),
        }
        encoded = (json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n").encode()
    target = output / INDEX_NAME
    if target.exists():
        raise RecoveryMediaCatalogError(
            f"{target} already exists: published index names are immutable"
        )
    with target.open("xb") as stream:
        stream.write(encoded)
        stream.flush()
        os.fsync(stream.fileno())
    # Self-verify the exact bytes now on disk before declaring success.
    verify(target, pubkey)
    return envelope


def verify(index: Path, pubkey: Path) -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    raw = index.read_bytes()
    if len(raw) > MAX_INDEX_BYTES:
        raise RecoveryMediaCatalogError("recovery index exceeds its bound")
    try:
        envelope = json.loads(raw)
    except ValueError as error:
        raise RecoveryMediaCatalogError("recovery index is not JSON") from error
    if (not isinstance(envelope, dict)
            or set(envelope) != {"profile", "payload", "signature"}
            or envelope["profile"] != ENVELOPE_PROFILE):
        raise RecoveryMediaCatalogError(
            f"envelope profile/keys must be exactly {ENVELOPE_PROFILE}"
        )
    payload = envelope["payload"].encode("utf-8")
    signature = bytes.fromhex(envelope["signature"])
    trusted = feed.public_key(pubkey)
    try:
        Ed25519PublicKey.from_public_bytes(trusted).verify(signature, payload)
    except Exception as error:  # noqa: BLE001 - any failure is a refusal
        raise RecoveryMediaCatalogError(
            "recovery index signature verification failed"
        ) from error
    document = json.loads(payload)
    summary = verify_recovery_media_index(document, producer_rows())
    if canonical_index_bytes(document) != payload:
        raise RecoveryMediaCatalogError(
            "payload is not canonical — a signature over re-serialized bytes "
            "is not a signature over this document"
        )
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="action", required=True)

    emit_p = sub.add_parser("emit", help="Build, sign and write the index (xb)")
    emit_p.add_argument("--output-dir", type=Path, required=True)
    emit_p.add_argument("--key", type=Path, required=True)
    emit_p.add_argument("--pubkey", type=Path, required=True)
    emit_p.add_argument(
        "--expect-commit", default=None,
        help="Refuse to emit unless HEAD is exactly this commit",
    )

    verify_p = sub.add_parser("verify", help="Verify a published index offline")
    verify_p.add_argument("--index", type=Path, required=True)
    verify_p.add_argument("--pubkey", type=Path, required=True)

    args = parser.parse_args(argv)
    try:
        if args.action == "emit":
            emit(args.output_dir, args.key, args.pubkey, args.expect_commit)
            print(json.dumps({"state": "emitted", "index": str(args.output_dir / INDEX_NAME)}))
        else:
            summary = verify(args.index, args.pubkey)
            print(json.dumps({"state": "verified", "summary": summary}))
    except (RecoveryMediaCatalogError, ValueError, OSError) as error:
        print(json.dumps({"state": "refused", "error": str(error)}))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
