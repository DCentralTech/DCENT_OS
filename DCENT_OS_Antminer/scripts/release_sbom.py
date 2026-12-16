#!/usr/bin/env python3
"""Train-side SBOM lane: deterministic SBOM generation + signing inside the endgame.

Campaign:  wave6d
(trust release-integration), implementing E5's design §1.

Doctrine (E5 challenge 1): SBOMs are DERIVED publish members, not sealed
evidence. ``release_train.stage_publish`` calls :func:`stage_sbom_pair` after
its publication/fund-link gates and BEFORE the ``set_digest`` computation, so
the content address names the COMPLETE published set (an SBOM byte change
changes the address). Every endgame pass re-derives them; no segment-state
schema change; the sealed-lane verifiers stay content-agnostic because the
publish tree is rebuilt derived output.

ONE generator: this module imports ``tools/trust/sbom_from_drop.py`` by path
(stdlib-only, no packaging) and drives its ``main`` exactly like the CLI, so
the train, the CI regen-diff gate and the public verifier all consume
byte-identical SBOMs — a fork would be silent drift. The generator is
deterministic (uuid5 serials, evidence timestamps, sorted components) and
Ed25519 signing is deterministic, so a resumed endgame re-derives identical
bytes and the staged content address is stable.

Returned records are ordinary ``{path,size,sha256}`` publish members: they ride
``targets[].files[]`` in the signed drop manifest, gain immutable HTTPS URLs in
``write_manifest``, and are verified by ``verify_release.py``'s existing
manifest-file + ``.sig``-sibling loops with ZERO tool changes. They must never
add a manifest top-level field — the feed emitter pins ``DROP_FIELDS`` by
strict equality.

Fund / support DCENT_: https://d-central.tech/fund/
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DCENTOS_DIR = os.path.dirname(SCRIPT_DIR)

RUST_EVIDENCE_SUFFIX = ".rust-dependencies.json"
BUILDROOT_EVIDENCE_SUFFIX = ".buildroot-legal.json"
LINEAGE_EVIDENCE_SUFFIX = ".source-lineage.json"
SBOM_SUFFIXES = (".sbom.cyclonedx.json", ".sbom.spdx.json")


class SbomLaneError(ValueError):
    """The SBOM lane refused to derive a verifiable pair (fail-closed).

    Subclasses ``ValueError`` deliberately: ``stage_publish``'s publication-gate
    handler catches it, so a lane that cannot derive SBOMs publishes NOTHING
    and reports a refused reason instead of crashing the train.
    """


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_generator():
    trust_dir = os.path.join(DCENTOS_DIR, "tools", "trust")
    if not os.path.isfile(os.path.join(trust_dir, "sbom_from_drop.py")):
        raise SbomLaneError("tools/trust/sbom_from_drop.py is missing from the source tree")
    if trust_dir not in sys.path:
        sys.path.insert(0, trust_dir)
    import sbom_from_drop  # noqa: E402  (path import is the load-bearing design)
    return sbom_from_drop


def evidence_records(result: Dict) -> List[Dict]:
    """Published members of the signed producer result that carry SBOM evidence."""
    document = result["producer_result"]
    return [record for record in [*document["files"].values(), *document["ancillary"]]
            if record["path"].endswith((RUST_EVIDENCE_SUFFIX, BUILDROOT_EVIDENCE_SUFFIX, LINEAGE_EVIDENCE_SUFFIX))]


def _authenticated_member(result: Dict, expected_name: str, *, required: bool) -> Dict | None:
    """Locate one exact authenticated member of the signed producer result."""
    matches = [
        record for record in evidence_records(result)
        if Path(record["path"]).name == expected_name
    ]
    if not matches:
        if required:
            raise SbomLaneError(
                f"authenticated producer result lacks required SBOM evidence {expected_name}"
            )
        return None
    if len(matches) != 1:
        raise SbomLaneError(f"duplicate authenticated SBOM evidence {expected_name}")
    return matches[0]


def _copy_verified_member(producer_root: str, record: Dict, dest_dir: str) -> str:
    """Copy one authenticated evidence member into an isolated dir and re-verify bytes."""
    rel = record["path"]
    src = Path(producer_root).joinpath(*rel.split("/"))
    if src.is_symlink() or not src.is_file():
        raise SbomLaneError(f"authenticated evidence file missing or symlink: {rel}")
    raw = src.read_bytes()
    if len(raw) != record["size"] or hashlib.sha256(raw).hexdigest() != record["sha256"]:
        raise SbomLaneError(f"authenticated evidence bytes changed before SBOM generation: {rel}")
    dest = os.path.join(dest_dir, Path(rel).name)
    with open(dest, "xb") as out:
        out.write(raw)
    return dest


def stage_sbom_pair(result: Dict, key: str, pubkey: str,
                    staging_root: str = "") -> Tuple[List[Dict], Dict[str, str], str]:
    """Generate + sign both SBOM formats for one lane's primary artifact.

    Returns ``(records, sources, work_dir)``:

    * ``records`` — exactly four ``{path,size,sha256}`` file records (two SBOMs
      + two detached ``.sig``) shaped like every other publish member;
    * ``sources`` — basename -> absolute temp-file path, because SBOMs are not
      capsule members: ``stage_publish``'s copy loop must copy them from here,
      not from ``producer_output_root``;
    * ``work_dir`` — the caller-owned temp directory (removed by the caller
      once the staged copy has re-verified the bytes).

    Fail-closed: evidence must exist, agree on the bound artifact sha256, and
    match the lane's authenticated primary record; the generator's structural
    validators run inside ``main()``; every signature is self-checked with the
    same ``runtime.verify_signature`` the drop manifest uses.
    """
    generator = _load_generator()
    document = result["producer_result"]
    primary = document["files"]["primary"]
    primary_name = Path(primary["path"]).name
    # WP-35: Both exact inventories (and optional source-lineage) MUST be
    # authenticated members of the signed producer result. Never accept an
    # unlisted neighboring file on disk.
    rust_record = _authenticated_member(result, primary_name + RUST_EVIDENCE_SUFFIX, required=True)
    br_record = _authenticated_member(result, primary_name + BUILDROOT_EVIDENCE_SUFFIX, required=True)
    lineage_record = _authenticated_member(result, primary_name + LINEAGE_EVIDENCE_SUFFIX, required=False)
    runtime_records = [
        record for record in [*document["files"].values(), *document["ancillary"]]
        if Path(record["path"]).name == primary_name + ".runtime-image.json"
    ]
    evidence_rel = rust_record["path"]
    producer_root = str(result["producer_output_root"])

    if staging_root:
        os.makedirs(staging_root, exist_ok=True)
    work_dir = tempfile.mkdtemp(prefix="dcent-sbom-lane-",
                                dir=staging_root or None)
    isolated_evidence_dir = os.path.join(work_dir, "evidence")
    os.mkdir(isolated_evidence_dir)
    try:
        _copy_verified_member(producer_root, rust_record, isolated_evidence_dir)
        _copy_verified_member(producer_root, br_record, isolated_evidence_dir)
        if lineage_record is not None:
            _copy_verified_member(producer_root, lineage_record, isolated_evidence_dir)
        if runtime_records:
            _copy_verified_member(producer_root, runtime_records[0], isolated_evidence_dir)

        # Bind the evidence to THIS lane's authenticated primary artifact before
        # generating anything: the SBOM main component must describe the exact
        # bytes the manifest will point at, not a stale or foreign inventory.
        try:
            evidence = generator.load_evidence(isolated_evidence_dir, primary_name)
        except Exception as error:  # generator refuses: schemas/sha disagreement
            raise SbomLaneError(f"SBOM evidence refused by generator: {error}") from error
        if evidence["artifact_sha256"] != primary["sha256"] \
                or evidence["artifact_name"] != primary_name:
            raise SbomLaneError("SBOM evidence does not bind the authenticated primary artifact")

        sources: Dict[str, str] = {}
        for suffix in SBOM_SUFFIXES:
            output = os.path.join(work_dir, primary_name + suffix)
            argv = [isolated_evidence_dir, "--artifact", primary_name,
                    "--format", "cyclonedx" if "cyclonedx" in suffix else "spdx",
                    "--out", output]
            with contextlib.redirect_stdout(io.StringIO()):
                code = generator.main(argv)
            if code != 0 or not os.path.isfile(output):
                raise SbomLaneError(f"SBOM generation/validation failed for "
                                    f"{primary_name}{suffix} (generator exit {code})")
            signature = output + ".sig"
            completed = subprocess.run(
                [sys.executable, os.path.join(SCRIPT_DIR, "sign_release_artifact.py"),
                 output, "--key", key, "--pubkey", pubkey],
                check=False, capture_output=True)
            if completed.returncode != 0 or not os.path.isfile(signature):
                raise SbomLaneError("SBOM signing failed for " + primary_name + suffix)
            sources[Path(output).name] = output
            sources[Path(signature).name] = signature

        import runtime_image_manifest as runtime
        records: List[Dict] = []
        prefix = os.path.dirname(evidence_rel)
        for name in sorted(sources):
            # Self-check every signature in the same lane the drop manifest uses;
            # the digest/size recorded below is what write_manifest re-verifies.
            if not name.endswith(".sig"):
                runtime.verify_signature(Path(sources[name]), Path(sources[name] + ".sig"),
                                         Path(pubkey))
            path = (prefix + "/" + name) if prefix else name
            records.append({"path": path, "size": os.stat(sources[name]).st_size,
                            "sha256": _sha256_file(sources[name])})
        return records, sources, work_dir
    except Exception:
        import shutil
        shutil.rmtree(work_dir, ignore_errors=True)
        raise


if __name__ == "__main__":  # pragma: no cover - manual desk inspection helper
    print(__doc__)
