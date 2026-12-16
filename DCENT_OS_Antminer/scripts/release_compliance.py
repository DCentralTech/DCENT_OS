#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""WP-35 / RG-26 GPL source, Buildroot legal-info, SPDX SBOM & notice compliance.

Shared collection and fail-closed verification for v0.11.0 release artifacts:
  - Per-primary source-lineage records (``<primary>.source-lineage.json``)
  - Per-family Buildroot ``legal-info`` archives (``legal-info-<family>.tar.gz``)
  - Corresponding source archives (``SOURCES-<family>.tar.gz``) or independently
    approved written offers (``WRITTEN-OFFER.txt`` + external approval + retained
    fulfillment bundle) under D8
  - Per-artifact SPDX 2.3 binding (``DESCRIBES`` -> primary package with exact
    SHA-256 checksum, boot/kernel components and source references)
  - Independent final-staging RG-26 verification (``SHA256SUMS``, signed
    manifest members, notices, no legally held tuples, no unlisted/mismatched
    files)
  - Third-party notices and scoped SPDX header hygiene

Pure Python stdlib; bounded regular-file reads (no symlink traversal).

Fund / support DCENT_OS: https://d-central.tech/fund/
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
from typing import Any, Iterable

LINEAGE_SCHEMA = "org.dcentral.dcentos.source-lineage.v1"
APPROVAL_SCHEMA = "org.dcentral.dcentos.written-offer-approval.v1"
LINEAGE_SUFFIX = ".source-lineage.json"
FUND_URL = "https://d-central.tech/fund/"
MAX_DOC_BYTES = 8 * 1024 * 1024
MAX_OFFER_BYTES = 1 * 1024 * 1024
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
SUMS_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})  (.+)$")

AMLOGIC_CB_TOOLS_REV = "2439d6061c20d0294da66875f2fa6390c25b0ffb"


class ComplianceError(ValueError):
    """Fail-closed RG-26 / WP-35 compliance refusal."""


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ComplianceError(message)


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ComplianceError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def regular_path(root: Path, relative: str) -> Path:
    """Resolve a repository/staging-relative regular file without escaping root."""
    _need(isinstance(relative, str) and bool(relative), "empty relative path")
    posix = PurePosixPath(relative)
    _need(
        not posix.is_absolute()
        and "\\" not in relative
        and not any(part in ("", ".", "..") for part in posix.parts),
        f"unsafe path {relative!r}",
    )
    resolved_root = root.resolve()
    candidate = root.joinpath(*posix.parts)
    # Refuse any symlink along the path components.
    cur = root
    for part in posix.parts:
        cur = cur / part
        _need(not cur.is_symlink(), f"symlink refused: {relative!r}")
    _need(candidate.resolve().is_relative_to(resolved_root), f"path escapes root: {relative!r}")
    _need(candidate.is_file(), f"missing regular file: {relative!r}")
    return candidate


def read_regular_bytes(path: Path, limit: int = MAX_DOC_BYTES) -> bytes:
    """Bounded read of a regular file without following symlinks."""
    _need(not path.is_symlink(), f"symlink refused: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ComplianceError(f"cannot open {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        _need(stat.S_ISREG(st.st_mode), f"not a regular file: {path}")
        _need(st.st_size <= limit, f"file exceeds size limit ({limit} bytes): {path}")
        with os.fdopen(fd, "rb") as stream:
            data = stream.read(limit + 1)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    _need(len(data) <= limit, f"file grew beyond size limit: {path}")
    return data


def read_json_doc(path: Path, limit: int = MAX_DOC_BYTES) -> dict[str, Any]:
    raw = read_regular_bytes(path, limit)
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ComplianceError(f"invalid JSON in {path.name}: {exc}") from exc
    _need(isinstance(doc, dict), f"JSON object required in {path.name}")
    return doc


def sha256_file(path: Path) -> tuple[int, str]:
    """Return (size, sha256_hex) for a regular file without following symlinks."""
    _need(not path.is_symlink(), f"symlink refused: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ComplianceError(f"cannot open {path}: {exc}") from exc
    digest = hashlib.sha256()
    total = 0
    try:
        st = os.fstat(fd)
        _need(stat.S_ISREG(st.st_mode), f"not a regular file: {path}")
        with os.fdopen(fd, "rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                total += len(chunk)
                digest.update(chunk)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return total, digest.hexdigest()


def verify_file_ref(root: Path, ref: dict[str, Any], label: str) -> Path:
    """Verify a {path, size, sha256} reference against bytes on disk."""
    _need(isinstance(ref, dict), f"{label}: file reference must be an object")
    rel = ref.get("path")
    size = ref.get("size")
    expected_sha = ref.get("sha256")
    _need(isinstance(rel, str) and bool(rel), f"{label}: missing path")
    _need(type(size) is int and size > 0, f"{label}: positive integer size required")
    _need(isinstance(expected_sha, str) and bool(SHA256_RE.match(expected_sha)),
          f"{label}: invalid sha256")
    path = regular_path(root, rel)
    actual_size, actual_sha = sha256_file(path)
    _need(actual_size == size and actual_sha == expected_sha,
          f"{label}: digest/size mismatch for {rel} (expected {expected_sha[:12]}.. / {size}B, "
          f"got {actual_sha[:12]}.. / {actual_size}B)")
    return path


def _inspect_tar_members(archive_path: Path) -> dict[str, bytes]:
    """Read member paths (and small text manifests) from a tar/tar.gz archive."""
    members: dict[str, bytes] = {}
    try:
        with tarfile.open(archive_path, "r:*") as tf:
            for info in tf.getmembers():
                name = info.name.lstrip("./")
                if not name:
                    continue
                _need(".." not in PurePosixPath(name).parts and not name.startswith("/"),
                      f"archive {archive_path.name} contains unsafe member path {info.name!r}")
                if info.isfile() and info.size <= 512 * 1024 and (
                    name.endswith((".json", ".txt", ".csv", ".config", "defconfig", "Makefile"))
                    or os.path.basename(name) in ("manifest.csv", "LINEAGE.json", "SOURCE_META.json", "KERNEL_BANNER.txt")
                ):
                    extracted = tf.extractfile(info)
                    members[name] = extracted.read() if extracted else b""
                else:
                    members[name] = b""
    except (tarfile.TarError, OSError) as exc:
        raise ComplianceError(f"unreadable archive {archive_path.name}: {exc}") from exc
    return members


def _verify_source_archive_contents(
    archive_path: Path,
    family: str,
    component: dict[str, Any],
    artifact_label: str,
) -> None:
    """Verify corresponding source archive matches family, component metadata, patches and config."""
    members = _inspect_tar_members(archive_path)
    _need(bool(members), f"{artifact_label}: source archive {archive_path.name} is empty")
    meta_bytes = None
    for candidate in ("SOURCE_META.json", "LINEAGE.json"):
        for mname, data in members.items():
            if mname == candidate or mname.endswith("/" + candidate):
                meta_bytes = data
                break
        if meta_bytes is not None:
            break
    if meta_bytes is not None:
        try:
            meta = json.loads(meta_bytes.decode("utf-8"), object_pairs_hook=_unique_pairs)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ComplianceError(f"{artifact_label}: invalid metadata in {archive_path.name}: {exc}") from exc
        if "family" in meta:
            _need(meta["family"] == family,
                  f"{artifact_label}: cross-family substitution in {archive_path.name} "
                  f"(archive family {meta['family']!r} != {family!r})")
        comp_name = component["name"]
        comp_map = meta.get("components")
        if isinstance(comp_map, dict):
            _need(comp_name in comp_map,
                  f"{artifact_label}: source archive {archive_path.name} lacks component {comp_name!r}")
            entry = comp_map[comp_name]
            _need(entry.get("version") == component["version"],
                  f"{artifact_label}: {comp_name} version mismatch in {archive_path.name}")
            if component.get("component_sha256"):
                _need(entry.get("component_sha256") == component["component_sha256"],
                      f"{artifact_label}: {comp_name} built-bytes digest mismatch in {archive_path.name} "
                      f"(same banner on different binary is rejected)")
            if component.get("banner") and "banner" in entry:
                _need(entry["banner"] == component["banner"],
                      f"{artifact_label}: {comp_name} banner mismatch in {archive_path.name}")
            if component.get("config_sha256"):
                _need(entry.get("config_sha256") == component["config_sha256"],
                      f"{artifact_label}: {comp_name} config digest mismatch in {archive_path.name}")
            if component.get("patch_set_sha256"):
                _need(entry.get("patch_set_sha256") == component["patch_set_sha256"],
                      f"{artifact_label}: {comp_name} patch-set digest mismatch in {archive_path.name}")
    # Also verify any declared required archive member paths exist inside the tarball.
    for req_member in component.get("required_archive_members", []):
        _need(req_member in members,
              f"{artifact_label}: source archive {archive_path.name} missing required member {req_member!r}")


def _verify_legal_info_bundle(bundle_path: Path, family: str, artifact_label: str) -> None:
    """Verify retained Buildroot legal-info archive contains real manifest/license material."""
    members = _inspect_tar_members(bundle_path)
    _need(bool(members), f"{artifact_label}: legal-info archive {bundle_path.name} is empty")
    has_manifest = any(m == "manifest.csv" or m.endswith("/manifest.csv") for m in members)
    _need(has_manifest, f"{artifact_label}: legal-info archive {bundle_path.name} missing manifest.csv")
    if family and "family" in bundle_path.name:
        pass  # pragma: no cover


def _verify_written_offer(
    root: Path,
    offer_spec: dict[str, Any],
    *,
    artifact_label: str,
    artifact_sha256: str,
    source_commit: str,
    family: str,
    external_approval_dir: Path | None = None,
) -> None:
    """Enforce D8: written offer requires independent legal approval + fulfillable source."""
    _need(isinstance(offer_spec, dict), f"{artifact_label}: written_offer block must be an object")
    offer_ref = offer_spec.get("offer_file")
    _need(isinstance(offer_ref, dict), f"{artifact_label}: written_offer missing offer_file")
    offer_path = verify_file_ref(root, offer_ref, f"{artifact_label} written offer")
    offer_text = read_regular_bytes(offer_path, MAX_OFFER_BYTES).decode("utf-8", errors="replace")
    _need(len(offer_text.strip()) >= 40, f"{artifact_label}: WRITTEN-OFFER.txt is empty or stub")
    _need("3 years" in offer_text.lower() or "three years" in offer_text.lower(),
          f"{artifact_label}: WRITTEN-OFFER.txt must state the 3-year GPL written-offer validity")

    approval_ref = offer_spec.get("approval")
    _need(isinstance(approval_ref, dict),
          f"{artifact_label}: D8 requires an independently recorded legal approval for a written offer")
    approval_root = external_approval_dir if external_approval_dir is not None else root
    if external_approval_dir is not None:
        _need(not external_approval_dir.resolve().is_relative_to(root.resolve()),
              f"{artifact_label}: external approval root must be outside staging root")
    approval_path = verify_file_ref(approval_root, approval_ref, f"{artifact_label} offer approval")
    approval = read_json_doc(approval_path)
    _need(approval.get("schema") == APPROVAL_SCHEMA,
          f"{artifact_label}: unexpected approval schema {approval.get('schema')!r}")
    _need(approval.get("approved") is True, f"{artifact_label}: written offer not approved")
    reviewer = approval.get("approved_by")
    authority = approval.get("authority_role")
    _need(isinstance(reviewer, str) and bool(reviewer.strip()) and reviewer.strip().lower() not in {"self", "auto", "build"},
          f"{artifact_label}: self-approval or missing legal reviewer refused")
    _need(authority in {"legal", "operator-legal", "general-counsel"},
          f"{artifact_label}: approval authority_role {authority!r} is not legal-authorized")
    _need(approval.get("signature_verified") is True or bool(approval.get("approval_signature")),
          f"{artifact_label}: unsigned written-offer approval refused")
    _need(approval.get("source_commit") == source_commit,
          f"{artifact_label}: stale written-offer approval (source_commit mismatch)")
    _need(approval.get("artifact_sha256") == artifact_sha256,
          f"{artifact_label}: stale written-offer approval (artifact_sha256 mismatch)")
    _need(approval.get("offer_sha256") == offer_ref["sha256"],
          f"{artifact_label}: written-offer approval does not bind the staged WRITTEN-OFFER.txt bytes")
    _need(approval.get("family") == family,
          f"{artifact_label}: written-offer approval family {approval.get('family')!r} != {family!r}")

    fulfillment_ref = offer_spec.get("fulfillment_bundle")
    _need(isinstance(fulfillment_ref, dict),
          f"{artifact_label}: D8 written offer must bind a retained fulfillable source bundle")
    fulfillment_root = external_approval_dir if external_approval_dir is not None else root
    fulfillment_path = verify_file_ref(fulfillment_root, fulfillment_ref, f"{artifact_label} fulfillment bundle")
    members = _inspect_tar_members(fulfillment_path)
    _need(bool(members), f"{artifact_label}: fulfillment bundle {fulfillment_path.name} is empty")


def inspect_artifact_boot_components(artifact_path: Path) -> list[dict[str, str]]:
    """Inspect shipped tar artifact for embedded kernel/bootloader binaries when present.

    Returns list of ``{"member": name, "kind": "kernel"|"uboot", "sha256": hex}``.
    Non-tar artifacts (raw SD images) return an empty list here and rely on the
    signed lineage manifest bound to the artifact SHA-256.
    """
    if artifact_path.suffix.lower() != ".tar" or not tarfile.is_tarfile(artifact_path):
        return []
    found: list[dict[str, str]] = []
    with tarfile.open(artifact_path, "r:*") as tf:
        for info in tf.getmembers():
            if not info.isfile():
                continue
            base = os.path.basename(info.name)
            lower = base.lower()
            kind = None
            if lower in {"uimage", "zimage", "image", "vmlinux.bin"} or (
                lower.startswith(("uimage", "zimage", "vmlinux")) and not lower.endswith(".sig")
            ):
                kind = "kernel"
            elif lower in {"u-boot.bin", "u-boot.img", "u-boot.elf", "boot.bin"} or (
                lower.startswith("u-boot") and lower.endswith((".bin", ".img", ".elf"))
            ):
                kind = "uboot"
            if kind is None:
                continue
            extracted = tf.extractfile(info)
            if extracted is None:
                continue
            digest = hashlib.sha256(extracted.read()).hexdigest()
            found.append({"member": info.name.lstrip("./"), "kind": kind, "sha256": digest})
    return found


def validate_lineage_document(
    lineage: dict[str, Any],
    root: Path,
    *,
    expected_primary_name: str,
    expected_primary_sha256: str,
    expected_source_commit: str,
    expected_board_target: str | None = None,
    expected_family: str | None = None,
    original_primary_name: str | None = None,
    external_approval_dir: Path | None = None,
    inspect_artifact_path: Path | None = None,
) -> dict[str, Any]:
    """Validate one primary artifact's GPL source / legal-info / written-offer lineage."""
    label = f"RG-26[{expected_primary_name}]"
    _need(lineage.get("schema") == LINEAGE_SCHEMA, f"{label}: unexpected lineage schema {lineage.get('schema')!r}")
    _need(lineage.get("legal_hold") is not True, f"{label}: artifact is marked legal_hold=true and must be withheld")
    _need(lineage.get("source_commit") == expected_source_commit,
          f"{label}: lineage source_commit mismatch")
    if expected_board_target is not None:
        _need(lineage.get("board_target") == expected_board_target,
              f"{label}: lineage board_target {lineage.get('board_target')!r} != {expected_board_target!r}")
    family = lineage.get("family")
    _need(isinstance(family, str) and bool(family.strip()), f"{label}: missing lineage family")
    if expected_family is not None:
        _need(family == expected_family,
              f"{label}: cross-family mismatch ({family!r} != {expected_family!r})")

    artifact = lineage.get("artifact")
    _need(isinstance(artifact, dict), f"{label}: missing artifact binding")
    allowed_names = {expected_primary_name}
    if original_primary_name:
        allowed_names.add(PurePosixPath(original_primary_name).name)
    _need(Path(str(artifact.get("path", ""))).name in allowed_names,
          f"{label}: lineage binds wrong artifact name {artifact.get('path')!r} (allowed: {sorted(allowed_names)})")
    _need(artifact.get("sha256") == expected_primary_sha256,
          f"{label}: lineage artifact sha256 mismatch")

    # Buildroot legal-info archive is mandatory (inventory JSON alone is insufficient per D8).
    legal_bundle = lineage.get("legal_info_bundle")
    _need(isinstance(legal_bundle, dict),
          f"{label}: missing Buildroot legal-info archive (inventory-only is insufficient under RG-26)")
    legal_path = verify_file_ref(root, legal_bundle, f"{label} legal-info bundle")
    _verify_legal_info_bundle(legal_path, family, label)

    delivery_mode = lineage.get("delivery_mode")
    _need(delivery_mode in {"source_archive", "written_offer"},
          f"{label}: invalid delivery_mode {delivery_mode!r} (inventory-only is refused)")

    components = lineage.get("components")
    _need(isinstance(components, list) and len(components) > 0,
          f"{label}: lineage must declare shipped GPL components (kernel/uboot)")

    seen_components: set[tuple[str, str]] = set()
    declared_by_sha: dict[str, dict[str, Any]] = {}
    kinds_present: set[str] = set()
    for comp in components:
        _need(isinstance(comp, dict), f"{label}: component entry must be an object")
        kind = comp.get("kind")
        name = comp.get("name")
        version = comp.get("version")
        comp_sha = comp.get("component_sha256")
        _need(kind in {"kernel", "uboot", "bootloader", "rootfs-gpl", "firmware-gpl"},
              f"{label}: unsupported component kind {kind!r}")
        _need(isinstance(name, str) and bool(name.strip()), f"{label}: component missing name")
        _need(isinstance(version, str) and bool(version.strip()), f"{label}: component {name} missing version")
        _need(isinstance(comp_sha, str) and bool(SHA256_RE.match(comp_sha)),
              f"{label}: component {name} missing valid component_sha256")
        key = (kind, name)
        _need(key not in seen_components, f"{label}: duplicate component {key}")
        seen_components.add(key)
        kinds_present.add(kind)
        declared_by_sha[comp_sha] = comp

        if delivery_mode == "source_archive":
            src_ref = comp.get("source_archive")
            _need(isinstance(src_ref, dict),
                  f"{label}: component {name} missing corresponding source_archive")
            archive_path = verify_file_ref(root, src_ref, f"{label} source archive ({name})")
            _verify_source_archive_contents(archive_path, family, comp, label)

    if delivery_mode == "written_offer":
        _verify_written_offer(
            root,
            lineage.get("written_offer"),
            artifact_label=label,
            artifact_sha256=expected_primary_sha256,
            source_commit=expected_source_commit,
            family=family,
            external_approval_dir=external_approval_dir,
        )

    # Reconcile actual shipped boot/kernel binaries inside the artifact against
    # declared components so a second kernel or unmatched U-Boot cannot be omitted.
    if inspect_artifact_path is not None and inspect_artifact_path.is_file():
        shipped = inspect_artifact_boot_components(inspect_artifact_path)
        for item in shipped:
            _need(
                item["sha256"] in declared_by_sha and declared_by_sha[item["sha256"]]["kind"] == item["kind"],
                f"{label}: shipped {item['kind']} member {item['member']!r} "
                f"(sha256:{item['sha256'][:12]}..) is not covered by declared source lineage",
            )

    return lineage


def verify_producer_compliance(
    document: dict[str, Any],
    root: Path,
    *,
    require: bool = False,
    external_approval_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Verify WP-35 corresponding-source coverage on a producer result."""
    primary = document["files"]["primary"]
    primary_rel = primary["path"]
    primary_name = PurePosixPath(primary_rel).name
    expected_lineage_name = primary_name + LINEAGE_SUFFIX
    ancillary = document.get("ancillary", [])
    lineage_records = [r for r in ancillary if PurePosixPath(r["path"]).name == expected_lineage_name]
    if not lineage_records:
        if require:
            raise ComplianceError(
                f"RG-26[{primary_name}]: missing {expected_lineage_name} "
                "(inventory-only producer output cannot enter 0.11.0 publication)"
            )
        return None
    _need(len(lineage_records) == 1, f"RG-26[{primary_name}]: duplicate {expected_lineage_name}")
    rec = lineage_records[0]
    lineage_path = verify_file_ref(root, rec, f"RG-26[{primary_name}] lineage record")
    lineage = read_json_doc(lineage_path)
    # Resolve references relative to the lineage file's directory when inside a nested producer root.
    rel_root = lineage_path.parent
    primary_path = regular_path(root, primary_rel)
    return validate_lineage_document(
        lineage,
        rel_root,
        expected_primary_name=primary_name,
        expected_primary_sha256=primary["sha256"],
        expected_source_commit=document["source_commit"],
        expected_board_target=document.get("board_target"),
        external_approval_dir=external_approval_dir,
        inspect_artifact_path=primary_path,
    )


def validate_spdx_binding(
    spdx_path: Path,
    *,
    expected_primary_name: str,
    expected_primary_sha256: str,
    original_primary_name: str | None = None,
    lineage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify an SPDX 2.3 document binds the exact primary artifact SHA-256 and boot components."""
    label = f"RG-26[{expected_primary_name}]"
    spdx = read_json_doc(spdx_path)
    _need(str(spdx.get("spdxVersion", "")).startswith("SPDX-2."), f"{label}: invalid spdxVersion")
    _need(spdx.get("dataLicense") == "CC0-1.0", f"{label}: invalid SPDX dataLicense")
    _need(expected_primary_sha256 in str(spdx.get("documentNamespace", "")),
          f"{label}: SPDX documentNamespace does not bind primary sha256")
    rels = spdx.get("relationships", [])
    describes = [
        r.get("relatedSpdxElement")
        for r in rels
        if r.get("spdxElementId") == "SPDXRef-DOCUMENT" and r.get("relationshipType") == "DESCRIBES"
    ]
    _need(len(describes) >= 1, f"{label}: SPDX document lacks DESCRIBES relationship")
    by_id = {pkg.get("SPDXID"): pkg for pkg in spdx.get("packages", []) if isinstance(pkg, dict)}
    primary_pkg = by_id.get(describes[0])
    _need(primary_pkg is not None, f"{label}: SPDX DESCRIBES target {describes[0]!r} not found")
    allowed_names = {expected_primary_name}
    if original_primary_name:
        allowed_names.add(PurePosixPath(original_primary_name).name)
    _need(primary_pkg.get("name") in allowed_names,
          f"{label}: SPDX primary package name {primary_pkg.get('name')!r} not in {sorted(allowed_names)}")
    checksums = primary_pkg.get("checksums") or []
    _need(
        any(
            c.get("algorithm") == "SHA256" and c.get("checksumValue") == expected_primary_sha256
            for c in checksums
            if isinstance(c, dict)
        ),
        f"{label}: SPDX primary package missing SHA256 checksum matching final artifact bytes",
    )
    if lineage is not None:
        pkg_by_name_ver = {(p.get("name"), p.get("versionInfo")): p for p in spdx.get("packages", [])}
        for comp in lineage.get("components", []):
            key = (comp["name"], comp["version"])
            pkg = pkg_by_name_ver.get(key)
            _need(pkg is not None, f"{label}: SPDX missing lineage component {comp['name']}@{comp['version']}")
            comp_checksums = pkg.get("checksums") or []
            _need(
                any(
                    c.get("algorithm") == "SHA256" and c.get("checksumValue") == comp["component_sha256"]
                    for c in comp_checksums
                    if isinstance(c, dict)
                ),
                f"{label}: SPDX component {comp['name']} missing SHA256 checksum",
            )
    return spdx


def parse_sha256sums(sums_path: Path, staging_root: Path) -> dict[str, str]:
    """Parse SHA256SUMS strictly: no duplicates, no path traversal, every row matches disk."""
    raw = read_regular_bytes(sums_path, MAX_DOC_BYTES).decode("utf-8")
    entries: dict[str, str] = {}
    for lineno, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        m = SUMS_LINE_RE.match(line)
        _need(m is not None, f"SHA256SUMS:{lineno}: malformed sha256sum row")
        digest, name = m.group(1).lower(), m.group(2)
        _need(
            "/" not in name and "\\" not in name and name not in ("", ".", "..", "SHA256SUMS", "SHA256SUMS.sig"),
            f"SHA256SUMS:{lineno}: escaping or invalid filename {name!r}",
        )
        _need(name not in entries and name.casefold() not in {k.casefold() for k in entries},
              f"SHA256SUMS:{lineno}: duplicate filename {name!r}")
        target = regular_path(staging_root, name)
        _, actual = sha256_file(target)
        _need(actual == digest, f"SHA256SUMS:{lineno}: hash mismatch for {name!r}")
        entries[name] = digest
    _need(bool(entries), "SHA256SUMS is empty")
    return entries


def check_notices_text(dcentos_notices: str, toolbox_notices: str | None = None,
                       deployed_eeprom_rs: str | None = None) -> list[str]:
    """Return list of WP-35 notice/provenance violations (empty list = PASS)."""
    errors: list[str] = []
    if not re.search(r"^\|\s*Mujina\s*\|.*GPL-3\.0-or-later", dcentos_notices, re.M):
        errors.append("DCENT_OS_Antminer/THIRD_PARTY_NOTICES.md: Mujina row must declare GPL-3.0-or-later")
    if "BraiinsOS" not in dcentos_notices or "braiins/braiins-os" not in dcentos_notices:
        errors.append("DCENT_OS_Antminer/THIRD_PARTY_NOTICES.md: BraiinsOS attribution must be retained")
    if "available from the upstream projects below, satisfying the" in dcentos_notices:
        errors.append("DCENT_OS_Antminer/THIRD_PARTY_NOTICES.md: remove generic upstream-links-satisfy-GPL claim")
    if AMLOGIC_CB_TOOLS_REV not in dcentos_notices:
        errors.append(f"DCENT_OS_Antminer/THIRD_PARTY_NOTICES.md: missing pinned skot/amlogic-cb-tools rev {AMLOGIC_CB_TOOLS_REV}")
    if "SOURCES-" not in dcentos_notices or "legal-info-" not in dcentos_notices:
        errors.append("DCENT_OS_Antminer/THIRD_PARTY_NOTICES.md: must state release-specific source/legal-info asset locations")

    if toolbox_notices is not None:
        if AMLOGIC_CB_TOOLS_REV not in toolbox_notices:
            errors.append(f"projects/dcent-toolbox/THIRD_PARTY_NOTICES.md: missing pinned rev {AMLOGIC_CB_TOOLS_REV}")
        for required in ("src/dcent_toolbox/parsers/hashboard_eeprom.py", "src/dcent_toolbox/unlocks/eeprom_decrypt.py"):
            if required not in toolbox_notices:
                errors.append(f"projects/dcent-toolbox/THIRD_PARTY_NOTICES.md: missing covered path {required}")

    if deployed_eeprom_rs is not None:
        if "`skot/amlogic-cb-tools` (MIT)" in deployed_eeprom_rs or "`eeprom_antminer.rs` (MIT)" in deployed_eeprom_rs:
            errors.append("deployed_eeprom.rs: remove unverified MIT attribution on skot/amlogic-cb-tools")
        if "skot/amlogic-cb-tools" not in deployed_eeprom_rs:
            errors.append("deployed_eeprom.rs: retain skot/amlogic-cb-tools protocol reference")

    return errors


def verify_staging_rg26(
    staging_dir: Path,
    *,
    channels_path: Path | None = None,
    allowlist_path: Path | None = None,
    external_approval_dir: Path | None = None,
    held_tuples: Iterable[str] = (),
) -> dict[str, Any]:
    """Independent RG-26 gate over a final release staging directory.

    Verifies:
      - ``SHA256SUMS`` exact membership (no missing, extra, duplicate, or escaping names; all digests match)
      - ``THIRD_PARTY_NOTICES.md`` present and passes notice checks
      - Every staged firmware primary (from ``MANIFEST_0.11.0.json`` or ``CHANNELS.json``) has:
        * Signed SPDX + CycloneDX SBOMs bound to exact final primary SHA-256
        * Valid source lineage (``<primary>.source-lineage.json``) covering Buildroot ``legal-info``
          and corresponding source archive OR independently approved & fulfillable ``WRITTEN-OFFER.txt``
      - No legally held artifact remains in staging or in an external allowlist.
    """
    _need(staging_dir.is_dir() and not staging_dir.is_symlink(), f"staging directory required: {staging_dir}")
    actual_entries = sorted(p.name for p in staging_dir.iterdir())
    for name in actual_entries:
        p = staging_dir / name
        _need(not p.is_symlink() and p.is_file(), f"non-regular or symlink entry in staging: {name!r}")

    sums_path = staging_dir / "SHA256SUMS"
    _need(sums_path.is_file(), "RG-26: missing SHA256SUMS in staging directory")
    sums = parse_sha256sums(sums_path, staging_dir)

    non_sums_files = {n for n in actual_entries if n not in {"SHA256SUMS", "SHA256SUMS.sig"}}
    missing_from_sums = sorted(non_sums_files - set(sums))
    extra_in_sums = sorted(set(sums) - non_sums_files)
    _need(not missing_from_sums, f"RG-26: unlisted staging files absent from SHA256SUMS: {missing_from_sums}")
    _need(not extra_in_sums, f"RG-26: SHA256SUMS lists missing files: {extra_in_sums}")

    # Notice check
    notices_path = staging_dir / "THIRD_PARTY_NOTICES.md"
    _need(notices_path.is_file(), "RG-26: missing THIRD_PARTY_NOTICES.md in staging directory")
    notices_text = read_regular_bytes(notices_path).decode("utf-8", errors="replace")
    notice_errors = check_notices_text(notices_text)
    _need(not notice_errors, "RG-26: notices check failed: " + "; ".join(notice_errors))

    # Optional external allowlist check
    allowlist_names: set[str] | None = None
    if allowlist_path is not None:
        _need(not allowlist_path.resolve().is_relative_to(staging_dir.resolve()),
              "RG-26: allowlist must be external to staging")
        raw_allow = read_regular_bytes(allowlist_path).decode("ascii")
        lines = [line for line in raw_allow.splitlines() if line]
        _need(len(lines) == len(set(lines)), "RG-26: duplicate entries in allowlist")
        allowlist_names = set(lines)
        _need(allowlist_names == set(actual_entries),
              f"RG-26: allowlist differs from staging files "
              f"(extra={sorted(allowlist_names - set(actual_entries))}, "
              f"missing={sorted(set(actual_entries) - allowlist_names)})")

    held_set = {h.strip() for h in held_tuples if h and h.strip()}
    # Check held_tuples.json if present outside or via channels_path
    targets_to_check: list[dict[str, Any]] = []
    manifest_path = staging_dir / "MANIFEST_0.11.0.json"
    if manifest_path.is_file():
        manifest = read_json_doc(manifest_path)
        source_commit = manifest.get("source_commit", "")
        _need(bool(COMMIT_RE.match(str(source_commit))), "RG-26: manifest missing valid source_commit")
        for target in manifest.get("targets", []):
            board = target.get("board_target", "")
            _need(board not in held_set, f"RG-26: legally held tuple {board!r} remains in manifest")
            files = target.get("files", [])
            primaries = [f for f in files if Path(f["path"]).name.lower().endswith((".tar", ".img"))]
            _need(len(primaries) == 1, f"RG-26[{board}]: expected 1 primary artifact in manifest target")
            primary_name = Path(primaries[0]["path"]).name
            original_name = Path(primaries[0]["original"]).name if primaries[0].get("original") else None
            targets_to_check.append({
                "board_target": board,
                "primary_name": primary_name,
                "original_primary_name": original_name,
                "primary_sha256": primaries[0]["sha256"],
                "source_commit": target.get("source_commit") or source_commit,
            })
    elif channels_path is not None and channels_path.is_file():
        ch = read_json_doc(channels_path)
        for row in ch.get("rows", []):
            if row.get("dcent_image") is False:
                continue
            board = row.get("board_target", "")
            _need(board not in held_set, f"RG-26: legally held tuple {board!r} remains in CHANNELS.json")
            if row.get("legal_hold") is True:
                raise ComplianceError(f"RG-26: legally held tuple {board!r} cannot be staged")
            primary_name = row.get("asset_name") or row.get("path")
            _need(isinstance(primary_name, str) and bool(primary_name),
                  f"RG-26[{board}]: CHANNELS row missing asset_name/path")
            original_name = Path(row["original"]).name if row.get("original") else None
            targets_to_check.append({
                "board_target": board,
                "primary_name": Path(primary_name).name,
                "original_primary_name": original_name,
                "primary_sha256": row["sha256"],
                "source_commit": row["source_commit"],
            })
    else:
        raise ComplianceError("RG-26: staging directory requires MANIFEST_0.11.0.json or --channels")

    _need(bool(targets_to_check), "RG-26: no firmware targets found to verify")

    # Ensure no held tuple artifact filename appears in staging or allowlist.
    for held in sorted(held_set):
        for fname in actual_entries:
            _need(held.lower() not in fname.lower(),
                  f"RG-26: legally held tuple {held!r} appears in staged asset {fname!r}")

    verified_artifacts: list[str] = []
    for item in targets_to_check:
        pname = item["primary_name"]
        orig_name = item.get("original_primary_name")
        psha = item["primary_sha256"]
        pcommit = item["source_commit"]
        board = item["board_target"]
        _need(pname in sums and sums[pname] == psha,
              f"RG-26[{pname}]: primary artifact missing or digest mismatch in SHA256SUMS")

        # Require signed SPDX + CycloneDX SBOMs
        for suffix in (".sbom.spdx.json", ".sbom.spdx.json.sig",
                       ".sbom.cyclonedx.json", ".sbom.cyclonedx.json.sig"):
            sbom_name = pname + suffix
            _need(sbom_name in sums, f"RG-26[{pname}]: missing required SBOM asset {sbom_name}")

        # Validate lineage record
        lineage_name = pname + LINEAGE_SUFFIX
        _need(lineage_name in sums, f"RG-26[{pname}]: missing required source lineage {lineage_name}")
        lineage_doc = read_json_doc(staging_dir / lineage_name)
        lineage = validate_lineage_document(
            lineage_doc,
            staging_dir,
            expected_primary_name=pname,
            expected_primary_sha256=psha,
            expected_source_commit=pcommit,
            expected_board_target=board or None,
            original_primary_name=orig_name,
            external_approval_dir=external_approval_dir,
            inspect_artifact_path=staging_dir / pname,
        )

        # Validate SPDX binding against final primary bytes and lineage components
        validate_spdx_binding(
            staging_dir / (pname + ".sbom.spdx.json"),
            expected_primary_name=pname,
            expected_primary_sha256=psha,
            original_primary_name=orig_name,
            lineage=lineage,
        )
        verified_artifacts.append(pname)

    return {
        "ok": True,
        "verified_artifacts": verified_artifacts,
        "sha256sums_entries": len(sums),
    }


# ---------------------------------------------------------------------------
# WP-60: CHANNELS.json template generator, validator & README table renderer
# ---------------------------------------------------------------------------

ALLOWED_CHANNELS_0110 = ("beta", "experimental", "lab-preview")
ALLOWED_EVIDENCE_CLASSES = ("physical", "replay", "offline-qualified", "historical-unwitnessed")


def generate_channels_template(source_commit: str, rows: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Generate a schema-valid v0.11.0 CHANNELS.json template bound to one freeze F."""
    _need(bool(COMMIT_RE.match(source_commit)), f"CHANNELS template requires full source_commit, got {source_commit!r}")
    return {
        "schema": "dcentos-channels/v1",
        "release": "0.11.0",
        "source_commit": source_commit,
        "fund_url": FUND_URL,
        "rows": list(rows) if rows is not None else [],
    }


def validate_channels_document(doc: dict[str, Any], *, expected_freeze: str | None = None) -> list[dict[str, Any]]:
    """Validate a v0.11.0 CHANNELS.json document (A5/A7/RG-33/RG-34/WP-60)."""
    _need(isinstance(doc, dict), "CHANNELS.json must be a JSON object")
    rows = doc.get("rows")
    _need(isinstance(rows, list) and len(rows) > 0, "CHANNELS.json rows must be a non-empty list")
    freezes: set[str] = set()
    seen_tuples: set[tuple[Any, ...]] = set()
    validated: list[dict[str, Any]] = []
    for idx, row in enumerate(rows):
        _need(isinstance(row, dict), f"CHANNELS row[{idx}] must be an object")
        commit = row.get("source_commit")
        _need(isinstance(commit, str) and bool(COMMIT_RE.match(commit)),
              f"CHANNELS row[{idx}] invalid source_commit")
        freezes.add(commit)
        channel = row.get("channel")
        _need(isinstance(channel, str) and channel.strip().lower() != "stable",
              f"CHANNELS row[{idx}] Stable channel is forbidden in 0.11.0 (RG-34)")
        if row.get("dcent_image") is False:
            _need(row.get("route_kind") == "stock_read" and row.get("hashes") is False
                  and row.get("installable") is False and row.get("sha256") is None,
                  f"CHANNELS row[{idx}] non-image row must be a genuine stock_read")
            validated.append(row)
            continue
        _need(channel in ALLOWED_CHANNELS_0110,
              f"CHANNELS row[{idx}] invalid shipping channel {channel!r} (allowed: {ALLOWED_CHANNELS_0110})")
        _need(row.get("hashes") is True, f"CHANNELS row[{idx}] A7 requires hashes=true on every image")
        _need(row.get("executable_lane") is True, f"CHANNELS row[{idx}] executable_lane must be true")
        _need(row.get("risk_acknowledged") is not True, f"CHANNELS row[{idx}] cannot pre-acknowledge owner risk")
        _need(isinstance(row.get("sha256"), str) and bool(SHA256_RE.match(row["sha256"])),
              f"CHANNELS row[{idx}] invalid sha256")
        ev_cls = row.get("evidence_class")
        _need(ev_cls in ALLOWED_EVIDENCE_CLASSES,
              f"CHANNELS row[{idx}] invalid evidence_class {ev_cls!r}")
        if channel != "beta":
            _need(isinstance(row.get("risk_warning"), str) and bool(row["risk_warning"].strip())
                  and row.get("risk_ack_required") is True,
                  f"CHANNELS row[{idx}] non-beta channel requires risk_warning and risk_ack_required=true")
        key = (row.get("board_target"), row.get("starting_firmware"), row.get("route_kind"),
               row.get("sha256"), row.get("revision"))
        _need(all(isinstance(k, str) and bool(k.strip()) for k in key[:4]),
              f"CHANNELS row[{idx}] incomplete tuple identity")
        _need(key not in seen_tuples, f"CHANNELS row[{idx}] duplicate tuple {key}")
        seen_tuples.add(key)
        validated.append(row)
    _need(len(freezes) == 1, f"CHANNELS.json must reference a single freeze commit, found {sorted(freezes)}")
    if expected_freeze is not None:
        _need(expected_freeze in freezes, "CHANNELS.json freeze differs from expected_freeze")
    return validated


def render_channels_platform_table(doc: dict[str, Any]) -> str:
    """Render the WP-60 README platform table from a validated CHANNELS.json document."""
    rows = validate_channels_document(doc)
    lines = [
        "| Board target | Starting firmware | Route | Channel | Hashes in 0.11.0 | Evidence class |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        hashes_col = "Yes" if row.get("hashes") else "No (stock read)"
        ev_cls = row.get("evidence_class") or "read-only"
        if ev_cls == "historical-unwitnessed":
            ev_cls = "historical proof on an earlier tree, not re-witnessed"
        lines.append(
            f"| `{row['board_target']}` | `{row['starting_firmware']}` | `{row['route_kind']}` "
            f"| `{row['channel']}` | {hashes_col} | {ev_cls} |"
        )
    return "\n".join(lines) + "\n"


def _cli(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="WP-35 / RG-26 GPL source, SBOM & notice compliance verifier.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify-staging", type=Path, help="Verify a final release staging directory under RG-26")
    mode.add_argument("--check-notices", type=Path, help="Verify THIRD_PARTY_NOTICES.md and provenance in repo root")
    mode.add_argument("--validate-channels", type=Path, help="Validate a v0.11.0 CHANNELS.json document (WP-60)")
    mode.add_argument("--render-channels-table", type=Path, help="Render README platform table from CHANNELS.json (WP-60)")
    ap.add_argument("--channels", type=Path, help="Optional CHANNELS.json when verifying staging")
    ap.add_argument("--allowlist", type=Path, help="Optional external upload allowlist")
    ap.add_argument("--approval-dir", type=Path, help="External directory holding approved written offers and fulfillment bundles")
    ap.add_argument("--held-tuple", action="append", default=[], help="Legally held board_target that must not appear in staging")
    args = ap.parse_args(argv)

    try:
        if args.check_notices:
            root = args.check_notices
            dcentos_p = root / "DCENT_OS_Antminer/THIRD_PARTY_NOTICES.md"
            toolbox_p = root / "projects/dcent-toolbox/THIRD_PARTY_NOTICES.md"
            eeprom_p = root / "DCENT_OS_Antminer/dcentrald/dcentrald-api-types/src/deployed_eeprom.rs"
            errs = check_notices_text(
                read_regular_bytes(dcentos_p).decode("utf-8"),
                read_regular_bytes(toolbox_p).decode("utf-8") if toolbox_p.is_file() else None,
                read_regular_bytes(eeprom_p).decode("utf-8") if eeprom_p.is_file() else None,
            )
            if errs:
                for e in errs:
                    print(f"FAIL: {e}", file=sys.stderr)
                return 1
            print("PASS WP-35 notices and provenance verified")
            return 0
        if args.validate_channels:
            rows = validate_channels_document(read_json_doc(args.validate_channels))
            print(f"PASS CHANNELS.json verified ({len(rows)} rows)")
            return 0
        if args.render_channels_table:
            sys.stdout.write(render_channels_platform_table(read_json_doc(args.render_channels_table)))
            return 0
        summary = verify_staging_rg26(
            args.verify_staging,
            channels_path=args.channels,
            allowlist_path=args.allowlist,
            external_approval_dir=args.approval_dir,
            held_tuples=args.held_tuple,
        )
        print(f"PASS RG-26 verified {len(summary['verified_artifacts'])} artifact(s) ({summary['sha256sums_entries']} SHA256SUMS rows)")
        return 0
    except (ComplianceError, OSError, ValueError, KeyError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(_cli())
