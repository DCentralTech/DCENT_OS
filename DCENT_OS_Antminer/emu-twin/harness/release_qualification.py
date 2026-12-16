#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Shared WP-40 exact signed-artifact qualification admission, probes, and receipts.

Consumed across the WP-40 emulation adapters (boot-sweep, am2 boot_sd_mode,
S9 journey, AM2 Phase-A, BB OMAP, and AML Cortex-A53). Production trust always
binds to DCENT_OS_Antminer/scripts/release_key_registry.json (RK-BETA-1
131d0f08...) unless a fixture explicitly supplies an isolated test public key.

Support DCENT_OS open development: https://d-central.tech/fund/
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Optional, Sequence

EMU_TWIN_DIR = Path(__file__).resolve().parent.parent
DCENTOS_DIR = EMU_TWIN_DIR.parent
REPO_ROOT = DCENTOS_DIR.parent.parent
SCRIPTS_DIR = DCENTOS_DIR / "scripts"
DEFAULT_KEY_REGISTRY = SCRIPTS_DIR / "release_key_registry.json"
DEFAULT_TAR_VERIFIER = SCRIPTS_DIR / "verify_sysupgrade_signature.sh"
DEFAULT_QEMU_LOCK = Path("/tmp/dcent-qemu-arm.lock")

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")

DECLARED_ADAPTERS = frozenset({
    "zynq-boot-sweep",
    "am2-sd-mode",
    "s9-journey",
    "am2-phase-a",
    "bbb-omap",
    "aml-a53",
})

ALLOWED_CHANNELS = frozenset({"beta", "experimental", "lab-preview"})

# Expected status fields returned by dcentrald GET /api/status (dcentrald-api/src/rest.rs).
STATUS_JSON_MARKERS = frozenset({
    "daemon",
    "uptime_s",
    "version",
    "board_target",
    "state",
    "status",
    "mode",
    "operating_mode",
    "chains",
    "fans",
    "mining",
    "hashrate_ghs",
})


class QualificationError(ValueError):
    """Fail-closed qualification admission or observation error."""

    def __init__(self, stage: str, message: str) -> None:
        self.stage = stage
        self.message = message
        super().__init__(f"[{stage}] {message}")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk_size: int = 1 << 20) -> str:
    if path.is_symlink() or not path.is_file():
        raise QualificationError("digest", f"regular non-symlink file required: {path}")
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def sha256_prefix(path: Path, length: int, chunk_size: int = 1 << 20) -> str:
    if path.is_symlink() or not path.is_file():
        raise QualificationError("digest", f"regular non-symlink file required: {path}")
    if length <= 0:
        raise QualificationError("digest", f"positive prefix length required, got {length}")
    size = path.stat().st_size
    if size < length:
        raise QualificationError("digest", f"file shorter than prefix ({size} < {length}): {path}")
    h = hashlib.sha256()
    remaining = length
    with path.open("rb") as fh:
        while remaining > 0:
            buf = fh.read(min(chunk_size, remaining))
            if not buf:
                raise QualificationError("digest", f"unexpected EOF reading prefix of {path}")
            h.update(buf)
            remaining -= len(buf)
    return h.hexdigest()


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, obj: Any) -> bytes:
    raw = (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes(path, raw)
    return raw


def decode_json_strict(raw: bytes | str) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out = dict(pairs)
        if len(out) != len(pairs):
            raise QualificationError("json", "duplicate JSON key")
        return out
    return json.loads(raw, object_pairs_hook=_unique)


def load_json_file(path: Path) -> Any:
    if path.is_symlink() or not path.is_file():
        raise QualificationError("json", f"required regular file: {path}")
    return decode_json_strict(path.read_bytes())


def confined_relpath(root: Path, path: Path) -> str:
    root_res = root.resolve()
    path_res = path.resolve()
    if not path_res.is_relative_to(root_res):
        raise QualificationError("evidence", f"evidence path escapes run root: {path}")
    if path.is_symlink() or not path.is_file():
        raise QualificationError("evidence", f"evidence must be a regular non-symlink file: {path}")
    return path_res.relative_to(root_res).as_posix()


def evidence_ref(root: Path, path: Path) -> dict[str, Any]:
    rel = confined_relpath(root, path)
    size = path.stat().st_size
    if size <= 0:
        raise QualificationError("evidence", f"empty evidence file refused: {rel}")
    return {
        "file": rel,
        "size": size,
        "sha256": sha256_file(path),
    }


def write_source_sha256(root: Path, files: Iterable[Path]) -> Path:
    """Write SOURCE.sha256 listing every evidence file relative to root."""
    entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for p in files:
        rel = confined_relpath(root, p)
        if rel in seen or rel == "SOURCE.sha256":
            continue
        seen.add(rel)
        entries.append((sha256_file(p), rel))
    entries.sort(key=lambda item: item[1])
    body = "".join(f"{digest}  {rel}\n" for digest, rel in entries).encode("utf-8")
    out = root / "SOURCE.sha256"
    atomic_write_bytes(out, body)
    return out


def verify_source_sha256(root: Path) -> list[str]:
    manifest = root / "SOURCE.sha256"
    if manifest.is_symlink() or not manifest.is_file():
        raise QualificationError("source-manifest", f"missing SOURCE.sha256 in {root}")
    verified: list[str] = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            raise QualificationError("source-manifest", f"malformed SOURCE.sha256 line: {line!r}")
        expected_sha, rel = parts
        if not SHA256_RE.fullmatch(expected_sha):
            raise QualificationError("source-manifest", f"invalid digest in SOURCE.sha256: {expected_sha!r}")
        if Path(rel).is_absolute() or ".." in Path(rel).parts:
            raise QualificationError("source-manifest", f"unsafe path in SOURCE.sha256: {rel!r}")
        target = root / rel
        if sha256_file(target) != expected_sha:
            raise QualificationError("source-manifest", f"digest mismatch for {rel}")
        verified.append(rel)
    if not verified:
        raise QualificationError("source-manifest", "empty SOURCE.sha256")
    return verified


# ---------------------------------------------------------------------------
# Tuple identity & inventory parsing
# ---------------------------------------------------------------------------

def tuple_key(row: Mapping[str, Any]) -> tuple[str, ...]:
    """Match check_release_gates.py:tuple_key exactly."""
    required = ("board_target", "starting_firmware", "route_kind", "sha256")
    vals = []
    for k in required:
        v = row.get(k)
        if not isinstance(v, str) or not v.strip():
            raise QualificationError("tuple", f"incomplete release tuple: missing {k}")
        vals.append(v.strip())
    if not SHA256_RE.fullmatch(vals[3]):
        raise QualificationError("tuple", f"invalid tuple sha256: {vals[3]!r}")
    rev = row.get("revision")
    if rev is not None:
        if not isinstance(rev, str) or not rev.strip():
            raise QualificationError("tuple", "empty release revision")
        return (*vals, rev.strip())
    return tuple(vals)


def tuple_slug(row: Mapping[str, Any]) -> str:
    """Stable filesystem-safe identifier for one release tuple."""
    key = tuple_key(row)
    parts = [re.sub(r"[^A-Za-z0-9._-]+", "_", p) for p in key[:3]]
    parts.append(key[3][:12])
    if len(key) > 4:
        parts.append(re.sub(r"[^A-Za-z0-9._-]+", "_", key[4]))
    return "__".join(parts)


def load_release_inputs(path: Path) -> dict[str, Any]:
    """Load and validate $ML/WP-40/INPUTS.json."""
    doc = load_json_file(path)
    if not isinstance(doc, dict):
        raise QualificationError("inputs", "INPUTS.json must be a JSON object")
    schema = doc.get("schema")
    if schema not in ("dcentos-wp40-inputs/v1", "dcentos-release-inputs/v1"):
        raise QualificationError("inputs", f"unsupported INPUTS schema: {schema!r}")
    source_commit = doc.get("source_commit", "")
    if not isinstance(source_commit, str) or not COMMIT_RE.fullmatch(source_commit):
        raise QualificationError("inputs", f"invalid source_commit: {source_commit!r}")
    rc = doc.get("rc", "")
    if not isinstance(rc, str) or not rc.strip():
        raise QualificationError("inputs", "missing rc identifier")
    tuples = doc.get("tuples")
    if not isinstance(tuples, list) or not tuples:
        raise QualificationError("inputs", "INPUTS.json must declare a non-empty tuples list")

    seen_keys: set[tuple[str, ...]] = set()
    normalized: list[dict[str, Any]] = []
    for idx, raw in enumerate(tuples):
        if not isinstance(raw, dict):
            raise QualificationError("inputs", f"tuple[{idx}] must be an object")
        key = tuple_key(raw)
        if key in seen_keys:
            raise QualificationError("inputs", f"duplicate release tuple: {key}")
        seen_keys.add(key)

        channel = raw.get("channel")
        if channel not in ALLOWED_CHANNELS:
            raise QualificationError("inputs", f"{key}: invalid channel {channel!r}")
        budget = raw.get("rss_budget_kib")
        if type(budget) is not int or budget <= 0:
            raise QualificationError("inputs", f"{key}: positive integer rss_budget_kib required")
        adapter = raw.get("adapter")
        if not isinstance(adapter, str) or not adapter.strip():
            raise QualificationError("inputs", f"{key}: missing adapter declaration")
        artifact_path = raw.get("artifact_path") or raw.get("path")
        if not isinstance(artifact_path, str) or not artifact_path.strip():
            raise QualificationError("inputs", f"{key}: missing artifact_path")
        artifact_kind = raw.get("artifact_kind", "sysupgrade-tar")
        if artifact_kind not in ("sysupgrade-tar", "native-sd-image", "sd-image", "bb-sd-image", "aml-tar"):
            raise QualificationError("inputs", f"{key}: unsupported artifact_kind {artifact_kind!r}")

        entry = dict(raw)
        entry["source_commit"] = raw.get("source_commit") or source_commit
        if entry["source_commit"] != source_commit:
            raise QualificationError("inputs", f"{key}: tuple source_commit differs from manifest freeze")
        entry["rc"] = raw.get("rc") or rc
        if entry["rc"] != rc:
            raise QualificationError("inputs", f"{key}: tuple rc differs from manifest rc")
        entry["tuple_id"] = raw.get("tuple_id") or tuple_slug(entry)
        entry["artifact_path"] = artifact_path
        normalized.append(entry)

    return {
        "schema": schema,
        "source_commit": source_commit,
        "rc": rc,
        "channels_sha256": doc.get("channels_sha256"),
        "signing_key_hex": doc.get("signing_key_hex"),
        "trusted_pubkey_pem": doc.get("trusted_pubkey_pem"),
        "tuples": normalized,
    }


# ---------------------------------------------------------------------------
# Trust root & Ed25519 signature admission
# ---------------------------------------------------------------------------

def load_release_key_registry(registry_path: Path = DEFAULT_KEY_REGISTRY) -> dict[str, Any]:
    doc = load_json_file(registry_path)
    policy = doc.get("policy")
    if not isinstance(policy, dict) or not SHA256_RE.fullmatch(str(policy.get("signing_hex", ""))):
        raise QualificationError("trust", f"invalid release key registry: {registry_path}")
    return doc


def pubkey_pem_raw_hex(pem_path: Path) -> str:
    """Extract raw 32-byte Ed25519 public key hex from a SubjectPublicKeyInfo PEM."""
    if pem_path.is_symlink() or not pem_path.is_file():
        raise QualificationError("trust", f"public key must be a regular file: {pem_path}")
    proc = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(pem_path), "-outform", "DER"],
        capture_output=True,
        timeout=30,
    )
    if proc.returncode != 0 or len(proc.stdout) < 32:
        raise QualificationError("trust", f"invalid Ed25519 public key PEM: {pem_path}")
    return proc.stdout[-32:].hex()


def verify_pubkey_against_registry(
    pem_path: Path,
    *,
    registry_path: Path = DEFAULT_KEY_REGISTRY,
    allow_fixture_pubkey: bool = False,
) -> dict[str, str]:
    """Bind a PEM public key to the production release key registry."""
    raw_hex = pubkey_pem_raw_hex(pem_path)
    pem_sha = sha256_file(pem_path)
    if allow_fixture_pubkey:
        return {"hex": raw_hex, "pem_sha256": pem_sha, "trust_source": "fixture"}
    reg = load_release_key_registry(registry_path)
    signing_hex = reg["policy"]["signing_hex"]
    revoked = set(reg.get("revocations", {}).get("revoked_key_ids", []))
    if raw_hex in revoked:
        raise QualificationError("trust", f"public key is revoked: {raw_hex}")
    if raw_hex != signing_hex:
        raise QualificationError(
            "trust",
            f"public key {raw_hex[:16]}... does not match registry signing_hex {signing_hex[:16]}...",
        )
    return {"hex": raw_hex, "pem_sha256": pem_sha, "trust_source": str(registry_path)}


def verify_ed25519_signature(data_path: Path, sig_path: Path, pubkey_pem: Path) -> None:
    """Verify a detached Ed25519 signature (raw 64-byte or base64-encoded 64-byte)."""
    if data_path.is_symlink() or not data_path.is_file():
        raise QualificationError("signature", f"signed target missing or symlink: {data_path}")
    if sig_path.is_symlink() or not sig_path.is_file():
        raise QualificationError("signature", f"detached signature missing or symlink: {sig_path}")
    sig_bytes = sig_path.read_bytes()
    if len(sig_bytes) == 64:
        raw_sig = sig_bytes
    else:
        import base64
        try:
            raw_sig = base64.b64decode(sig_bytes.strip(), validate=True)
        except Exception as exc:
            raise QualificationError("signature", f"unparseable signature encoding: {sig_path}") from exc
        if len(raw_sig) != 64:
            raise QualificationError("signature", f"Ed25519 signature must be 64 bytes, got {len(raw_sig)}")
    with tempfile.NamedTemporaryFile(prefix="wp40-sig-", delete=False) as tf:
        tf.write(raw_sig)
        tmp_sig = Path(tf.name)
    try:
        proc = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify",
                "-pubin", "-inkey", str(pubkey_pem),
                "-rawin", "-in", str(data_path),
                "-sigfile", str(tmp_sig),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise QualificationError("signature", f"Ed25519 verification failed for {data_path.name}: {detail}")
    finally:
        tmp_sig.unlink(missing_ok=True)


def verify_sysupgrade_tar_inner(
    tar_path: Path,
    pubkey_pem: Path,
    expected_board: str,
    *,
    verify_script: Path = DEFAULT_TAR_VERIFIER,
) -> dict[str, Any]:
    """Run the tracked public tar verifier (archive admission, MANIFEST.json, MANIFEST.sig, SHA256SUMS)."""
    if not verify_script.is_file():
        raise QualificationError("tar-verify", f"missing tar verifier script: {verify_script}")
    proc = subprocess.run(
        ["sh", str(verify_script), str(tar_path), str(pubkey_pem), expected_board],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode == 0:
        return {"verifier": str(verify_script), "stdout": proc.stdout.strip()}

    stderr = (proc.stderr or "").strip()
    # GNU tar 1.35 extraction uses openat2(), which some Linux sandboxes deny with EPERM
    # after pre-extraction archive admission already succeeded. Fall back ONLY in that exact
    # case while still executing the real archive admission helper, manifest JSON validator,
    # Ed25519 signature verifier, pubkey check, and SHA256SUMS/payload digest verification.
    if "Cannot open: Operation not permitted" in stderr and "Failed to extract package" in stderr:
        return _verify_sysupgrade_tar_python_fallback(tar_path, pubkey_pem, expected_board)

    detail = (stderr or proc.stdout).strip()[-500:]
    raise QualificationError("tar-verify", f"inner sysupgrade tar verification failed: {detail}")


def _verify_sysupgrade_tar_python_fallback(
    tar_path: Path,
    pubkey_pem: Path,
    expected_board: str,
) -> dict[str, Any]:
    """Fail-closed equivalent of verify_sysupgrade_signature.sh using Python tarfile extraction."""
    import tarfile

    archive_helper = SCRIPTS_DIR / "lib" / "sysupgrade_archive_admission.sh"
    manifest_helper = SCRIPTS_DIR / "lib" / "sysupgrade_manifest_json.py"
    with tempfile.TemporaryDirectory(prefix="wp40-tar-verify-") as td:
        td_path = Path(td)
        # 1. Real pre-extraction archive admission
        adm = subprocess.run(
            ["sh", "-eu", "-c", '. "$1"; dcent_sysupgrade_archive_admit "$2" "$3" "$4"',
             "_", str(archive_helper), str(tar_path), expected_board, str(td_path)],
            capture_output=True, text=True, timeout=60,
        )
        if adm.returncode != 0:
            raise QualificationError("tar-verify", f"archive admission failed: {(adm.stderr or adm.stdout).strip()}")

        # 2. Safe regular/dir extraction
        with tarfile.open(tar_path, "r") as tf:
            for member in tf.getmembers():
                if not (member.isfile() or member.isdir()):
                    raise QualificationError("tar-verify", f"non-regular member refused: {member.name}")
            tf.extractall(td_path, filter="data")

        subdir = td_path / f"sysupgrade-{expected_board}"
        manifest_path = subdir / "MANIFEST.json"
        sig_path = subdir / "MANIFEST.sig"
        pkg_pub_path = subdir / "release_ed25519.pub"
        sums_path = subdir / "SHA256SUMS"
        for req in (manifest_path, sig_path, pkg_pub_path, sums_path):
            if not req.is_file():
                raise QualificationError("tar-verify", f"package missing {req.name}")

        # 3. Real canonical manifest JSON admission
        mv = subprocess.run(
            [sys.executable, str(manifest_helper), "validate", str(manifest_path)],
            capture_output=True, text=True, timeout=60,
        )
        if mv.returncode != 0:
            raise QualificationError("tar-verify", f"manifest validation failed: {(mv.stderr or mv.stdout).strip()}")

        # 4. Pubkey equality + Ed25519 verification of MANIFEST.json / MANIFEST.sig
        if pubkey_pem_raw_hex(pkg_pub_path) != pubkey_pem_raw_hex(pubkey_pem):
            raise QualificationError("tar-verify", "package release_ed25519.pub differs from trusted key")
        try:
            verify_ed25519_signature(manifest_path, sig_path, pubkey_pem)
        except QualificationError as exc:
            raise QualificationError("tar-verify", exc.message) from exc

        # 5. Board match + SHA256SUMS + payload sizes & digests
        man = load_json_file(manifest_path)
        if man.get("board_target", man.get("board")) != expected_board:
            raise QualificationError("tar-verify", f"manifest board mismatch: {man.get('board')!r} != {expected_board!r}")
        if man.get("allow_unsigned") is True:
            raise QualificationError("tar-verify", "unsigned manifest refused")

        sc = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=subdir, capture_output=True, text=True, timeout=60)
        if sc.returncode != 0:
            raise QualificationError("tar-verify", f"inner SHA256SUMS failed: {(sc.stderr or sc.stdout).strip()}")

        raw_payloads = man.get("payloads") or {}
        payload_items = raw_payloads.values() if isinstance(raw_payloads, dict) else raw_payloads
        for item in payload_items:
            rel_p = str(item["path"])
            p = (td_path / rel_p) if rel_p.startswith(f"sysupgrade-{expected_board}/") else (subdir / rel_p)
            if not p.is_file() or p.stat().st_size != item["size"] or sha256_file(p) != item["sha256"]:
                raise QualificationError("tar-verify", f"payload mismatch for {item.get('path')!r}")

    return {"verifier": "python-tarfile-fallback+archive-admission+manifest-json+openssl", "stdout": "OK"}


def admit_candidate_artifact(
    entry: Mapping[str, Any],
    staging_dir: Path,
    *,
    trusted_pubkey_pem: Path,
    allow_fixture_pubkey: bool = False,
    verify_tar_script: Path = DEFAULT_TAR_VERIFIER,
    require_detached_sig: bool = True,
) -> dict[str, Any]:
    """Copy a candidate artifact into private read-only staging and verify full custody.

    Verifies:
      1. Public key binds to the release key registry (unless explicit fixture key).
      2. Private read-only copy matches expected SHA-256 and optional byte size.
      3. Detached Ed25519 signature over the exact staged bytes (when required).
      4. Inner MANIFEST.json / MANIFEST.sig / SHA256SUMS for sysupgrade-tar artifacts.
    """
    key_info = verify_pubkey_against_registry(
        trusted_pubkey_pem, allow_fixture_pubkey=allow_fixture_pubkey
    )
    src = Path(str(entry["artifact_path"]))
    if src.is_symlink() or not src.is_file():
        raise QualificationError("admission", f"candidate artifact missing or symlink: {src}")

    expected_sha = str(entry["sha256"]).lower()
    if not SHA256_RE.fullmatch(expected_sha):
        raise QualificationError("admission", f"invalid expected sha256: {expected_sha!r}")

    staging_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(staging_dir, 0o700)
    staged_artifact = staging_dir / f"candidate-{src.name}"
    if staged_artifact.exists():
        raise QualificationError("admission", f"staging path already exists (requires fresh attempt dir): {staged_artifact}")
    shutil.copyfile(src, staged_artifact)
    os.chmod(staged_artifact, 0o400)

    actual_size = staged_artifact.stat().st_size
    expected_size = entry.get("size")
    if expected_size is not None:
        if type(expected_size) is not int or actual_size != expected_size:
            raise QualificationError(
                "admission",
                f"candidate byte size mismatch: expected {expected_size}, got {actual_size}",
            )
    actual_sha = sha256_file(staged_artifact)
    if actual_sha != expected_sha:
        raise QualificationError(
            "admission",
            f"candidate SHA-256 mismatch: expected {expected_sha}, got {actual_sha}",
        )

    sig_path_raw = entry.get("sig_path")
    sig_path = Path(sig_path_raw) if sig_path_raw else Path(str(src) + ".sig")
    detached_sig_sha: Optional[str] = None
    if require_detached_sig or sig_path.exists():
        if not sig_path.is_file() or sig_path.is_symlink():
            raise QualificationError("signature", f"missing detached artifact signature: {sig_path}")
        staged_sig = staging_dir / f"candidate-{sig_path.name}"
        shutil.copyfile(sig_path, staged_sig)
        os.chmod(staged_sig, 0o400)
        verify_ed25519_signature(staged_artifact, staged_sig, trusted_pubkey_pem)
        detached_sig_sha = sha256_file(staged_sig)

    kind = entry.get("artifact_kind", "sysupgrade-tar")
    tar_check: Optional[dict[str, Any]] = None
    if kind in ("sysupgrade-tar", "aml-tar") and entry.get("verify_inner_tar", True):
        tar_check = verify_sysupgrade_tar_inner(
            staged_artifact,
            trusted_pubkey_pem,
            str(entry["board_target"]),
            verify_script=verify_tar_script,
        )

    return {
        "staged_path": str(staged_artifact),
        "source_name": src.name,
        "artifact_kind": kind,
        "size": actual_size,
        "sha256": actual_sha,
        "detached_sig_sha256": detached_sig_sha,
        "trust_key": key_info,
        "inner_tar_verified": tar_check is not None,
    }


def verify_padded_sd_copy(padded_path: Path, expected_prefix_len: int, expected_prefix_sha256: str) -> dict[str, Any]:
    """Verify a power-of-2 padded SD copy preserves the exact candidate prefix."""
    actual_prefix_sha = sha256_prefix(padded_path, expected_prefix_len)
    if actual_prefix_sha != expected_prefix_sha256:
        raise QualificationError(
            "sd-prefix",
            f"padded copy prefix SHA-256 mismatch: expected {expected_prefix_sha256}, got {actual_prefix_sha}",
        )
    padded_size = padded_path.stat().st_size
    if padded_size < expected_prefix_len:
        raise QualificationError("sd-prefix", "padded copy shorter than source")
    # Ensure trailing padding bytes are zeroed (no foreign data appended)
    if padded_size > expected_prefix_len:
        with padded_path.open("rb") as fh:
            fh.seek(expected_prefix_len)
            while True:
                chunk = fh.read(1 << 20)
                if not chunk:
                    break
                if any(chunk):
                    raise QualificationError("sd-prefix", "non-zero trailing bytes past candidate prefix")
    return {
        "padded_size": padded_size,
        "prefix_size": expected_prefix_len,
        "prefix_sha256": actual_prefix_sha,
    }


# ---------------------------------------------------------------------------
# Serial probe framing, HTTP status & /proc/<pid>/status RSS validation
# ---------------------------------------------------------------------------

def parse_proc_status_memory(text: str) -> dict[str, int]:
    """Parse VmRSS and optional VmHWM (in KiB) from /proc/<pid>/status."""
    rss_m = re.search(r"(?m)^VmRSS:\s*(\d+)\s*kB\s*$", text)
    if not rss_m:
        raise QualificationError("memory", "missing VmRSS in /proc/<pid>/status")
    rss_kib = int(rss_m.group(1))
    if rss_kib <= 0:
        raise QualificationError("memory", f"non-positive VmRSS: {rss_kib} KiB")
    out: dict[str, int] = {"vm_rss_kib": rss_kib}
    hwm_m = re.search(r"(?m)^VmHWM:\s*(\d+)\s*kB\s*$", text)
    if hwm_m:
        hwm_kib = int(hwm_m.group(1))
        if hwm_kib > 0:
            out["vm_hwm_kib"] = hwm_kib
    return out


def validate_http_status_response(raw_http: str) -> dict[str, Any]:
    """Validate an in-guest loopback HTTP response from /api/status.

    Accepts either full HTTP wire output (status line + headers + JSON body) or
    explicit `HTTP_STATUS=<code>` framed with the JSON body, while rejecting
    command echoes, HTTP != 200, non-JSON bodies, and unrelated 200 responses.
    """
    text = raw_http.replace("\r\n", "\n").strip()
    if not text:
        raise QualificationError("http", "empty /api/status response")

    status_code: Optional[int] = None
    body_text = ""

    m_http = re.search(r"(?m)^HTTP/1\.[01]\s+(\d{3})\b[^\n]*$", text)
    if m_http:
        status_code = int(m_http.group(1))
        # Split headers from body at first blank line after status line
        after_status = text[m_http.end():]
        if "\n\n" in after_status:
            body_text = after_status.split("\n\n", 1)[1].strip()
        else:
            # Handle wget -S style where headers are indented and JSON follows
            brace = after_status.find("{")
            body_text = after_status[brace:].strip() if brace >= 0 else ""
    else:
        m_tag = re.search(r"(?m)^HTTP_STATUS\t(\d{3})$", text)
        if m_tag:
            status_code = int(m_tag.group(1))
            after = text[m_tag.end():].strip()
            brace = after.find("{")
            body_text = after[brace:].strip() if brace >= 0 else ""

    if status_code is None:
        raise QualificationError("http", "missing HTTP status line in /api/status observation")
    if status_code != 200:
        raise QualificationError("http", f"/api/status returned HTTP {status_code}, expected 200")
    if not body_text:
        raise QualificationError("http", "/api/status HTTP 200 had empty body")

    try:
        payload = json.loads(body_text)
    except json.JSONDecodeError as exc:
        raise QualificationError("http", f"/api/status body is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict) or not payload:
        raise QualificationError("http", "/api/status JSON payload must be a non-empty object")

    matched_keys = sorted(set(payload.keys()) & STATUS_JSON_MARKERS)
    if not matched_keys:
        raise QualificationError(
            "http",
            f"unrelated HTTP 200 JSON payload lacks dcentrald status fields: keys={sorted(payload.keys())}",
        )
    return {
        "http_status": status_code,
        "matched_status_keys": matched_keys,
        "body_sha256": sha256_bytes(body_text.encode("utf-8")),
        "payload": payload,
    }


def extract_framed_probe_blocks(transcript: str, nonce: str) -> dict[str, str]:
    """Extract executed probe blocks framed by TAB-separated nonce markers.

    Command lines echoed by the guest TTY carry literal `\\t` (backslash+t),
    never an actual TAB byte, so only executed guest output matches.
    """
    pattern = re.compile(
        rf"(?m)^WP40_BEGIN\t{re.escape(nonce)}\t([A-Za-z0-9_.-]+)\n"
        rf"(.*?)"
        rf"^WP40_END\t{re.escape(nonce)}\t\1$",
        re.S,
    )
    blocks: dict[str, str] = {}
    for match in pattern.finditer(transcript.replace("\r\n", "\n")):
        name = match.group(1)
        body = match.group(2)
        blocks[name] = body
    return blocks


def evaluate_guest_observation(
    obs: Mapping[str, Any],
    *,
    expected_elf_sha256: str,
    rss_budget_kib: Any,
    expected_board_target: Optional[str] = None,
    require_service_startup: bool = False,
) -> dict[str, Any]:
    """Independently evaluate live guest boot, daemon, HTTP 200, and RSS evidence.

    Raises QualificationError on any missing, forged, timed-out, or out-of-budget
    observation. Passing requires:
      - real init/boot progress (never prompt-only)
      - no forced timeout after favorable markers
      - clean process/emulator stop
      - non-empty daemon-originated log line
      - live daemon PID > 1 with identical (pid, start_ticks) before and after
        the HTTP /api/status and /proc/<pid>/status samples
      - /proc/<pid>/exe SHA-256 == expected_elf_sha256
      - loopback /api/status HTTP 200 with real dcentrald JSON status payload
      - positive numeric rss_budget_kib and positive VmRSS samples with
        max(VmRSS) <= rss_budget_kib (exact ceiling passes; +1 KiB fails)
    """
    if not SHA256_RE.fullmatch(str(expected_elf_sha256 or "").lower()):
        raise QualificationError("observation", "expected_elf_sha256 must be a 64-hex SHA-256")
    expected_elf = expected_elf_sha256.lower()

    if type(rss_budget_kib) is not int or rss_budget_kib <= 0:
        raise QualificationError("budget", f"positive integer rss_budget_kib required, got {rss_budget_kib!r}")

    if obs.get("timed_out") is True:
        raise QualificationError("timeout", "session hit forced timeout (favorable markers cannot override timeout)")

    if obs.get("echo_only") is True:
        raise QualificationError("probe", "probe output came only from command echo, not guest execution")

    # Boot milestones: prompt-only cannot pass
    if obs.get("boot_complete") is not True:
        raise QualificationError("boot", "init did not reach real boot completion")
    if obs.get("prompt_only") is True:
        raise QualificationError("boot", "prompt-only shell fallback cannot satisfy release boot qualification")
    if not obs.get("init_progress"):
        raise QualificationError("boot", "missing real init progress evidence")

    if expected_board_target:
        observed_board = obs.get("board_target_observed")
        if observed_board != expected_board_target:
            raise QualificationError(
                "board",
                f"observed board_target {observed_board!r} != expected {expected_board_target!r}",
            )

    if require_service_startup and obs.get("daemon_launch_mode") == "manual_diagnostic":
        raise QualificationError(
            "service",
            "manual diagnostic daemon launch cannot qualify an expected init-service startup route",
        )

    daemon_lines = obs.get("daemon_log_lines") or []
    if not isinstance(daemon_lines, list) or not any(isinstance(x, str) and x.strip() for x in daemon_lines):
        raise QualificationError("daemon", "missing daemon-originated log line")

    # Live PID and same-lifetime identity check across exe-hash, HTTP, and RSS probes
    pid_before = obs.get("daemon_pid_before")
    pid_after = obs.get("daemon_pid_after")
    start_before = obs.get("daemon_start_ticks_before")
    start_after = obs.get("daemon_start_ticks_after")
    if type(pid_before) is not int or pid_before <= 1:
        raise QualificationError("daemon-pid", f"missing or invalid live daemon PID: {pid_before!r}")
    if pid_after != pid_before:
        raise QualificationError(
            "daemon-pid",
            f"daemon died or was replaced during probe window (before={pid_before}, after={pid_after})",
        )
    if type(start_before) is not int or start_before <= 0 or start_after != start_before:
        raise QualificationError(
            "daemon-pid",
            f"daemon start_ticks missing or changed (PID reuse detected: {start_before!r} -> {start_after!r})",
        )

    exe_sha = str(obs.get("daemon_exe_sha256") or "").lower()
    if not SHA256_RE.fullmatch(exe_sha) or exe_sha != expected_elf:
        raise QualificationError(
            "daemon-elf",
            f"running /proc/{pid_before}/exe SHA-256 mismatch: expected {expected_elf}, got {exe_sha!r}",
        )

    # Loopback /api/status HTTP 200 verification
    raw_http = obs.get("http_raw")
    if isinstance(raw_http, str):
        http_info = validate_http_status_response(raw_http)
    else:
        raise QualificationError("http", "missing raw loopback /api/status response")

    # Memory /proc/<pid>/status samples
    raw_samples = obs.get("proc_status_samples")
    parsed_rss: list[int] = []
    parsed_hwm: list[int] = []
    if isinstance(raw_samples, list) and raw_samples:
        for sample in raw_samples:
            if isinstance(sample, str):
                mem = parse_proc_status_memory(sample)
                parsed_rss.append(mem["vm_rss_kib"])
                if "vm_hwm_kib" in mem:
                    parsed_hwm.append(mem["vm_hwm_kib"])
            elif isinstance(sample, Mapping):
                val = sample.get("vm_rss_kib")
                if type(val) is not int or val <= 0:
                    raise QualificationError("memory", f"invalid VmRSS sample: {sample!r}")
                parsed_rss.append(val)
                hwm = sample.get("vm_hwm_kib")
                if type(hwm) is int and hwm > 0:
                    parsed_hwm.append(hwm)
            else:
                raise QualificationError("memory", f"invalid memory sample type: {type(sample).__name__}")
    else:
        raise QualificationError("memory", "missing /proc/<pid>/status VmRSS samples")

    max_rss_kib = max(parsed_rss)
    max_hwm_kib = max(parsed_hwm) if parsed_hwm else None
    if max_rss_kib > rss_budget_kib:
        raise QualificationError(
            "budget",
            f"measured max VmRSS {max_rss_kib} KiB exceeds budget {rss_budget_kib} KiB",
        )

    # Shutdown / child exit status
    qemu_rc = obs.get("qemu_rc")
    if qemu_rc is not None and qemu_rc != 0:
        raise QualificationError("shutdown", f"emulator exited nonzero (rc={qemu_rc})")
    if obs.get("clean_stop") is False:
        raise QualificationError("shutdown", "guest/emulator did not record clean stop")

    return {
        "verdict": "PASS",
        "daemon": "dcentrald",
        "boot_completed": True,
        "daemon_pid": pid_before,
        "daemon_start_ticks": start_before,
        "daemon_exe_sha256": exe_sha,
        "daemon_launch_mode": obs.get("daemon_launch_mode", "init_service"),
        "http_status": http_info["http_status"],
        "http_body_sha256": http_info["body_sha256"],
        "http_status_keys": http_info["matched_status_keys"],
        "rss_samples_kib": parsed_rss,
        "rss_kib": max_rss_kib,
        "max_rss_kib": max_rss_kib,
        "vm_hwm_kib": max_hwm_kib,
        "rss_budget_kib": rss_budget_kib,
        "rss_unit": "KiB",
    }


# ---------------------------------------------------------------------------
# Receipt serialization, RG-15 index & coverage reconciliation
# ---------------------------------------------------------------------------

def build_tuple_qualification_receipt(
    *,
    entry: Mapping[str, Any],
    attempt_id: str,
    attempt_dir: Path,
    run_root: Optional[Path] = None,
    admission: Optional[Mapping[str, Any]],
    evaluation: Optional[Mapping[str, Any]],
    evidence_files: Sequence[Path],
    adapter: str,
    verdict: str,
    failure_stage: Optional[str] = None,
    failure_reason: Optional[str] = None,
    first_missing_milestone: Optional[str] = None,
    extra: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Build one class-S per-tuple QUALIFICATION.json compatible with RG-15."""
    ev_root = run_root if run_root is not None else attempt_dir
    refs = [evidence_ref(ev_root, p) for p in evidence_files]
    receipt: dict[str, Any] = {
        "profile": "dcentos-release-observation/v1",
        "schema": "dcentos-wp40-qualification/v1",
        "gate": 15,
        "evidence_class": "S",
        "generated_at": utc_now_iso(),
        "source_commit": entry["source_commit"],
        "rc": entry.get("rc", ""),
        "tuple_id": entry.get("tuple_id") or tuple_slug(entry),
        "board_target": entry["board_target"],
        "starting_firmware": entry["starting_firmware"],
        "route_kind": entry["route_kind"],
        "sha256": entry["sha256"],
        "channel": entry.get("channel"),
        "adapter": adapter,
        "attempt_id": attempt_id,
        "verdict": verdict,
        "failure_stage": failure_stage,
        "failure_reason": failure_reason,
        "first_missing_milestone": first_missing_milestone,
        "admission": dict(admission) if admission else None,
        "evidence": refs,
    }
    if entry.get("revision") is not None:
        receipt["revision"] = entry["revision"]
    if evaluation:
        receipt.update({
            "daemon": evaluation["daemon"],
            "boot_completed": evaluation["boot_completed"],
            "daemon_pid": evaluation["daemon_pid"],
            "daemon_start_ticks": evaluation["daemon_start_ticks"],
            "daemon_exe_sha256": evaluation["daemon_exe_sha256"],
            "daemon_launch_mode": evaluation["daemon_launch_mode"],
            "http_status": evaluation["http_status"],
            "http_body_sha256": evaluation["http_body_sha256"],
            "rss_kib": evaluation["rss_kib"],
            "rss_samples_kib": evaluation["rss_samples_kib"],
            "vm_hwm_kib": evaluation["vm_hwm_kib"],
            "rss_budget_kib": evaluation["rss_budget_kib"],
            "rss_unit": "KiB",
        })
    else:
        receipt.update({
            "daemon": "dcentrald",
            "boot_completed": False,
            "http_status": None,
            "rss_kib": None,
            "rss_budget_kib": entry.get("rss_budget_kib"),
            "rss_unit": "KiB",
        })
    if extra:
        receipt.update(dict(extra))
    return receipt


def publish_attempt_receipt(
    attempt_dir: Path,
    receipt: Mapping[str, Any],
    evidence_files: Sequence[Path],
) -> Path:
    """Write QUALIFICATION.json and SOURCE.sha256 atomically inside attempt_dir."""
    q_path = attempt_dir / "QUALIFICATION.json"
    atomic_write_json(q_path, receipt)
    write_source_sha256(attempt_dir, [*evidence_files, q_path])
    return q_path


def reconcile_coverage(
    requested_tuples: Sequence[Mapping[str, Any]],
    receipts_by_path: Sequence[tuple[Path, Mapping[str, Any]]],
    *,
    expected_source_commit: str,
    expected_rc: str,
    channels_rows: Optional[Sequence[Mapping[str, Any]]] = None,
) -> dict[str, Any]:
    """Reconcile requested tuples against collected receipts (rejecting swaps/dupes/stale rc)."""
    expected_by_key: dict[tuple[str, ...], Mapping[str, Any]] = {}
    for row in requested_tuples:
        key = tuple_key(row)
        if key in expected_by_key:
            raise QualificationError("coverage", f"duplicate requested tuple: {key}")
        expected_by_key[key] = row

    if channels_rows is not None:
        channel_keys = {
            tuple_key(r)
            for r in channels_rows
            if r.get("channel") in ("beta", "experimental") and r.get("dcent_image") is not False
        }
        missing_from_inputs = sorted(channel_keys - set(expected_by_key.keys()))
        if missing_from_inputs:
            raise QualificationError(
                "coverage",
                f"CHANNELS.json contains E/B tuples dropped from INPUTS.json: {missing_from_inputs}",
            )

    observed_by_key: dict[tuple[str, ...], dict[str, Any]] = {}
    errors: list[str] = []
    failed_attempts: list[dict[str, Any]] = []

    for rpath, doc in receipts_by_path:
        try:
            key = tuple_key(doc)
        except QualificationError as exc:
            errors.append(f"{rpath}: {exc}")
            continue
        if key not in expected_by_key:
            errors.append(f"{rpath}: receipt for unexpected/swapped tuple {key}")
            continue
        if doc.get("source_commit") != expected_source_commit:
            errors.append(f"{rpath}: stale source_commit {doc.get('source_commit')!r}")
            continue
        if doc.get("rc") != expected_rc:
            errors.append(f"{rpath}: stale rc {doc.get('rc')!r} != {expected_rc!r}")
            continue
        adapter = doc.get("adapter")
        if adapter not in DECLARED_ADAPTERS:
            errors.append(f"{rpath}: undeclared adapter {adapter!r}")
            continue
        expected_row = expected_by_key[key]
        if expected_row.get("adapter") and adapter != expected_row["adapter"]:
            errors.append(f"{rpath}: adapter mismatch {adapter!r} != {expected_row['adapter']!r}")
            continue
        if key in observed_by_key:
            errors.append(f"{rpath}: duplicate receipt for tuple {key}")
            continue
        entry_summary = {
            "tuple_id": expected_row.get("tuple_id") or tuple_slug(expected_row),
            "board_target": key[0],
            "starting_firmware": key[1],
            "route_kind": key[2],
            "sha256": key[3],
            "adapter": adapter,
            "verdict": doc.get("verdict"),
            "failure_stage": doc.get("failure_stage"),
            "failure_reason": doc.get("failure_reason"),
            "receipt_path": str(rpath),
        }
        observed_by_key[key] = entry_summary
        if doc.get("verdict") != "PASS":
            failed_attempts.append(entry_summary)

    missing = [
        tuple_slug(expected_by_key[k])
        for k in sorted(set(expected_by_key.keys()) - set(observed_by_key.keys()))
    ]
    if missing:
        errors.append(f"missing tuple receipts: {missing}")

    all_passed = not errors and not failed_attempts and len(observed_by_key) == len(expected_by_key)
    return {
        "schema": "dcentos-wp40-coverage/v1",
        "generated_at": utc_now_iso(),
        "source_commit": expected_source_commit,
        "rc": expected_rc,
        "requested_count": len(expected_by_key),
        "observed_count": len(observed_by_key),
        "passed_count": sum(1 for v in observed_by_key.values() if v["verdict"] == "PASS"),
        "failed_count": len(failed_attempts),
        "missing_tuples": missing,
        "errors": errors,
        "failed_attempts": failed_attempts,
        "tuples": list(observed_by_key.values()),
        "verdict": "PASS" if all_passed else "FAIL",
    }


def write_rg15_index(
    out_root: Path,
    *,
    source_commit: str,
    channels_sha256: str,
    receipt_paths: Sequence[tuple[Mapping[str, Any], Path]],
) -> Path:
    """Emit $ML/WP-40/RG-15.json matching check_release_gates.py --rg 15."""
    records = []
    for row, proof_path in receipt_paths:
        rel = confined_relpath(out_root, proof_path)
        rec = {
            "board_target": row["board_target"],
            "starting_firmware": row["starting_firmware"],
            "route_kind": row["route_kind"],
            "sha256": row["sha256"],
            "file": rel,
            "proof_sha256": sha256_file(proof_path),
        }
        if row.get("revision") is not None:
            rec["revision"] = row["revision"]
        records.append(rec)
    index = {
        "profile": "dcentos-release-observations/v1",
        "gate": 15,
        "source_commit": source_commit,
        "channels_sha256": channels_sha256,
        "receipts": records,
    }
    out = out_root / "RG-15.json"
    atomic_write_json(out, index)
    return out


def verify_prep_inputs(prep: Mapping[str, Any], sku_dir: Path) -> None:
    """Re-verify every boot input recorded in prep.json before launching QEMU."""
    if prep.get("status") != "PREP_OK":
        raise QualificationError("prep", f"prep.json status is not PREP_OK: {prep.get('status')!r}")
    for key, digest_key in (
        ("kernel", "kernel_sha256"),
        ("dtb", "dtb_pruned_sha256"),
        ("initrd", "initrd_sha256"),
    ):
        fname = prep.get(key)
        if not fname:
            if key in ("kernel", "dtb"):
                raise QualificationError("prep", f"prep.json missing required {key}")
            continue
        p = sku_dir / str(fname)
        if not p.is_file() or p.is_symlink():
            raise QualificationError("prep", f"prepared {key} missing or symlink: {p}")
        want = prep.get(digest_key)
        if want:
            got = sha256_file(p)
            if got != want:
                raise QualificationError(
                    "prep", f"prepared {key} modified after prep: expected {want}, got {got}"
                )
    sd_name = prep.get("sd")
    if not sd_name:
        raise QualificationError("prep", "prep.json missing sd image")
    sd_path = sku_dir / str(sd_name)
    if not sd_path.is_file() or sd_path.is_symlink():
        raise QualificationError("prep", f"prepared SD missing or symlink: {sd_path}")
    prefix_sz = prep.get("sd_prefix_size")
    prefix_sha = prep.get("sd_prefix_sha256")
    if prefix_sz and prefix_sha:
        verify_padded_sd_copy(sd_path, int(prefix_sz), str(prefix_sha))


def parse_transcript_observations(
    transcript: str,
    *,
    nonce: Optional[str] = None,
    qemu_rc: Optional[int] = 0,
    timed_out: bool = False,
    clean_stop: bool = True,
) -> dict[str, Any]:
    """Extract structured boot, daemon, HTTP, and RSS observations from raw transcript."""
    text = transcript.replace("\r\n", "\n")
    lines = text.splitlines()

    def _non_echo_lines(pat: str, flags: int = 0) -> list[str]:
        out = []
        for ln in lines:
            stripped = ln.strip()
            if not stripped:
                continue
            if stripped.startswith(("echo ", "printf ", "grep ", "cat ", "sha256sum ", "wget ", "timeout ")):
                continue
            if "# " in ln[:24] and any(tok in ln for tok in ("echo ", "printf ", "WP40_BEGIN")):
                continue
            if re.search(pat, ln, flags):
                out.append(stripped)
        return out

    init_progress = _non_echo_lines(
        r"(DCENTos Init|Starting init|Boot complete|External-media safety gate|"
        r"Hardware-session admission|VFS: Mounted root)"
    )
    boot_complete = bool(_non_echo_lines(r"Boot complete"))
    prompt_only = (not boot_complete) and bool(re.search(r"(?m)(?:^|\s)#\s*$", text))

    obs: dict[str, Any] = {
        "boot_complete": boot_complete,
        "prompt_only": prompt_only,
        "init_progress": init_progress,
        "board_target_observed": None,
        "daemon_launch_mode": "init_service",
        "daemon_log_lines": [],
        "daemon_pid_before": None,
        "daemon_start_ticks_before": None,
        "daemon_pid_after": None,
        "daemon_start_ticks_after": None,
        "daemon_exe_sha256": None,
        "http_raw": None,
        "proc_status_samples": [],
        "qemu_rc": qemu_rc,
        "timed_out": timed_out,
        "clean_stop": clean_stop,
        "echo_only": False,
    }

    blocks = extract_framed_probe_blocks(text, nonce) if nonce else {}
    if nonce and not blocks:
        if f"WP40_BEGIN\\t{nonce}" in text or f"WP40_BEGIN {nonce}" in text:
            obs["echo_only"] = True
        return obs

    if "board_target" in blocks:
        for ln in blocks["board_target"].splitlines():
            s = ln.strip()
            if s and not s.startswith("cat:"):
                obs["board_target_observed"] = s
                break

    if "launch_mode" in blocks:
        mode = blocks["launch_mode"].strip()
        if mode in ("init_service", "manual_diagnostic"):
            obs["daemon_launch_mode"] = mode

    def _pid_stat(body: str) -> tuple[Optional[int], Optional[int]]:
        for raw_line in body.splitlines():
            m = re.fullmatch(r"PID\t(\d+)\tSTART\t(\d+)", raw_line.strip())
            if m:
                return int(m.group(1)), int(m.group(2))
        return None, None

    if "pid_before" in blocks:
        obs["daemon_pid_before"], obs["daemon_start_ticks_before"] = _pid_stat(blocks["pid_before"])
    if "pid_after" in blocks:
        obs["daemon_pid_after"], obs["daemon_start_ticks_after"] = _pid_stat(blocks["pid_after"])
    if "exe_sha256" in blocks:
        for raw_line in blocks["exe_sha256"].splitlines():
            m = re.search(r"(?i)\b([0-9a-f]{64})\b", raw_line.strip())
            if m:
                obs["daemon_exe_sha256"] = m.group(1).lower()
                break

    if "http_status" in blocks:
        obs["http_raw"] = blocks["http_status"].strip()

    samples: list[str] = []
    for key in sorted(blocks.keys()):
        if key == "proc_status" or key.startswith("proc_status_"):
            body = blocks[key].strip()
            if body:
                samples.append(body)
    obs["proc_status_samples"] = samples

    if "daemon_log" in blocks:
        obs["daemon_log_lines"] = [
            ln.strip() for ln in blocks["daemon_log"].splitlines() if ln.strip()
        ]
    else:
        obs["daemon_log_lines"] = _non_echo_lines(
            r"(dcentrald\s+v?0\.|BoardDesc|VerifiedRuntimeImage|HTTP.*8080|INFO\s+dcentrald)"
        )

    return obs


def evaluate_session_result(
    obs: Mapping[str, Any],
    *,
    expected_elf_sha256: str,
    rss_budget_kib: Any,
    expected_board_target: Optional[str] = None,
    require_service_startup: bool = False,
) -> dict[str, Any]:
    """Evaluate observations and return structured verdict dict (never raises)."""
    try:
        ev = evaluate_guest_observation(
            obs,
            expected_elf_sha256=expected_elf_sha256,
            rss_budget_kib=rss_budget_kib,
            expected_board_target=expected_board_target,
            require_service_startup=require_service_startup,
        )
        return {
            "verdict": "PASS",
            "failure_stage": None,
            "failure_reason": None,
            "evaluation": ev,
        }
    except QualificationError as exc:
        return {
            "verdict": "FAIL",
            "failure_stage": exc.stage,
            "failure_reason": exc.message,
            "evaluation": None,
        }


# ---------------------------------------------------------------------------
# Host-wide QEMU lock helper
# ---------------------------------------------------------------------------

@contextmanager
def qemu_host_lock(lock_path: Path = DEFAULT_QEMU_LOCK, timeout_s: float = 3600.0):
    """Acquire the host-wide exclusive QEMU lock with bounded wait."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    deadline = time.monotonic() + timeout_s
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise QualificationError("lock", f"timed out waiting for QEMU lock {lock_path}")
                time.sleep(0.25)
        yield lock_path
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
