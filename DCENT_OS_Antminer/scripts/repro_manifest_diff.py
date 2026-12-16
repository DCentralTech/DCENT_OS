#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""WP-33 / RG-07 Reproducible Double-Build Manifest & Structural Diff Attestation.

Compares ``repro-a`` vs ``repro-b`` output directories (ELFs, tars, squashfs,
SD images, manifests) without requiring ``diffoscope``, using:
  - exact SHA-256 and byte-length comparison,
  - pure-Python ``tree_inventory()`` tar member metadata + payload SHA-256 diff,
  - ``unsquashfs -s`` / ``unsquashfs -l`` superblock and tree diff for squashfs
    and MBR partition-2 squashfs inside SD ``.img`` files,
  - ``readelf -h`` / ``readelf -S`` section summary for differing ELFs.

Emits ``REPRO-ATTESTATION.json`` with ``verdict`` in
``("identical", "explained", "mismatch")`` matching RG-07.

Usage:
    repro_manifest_diff.py --a <REPRO_A_DIR> --b <REPRO_B_DIR>
        [--json [OUT.json]] [--out OUT.json] [--allowlist EXPLAINED.json] [--freeze OID]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile

SCHEMA = "dcentos-wp33-repro-attestation/v1"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_inventory(archive: Path) -> dict[str, dict]:
    """Build deterministic member inventory for a tar archive without extracting to disk."""
    inv: dict[str, dict] = {}
    with tarfile.open(archive, "r:*") as tf:
        for m in tf:
            name = m.name.removeprefix("./").rstrip("/")
            if name in ("", ".") and m.isdir():
                name = "."
            if not name or name.startswith("/") or ".." in PurePosixPath(name).parts:
                raise ValueError(f"noncanonical tar member: {m.name!r}")
            content_sha = None
            if m.isfile():
                extracted = tf.extractfile(m)
                if extracted is not None:
                    with extracted:
                        h = hashlib.sha256()
                        for chunk in iter(lambda: extracted.read(1024 * 1024), b""):
                            h.update(chunk)
                        content_sha = h.hexdigest()
            inv[name] = {
                "type": m.type.decode("ascii", "replace") if isinstance(m.type, bytes) else str(m.type),
                "mode": oct(m.mode),
                "uid": m.uid,
                "gid": m.gid,
                "size": m.size,
                "linkname": m.linkname,
                "mtime": m.mtime,
                "content_sha256": content_sha,
            }
    return inv


def _diff_tar(path_a: Path, path_b: Path) -> dict:
    inv_a = tree_inventory(path_a)
    inv_b = tree_inventory(path_b)
    only_a = sorted(set(inv_a) - set(inv_b))
    only_b = sorted(set(inv_b) - set(inv_a))
    payload_diffs: list[str] = []
    metadata_diffs: list[dict] = []
    for name in sorted(set(inv_a) & set(inv_b)):
        a, b = inv_a[name], inv_b[name]
        if a == b:
            continue
        if a["content_sha256"] != b["content_sha256"] or a["type"] != b["type"] or a["linkname"] != b["linkname"]:
            payload_diffs.append(name)
        else:
            changed_fields = [k for k in a if a[k] != b[k]]
            metadata_diffs.append({"member": name, "fields": changed_fields, "a_mtime": a["mtime"], "b_mtime": b["mtime"]})

    if not only_a and not only_b and not payload_diffs and metadata_diffs:
        diff_kind = "tar_metadata_only"
    elif not only_a and not only_b and not payload_diffs and not metadata_diffs:
        diff_kind = "tar_container_header_only"
    else:
        diff_kind = "tar_content_diff"

    return {
        "diff_kind": diff_kind,
        "only_in_a": only_a[:50],
        "only_in_b": only_b[:50],
        "payload_diffs": payload_diffs[:50],
        "metadata_diffs": metadata_diffs[:50],
    }


def _unsquashfs_summary(path: Path) -> tuple[dict, list[str]]:
    if shutil.which("unsquashfs"):
        try:
            s = subprocess.run(["unsquashfs", "-s", str(path)], capture_output=True, text=True, check=False)
            l = subprocess.run(["unsquashfs", "-l", str(path)], capture_output=True, text=True, check=False)
            if s.returncode == 0 and l.returncode == 0:
                meta: dict[str, str] = {}
                for line in s.stdout.splitlines():
                    if line.startswith(("Compression ", "Block size ", "Creation or last append time ", "Number of inodes ")):
                        parts = line.split(None, 2)
                        meta[parts[0]] = line
                listing = sorted(
                    ln.removeprefix("squashfs-root/").lstrip("/")
                    for ln in l.stdout.splitlines()
                    if ln.startswith("squashfs-root/")
                )
                return meta, listing
        except OSError:
            pass
    # Pure-Python SquashfsFiles fallback when unsquashfs is absent or sandbox-confined.
    tb_src = str(Path(__file__).resolve().parents[2] / "dcent-toolbox/src")
    if tb_src not in sys.path:
        sys.path.insert(0, tb_src)
    try:
        from dcent_toolbox.core.squashfs_files import SquashfsFiles
        raw = path.read_bytes()
        if len(raw) >= 96 and raw[:4] == b"hsqs":
            used = struct.unpack_from("<Q", raw, 40)[0]
            if 96 <= used <= len(raw):
                raw = raw[:used]
        fs = SquashfsFiles(raw)
        inv = fs.inventory()
        comp_map = {1: "gzip", 4: "xz"}
        meta = {
            "Compression": f"Compression {comp_map.get(fs.compressor, fs.compressor)}",
            "Block": f"Block size {fs.block_size}",
            "Number": f"Number of inodes {fs.inode_count}",
        }
        listing = sorted(k for k in inv if k)
        return meta, listing
    except Exception as exc:
        return {"error": f"squashfs inspection unavailable: {exc}"}, []


def _diff_squashfs(path_a: Path, path_b: Path) -> dict:
    meta_a, list_a = _unsquashfs_summary(path_a)
    meta_b, list_b = _unsquashfs_summary(path_b)
    only_a = sorted(set(list_a) - set(list_b))
    only_b = sorted(set(list_b) - set(list_a))
    meta_diff = {k: {"a": meta_a.get(k), "b": meta_b.get(k)} for k in set(meta_a) | set(meta_b) if meta_a.get(k) != meta_b.get(k)}
    return {
        "diff_kind": "squashfs_diff",
        "superblock_diff": meta_diff,
        "only_in_a": only_a[:50],
        "only_in_b": only_b[:50],
        "member_count_a": len(list_a),
        "member_count_b": len(list_b),
    }


def _mbr_partition_hashes(img: Path) -> list[dict]:
    size = img.stat().st_size
    if size < 512:
        return []
    with img.open("rb") as fh:
        mbr = fh.read(512)
        if mbr[510:512] != b"\x55\xaa":
            return []
        parts = []
        for idx in range(4):
            _boot, _c1, ptype, _c2, lba, sectors = struct.unpack_from("<B3sB3sII", mbr, 446 + idx * 16)
            if not ptype or not sectors:
                continue
            start, length = lba * 512, sectors * 512
            if start + length > size:
                continue
            fh.seek(start)
            magic = fh.read(4)
            fh.seek(start)
            h = hashlib.sha256()
            rem = length
            while rem > 0:
                chunk = fh.read(min(rem, 1024 * 1024))
                if not chunk:
                    break
                h.update(chunk)
                rem -= len(chunk)
            parts.append({
                "partition": idx + 1,
                "type": hex(ptype),
                "start": start,
                "length": length,
                "magic": magic.hex(),
                "sha256": h.hexdigest(),
            })
        return parts


def _diff_sd_image(path_a: Path, path_b: Path) -> dict:
    parts_a = _mbr_partition_hashes(path_a)
    parts_b = _mbr_partition_hashes(path_b)
    diff_parts = []
    for pa, pb in zip(parts_a, parts_b):
        if pa != pb:
            entry = {"partition": pa["partition"], "a": pa, "b": pb}
            if pa.get("magic") == "68737173" and pb.get("magic") == "68737173":
                with tempfile.TemporaryDirectory(prefix="wp33-repro-sq-") as tmp:
                    sa = Path(tmp) / "a.sqfs"
                    sb = Path(tmp) / "b.sqfs"
                    for src, pinfo, dst in ((path_a, pa, sa), (path_b, pb, sb)):
                        with src.open("rb") as rf, dst.open("wb") as wf:
                            rf.seek(pinfo["start"])
                            rem = pinfo["length"]
                            while rem > 0:
                                chunk = rf.read(min(rem, 1024 * 1024))
                                if not chunk:
                                    break
                                wf.write(chunk)
                                rem -= len(chunk)
                    entry["squashfs_diff"] = _diff_squashfs(sa, sb)
            diff_parts.append(entry)
    return {
        "diff_kind": "sd_image_diff",
        "partition_count_a": len(parts_a),
        "partition_count_b": len(parts_b),
        "differing_partitions": diff_parts,
    }


def _first_diff_offset(path_a: Path, path_b: Path) -> int:
    offset = 0
    with path_a.open("rb") as fa, path_b.open("rb") as fb:
        while True:
            ba = fa.read(65536)
            bb = fb.read(65536)
            if ba != bb:
                for i, (x, y) in enumerate(zip(ba, bb)):
                    if x != y:
                        return offset + i
                return offset + min(len(ba), len(bb))
            if not ba:
                return -1
            offset += len(ba)


def _diff_generic(path_a: Path, path_b: Path) -> dict:
    with path_a.open("rb") as fa:
        head_a = fa.read(4)
    with path_b.open("rb") as fb:
        head_b = fb.read(4)
    info: dict = {
        "diff_kind": "elf_diff" if head_a == b"\x7fELF" and head_b == b"\x7fELF" else "binary_diff",
        "first_diff_offset": _first_diff_offset(path_a, path_b),
    }
    if info["diff_kind"] == "elf_diff" and shutil.which("readelf"):
        ra = subprocess.run(["readelf", "-S", "-W", str(path_a)], capture_output=True, text=True, check=False)
        rb = subprocess.run(["readelf", "-S", "-W", str(path_b)], capture_output=True, text=True, check=False)
        info["readelf_sections_equal"] = (ra.returncode == 0 and rb.returncode == 0 and ra.stdout == rb.stdout)
    return info


def _classify_diff(rel: str, path_a: Path, path_b: Path) -> dict:
    lower = rel.lower()
    if lower.endswith((".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz")):
        return _diff_tar(path_a, path_b)
    if lower.endswith((".squashfs", ".sqfs")):
        return _diff_squashfs(path_a, path_b)
    if lower.endswith(".img"):
        return _diff_sd_image(path_a, path_b)
    return _diff_generic(path_a, path_b)


def _load_allowlist(path: Path | None) -> dict[str, dict]:
    """Load explicitly reviewed non-determinism explanations.

    Format:
      {"entries": [{"path": "<rel>", "allowed_diff_kind": "tar_metadata_only",
                    "reviewer": "DCENT_QA", "rationale": "..."}]}
    """
    if path is None:
        return {}
    doc = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, dict] = {}
    for entry in doc.get("entries") or []:
        rel = entry.get("path")
        kind = entry.get("allowed_diff_kind")
        reviewer = entry.get("reviewer")
        rationale = entry.get("rationale")
        if not all(isinstance(x, str) and x.strip() for x in (rel, kind, reviewer, rationale)):
            raise ValueError(f"invalid allowlist entry: {entry!r}")
        out[rel] = {
            "allowed_diff_kind": kind,
            "reviewer": reviewer.strip(),
            "rationale": rationale.strip(),
        }
    return out


def _collect_files(root: Path) -> dict[str, Path]:
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    out: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        base = Path(dirpath)
        for fname in sorted(filenames):
            p = base / fname
            if p.is_symlink() or not p.is_file():
                continue
            out[p.relative_to(root).as_posix()] = p
    return out


def compare_builds(
    dir_a: Path,
    dir_b: Path,
    *,
    allowlist_path: Path | None = None,
    freeze_commit: str | None = None,
) -> dict:
    """Compare two build output directories and produce RG-07 REPRO-ATTESTATION.json."""
    if dir_a.resolve() == dir_b.resolve():
        raise ValueError("--a and --b must be distinct build directories")
    files_a = _collect_files(dir_a)
    files_b = _collect_files(dir_b)
    if not files_a or not files_b:
        raise ValueError("both --a and --b must contain at least one build artifact")

    allowlist = _load_allowlist(allowlist_path)
    all_rels = sorted(set(files_a) | set(files_b))
    rows: list[dict] = []
    identical_count = 0
    explained_count = 0
    mismatch_count = 0

    for rel in all_rels:
        pa = files_a.get(rel)
        pb = files_b.get(rel)
        if pa is None or pb is None:
            mismatch_count += 1
            rows.append({
                "path": rel,
                "status": "mismatch",
                "reason": "missing_in_b" if pb is None else "missing_in_a",
                "sha256_a": _sha256_file(pa) if pa else None,
                "sha256_b": _sha256_file(pb) if pb else None,
            })
            continue
        sha_a = _sha256_file(pa)
        sha_b = _sha256_file(pb)
        size_a = pa.stat().st_size
        size_b = pb.stat().st_size
        if sha_a == sha_b and size_a == size_b:
            identical_count += 1
            rows.append({
                "path": rel,
                "status": "identical",
                "size": size_a,
                "sha256": sha_a,
            })
            continue

        detail = _classify_diff(rel, pa, pb)
        rule = allowlist.get(rel)
        if rule and rule["allowed_diff_kind"] == detail.get("diff_kind"):
            explained_count += 1
            rows.append({
                "path": rel,
                "status": "explained",
                "size_a": size_a,
                "size_b": size_b,
                "sha256_a": sha_a,
                "sha256_b": sha_b,
                "diff": detail,
                "explanation": rule,
            })
        else:
            mismatch_count += 1
            rows.append({
                "path": rel,
                "status": "mismatch",
                "size_a": size_a,
                "size_b": size_b,
                "sha256_a": sha_a,
                "sha256_b": sha_b,
                "diff": detail,
            })

    if mismatch_count > 0:
        verdict = "mismatch"
    elif explained_count > 0:
        verdict = "explained"
    else:
        verdict = "identical"

    return {
        "schema": SCHEMA,
        "verdict": verdict,
        "freeze_commit": freeze_commit,
        "build_a": str(dir_a.resolve()),
        "build_b": str(dir_b.resolve()),
        "file_count": len(all_rels),
        "identical_count": identical_count,
        "explained_count": explained_count,
        "mismatch_count": mismatch_count,
        "files": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--a", required=True, type=Path, help="repro-a output directory")
    parser.add_argument("--b", required=True, type=Path, help="repro-b output directory")
    parser.add_argument(
        "--json",
        nargs="?",
        const="-",
        default=None,
        help="Write REPRO-ATTESTATION.json to PATH (or stdout if no path given)",
    )
    parser.add_argument("--out", type=Path, default=None, help="Output path for REPRO-ATTESTATION.json")
    parser.add_argument("--allowlist", type=Path, default=None, help="Reviewed non-determinism allowlist JSON")
    parser.add_argument("--freeze", default=None, help="Freeze commit F recorded in attestation")
    args = parser.parse_args(argv)

    try:
        report = compare_builds(
            args.a,
            args.b,
            allowlist_path=args.allowlist,
            freeze_commit=args.freeze,
        )
    except (ValueError, OSError, json.JSONDecodeError, tarfile.TarError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2

    payload = json.dumps(report, indent=2) + "\n"
    out_target = args.out
    if args.json and args.json != "-":
        out_target = Path(args.json)

    if out_target is not None:
        out_target.parent.mkdir(parents=True, exist_ok=True)
        out_target.write_text(payload, encoding="utf-8", newline="\n")

    if args.json == "-":
        sys.stdout.write(payload)
    else:
        print(
            f"repro_manifest_diff: verdict={report['verdict']} "
            f"(files={report['file_count']}, identical={report['identical_count']}, "
            f"explained={report['explained_count']}, mismatch={report['mismatch_count']})"
        )
        if out_target is not None:
            print(f"  wrote {out_target}")

    return 0 if report["verdict"] in ("identical", "explained") else 1


if __name__ == "__main__":
    raise SystemExit(main())
