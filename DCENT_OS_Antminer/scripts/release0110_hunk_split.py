#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Cut and stage WP-01 replay parts from the expected.json manifest.

Release 0.11.0, WP-01. The split is FILE-LEVEL: the WP-01 verdicts are per
file, so a part is the set of whole files of one ACCOUNTING group that share a
replay part, ``keep`` (the group's base commit) or ``hold:WP-NN`` (the group's
``HOLD(WP-NN):`` commit). No hunk inside a file is ever split; ``drop`` paths
keep their BASE content and are never exported or staged. The manifest is the
schema-1 expected.json written by release0110_snapshot_accounting.py build.

plan    Print the parts of one group (or of every group) in replay order with
        path counts and a suggested commit title.
export  Write <DIR>/<G>-<part>.patch (``git diff --binary --full-index BASE T
        -- <paths>``, via diff-tree so user diff config cannot change it),
        <DIR>/<G>-<part>.paths (sorted, one per line) and replace that file's
        lines in <DIR>/SHA256SUMS. The ':' of a part is written as '-' in file
        names (G10-hold-WP-17.patch). Each patch is re-applied to BASE in a
        temporary index and must reproduce exactly the manifest modes and
        blobs of its paths. --all exports every part; --hold-dir also writes
        <HOLD_DIR>/<G>-<WP>.patch copies of the hold parts plus SHA256SUMS.
apply   Stage one part into a worktree with ``git checkout T -- <paths>``.
        Refused unless the worktree is completely clean, its HEAD descends
        from BASE and HEAD holds every path of the part at BASE content (an
        already advanced or diverged path is refused). Afterwards exactly the
        part must be staged with the manifest modes and blobs, and the
        worktree must match the index. Never commits.

Long parts are diffed in contiguous runs of the byte-sorted path list (no
argv limit; the output is identical to one invocation). -C may name any
directory of a worktree. Every subcommand prints the manifest sha256;
--expected-sha256 pins it. Only a temporary GIT_INDEX_FILE in the scratch
directory is written by plan and export; apply writes the target worktree and
its index, nothing else. Exit codes: 0 success, 1 post-apply verification
failed (worktree left for inspection), 2 refused input, I/O error or usage
error. --self-test builds its own git fixture.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TOOL = "release0110_hunk_split.py"
SELF = os.path.abspath(__file__)
SCHEMA = 1
MODE_FILE, MODE_EXEC, MODE_LINK = "100644", "100755", "120000"
BLOB_MODES = (MODE_FILE, MODE_EXEC, MODE_LINK)
GROUP_RE = re.compile(r"^G(?:0|[1-9][0-9]?)$")
WP_RE = re.compile(r"^WP[-_ ]?0*([0-9]{1,3})([a-z]?)$", re.IGNORECASE)
OID_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64}) [ *](.+)$")
VERDICTS = ("KEEP", "HOLD", "DROP")
STATUSES = ("M", "A", "??")
STAGED_OK = ("M ", "A ", "T ")
LIST_CAP = 40
ARGV_BUDGET = 128 * 1024  # pathspec bytes per git invocation (ARG_MAX is ~2 MiB)
LITERAL = {"GIT_LITERAL_PATHSPECS": "1"}
SCRUB_ENV = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
             "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE",
             "GIT_PREFIX", "GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS",
             "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS", "GIT_ATTR_SOURCE")


class Refused(Exception):
    """Input or repository state refused (exit 2)."""


# --------------------------------------------------------------------------- helpers

def git_rc(repo, *args: str, stdin: bytes | None = None, env: dict | None = None):
    full = os.environ.copy()
    for key in SCRUB_ENV:
        full.pop(key, None)
    full["GIT_OPTIONAL_LOCKS"] = "0"
    full["LC_ALL"] = "C"
    if env:
        full.update(env)
    proc = subprocess.run(["git", "-C", os.fspath(repo), *args], input=stdin,
                          capture_output=True, env=full)
    return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", "replace").strip()


def git(repo, *args: str, stdin: bytes | None = None, env: dict | None = None) -> bytes:
    rc, out, err = git_rc(repo, *args, stdin=stdin, env=env)
    if rc != 0:
        raise Refused(f"git {' '.join(args[:4])} failed (rc {rc}): {err[-2000:]}")
    return out


def validate_path(path, origin: str) -> str:
    """Same rule as the accounting tool: TAB allowed, other C0 controls and
    DEL refused (the .paths and SHA256SUMS formats are line-based)."""
    if not isinstance(path, str) or not path:
        raise Refused(f"{origin}: empty or non-string path {path!r}")
    if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in path):
        raise Refused(f"{origin}: control character in path {path!r}")
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        raise Refused(f"{origin}: path is not valid UTF-8: {path!r}") from None
    parts = path.split("/")
    if path.startswith("/") or any(p in ("", ".", "..") for p in parts) \
            or any(p.lower() == ".git" for p in parts):
        raise Refused(f"{origin}: unsafe path {path!r}")
    return path


def normalise_wp(value, origin: str) -> str:
    match = WP_RE.match(value.strip()) if isinstance(value, str) else None
    if not match:
        raise Refused(f"{origin}: hold WP {value!r} is not of the form WP-NN")
    return f"WP-{int(match.group(1)):02d}{match.group(2).lower()}"


def normalise_part(value: str) -> str:
    text = value.strip()
    if text.lower() == "keep":
        return "keep"
    if text.lower() == "drop":
        raise Refused("drop is not a replay part: drop paths keep their BASE content")
    if text.lower().startswith("hold:"):
        return "hold:" + normalise_wp(text[5:], "--part")
    raise Refused(f"--part {value!r} must be keep or hold:WP-NN")


def group_key(group: str) -> int:
    return int(group[1:])


def part_key(part: str):
    if part == "keep":
        return (0, 0, "")
    if part == "drop":
        return (2, 0, "")
    match = WP_RE.match(part[5:])
    return (1, int(match.group(1)), match.group(2).lower())


def part_stem(group: str, part: str) -> str:
    return f"{group}-{part.replace(':', '-')}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def capped(items, cap: int = LIST_CAP) -> str:
    items = list(items)
    return ", ".join(items[:cap]) + (f", ... and {len(items) - cap} more"
                                     if len(items) > cap else "")


def ls_tree(repo, treeish: str) -> dict[str, tuple[str, str]]:
    out = git(repo, "ls-tree", "-r", "-z", "--full-tree", treeish)
    entries = {}
    for record in out.split(b"\0"):
        if record:
            meta, _, raw = record.partition(b"\t")
            mode, _kind, oid = meta.decode("ascii").split(" ")
            entries[raw.decode("utf-8", "surrogateescape")] = (mode, oid)
    return entries


def ls_files_stage(repo, env: dict | None = None) -> dict[str, tuple[str, str, str]]:
    out = git(repo, "ls-files", "-s", "-z", env=env)
    entries = {}
    for record in out.split(b"\0"):
        if record:
            meta, _, raw = record.partition(b"\t")
            mode, oid, stage = meta.decode("ascii").split(" ")
            entries[raw.decode("utf-8", "surrogateescape")] = (mode, oid, stage)
    return entries


def nul_list(data: bytes) -> list[str]:
    return [raw.decode("utf-8", "surrogateescape") for raw in data.split(b"\0") if raw]


def write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp{os.getpid()}")
    with open(tmp, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def update_sha256sums(directory: Path, digests: dict[str, str]) -> None:
    """Replace (or add) the lines of the given files; keep every other line."""
    sums = directory / "SHA256SUMS"
    lines: dict[str, str] = {}
    if sums.exists():
        text = sums.read_bytes().decode("utf-8")
        lines_in = text.split("\n")
        if lines_in and lines_in[-1] == "":
            lines_in.pop()
        for number, line in enumerate(lines_in, 1):  # LF only, not str.splitlines()
            match = SHA256_LINE_RE.match(line)
            if not match:
                raise Refused(f"{sums}:{number}: not a sha256sum line: {line[:120]!r}")
            lines[match.group(2)] = match.group(1)
    lines.update(digests)
    write_atomic(sums, "".join(f"{lines[name]}  {name}\n" for name in sorted(lines)).encode())


def make_scratch(parent: Path | None, prefix: str) -> tempfile.TemporaryDirectory:
    """Absolute scratch directory: its paths are handed to ``git -C <repo>``."""
    if parent is not None:
        parent = parent.resolve()
        parent.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix=prefix, dir=parent)


# --------------------------------------------------------------------------- manifest

def validate_expected(doc) -> dict:
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise Refused(f"expected manifest: schema must be {SCHEMA}")
    for key in ("base", "tree"):
        if not isinstance(doc.get(key), str) or not OID_RE.match(doc[key]):
            raise Refused(f"expected manifest: {key} is not an object id")
    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise Refused("expected manifest: paths must be a non-empty object")
    for path_, row in paths.items():
        where = f"expected manifest[{path_}]"
        validate_path(path_, "expected manifest")
        if not isinstance(row, dict):
            raise Refused(f"{where}: not an object")
        if row.get("status") not in STATUSES or row.get("verdict") not in VERDICTS:
            raise Refused(f"{where}: bad status or verdict")
        if not isinstance(row.get("group"), str) or not GROUP_RE.match(row["group"]):
            raise Refused(f"{where}: bad group {row.get('group')!r}")
        part, verdict = row.get("part"), row["verdict"]
        if verdict == "DROP":
            ok = part == "drop"
        elif verdict == "HOLD":
            ok = isinstance(row.get("hold_wp"), str) and part == f"hold:{row['hold_wp']}" \
                and normalise_wp(row["hold_wp"], where) == row["hold_wp"]
        else:
            ok = part == "keep" or (isinstance(part, str) and part.startswith("hold:")
                                    and normalise_wp(part[5:], where) == part[5:]
                                    and bool(row.get("override_reason")))
        if not ok:
            raise Refused(f"{where}: part {part!r} does not follow verdict {verdict}")
        if row.get("mode") not in BLOB_MODES or not OID_RE.match(str(row.get("blob"))):
            raise Refused(f"{where}: bad mode or blob")
        if row.get("base_mode") is None:
            if row.get("base_blob") is not None or row["status"] == "M":
                raise Refused(f"{where}: base entry inconsistent with status {row['status']}")
        elif row["status"] != "M":
            raise Refused(f"{where}: base entry inconsistent with status {row['status']}")
        elif row["base_mode"] not in BLOB_MODES or not OID_RE.match(str(row.get("base_blob"))):
            raise Refused(f"{where}: bad base mode or blob")
    return doc


def load_expected(path: Path, pin: str | None = None) -> tuple[dict, str]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise Refused(f"expected manifest: cannot read {path}: {exc.strerror}") from None
    digest = sha256_bytes(raw)
    if pin is not None and digest != pin.strip().lower():
        raise Refused(f"expected manifest {path} has sha256 {digest}, not the pinned {pin}")
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise Refused(f"expected manifest: not valid JSON: {exc}") from None
    return validate_expected(doc), digest


def resolve_repo(repo: Path) -> Path:
    """Top level of the worktree (pathspecs and git apply are relative to the
    current directory), or the repository itself when it is bare."""
    rc, out, err = git_rc(repo, "rev-parse", "--is-bare-repository")
    if rc != 0:
        raise Refused(f"-C/--repo {repo} is not a git repository: {err[-500:]}")
    if out.strip() == b"true":
        return Path(repo).resolve()
    top = git(repo, "rev-parse", "--show-toplevel").decode("utf-8", "surrogateescape").strip()
    return Path(top).resolve()


def group_parts(doc: dict) -> dict[str, dict[str, list[str]]]:
    groups: dict[str, dict[str, list[str]]] = {}
    for path_, row in doc["paths"].items():
        groups.setdefault(row["group"], {}).setdefault(row["part"], []).append(path_)
    for parts in groups.values():
        for paths in parts.values():
            paths.sort()
    return groups


def part_paths(doc: dict, group: str, part: str) -> list[str]:
    groups = group_parts(doc)
    if group not in groups:
        raise Refused(f"group {group} is not in the manifest "
                      f"(groups: {', '.join(sorted(groups, key=group_key))})")
    paths = groups[group].get(part, [])
    if not paths:
        present = [p for p in sorted(groups[group], key=part_key) if p != "drop"]
        raise Refused(f"group {group} has no part {part} (parts: {', '.join(present)})")
    return paths


def entry(row: dict, which: str):
    if which == "base":
        return (row["base_mode"], row["base_blob"]) if row["base_mode"] else None
    return (row["mode"], row["blob"])


def verify_objects(repo, doc: dict, paths) -> tuple[dict, dict]:
    """The manifest must agree with BASE and T as stored in the object store."""
    rc, _, _ = git_rc(repo, "cat-file", "-e", f"{doc['tree']}^{{tree}}")
    if rc != 0:
        raise Refused(f"expected tree {doc['tree']} is not in the object store of {repo}; "
                      "re-run release0110_snapshot_accounting.py build against this repository")
    git(repo, "cat-file", "-e", f"{doc['base']}^{{commit}}")
    base_map, tree_map = ls_tree(repo, doc["base"]), ls_tree(repo, doc["tree"])
    wrong = [p for p in paths
             if tree_map.get(p) != entry(doc["paths"][p], "tree")
             or base_map.get(p) != entry(doc["paths"][p], "base")]
    if wrong:
        raise Refused(f"manifest entries do not match the object store (BASE/T): {capped(wrong)}")
    return base_map, tree_map


def commit_title(group: str, part: str, count: int) -> str:
    files = f"{count} file" + ("" if count == 1 else "s")
    if part == "keep":
        return f"{group}: replay inherited work, WP-01 KEEP ({files})"
    wp = part[5:]
    return f"HOLD({wp}): {group} inherited work held for {wp} ({files})"


# --------------------------------------------------------------------------- plan / export

def cmd_plan(doc: dict, group: str | None) -> int:
    groups = group_parts(doc)
    if group is not None and group not in groups:
        raise Refused(f"group {group} is not in the manifest")
    print(f"manifest base {doc['base']}, expected tree {doc['tree']}, "
          f"{len(doc['paths'])} paths (file-level parts)")
    for name in sorted(groups, key=group_key):
        if group is not None and name != group:
            continue
        parts = groups[name]
        print(f"{name}: {sum(len(v) for v in parts.values())} path(s)")
        step = 0
        for part in sorted(parts, key=part_key):
            count = len(parts[part])
            if part == "drop":
                print(f"     drop         {count:>4} path(s)  keep BASE content (not replayed)")
                continue
            step += 1
            print(f"  {step}. {part:<12} {count:>4} path(s)  commit: "
                  f"{commit_title(name, part, count)}")
    return 0


def verify_patch(repo, doc: dict, paths: list[str], patch: bytes, scratch: Path) -> None:
    index = scratch / "verify.idx"
    if index.exists():
        index.unlink()
    patch_file = scratch / "part.patch"
    patch_file.write_bytes(patch)
    env = {"GIT_INDEX_FILE": str(index)}
    git(repo, "read-tree", doc["base"], env=env)
    git(repo, "apply", "--cached", "--whitespace=nowarn", str(patch_file), env=env)
    changed = set(nul_list(git(repo, "diff-index", "--cached", "-z", "--no-renames",
                               "--name-only", doc["base"], env=env)))
    if changed != set(paths):
        raise Refused(f"exported patch changes {len(changed)} path(s), the part has "
                      f"{len(paths)}: {capped(sorted(changed ^ set(paths)))}")
    staged = ls_files_stage(repo, env=env)
    wrong = [p for p in paths if staged.get(p) != (*entry(doc["paths"][p], "tree"), "0")]
    if wrong:
        raise Refused(f"exported patch does not reproduce the manifest blobs/modes: {capped(wrong)}")


def diff_part(repo, doc: dict, paths: list[str], budget: int = ARGV_BUDGET) -> bytes:
    """``git diff --binary --full-index BASE T -- <paths>``, through diff-tree
    so user diff configuration cannot change it. A long path list is split
    into contiguous runs of the byte-sorted list, each at most ``budget``
    bytes of argv (no E2BIG): git emits a recursive diff in byte-sorted path
    order, so the concatenation is byte-identical to one invocation (the
    self-test compares both)."""
    chunks: list[list[str]] = []
    size = 0
    for path_ in sorted(paths, key=lambda p: p.encode()):
        cost = len(path_.encode()) + 1
        if not chunks or (chunks[-1] and size + cost > budget):
            chunks.append([])
            size = 0
        chunks[-1].append(path_)
        size += cost
    return b"".join(
        git(repo, "-c", "diff.suppressBlankEmpty=false", "diff-tree", "-r", "-p", "--binary",
            "--full-index", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv",
            "--src-prefix=a/", "--dst-prefix=b/", "--diff-algorithm=myers", doc["base"],
            doc["tree"], "--", *chunk, env=LITERAL)
        for chunk in chunks)


def cmd_export(doc: dict, repo: Path, group: str | None, part: str | None, all_parts: bool,
               out: Path, hold_dir: Path | None, scratch: Path | None,
               make_patch=diff_part) -> int:
    repo = resolve_repo(repo)
    groups = group_parts(doc)
    if all_parts:
        if group is not None or part is not None:
            raise Refused("--all cannot be combined with --group or --part")
        targets = [(g, p) for g in sorted(groups, key=group_key)
                   for p in sorted(groups[g], key=part_key) if p != "drop"]
    else:
        if group is None:
            raise Refused("export needs --group G (with optional --part) or --all")
        if part is not None:
            targets = [(group, normalise_part(part))]
        else:
            if group not in groups:
                raise Refused(f"group {group} is not in the manifest")
            targets = [(group, p) for p in sorted(groups[group], key=part_key) if p != "drop"]
    plan = [(g, p, part_paths(doc, g, p)) for g, p in targets]
    verify_objects(repo, doc, [path_ for _, _, paths in plan for path_ in paths])
    out_sums: dict[str, str] = {}
    hold_sums: dict[str, str] = {}
    with make_scratch(scratch, "release0110-hunk-split-") as tmp:
        for g, p, paths in plan:
            patch = make_patch(repo, doc, paths)
            verify_patch(repo, doc, paths, patch, Path(tmp))
            stem = part_stem(g, p)
            listing = ("\n".join(paths) + "\n").encode()
            write_atomic(out / f"{stem}.patch", patch)
            write_atomic(out / f"{stem}.paths", listing)
            out_sums[f"{stem}.patch"] = sha256_bytes(patch)
            out_sums[f"{stem}.paths"] = sha256_bytes(listing)
            line = f"{g} {p}: {len(paths)} path(s) -> {out / (stem + '.patch')} " \
                   f"(sha256 {out_sums[stem + '.patch']})"
            if hold_dir is not None and p.startswith("hold:"):
                name = f"{g}-{p[5:]}.patch"
                write_atomic(hold_dir / name, patch)
                hold_sums[name] = sha256_bytes(patch)
                line += f"; hold copy {hold_dir / name}"
            print(line)
    update_sha256sums(out, out_sums)
    if hold_dir is not None:
        if hold_sums:
            update_sha256sums(hold_dir, hold_sums)
        print(f"hold patches: {len(hold_sums)} written to {hold_dir}")
    print(f"exported {len(plan)} part(s); every patch re-applied to BASE reproduces its "
          "manifest blobs and modes")
    return 0


# --------------------------------------------------------------------------- apply

def parse_status(data: bytes) -> list[tuple[str, str]]:
    records = data.split(b"\0")
    entries, i = [], 0
    while i < len(records):
        record = records[i]
        i += 1
        if not record:
            continue
        xy = record[:2].decode("ascii", "replace")
        entries.append((xy, record[3:].decode("utf-8", "surrogateescape")))
        if xy[0] in "RC":
            i += 1  # the rename/copy source path
    return entries


def worktree_status(wt: Path) -> list[tuple[str, str]]:
    return parse_status(git(wt, "status", "--porcelain=v1", "-z", "-uall", "--no-renames",
                            "--ignore-submodules=none"))


def verify_staged(wt: Path, part: dict[str, tuple[str, str]]) -> list[str]:
    """Exactly the part is staged with its manifest mode/blob; the worktree
    matches the index; nothing else is modified, staged or untracked."""
    problems = []
    seen = set()
    for xy, path_ in worktree_status(wt):
        if path_ not in part:
            problems.append(f"unexpected change outside the part: {xy!r} {path_}")
            continue
        seen.add(path_)
        if xy not in STAGED_OK:
            problems.append(f"{path_}: status {xy!r} (expected staged-only, worktree == index)")
    for path_ in sorted(set(part) - seen):
        problems.append(f"{path_}: not staged")
    staged = ls_files_stage(wt)
    for path_, (mode, blob) in sorted(part.items()):
        if staged.get(path_) != (mode, blob, "0"):
            got = staged.get(path_)
            problems.append(f"{path_}: index has {got[0] + ' ' + got[1][:12] if got else 'nothing'},"
                            f" manifest {mode} {blob[:12]}")
    return problems


def post_apply_problems(wt: Path, expected: dict[str, tuple[str, str]], head: str) -> list[str]:
    """verify_staged plus HEAD unchanged (checkout -- <paths> never commits;
    defensive, exercised by the self-test directly)."""
    problems = verify_staged(wt, expected)
    after = git(wt, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    if after != head:
        problems.append(f"HEAD moved from {head} to {after}")
    return problems


def cmd_apply(doc: dict, group: str, part_arg: str, worktree: Path) -> int:
    part = normalise_part(part_arg)
    paths = part_paths(doc, group, part)
    wt = worktree.resolve()
    if not wt.is_dir():
        raise Refused(f"worktree {worktree} is not a directory")
    top = git(wt, "rev-parse", "--show-toplevel").decode().strip()
    if Path(top).resolve() != wt:
        raise Refused(f"{worktree} is not the top level of a git worktree (top level is {top})")
    verify_objects(wt, doc, paths)
    dirty = worktree_status(wt)
    if dirty:
        raise Refused(f"worktree is not clean ({len(dirty)} status entries): "
                      f"{capped(f'{xy!r} {p}' for xy, p in dirty)}")
    head = git(wt, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    rc, _, err = git_rc(wt, "merge-base", "--is-ancestor", doc["base"], head)
    if rc != 0:
        raise Refused(f"worktree HEAD {head} does not descend from manifest base {doc['base']}"
                      + (f": {err}" if err and rc != 1 else ""))
    head_map = ls_tree(wt, head)
    advanced, diverged = [], []
    for path_ in paths:
        row = doc["paths"][path_]
        actual = head_map.get(path_)
        if actual == entry(row, "tree"):
            advanced.append(path_)
        elif actual != entry(row, "base"):
            diverged.append(path_)
    if advanced:
        raise Refused(f"worktree HEAD is already advanced: {len(advanced)} path(s) of {group} "
                      f"{part} are already replayed: {capped(advanced)}")
    if diverged:
        raise Refused(f"worktree HEAD diverged from BASE on {len(diverged)} path(s) of {group} "
                      f"{part}: {capped(diverged)}")
    git(wt, "checkout", doc["tree"], "--pathspec-from-file=-", "--pathspec-file-nul",
        stdin=b"".join(p.encode() + b"\0" for p in paths), env=LITERAL)
    expected = {p: entry(doc["paths"][p], "tree") for p in paths}
    problems = post_apply_problems(wt, expected, head)
    if problems:
        print(f"FAIL: {group} {part} staged state does not match the manifest "
              f"({len(problems)} problem(s)); the worktree is left as is for inspection:")
        for item in problems[:LIST_CAP]:
            print(f"  {item}")
        return 1
    added = sum(1 for p in paths if doc["paths"][p]["base_mode"] is None)
    print(f"staged {group} {part}: {len(paths)} path(s) ({added} added, {len(paths) - added} "
          f"modified) at HEAD {head}; index and worktree match the manifest; nothing committed")
    print(f"suggested commit title: {commit_title(group, part, len(paths))}")
    return 0


# --------------------------------------------------------------------------- CLI

def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog=TOOL, formatter_class=argparse.RawDescriptionHelpFormatter,
        description=__doc__.split("\n\n")[0],
        epilog="Exit codes: 0 success, 1 post-apply verification failed, 2 refused.")
    parser.add_argument("--self-test", action="store_true",
                        help="build a throwaway git fixture and test every refusal")
    parser.add_argument("--scratch", type=Path, default=None,
                        help="parent directory for temporary files (default: system temp)")
    sub = parser.add_subparsers(dest="cmd")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--expected", type=Path, required=True, help="expected.json (schema 1)")
    common.add_argument("--scratch", type=Path, default=argparse.SUPPRESS,
                        help="parent directory for temporary files")
    common.add_argument("--expected-sha256",
                        help="refuse unless expected.json has exactly this sha256")
    plan = sub.add_parser("plan", parents=[common], help="list the parts of a group")
    plan.add_argument("--group", help="group G<n> (default: every group)")
    export = sub.add_parser("export", parents=[common], help="write part patches")
    export.add_argument("-C", "--repo", type=Path, default=Path("."),
                        help="git repository holding BASE and T (default: cwd)")
    export.add_argument("--group")
    export.add_argument("--part", help="keep or hold:WP-NN (default: every part of --group)")
    export.add_argument("--all", action="store_true", help="every part of every group")
    export.add_argument("--out", type=Path, required=True)
    export.add_argument("--hold-dir", type=Path,
                        help="also write <G>-<WP>.patch copies of hold parts here")
    apply = sub.add_parser("apply", parents=[common], help="stage one part into a worktree")
    apply.add_argument("--group", required=True)
    apply.add_argument("--part", required=True, help="keep or hold:WP-NN")
    apply.add_argument("--worktree", type=Path, required=True)
    args = parser.parse_args(argv)
    args.parser = parser
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(list(sys.argv[1:] if argv is None else argv))
    try:
        if args.self_test:
            return self_test(args.scratch)
        if args.cmd is None:
            args.parser.print_usage(sys.stderr)
            return 2
        doc, digest = load_expected(args.expected, args.expected_sha256)
        print(f"manifest {args.expected} sha256 {digest}")
        if args.cmd == "plan":
            return cmd_plan(doc, args.group)
        if args.cmd == "export":
            return cmd_export(doc, args.repo, args.group, args.part, args.all, args.out,
                              args.hold_dir, args.scratch)
        return cmd_apply(doc, args.group, args.part, args.worktree)
    except Refused as exc:
        print(f"{TOOL}: REFUSED: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        where = f" ({exc.filename})" if getattr(exc, "filename", None) else ""
        print(f"{TOOL}: REFUSED: I/O error{where}: {exc.strerror or exc}", file=sys.stderr)
        return 2


# --------------------------------------------------------------------------- self-test

FIXTURE_SPEC = {  # path: (status, group, verdict, hold_wp, part)
    "README.md": ("M", "G1", "KEEP", None, "keep"),
    "tool.sh": ("M", "G1", "KEEP", None, "keep"),
    "link": ("??", "G1", "KEEP", None, "keep"),
    "data.bin": ("M", "G1", "HOLD", "WP-17", "hold:WP-17"),
    "src/lib.rs": ("M", "G2", "KEEP", None, "keep"),
    "docs/new.md": ("??", "G2", "KEEP", None, "keep"),
    "src/held.rs": ("M", "G2", "HOLD", "WP-17", "hold:WP-17"),
    "docs/dep.md": ("??", "G2", "KEEP", None, "hold:WP-17"),
    "scripts/new.sh": ("??", "G2", "HOLD", "WP-09", "hold:WP-09"),
    "src/drop.txt": ("M", "G2", "DROP", None, "drop"),
    "docs/tab\tname.md": ("??", "G3", "KEEP", None, "keep"),
}


def isolate_git(root: Path) -> None:
    cfg = root / "gitconfig"
    cfg.write_text("[user]\n\tname = selftest\n\temail = selftest@example.invalid\n"
                   "[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n"
                   "[core]\n\tautocrlf = false\n\tsafecrlf = false\n")
    for key in SCRUB_ENV:
        os.environ.pop(key, None)
    (root / "tmp").mkdir()
    os.environ.update({"GIT_CONFIG_GLOBAL": str(cfg), "GIT_CONFIG_NOSYSTEM": "1",
                       "TMPDIR": str(root / "tmp"),  # child tools keep temp files in scratch
                       "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
                       "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z"})


def write_files(root: Path, files: dict) -> None:
    for rel, data in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)


def make_fixture(root: Path) -> dict:
    repo = root / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    write_files(repo, {
        "README.md": b"base readme\n", "tool.sh": b"#!/bin/sh\necho base\n",
        "data.bin": bytes(range(256)) * 8, "src/lib.rs": b"pub fn base() {}\n",
        "src/held.rs": b"pub fn held() {}\n", "src/drop.txt": b"generated v1\n",
        "unchanged.txt": b"never touched\n",
    })
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    # The inherited work: built in a temporary index, never in the fixture worktree.
    stage = root / "inherited"
    write_files(stage, {
        "README.md": b"base readme\ninherited line\n", "tool.sh": b"#!/bin/sh\necho new\n",
        "data.bin": bytes(reversed(range(256))) * 8 + b"\x00tail",
        "src/lib.rs": b"pub fn base() {}\npub fn more() {}\n",
        "src/held.rs": b"pub fn held() { /* risky */ }\n", "src/drop.txt": b"generated v2\n",
        "docs/new.md": b"# new\n", "docs/dep.md": b"# depends on held\n",
        "docs/tab\tname.md": b"a TAB in the file name\n",
        "scripts/new.sh": b"#!/bin/sh\necho new script\n",
    })
    env = {"GIT_INDEX_FILE": str(root / "fixture.idx")}
    git(repo, "read-tree", base, env=env)
    records = []
    for rel in sorted(p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()):
        oid = git(repo, "hash-object", "-w", str(stage / rel)).decode().strip()
        mode = MODE_EXEC if rel in ("tool.sh", "scripts/new.sh") else MODE_FILE
        records.append(f"{mode} {oid}\t{rel}".encode() + b"\0")
    link = git(repo, "hash-object", "-w", "--stdin", stdin=b"tool.sh").decode().strip()
    records.append(f"{MODE_LINK} {link}\tlink".encode() + b"\0")
    git(repo, "update-index", "--add", "-z", "--index-info", stdin=b"".join(records), env=env)
    tree = git(repo, "write-tree", env=env).decode().strip()
    base_map, tree_map = ls_tree(repo, base), ls_tree(repo, tree)
    paths = {}
    for path_, (status, group, verdict, hold, part) in FIXTURE_SPEC.items():
        base_entry = base_map.get(path_)
        paths[path_] = {"status": status, "group": group, "verdict": verdict, "hold_wp": hold,
                        "part": part, "override_reason": "fixture override"
                        if verdict == "KEEP" and part != "keep" else None,
                        "base_mode": base_entry[0] if base_entry else None,
                        "base_blob": base_entry[1] if base_entry else None,
                        "mode": tree_map[path_][0], "blob": tree_map[path_][1]}
    doc = {"schema": SCHEMA, "tool": "fixture", "base": base, "tree": tree,
           "object_format": "sha1", "snapshot_sha256": {}, "inputs_sha256": {}, "paths": paths}
    expected = root / "expected.json"
    # Unsorted on purpose (FIXTURE_SPEC order): the tool itself must sort part paths.
    expected.write_text(json.dumps(doc, indent=1) + "\n")
    return {"repo": repo, "base": base, "tree": tree, "doc": doc, "expected": expected}


class SelfTest:
    def __init__(self, root: Path):
        self.root = root
        self.count = 0
        self.fx = make_fixture(root)
        self.repo = self.fx["repo"]
        self.doc = self.fx["doc"]

    def ok(self, cond, what: str) -> None:
        self.count += 1
        if not cond:
            raise AssertionError(what)

    def expect(self, rc_want: int, needle: str | None, *args) -> str:
        proc = subprocess.run([sys.executable, "-I", SELF, *map(str, args)],
                              capture_output=True, text=True)
        out = proc.stdout + proc.stderr
        self.ok(proc.returncode == rc_want, f"rc {proc.returncode} != {rc_want} for {args}:\n{out}")
        if needle is not None:
            self.ok(needle in out, f"{needle!r} not in output of {args}:\n{out}")
        return out

    def worktree(self, name: str, rev: str | None = None) -> Path:
        path = self.root / name
        git(self.repo, "worktree", "add", "-q", "--detach", str(path), rev or self.fx["base"])
        return path

    def refused(self, func, *args, needle: str, **kwargs) -> None:
        try:
            func(*args, **kwargs)
        except Refused as exc:
            self.ok(needle in str(exc), f"{needle!r} not in {exc}")
        else:
            self.ok(False, f"{func.__name__} was not refused (wanted {needle!r})")

    def tampered(self, name: str, path_: str, **fields) -> Path:
        doc = json.loads(json.dumps(self.doc))
        doc["paths"][path_].update(fields)
        out = self.root / f"{name}.json"
        out.write_text(json.dumps(doc))
        return out

    def run(self) -> None:
        self.plan_cases()
        self.export_cases()
        self.apply_cases()
        self.verify_unit_cases()
        self.patch_unit_cases()
        self.manifest_cases()

    def plan_cases(self) -> None:
        exp = self.fx["expected"]
        out = self.expect(0, "G2: 6 path(s)", "plan", "--expected", exp, "--group", "G2")
        flat = " ".join(out.split())
        for needle in ("1. keep 2 path(s)", "2. hold:WP-09 1 path(s)", "3. hold:WP-17 2 path(s)",
                       "drop 1 path(s) keep BASE content", "commit: HOLD(WP-17): G2"):
            self.ok(needle in flat, f"plan output lacks {needle!r}:\n{out}")
        self.ok("G1:" not in out, "plan --group printed another group")
        out = self.expect(0, "G1: 4 path(s)", "plan", "--expected", exp)
        self.ok("G2: 6 path(s)" in out, "plan without --group lists every group")
        self.expect(2, "group G9 is not in the manifest", "plan", "--expected", exp,
                    "--group", "G9")
        bad = self.root / "bad-expected.json"
        bad.write_text(json.dumps(dict(self.doc, schema=7)))
        self.expect(2, "schema must be 1", "plan", "--expected", bad)

    def export_cases(self) -> None:
        exp, repo = self.fx["expected"], self.repo
        out_dir, hold_dir = self.root / "parts", self.root / "hold-patches"
        common = ["export", "--expected", exp, "-C", repo, "--scratch", self.root / "scratch"]
        self.expect(0, "G1 keep: 3 path(s)", *common, "--group", "G1", "--part", "keep",
                    "--out", out_dir)
        patch = (out_dir / "G1-keep.patch").read_bytes()
        self.ok((out_dir / "G1-keep.paths").read_text() == "README.md\nlink\ntool.sh\n",
                "paths file sorted, one per line")
        literal = git(repo, "diff", "--binary", "--full-index", self.fx["base"], self.fx["tree"],
                      "--", "README.md", "link", "tool.sh")
        self.ok(patch == literal, "export equals git diff --binary --full-index BASE T -- paths")
        self.ok(b"new mode 100755" in patch or b"old mode 100644" in patch, "exec-bit change kept")
        env = {"GIT_INDEX_FILE": str(self.root / "check.idx")}
        git(repo, "read-tree", self.fx["base"], env=env)
        git(repo, "apply", "--cached", str(out_dir / "G1-keep.patch"), env=env)
        staged = ls_files_stage(repo, env=env)
        for path_ in ("README.md", "link", "tool.sh"):
            row = self.doc["paths"][path_]
            self.ok(staged[path_][:2] == (row["mode"], row["blob"]), f"patch reproduces {path_}")
        sums_before = (out_dir / "SHA256SUMS").read_text()
        self.ok(sums_before == f"{sha256_bytes(patch)}  G1-keep.patch\n"
                f"{sha256_bytes((out_dir / 'G1-keep.paths').read_bytes())}  G1-keep.paths\n",
                f"SHA256SUMS content:\n{sums_before}")
        self.expect(0, None, *common, "--group", "G1", "--part", "keep", "--out", out_dir)
        self.ok((out_dir / "SHA256SUMS").read_text() == sums_before, "re-export is idempotent")
        (out_dir / "SHA256SUMS").write_text(f"{'0' * 64}  G1-keep.patch\n{'1' * 64}  other.txt\n")
        self.expect(0, None, *common, "--group", "G1", "--part", "keep", "--out", out_dir)
        sums = (out_dir / "SHA256SUMS").read_text().splitlines()
        self.ok(f"{sha256_bytes(patch)}  G1-keep.patch" in sums and f"{'1' * 64}  other.txt" in sums
                and len(sums) == 3, f"stale line replaced, other lines kept: {sums}")
        self.expect(0, "hold patches: 3 written", *common, "--all", "--out", out_dir,
                    "--hold-dir", hold_dir)
        names = sorted(p.name for p in out_dir.iterdir())
        self.ok(names == sorted(["G1-keep.patch", "G1-keep.paths", "G1-hold-WP-17.patch",
                                 "G1-hold-WP-17.paths", "G2-keep.patch", "G2-keep.paths",
                                 "G2-hold-WP-09.patch", "G2-hold-WP-09.paths",
                                 "G2-hold-WP-17.patch", "G2-hold-WP-17.paths",
                                 "G3-keep.patch", "G3-keep.paths", "SHA256SUMS"]),
                f"--all files: {names}")
        self.ok(sorted(p.name for p in hold_dir.iterdir())
                == ["G1-WP-17.patch", "G2-WP-09.patch", "G2-WP-17.patch", "SHA256SUMS"],
                "hold-dir files")
        for directory in (out_dir, hold_dir):
            for line in (directory / "SHA256SUMS").read_text().splitlines():
                digest, name = line.split("  ", 1)
                if name != "other.txt":
                    self.ok(sha256_bytes((directory / name).read_bytes()) == digest,
                            f"{directory.name}/{name} sha256")
        self.ok((hold_dir / "G2-WP-17.patch").read_bytes()
                == (out_dir / "G2-hold-WP-17.patch").read_bytes(), "hold copy identical")
        self.ok(b"docs/dep.md" in (out_dir / "G2-hold-WP-17.patch").read_bytes()
                and b"src/drop.txt" not in b"".join(p.read_bytes() for p in out_dir.glob("*.patch")),
                "override path in hold part; drop path never exported")
        self.expect(2, "has no part hold:WP-20", *common, "--group", "G2", "--part", "hold:WP-20",
                    "--out", out_dir)
        self.expect(2, "drop is not a replay part", *common, "--group", "G2", "--part", "drop",
                    "--out", out_dir)
        tampered = json.loads(json.dumps(self.doc))
        tampered["paths"]["README.md"]["blob"] = tampered["paths"]["tool.sh"]["blob"]
        bad = self.root / "tampered.json"
        bad.write_text(json.dumps(tampered))
        self.expect(2, "do not match the object store", "export", "--expected", bad, "-C", repo,
                    "--group", "G1", "--part", "keep", "--out", self.root / "parts-bad")
        missing = json.loads(json.dumps(self.doc))
        missing["tree"] = "f" * 40
        bad.write_text(json.dumps(missing))
        self.expect(2, "is not in the object store", "export", "--expected", bad, "-C", repo,
                    "--group", "G1", "--part", "keep", "--out", self.root / "parts-bad")
        # a DROP path relabelled keep would be exported; the manifest check refuses
        relabelled = self.tampered("drop-as-keep", "src/drop.txt", part="keep")
        self.expect(2, "does not follow verdict DROP", "export", "--expected", relabelled,
                    "-C", repo, "--group", "G2", "--part", "keep", "--out", self.root / "parts-bad")
        self.ok(not (self.root / "parts-bad").exists(), "refused exports write nothing")
        # -C names a subdirectory: same bytes as from the top level
        sub_out = self.root / "parts-subdir"
        self.expect(0, "G2 hold:WP-17: 2 path(s)", "export", "--expected", exp, "-C", repo / "src",
                    "--group", "G2", "--part", "hold:WP-17", "--out", sub_out)
        self.ok((sub_out / "G2-hold-WP-17.patch").read_bytes()
                == (out_dir / "G2-hold-WP-17.patch").read_bytes(), "-C subdirectory export")
        tab = (out_dir / "G3-keep.paths").read_text()
        self.ok(tab == "docs/tab\tname.md\n", f"TAB path listed as is: {tab!r}")
        blocker = self.root / "a-file"
        blocker.write_text("not a directory\n")
        self.expect(2, "REFUSED: I/O error", *common, "--group", "G1", "--part", "keep",
                    "--out", blocker / "parts")
        digest = sha256_bytes(exp.read_bytes())
        self.expect(0, f"sha256 {digest}", *common, "--expected-sha256", digest.upper(),
                    "--group", "G1", "--part", "keep", "--out", out_dir)
        self.expect(2, "not the pinned", *common, "--expected-sha256", "0" * 64,
                    "--group", "G1", "--part", "keep", "--out", out_dir)

    def apply_cases(self) -> None:
        exp, doc = self.fx["expected"], self.doc
        wt = self.worktree("wt-a")

        def apply(rc: int, needle: str | None, group: str, part: str, where=None) -> str:
            return self.expect(rc, needle, "apply", "--expected", exp, "--group", group,
                               "--part", part, "--worktree", where or wt)

        apply(0, "staged G1 keep: 3 path(s) (1 added, 2 modified)", "G1", "keep")
        self.ok(git(wt, "rev-parse", "HEAD").decode().strip() == self.fx["base"], "never commits")
        status = worktree_status(wt)
        self.ok(sorted(status) == [("A ", "link"), ("M ", "README.md"), ("M ", "tool.sh")],
                f"exactly the part is staged: {status}")
        staged = ls_files_stage(wt)
        for path_ in ("README.md", "link", "tool.sh"):
            row = doc["paths"][path_]
            self.ok(staged[path_] == (row["mode"], row["blob"], "0"), f"staged {path_}")
        self.ok(os.path.islink(wt / "link") and os.access(wt / "tool.sh", os.X_OK),
                "symlink and exec bit materialised")
        apply(2, "worktree is not clean", "G1", "hold:WP-17")
        git(wt, "commit", "-q", "-m", "G1 keep")
        apply(2, "already advanced", "G1", "keep")
        (wt / "stray.txt").write_text("untracked\n")
        apply(2, "worktree is not clean", "G1", "hold:WP-17")
        (wt / "stray.txt").unlink()
        (wt / "src/lib.rs").write_text("edited\n")
        apply(2, "worktree is not clean", "G1", "hold:WP-17")
        git(wt, "checkout", "--", "src/lib.rs")
        apply(0, "staged G1 hold:WP-17: 1 path(s)", "G1", "hold:WP-17")
        self.ok(worktree_status(wt) == [("M ", "data.bin")], "hold part staged alone")
        git(wt, "commit", "-q", "-m", "HOLD(WP-17): G1")
        (wt / "src/lib.rs").write_text("diverged\n")
        git(wt, "commit", "-q", "-am", "diverge")
        apply(2, "diverged from BASE on 1 path(s)", "G2", "keep")
        apply(2, "drop is not a replay part", "G2", "drop")
        apply(2, "has no part hold:WP-20", "G2", "hold:WP-20")
        apply(2, "not the top level", "G2", "keep", where=wt / "src")
        orphan = git(self.repo, "commit-tree", f"{self.fx['base']}^{{tree}}", "-m",
                     "orphan").decode().strip()
        wt_orphan = self.worktree("wt-orphan", orphan)
        apply(2, "does not descend from manifest base", "G2", "keep", where=wt_orphan)
        wt_b = self.worktree("wt-b")
        apply(0, "staged G2 hold:WP-17: 2 path(s) (1 added, 1 modified)", "G2", "hold:WP-17",
              where=wt_b)
        self.ok(sorted(worktree_status(wt_b)) == [("A ", "docs/dep.md"), ("M ", "src/held.rs")],
                "override path staged with its hold part")
        # a manifest whose blob disagrees with T is refused before anything is staged
        wt_c = self.worktree("wt-c")
        tampered = self.tampered("blob-not-t", "README.md",
                                 blob=self.doc["paths"]["tool.sh"]["blob"])
        self.expect(2, "do not match the object store", "apply", "--expected", tampered,
                    "--group", "G1", "--part", "keep", "--worktree", wt_c)
        relabelled = self.tampered("drop-as-keep", "src/drop.txt", part="keep")
        self.expect(2, "does not follow verdict DROP", "apply", "--expected", relabelled,
                    "--group", "G2", "--part", "keep", "--worktree", wt_c)
        self.ok(worktree_status(wt_c) == [], "refused applies leave the worktree clean")
        out = apply(0, "(1 file)", "G3", "keep", where=wt_c)
        self.ok(worktree_status(wt_c) == [("A ", "docs/tab\tname.md")], f"TAB path staged:\n{out}")

    def verify_unit_cases(self) -> None:
        doc = self.doc
        part = {p: (doc["paths"][p]["mode"], doc["paths"][p]["blob"])
                for p in ("README.md", "tool.sh", "link")}
        wt = self.worktree("wt-unit")
        paths = list(part)
        git(wt, "checkout", self.fx["tree"], "--", *paths)
        self.ok(verify_staged(wt, part) == [], "verify_staged accepts the exact part")
        git(wt, "checkout", self.fx["tree"], "--", "src/lib.rs")
        problems = verify_staged(wt, part)
        self.ok(any("outside the part" in p and "src/lib.rs" in p for p in problems),
                f"extra staged path detected: {problems}")
        git(wt, "reset", "-q", "--", "src/lib.rs")
        git(wt, "checkout", "--", "src/lib.rs")
        git(wt, "update-index", "--chmod=-x", "tool.sh")
        problems = verify_staged(wt, part)
        self.ok(any(p.startswith("tool.sh: index has 100644") for p in problems),
                f"wrong staged mode detected: {problems}")
        git(wt, "update-index", "--chmod=+x", "tool.sh")
        (wt / "README.md").write_text("changed after staging\n")
        problems = verify_staged(wt, part)
        self.ok(any(p.startswith("README.md: status 'MM'") for p in problems),
                f"worktree/index drift detected: {problems}")
        git(wt, "checkout", "--", "README.md")
        git(wt, "reset", "-q", "--", "link")
        os.unlink(wt / "link")
        problems = verify_staged(wt, part)
        self.ok(any(p == "link: not staged" for p in problems), f"missing path detected: {problems}")
        # HEAD must not move during apply (defensive: checkout never commits)
        wt_h = self.worktree("wt-head")
        head = git(wt_h, "rev-parse", "HEAD").decode().strip()
        git(wt_h, "checkout", self.fx["tree"], "--", *paths)
        self.ok(post_apply_problems(wt_h, part, head) == [], "post-apply accepts the exact part")
        git(wt_h, "commit", "-q", "-m", "moved")
        problems = post_apply_problems(wt_h, part, head)
        self.ok(any(p.startswith(f"HEAD moved from {head}") for p in problems),
                f"HEAD move detected: {problems}")

    def patch_unit_cases(self) -> None:
        repo, doc = self.repo, self.doc
        scratch = self.root / "patch-unit"
        scratch.mkdir()
        groups = group_parts(doc)
        for group, parts in groups.items():
            for part, paths in parts.items():
                if part == "drop":
                    continue
                whole = diff_part(repo, doc, paths)
                self.ok(diff_part(repo, doc, paths, budget=1) == whole,
                        f"{group} {part}: one git call per path gives the same patch")
                literal = git(repo, "diff", "--binary", "--full-index", doc["base"], doc["tree"],
                              "--", *paths, env=LITERAL)
                self.ok(whole == literal, f"{group} {part}: equals git diff --binary --full-index")
                verify_patch(repo, doc, paths, whole, scratch)
        paths = part_paths(doc, "G1", "keep")
        patch = diff_part(repo, doc, paths)
        self.ok(b"new mode 100755" in patch or b"old mode 100644" in patch, "fixture has a mode change")
        corrupt = patch.replace(b"new mode 100755", b"new mode 100644")
        self.refused(verify_patch, repo, doc, paths, corrupt, scratch,
                     needle="does not reproduce the manifest blobs/modes: tool.sh")
        sections = patch.split(b"diff --git ")
        short = b"diff --git ".join(sec for sec in sections if b" b/README.md\n" not in sec)
        self.refused(verify_patch, repo, doc, paths, short, scratch,
                     needle="exported patch changes 2 path(s), the part has 3: README.md")
        # export must run that verification on every patch it writes
        out_dir = self.root / "parts-corrupt"

        def corrupting(repo_, doc_, paths_):
            return diff_part(repo_, doc_, paths_).replace(b"new mode 100755", b"new mode 100644")

        self.refused(cmd_export, doc, repo, "G1", "keep", False, out_dir, None, scratch,
                     make_patch=corrupting, needle="does not reproduce the manifest blobs/modes")
        self.ok(not out_dir.exists(), "a refused patch is never written")
        self.ok(commit_title("G1", "keep", 1).endswith("(1 file)")
                and commit_title("G1", "hold:WP-17", 2).endswith("(2 files)"), "titles pluralised")

    def manifest_cases(self) -> None:
        doc = self.doc

        def edited(path_, **fields):
            changed = json.loads(json.dumps(doc))
            changed["paths"][path_].update(fields)
            return changed

        blob = doc["paths"]["README.md"]["base_blob"]
        for changed, needle in (
                (edited("docs/new.md", base_blob=blob), "base entry inconsistent with status ??"),
                (edited("docs/new.md", base_mode=MODE_FILE, base_blob=blob),
                 "base entry inconsistent with status ??"),
                (edited("README.md", base_mode=None, base_blob=None),
                 "base entry inconsistent with status M"),
                (edited("README.md", base_mode="040000"), "bad base mode or blob"),
                (edited("README.md", mode="100666"), "bad mode or blob"),
                (edited("src/drop.txt", part="keep"), "does not follow verdict DROP"),
                (edited("src/held.rs", part="keep"), "does not follow verdict HOLD"),
                (edited("README.md", part="hold:WP-17"), "does not follow verdict KEEP"),
                (edited("docs/dep.md", override_reason=None), "does not follow verdict KEEP")):
            self.refused(validate_expected, changed, needle=needle)
        validate_expected(json.loads(json.dumps(doc)))
        self.ok(validate_path("a\tb", "u") == "a\tb", "TAB allowed")
        for bad in ("x\ny", "x\ry", "/abs", "a/../b", ".git/x", ""):
            self.refused(validate_path, bad, "unit", needle="unit")
        sums = self.root / "sums"
        sums.mkdir()
        update_sha256sums(sums, {"a\u2028b.patch": "1" * 64, "c\x85d.patch": "2" * 64})
        update_sha256sums(sums, {"a\u2028b.patch": "3" * 64})
        self.ok((sums / "SHA256SUMS").read_bytes().decode().split("\n")
                == [f"{'3' * 64}  a\u2028b.patch", f"{'2' * 64}  c\x85d.patch", ""],
                "SHA256SUMS lines split on LF only")


def self_test(scratch: Path | None) -> int:
    with make_scratch(scratch, "release0110-hunk-split-selftest-") as tmp:
        root = Path(tmp)
        isolate_git(root)
        try:
            test = SelfTest(root)
            test.run()
        except (AssertionError, Refused, subprocess.CalledProcessError) as exc:
            print(f"SELF-TEST FAIL: {exc}", file=sys.stderr)
            return 1
    print(f"PASS: {TOOL} self-test ({test.count} assertions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
