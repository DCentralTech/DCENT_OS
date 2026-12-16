#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Account the frozen WP-00 snapshot as one expected tree; check revisions against it.

Release 0.11.0, WP-01 (replay of the inherited uncommitted work). Accounting is
file-level: every WP-01 verdict covers one whole file, so every inherited path
belongs to exactly one replay part of its ACCOUNTING group: ``keep`` (the
group's base commit), ``hold:WP-NN`` (the group's ``HOLD(WP-NN):`` commit) or
``drop`` (the path keeps its BASE content). A replay override file
``{"<path>": {"part": "hold:<WP>", "reason": "..."}}`` moves a KEEP path into a
hold part when it depends on a held path.

build
    Temporary index from BASE (``git read-tree``), ``git apply --cached`` of
    tracked.patch (skipped when it is empty), then every untracked file of
    untracked.tgz, each checked against untracked.sha256 (100755 when the
    user exec bit is set, as git records it; 100644 with no exec bit; a
    group/other-only exec bit is refused because git and the WP-01 "any exec
    bit" rule disagree there; 120000 for a symlink), then ``git write-tree``
    gives the expected tree T. The snapshot path set must equal ACCOUNTING
    and the verdicts exactly. ``--main`` re-hashes every path in the frozen
    checkout (read-only) and fails on any blob or exec-bit difference; it
    also follows untracked symlinks there, as WP-00 did, to verify their
    untracked.sha256 lines (without --main a link whose target is outside T
    is reported as unverifiable). Writes expected.json, schema 1: {schema,
    base, tree, snapshot_sha256, paths: {path: {status, group, verdict,
    hold_wp, part, base_mode, base_blob, mode, blob}}}.
check
    First binds the manifest to the object store: every base entry must
    equal ``ls-tree BASE`` and BASE plus every row must rebuild exactly the
    expected tree id. Then classifies every manifest path at --rev as
    replayed (mode+blob as in T), at_base (as in BASE) or mismatch (anything
    else, deletion included). A mismatch always fails, a drop path must be
    at_base, and with --fail-unmatched every keep/hold path must be replayed.
    Paths that differ from BASE at --rev but are not in the manifest are
    reported as release-authored with their A/M/D/T status (information
    only; deletions are called out). ``check --snapshot B --accounting A
    --verdicts V --rev R`` (also without the word ``check``) builds the
    manifest in memory first; ``--expected-sha256`` pins an expected.json.
    ``--amendments A`` (either form) applies an audited amendments file
    (see amend); without it nothing about check changes.
amend
    Records one intended deviation from T for a keep/hold path (PLAN-FULL
    5.2: G16 adds the Fund link to the Nano 3S dashboard.html before its
    commit). ``amend --expected E --path P --file F --reason R --plan-ref X
    --out A`` hashes F as ``git add`` would at P (``hash-object -w --path``
    with BASE attributes; 100755 when F has the user exec bit, 100644 when
    not, 120000 when F is a symlink, so the manifest mode is kept unless F
    changes it, which is reported) and writes or updates A with sorted keys:
    {schema: 1, expected_sha256: <sha256 of E>, amendments: {P: {mode,
    blob, reason, plan_ref}}}. ``check --amendments A`` refuses the file
    (exit 2) when it is malformed or has a duplicate JSON key, when
    expected_sha256 is not the manifest in use (the in-memory form compares
    the bytes build would write), when a path is not in the manifest or is
    a drop path, when reason or plan_ref is empty or holds a control,
    format or line-separator character (they are printed on their own
    lines), when mode is not a git file mode, when blob is not a full
    object id of a blob in the object store, or when the amended (mode,
    blob) equals the expected one (no-op) or BASE (that is a DROP verdict,
    not an amendment). An amended path is replayed_amended only with exactly
    the amended (mode, blob), mode included; the unamended expected content
    is a mismatch (the amendment cannot be skipped silently), BASE stays
    at_base like any keep/hold path not yet replayed (pending, so
    --fail-unmatched requires the amended content) and anything else is a
    mismatch. Amended paths are reported separately, with reason and
    plan_ref, in the summary and the --report JSON.

-C may name any directory of a worktree: git runs from its top level.
Only a temporary GIT_INDEX_FILE inside the scratch directory is written, plus
unreferenced loose objects (hash-object -w, write-tree) in the object store.
No worktree, real index or ref is modified. git runs with
GIT_NO_REPLACE_OBJECTS=1: a refs/replace entry cannot stand in for the
stored objects. Paths with a git ``filter``
attribute and ``.gitattributes`` files themselves are refused. Exit codes:
0 pass, 1 check failed, 2 refused input, I/O error or usage error.
``--self-test`` builds its own throwaway git fixtures.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unicodedata
from pathlib import Path

TOOL = "release0110_snapshot_accounting.py"
SELF = os.path.abspath(__file__)
SCHEMA = 1
SNAPSHOT_FILES = ("BASE", "porcelain.z", "tracked.patch", "untracked.z",
                  "untracked.sha256", "untracked.tgz")
MODE_FILE, MODE_EXEC, MODE_LINK = "100644", "100755", "120000"
BLOB_MODES = (MODE_FILE, MODE_EXEC, MODE_LINK)
GROUP_RE = re.compile(r"^G(?:0|[1-9][0-9]?)$")
WP_RE = re.compile(r"^WP[-_ ]?0*([0-9]{1,3})([a-z]?)$", re.IGNORECASE)
OID_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
SHA256_LINE_RE = re.compile(r"^(\\?)([0-9a-f]{64}) [ *](.*)$")
VERDICTS = ("KEEP", "HOLD", "DROP")
STATUSES = ("M", "A", "??")
CLASSES = ("replayed", "at_base", "mismatch")
AMENDED = "replayed_amended"
AMEND_SCHEMA = 1
AMEND_KEYS = ("amendments", "expected_sha256", "schema")
AMEND_ENTRY_KEYS = ("blob", "mode", "plan_ref", "reason")
HEX_RE = re.compile(r"[0-9a-f]+")
# reason/plan_ref: C0/C1 controls and DEL (Cc), format characters such as bidi
# overrides (Cf), lone surrogates (Cs), Unicode line/paragraph separators
TEXT_BANNED = ("Cc", "Cf", "Cs", "Zl", "Zp")
LIST_CAP = 40
SCRUB_ENV = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
             "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE",
             "GIT_PREFIX", "GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS",
             "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS", "GIT_ATTR_SOURCE")


class Refused(Exception):
    """Input, snapshot or repository state refused (exit 2)."""


# --------------------------------------------------------------------------- helpers

def git(repo, *args: str, stdin: bytes | None = None, env: dict | None = None) -> bytes:
    """Run git in ``repo``; raise Refused with stderr on a nonzero exit."""
    rc, out, err = git_rc(repo, *args, stdin=stdin, env=env)
    if rc != 0:
        shown = " ".join(a for a in args[:4])
        raise Refused(f"git {shown} failed (rc {rc}): {err[-2000:]}")
    return out


def git_rc(repo, *args: str, stdin: bytes | None = None, env: dict | None = None):
    full = os.environ.copy()
    for key in SCRUB_ENV:
        full.pop(key, None)
    full["GIT_OPTIONAL_LOCKS"] = "0"
    full["GIT_NO_REPLACE_OBJECTS"] = "1"  # judge the stored objects, never refs/replace
    full["LC_ALL"] = "C"
    if env:
        full.update(env)
    proc = subprocess.run(["git", "-C", os.fspath(repo), *args], input=stdin,
                          capture_output=True, env=full)
    return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", "replace").strip()


def decode_path(raw: bytes, origin: str) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused(f"{origin}: path is not valid UTF-8: {raw!r}") from None


def validate_path(path, origin: str) -> str:
    """Repository-relative, normalised path or Refused. TAB is allowed (git
    and every NUL/line format used here carry it); other C0 controls and DEL
    are refused because the one-path-per-line .paths and sha256sum formats
    cannot carry a newline or carriage return without escaping."""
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


def group_key(group: str) -> int:
    return int(group[1:])


def part_key(part: str):
    if part == "keep":
        return (0, 0, "")
    if part == "drop":
        return (2, 0, "")
    match = WP_RE.match(part[5:])
    return (1, int(match.group(1)), match.group(2).lower())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def blob_id(fmt: str, data: bytes) -> str:
    return hashlib.new(fmt, b"blob %d\0" % len(data) + data).hexdigest()


def capped(items, cap: int = LIST_CAP) -> str:
    items = list(items)
    shown = ", ".join(items[:cap])
    return shown + (f", ... and {len(items) - cap} more" if len(items) > cap else "")


def nul_paths(data: bytes, origin: str) -> list[str]:
    return [validate_path(decode_path(raw, origin), origin)
            for raw in data.split(b"\0") if raw]


def unescape_sha256_name(name: str) -> str:
    out, i = [], 0
    while i < len(name):
        if name[i] == "\\" and i + 1 < len(name):
            out.append({"\\": "\\", "n": "\n", "r": "\r"}.get(name[i + 1], "\\" + name[i + 1]))
            i += 2
        else:
            out.append(name[i])
            i += 1
    return "".join(out)


def sha256_text_lines(text: str) -> list[str]:
    """Split sha256sum output on LF only: str.splitlines() would also split
    file names containing U+0085, U+2028, U+2029 or other Unicode breaks."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def read_sha256_lines(path: Path, origin: str) -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        text = path.read_bytes().decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise Refused(f"{origin}: not valid UTF-8") from None
    for number, line in enumerate(sha256_text_lines(text), 1):
        match = SHA256_LINE_RE.match(line)
        if not match:
            raise Refused(f"{origin}:{number}: not a sha256sum line: {line[:120]!r}")
        name = unescape_sha256_name(match.group(3)) if match.group(1) else match.group(3)
        if name in result:
            raise Refused(f"{origin}:{number}: duplicate entry for {name!r}")
        result[name] = match.group(2)
    return result


def ls_tree(repo, treeish: str) -> dict[str, tuple[str, str]]:
    out = git(repo, "ls-tree", "-r", "-z", "--full-tree", treeish)
    entries: dict[str, tuple[str, str]] = {}
    for record in out.split(b"\0"):
        if not record:
            continue
        meta, _, raw = record.partition(b"\t")
        mode, _kind, oid = meta.decode("ascii").split(" ")
        entries[raw.decode("utf-8", "surrogateescape")] = (mode, oid)
    return entries


C_ESCAPES = {"\\": "\\\\", '"': '\\"', "\t": "\\t", "\n": "\\n", "\r": "\\r"}


def c_quote(path: str) -> str:
    """C-style quoting as git's unquote_c_style() reads it (--stdin-paths)."""
    out = []
    for ch in path:
        if ch in C_ESCAPES:
            out.append(C_ESCAPES[ch])
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\{ord(ch):03o}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def resolve_repo(repo: Path, origin: str = "-C/--repo") -> Path:
    """The top level of a worktree (git apply and pathspecs are relative to
    the current directory), or the repository itself when it is bare."""
    rc, out, err = git_rc(repo, "rev-parse", "--is-bare-repository")
    if rc != 0:
        raise Refused(f"{origin} {repo} is not a git repository: {err[-500:]}")
    if out.strip() == b"true":
        return Path(repo).resolve()
    top = git(repo, "rev-parse", "--show-toplevel").decode("utf-8", "surrogateescape").strip()
    return Path(top).resolve()


def write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp{os.getpid()}")
    with open(tmp, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def make_scratch(parent: Path | None, prefix: str) -> tempfile.TemporaryDirectory:
    """Absolute scratch directory: its paths are handed to ``git -C <repo>``."""
    if parent is not None:
        parent = parent.resolve()
        parent.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix=prefix, dir=parent)


# --------------------------------------------------------------------------- inputs

def load_snapshot(snap: Path) -> dict:
    if not snap.is_dir():
        raise Refused(f"snapshot directory not found: {snap}")
    digests = {}
    for name in SNAPSHOT_FILES:
        f = snap / name
        if f.is_symlink() or not f.is_file():
            raise Refused(f"snapshot file missing or not a regular file: {name}")
        digests[name] = sha256_file(f)
    sums_note = "SHA256SUMS absent"
    if (snap / "SHA256SUMS").is_file():
        sums = read_sha256_lines(snap / "SHA256SUMS", "SHA256SUMS")
        for name in SNAPSHOT_FILES:
            if name not in sums:
                raise Refused(f"snapshot SHA256SUMS does not list {name}")
            if sums[name] != digests[name]:
                raise Refused(f"snapshot SHA256SUMS mismatch for {name}: listed "
                              f"{sums[name][:16]}, file is {digests[name][:16]}")
        sums_note = f"SHA256SUMS verified for {len(SNAPSHOT_FILES)} files"
    try:
        base = (snap / "BASE").read_bytes().decode("ascii").strip()
    except UnicodeDecodeError:
        base = ""
    if not OID_RE.match(base):
        raise Refused(f"snapshot BASE is not a full object id: {base[:80]!r}")

    tracked: dict[str, str] = {}
    porcelain_untracked: list[str] = []
    for record in (snap / "porcelain.z").read_bytes().split(b"\0"):
        if not record:
            continue
        if len(record) < 4 or record[2:3] != b" ":
            raise Refused(f"porcelain.z: malformed entry {record[:80]!r}")
        xy = record[:2].decode("ascii", "replace")
        path = validate_path(decode_path(record[3:], "porcelain.z"), "porcelain.z")
        if path in tracked or path in porcelain_untracked:
            raise Refused(f"porcelain.z: duplicate path {path}")
        if xy == "??":
            porcelain_untracked.append(path)
        elif set(xy) <= {" ", "M", "A"} and xy != "  ":
            tracked[path] = "A" if "A" in xy else "M"
        else:
            raise Refused(f"porcelain.z: unsupported porcelain status {xy!r} for {path} "
                          "(only modified, added and untracked paths are replayable)")

    untracked = nul_paths((snap / "untracked.z").read_bytes(), "untracked.z")
    if len(set(untracked)) != len(untracked):
        raise Refused("untracked.z: duplicate path")
    if set(untracked) != set(porcelain_untracked):
        only_z = sorted(set(untracked) - set(porcelain_untracked))
        only_p = sorted(set(porcelain_untracked) - set(untracked))
        raise Refused("untracked.z and the porcelain '??' entries differ: "
                      f"only in untracked.z: [{capped(only_z)}]; only in porcelain.z: [{capped(only_p)}]")
    sha_map = read_sha256_lines(snap / "untracked.sha256", "untracked.sha256")
    extra = sorted(set(sha_map) - set(untracked))
    if extra:
        raise Refused(f"untracked.sha256 lists paths absent from untracked.z: {capped(extra)}")
    return {"dir": snap.resolve(), "digests": digests, "sums_note": sums_note,
            "base": base, "tracked": tracked, "untracked": sorted(untracked),
            "sha256": sha_map}


def load_json_file(path: Path, origin: str):
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise Refused(f"{origin}: cannot read {path}: {exc.strerror}") from None
    try:
        return json.loads(raw), sha256_bytes(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise Refused(f"{origin}: not valid JSON: {exc}") from None


def load_accounting(path: Path):
    data, digest = load_json_file(path, "ACCOUNTING")
    if not isinstance(data, list):
        raise Refused("ACCOUNTING: top level must be a list of {path,status,group,holds}")
    rows: dict[str, dict] = {}
    for i, row in enumerate(data):
        where = f"ACCOUNTING[{i}]"
        if not isinstance(row, dict):
            raise Refused(f"{where}: not an object")
        path_ = validate_path(row.get("path"), where)
        if path_ in rows:
            raise Refused(f"ACCOUNTING: duplicate path {path_}")
        status = row.get("status")
        if status not in STATUSES:
            raise Refused(f"{where}: status {status!r} not one of {STATUSES}")
        group = row.get("group")
        if not isinstance(group, str) or not GROUP_RE.match(group):
            raise Refused(f"{where}: group {group!r} is not G<number>")
        holds = row.get("holds", [])
        if not isinstance(holds, list):
            raise Refused(f"{where}: holds must be a list")
        rows[path_] = {"status": status, "group": group,
                       "holds": [normalise_wp(h, f"{where}.holds") for h in holds]}
    return rows, digest


def load_verdicts(path: Path):
    data, digest = load_json_file(path, "verdicts")
    if not isinstance(data, dict) or not isinstance(data.get("verdicts"), list):
        raise Refused("verdicts: expected an object with a 'verdicts' list")
    rows: dict[str, dict] = {}
    for i, row in enumerate(data["verdicts"]):
        where = f"verdicts[{i}]"
        if not isinstance(row, dict):
            raise Refused(f"{where}: not an object")
        path_ = validate_path(row.get("path"), where)
        if path_ in rows:
            raise Refused(f"verdicts: duplicate path {path_}")
        verdict = row.get("verdict")
        if verdict not in VERDICTS:
            raise Refused(f"{where}: verdict {verdict!r} not one of {VERDICTS}")
        hold = row.get("hold_wp")
        if verdict == "HOLD":
            hold_wp = normalise_wp(hold, f"{where} ({path_})")
        elif hold not in (None, ""):
            raise Refused(f"{where} ({path_}): {verdict} verdict carries hold_wp {hold!r}")
        else:
            hold_wp = None
        rows[path_] = {"verdict": verdict, "hold_wp": hold_wp}
    return rows, digest


def load_overrides(path: Path | None):
    if path is None:
        return {}, None, "no overrides file given"
    if not path.exists() and not path.is_symlink():
        return {}, None, f"overrides file absent ({path.name}): no overrides"
    if not path.is_file():
        raise Refused(f"overrides: {path} exists but is not a regular file")
    raw = path.read_bytes()
    digest = sha256_bytes(raw)
    if not raw.strip():
        return {}, digest, "overrides file empty: no overrides"
    data, _ = load_json_file(path, "overrides")
    if not isinstance(data, dict):
        raise Refused("overrides: top level must be an object {path: {part, reason}}")
    rows = {}
    for path_, spec in data.items():
        validate_path(path_, "overrides")
        if not isinstance(spec, dict):
            raise Refused(f"overrides[{path_}]: must be an object with part and reason")
        part = spec.get("part")
        if not isinstance(part, str) or not part.startswith("hold:"):
            raise Refused(f"overrides[{path_}]: part {part!r} must be hold:<WP>")
        wp = normalise_wp(part[5:], f"overrides[{path_}]")
        reason = spec.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise Refused(f"overrides[{path_}]: a non-empty reason is required")
        rows[path_] = {"hold_wp": wp, "reason": reason.strip()}
    return rows, digest, f"{len(rows)} override(s)"


def set_difference_message(name: str, have: set, snap: set) -> str | None:
    missing = sorted(snap - have)
    extra = sorted(have - snap)
    if not missing and not extra:
        return None
    msg = [f"path set mismatch between the snapshot and {name}:"]
    if missing:
        msg.append(f"{len(missing)} snapshot path(s) not in {name}: {capped(missing)}")
    if extra:
        msg.append(f"{name} lists {len(extra)} path(s) absent from the snapshot: {capped(extra)}")
    return " ".join(msg)


def compose_manifest(snapshot: dict, accounting: dict, verdicts: dict, overrides: dict) -> dict:
    snap_status = dict(snapshot["tracked"])
    snap_status.update({p: "??" for p in snapshot["untracked"]})
    snap_set = set(snap_status)
    problems = [m for m in (set_difference_message("ACCOUNTING", set(accounting), snap_set),
                            set_difference_message("verdicts", set(verdicts), snap_set)) if m]
    if problems:
        raise Refused(" | ".join(problems))
    wrong_status = sorted(f"{p} (snapshot {snap_status[p]}, ACCOUNTING {accounting[p]['status']})"
                          for p in snap_set if accounting[p]["status"] != snap_status[p])
    if wrong_status:
        raise Refused(f"ACCOUNTING status differs from the snapshot: {capped(wrong_status)}")
    lost = sorted(f"{p} (pre-assigned {'/'.join(accounting[p]['holds'])}, verdict "
                  f"{verdicts[p]['verdict']}{' ' + verdicts[p]['hold_wp'] if verdicts[p]['hold_wp'] else ''})"
                  for p in snap_set if accounting[p]["holds"]
                  and not (verdicts[p]["verdict"] == "HOLD"
                           and verdicts[p]["hold_wp"] in accounting[p]["holds"]))
    if lost:
        raise Refused(f"pre-assigned ACCOUNTING hold not kept by the verdicts: {capped(lost)}")
    for path_, spec in sorted(overrides.items()):
        if path_ not in snap_set:
            raise Refused(f"overrides: {path_} is not an inherited snapshot path")
        if verdicts[path_]["verdict"] != "KEEP":
            raise Refused(f"overrides: {path_} has verdict {verdicts[path_]['verdict']}; "
                          "an override may only move a KEEP path into a hold part")
    manifest = {}
    for path_ in sorted(snap_set):
        verdict = verdicts[path_]
        reason = None
        if verdict["verdict"] == "DROP":
            part = "drop"
        elif verdict["verdict"] == "HOLD":
            part = f"hold:{verdict['hold_wp']}"
        elif path_ in overrides:
            part = f"hold:{overrides[path_]['hold_wp']}"
            reason = overrides[path_]["reason"]
        else:
            part = "keep"
        manifest[path_] = {"status": snap_status[path_], "group": accounting[path_]["group"],
                           "verdict": verdict["verdict"], "hold_wp": verdict["hold_wp"],
                           "part": part, "override_reason": reason}
    return manifest


def check_path_conflicts(paths) -> None:
    pool = set(paths)
    clashes = []
    for path_ in sorted(pool):
        parts = path_.split("/")
        for depth in range(1, len(parts)):
            prefix = "/".join(parts[:depth])
            if prefix in pool:
                clashes.append(f"{prefix} vs {path_}")
    if clashes:
        raise Refused(f"manifest paths conflict (a file is also a directory): {capped(clashes)}")


def check_attributes(repo, base: str, paths) -> None:
    """Refuse filter drivers and attribute files: the expected blobs must not
    depend on external programs or on attributes the replay itself changes."""
    paths = sorted(paths)
    attr_files = [p for p in paths if p.rsplit("/", 1)[-1] == ".gitattributes"]
    if attr_files:
        raise Refused(f"manifest contains .gitattributes files (not supported): {capped(attr_files)}")
    if not paths:
        return
    out = git(repo, f"--attr-source={base}", "check-attr", "-z", "--stdin", "filter",
              stdin=b"".join(p.encode() + b"\0" for p in paths))
    fields = out.split(b"\0")
    filtered = []
    for i in range(0, len(fields) - 2, 3):
        if fields[i + 2] not in (b"unspecified", b"unset"):
            filtered.append(f"{fields[i].decode('utf-8', 'replace')} "
                            f"(filter={fields[i + 2].decode('utf-8', 'replace')})")
    if filtered:
        raise Refused(f"manifest paths carry a git filter attribute (not supported): {capped(filtered)}")


# --------------------------------------------------------------------------- build

def exec_mode(mode: int, origin: str) -> bool:
    """WP-01 rule "100755 when an exec bit is set" read the way git records a
    file (ce_mode: only the user exec bit counts). A file whose exec bits are
    group/other only is refused: git would record 100644, the rule 100755."""
    if mode & 0o100:
        return True
    if mode & 0o011:
        raise Refused(f"{origin}: mode {mode & 0o7777:04o} has a group/other exec bit but no "
                      "user exec bit (git records 100644, the WP-01 rule says 100755); "
                      "fix the file mode in the snapshot source and re-snapshot")
    return False


def read_untracked_tar(tgz: Path, expected: set, sha_map: dict, outdir: Path) -> dict:
    """Extract each member to a flat scratch file; return path -> member record."""
    outdir.mkdir()
    members: dict[str, dict] = {}
    try:
        with tarfile.open(tgz, "r:gz") as archive:
            for number, info in enumerate(archive.getmembers()):
                name = info.name
                if name not in expected:
                    raise Refused(f"untracked.tgz member {name!r} is not listed in untracked.z")
                if name in members:
                    raise Refused(f"untracked.tgz has a duplicate member {name}")
                if info.issym():
                    members[name] = {"kind": "link", "target": os.fsencode(info.linkname)}
                    continue
                if not (info.isreg() or info.islnk()):
                    raise Refused(f"untracked.tgz member {name} has an unsupported tar member "
                                  f"type {info.type!r} (regular files and symlinks only)")
                executable = exec_mode(info.mode, f"untracked.tgz member {name}")
                source = archive.extractfile(info)
                if source is None:
                    raise Refused(f"untracked.tgz member {name} has no readable content")
                dest = outdir / f"{number:06d}"
                digest = hashlib.sha256()
                with open(dest, "wb") as handle:
                    for chunk in iter(lambda: source.read(1 << 20), b""):
                        digest.update(chunk)
                        handle.write(chunk)
                os.chmod(dest, 0o755 if executable else 0o644)
                members[name] = {"kind": "file", "file": dest, "exec": executable,
                                 "sha256": digest.hexdigest()}
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise Refused(f"untracked.tgz cannot be read: {exc}") from None
    missing = sorted(expected - set(members))
    if missing:
        raise Refused(f"{len(missing)} untracked path(s) missing from untracked.tgz: {capped(missing)}")
    bad = []
    for name, member in sorted(members.items()):
        if member["kind"] != "file":
            continue
        listed = sha_map.get(name)
        if listed is None:
            bad.append(f"{name}: no untracked.sha256 line for a regular file")
        elif listed != member["sha256"]:
            bad.append(f"{name}: extracted content differs from untracked.sha256 "
                       f"({member['sha256'][:16]} != {listed[:16]})")
    if bad:
        raise Refused(f"untracked file verification failed: {capped(bad)}")
    return members


def resolve_link(path: str, target: bytes, tree_map: dict, read_link) -> str | None:
    """Follow a symlink chain inside the expected tree; None when it leaves it."""
    current, link_target = path, target
    for _ in range(40):
        try:
            text = link_target.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if not text or text.startswith("/"):
            return None
        joined = posixpath.normpath(posixpath.join(posixpath.dirname(current), text))
        if joined in (".", "..") or joined.startswith("../"):
            return None
        entry = tree_map.get(joined)
        if entry is None:
            return None
        if entry[0] == MODE_LINK:
            current, link_target = joined, read_link(joined, entry[1])
            continue
        return joined if entry[0] in (MODE_FILE, MODE_EXEC) else None
    return None


def filter_attribute(repo, base: str, path_: str) -> bytes:
    out = git(repo, f"--attr-source={base}", "check-attr", "-z", "--stdin", "filter",
              stdin=path_.encode() + b"\0")
    fields = out.split(b"\0")
    return fields[2] if len(fields) > 2 else b"unspecified"


def verify_untracked_links(repo, base: str, links: dict, sha_map: dict, tree_map: dict,
                           regular_sha: dict, main: Path | None = None) -> list[str]:
    """WP-00 hashed an untracked path when ``[ -f path ]`` held, which follows
    symlinks: a link to a regular file has the target's sha256, others none.

    With --main the link is followed in the frozen checkout, exactly as WP-00
    did (the link target itself is compared by main_crosscheck). Without it
    the target is resolved inside the expected tree: an untracked target by
    its tar bytes, a tracked one by its checkout form (``cat-file --filters``,
    so eol/ident conversion is applied). A target outside the tree, or one
    with a filter driver, cannot be verified without --main and is returned
    as a note instead of being refused."""
    def read_link(path_: str, oid: str) -> bytes:
        return links[path_] if path_ in links else git(repo, "cat-file", "blob", oid)

    notes: list[str] = []
    for path_, target in sorted(links.items()):
        listed = sha_map.get(path_)
        shown = target.decode("utf-8", "replace")
        if main is not None:
            followed = main / path_
            if listed is None:
                if followed.is_file():
                    raise Refused(f"untracked.sha256 has no line for symlink {path_} -> {shown}, "
                                  "but it resolves to a regular file in the main checkout")
                continue
            if not followed.is_file():
                raise Refused(f"untracked symlink {path_} -> {shown}: untracked.sha256 lists it, "
                              "but it does not resolve to a regular file in the main checkout")
            if sha256_file(followed) != listed:
                raise Refused(f"untracked symlink {path_} -> {shown}: target content in the "
                              "main checkout differs from untracked.sha256")
            continue
        resolved = resolve_link(path_, target, tree_map, read_link)
        if resolved is None:
            if listed is not None:
                notes.append(f"{path_} -> {shown}: target outside the expected tree; its "
                             "untracked.sha256 line is unverifiable without --main")
            continue
        if listed is None:
            raise Refused(f"untracked.sha256 has no line for symlink {path_} -> {shown}, "
                          f"but its target {resolved} is a regular file")
        if resolved in regular_sha:
            actual = regular_sha[resolved]
        else:
            driver = filter_attribute(repo, base, resolved)
            if driver not in (b"unspecified", b"unset"):
                notes.append(f"{path_} -> {shown}: target {resolved} has a filter driver; its "
                             "untracked.sha256 line is unverifiable without --main")
                continue
            actual = sha256_bytes(git(repo, f"--attr-source={base}", "cat-file", "--filters",
                                      f"--path={resolved}", tree_map[resolved][1]))
        if listed != actual:
            raise Refused(f"untracked symlink {path_} -> {shown}: target content differs "
                          "from untracked.sha256")
    return notes


def resolve_main(main: Path) -> Path:
    top = resolve_repo(main, "--main")
    if top != Path(main).resolve():
        raise Refused(f"--main {main} is not the top level of a checkout (top level is {top})")
    return top


def check_main_head(main: Path, base: str) -> None:
    head = git(main, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    if head != base:
        raise Refused(f"main checkout HEAD {head} is not snapshot BASE {base}")


def main_crosscheck(main: Path, base: str, entries: dict, fmt: str) -> int:
    actual: dict[str, list] = {}
    regular: list[str] = []
    problems: list[str] = []
    for path_ in sorted(entries):
        full = main / path_
        try:
            st = os.lstat(full)
        except FileNotFoundError:
            problems.append(f"{path_}: missing in the main checkout")
            continue
        if stat.S_ISLNK(st.st_mode):
            actual[path_] = [MODE_LINK, blob_id(fmt, os.readlink(os.fsencode(full)))]
        elif stat.S_ISREG(st.st_mode):
            # git's rule (ce_mode): only the user exec bit makes a 100755 entry
            actual[path_] = [MODE_EXEC if st.st_mode & 0o100 else MODE_FILE, None]
            regular.append(path_)
        else:
            problems.append(f"{path_}: not a regular file or symlink in the main checkout")
    if regular:
        out = git(main, f"--attr-source={base}", "hash-object", "--stdin-paths",
                  stdin="".join(c_quote(p) + "\n" for p in regular).encode())
        oids = out.decode().split()
        if len(oids) != len(regular):
            raise Refused("git hash-object --stdin-paths returned the wrong number of ids")
        for path_, oid in zip(regular, oids):
            actual[path_][1] = oid
    for path_, (mode, oid) in sorted(actual.items()):
        want = (entries[path_]["mode"], entries[path_]["blob"])
        if (mode, oid) != want:
            problems.append(f"{path_}: main checkout has {mode} {oid[:12]}, snapshot gives "
                            f"{want[0]} {want[1][:12]}")
    if problems:
        raise Refused(f"the snapshot differs from the main checkout in {len(problems)} path(s): "
                      f"{capped(sorted(problems))}")
    return len(actual)


def expected_entries(manifest: dict, base_map: dict, tree_map: dict, differs: set) -> dict:
    """Join the manifest with BASE and T. Defensive: the snapshot checks
    before it make each refusal here unreachable for a consistent snapshot,
    so the self-test exercises them by calling this function directly."""
    if differs != set(manifest):
        raise Refused("expected tree differs from BASE in a path set other than the manifest: "
                      f"extra [{capped(sorted(differs - set(manifest)))}], unchanged "
                      f"[{capped(sorted(set(manifest) - differs))}]")
    entries = {}
    for path_, row in sorted(manifest.items()):
        base_entry = base_map.get(path_)
        if (base_entry is None) != (row["status"] in ("??", "A")):
            raise Refused(f"{path_}: status {row['status']} disagrees with BASE "
                          f"({'absent' if base_entry is None else 'present'})")
        tree_entry = tree_map.get(path_)
        if tree_entry is None:
            raise Refused(f"{path_}: absent from the expected tree (deletions are not replayable)")
        mode, oid = tree_entry
        if mode not in BLOB_MODES or (base_entry and base_entry[0] not in BLOB_MODES):
            raise Refused(f"{path_}: unsupported mode {mode} (gitlinks are not replayable)")
        entries[path_] = dict(row, base_mode=base_entry[0] if base_entry else None,
                              base_blob=base_entry[1] if base_entry else None,
                              mode=mode, blob=oid)
    return entries


def build_expected(repo: Path, snap_dir: Path, accounting_path: Path, verdicts_path: Path,
                   overrides_path: Path | None, main: Path | None, scratch: Path | None,
                   log=print) -> dict:
    snapshot = load_snapshot(snap_dir)
    accounting, acc_sha = load_accounting(accounting_path)
    verdicts, ver_sha = load_verdicts(verdicts_path)
    overrides, ovr_sha, ovr_note = load_overrides(overrides_path)
    manifest = compose_manifest(snapshot, accounting, verdicts, overrides)
    check_path_conflicts(manifest)
    log(f"snapshot: {len(snapshot['tracked'])} tracked + {len(snapshot['untracked'])} untracked "
        f"path(s); {snapshot['sums_note']}; {ovr_note}")

    repo = resolve_repo(repo)
    main = resolve_main(main) if main is not None else None
    fmt = git(repo, "rev-parse", "--show-object-format").decode().strip() or "sha1"
    base = git(repo, "rev-parse", "--verify", "--end-of-options",
               snapshot["base"] + "^{commit}").decode().strip()
    if main is not None:
        check_main_head(main, base)
    check_attributes(repo, base, manifest)
    snap = snapshot["dir"]
    with make_scratch(scratch, "release0110-accounting-") as tmp:
        tmp_path = Path(tmp)
        index_env = {"GIT_INDEX_FILE": str(tmp_path / "index")}
        git(repo, "read-tree", base, env=index_env)
        if (snap / "tracked.patch").stat().st_size:
            git(repo, "apply", "--cached", "--whitespace=nowarn", str(snap / "tracked.patch"),
                env=index_env)
        else:
            log("tracked.patch is empty: no tracked change to apply")
        changed = git(repo, "diff-index", "--cached", "-z", "--no-renames", "--name-status",
                      base, env=index_env).split(b"\0")
        applied = {}
        for i in range(0, len(changed) - 1, 2):
            applied[decode_path(changed[i + 1], "tracked.patch")] = changed[i].decode()
        if applied != snapshot["tracked"]:
            diff = sorted(f"{p} (patch {applied.get(p, '-')}, porcelain "
                          f"{snapshot['tracked'].get(p, '-')})"
                          for p in set(applied) | set(snapshot["tracked"])
                          if applied.get(p) != snapshot["tracked"].get(p))
            raise Refused(f"tracked.patch changes differ from the porcelain tracked entries: "
                          f"{capped(diff)}")

        members = read_untracked_tar(snap / "untracked.tgz", set(snapshot["untracked"]),
                                     snapshot["sha256"], tmp_path / "untracked")
        records = []
        links = {}
        for path_ in snapshot["untracked"]:
            member = members[path_]
            if member["kind"] == "link":
                oid = git(repo, "hash-object", "-w", "--no-filters", "--stdin",
                          stdin=member["target"]).decode().strip()
                mode = MODE_LINK
                links[path_] = member["target"]
            else:
                oid = git(repo, f"--attr-source={base}", "hash-object", "-w",
                          f"--path={path_}", "--", str(member["file"])).decode().strip()
                mode = MODE_EXEC if member["exec"] else MODE_FILE
            records.append(f"{mode} {oid}\t{path_}".encode() + b"\0")
        git(repo, "update-index", "--add", "-z", "--index-info", stdin=b"".join(records),
            env=index_env)
        tree = git(repo, "write-tree", env=index_env).decode().strip()

    base_map = ls_tree(repo, base)
    tree_map = ls_tree(repo, tree)
    regular_sha = {p: m["sha256"] for p, m in members.items() if m["kind"] == "file"}
    notes = verify_untracked_links(repo, base, links, snapshot["sha256"], tree_map,
                                   regular_sha, main)
    for note in notes:
        log(f"note: untracked symlink {note}")
    differs = set(nul_paths(git(repo, "diff-tree", "-r", "-z", "--no-renames", "--name-only",
                                base, tree), "diff-tree"))
    entries = expected_entries(manifest, base_map, tree_map, differs)
    if main is not None:
        count = main_crosscheck(main, base, entries, fmt)
        log(f"main checkout cross-check: {count} path(s) match blob and mode")
    return {
        "schema": SCHEMA,
        "tool": TOOL,
        "base": base,
        "tree": tree,
        "object_format": fmt,
        "snapshot_sha256": snapshot["digests"],
        "inputs_sha256": {"accounting": acc_sha, "verdicts": ver_sha, "overrides": ovr_sha},
        "paths": entries,
    }


def render_expected(doc: dict) -> bytes:
    return (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode("ascii")


def part_counts(paths: dict) -> dict:
    counts: dict[str, dict[str, int]] = {}
    for row in paths.values():
        counts.setdefault(row["group"], {}).setdefault(row["part"], 0)
        counts[row["group"]][row["part"]] += 1
    return counts


def print_part_counts(paths: dict) -> None:
    counts = part_counts(paths)
    for group in sorted(counts, key=group_key):
        cells = ", ".join(f"{part} {counts[group][part]}"
                          for part in sorted(counts[group], key=part_key))
        print(f"  {group}: {cells}")


# --------------------------------------------------------------------------- check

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
    data, digest = load_json_file(path, "expected manifest")
    if pin is not None and digest != pin.strip().lower():
        raise Refused(f"expected manifest {path} has sha256 {digest}, not the pinned {pin}")
    return validate_expected(data), digest


def base_entry(row: dict):
    return (row["base_mode"], row["base_blob"]) if row["base_mode"] else None


def verify_manifest_objects(repo: Path, doc: dict, scratch: Path | None) -> bool:
    """Bind the manifest rows to the object store before classifying with
    them: base entries must equal ``ls-tree BASE``, and BASE plus every row's
    mode/blob must rebuild exactly the expected tree id (``write-tree
    --missing-ok``, so this works even when T's objects were pruned). The
    tree id commits to every row; only part labels are not bound (validate
    them against the inputs, or pin the manifest with --expected-sha256)."""
    base = doc["base"]
    git(repo, "cat-file", "-e", f"{base}^{{commit}}")
    base_map = ls_tree(repo, base)
    wrong = sorted(p for p, row in doc["paths"].items() if base_map.get(p) != base_entry(row))
    if wrong:
        raise Refused(f"manifest base entries do not match BASE {base} in the object store: "
                      f"{capped(wrong)}")
    records = b"".join(f"{row['mode']} {row['blob']}\t{p}".encode() + b"\0"
                       for p, row in sorted(doc["paths"].items()))
    with make_scratch(scratch, "release0110-accounting-check-") as tmp:
        env = {"GIT_INDEX_FILE": str(Path(tmp) / "index")}
        git(repo, "read-tree", base, env=env)
        git(repo, "update-index", "--add", "-z", "--index-info", stdin=records, env=env)
        rebuilt = git(repo, "write-tree", "--missing-ok", env=env).decode().strip()
    if rebuilt != doc["tree"]:
        raise Refused(f"manifest rows do not reproduce the expected tree: BASE plus the rows "
                      f"gives {rebuilt}, the manifest names {doc['tree']}")
    return git_rc(repo, "cat-file", "-e", f"{doc['tree']}^{{tree}}")[0] == 0


def describe(entry) -> str:
    return "absent" if entry is None else f"{entry[0]} {entry[1][:12]}"


def release_authored(repo: Path, base: str, rev_tree: str, manifest) -> dict[str, str]:
    """Paths that differ from BASE at the revision but are not inherited
    work, with their change status (A added, M modified, D deleted, T type)."""
    fields = git(repo, "diff-tree", "-r", "-z", "--no-renames", "--name-status",
                 base, rev_tree).split(b"\0")
    result: dict[str, str] = {}
    for i in range(0, len(fields) - 1, 2):
        path_ = validate_path(decode_path(fields[i + 1], "diff-tree"), "diff-tree")
        if path_ not in manifest:
            result[path_] = fields[i].decode("ascii", "replace")
    return dict(sorted(result.items()))


# --------------------------------------------------------------------------- amendments

def load_amendments(path: Path) -> dict:
    """Parse an amendments file. Only its shape is checked here;
    bind_amendments checks every entry against the manifest in use and the
    object store. A duplicate JSON key is refused: a JSON reader keeps only
    the last one, so a second entry for a path could hide the first."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise Refused(f"amendments: cannot read {path}: {exc.strerror}") from None
    duplicates: list[str] = []

    def unique_pairs(items):
        obj = {}
        for key, value in items:
            if key in obj:
                duplicates.append(key)
            obj[key] = value
        return obj

    try:
        data = json.loads(raw, object_pairs_hook=unique_pairs)
    except ValueError as exc:  # JSONDecodeError and UnicodeDecodeError
        raise Refused(f"amendments: not valid JSON: {exc}") from None
    if duplicates:
        raise Refused(f"amendments: duplicate JSON key(s) "
                      f"{capped(shown(k) for k in sorted(set(duplicates)))} "
                      "(a key may appear once; JSON readers keep only the last)")
    if not isinstance(data, dict) or sorted(data) != sorted(AMEND_KEYS):
        raise Refused("amendments: top level must be an object with exactly the keys "
                      f"{', '.join(AMEND_KEYS)}")
    if type(data["schema"]) is not int or data["schema"] != AMEND_SCHEMA:
        raise Refused(f"amendments: schema must be {AMEND_SCHEMA}, not {data['schema']!r}")
    rows = data["amendments"]
    if not isinstance(rows, dict) or not rows:
        raise Refused("amendments: 'amendments' must be a non-empty object "
                      "{path: {mode, blob, reason, plan_ref}}")
    shape = sorted(p for p, entry in rows.items()
                   if not isinstance(entry, dict) or sorted(entry) != sorted(AMEND_ENTRY_KEYS))
    if shape:
        raise Refused(f"amendments: entries must be objects with exactly the keys "
                      f"{', '.join(AMEND_ENTRY_KEYS)}: {capped(shown(p) for p in shape)}")
    return {"file": str(path), "sha256": sha256_bytes(raw), "data": data}


def render_amendments(data: dict) -> bytes:
    return (json.dumps(data, indent=1, sort_keys=True) + "\n").encode("ascii")


def shown(text: str) -> str:
    """An untrusted string for a message: as is when printable, else its
    repr, so a newline or ESC in it cannot start or rewrite an output line."""
    return text if text.isprintable() else repr(text)


def text_problem(value) -> str | None:
    """reason and plan_ref are printed on their own lines of check's output
    and must not be able to break or forge one (a newline followed by
    'PASS: ...', an ESC sequence, a bidi override)."""
    if not isinstance(value, str) or not value.strip():
        return "must be a non-empty string"
    bad = sorted({f"U+{ord(ch):04X}" for ch in value
                  if unicodedata.category(ch) in TEXT_BANNED})
    if bad:
        return (f"contains control, format or line-separator character(s) {', '.join(bad)} "
                "(one printable line is required)")
    return None


def object_type(repo: Path, oid: str) -> str | None:
    rc, out, _ = git_rc(repo, "cat-file", "-t", oid)
    return out.decode("ascii", "replace").strip() if rc == 0 else None


def bind_amendments(repo: Path, doc: dict, amend: dict, manifest_sha256: str) -> dict:
    """Bind a parsed amendments file to the manifest in use and the object
    store; return {path: entry plus the unamended expected and base content}.
    An amendment only replaces one keep/hold path's expected (mode, blob) by
    a different blob the object store holds, so it never widens what check
    accepts for any other path, for a drop path, or for BASE content."""
    data = amend["data"]
    if data["expected_sha256"] != manifest_sha256:
        raise Refused(f"amendments {amend['file']}: expected_sha256 {data['expected_sha256']!r} "
                      f"does not match the manifest in use (sha256 {manifest_sha256}); an "
                      "amendments file is bound to exactly one expected.json")
    fmt = git(repo, "rev-parse", "--show-object-format").decode().strip() or "sha1"
    hexlen = 64 if fmt == "sha256" else 40
    problems: list[str] = []
    bound: dict[str, dict] = {}
    for path_, entry in sorted(data["amendments"].items()):
        row = doc["paths"].get(path_)
        if row is None:
            problems.append(f"{shown(path_)}: not a path in the manifest")
            continue
        if row["part"] == "drop":
            problems.append(f"{path_}: part drop (a drop path stays at BASE; it cannot be amended)")
            continue
        for key in ("reason", "plan_ref"):
            problem = text_problem(entry[key])
            if problem is not None:
                problems.append(f"{path_}: {key} {problem}")
        mode, blob = entry["mode"], entry["blob"]
        if mode not in BLOB_MODES:  # only these strings; a JSON number never matches
            problems.append(f"{path_}: mode {mode!r} is not a git file mode "
                            f"({', '.join(BLOB_MODES)})")
        if not isinstance(blob, str) or len(blob) != hexlen or not HEX_RE.fullmatch(blob):
            problems.append(f"{path_}: blob {blob!r} is not a full {fmt} object id")
        else:
            kind = object_type(repo, blob)
            if kind != "blob":
                problems.append(f"{path_}: blob {blob} is not a blob in the object store "
                                f"({kind or 'missing'})")
        if (mode, blob) == (row["mode"], row["blob"]):
            problems.append(f"{path_}: amended {describe((mode, blob))} equals the expected "
                            "content (a no-op amendment)")
        elif (mode, blob) == base_entry(row):
            problems.append(f"{path_}: amended {describe((mode, blob))} equals the BASE content "
                            "(keeping a path at BASE is a DROP verdict, not an amendment)")
        bound[path_] = {"mode": mode, "blob": blob, "reason": entry["reason"],
                        "plan_ref": entry["plan_ref"], "expected_mode": row["mode"],
                        "expected_blob": row["blob"], "part": row["part"], "group": row["group"]}
    if problems:
        raise Refused(f"amendments {amend['file']}: {len(problems)} problem(s): {capped(problems)}")
    return bound


def amend_path(repo: Path, expected_path: Path, path_: str, source: Path, reason: str,
               plan_ref: str, out: Path, scratch: Path | None) -> int:
    doc, digest = load_expected(expected_path)
    repo = resolve_repo(repo)
    verify_manifest_objects(repo, doc, scratch)
    base = doc["base"]
    check_attributes(repo, base, [path_])
    source = Path(os.path.abspath(source))
    st = os.lstat(source)
    if stat.S_ISLNK(st.st_mode):  # git add records the link itself
        mode = MODE_LINK
        blob = git(repo, "hash-object", "-w", "--no-filters", "--stdin",
                   stdin=os.readlink(os.fsencode(source))).decode().strip()
    elif stat.S_ISREG(st.st_mode):
        mode = MODE_EXEC if exec_mode(st.st_mode, f"--file {source}") else MODE_FILE
        blob = git(repo, f"--attr-source={base}", "hash-object", "-w", f"--path={path_}",
                   "--", str(source)).decode().strip()
    else:
        raise Refused(f"--file {source}: not a regular file or symlink")
    if out.exists() or out.is_symlink():
        current = load_amendments(out)["data"]
    else:
        current = {"schema": AMEND_SCHEMA, "expected_sha256": digest, "amendments": {}}
    replaced = path_ in current["amendments"]
    current["amendments"][path_] = {"mode": mode, "blob": blob, "reason": reason.strip(),
                                    "plan_ref": plan_ref.strip()}
    data = render_amendments(current)
    bound = bind_amendments(repo, doc, {"file": str(out), "sha256": sha256_bytes(data),
                                        "data": current}, digest)
    write_atomic(out, data)
    row = doc["paths"][path_]
    print(f"{'replaced' if replaced else 'amended'} {path_} ({row['group']} {row['part']}): "
          f"{mode} {blob} (unamended expected {row['mode']} {row['blob']}, base "
          f"{describe(base_entry(row))})")
    if mode != row["mode"]:
        print(f"NOTE: the amendment changes the mode {row['mode']} -> {mode} "
              f"({'symlink' if mode == MODE_LINK else 'from the exec bit of --file'})")
    print(f"reason: {reason.strip()}; plan_ref: {plan_ref.strip()}")
    print(f"wrote {out} (sha256 {sha256_bytes(data)}): {len(bound)} amendment(s) bound to "
          f"manifest sha256 {digest}")
    return 0


def check_rev(repo: Path, doc: dict, rev: str, fail_unmatched: bool,
              report_path: Path | None, scratch: Path | None = None,
              manifest_sha256: str | None = None, amendments: dict | None = None) -> int:
    """``amendments`` is a parsed file (load_amendments) plus the
    "manifest_sha256" it must be bound to; None keeps the plain rules."""
    repo = resolve_repo(repo)
    base = doc["base"]
    tree_present = verify_manifest_objects(repo, doc, scratch)
    amend_on = amendments is not None
    amended = (bind_amendments(repo, doc, amendments, amendments["manifest_sha256"])
               if amend_on else {})
    names = CLASSES + (AMENDED,) if amend_on else CLASSES
    rev_tree = git(repo, "rev-parse", "--verify", "--end-of-options",
                   f"{rev}^{{tree}}").decode().strip()
    rev_map = ls_tree(repo, rev_tree)
    classes: dict[str, str] = {}
    counts: dict[str, dict[str, dict[str, int]]] = {}
    failures = {"mismatch": [], "drop_not_at_base": [], "pending": []}
    for path_, row in sorted(doc["paths"].items()):
        actual = rev_map.get(path_)
        want = (row["mode"], row["blob"])
        at_base = base_entry(row)
        amend = amended.get(path_)
        if amend is not None:
            target = (amend["mode"], amend["blob"])
            if actual == target:
                cls = AMENDED
            elif actual == at_base:
                cls = "at_base"
            else:
                cls = "mismatch"
                if actual == want:
                    failures["mismatch"].append(
                        f"{path_}: has the unamended expected content {describe(want)}; the "
                        f"amendment ({amend['plan_ref']}) requires {describe(target)}")
                else:
                    failures["mismatch"].append(
                        f"{path_}: {describe(actual)} (amended to {describe(target)}, unamended "
                        f"expected {describe(want)}, base {describe(at_base)})")
        elif actual == want:
            cls = "replayed"
        elif actual == at_base:
            cls = "at_base"
        else:
            cls = "mismatch"
            failures["mismatch"].append(f"{path_}: {describe(actual)} (expected {describe(want)}, "
                                        f"base {describe(at_base)})")
        classes[path_] = cls
        if amend is not None:
            amend["class"] = cls
        cell = counts.setdefault(row["group"], {}).setdefault(
            row["part"], {name: 0 for name in names})
        cell[cls] += 1
        if row["part"] == "drop" and cls == "replayed":
            failures["drop_not_at_base"].append(path_)
        if fail_unmatched and row["part"] != "drop" and cls == "at_base":
            failures["pending"].append(path_)
    authored = release_authored(repo, base, rev_tree, doc["paths"])
    by_status: dict[str, int] = {}
    for status in authored.values():
        by_status[status] = by_status.get(status, 0) + 1
    deleted = [p for p, status in authored.items() if status == "D"]

    if manifest_sha256 is not None:
        print(f"manifest sha256 {manifest_sha256}")
    print(f"manifest rows verified against BASE and the expected tree {doc['tree']}"
          + ("" if tree_present else " (tree id rebuilt; T itself is not in this object store)"))
    print(f"check rev {rev} (tree {rev_tree}) against base {base}, expected tree {doc['tree']}")

    def amended_cell(cell) -> str:
        return f" {cell[AMENDED]:>8}" if amend_on else ""

    print(f"{'group':<6} {'part':<12} {'paths':>6} {'replayed':>9}"
          + (f" {'amended':>8}" if amend_on else "") + f" {'at_base':>8} {'mismatch':>9}")
    totals = {name: 0 for name in names}
    for group in sorted(counts, key=group_key):
        for part in sorted(counts[group], key=part_key):
            cell = counts[group][part]
            for name in names:
                totals[name] += cell[name]
            print(f"{group:<6} {part:<12} {sum(cell.values()):>6} {cell['replayed']:>9}"
                  f"{amended_cell(cell)} {cell['at_base']:>8} {cell['mismatch']:>9}")
    print(f"{'all':<6} {'all':<12} {sum(totals.values()):>6} {totals['replayed']:>9}"
          f"{amended_cell(totals)} {totals['at_base']:>8} {totals['mismatch']:>9}")
    if amend_on:
        print(f"amendments {amendments['file']} (sha256 {amendments['sha256']}) bound to manifest "
              f"sha256 {amendments['manifest_sha256']}: {len(amended)} path(s), "
              f"{totals[AMENDED]} replayed as amended")
        for path_, amend in amended.items():
            print(f"  {amend['class']} {path_} ({amend['group']} {amend['part']}): amended "
                  f"{describe((amend['mode'], amend['blob']))}, unamended expected "
                  f"{describe((amend['expected_mode'], amend['expected_blob']))}")
            print(f"    reason: {amend['reason']} [plan_ref: {amend['plan_ref']}]")
    status_text = ", ".join(f"{k} {by_status[k]}" for k in sorted(by_status))
    print(f"release-authored (differ from BASE, not in the manifest; information only): "
          f"{len(authored)}" + (f" ({status_text})" if status_text else ""))
    for path_, status in list(authored.items())[:LIST_CAP]:
        print(f"  {status} {path_}")
    if len(authored) > LIST_CAP:
        print(f"  ... and {len(authored) - LIST_CAP} more")
    if deleted:
        print(f"NOTE: {len(deleted)} release-authored deletion(s) of BASE files (information "
              f"only, review them): {capped(deleted)}")
    messages = {"mismatch": ("path(s) match neither the required (amended where an amendment "
                             "applies, else expected) nor the BASE content" if amend_on else
                             "path(s) match neither the expected nor the BASE content"),
                "drop_not_at_base": "drop path(s) are not at BASE",
                "pending": "keep/hold path(s) still at BASE (--fail-unmatched)"}
    failed = False
    for key, text in messages.items():
        items = failures[key]
        if items:
            failed = True
            print(f"FAIL: {len(items)} {text}:")
            for item in items[:LIST_CAP]:
                print(f"  {item}")
            if len(items) > LIST_CAP:
                print(f"  ... and {len(items) - LIST_CAP} more")
    if report_path is not None:
        report = {"schema": SCHEMA, "tool": TOOL, "rev": rev, "rev_tree": rev_tree,
                  "base": base, "tree": doc["tree"], "manifest_sha256": manifest_sha256,
                  "fail_unmatched": fail_unmatched,
                  "counts": counts, "totals": totals, "classes": classes,
                  "release_authored": list(authored),
                  "release_authored_status": authored,
                  "release_authored_deleted": deleted, "failures": failures,
                  "result": "fail" if failed else "pass"}
        if amend_on:
            report["amendments"] = {
                "file": amendments["file"], "file_sha256": amendments["sha256"],
                "expected_sha256": amendments["manifest_sha256"],
                "paths": {p: {k: a[k] for k in ("mode", "blob", "reason", "plan_ref",
                                                 "expected_mode", "expected_blob", "class")}
                          for p, a in amended.items()}}
        write_atomic(report_path, (json.dumps(report, indent=1, sort_keys=True) + "\n").encode())
    if failed:
        return 1
    print(f"PASS: 0 mismatch; drop paths at BASE"
          + ("; every keep/hold path replayed" if fail_unmatched else "")
          + (f"; {totals[AMENDED]}/{len(amended)} amended path(s) replayed as amended"
             if amend_on else ""))
    return 0


# --------------------------------------------------------------------------- CLI

def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog=TOOL, formatter_class=argparse.RawDescriptionHelpFormatter,
        description=__doc__.split("\n\n")[0],
        epilog="Exit codes: 0 pass, 1 check failed, 2 refused input or usage error.")
    parser.add_argument("--self-test", action="store_true",
                        help="build a throwaway git fixture and test every refusal")
    parser.add_argument("--scratch", type=Path, default=None,
                        help="parent directory for temporary files (default: system temp)")
    sub = parser.add_subparsers(dest="cmd")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-C", "--repo", type=Path, default=Path("."),
                        help="git repository or worktree to run git in (default: cwd)")
    common.add_argument("--scratch", type=Path, default=argparse.SUPPRESS,
                        help="parent directory for temporary files")
    inputs = argparse.ArgumentParser(add_help=False)
    inputs.add_argument("--snapshot", type=Path, help="WP-00 snapshot directory (B)")
    inputs.add_argument("--accounting", type=Path, help="WP-01 ACCOUNTING.json")
    inputs.add_argument("--verdicts", type=Path, help="WP-01 verdicts.json")
    inputs.add_argument("--overrides", type=Path, help="replay-overrides.json (optional)")
    inputs.add_argument("--main", type=Path,
                        help="frozen main checkout to cross-check every path against (read-only)")
    build = sub.add_parser("build", parents=[common, inputs],
                           help="build expected.json from the snapshot")
    build.add_argument("--out", type=Path, required=True, help="expected.json to write")
    check = sub.add_parser("check", parents=[common, inputs],
                           help="classify a revision against the manifest")
    check.add_argument("--expected", type=Path, help="expected.json from build")
    check.add_argument("--expected-sha256",
                       help="refuse unless expected.json has exactly this sha256")
    check.add_argument("--rev", required=True, help="revision to check")
    check.add_argument("--fail-unmatched", action="store_true",
                       help="fail unless every keep/hold path is replayed")
    check.add_argument("--report", type=Path, help="also write a JSON report here")
    check.add_argument("--amendments", type=Path,
                       help="audited amendments file (written by amend) bound to this manifest")
    amend = sub.add_parser("amend", parents=[common],
                           help="record an intended deviation from T in an amendments file")
    amend.add_argument("--expected", type=Path, required=True, help="expected.json from build")
    amend.add_argument("--path", required=True, help="manifest path (keep or hold part) to amend")
    amend.add_argument("--file", type=Path, required=True,
                       help="the amended content, hashed as git add would at --path")
    amend.add_argument("--reason", required=True, help="why the replay deviates from T")
    amend.add_argument("--plan-ref", required=True, help="the plan section that requires it")
    amend.add_argument("--out", type=Path, required=True,
                       help="amendments file to write or update")
    args = parser.parse_args(argv)
    args.parser = parser
    return args


def first_command_word(argv: list[str]) -> str | None:
    """The first argument after the top-level options (--scratch, --self-test)."""
    i = 0
    while i < len(argv):
        if argv[i] == "--scratch":
            i += 2
        elif argv[i].startswith("--scratch=") or argv[i] == "--self-test":
            i += 1
        else:
            return argv[i]
    return None


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and not any(a in ("build", "check") for a in argv) \
            and first_command_word(argv) != "amend" \
            and "--self-test" not in argv and not {"-h", "--help"} & set(argv):
        argv = ["check", *argv]  # plan form: --snapshot B ... --rev R [--fail-unmatched]
    args = parse_args(argv)
    try:
        if args.self_test:
            return self_test(args.scratch)
        if args.cmd is None:
            args.parser.print_usage(sys.stderr)
            return 2
        if args.cmd == "amend":
            return amend_path(args.repo, args.expected, args.path, args.file, args.reason,
                              args.plan_ref, args.out, args.scratch)
        amendments = None
        if args.cmd == "check" and args.amendments is not None:
            amendments = load_amendments(args.amendments)  # shape first: fail fast
        need = ("snapshot", "accounting", "verdicts")
        digest = None
        if args.cmd == "build" or args.expected is None:
            missing = [f"--{n}" for n in need if getattr(args, n) is None]
            if missing:
                raise Refused(
                    f"{args.cmd} needs {', '.join(missing)}"
                    + (" (or --expected <expected.json>). The DROP verdicts decide which paths "
                       "must stay at BASE, so a snapshot alone cannot be checked; give "
                       "--accounting ACCOUNTING.json --verdicts verdicts.json [--overrides ...]"
                       if args.cmd == "check" else ""))
            if args.cmd == "check" and args.expected_sha256 is not None:
                raise Refused("--expected-sha256 pins an --expected file")
            doc = build_expected(args.repo, args.snapshot, args.accounting, args.verdicts,
                                 args.overrides, args.main, args.scratch)
        else:
            if any(getattr(args, n) is not None for n in (*need, "overrides", "main")):
                raise Refused("check takes either --expected or --snapshot/--accounting/--verdicts")
            doc, digest = load_expected(args.expected, args.expected_sha256)
        if args.cmd == "build":
            data = render_expected(doc)
            write_atomic(args.out, data)
            print(f"expected tree {doc['tree']} (base {doc['base']}), {len(doc['paths'])} paths")
            print_part_counts(doc["paths"])
            print(f"wrote {args.out} (sha256 {sha256_bytes(data)})")
            return 0
        if amendments is not None:
            # in-memory form: bind to the exact bytes build would write
            amendments["manifest_sha256"] = (digest if digest is not None
                                             else sha256_bytes(render_expected(doc)))
        return check_rev(args.repo, doc, args.rev, args.fail_unmatched, args.report,
                         args.scratch, digest, amendments)
    except Refused as exc:
        print(f"{TOOL}: REFUSED: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        where = f" ({exc.filename})" if getattr(exc, "filename", None) else ""
        print(f"{TOOL}: REFUSED: I/O error{where}: {exc.strerror or exc}", file=sys.stderr)
        return 2


# --------------------------------------------------------------------------- self-test

FIXTURE_ACCOUNTING = (
    ("README.md", "M", "G1", []), ("tool.sh", "M", "G1", []),
    ("data.bin", "M", "G1", ["WP-17"]), ("link", "??", "G1", []),
    ("src/lib.rs", "M", "G2", []), ("src/held.rs", "M", "G2", []),
    ("src/drop.txt", "M", "G2", []), ("docs/new.md", "??", "G2", []),
    ("docs/crlf.txt", "??", "G2", []), ("scripts/new.sh", "??", "G2", []),
    ("docs/held-new.md", "??", "G2", []),
)
FIXTURE_VERDICTS = {
    "README.md": ("KEEP", None), "tool.sh": ("KEEP", None), "data.bin": ("HOLD", "wp17"),
    "link": ("KEEP", None), "src/lib.rs": ("KEEP", None), "src/held.rs": ("HOLD", "WP-17"),
    "src/drop.txt": ("DROP", None), "docs/new.md": ("KEEP", None),
    "docs/crlf.txt": ("KEEP", None), "scripts/new.sh": ("HOLD", "WP-9"),
    "docs/held-new.md": ("HOLD", "WP-17"),
}
FIXTURE_PARTS = {
    "README.md": "keep", "tool.sh": "keep", "link": "keep", "data.bin": "hold:WP-17",
    "src/lib.rs": "keep", "docs/crlf.txt": "keep", "src/held.rs": "hold:WP-17",
    "docs/held-new.md": "hold:WP-17", "docs/new.md": "hold:WP-17",
    "scripts/new.sh": "hold:WP-09", "src/drop.txt": "drop",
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


def write_snapshot_sums(snap: Path) -> None:
    lines = [f"{sha256_file(f)}  {f.name}\n" for f in sorted(snap.iterdir())
             if f.is_file() and f.name != "SHA256SUMS"]
    (snap / "SHA256SUMS").write_text("".join(lines))


def write_tgz(out: Path, members: list) -> None:
    """members: (name, kind, data, mode); kind file|link|fifo."""
    with tarfile.open(out, "w:gz", format=tarfile.GNU_FORMAT) as archive:
        for name, kind, data, mode in members:
            info = tarfile.TarInfo(name)
            info.mode = mode
            if kind == "link":
                info.type, info.linkname = tarfile.SYMTYPE, data.decode()
                archive.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))


def make_snapshot(main: Path, snap: Path) -> None:
    """Mirror the WP-00 snapshot recipe (snap.sh plus the untracked tar)."""
    snap.mkdir()
    (snap / "BASE").write_bytes(git(main, "rev-parse", "HEAD"))
    (snap / "HEAD_REF").write_bytes(git(main, "symbolic-ref", "HEAD"))
    (snap / "porcelain.z").write_bytes(git(main, "status", "--porcelain=v1", "-z", "-uall"))
    (snap / "tracked.patch").write_bytes(git(main, "diff", "--binary", "HEAD"))
    listing = git(main, "ls-files", "-o", "--exclude-standard", "-z")
    (snap / "untracked.z").write_bytes(listing)
    lines = []
    for raw in listing.split(b"\0"):
        if raw and (main / os.fsdecode(raw)).is_file():  # [ -f "$f" ] follows symlinks
            lines.append(f"{sha256_file(main / os.fsdecode(raw))}  {os.fsdecode(raw)}\n")
    (snap / "untracked.sha256").write_bytes("".join(lines).encode("utf-8", "surrogateescape"))
    if shutil.which("tar"):
        subprocess.run(["tar", "--null", "-T", str(snap / "untracked.z"), "-czf",
                        str(snap / "untracked.tgz")], cwd=main, check=True)
    else:
        with tarfile.open(snap / "untracked.tgz", "w:gz", format=tarfile.GNU_FORMAT) as tf:
            for raw in listing.split(b"\0"):
                if raw:
                    tf.add(str(main / os.fsdecode(raw)), arcname=os.fsdecode(raw),
                           recursive=False)
    write_snapshot_sums(snap)


def write_inputs(root: Path, accounting=FIXTURE_ACCOUNTING, verdicts=None, overrides=None):
    verdicts = FIXTURE_VERDICTS if verdicts is None else verdicts
    acc = [{"path": p, "status": s, "group": g, "holds": h, "wp34_overlap": False}
           for p, s, g, h in accounting]
    rows = []
    for path_, (verdict, hold) in verdicts.items():
        row = {"path": path_, "verdict": verdict, "risk": "low", "reason": "fixture", "unit": "G1-1"}
        if hold is not None:
            row["hold_wp"] = hold
        rows.append(row)
    if overrides is None:
        overrides = {"docs/new.md": {"part": "hold:WP-17",
                                     "reason": "uses an item from held src/held.rs"}}
    (root / "ACCOUNTING.json").write_text(json.dumps(acc, indent=1))
    (root / "verdicts.json").write_text(json.dumps({"meta": {}, "verdicts": rows}, indent=1))
    (root / "overrides.json").write_text(json.dumps(overrides, indent=1))
    return root / "ACCOUNTING.json", root / "verdicts.json", root / "overrides.json"


def make_fixture(root: Path) -> dict:
    main = root / "main"
    main.mkdir()
    git(main, "init", "-q")
    write_files(main, {
        ".gitattributes": b"*.txt text eol=lf\n*.flt filter=selftest\n",
        "README.md": b"base readme\n", "tool.sh": b"#!/bin/sh\necho base\n",
        "data.bin": bytes(range(256)) * 8, "src/lib.rs": b"pub fn base() {}\n",
        "src/held.rs": b"pub fn held() {}\n", "src/drop.txt": b"generated v1\n",
        "unchanged.txt": b"never touched\n",
    })
    git(main, "add", "-A")
    git(main, "commit", "-q", "-m", "base")
    base = git(main, "rev-parse", "HEAD").decode().strip()
    write_files(main, {
        "README.md": b"base readme\ninherited line\n",
        "tool.sh": b"#!/bin/sh\necho inherited\n",
        "data.bin": bytes(reversed(range(256))) * 8 + b"\x00tail",
        "src/lib.rs": b"pub fn base() {}\npub fn inherited() {}\n",
        "src/held.rs": b"pub fn held() { /* risky */ }\n",
        "src/drop.txt": b"generated v2\n",
        "docs/new.md": b"# new\n", "docs/crlf.txt": b"line one\r\nline two\r\n",
        "docs/held-new.md": b"# held\n", "scripts/new.sh": b"#!/bin/sh\necho new\n",
    })
    os.chmod(main / "tool.sh", 0o755)
    os.chmod(main / "scripts/new.sh", 0o755)
    os.symlink("tool.sh", main / "link")
    snap = root / "B"
    make_snapshot(main, snap)
    inputs = root / "inputs"
    inputs.mkdir()
    acc, ver, ovr = write_inputs(inputs)
    return {"main": main, "snap": snap, "acc": acc, "ver": ver, "ovr": ovr, "base": base,
            "root": root}


MINI_UNTRACKED = ("tab\tname.txt", "line sep.txt", "nel\u0085.txt", "to-crlf",
                  "to-outside", "to-abs")


def make_mini_fixture(root: Path) -> dict:
    """Legal snapshot shapes absent from the real data: no tracked change
    (empty tracked.patch), a TAB and Unicode line breaks in file names, and
    untracked symlinks to an eol=crlf tracked file, to ../outside and to an
    absolute path."""
    mini = root / "mini"
    mini.mkdir(parents=True)
    git(mini, "init", "-q")
    write_files(mini, {".gitattributes": b"*.crlf text eol=crlf\n", "a.crlf": b"x\r\ny\r\n",
                       "keep.txt": b"kept\n"})
    git(mini, "add", "-A")
    git(mini, "commit", "-q", "-m", "base")
    base = git(mini, "rev-parse", "HEAD").decode().strip()
    write_files(mini, {"tab\tname.txt": b"tab\n", "line sep.txt": b"line sep\n",
                       "nel\u0085.txt": b"next line\n"})
    outside = root / "outside.txt"
    outside.write_bytes(b"outside the repository\n")
    os.symlink("a.crlf", mini / "to-crlf")
    os.symlink("../outside.txt", mini / "to-outside")
    os.symlink(str(outside.resolve()), mini / "to-abs")
    snap = root / "mini-B"
    make_snapshot(mini, snap)
    inputs = root / "mini-inputs"
    inputs.mkdir()
    acc, ver, ovr = write_inputs(inputs, accounting=[(p, "??", "G1", []) for p in MINI_UNTRACKED],
                                 verdicts={p: ("KEEP", None) for p in MINI_UNTRACKED},
                                 overrides={})
    return {"main": mini, "snap": snap, "acc": acc, "ver": ver, "ovr": ovr, "base": base,
            "outside": outside}


def oracle_tree(repo: Path, index: Path) -> str:
    """Independent expectation: what ``git add -A`` would commit."""
    env = {"GIT_INDEX_FILE": str(index)}
    git(repo, "read-tree", "HEAD", env=env)
    git(repo, "add", "-A", env=env)
    return git(repo, "write-tree", env=env).decode().strip()


class SelfTest:
    def __init__(self, root: Path):
        self.root = root
        self.count = 0
        self.fx = make_fixture(root)
        self.main = self.fx["main"]

    def ok(self, cond, what: str) -> None:
        self.count += 1
        if not cond:
            raise AssertionError(what)

    def run_tool(self, *args) -> tuple[int, str]:
        proc = subprocess.run([sys.executable, "-I", SELF, *map(str, args)],
                              capture_output=True, text=True)
        return proc.returncode, proc.stdout + proc.stderr

    def expect(self, rc_want: int, needle: str | None, *args) -> str:
        rc, out = self.run_tool(*args)
        self.ok(rc == rc_want, f"rc {rc} != {rc_want} for {args}:\n{out}")
        if needle is not None:
            self.ok(needle in out, f"{needle!r} not in output of {args}:\n{out}")
        return out

    def refused(self, func, *args, needle: str, **kwargs) -> None:
        try:
            func(*args, **kwargs)
        except Refused as exc:
            self.ok(needle in str(exc), f"{needle!r} not in {exc}")
        else:
            self.ok(False, f"{func.__name__}{args} was not refused (wanted {needle!r})")

    def build_args(self, snap=None, acc=None, ver=None, ovr=None, out=None, main=None,
                   repo=None):
        args = ["build", "-C", repo or self.main, "--scratch", self.root / "scratch",
                "--snapshot", snap or self.fx["snap"], "--accounting", acc or self.fx["acc"],
                "--verdicts", ver or self.fx["ver"], "--overrides", ovr or self.fx["ovr"],
                "--out", out or self.root / "case-out.json"]
        if main is not None:
            args += ["--main", main]
        return args

    def case_dir(self, name: str) -> Path:
        path = self.root / "cases" / name
        path.mkdir(parents=True)
        return path

    def snapshot_copy(self, name: str) -> Path:
        dest = self.case_dir(name) / "B"
        shutil.copytree(self.fx["snap"], dest)
        return dest

    def tree_with(self, start: str, updates: dict) -> str:
        env = {"GIT_INDEX_FILE": str(self.root / "work.idx")}
        git(self.main, "read-tree", start, env=env)
        for path_, entry in updates.items():
            if entry is None:
                git(self.main, "update-index", "--force-remove", "--", path_, env=env)
            else:
                git(self.main, "update-index", "--add", "--cacheinfo",
                    f"{entry[0]},{entry[1]},{path_}", env=env)
        return git(self.main, "write-tree", env=env).decode().strip()

    def commit(self, tree: str, message: str) -> str:
        return git(self.main, "commit-tree", tree, "-p", self.fx["base"], "-m",
                   message).decode().strip()

    def run(self) -> None:
        fx, main = self.fx, self.main
        expected = self.root / "expected.json"
        # --- build: passing case, against an independent `git add -A` oracle
        self.expect(0, "wrote", *self.build_args(out=expected, main=main))
        doc = json.loads(expected.read_text())
        oracle = oracle_tree(main, self.root / "oracle.idx")
        self.ok(doc["tree"] == oracle, f"tree {doc['tree']} != git add -A oracle {oracle}")
        self.ok(doc["schema"] == 1 and doc["base"] == fx["base"], "schema/base")
        self.ok(sorted(doc["snapshot_sha256"]) == sorted(SNAPSHOT_FILES), "snapshot digests")
        paths = doc["paths"]
        self.ok({p: r["part"] for p, r in paths.items()} == FIXTURE_PARTS, f"parts {paths}")
        self.ok(paths["tool.sh"]["mode"] == MODE_EXEC and paths["tool.sh"]["base_mode"] == MODE_FILE,
                "tracked exec-bit change recorded")
        self.ok(paths["scripts/new.sh"]["mode"] == MODE_EXEC
                and paths["scripts/new.sh"]["base_mode"] is None, "untracked exec file mode")
        self.ok(paths["link"]["mode"] == MODE_LINK
                and paths["link"]["blob"] == blob_id("sha1", b"tool.sh"), "untracked symlink")
        self.ok(paths["docs/crlf.txt"]["blob"] == blob_id("sha1", b"line one\nline two\n"),
                "untracked blob passes the eol=lf clean conversion like git add")
        self.ok(paths["data.bin"]["hold_wp"] == "WP-17"
                and paths["scripts/new.sh"]["hold_wp"] == "WP-09", "hold_wp normalised")
        self.ok(paths["docs/new.md"]["override_reason"] and paths["docs/new.md"]["verdict"] == "KEEP",
                "override recorded")
        self.expect(0, "wrote", *self.build_args(out=self.root / "again.json"))
        self.ok((self.root / "again.json").read_bytes() == expected.read_bytes(),
                "build output is deterministic")
        # -C names a subdirectory: git still runs from the top level
        self.expect(0, "wrote", *self.build_args(out=self.root / "subdir.json", repo=main / "src"))
        self.ok((self.root / "subdir.json").read_bytes() == expected.read_bytes(),
                "-C <subdirectory> builds the same manifest")
        # absent overrides file: no override applies
        out = self.root / "no-ovr.json"
        self.expect(0, "overrides file absent", *self.build_args(
            ovr=self.root / "missing-overrides.json", out=out))
        self.ok(json.loads(out.read_text())["paths"]["docs/new.md"]["part"] == "keep",
                "absent overrides keep the KEEP part")

        self.negative_inputs()
        self.negative_snapshot()
        self.negative_main()
        self.unit_checks(doc)
        self.check_cases(doc, expected)
        self.amendment_cases(doc, expected)
        self.mini_cases()

    def negative_inputs(self) -> None:
        acc_rows = list(FIXTURE_ACCOUNTING)
        cases = {
            "acc-missing": (dict(accounting=acc_rows[1:]), "snapshot path(s) not in ACCOUNTING"),
            "acc-extra": (dict(accounting=acc_rows + [("ghost.rs", "M", "G2", [])]),
                          "ACCOUNTING lists 1 path(s) absent from the snapshot"),
            "acc-dup": (dict(accounting=acc_rows + [acc_rows[0]]), "ACCOUNTING: duplicate path"),
            "acc-status": (dict(accounting=[("README.md", "??", "G1", [])] + acc_rows[1:]),
                           "ACCOUNTING status differs"),
            "acc-group": (dict(accounting=[("README.md", "M", "Gx", [])] + acc_rows[1:]),
                          "is not G<number>"),
            "acc-hold-lost": (dict(verdicts=dict(FIXTURE_VERDICTS, **{"data.bin": ("KEEP", None)})),
                              "pre-assigned ACCOUNTING hold not kept"),
            "ver-missing": (dict(verdicts={k: v for k, v in FIXTURE_VERDICTS.items()
                                           if k != "link"}), "snapshot path(s) not in verdicts"),
            "ver-extra": (dict(verdicts=dict(FIXTURE_VERDICTS, **{"ghost.rs": ("KEEP", None)})),
                          "verdicts lists 1 path(s) absent from the snapshot"),
            "ver-bad": (dict(verdicts=dict(FIXTURE_VERDICTS, **{"link": ("REVERT", None)})),
                        "verdict 'REVERT' not one of"),
            "ver-hold-none": (dict(verdicts=dict(FIXTURE_VERDICTS, **{"link": ("HOLD", None)})),
                              "is not of the form WP-NN"),
            "ver-hold-bad": (dict(verdicts=dict(FIXTURE_VERDICTS, **{"link": ("HOLD", "WP-x")})),
                             "is not of the form WP-NN"),
            "ver-keep-hold": (dict(verdicts=dict(FIXTURE_VERDICTS, **{"link": ("KEEP", "WP-17")})),
                              "KEEP verdict carries hold_wp"),
            "ovr-unknown": (dict(overrides={"ghost.rs": {"part": "hold:WP-17", "reason": "x"}}),
                            "is not an inherited snapshot path"),
            "ovr-drop": (dict(overrides={"src/drop.txt": {"part": "hold:WP-17", "reason": "x"}}),
                         "may only move a KEEP path"),
            "ovr-hold": (dict(overrides={"src/held.rs": {"part": "hold:WP-20", "reason": "x"}}),
                         "may only move a KEEP path"),
            "ovr-part": (dict(overrides={"docs/new.md": {"part": "keep", "reason": "x"}}),
                         "must be hold:<WP>"),
            "ovr-reason": (dict(overrides={"docs/new.md": {"part": "hold:WP-17"}}),
                           "a non-empty reason is required"),
        }
        for name, (kwargs, needle) in cases.items():
            acc, ver, ovr = write_inputs(self.case_dir(name), **kwargs)
            self.expect(2, needle, *self.build_args(acc=acc, ver=ver, ovr=ovr))
        bad = self.case_dir("bad-json") / "verdicts.json"
        bad.write_text("{not json")
        self.expect(2, "not valid JSON", *self.build_args(ver=bad))
        # I/O problems are refusals (rc 2), never the rc 1 of a failed check
        self.expect(2, "is not a regular file", *self.build_args(ovr=self.case_dir("ovr-dir")))
        blocker = self.case_dir("io") / "a-file"
        blocker.write_text("not a directory\n")
        self.expect(2, "REFUSED: I/O error", *self.build_args(out=blocker / "expected.json"))

    def negative_snapshot(self) -> None:
        main = self.main
        listing = [os.fsdecode(r) for r in (self.fx["snap"] / "untracked.z").read_bytes().split(b"\0") if r]

        def members(alter=None, skip=None, modes=None, links=None, extra=()):
            rows = []
            for name in listing:
                full = main / name
                if name == skip:
                    continue
                if full.is_symlink():
                    target = (links or {}).get(name, os.readlink(full))
                    rows.append((name, "link", target.encode(), 0o777))
                else:
                    data = full.read_bytes()
                    if alter and name in alter:
                        data = alter[name]
                    mode = 0o755 if os.access(full, os.X_OK) else 0o644
                    rows.append((name, "file", data, (modes or {}).get(name, mode)))
            return rows + list(extra)

        def tampered(name: str, rows=None, **files) -> Path:
            snap = self.snapshot_copy(name)
            if rows is not None:
                write_tgz(snap / "untracked.tgz", rows)
            for fname, data in files.items():
                (snap / fname.replace("_", ".")).write_bytes(data)
            write_snapshot_sums(snap)  # refreshed: the inner checks must catch it
            return snap

        snap = tampered("tampered-untracked", members(alter={"docs/new.md": b"# tampered\n"}))
        self.expect(2, "docs/new.md: extracted content differs from untracked.sha256",
                    *self.build_args(snap=snap))

        snap = self.snapshot_copy("sums-mismatch")
        with open(snap / "tracked.patch", "ab") as handle:
            handle.write(b"\n")
        self.expect(2, "snapshot SHA256SUMS mismatch for tracked.patch", *self.build_args(snap=snap))

        snap = self.snapshot_copy("sums-unlisted")
        sums = (snap / "SHA256SUMS").read_text().splitlines(True)
        (snap / "SHA256SUMS").write_text("".join(x for x in sums if not x.endswith(" tracked.patch\n")))
        self.expect(2, "snapshot SHA256SUMS does not list tracked.patch", *self.build_args(snap=snap))

        snap = tampered("tar-missing", members(skip="docs/held-new.md"))
        self.expect(2, "missing from untracked.tgz", *self.build_args(snap=snap))

        snap = tampered("tar-extra", members(extra=[("ghost.txt", "file", b"ghost\n", 0o644)]))
        self.expect(2, "member 'ghost.txt' is not listed in untracked.z", *self.build_args(snap=snap))

        snap = tampered("tar-dup", members(extra=[("docs/new.md", "file", b"# new\n", 0o644)]))
        self.expect(2, "untracked.tgz has a duplicate member docs/new.md", *self.build_args(snap=snap))

        rows = [(n, "fifo", b"", 0o644) if n == "docs/new.md" else r
                for r in members() for n in [r[0]]]
        snap = tampered("tar-fifo", rows)
        self.expect(2, "unsupported tar member type", *self.build_args(snap=snap))

        snap = tampered("exec-group-only", members(modes={"scripts/new.sh": 0o645}))
        self.expect(2, "scripts/new.sh: mode 0645 has a group/other exec bit but no user exec bit",
                    *self.build_args(snap=snap))
        snap = tampered("exec-user-only", members(modes={"scripts/new.sh": 0o744}))
        out_json = self.case_dir("exec-user-only-out") / "e.json"
        self.expect(0, "wrote", *self.build_args(snap=snap, out=out_json))
        self.ok(json.loads(out_json.read_text())["paths"]["scripts/new.sh"]["mode"] == MODE_EXEC,
                "user exec bit alone gives 100755")

        # a retargeted untracked symlink (tar, SHA256SUMS refreshed): the link
        # still resolves inside T, to content whose sha256 is not the listed one
        snap = tampered("link-retarget", members(links={"link": "README.md"}))
        self.expect(2, "untracked symlink link -> README.md: target content differs",
                    *self.build_args(snap=snap))

        lines = (self.fx["snap"] / "untracked.sha256").read_text().splitlines(True)
        snap = tampered("sha-line-missing", untracked_sha256="".join(
            line for line in lines if not line.endswith("  docs/new.md\n")).encode())
        self.expect(2, "no untracked.sha256 line for a regular file", *self.build_args(snap=snap))

        snap = tampered("sha-line-extra", untracked_sha256=(
            "".join(lines) + f"{'0' * 64}  ghost.txt\n").encode())
        self.expect(2, "untracked.sha256 lists paths absent from untracked.z: ghost.txt",
                    *self.build_args(snap=snap))

        snap = tampered("patch-short", tracked_patch=git(main, "diff", "--binary", "HEAD", "--",
                                                         ":!src/lib.rs"))
        self.expect(2, "tracked.patch changes differ from the porcelain", *self.build_args(snap=snap))

        data = (self.fx["snap"] / "tracked.patch").read_bytes().replace(
            b"-pub fn held() {}", b"-pub fn hold() {}")
        snap = tampered("patch-corrupt", tracked_patch=data)
        self.expect(2, "git apply", *self.build_args(snap=snap))

        porcelain = (self.fx["snap"] / "porcelain.z").read_bytes()
        snap = tampered("porcelain-deleted", porcelain_z=porcelain + b" D src/gone.rs\0")
        self.expect(2, "unsupported porcelain status", *self.build_args(snap=snap))

        snap = tampered("porcelain-dup", porcelain_z=porcelain + b" M README.md\0")
        self.expect(2, "porcelain.z: duplicate path README.md", *self.build_args(snap=snap))

        snap = tampered("untracked-z-short", untracked_z=b"".join(
            n.encode() + b"\0" for n in listing if n != "docs/new.md"))
        self.expect(2, "untracked.z and the porcelain '??' entries differ", *self.build_args(snap=snap))

        snap = tampered("untracked-z-dup", untracked_z=b"".join(
            n.encode() + b"\0" for n in listing + ["docs/new.md"]))
        self.expect(2, "untracked.z: duplicate path", *self.build_args(snap=snap))

        snap = tampered("base-unknown", BASE=("0" * 40 + "\n").encode())
        self.expect(2, "rev-parse", *self.build_args(snap=snap))

    def negative_main(self) -> None:
        main = self.main
        path_ = main / "docs/new.md"
        saved = path_.read_bytes()
        path_.write_bytes(b"# edited after the snapshot\n")
        try:
            self.expect(2, "docs/new.md: main checkout has", *self.build_args(main=main))
        finally:
            path_.write_bytes(saved)
        os.chmod(main / "scripts/new.sh", 0o644)
        try:
            self.expect(2, f"scripts/new.sh: main checkout has {MODE_FILE}", *self.build_args(main=main))
        finally:
            os.chmod(main / "scripts/new.sh", 0o755)
        os.rename(main / "README.md", main / "README.md.away")
        try:
            self.expect(2, "README.md: missing in the main checkout", *self.build_args(main=main))
        finally:
            os.rename(main / "README.md.away", main / "README.md")
        # group/other exec bits without the user bit: git still sees 100644,
        # so the cross-check must not refuse (git's ce_mode rule)
        os.chmod(main / "src/lib.rs", 0o654)
        try:
            doc = json.loads((self.root / "expected.json").read_text())
            self.ok(oracle_tree(main, self.root / "oracle-654.idx") == doc["tree"],
                    "git add -A ignores group/other exec bits")
            self.expect(0, "main checkout cross-check: 11 path(s)", *self.build_args(main=main))
        finally:
            os.chmod(main / "src/lib.rs", 0o644)
        self.expect(2, "is not the top level of a checkout", *self.build_args(main=main / "src"))
        child = git(main, "commit-tree", f"{self.fx['base']}^{{tree}}", "-p", self.fx["base"],
                    "-m", "moved").decode().strip()
        moved = self.root / "main-moved"
        git(main, "worktree", "add", "-q", "--detach", str(moved), child)
        self.expect(2, f"main checkout HEAD {child} is not snapshot BASE", *self.build_args(main=moved))
        self.expect(0, "main checkout cross-check: 11 path(s)", *self.build_args(main=main))

    def unit_checks(self, doc: dict) -> None:
        refused = self.refused
        for bad in ("/abs", "a/../b", "a//b", "x\ny", "x\ry", ".git/config", "./a", ""):
            refused(validate_path, bad, "unit", needle="unit")
        self.ok(validate_path("a\tb", "unit") == "a\tb", "TAB is a legal path character")
        self.ok(c_quote('a\t"b\\c\nd\x01') == '"a\\t\\"b\\\\c\\nd\\001"', "c_quote")
        self.ok(sha256_text_lines("a b\nc\x85d\n") == ["a b", "c\x85d"],
                "sha256 lines split on LF only")
        self.ok(normalise_wp("wp9", "u") == "WP-09" and normalise_wp("WP-26A", "u") == "WP-26a",
                "normalise_wp")
        refused(normalise_wp, "WP-x", "u", needle="WP-NN")
        refused(check_attributes, self.main, self.fx["base"], ["x.flt"], needle="filter attribute")
        refused(check_attributes, self.main, self.fx["base"], ["d/.gitattributes"],
                needle=".gitattributes")
        check_attributes(self.main, self.fx["base"], ["README.md"])
        refused(check_path_conflicts, ["a", "a/b"], needle="conflict")
        self.ok(exec_mode(0o755, "u") and exec_mode(0o700, "u") and not exec_mode(0o644, "u"),
                "exec_mode")
        refused(exec_mode, 0o604 | 0o001, "u", needle="group/other exec bit")
        refused(exec_mode, 0o614, "u", needle="group/other exec bit")

        base, main = self.fx["base"], self.main
        tree_map = ls_tree(main, doc["tree"])
        readme_sha = sha256_bytes(b"base readme\ninherited line\n")
        self.ok(verify_untracked_links(main, base, {"l": b"/etc/hostname"}, {}, tree_map, {})
                == [], "absolute link without a sha256 line: nothing to verify")
        notes = verify_untracked_links(main, base, {"l": b"/x/y"}, {"l": "0" * 64}, tree_map, {})
        self.ok(len(notes) == 1 and "unverifiable without --main" in notes[0], f"notes {notes}")
        refused(verify_untracked_links, main, base, {"d/l": b"../README.md"}, {}, tree_map, {},
                needle="has no line")
        refused(verify_untracked_links, main, base, {"d/l": b"../README.md"}, {"d/l": "0" * 64},
                tree_map, {}, needle="target content differs")
        self.ok(verify_untracked_links(main, base, {"d/l": b"../README.md"}, {"d/l": readme_sha},
                                       tree_map, {}) == [], "in-tree link verified")
        self.ok(verify_untracked_links(main, base, {"d/l": b"../README.md"}, {"d/l": "1" * 64},
                                       tree_map, {"README.md": "1" * 64}) == [],
                "an untracked target is verified by its tar bytes")
        self.expected_entries_cases(doc)
        self.validate_expected_cases(doc)

    def expected_entries_cases(self, doc: dict) -> None:
        refused = self.refused
        manifest = {p: {k: r[k] for k in ("status", "group", "verdict", "hold_wp", "part",
                                          "override_reason")} for p, r in doc["paths"].items()}
        base_map, tree_map = ls_tree(self.main, doc["base"]), ls_tree(self.main, doc["tree"])
        differs = set(manifest)
        entries = expected_entries(manifest, base_map, tree_map, differs)
        self.ok(entries == doc["paths"], "expected_entries reproduces the built rows")
        refused(expected_entries, manifest, base_map, tree_map, differs | {"unchanged.txt"},
                needle="extra [unchanged.txt]")
        refused(expected_entries, manifest, base_map, tree_map, differs - {"README.md"},
                needle="unchanged [README.md]")
        bad = dict(manifest, **{"README.md": dict(manifest["README.md"], status="??")})
        refused(expected_entries, bad, base_map, tree_map, differs,
                needle="README.md: status ?? disagrees with BASE (present)")
        bad = dict(manifest, **{"docs/new.md": dict(manifest["docs/new.md"], status="M")})
        refused(expected_entries, bad, base_map, tree_map, differs,
                needle="docs/new.md: status M disagrees with BASE (absent)")
        refused(expected_entries, manifest, base_map,
                {k: v for k, v in tree_map.items() if k != "README.md"}, differs,
                needle="README.md: absent from the expected tree")
        refused(expected_entries, manifest, base_map,
                dict(tree_map, **{"README.md": ("160000", tree_map["README.md"][1])}), differs,
                needle="README.md: unsupported mode 160000")

    def validate_expected_cases(self, doc: dict) -> None:
        def row_edit(path_, **fields):
            changed = json.loads(json.dumps(doc))
            changed["paths"][path_].update(fields)
            return changed

        blob = doc["paths"]["README.md"]["base_blob"]
        for changed, needle in (
                (row_edit("docs/new.md", base_blob=blob), "base entry inconsistent with status ??"),
                (row_edit("docs/new.md", base_mode=MODE_FILE, base_blob=blob),
                 "base entry inconsistent with status ??"),
                (row_edit("README.md", base_mode=None, base_blob=None),
                 "base entry inconsistent with status M"),
                (row_edit("README.md", base_mode="040000"), "bad base mode or blob"),
                (row_edit("README.md", mode="100666"), "bad mode or blob"),
                (row_edit("src/drop.txt", part="keep"), "does not follow verdict DROP"),
                (row_edit("src/held.rs", part="keep"), "does not follow verdict HOLD"),
                (row_edit("README.md", part="hold:WP-17"), "does not follow verdict KEEP")):
            self.refused(validate_expected, changed, needle=needle)
        validate_expected(json.loads(json.dumps(doc)))

    def check_cases(self, doc: dict, expected: Path) -> None:
        main, base = self.main, self.fx["base"]
        paths = doc["paths"]
        base_tree = git(main, "rev-parse", f"{base}^{{tree}}").decode().strip()
        drop = {p: (r["base_mode"], r["base_blob"]) for p, r in paths.items() if r["part"] == "drop"}
        new_blob = git(main, "hash-object", "-w", "--stdin", stdin=b"release work\n").decode().strip()
        full = self.commit(self.tree_with(doc["tree"], dict(
            drop, **{"release/NEW.txt": (MODE_FILE, new_blob)})), "full replay")
        partial = self.commit(self.tree_with(base_tree, {
            p: (r["mode"], r["blob"]) for p, r in paths.items()
            if r["group"] == "G1" and r["part"] == "keep"}), "G1 keep")
        wrong = git(main, "hash-object", "-w", "--stdin", stdin=b"unexpected\n").decode().strip()
        bad = self.commit(self.tree_with(full, {"README.md": (MODE_FILE, wrong)}), "bad content")
        deleted = self.commit(self.tree_with(full, {"src/lib.rs": None}), "deleted")
        unreplayed_new = self.commit(self.tree_with(full, {"docs/crlf.txt": None}), "new file pending")
        base_deleted = self.commit(self.tree_with(full, {"unchanged.txt": None}), "base file deleted")
        t_commit = self.commit(doc["tree"], "drop replayed")
        exp = ["check", "-C", main, "--expected", expected, "--scratch", self.root / "scratch"]
        report = self.root / "report.json"
        digest = sha256_bytes(expected.read_bytes())

        out = self.expect(0, "PASS", *exp, "--rev", base, "--report", report)
        self.ok(f"manifest sha256 {digest}" in out, "check prints the manifest sha256")
        rep = json.loads(report.read_text())
        self.ok(rep["totals"] == {"replayed": 0, "at_base": 11, "mismatch": 0}, f"base {rep}")
        self.expect(1, "10 keep/hold path(s) still at BASE",
                    *exp, "--rev", base, "--fail-unmatched")
        self.expect(0, "PASS", *exp, "--rev", partial)
        self.expect(1, "still at BASE", *exp, "--rev", partial, "--fail-unmatched")
        out = self.expect(0, "every keep/hold path replayed", *exp, "--rev", full,
                          "--fail-unmatched", "--report", report)
        self.ok("  A release/NEW.txt" in out and "release-authored deletion" not in out,
                f"release-authored addition reported with its status:\n{out}")
        rep = json.loads(report.read_text())
        self.ok(rep["release_authored"] == ["release/NEW.txt"]
                and rep["release_authored_status"] == {"release/NEW.txt": "A"}
                and rep["release_authored_deleted"] == []
                and rep["totals"] == {"replayed": 10, "at_base": 1, "mismatch": 0}, f"full {rep}")
        out = self.expect(0, "1 release-authored deletion(s) of BASE files", *exp, "--rev",
                          base_deleted, "--fail-unmatched", "--report", report)
        self.ok("  D unchanged.txt" in out and "(A 1, D 1)" in out, f"deletion marked:\n{out}")
        self.ok(json.loads(report.read_text())["release_authored_deleted"] == ["unchanged.txt"],
                "deletion in the report")
        self.expect(1, "drop path(s) are not at BASE", *exp, "--rev", t_commit)
        self.expect(1, "README.md: 100644", *exp, "--rev", bad)
        self.expect(1, "src/lib.rs: absent", *exp, "--rev", deleted)
        self.expect(1, "1 keep/hold path(s) still at BASE", *exp, "--rev", unreplayed_new,
                    "--fail-unmatched")
        self.expect(0, "every keep/hold path replayed", "check", "-C", main / "src", "--expected",
                    expected, "--rev", full, "--fail-unmatched")
        # pin the manifest
        self.expect(0, "PASS", *exp, "--expected-sha256", digest.upper(), "--rev", full)
        self.expect(2, "not the pinned", *exp, "--expected-sha256", "0" * 64, "--rev", full)
        inputs = ["--snapshot", self.fx["snap"], "--accounting", self.fx["acc"],
                  "--verdicts", self.fx["ver"], "--overrides", self.fx["ovr"],
                  "--scratch", self.root / "scratch", "-C", main]
        self.expect(0, "every keep/hold path replayed", "check", *inputs, "--rev", full,
                    "--fail-unmatched")
        self.expect(0, "every keep/hold path replayed", *inputs, "--rev", full, "--fail-unmatched")
        self.expect(1, "drop path(s) are not at BASE", *inputs, "--rev", t_commit)
        self.expect(2, "needs --snapshot", "check", "-C", main, "--rev", full)
        self.expect(2, "needs --accounting, --verdicts", "--snapshot", self.fx["snap"], "-C", main,
                    "--rev", full, "--fail-unmatched")
        self.expect(2, "check takes either", *exp, "--rev", full, "--main", main)
        broken = self.root / "broken-expected.json"
        broken.write_text(json.dumps(dict(doc, schema=2)))
        self.expect(2, "schema must be 1", "check", "-C", main, "--expected", broken, "--rev", full)
        tampered = json.loads(expected.read_text())
        tampered["paths"]["src/drop.txt"]["part"] = "keep"
        broken.write_text(json.dumps(tampered))
        self.expect(2, "does not follow verdict DROP", "check", "-C", main, "--expected", broken,
                    "--rev", full)
        # rows must agree with the object store: a blob edited to make a bad
        # replay look replayed, or a base entry edited, is refused
        tampered = json.loads(expected.read_text())
        tampered["paths"]["README.md"]["blob"] = wrong
        broken.write_text(json.dumps(tampered))
        self.expect(2, "manifest rows do not reproduce the expected tree", "check", "-C", main,
                    "--expected", broken, "--rev", bad, "--fail-unmatched")
        tampered = json.loads(expected.read_text())
        tampered["paths"]["README.md"]["base_blob"] = wrong
        broken.write_text(json.dumps(tampered))
        self.expect(2, "manifest base entries do not match BASE", "check", "-C", main,
                    "--expected", broken, "--rev", full)
        tampered = json.loads(expected.read_text())
        tampered["tree"] = base_tree
        broken.write_text(json.dumps(tampered))
        self.expect(2, "manifest rows do not reproduce the expected tree", "check", "-C", main,
                    "--expected", broken, "--rev", full)
        self.ok(verify_manifest_objects(main, doc, self.root / "scratch"), "T present")

    def amendment_cases(self, doc: dict, expected: Path) -> None:
        main, paths, scratch = self.main, doc["paths"], self.root / "scratch"
        case = self.case_dir("amend")
        digest = sha256_bytes(expected.read_bytes())
        readme = paths["README.md"]
        reason, plan_ref = "the Fund link is added before this commit", "PLAN-FULL 5.2 G16"
        why = ["--reason", reason, "--plan-ref", plan_ref]
        amend = ["amend", "-C", main, "--scratch", scratch, "--expected", expected]
        fund = case / "README.fund"
        fund.write_bytes(b"base readme\ninherited line\nFund: https://d-central.tech/fund/\n")
        fund_blob = blob_id("sha1", fund.read_bytes())
        entry = {"mode": MODE_FILE, "blob": fund_blob, "reason": reason, "plan_ref": plan_ref}

        # --- amend: hashes like git add, writes sorted keys, is deterministic
        afile = case / "amendments.json"
        out = self.expect(0, f"amended README.md (G1 keep): {MODE_FILE} {fund_blob}",
                          *amend, "--path", "README.md", "--file", fund, *why, "--out", afile)
        self.ok("NOTE" not in out and object_type(main, fund_blob) == "blob",
                f"amend writes the blob, mode unchanged:\n{out}")
        first = afile.read_bytes()
        self.ok(json.loads(first) == {"schema": 1, "expected_sha256": digest,
                                      "amendments": {"README.md": entry}}, f"amendments {first}")
        # top-level options may precede the word amend (it is not the plan form)
        self.expect(0, "replaced README.md", "--scratch", scratch, "amend", "-C", main,
                    "--expected", expected, "--path", "README.md", "--file", fund, *why,
                    "--out", afile)
        self.ok(afile.read_bytes() == first, "amend is deterministic")
        self.expect(0, "replaced README.md", f"--scratch={scratch}", "amend", "-C", main,
                    "--expected", expected, "--path", "README.md", "--file", fund, *why,
                    "--out", afile)
        self.ok(afile.read_bytes() == first, "--scratch=X amend is amend, not the plan form")
        crlf, execf, linkf = case / "crlf.fund", case / "README.exec", case / "link.fund"
        crlf.write_bytes(b"line one\r\nline two\r\nfund\r\n")
        execf.write_bytes(b"base readme\ninherited line\n")  # expected content, exec bit only
        os.chmod(execf, 0o755)
        os.symlink("README.md", linkf)
        multi = case / "multi.json"
        self.expect(0, "amended docs/crlf.txt", *amend, "--path", "docs/crlf.txt", "--file", crlf,
                    *why, "--out", multi)
        self.expect(0, f"NOTE: the amendment changes the mode {MODE_FILE} -> {MODE_EXEC}",
                    *amend, "--path", "README.md", "--file", execf, *why, "--out", multi)
        self.expect(0, "3 amendment(s) bound", *amend, "--path", "link", "--file", linkf, *why,
                    "--out", multi)
        rows = json.loads(multi.read_text())["amendments"]
        self.ok(list(rows) == ["README.md", "docs/crlf.txt", "link"], f"sorted keys {list(rows)}")
        self.ok(rows["docs/crlf.txt"]["blob"] == blob_id("sha1", b"line one\nline two\nfund\n"),
                "amend applies the path's attributes (eol=lf) like git add")
        self.ok(rows["README.md"] == dict(entry, mode=MODE_EXEC, blob=readme["blob"]),
                "an exec-bit-only amendment is recorded (not a no-op)")
        self.ok(rows["link"] == dict(entry, mode=MODE_LINK, blob=blob_id("sha1", b"README.md")),
                "a symlink --file is recorded as a link")
        # amend hashes with BASE's attributes, not those of the -C worktree
        attrs, attr_out = main / ".gitattributes", case / "attr.json"
        saved_attrs = attrs.read_bytes()
        try:
            attrs.write_bytes(b"*.txt -text\n")
            worktree_blob = git(main, "hash-object", "--path=docs/crlf.txt", "--",
                                str(crlf)).decode().strip()
            self.ok(worktree_blob != rows["docs/crlf.txt"]["blob"],
                    "the worktree attributes now differ from BASE for docs/crlf.txt")
            self.expect(0, f"amended docs/crlf.txt ({paths['docs/crlf.txt']['group']} keep): "
                        f"{MODE_FILE} "
                        f"{rows['docs/crlf.txt']['blob']}", *amend, "--path", "docs/crlf.txt",
                        "--file", crlf, *why, "--out", attr_out)
        finally:
            attrs.write_bytes(saved_attrs)
        # amend refuses with the same binding rules as check, before writing
        never = case / "never.json"
        same = case / "README.same"
        same.write_bytes(b"base readme\ninherited line\n")
        grp = case / "README.grp"
        grp.write_bytes(fund.read_bytes())
        os.chmod(grp, 0o654)
        for needle, path_, source, extra in (
                ("a no-op amendment", "README.md", same, why),
                ("filter attribute", "x.flt", fund, why),
                ("not a regular file or symlink", "README.md", case, why),
                ("REFUSED: I/O error", "README.md", case / "absent", why),
                ("group/other exec bit", "README.md", grp, why),
                ("ghost.rs: not a path in the manifest", "ghost.rs", fund, why),
                ("src/drop.txt: part drop", "src/drop.txt", fund, why),
                ("README.md: reason must be a non-empty string", "README.md", fund,
                 ["--reason", " ", "--plan-ref", plan_ref]),
                ("README.md: reason contains control, format or line-separator character(s) "
                 "U+000A", "README.md", fund,
                 ["--reason", "ok\nPASS: 0 mismatch; drop paths at BASE", "--plan-ref", plan_ref]),
                ("README.md: plan_ref contains control, format or line-separator character(s) "
                 "U+001B", "README.md", fund, ["--reason", reason, "--plan-ref", "G16\x1b[2K"])):
            self.expect(2, needle, *amend, "--path", path_, "--file", source, *extra, "--out", never)
        self.ok(not never.exists(), "a refused amend writes nothing")
        bound_other = case / "other.json"
        bound_other.write_bytes(render_amendments({"schema": 1, "expected_sha256": "0" * 64,
                                                   "amendments": {"README.md": entry}}))
        saved = bound_other.read_bytes()
        self.expect(2, "does not match the manifest in use", *amend, "--path", "src/lib.rs",
                    "--file", fund, *why, "--out", bound_other)
        self.ok(bound_other.read_bytes() == saved, "a refused amend leaves the file unchanged")

        # --- check --amendments: classification
        drop = {p: (r["base_mode"], r["base_blob"]) for p, r in paths.items() if r["part"] == "drop"}
        full = self.commit(self.tree_with(doc["tree"], drop), "full replay, unamended")
        amended = self.commit(self.tree_with(full, {"README.md": (MODE_FILE, fund_blob)}), "amended")
        other_blob = git(main, "hash-object", "-w", "--stdin", stdin=b"neither\n").decode().strip()
        other = self.commit(self.tree_with(full, {"README.md": (MODE_FILE, other_blob)}), "other")
        pending = self.commit(self.tree_with(full, {"README.md": (readme["base_mode"],
                                                                  readme["base_blob"])}), "pending")
        multi_rev = self.commit(self.tree_with(full, {
            "README.md": (MODE_EXEC, readme["blob"]),
            "docs/crlf.txt": (MODE_FILE, rows["docs/crlf.txt"]["blob"]),
            "link": (MODE_LINK, rows["link"]["blob"])}), "multi")
        chk = ["check", "-C", main, "--expected", expected, "--scratch", scratch]
        with_a = [*chk, "--amendments", afile]
        report = case / "report.json"
        out = self.expect(0, "every keep/hold path replayed; 1/1 amended path(s) replayed as amended",
                          *with_a, "--rev", amended, "--fail-unmatched", "--report", report)
        self.ok(f"{'replayed':>9} {'amended':>8} {'at_base':>8}" in out
                and f"{'G1':<6} {'keep':<12} {3:>6} {2:>9} {1:>8} {0:>8} {0:>9}\n" in out
                and f"  {AMENDED} README.md (G1 keep): amended {MODE_FILE} {fund_blob[:12]}" in out
                and f"    reason: {reason} [plan_ref: {plan_ref}]" in out,
                f"amended paths reported separately:\n{out}")
        rep = json.loads(report.read_text())
        self.ok(rep["classes"]["README.md"] == AMENDED
                and rep["totals"] == {"replayed": 9, AMENDED: 1, "at_base": 1, "mismatch": 0}
                and rep["counts"]["G1"]["keep"] == {"replayed": 2, AMENDED: 1, "at_base": 0,
                                                    "mismatch": 0}
                and rep["amendments"] == {
                    "file": str(afile), "file_sha256": sha256_bytes(first),
                    "expected_sha256": digest,
                    "paths": {"README.md": dict(entry, expected_mode=MODE_FILE,
                                                expected_blob=readme["blob"],
                                                **{"class": AMENDED})}}, f"amended report {rep}")
        # without --amendments nothing changes: the amended content is a mismatch
        out = self.expect(1, f"README.md: {MODE_FILE} {fund_blob[:12]} (expected", *chk,
                          "--rev", amended, "--report", report)
        rep = json.loads(report.read_text())
        self.ok("amendments" not in rep and AMENDED not in out and "amended" not in out
                and f"{'replayed':>9} {'at_base':>8}" in out
                and sorted(rep["totals"]) == sorted(CLASSES)
                and all(sorted(cell) == sorted(CLASSES)
                        for group in rep["counts"].values() for cell in group.values()),
                f"no --amendments, no amendment output:\n{out}")
        out = self.expect(1, "README.md: has the unamended expected content", *with_a,
                          "--rev", full)
        self.ok("FAIL: 1 path(s) match neither the required (amended where an amendment "
                "applies, else expected) nor the BASE content:" in out
                and "match neither the expected nor the BASE" not in out,
                f"the FAIL header names the amended content as required:\n{out}")
        self.expect(1, f"README.md: {MODE_FILE} {other_blob[:12]} (amended to {MODE_FILE} "
                    f"{fund_blob[:12]}", *with_a, "--rev", other)
        # the amended (mode, blob) must match as a pair: right blob, wrong mode is a mismatch
        fund_exec = self.commit(self.tree_with(full, {"README.md": (MODE_EXEC, fund_blob)}),
                                "amended blob, exec mode")
        self.expect(1, f"README.md: {MODE_EXEC} {fund_blob[:12]} (amended to {MODE_FILE} "
                    f"{fund_blob[:12]}", *with_a, "--rev", fund_exec, "--fail-unmatched")
        self.expect(0, "0/1 amended path(s) replayed as amended", *with_a, "--rev", pending,
                    "--report", report)
        self.ok(json.loads(report.read_text())["classes"]["README.md"] == "at_base",
                "an amended path at BASE is at_base (pending)")
        self.expect(1, "1 keep/hold path(s) still at BASE", *with_a, "--rev", pending,
                    "--fail-unmatched")
        self.expect(0, "3/3 amended path(s) replayed as amended", *chk, "--amendments", multi,
                    "--rev", multi_rev, "--fail-unmatched")
        # expected blob with an exec bit is not the unamended expected content (mode differs)
        self.expect(1, f"README.md: {MODE_EXEC} {readme['blob'][:12]} (amended to {MODE_FILE} "
                    f"{fund_blob[:12]}, unamended expected {MODE_FILE} {readme['blob'][:12]}",
                    *with_a, "--rev", multi_rev)
        # a mode-only amendment (100644 -> 100755, same blob) is not met by the unamended file
        skipped = self.commit(self.tree_with(full, {
            "docs/crlf.txt": (MODE_FILE, rows["docs/crlf.txt"]["blob"]),
            "link": (MODE_LINK, rows["link"]["blob"])}), "multi without the exec bit")
        out = self.expect(1, "README.md: has the unamended expected content", *chk,
                          "--amendments", multi, "--rev", skipped)
        self.ok("FAIL: 1 path(s)" in out, f"only README.md is a mismatch:\n{out}")
        # the link amendment's blob committed as a regular file is a mismatch
        link_file = self.commit(self.tree_with(multi_rev, {
            "link": (MODE_FILE, rows["link"]["blob"])}), "link target as a regular file")
        out = self.expect(1, f"link: {MODE_FILE} {rows['link']['blob'][:12]} (amended to "
                          f"{MODE_LINK} {rows['link']['blob'][:12]}", *chk, "--amendments",
                          multi, "--rev", link_file)
        self.ok("FAIL: 1 path(s)" in out, f"only link is a mismatch:\n{out}")
        # refs/replace cannot stand in for stored objects (GIT_NO_REPLACE_OBJECTS)
        other_tree = git(main, "rev-parse", f"{other}^{{tree}}").decode().strip()
        amended_tree = git(main, "rev-parse", f"{amended}^{{tree}}").decode().strip()
        ghost_oid = "1" * 40
        replace_refs = (f"refs/replace/{other_tree}", f"refs/replace/{ghost_oid}")
        try:
            git(main, "update-ref", replace_refs[0], amended_tree)
            git(main, "update-ref", replace_refs[1], fund_blob)
            self.ok(subprocess.run(["git", "-C", str(main), "cat-file", "-t", ghost_oid],
                                   capture_output=True, text=True).stdout.strip() == "blob",
                    "git itself follows the replace ref")
            self.expect(1, f"README.md: {MODE_FILE} {other_blob[:12]} (amended to", *with_a,
                        "--rev", other, "--fail-unmatched")
            ghost = case / "ghost.json"
            ghost.write_bytes(render_amendments({"schema": 1, "expected_sha256": digest,
                                                 "amendments": {"README.md": dict(
                                                     entry, blob=ghost_oid)}}))
            self.expect(2, f"blob {ghost_oid} is not a blob in the object store (missing)",
                        *chk, "--rev", amended, "--amendments", ghost)
        finally:
            for ref in replace_refs:
                git_rc(main, "update-ref", "-d", ref)
        self.ok(not git(main, "for-each-ref", "refs/replace/"), "replace refs removed")
        # the plan/in-memory form binds to the bytes build would write
        inputs = ["--snapshot", self.fx["snap"], "--accounting", self.fx["acc"],
                  "--verdicts", self.fx["ver"], "--overrides", self.fx["ovr"],
                  "--scratch", scratch, "-C", main]
        self.expect(0, "1/1 amended path(s) replayed as amended", *inputs, "--rev", amended,
                    "--fail-unmatched", "--amendments", afile)
        self.expect(2, "does not match the manifest in use", *inputs, "--rev", amended,
                    "--amendments", bound_other)

        # --- check --amendments: every refusal (exit 2)
        def rows_doc(**amendments):
            return {"schema": 1, "expected_sha256": digest, "amendments": amendments}

        good = rows_doc(**{"README.md": entry})
        one = json.dumps(entry).encode()
        dup = b'{"schema": 1, "expected_sha256": "%s", "amendments": {"README.md": %s, ' \
              b'"README.md": %s}}' % (digest.encode(), one, one)

        def edit(**fields):
            return rows_doc(**{"README.md": dict(entry, **fields)})

        for name, data, needle in (
                ("not-json", b"{not json", "amendments: not valid JSON"),
                ("dup-key", dup, "duplicate JSON key(s) README.md"),
                ("top-list", [good], "top level must be an object with exactly the keys"),
                ("top-extra", dict(good, note="x"), "top level must be an object with exactly"),
                ("top-missing", {"schema": 1, "amendments": good["amendments"]},
                 "top level must be an object with exactly"),
                ("schema-2", dict(good, schema=2), "schema must be 1, not 2"),
                ("schema-true", dict(good, schema=True), "schema must be 1, not True"),
                ("rows-empty", rows_doc(), "'amendments' must be a non-empty object"),
                ("rows-list", dict(good, amendments=[entry]), "'amendments' must be a non-empty"),
                ("entry-list", rows_doc(**{"README.md": [entry]}),
                 "entries must be objects with exactly the keys"),
                ("entry-missing", rows_doc(**{"README.md": {k: v for k, v in entry.items()
                                                            if k != "plan_ref"}}),
                 "entries must be objects with exactly the keys"),
                ("entry-extra", edit(note="x"), "entries must be objects with exactly the keys"),
                ("sha-other", dict(good, expected_sha256="0" * 64),
                 "does not match the manifest in use"),
                ("sha-upper", dict(good, expected_sha256=digest.upper()),
                 "does not match the manifest in use"),
                ("ghost", rows_doc(**{"ghost.rs": entry}), "ghost.rs: not a path in the manifest"),
                ("ghost-newline", rows_doc(**{"g\nPASS: 0 mismatch": entry}),
                 "'g\\nPASS: 0 mismatch': not a path in the manifest"),
                ("dup-newline", b'{"schema": 1, "expected_sha256": "%s", "amendments": '
                 b'{"README.md": %s}, "x\\nPASS: y": 1, "x\\nPASS: y": 2}'
                 % (digest.encode(), one), "duplicate JSON key(s) 'x\\nPASS: y'"),
                ("entry-newline", rows_doc(**{"h\nPASS: z": [entry]}),
                 "exactly the keys blob, mode, plan_ref, reason: 'h\\nPASS: z'"),
                ("drop", rows_doc(**{"src/drop.txt": entry}), "src/drop.txt: part drop"),
                ("reason-empty", edit(reason=""), "README.md: reason must be a non-empty string"),
                ("reason-null", edit(reason=None), "README.md: reason must be a non-empty string"),
                ("plan-ref-blank", edit(plan_ref=" \t"),
                 "README.md: plan_ref must be a non-empty string"),
                ("reason-newline", edit(reason="ok\nPASS: 0 mismatch; drop paths at BASE"),
                 "README.md: reason contains control, format or line-separator character(s) "
                 "U+000A"),
                ("reason-cr-esc", edit(reason="ok\r\x1b[2KPASS"),
                 "reason contains control, format or line-separator character(s) U+000D, U+001B"),
                ("reason-tab-del", edit(reason="a\tb\x7f"), "character(s) U+0009, U+007F"),
                ("reason-c1", edit(reason="a\u009bb"), "reason contains control, format or "
                 "line-separator character(s) U+009B"),
                ("reason-bidi", edit(reason="fund ‮"), "character(s) U+202E"),
                ("reason-surrogate", edit(reason="a\ud800"), "character(s) U+D800"),
                ("reason-line-sep", edit(reason="a b"), "character(s) U+2028"),
                ("plan-ref-para-sep", edit(plan_ref="G16 x"),
                 "README.md: plan_ref contains control, format or line-separator character(s) "
                 "U+2029"),
                ("mode-664", edit(mode="100664"), "mode '100664' is not a git file mode"),
                ("mode-gitlink", edit(mode="160000"), "mode '160000' is not a git file mode"),
                ("mode-int", edit(mode=100644), "mode 100644 is not a git file mode"),
                ("blob-short", edit(blob=fund_blob[:12]), "is not a full sha1 object id"),
                ("blob-upper", edit(blob=fund_blob.upper()), "is not a full sha1 object id"),
                ("blob-sha256", edit(blob="a" * 64), "is not a full sha1 object id"),
                ("blob-newline", edit(blob=fund_blob[:39] + "\n"), "is not a full sha1 object id"),
                ("blob-missing", edit(blob="1" * 40), "is not a blob in the object store (missing)"),
                ("blob-tree", edit(blob=doc["tree"]), "is not a blob in the object store (tree)"),
                ("noop", edit(blob=readme["blob"]), "equals the expected content (a no-op"),
                ("base", edit(blob=readme["base_blob"]), "equals the BASE content")):
            path_ = self.case_dir(f"amend-{name}") / "amendments.json"
            path_.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
            out = self.expect(2, needle, *chk, "--rev", amended, "--amendments", path_)
            self.ok(not any(line.startswith("PASS") for line in out.splitlines()),
                    f"a refused amendments file prints no PASS line:\n{out}")

    def mini_cases(self) -> None:
        mx = make_mini_fixture(self.root / "minifx")
        mini = mx["main"]
        args = ["build", "-C", mini, "--scratch", self.root / "scratch", "--snapshot", mx["snap"],
                "--accounting", mx["acc"], "--verdicts", mx["ver"], "--overrides", mx["ovr"]]
        out_main, out_plain = self.root / "mini-main.json", self.root / "mini-plain.json"
        self.ok((mx["snap"] / "tracked.patch").stat().st_size == 0, "mini: empty tracked.patch")
        out = self.expect(0, "main checkout cross-check: 6 path(s)", *args, "--main", mini,
                          "--out", out_main)
        self.ok("tracked.patch is empty" in out and "unverifiable" not in out, f"mini --main:\n{out}")
        out = self.expect(0, "wrote", *args, "--out", out_plain)
        self.ok(out.count("unverifiable without --main") == 2 and "to-outside" in out
                and "to-abs" in out and "to-crlf ->" not in out, f"mini notes:\n{out}")
        doc = json.loads(out_main.read_text())
        self.ok(out_plain.read_bytes() == out_main.read_bytes(), "mini: --main does not change T")
        self.ok(doc["tree"] == oracle_tree(mini, self.root / "mini-oracle.idx"),
                "mini: tree equals the git add -A oracle")
        self.ok(sorted(doc["paths"]) == sorted(MINI_UNTRACKED), f"mini paths {sorted(doc['paths'])}")
        outside, saved = mx["outside"], mx["outside"].read_bytes()
        outside.write_bytes(b"changed after the snapshot\n")
        try:
            self.expect(2, "to-abs -> ", *args, "--main", mini, "--out", out_main)
            self.expect(2, "target content in the main checkout differs from untracked.sha256",
                        *args, "--main", mini, "--out", out_main)
        finally:
            outside.write_bytes(saved)
        outside.unlink()
        try:
            self.expect(2, "does not resolve to a regular file in the main checkout",
                        *args, "--main", mini, "--out", out_main)
        finally:
            outside.write_bytes(saved)
        # the line WP-00 wrote for a link to a regular file is missing
        snap = self.root / "mini-B-noline"
        shutil.copytree(mx["snap"], snap)
        lines = (snap / "untracked.sha256").read_bytes().split(b"\n")
        (snap / "untracked.sha256").write_bytes(b"\n".join(x for x in lines
                                                           if not x.endswith(b"  to-abs")))
        write_snapshot_sums(snap)
        noline = [a if a != mx["snap"] else snap for a in args]
        self.expect(2, "no line for symlink to-abs", *noline, "--main", mini, "--out", out_main)
        out = self.expect(0, "wrote", *noline, "--out", out_main)
        self.ok(out.count("unverifiable") == 1 and "to-abs" not in out,
                f"without --main a line-less link outside T has nothing to compare:\n{out}")
        target = mini / "a.crlf"
        target.write_bytes(b"x\r\ny\r\nz\r\n")
        git(mini, "commit", "-q", "-am", "moved on")  # main HEAD now != BASE as well
        self.expect(2, "is not snapshot BASE", *args, "--main", mini, "--out", out_main)


def self_test(scratch: Path | None) -> int:
    with make_scratch(scratch, "release0110-accounting-selftest-") as tmp:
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
