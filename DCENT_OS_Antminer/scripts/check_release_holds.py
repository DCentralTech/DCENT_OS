#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Gate the HOLD/RESOLVE lineage of the 0.11.0 integration branch (WP-01, RG-01).

WP-01 replays the inherited work as reviewed commits. A path whose review
verdict is HOLD lands in its own ``HOLD(<WP>): ...`` commit and stays OPEN
until a ``RESOLVE(<WP>): keep|revert|replace`` commit changes it. RG-01
("0 open HOLDs") runs this checker with ``--require-none-open``.

Usage::

    check_release_holds.py [check] --expected E.json --base BASE --rev REV
        [-C REPO] [--hold-patches DIR] [--wp WP]... [--require-none-open]
    check_release_holds.py --self-test

    RG-01: check --expected $ML/w0/expected.json --base 5e4b400a0 --rev $F --require-none-open
    RG-19: check --expected $ML/w0/expected.json --base 5e4b400a0 --rev $F --wp WP-14 --require-none-open

The word ``check`` may be left out. ``--resolved`` is an alias of
``--require-none-open``. ``--expected`` and ``--base`` have no defaults.

Manifest (``--expected``): the schema-1 expected.json that
release0110_snapshot_accounting.py build writes. Only ``schema``, ``base``,
``tree``, ``paths.<path>.part`` and ``paths.<path>.hold_wp`` are read. Any
of the following is an input error:

* ``schema`` is not the integer 1, ``base`` does not name the same commit
  as ``--base``, ``tree`` is not an object id, or ``paths`` is empty.
* A path key is not canonical and repository-relative. That covers a leading
  ``/``, an empty, ``.``, ``..`` or ``.git`` component (so ``./``, ``//`` and a
  trailing ``/`` too), a control character, and invalid UTF-8. If the
  manifest tree is in the repository, each path must also exist in BASE or
  in that tree, because a key such as ``"a1 "`` would match nothing and
  silently switch its hold off. ``git gc`` can prune unreferenced objects.
  A missing tree is therefore reported as a note, and the existence check is
  skipped.
* ``part`` is not ``keep``, ``drop`` or ``hold:<WP>``. Accounting is
  file-level, as in the two sibling tools, so a verdict split by hunk is
  committed whole in its HOLD commit. A non-empty ``hold_wp`` must equal the
  WP of a hold part, and it is not allowed on keep or drop. A hold part
  without ``hold_wp`` is a KEEP path that replay-overrides.json moved into the
  HOLD commit.

History walk. The checker walks the first-parent chain of BASE..REV, oldest
first. It diffs every commit against its first parent, merges included. That
is the view of ``git log --reverse --first-parent -m --raw --no-renames
BASE..REV`` (git >= 2.31 makes ``--first-parent`` imply
``--diff-merges=first-parent``). It runs ``git log --first-parent`` for the
commit list, then one ``git diff-tree --raw <parent1> <commit>`` per commit.
Each first-parent commit is one labelled step of the release branch, so
"introduced by" is well defined. A merge is judged by its own subject and by
everything it brings to the first-parent chain. Commits on its side branch
get no credit, so a side-branch subject cannot launder a change. BASE must be
on the first-parent chain of REV.

Merges and lanes. Because of that choice, the integration branch must follow
three rules. If it does not, RG-01 fails closed on a correct history.

1. A lane's ``RESOLVE(<WP>):`` commits reach the first-parent chain by
   fast-forward, rebase or cherry-pick. Alternatively, the merge itself is
   titled ``RESOLVE(<WP>): ...``. A plain ``--no-ff`` merge leaves the paths it
   brings OPEN. The report notes such a merge and names the side-branch
   RESOLVE commits it carries.
2. A lane that resolves several WPs needs one first-parent RESOLVE commit per
   WP, because a subject names only one WP.
3. The integration branch is never fast-forwarded onto a lane commit whose
   first-parent chain does not contain the replay, for example a lane that
   merged integration into itself. The replay's HOLD commits would then sit
   on a side branch, and [a] fails. The [a] message names the side-branch
   HOLD commit when it finds one.

Rules. A violation exits 1.

[a]   A ``hold:<WP>`` path that differs between BASE and REV must have been
      introduced by a commit whose subject starts with ``HOLD(<WP>):``, for
      the same WP. The introduction is the first change after the path last
      held its exact BASE mode and blob. A mistake that ``git revert`` undoes
      (path back to BASE) therefore does not count. A plain commit that
      re-applies held content after such a revert does count. A later HOLD
      commit does not repair a plain introduction. A RESOLVE commit cannot
      introduce a path that no HOLD commit opened, but it may change an open
      path that had returned to BASE, because that change is the resolution.
      Changes made after the path was RESOLVED are not judged, because a
      resolved path is ordinary history again.
[b]   A commit whose subject starts with ``HOLD(<WP>):`` may touch only paths
      whose part is ``hold:<WP>`` for that WP. Keep, drop, other-WP and
      unlisted paths fail.
[tag] A subject that starts with ``HOLD(`` or ``RESOLVE(`` but is not
      ``HOLD(<WP>):`` or ``RESOLVE(<WP>):`` fails. Otherwise it would count as
      an ordinary commit without anyone noticing.
[c]   Each hold path has a state. A ``HOLD(<WP>):`` commit that changes the
      path opens it. A later ``RESOLVE(<WP>):`` commit for the SAME WP that
      changes an open path resolves it, whether the content changes or
      reverts to BASE. A RESOLVE for another WP, or of a path that is not
      open, changes nothing. A later ``HOLD(<WP>):`` commit reopens the path.
      The states are open, resolved, not-introduced (never opened and at BASE
      at REV) and unheld (never opened but different from BASE at REV; [a]
      reports it).
      Git cannot record a no-op change. A RESOLVE commit that leaves the
      content as it is does not touch the path, so it resolves nothing. The
      report notes every RESOLVE commit that resolved none of its WP's open
      paths. There are two ways to resolve as "keep". Either the RESOLVE
      commit edits the paths, or two commits are used:
      ``RESOLVE(<WP>): revert`` (the paths return to BASE and are resolved),
      then an ordinary commit that re-applies the kept content. [a] does not
      judge that commit, as stated above.
[d]   With ``--hold-patches DIR``, DIR/SHA256SUMS (sha256sum format, with a
      plain file name, optionally written ``./name``) must list every
      ``*.patch`` file in DIR. The suffix is compared without regard to case.
      Every listed file must exist and match its digest. DIR must not contain
      subdirectories. Each WP with a HOLD commit in the walk needs at least
      one verified patch named ``<WP>.patch`` or ``<G>-<WP>.patch``
      (the naming that release0110_hunk_split.py --hold-dir uses). This
      checks integrity and presence only; the patch content is not compared
      with the commits.
[e]   The report prints the hold states per WP, with counts. ``--wp`` limits
      the report and the open gate to the named WPs. Violations always cover
      all WPs. With ``--require-none-open``, any open hold path in scope exits
      1. That is RG-01 "0 open HOLDs". RG-19 is ``--wp WP-14
      --require-none-open``.

Exit status: 0 PASS (the last stdout line is ``PASS``), 1 gate failure,
2 input or usage error. Input errors include a bad manifest, a revision that
does not resolve, BASE off the first-parent chain of REV, and an unknown
``--wp``. The checker only reads the repository. It writes no refs, index or
objects, and it ignores environment variables that would point git at another
repository, index or object store.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field


EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_INPUT = 2

SCHEMA = 1
WP_PATTERN = r"[A-Za-z0-9][A-Za-z0-9._-]*"
WP_RE = re.compile(rf"^{WP_PATTERN}$")
HOLD_PART_RE = re.compile(rf"^hold:({WP_PATTERN})$")
PLAIN_PARTS = ("keep", "drop")
HOLD_RE = re.compile(rf"^HOLD\(({WP_PATTERN})\):")
RESOLVE_RE = re.compile(rf"^RESOLVE\(({WP_PATTERN})\):")
SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
SUMS_NAME = "SHA256SUMS"
SUMS_LINE_RE = re.compile(r"^([0-9A-Fa-f]{64}) [ *](.+)$")
PATCH_SUFFIX = ".patch"
LIST_CAP = 25
# Variables that would point git at another repository, index, object store or
# history than -C names.
LOCATION_ENV = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_GRAFT_FILE",
    "GIT_REPLACE_REF_BASE",
    "GIT_SHALLOW_FILE",
)

Entry = tuple[str, str]  # (mode, object id) of one path in a tree


class InputError(Exception):
    """The check could not be evaluated (exit 2)."""


@dataclass(frozen=True)
class Manifest:
    schema: int
    base: str
    tree: str
    parts: dict[str, str]  # keep and drop paths
    holds: dict[str, str]  # hold path -> WP

    def all_paths(self) -> list[str]:
        return sorted({*self.parts, *self.holds})


@dataclass(eq=False)
class Commit:
    sha: str
    parents: tuple[str, ...]
    subject: str
    changes: dict[str, Entry | None]  # path -> new entry (None: deleted)

    @property
    def is_merge(self) -> bool:
        return len(self.parents) > 1


@dataclass(frozen=True)
class SideCommit:
    sha: str
    kind: str
    wp: str | None
    touched: frozenset[str]


@dataclass(frozen=True)
class Intro:
    """The change that moved a path away from its BASE entry."""

    commit: Commit
    kind: str
    wp: str | None
    exempt: bool  # the path was already resolved when this change landed


@dataclass
class Track:
    entry: Entry | None
    status: str | None = None
    intro: Intro | None = None


@dataclass
class Outcome:
    violations: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    state: dict[str, str] = field(default_factory=dict)
    hold_wps: set[str] = field(default_factory=set)
    hold_commits: int = 0
    resolve_commits: int = 0
    merge_commits: int = 0


SideLookup = Callable[[Commit], list[SideCommit]]


def wp_key(wp: str) -> list[object]:
    """Natural order: WP-9 sorts before WP-10."""
    return [int(tok) if tok.isdigit() else tok for tok in re.split(r"(\d+)", wp)]


def show(text: str) -> str:
    """Printable form of a git path or subject (lone surrogates are escaped)."""
    clean = text.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")
    return "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in clean)


def quoted(text: str) -> str:
    return json.dumps(show(text), ensure_ascii=False)


def label(commit: Commit) -> str:
    return f"{commit.sha[:12]} {quoted(commit.subject)}"


def capped(items: list[str]) -> str:
    shown = "\n  ".join(items[:LIST_CAP])
    more = f"\n  ... and {len(items) - LIST_CAP} more" if len(items) > LIST_CAP else ""
    return f"{shown}{more}"


def git_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if key not in LOCATION_ENV}
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["LC_ALL"] = "C"
    return env


def run_git(repo: str, args: list[str], ok: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess[bytes]:
    cmd = [
        "git", "--no-pager", "--no-replace-objects",
        "-c", "log.showSignature=false", "-c", "core.quotePath=false",
        "-C", repo, *args,
    ]
    try:
        proc = subprocess.run(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=git_env(), check=False,
        )
    except OSError as exc:
        raise InputError(f"cannot run git: {exc}") from exc
    if proc.returncode not in ok:
        detail = proc.stderr.decode("utf-8", "replace").strip()
        raise InputError(f"git {' '.join(args)} failed (rc={proc.returncode}): {detail}")
    return proc


def decode_path(raw: bytes) -> str:
    return raw.decode("utf-8", "surrogateescape")


def resolve_object(repo: str, rev: str, kind: str, what: str, required: bool = True) -> str | None:
    if not rev or rev.startswith("-") or any(ch.isspace() for ch in rev):
        raise InputError(f"{what} {rev!r} is not a revision")
    proc = run_git(repo, ["rev-parse", "--verify", "--quiet", f"{rev}^{{{kind}}}"], ok=(0, 1, 128))
    sha = proc.stdout.decode("ascii", "replace").strip()
    if proc.returncode != 0 or not SHA_RE.match(sha):
        if required:
            raise InputError(f"{what} {rev!r} does not name a {kind} in {repo}")
        return None
    return sha


def path_problem(rel: str) -> str | None:
    """Why a manifest key is not a canonical repository-relative path, or None."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in rel):
        return "control character in path"
    try:
        rel.encode("utf-8")
    except UnicodeEncodeError:
        return "path is not valid UTF-8"
    parts = rel.split("/")
    if rel.startswith("/") or any(part in ("", ".", "..") for part in parts):
        return "not a canonical repository-relative path (leading '/', './', '//', trailing '/', '.' or '..')"
    if any(part.lower() == ".git" for part in parts):
        return "path has a .git component"
    return None


def load_manifest(path: str) -> Manifest:
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        raise InputError(f"cannot read --expected {path}: {exc}") from exc
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InputError(f"--expected {path} is not UTF-8 JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise InputError(f"--expected {path}: top level must be an object")
    for key in ("schema", "base", "tree", "paths"):
        if key not in doc:
            raise InputError(f"--expected {path}: missing key {key!r}")
    schema = doc["schema"]
    if type(schema) is not int or schema != SCHEMA:
        raise InputError(f"--expected {path}: schema must be {SCHEMA}, got {schema!r}")
    base = doc["base"]
    if not isinstance(base, str) or not base.strip():
        raise InputError(f"--expected {path}: base must be a non-empty string")
    tree = doc["tree"]
    if not isinstance(tree, str) or not SHA_RE.match(tree):
        raise InputError(f"--expected {path}: tree must be an object id, got {tree!r}")
    entries = doc["paths"]
    if not isinstance(entries, dict) or not entries:
        raise InputError(f"--expected {path}: paths must be a non-empty object")
    parts: dict[str, str] = {}
    holds: dict[str, str] = {}
    problems: list[str] = []
    for rel in sorted(entries):
        entry = entries[rel]
        where = quoted(rel)
        if not rel:
            problems.append("empty path key")
            continue
        problem = path_problem(rel)
        if problem:
            problems.append(f"{where}: {problem}")
            continue
        if not isinstance(entry, dict):
            problems.append(f"{where}: entry is not an object")
            continue
        part = entry.get("part")
        if not isinstance(part, str) or not part:
            problems.append(f"{where}: part must be a non-empty string, got {part!r}")
            continue
        hold_wp = entry.get("hold_wp")
        if hold_wp is not None and not isinstance(hold_wp, str):
            problems.append(f"{where}: hold_wp must be a string or null, got {hold_wp!r}")
            continue
        match = HOLD_PART_RE.match(part)
        if match:
            wp = match.group(1)
            if hold_wp and hold_wp != wp:
                problems.append(f"{where}: hold_wp {hold_wp!r} disagrees with part {part!r}")
                continue
            holds[rel] = wp
        elif part in PLAIN_PARTS:
            if hold_wp:
                problems.append(f"{where}: hold_wp {hold_wp!r} is set but part {part!r} is not a hold part")
                continue
            parts[rel] = part
        else:
            problems.append(
                f"{where}: part {part!r} is not keep, drop or hold:<WP> "
                "(accounting is file-level: split parts are refused, as in the sibling tools)"
            )
    if problems:
        raise InputError(f"malformed --expected manifest {path}:\n  {capped(problems)}")
    return Manifest(schema=schema, base=base.strip(), tree=tree, parts=parts, holds=holds)


def ls_tree(repo: str, treeish: str) -> dict[str, Entry]:
    proc = run_git(repo, ["ls-tree", "-r", "-z", "--full-tree", treeish])
    out: dict[str, Entry] = {}
    for record in proc.stdout.split(b"\0"):
        if not record:
            continue
        meta, sep, name = record.partition(b"\t")
        fields = meta.decode("ascii", "replace").split()
        if not sep or len(fields) != 3:
            raise InputError(f"unexpected git ls-tree record {record!r}")
        out[decode_path(name)] = (fields[0], fields[2])
    return out


def parse_raw_diff(data: bytes) -> dict[str, Entry | None]:
    """Parse ``git diff-tree -r -z --raw --no-renames`` output: path -> new entry."""
    tokens = data.split(b"\0")
    out: dict[str, Entry | None] = {}
    index = 0
    while index < len(tokens):
        meta = tokens[index]
        if not meta:
            index += 1
            continue
        fields = meta[1:].decode("ascii", "replace").split()
        if not meta.startswith(b":") or len(fields) != 5 or index + 1 >= len(tokens) or not tokens[index + 1]:
            raise InputError(f"unexpected git diff-tree record {meta!r}")
        new_mode, new_oid = fields[1], fields[3]
        out[decode_path(tokens[index + 1])] = None if set(new_mode) == {"0"} else (new_mode, new_oid)
        index += 2
    return out


def diff_raw(repo: str, old: str, new: str) -> dict[str, Entry | None]:
    proc = run_git(repo, ["diff-tree", "-r", "-z", "--raw", "--no-abbrev", "--no-renames", "--no-ext-diff", old, new])
    return parse_raw_diff(proc.stdout)


def walk_first_parent(repo: str, base: str, rev: str) -> list[Commit]:
    if base == rev:
        return []
    ancestry = run_git(repo, ["merge-base", "--is-ancestor", base, rev], ok=(0, 1))
    if ancestry.returncode == 1:
        raise InputError(f"BASE {base} is not an ancestor of REV {rev}")
    log = run_git(repo, [
        "log", "--first-parent", "--reverse", "--no-color", "--encoding=UTF-8",
        "--format=%H%x00%P%x00%s", f"{base}..{rev}", "--",
    ])
    commits: list[Commit] = []
    previous = base
    for line in log.stdout.decode("utf-8", "surrogateescape").split("\n"):
        if not line:
            continue
        fields = line.split("\x00")
        if len(fields) != 3 or not SHA_RE.match(fields[0]):
            raise InputError(f"unexpected git log record {show(line)!r}")
        sha, parent_text, subject = fields
        parents = tuple(parent_text.split())
        if not parents or parents[0] != previous:
            first = parents[0] if parents else "none"
            raise InputError(
                f"BASE {base} is not on the first-parent chain of REV {rev} "
                f"(commit {sha} has first parent {first}, expected {previous})"
            )
        commits.append(Commit(sha, parents, subject, diff_raw(repo, parents[0], sha)))
        previous = sha
    if previous != rev:
        raise InputError(f"first-parent walk of {base}..{rev} ended at {previous}")
    return commits


class SideIndex:
    """HOLD/RESOLVE commits on a merge's side branch (diagnostics only, never credit)."""

    def __init__(self, repo: str) -> None:
        self.repo = repo
        self.cache: dict[str, list[SideCommit]] = {}

    def __call__(self, merge: Commit) -> list[SideCommit]:
        if not merge.is_merge:
            return []
        if merge.sha not in self.cache:
            log = run_git(self.repo, [
                "log", "--no-color", "--encoding=UTF-8", "--topo-order", "--reverse",
                "--format=%H%x00%P%x00%s", *merge.parents[1:], "--not", merge.parents[0], "--",
            ])
            found: list[SideCommit] = []
            for line in log.stdout.decode("utf-8", "surrogateescape").split("\n"):
                fields = line.split("\x00")
                if len(fields) != 3:
                    continue
                sha, parent_text, subject = fields
                kind, wp = classify(subject)
                parents = parent_text.split()
                if kind not in ("hold", "resolve") or not parents:
                    continue
                found.append(SideCommit(sha, kind, wp, frozenset(diff_raw(self.repo, parents[0], sha))))
            self.cache[merge.sha] = found
        return self.cache[merge.sha]


def classify(subject: str) -> tuple[str, str | None]:
    match = HOLD_RE.match(subject)
    if match:
        return "hold", match.group(1)
    match = RESOLVE_RE.match(subject)
    if match:
        return "resolve", match.group(1)
    if subject.startswith("HOLD(") or subject.startswith("RESOLVE("):
        return "malformed", None
    return "plain", None


def side_shas(found: list[SideCommit]) -> str:
    shown = ", ".join(item.sha[:12] for item in found[:3])
    return shown + (f" and {len(found) - 3} more" if len(found) > 3 else "")


def evaluate(manifest: Manifest, commits: list[Commit], base_entries: dict[str, Entry],
             rev_differs: set[str], side_lookup: SideLookup) -> Outcome:
    outcome = Outcome()
    known = set(manifest.holds.values())
    tracks = {rel: Track(entry=base_entries.get(rel)) for rel in manifest.holds}
    for commit in commits:
        kind, wp = classify(commit.subject)
        outcome.merge_commits += int(commit.is_merge)
        open_before = 0
        if kind == "malformed":
            outcome.violations.append(
                f"[tag] {label(commit)}: subject starts with HOLD( or RESOLVE( "
                "but is not HOLD(<WP>): or RESOLVE(<WP>):"
            )
        elif kind == "hold":
            outcome.hold_commits += 1
            outcome.hold_wps.add(wp)
            for rel in sorted(commit.changes):
                if manifest.holds.get(rel) != wp:
                    part = manifest.parts.get(rel)
                    if part is None:
                        part = f"hold:{manifest.holds[rel]}" if rel in manifest.holds else "<not in manifest>"
                    outcome.violations.append(
                        f"[b] {label(commit)}: touches {show(rel)} (part {part}); "
                        f"a HOLD({wp}) commit may only touch hold:{wp} paths"
                    )
        elif kind == "resolve":
            outcome.resolve_commits += 1
            if wp not in known:
                outcome.notes.append(f"{label(commit)}: RESOLVE({wp}) names a WP with no hold paths in the manifest")
            open_before = sum(1 for rel, track in tracks.items()
                              if manifest.holds[rel] == wp and track.status == "open")
        resolved_here = 0
        foreign: dict[str, int] = {}
        merge_open: dict[str, set[str]] = {}
        for rel in sorted(commit.changes):
            hold_wp = manifest.holds.get(rel)
            if hold_wp is None:
                continue
            track = tracks[rel]
            before = track.status
            if kind == "hold" and wp == hold_wp:
                track.status = "open"
            elif kind == "resolve" and wp == hold_wp and before == "open":
                track.status = "resolved"
                resolved_here += 1
            elif before == "open" and kind == "resolve":
                foreign[hold_wp] = foreign.get(hold_wp, 0) + 1
            elif before == "open" and commit.is_merge:
                merge_open.setdefault(hold_wp, set()).add(rel)
            new_entry = commit.changes[rel]
            base_entry = base_entries.get(rel)
            if new_entry == base_entry:
                track.intro = None
            elif track.entry == base_entry:
                # Not judged by [a]: changes after the path was resolved, and a
                # RESOLVE of an open path that had returned to BASE (that change
                # is the resolution itself).
                exempt = before == "resolved" or (kind == "resolve" and wp == hold_wp and before == "open")
                track.intro = Intro(commit, kind, wp, exempt=exempt)
            track.entry = new_entry
        if kind == "resolve" and wp in known and resolved_here == 0:
            outcome.notes.append(
                f"{label(commit)}: RESOLVE({wp}) resolved 0 of {open_before} open {wp} hold path(s). "
                "A RESOLVE commit resolves only the open paths it changes, and git records no change "
                "for content kept as it is (see the keep recipe under [c] in --help)"
            )
        for other in sorted(foreign, key=wp_key):
            outcome.notes.append(
                f"{label(commit)}: RESOLVE({wp}) changed {foreign[other]} open hold path(s) of {other}; "
                f"they stay open, because a RESOLVE resolves only its own WP's paths"
            )
        for hit_wp in sorted(merge_open, key=wp_key):
            paths = merge_open[hit_wp]
            note = (
                f"merge {label(commit)} changed {len(paths)} open hold path(s) of {hit_wp}; they stay open, "
                "because side-branch commits get no credit in the first-parent walk"
            )
            carried = [item for item in side_lookup(commit)
                       if item.kind == "resolve" and item.wp == hit_wp and item.touched & paths]
            if carried:
                note += (
                    f". Its side branch has RESOLVE({hit_wp}) commit(s) {side_shas(carried)}: land them on the "
                    f"first-parent chain (fast-forward, rebase or cherry-pick) or title the merge RESOLVE({hit_wp}):"
                )
            outcome.notes.append(note)
    for rel in sorted(manifest.holds):
        hold_wp = manifest.holds[rel]
        track = tracks[rel]
        differs = track.entry != base_entries.get(rel)
        if differs != (rel in rev_differs):
            raise InputError(f"internal inconsistency: the walk and the BASE..REV diff disagree on {show(rel)}")
        intro = track.intro
        if differs and intro is None:
            raise InputError(f"internal inconsistency: {show(rel)} differs from BASE without an introducing commit")
        if differs and intro is not None and not intro.exempt and not (intro.kind == "hold" and intro.wp == hold_wp):
            message = (
                f"[a] {show(rel)}: hold:{hold_wp} path differs from BASE at REV and was introduced "
                f"(first changed since it last matched BASE) by {label(intro.commit)}"
            )
            if intro.kind == "resolve":
                message += "; a RESOLVE commit cannot introduce a hold path"
            if intro.commit.is_merge:
                held = [item for item in side_lookup(intro.commit)
                        if item.kind == "hold" and item.wp == hold_wp and rel in item.touched]
                if held:
                    message += (
                        f"; HOLD({hold_wp}) commit(s) {side_shas(held)} that touch it are on that merge's side "
                        "branch, which gets no credit (was the integration branch fast-forwarded onto a "
                        "lane's merge of integration?)"
                    )
            message += f"; it must be introduced by a HOLD({hold_wp}): commit on the first-parent chain"
            outcome.violations.append(message)
        if track.status is not None:
            outcome.state[rel] = track.status
        else:
            outcome.state[rel] = "unheld" if differs else "not-introduced"
    return outcome


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def patch_names_wp(name: str, wp: str) -> bool:
    lower, target = name.lower(), f"{wp}{PATCH_SUFFIX}".lower()
    return lower == target or lower.endswith(f"-{target}")


def check_hold_patches(directory: str, required_wps: set[str]) -> tuple[list[str], list[str]]:
    """Return (verified file names, [d] violations)."""
    if not os.path.isdir(directory):
        return [], [f"[d] {show(directory)}: hold-patch directory does not exist"]
    violations: list[str] = []
    listed: dict[str, str] = {}
    sums_path = os.path.join(directory, SUMS_NAME)
    try:
        with open(sums_path, "rb") as handle:
            text: str | None = handle.read().decode("utf-8")
    except FileNotFoundError:
        violations.append(f"[d] {SUMS_NAME}: missing from {show(directory)}")
        text = None
    except (OSError, UnicodeDecodeError) as exc:
        violations.append(f"[d] {SUMS_NAME}: unreadable: {exc}")
        text = None
    for number, line in enumerate((text or "").splitlines(), 1):
        if not line.strip():
            continue
        match = SUMS_LINE_RE.match(line)
        if not match:
            violations.append(f"[d] {SUMS_NAME}:{number}: not a sha256sum line: {show(line)!r}")
            continue
        digest, name = match.group(1).lower(), match.group(2)
        if name.startswith("./"):
            name = name[2:]
        if not name or "/" in name or "\\" in name or name in (".", "..", SUMS_NAME):
            violations.append(f"[d] {SUMS_NAME}:{number}: {show(name)!r} is not a plain file name in the directory")
            continue
        if name in listed:
            violations.append(f"[d] {SUMS_NAME}:{number}: {show(name)} is listed twice")
            continue
        listed[name] = digest
    for entry in sorted(os.scandir(directory), key=lambda item: item.name):
        if entry.is_dir():
            violations.append(f"[d] {show(entry.name)}: subdirectory in the hold-patch directory (patches sit directly in DIR)")
        elif entry.name.lower().endswith(PATCH_SUFFIX) and entry.name not in listed:
            violations.append(f"[d] {show(entry.name)}: *.patch file is not listed in {SUMS_NAME}")
    verified: list[str] = []
    for name in sorted(listed):
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            violations.append(f"[d] {show(name)}: listed in {SUMS_NAME} but missing or not a regular file")
            continue
        try:
            actual = sha256_file(path)
        except OSError as exc:
            violations.append(f"[d] {show(name)}: unreadable: {exc}")
            continue
        if actual != listed[name]:
            violations.append(f"[d] {show(name)}: sha256 mismatch (listed {listed[name]}, actual {actual})")
        else:
            verified.append(name)
    for wp in sorted(required_wps, key=wp_key):
        if not any(patch_names_wp(name, wp) for name in verified):
            violations.append(
                f"[d] {wp}: HOLD({wp}) commits exist but no verified hold patch is named "
                f"{wp}{PATCH_SUFFIX} or <G>-{wp}{PATCH_SUFFIX}"
            )
    return verified, violations


def run_check(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.expected)
    repo = args.repo
    if not os.path.isdir(repo):
        raise InputError(f"-C {repo}: not a directory")
    run_git(repo, ["rev-parse", "--git-dir"])
    base = resolve_object(repo, args.base, "commit", "--base")
    rev = resolve_object(repo, args.rev, "commit", "--rev")
    manifest_base = resolve_object(repo, manifest.base, "commit", "manifest base")
    if manifest_base != base:
        raise InputError(
            f"--base {args.base} ({base}) is not the manifest base {manifest.base} ({manifest_base})"
        )
    known = sorted(set(manifest.holds.values()), key=wp_key)
    scope: list[str] = []
    for wp in args.wp:
        if not WP_RE.match(wp):
            raise InputError(f"--wp {wp!r} is not a WP id")
        if wp not in known:
            raise InputError(f"--wp {wp}: the manifest has no hold paths for it (known: {', '.join(known) or 'none'})")
        if wp not in scope:
            scope.append(wp)
    scope.sort(key=wp_key)

    pre_notes: list[str] = []
    base_entries = ls_tree(repo, base)
    tree = resolve_object(repo, manifest.tree, "tree", "manifest tree", required=False)
    if tree is None:
        pre_notes.append(
            f"manifest tree {manifest.tree} is not in this repository (unreferenced objects can be pruned "
            "by git gc); the check that every manifest path exists in BASE or that tree was skipped"
        )
    else:
        tree_names = set(ls_tree(repo, tree))
        missing = [quoted(rel) for rel in manifest.all_paths() if rel not in base_entries and rel not in tree_names]
        if missing:
            raise InputError(
                f"--expected {args.expected}: {len(missing)} path(s) exist in neither BASE nor the manifest "
                f"tree {manifest.tree}:\n  {capped(missing)}"
            )

    commits = walk_first_parent(repo, base, rev)
    rev_differs = set(diff_raw(repo, base, rev))
    outcome = evaluate(manifest, commits, base_entries, rev_differs, SideIndex(repo))
    verified: list[str] | None = None
    violations = list(outcome.violations)
    if args.hold_patches is not None:
        verified, patch_violations = check_hold_patches(args.hold_patches, outcome.hold_wps)
        violations.extend(patch_violations)

    in_scope = scope or known
    notes = pre_notes + outcome.notes
    never = sum(1 for rel, wp in manifest.holds.items() if wp in in_scope and outcome.state[rel] == "not-introduced")
    if args.require_none_open and never:
        notes.append(
            f"{never} hold path(s) in scope were never opened by a HOLD commit and are at BASE at REV; "
            "--require-none-open does not count them as open"
        )
    print("check_release_holds: first-parent walk, merges diffed against their first parent")
    print(f"base: {base}")
    print(f"rev:  {rev}")
    print(
        f"commits walked: {len(commits)} ({outcome.hold_commits} HOLD, "
        f"{outcome.resolve_commits} RESOLVE, {outcome.merge_commits} merge)"
    )
    print(
        f"manifest: schema {manifest.schema}, {len(manifest.parts) + len(manifest.holds)} paths, "
        f"{len(manifest.holds)} hold paths in {len(known)} WP(s), tree "
        f"{manifest.tree[:12]} {'present' if tree else 'absent'}"
    )
    if verified is not None:
        print(f"hold patches: {len(verified)} file(s) verified against {SUMS_NAME}" + (f": {', '.join(verified)}" if verified else ""))
    print(f"violations: {len(violations)}")
    for line in violations:
        print(f"  {line}")
    if notes:
        print(f"notes: {len(notes)}")
        for line in notes:
            print(f"  {line}")
    print(f"holds by WP (scope: {'all' if not scope else ', '.join(scope)}):")
    open_total = 0
    open_wps: list[str] = []
    for wp in in_scope:
        paths = sorted(rel for rel, hold_wp in manifest.holds.items() if hold_wp == wp)
        counts = {name: sum(1 for rel in paths if outcome.state[rel] == name)
                  for name in ("open", "resolved", "not-introduced", "unheld")}
        print(
            f"  {wp}: open {counts['open']}, resolved {counts['resolved']}, "
            f"not introduced {counts['not-introduced']}, unheld {counts['unheld']}"
        )
        for rel in paths:
            if outcome.state[rel] in ("open", "unheld"):
                print(f"    {outcome.state[rel]} {show(rel)}")
        if counts["open"]:
            open_total += counts["open"]
            open_wps.append(wp)
    print(f"open holds: {open_total} in {len(open_wps)} WP(s)")

    if violations:
        print(f"FAIL: {len(violations)} HOLD lineage violation(s); see the report above", file=sys.stderr)
        return EXIT_FAIL
    if args.require_none_open and open_total:
        print(
            f"FAIL: {open_total} open HOLD path(s) in {', '.join(open_wps)} (--require-none-open)",
            file=sys.stderr,
        )
        return EXIT_FAIL
    print("PASS")
    return EXIT_PASS


# ---------------------------------------------------------------------------
# Self-test: a throwaway git fixture under a temporary directory.


class SelfTestFailure(Exception):
    pass


class Fixture:
    def __init__(self, root: str) -> None:
        self.root = root
        self.repo = os.path.join(root, "repo")
        os.mkdir(self.repo)
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        self.env.update({
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "HOME": root,
            "LC_ALL": "C",
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        })
        self.clock = 1_700_000_000
        self.git("init", "-q")
        self.git("symbolic-ref", "HEAD", "refs/heads/main")
        self.git("config", "commit.gpgsign", "false")

    def git(self, *args: str) -> str:
        proc = subprocess.run(
            ["git", "-C", self.repo, *args], env=self.env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        if proc.returncode != 0:
            raise SelfTestFailure(f"fixture git {' '.join(args)} failed: {proc.stderr.decode(errors='replace')}")
        return proc.stdout.decode("utf-8", "replace").strip()

    def _tick(self) -> None:
        self.clock += 60
        stamp = f"@{self.clock} +0000"
        self.env["GIT_AUTHOR_DATE"] = stamp
        self.env["GIT_COMMITTER_DATE"] = stamp

    def commit(self, subject: str, changes: dict[str, str | None]) -> str:
        for rel, content in sorted(changes.items()):
            full = os.path.join(self.repo, rel)
            if content is None:
                os.remove(full)
                continue
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as handle:
                handle.write(content)
        self.git("add", "-A")
        self._tick()
        self.git("commit", "-q", "--allow-empty", "--no-verify", "-m", subject)
        return self.git("rev-parse", "HEAD")

    def checkout(self, rev: str) -> None:
        self.git("checkout", "-q", "--detach", rev)

    def merge(self, other: str, subject: str) -> str:
        self._tick()
        self.git("merge", "-q", "--no-ff", "--no-edit", "-m", subject, other)
        return self.git("rev-parse", "HEAD")


BASE_FILES = {
    "k1.txt": "keep one\n",
    "k2.txt": "keep two\n",
    "a1.txt": "a1 base\n",
    "a2.txt": "a2 base\n",
    "b1.txt": "b1 base\n",
    "d1.txt": "drop base\n",
}
HELD = {"a1.txt": "a1 held\n", "a2.txt": "a2 held\n", "dir/a3.txt": "a3 held\n"}
SNAPSHOT = {**HELD, "k1.txt": "keep one v2\n", "k2.txt": "keep two v2\n", "b1.txt": "b1 held\n",
            "d1.txt": "drop changed\n"}


def fixture_paths() -> dict[str, dict[str, object]]:
    return {
        "k1.txt": {"part": "keep", "hold_wp": None},
        "k2.txt": {"part": "keep"},
        "a1.txt": {"part": "hold:WP-A", "hold_wp": "WP-A"},
        "a2.txt": {"part": "hold:WP-A", "hold_wp": "WP-A"},
        # A KEEP path moved into the HOLD commit by an override: no hold_wp.
        "dir/a3.txt": {"part": "hold:WP-A", "hold_wp": None},
        "b1.txt": {"part": "hold:WP-B", "hold_wp": "WP-B"},
        "d1.txt": {"part": "drop", "hold_wp": ""},
    }


def write_json(path: str, doc: object) -> str:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return path


def invoke(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = main(argv)
        except SystemExit as exc:
            rc = exc.code if isinstance(exc.code, int) else EXIT_INPUT
    return rc, out.getvalue(), err.getvalue()


def self_test() -> int:
    if shutil.which("git") is None:
        print("SELF-TEST FAIL: git is not on PATH", file=sys.stderr)
        return EXIT_FAIL
    with tempfile.TemporaryDirectory(prefix="check_release_holds-") as tmp:
        try:
            count = _self_test_cases(tmp)
        except SelfTestFailure as exc:
            print(f"SELF-TEST FAIL: {exc}", file=sys.stderr)
            return EXIT_FAIL
    print(f"self-test: {count} cases ok")
    print("PASS")
    return EXIT_PASS


def _self_test_cases(tmp: str) -> int:
    fx = Fixture(tmp)
    cases = 0
    base = fx.commit("base", dict(BASE_FILES))
    # The expected tree T holds the whole snapshot (every manifest path exists in it).
    snapshot_tree = fx.git("rev-parse", fx.commit("snapshot", dict(SNAPSHOT)) + "^{tree}")
    fx.checkout(base)

    def manifest(name: str, base_rev: str, paths: dict[str, dict[str, object]] | None = None, **top: object) -> str:
        doc: dict[str, object] = {"schema": SCHEMA, "base": base_rev, "tree": snapshot_tree,
                                  "paths": fixture_paths() if paths is None else paths}
        doc.update(top)
        return write_json(os.path.join(tmp, f"{name}.json"), doc)

    def check(case: str, expected: str, base_rev: str, rev: str, extra: list[str], want_rc: int,
              contains: tuple[str, ...] = (), absent: tuple[str, ...] = (), verb: bool = True) -> str:
        nonlocal cases
        argv = ["--expected", expected, "--base", base_rev, "--rev", rev, "-C", fx.repo, *extra]
        rc, out, err = invoke((["check"] if verb else []) + argv)
        text = out + err
        if rc != want_rc:
            raise SelfTestFailure(f"{case}: exit {rc}, expected {want_rc}\n{text}")
        for needle in contains:
            if needle not in text:
                raise SelfTestFailure(f"{case}: output lacks {needle!r}\n{text}")
        for needle in absent:
            if needle in text:
                raise SelfTestFailure(f"{case}: output unexpectedly has {needle!r}\n{text}")
        if want_rc == EXIT_PASS and out.rstrip("\n").split("\n")[-1] != "PASS":
            raise SelfTestFailure(f"{case}: a passing run must end with PASS\n{text}")
        cases += 1
        print(f"ok {cases:2d} {case}")
        return out

    good_manifest = manifest("good", base)

    # Correct replay: base commit with KEEP paths, one HOLD commit per WP, then
    # RESOLVE(WP-B) reverting its path to BASE.
    fx.commit("G1: keep paths", {"k1.txt": "keep one v2\n"})
    fx.commit("HOLD(WP-A): held paths", dict(HELD))
    fx.commit("HOLD(WP-B): held path", {"b1.txt": "b1 held\n"})
    fx.commit("G2: keep paths", {"k2.txt": "keep two v2\n"})
    good = fx.commit("RESOLVE(WP-B): revert", {"b1.txt": "b1 base\n"})

    first = check("correct HOLD commits pass", good_manifest, base, good, [], EXIT_PASS,
                  contains=("violations: 0", "WP-A: open 3, resolved 0, not introduced 0, unheld 0",
                            "WP-B: open 0, resolved 1, not introduced 0, unheld 0", "    open a1.txt",
                            "    open dir/a3.txt", "open holds: 3 in 1 WP(s)", "tree " + snapshot_tree[:12] + " present"),
                  absent=("[a]", "[b]", "open b1.txt", "notes:"))
    again = check("output is deterministic", good_manifest, base, good, [], EXIT_PASS)
    if again != first:
        raise SelfTestFailure("two runs over the same inputs printed different reports")
    check("--require-none-open fails with an open hold", good_manifest, base, good, ["--require-none-open"],
          EXIT_FAIL, contains=("FAIL: 3 open HOLD path(s) in WP-A",))
    check("--wp limits the gate to resolved WPs", good_manifest, base, good, ["--wp", "WP-B", "--require-none-open"],
          EXIT_PASS, contains=("scope: WP-B",), absent=("open a1.txt",))
    check("--wp keeps an open WP failing", good_manifest, base, good, ["--wp", "WP-A", "--require-none-open"],
          EXIT_FAIL, contains=("FAIL: 3 open HOLD path(s) in WP-A",))
    check("--resolved without the check word is --require-none-open", good_manifest, base, good,
          ["--wp", "WP-A", "--resolved"], EXIT_FAIL, contains=("FAIL: 3 open HOLD path(s) in WP-A",), verb=False)
    check("--resolved passes for a resolved WP", good_manifest, base, good, ["--wp", "WP-B", "--resolved"],
          EXIT_PASS, verb=False)
    check("--wp with an unknown WP is an input error", good_manifest, base, good, ["--wp", "WP-Z"], EXIT_INPUT,
          contains=("--wp WP-Z: the manifest has no hold paths",))
    check("empty range: nothing introduced, nothing open", good_manifest, base, base, ["--require-none-open"],
          EXIT_PASS, contains=("commits walked: 0", "WP-A: open 0, resolved 0, not introduced 3, unheld 0",
                               "4 hold path(s) in scope were never opened"))

    # Environment variables that would point git elsewhere are ignored.
    saved = {key: os.environ.get(key) for key in LOCATION_ENV}
    try:
        for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"):
            os.environ[key] = os.path.join(tmp, "no-such-repo")
        os.environ["GIT_INDEX_FILE"] = os.path.join(tmp, "no-such-index")
        os.environ["GIT_OBJECT_DIRECTORY"] = os.path.join(tmp, "no-such-objects")
        hostile = check("GIT_DIR/GIT_INDEX_FILE/GIT_OBJECT_DIRECTORY in the environment change nothing",
                        good_manifest, base, good, [], EXIT_PASS)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    if hostile != first:
        raise SelfTestFailure("hostile git location variables changed the report")

    # [c] RESOLVE semantics.
    resolve_one = fx.commit("RESOLVE(WP-A): replace a1", {"a1.txt": "a1 final\n"})
    check("RESOLVE resolves only the paths it touches", good_manifest, base, resolve_one, ["--require-none-open"],
          EXIT_FAIL, contains=("WP-A: open 2, resolved 1, not introduced 0, unheld 0",), absent=("open a1.txt",))
    foreign = fx.commit("RESOLVE(WP-B): also edits a2", {"a2.txt": "a2 edited under WP-B\n"})
    check("RESOLVE for another WP leaves the path open", good_manifest, base, foreign,
          ["--wp", "WP-A", "--require-none-open"], EXIT_FAIL,
          contains=("WP-A: open 2, resolved 1", "    open a2.txt", "FAIL: 2 open HOLD path(s) in WP-A",
                    'RESOLVE(WP-B) changed 1 open hold path(s) of WP-A; they stay open'))
    marker = fx.commit("RESOLVE(WP-A): keep", {})
    check("an empty RESOLVE marker resolves nothing and is noted", good_manifest, base, marker,
          ["--require-none-open"], EXIT_FAIL,
          contains=("WP-A: open 2, resolved 1", "RESOLVE(WP-A) resolved 0 of 2 open WP-A hold path(s)"))
    resolve_all = fx.commit("RESOLVE(WP-A): keep the rest", {"a2.txt": "a2 held, reviewed\n", "dir/a3.txt": None})
    check("RESOLVE makes holds non-open", good_manifest, base, resolve_all, ["--require-none-open"], EXIT_PASS,
          contains=("WP-A: open 0, resolved 3", "open holds: 0 in 0 WP(s)"))
    rehold = fx.commit("HOLD(WP-A): hold a1 again", {"a1.txt": "a1 held again\n"})
    check("a later HOLD reopens a resolved path", good_manifest, base, rehold, ["--require-none-open"], EXIT_FAIL,
          contains=("WP-A: open 1, resolved 2", "    open a1.txt"))

    # The two-commit keep recipe: RESOLVE back to BASE, then re-apply in a plain commit.
    fx.checkout(good)
    fx.commit("RESOLVE(WP-A): revert to BASE before keeping", {"a1.txt": "a1 base\n", "a2.txt": "a2 base\n",
                                                               "dir/a3.txt": None})
    kept = fx.commit("G3: re-apply the kept WP-A content", dict(HELD))
    check("keep recipe: RESOLVE revert then plain re-apply passes", good_manifest, base, kept,
          ["--require-none-open"], EXIT_PASS, contains=("WP-A: open 0, resolved 3",), absent=("[a]",))

    # [a] introduction rules.
    fx.checkout(base)
    sneaky = fx.commit("G1: plain commit with held content", {"a1.txt": "a1 held\n"})
    check("HOLD path introduced by a plain commit fails", good_manifest, base, sneaky, [], EXIT_FAIL,
          contains=("[a] a1.txt: hold:WP-A path differs from BASE at REV and was introduced",
                    "must be introduced by a HOLD(WP-A): commit", "unheld 1", "    unheld a1.txt"))
    late = fx.commit("HOLD(WP-A): too late", {"a1.txt": "a1 held twice\n"})
    check("a later HOLD commit does not repair a plain introduction", good_manifest, base, late, [], EXIT_FAIL,
          contains=("[a] a1.txt: hold:WP-A path differs from BASE",))
    fx.checkout(base)
    by_resolve = fx.commit("RESOLVE(WP-A): introduce without a HOLD", {"a1.txt": "a1 held\n"})
    check("HOLD path first changed by RESOLVE (no HOLD) fails", good_manifest, base, by_resolve, [], EXIT_FAIL,
          contains=("[a] a1.txt:", "a RESOLVE commit cannot introduce a hold path"))
    back = fx.commit("G2: undo the RESOLVE change", {"a1.txt": "a1 base\n"})
    check("RESOLVE of a never-opened path changes nothing", good_manifest, base, back, [], EXIT_PASS,
          contains=("WP-A: open 0, resolved 0, not introduced 3, unheld 0",
                    "RESOLVE(WP-A) resolved 0 of 0 open WP-A hold path(s)"))
    fx.checkout(base)
    fx.commit("G5: replay KEEP (mistakenly includes a1)", {"k1.txt": "keep one v2\n", "a1.txt": "a1 held\n"})
    fx.commit('Revert "G5: replay KEEP (mistakenly includes a1)"', {"k1.txt": "keep one\n", "a1.txt": "a1 base\n"})
    fx.commit("G5: replay KEEP", {"k1.txt": "keep one v2\n"})
    revert_fix = fx.commit("HOLD(WP-A): held paths", dict(HELD))
    check("a mistake reverted to BASE before the HOLD commit passes", good_manifest, base, revert_fix, [], EXIT_PASS,
          contains=("WP-A: open 3",), absent=("[a]",))
    fx.checkout(base)
    fx.commit("HOLD(WP-A): held paths", dict(HELD))
    fx.commit("G6: revert a1 to BASE", {"a1.txt": "a1 base\n"})
    reapplied = fx.commit("G7: re-apply a1 in a plain commit", {"a1.txt": "a1 held\n"})
    check("held content re-applied by a plain commit after a revert fails", good_manifest, base, reapplied, [],
          EXIT_FAIL, contains=('[a] a1.txt: hold:WP-A path differs from BASE at REV and was introduced '
                               '(first changed since it last matched BASE) by',
                               '"G7: re-apply a1 in a plain commit"'))
    fx.checkout(base)
    fx.commit("HOLD(WP-A): held paths", dict(HELD))
    fx.commit("G6: revert a1 to BASE", {"a1.txt": "a1 base\n"})
    replaced = fx.commit("RESOLVE(WP-A): replace all", {"a1.txt": "a1 final\n", "a2.txt": "a2 final\n",
                                                         "dir/a3.txt": "a3 final\n"})
    check("RESOLVE replacing an open path that had returned to BASE passes", good_manifest, base, replaced,
          ["--wp", "WP-A", "--require-none-open"], EXIT_PASS, contains=("WP-A: open 0, resolved 3",),
          absent=("[a]",))
    fx.checkout(base)
    fx.commit("HOLD(WP-A): held paths", dict(HELD))
    fx.commit("G6: revert a1 to BASE", {"a1.txt": "a1 base\n"})
    other_wp = fx.commit("RESOLVE(WP-B): re-introduces a WP-A path", {"a1.txt": "a1 via WP-B\n"})
    check("RESOLVE for another WP re-introducing an open path fails [a]", good_manifest, base, other_wp, [],
          EXIT_FAIL, contains=('[a] a1.txt: hold:WP-A path differs from BASE at REV and was introduced',
                               '"RESOLVE(WP-B): re-introduces a WP-A path"'))

    # Merges are diffed against their first parent; side-branch subjects get no credit.
    fx.checkout(good)
    lane = fx.commit("RESOLVE(WP-A): keep all", {"a1.txt": "a1 lane\n", "a2.txt": "a2 lane\n",
                                                 "dir/a3.txt": "a3 lane\n"})
    fx.checkout(good)
    mainline = fx.commit("G3: unrelated", {"k1.txt": "keep one v3\n"})
    plain_merge = fx.merge(lane, "Merge prod-ready/lane-0110")
    check("side-branch RESOLVE behind a plain merge stays open", good_manifest, base, plain_merge, [], EXIT_PASS,
          contains=("WP-A: open 3", "changed 3 open hold path(s) of WP-A; they stay open", "1 merge",
                    f"Its side branch has RESOLVE(WP-A) commit(s) {lane[:12]}"))
    check("plain merge keeps --require-none-open failing", good_manifest, base, plain_merge, ["--require-none-open"],
          EXIT_FAIL, contains=("FAIL: 3 open HOLD path(s) in WP-A",))
    fx.checkout(mainline)
    resolve_merge = fx.merge(lane, "RESOLVE(WP-A): merge prod-ready/lane-0110")
    check("a merge titled RESOLVE resolves what it brings in", good_manifest, base, resolve_merge,
          ["--require-none-open"], EXIT_PASS, contains=("WP-A: open 0, resolved 3",))
    fx.checkout(base)
    side_hold = fx.commit("HOLD(WP-A): on a side branch", {"a1.txt": "a1 held\n"})
    fx.checkout(base)
    fx.commit("G1: lane work", {"k2.txt": "keep two v2\n"})
    foxtrot = fx.merge(side_hold, "Merge integration into lane")
    check("HOLD commit behind a merge's second parent fails [a] and is named", good_manifest, base, foxtrot, [],
          EXIT_FAIL, contains=("[a] a1.txt:", f"HOLD(WP-A) commit(s) {side_hold[:12]} that touch it are on that "
                                              "merge's side branch"))

    # [b] stray paths in HOLD commits.
    fx.checkout(base)
    cross = fx.commit("HOLD(WP-A): also takes a WP-B path", {"a1.txt": "a1 held\n", "b1.txt": "b1 held\n"})
    check("HOLD commit for WP-A touching a WP-B path fails", good_manifest, base, cross, [], EXIT_FAIL,
          contains=("[b] ", "touches b1.txt (part hold:WP-B); a HOLD(WP-A) commit may only touch",
                    "[a] b1.txt: hold:WP-B path differs"))
    check("violations stay global under --wp", good_manifest, base, cross, ["--wp", "WP-A"], EXIT_FAIL,
          contains=("touches b1.txt (part hold:WP-B)",))
    fx.checkout(base)
    keep_touch = fx.commit("HOLD(WP-A): also takes keep and drop paths", {
        "a1.txt": "a1 held\n", "k1.txt": "keep one v2\n", "d1.txt": "drop changed\n",
    })
    check("HOLD commit touching a keep path fails", good_manifest, base, keep_touch, [], EXIT_FAIL,
          contains=("touches k1.txt (part keep)", "touches d1.txt (part drop)"))
    fx.checkout(base)
    unlisted = fx.commit("HOLD(WP-A): also adds an unlisted file", {"a1.txt": "a1 held\n", "new.txt": "new\n"})
    check("HOLD commit touching an unlisted path fails", good_manifest, base, unlisted, [], EXIT_FAIL,
          contains=("touches new.txt (part <not in manifest>)",))

    # [tag] malformed HOLD/RESOLVE subjects.
    fx.checkout(base)
    no_colon = fx.commit("HOLD(WP-A) held paths without the colon", {"k1.txt": "keep one v2\n"})
    check("malformed HOLD subject fails", good_manifest, base, no_colon, [], EXIT_FAIL,
          contains=("[tag] ", "but is not HOLD(<WP>): or RESOLVE(<WP>):"))
    fx.checkout(base)
    empty_wp = fx.commit("RESOLVE(): nothing named", {"k1.txt": "keep one v2\n"})
    check("malformed RESOLVE subject fails", good_manifest, base, empty_wp, [], EXIT_FAIL, contains=("[tag] ",))

    # [d] hold-patch integrity and presence.
    patches = os.path.join(tmp, "hold-patches")
    os.mkdir(patches)
    blobs = {"G1-WP-A.patch": b"diff --git a/a1.txt b/a1.txt\n+held\n", "WP-B.patch": b"diff --git a/b1.txt b/b1.txt\n+held\n"}

    def write_patch_dir(directory: str, files: dict[str, bytes], sums_names: dict[str, str] | None = None) -> None:
        for name, data in files.items():
            with open(os.path.join(directory, name), "wb") as handle:
                handle.write(data)
        with open(os.path.join(directory, SUMS_NAME), "w", encoding="utf-8") as handle:
            for name in sorted(files):
                handle.write(f"{hashlib.sha256(files[name]).hexdigest()}  {(sums_names or {}).get(name, name)}\n")

    write_patch_dir(patches, blobs)
    check("intact hold patches pass", good_manifest, base, good, ["--hold-patches", patches], EXIT_PASS,
          contains=("hold patches: 2 file(s) verified against SHA256SUMS: G1-WP-A.patch, WP-B.patch",))

    def patch_case(case: str, mutate, needles: tuple[str, ...], want: int = EXIT_FAIL) -> None:
        copy = os.path.join(tmp, f"patches-{cases}")
        shutil.copytree(patches, copy)
        mutate(copy)
        check(case, good_manifest, base, good, ["--hold-patches", copy], want, contains=needles)

    def tamper(d: str) -> None:
        with open(os.path.join(d, "G1-WP-A.patch"), "ab") as handle:
            handle.write(b"+smuggled\n")

    def add_file(name: str):
        def mutate(d: str) -> None:
            with open(os.path.join(d, name), "wb") as handle:
                handle.write(b"x\n")
        return mutate

    def add_subdir(d: str) -> None:
        os.mkdir(os.path.join(d, "nested"))
        with open(os.path.join(d, "nested", "G9-WP-A.patch"), "wb") as handle:
            handle.write(b"x\n")

    def append_sums(text: str):
        def mutate(d: str) -> None:
            with open(os.path.join(d, SUMS_NAME), "a", encoding="utf-8") as handle:
                handle.write(text)
        return mutate

    def drop_wp_b(d: str) -> None:
        os.remove(os.path.join(d, "WP-B.patch"))
        write_patch_dir(d, {"G1-WP-A.patch": blobs["G1-WP-A.patch"]})

    def dot_slash(d: str) -> None:
        write_patch_dir(d, blobs, {"G1-WP-A.patch": "./G1-WP-A.patch"})

    patch_case("tampered hold patch fails", tamper, ("[d] G1-WP-A.patch: sha256 mismatch",))
    patch_case("unlisted hold patch fails", add_file("G2-WP-C.patch"),
               ("[d] G2-WP-C.patch: *.patch file is not listed in SHA256SUMS",))
    patch_case("unlisted upper-case .PATCH fails", add_file("G2-WP-A.PATCH"),
               ("[d] G2-WP-A.PATCH: *.patch file is not listed in SHA256SUMS",))
    patch_case("subdirectory in the hold-patch directory fails", add_subdir,
               ("[d] nested: subdirectory in the hold-patch directory",))
    patch_case("listed but missing hold patch fails", lambda d: os.remove(os.path.join(d, "WP-B.patch")),
               ("[d] WP-B.patch: listed in SHA256SUMS but missing",))
    patch_case("WP with a HOLD commit but no hold patch fails", drop_wp_b,
               ("[d] WP-B: HOLD(WP-B) commits exist but no verified hold patch is named WP-B.patch or <G>-WP-B.patch",))
    patch_case("a ./name entry (sha256sum ./x.patch) is accepted", dot_slash,
               ("hold patches: 2 file(s) verified against SHA256SUMS: G1-WP-A.patch, WP-B.patch",), want=EXIT_PASS)
    patch_case("malformed SHA256SUMS line fails", append_sums("not a checksum line\n"),
               ("[d] SHA256SUMS:3: not a sha256sum line",))
    for bad_name in ("../G1-WP-A.patch", "..", ".", SUMS_NAME, "./"):
        patch_case(f"SHA256SUMS entry {bad_name!r} fails", append_sums(f"{'0' * 64}  {bad_name}\n"),
                   ("is not a plain file name in the directory",))
    patch_case("duplicate SHA256SUMS entry fails",
               append_sums(f"{hashlib.sha256(blobs['WP-B.patch']).hexdigest()}  WP-B.patch\n"), ("is listed twice",))
    patch_case("missing SHA256SUMS fails", lambda d: os.remove(os.path.join(d, SUMS_NAME)),
               ("[d] SHA256SUMS: missing",))
    check("missing hold-patch directory fails", good_manifest, base, good,
          ["--hold-patches", os.path.join(tmp, "absent")], EXIT_FAIL, contains=("hold-patch directory does not exist",))
    empty_dir = os.path.join(tmp, "patches-empty")
    os.mkdir(empty_dir)
    write_patch_dir(empty_dir, {})
    check("an empty hold-patch directory passes before any HOLD commit", good_manifest, base, base,
          ["--hold-patches", empty_dir], EXIT_PASS, contains=("hold patches: 0 file(s) verified",))
    check("an empty hold-patch directory fails once HOLD commits exist", good_manifest, base, good,
          ["--hold-patches", empty_dir], EXIT_FAIL, contains=("[d] WP-A: HOLD(WP-A) commits exist", "[d] WP-B:"))

    # Input errors (exit 2).
    check("BASE that is not an ancestor of REV is an input error", manifest("rev-base", good), good, base, [],
          EXIT_INPUT, contains=("is not an ancestor of REV",))
    fx.checkout(base)
    side = fx.commit("side work", {"k2.txt": "side\n"})
    fx.checkout(base)
    fx.commit("mainline work", {"k1.txt": "mainline\n"})
    side_merge = fx.merge(side, "Merge side work")
    check("BASE off the first-parent chain is an input error", manifest("side-base", side), side, side_merge, [],
          EXIT_INPUT, contains=("is not on the first-parent chain of REV",))
    check("--base other than the manifest base is an input error", manifest("other-base", good), base, good, [],
          EXIT_INPUT, contains=("is not the manifest base",))
    check("unresolvable --rev is an input error", good_manifest, base, "no-such-ref", [], EXIT_INPUT,
          contains=("does not name a commit",))

    def bad_paths(rel: str, entry: dict[str, object]) -> dict[str, dict[str, object]]:
        return {**fixture_paths(), rel: entry}

    for case, paths, needle in (
        ("hold_wp disagreeing with part", bad_paths("a1.txt", {"part": "hold:WP-A", "hold_wp": "WP-B"}),
         "hold_wp 'WP-B' disagrees with part 'hold:WP-A'"),
        ("malformed hold part", bad_paths("a1.txt", {"part": "HOLD:WP-A"}), "is not keep, drop or hold:<WP>"),
        ("split part (file-level accounting)", bad_paths("a1.txt", {"part": "split:WP-A", "hold_wp": "WP-A"}),
         "split parts are refused"),
        ("unknown part", bad_paths("k1.txt", {"part": "maybe"}), "part 'maybe' is not keep, drop or hold:<WP>"),
        ("hold_wp on a non-hold part", bad_paths("k1.txt", {"part": "keep", "hold_wp": "WP-A"}),
         "is set but part 'keep' is not a hold part"),
        ("empty paths", {}, "paths must be a non-empty object"),
    ):
        check(f"{case} is an input error", manifest("bad", base, paths), base, good, [], EXIT_INPUT, contains=(needle,))
    for key in ("./a1.txt", "a1.txt/", "/a1.txt", "dir//a3.txt", "../a1.txt", "dir/./a3.txt", "a1\x00.txt",
                "a1\n.txt", ".git/config", "dir/.GIT/x", ""):
        paths = fixture_paths()
        paths[key] = paths.pop("a1.txt")
        check(f"manifest key {key!r} is an input error", manifest("bad-key", base, paths), base, sneaky, [],
              EXIT_INPUT, contains=("malformed --expected manifest",))
    paths = fixture_paths()
    paths["a1.txt "] = paths.pop("a1.txt")
    check("a manifest key in neither BASE nor the tree is an input error", manifest("bad-name", base, paths), base,
          sneaky, [], EXIT_INPUT, contains=('path(s) exist in neither BASE nor the manifest tree', '"a1.txt "'))
    for case, top, needle in (
        ("schema 2", {"schema": 2}, "schema must be 1, got 2"),
        ("schema true", {"schema": True}, "schema must be 1, got True"),
        ("schema string", {"schema": "1"}, "schema must be 1, got '1'"),
        ("tree that is not an object id", {"tree": "x"}, "tree must be an object id"),
    ):
        check(f"manifest {case} is an input error", manifest("bad-top", base, **top), base, good, [], EXIT_INPUT,
              contains=(needle,))
    no_schema = write_json(os.path.join(tmp, "no-schema.json"),
                           {"base": base, "tree": snapshot_tree, "paths": fixture_paths()})
    check("manifest without schema is an input error", no_schema, base, good, [], EXIT_INPUT,
          contains=("missing key 'schema'",))
    absent_tree = "1" * 40
    check("a manifest tree missing from the repository is noted, not fatal",
          manifest("absent-tree", base, tree=absent_tree), base, good, [], EXIT_PASS,
          contains=(f"manifest tree {absent_tree} is not in this repository", f"tree {absent_tree[:12]} absent"))

    # The real entry point under python3 -I.
    script = os.path.abspath(__file__)
    for case, extra, want in (
        ("CLI under python3 -I passes", [], EXIT_PASS),
        ("CLI under python3 -I fails with --require-none-open", ["--require-none-open"], EXIT_FAIL),
    ):
        proc = subprocess.run(
            [sys.executable, "-I", script, "check", "--expected", good_manifest, "--base", base, "--rev", good,
             "-C", fx.repo, *extra],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        out = proc.stdout.decode("utf-8", "replace")
        if proc.returncode != want:
            raise SelfTestFailure(f"{case}: exit {proc.returncode}, expected {want}\n{out}{proc.stderr.decode(errors='replace')}")
        if want == EXIT_PASS and out.rstrip("\n").split("\n")[-1] != "PASS":
            raise SelfTestFailure(f"{case}: last line is not PASS\n{out}")
        cases += 1
        print(f"ok {cases:2d} {case}")
    return cases


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="check_release_holds.py",
        description=__doc__ or "Gate HOLD(<WP>)/RESOLVE(<WP>) lineage on the release integration branch.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--self-test", action="store_true", help="run the built-in fixture tests and exit")
    sub = parser.add_subparsers(dest="command")
    check = sub.add_parser("check", help="walk BASE..REV and gate the HOLD lineage (the word may be left out)")
    check.add_argument("--expected", required=True, metavar="E", help="expected.json from release0110_snapshot_accounting.py")
    check.add_argument("--base", required=True, help="replay base commit (must equal the manifest base)")
    check.add_argument("--rev", required=True, help="revision to check (for example HEAD or the freeze commit)")
    check.add_argument("-C", dest="repo", default=".", metavar="REPO", help="git repository or worktree (default: .)")
    check.add_argument("--hold-patches", metavar="DIR", help="verify DIR/*.patch against DIR/SHA256SUMS")
    check.add_argument("--wp", action="append", default=[], metavar="WP",
                       help="limit the hold report and the open gate to this WP (repeatable)")
    check.add_argument("--require-none-open", "--resolved", dest="require_none_open", action="store_true",
                       help="exit 1 if any hold in scope is open (RG-01; RG-19 with --wp WP-14)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] not in ("check", "--self-test", "-h", "--help"):
        args_list.insert(0, "check")
    parser = build_parser()
    args = parser.parse_args(args_list)
    if args.self_test:
        if args.command:
            parser.error("--self-test takes no subcommand")
        return self_test()
    if args.command != "check":
        parser.error("a subcommand is required: check (or --self-test)")
    try:
        return run_check(args)
    except InputError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_INPUT


if __name__ == "__main__":
    sys.exit(main())
