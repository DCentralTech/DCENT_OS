#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Reconcile open first-parent HOLD paths using check_release_holds.py's [c] keep-recipe.

When reviewed Wave-1 lanes were merged via ``--no-ff``, side-branch commits got
no credit in ``check_release_holds.py``'s first-parent walk, leaving reviewed
paths in state ``open``. This tool implements ``check_release_holds.py``'s
documented ``[c]`` keep-recipe atomically without disturbing the working tree:

1. Verifies the repository is clean and has zero existing HOLD lineage violations.
2. Snapshots the verified tree OID ``T_verified = HEAD^{tree}``.
3. For each in-scope WP with open hold paths (in natural WP order), emits a pair
   of linear first-parent commits:
     (1) ``RESOLVE(<WP>): revert — close N reviewed hold path(s) on first-parent chain``
         restoring BASE entries (or deleting new paths) for every open path in
         ``<WP>`` (using a temporary marker only if an open path is already at BASE).
     (2) ``chore(<wp>): restore N verified path(s) byte-exact``
         with tree ``T_verified`` directly, restoring every verified path byte-exact
         (exempt under rule [a] because the paths are now resolved).
4. Asserts ``final_commit^{tree} == T_verified`` (zero net tree drift) and verifies
   ``check_release_holds.py --require-none-open`` passes on ``final_commit`` BEFORE
   advancing ``HEAD`` via compare-and-swap ``git update-ref``.

Usage:
    reconcile_first_parent_holds.py --expected E.json --base BASE [-C REPO]
        [--wp WP]... [--exclude-wp WP]... [--dry-run] [--json]
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import check_release_holds as holds  # noqa: E402


class ReconcileError(Exception):
    """Raised when reconciliation cannot safely proceed."""


def _git(repo: str, args: list[str], *, env_extra: dict[str, str] | None = None,
         stdin: bytes | None = None, ok: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess[bytes]:
    env = holds.git_env()
    if env_extra:
        env.update(env_extra)
    cmd = [
        "git", "--no-pager", "--no-replace-objects",
        "-c", "log.showSignature=false", "-c", "core.quotePath=false",
        "-C", repo, *args,
    ]
    proc = subprocess.run(
        cmd,
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )
    if proc.returncode not in ok:
        detail = proc.stderr.decode("utf-8", "replace").strip()
        raise ReconcileError(f"git {' '.join(args)} failed (rc={proc.returncode}): {detail}")
    return proc


def _build_revert_tree(
    repo: str,
    verified_tree: str,
    open_paths: list[str],
    base_entries: dict[str, holds.Entry],
    verified_entries: dict[str, holds.Entry],
    wp: str,
) -> tuple[str, list[str]]:
    """Return (tree_oid, equal_to_base_paths) for the RESOLVE(<WP>): revert commit."""
    null_oid = "0" * len(verified_tree)
    equal_to_base: list[str] = []
    index_lines: list[bytes] = []

    for rel in open_paths:
        base_entry = base_entries.get(rel)
        cur_entry = verified_entries.get(rel)
        rel_bytes = os.fsencode(rel)
        if cur_entry != base_entry:
            if base_entry is None:
                index_lines.append(f"0 {null_oid}\t".encode("ascii") + rel_bytes + b"\0")
            else:
                mode, oid = base_entry
                index_lines.append(f"{mode} {oid}\t".encode("ascii") + rel_bytes + b"\0")
        else:
            # Rare [c] edge case: open path was returned to BASE by an ordinary commit.
            # Emit a synthetic non-BASE blob in Commit 1 so git records a real path change
            # that resolves the hold, before Commit 2 restores exact T_verified.
            equal_to_base.append(rel)
            sentinel = f"wp32-first-parent-resolve-sentinel:{wp}:{rel}\n".encode("utf-8")
            if cur_entry is not None and cur_entry[1] == _git(
                repo, ["hash-object", "--stdin"], stdin=sentinel
            ).stdout.decode("ascii").strip():
                sentinel += b"alt\n"
            sentinel_oid = _git(
                repo, ["hash-object", "-w", "--stdin"], stdin=sentinel
            ).stdout.decode("ascii").strip()
            index_lines.append(f"100644 {sentinel_oid}\t".encode("ascii") + rel_bytes + b"\0")

    with tempfile.TemporaryDirectory(prefix="wp32-reconcile-idx-") as tmp:
        idx_file = str(Path(tmp) / "index")
        extra = {"GIT_INDEX_FILE": idx_file}
        _git(repo, ["read-tree", verified_tree], env_extra=extra)
        _git(repo, ["update-index", "-z", "--index-info"], env_extra=extra, stdin=b"".join(index_lines))
        revert_tree = _git(repo, ["write-tree"], env_extra=extra).stdout.decode("ascii").strip()

    if revert_tree == verified_tree:
        raise ReconcileError(f"{wp}: revert tree unexpectedly equals verified tree {verified_tree}")
    return revert_tree, equal_to_base


def _commit_tree(repo: str, tree_oid: str, parent_oid: str, message: str) -> str:
    return _git(
        repo,
        ["commit-tree", tree_oid, "-p", parent_oid, "-F", "-"],
        stdin=message.encode("utf-8"),
    ).stdout.decode("ascii").strip()


def reconcile(
    *,
    repo: str,
    expected: str,
    base_arg: str,
    rev_arg: str = "HEAD",
    include_wps: list[str] | None = None,
    exclude_wps: list[str] | None = None,
    dry_run: bool = False,
) -> dict:
    """Plan or execute first-parent HOLD reconciliation and return a structured report."""
    manifest = holds.load_manifest(expected)
    base = holds.resolve_object(repo, base_arg, "commit", "--base")
    rev = holds.resolve_object(repo, rev_arg, "commit", "--rev")
    manifest_base = holds.resolve_object(repo, manifest.base, "commit", "manifest base")
    if manifest_base != base:
        raise ReconcileError(f"--base {base_arg} ({base}) differs from manifest base {manifest_base}")

    head_oid = holds.resolve_object(repo, "HEAD", "commit", "HEAD")
    if not dry_run:
        if rev != head_oid:
            raise ReconcileError(f"execute mode requires --rev to match HEAD ({head_oid[:12]}), got {rev[:12]}")
        dirty = _git(repo, ["status", "--porcelain", "-uall"]).stdout
        if dirty:
            raise ReconcileError("working tree is dirty; commit or clean changes before reconciling holds")

    known = sorted(set(manifest.holds.values()), key=holds.wp_key)
    inc = list(include_wps or [])
    exc = set(exclude_wps or [])
    for wp in [*inc, *exc]:
        if wp not in known:
            raise ReconcileError(f"unknown WP {wp!r} (known: {', '.join(known)})")
    in_scope = sorted(
        [wp for wp in (inc or known) if wp not in exc],
        key=holds.wp_key,
    )

    base_entries = holds.ls_tree(repo, base)
    commits = holds.walk_first_parent(repo, base, rev)
    rev_differs = set(holds.diff_raw(repo, base, rev))
    outcome = holds.evaluate(manifest, commits, base_entries, rev_differs, holds.SideIndex(repo))
    if outcome.violations:
        raise ReconcileError(
            f"refusing to reconcile with {len(outcome.violations)} existing HOLD violation(s): "
            + "; ".join(outcome.violations[:5])
        )

    verified_tree = _git(repo, ["rev-parse", f"{rev}^{{tree}}"]).stdout.decode("ascii").strip()
    verified_entries = holds.ls_tree(repo, verified_tree)

    plan: list[dict] = []
    for wp in in_scope:
        open_paths = sorted(
            rel for rel, hold_wp in manifest.holds.items()
            if hold_wp == wp and outcome.state.get(rel) == "open"
        )
        if not open_paths:
            continue
        equal_to_base = [p for p in open_paths if base_entries.get(p) == verified_entries.get(p)]
        plan.append({
            "wp": wp,
            "open_count": len(open_paths),
            "equal_to_base_count": len(equal_to_base),
            "paths": open_paths,
            "revert_subject": f"RESOLVE({wp}): revert — close {len(open_paths)} reviewed hold path(s) on first-parent chain",
            "restore_subject": f"chore({wp.lower()}): restore {len(open_paths)} verified path(s) byte-exact",
        })

    report: dict = {
        "repo": str(Path(repo).resolve()),
        "base": base,
        "start_rev": rev,
        "verified_tree": verified_tree,
        "dry_run": dry_run,
        "scope_wps": in_scope,
        "wps_to_reconcile": len(plan),
        "total_open_paths": sum(item["open_count"] for item in plan),
        "planned_commits": len(plan) * 2,
        "steps": plan,
    }

    if dry_run or not plan:
        report["final_rev"] = rev
        report["tree_unchanged"] = True
        return report

    current_parent = rev
    emitted: list[dict] = []
    for item in plan:
        wp = item["wp"]
        open_paths = item["paths"]
        revert_tree, eq_paths = _build_revert_tree(
            repo, verified_tree, open_paths, base_entries, verified_entries, wp
        )
        path_list = "\n".join(f"  - {p}" for p in open_paths[:30])
        if len(open_paths) > 30:
            path_list += f"\n  - ... ({len(open_paths) - 30} more)"
        revert_msg = (
            f"{item['revert_subject']}\n\n"
            f"Implements check_release_holds.py [c] keep-recipe (step 1/2).\n"
            f"Base: {base}\nVerified tree: {verified_tree}\n"
            f"Paths ({len(open_paths)}):\n{path_list}\n"
        )
        c_revert = _commit_tree(repo, revert_tree, current_parent, revert_msg)

        restore_msg = (
            f"{item['restore_subject']}\n\n"
            f"Implements check_release_holds.py [c] keep-recipe (step 2/2).\n"
            f"Restores exact verified tree {verified_tree} after {c_revert[:12]}.\n"
        )
        c_restore = _commit_tree(repo, verified_tree, c_revert, restore_msg)

        emitted.append({
            **item,
            "equal_to_base_paths": eq_paths,
            "revert_commit": c_revert,
            "restore_commit": c_restore,
        })
        current_parent = c_restore

    final_tree = _git(repo, ["rev-parse", f"{current_parent}^{{tree}}"]).stdout.decode("ascii").strip()
    if final_tree != verified_tree:
        raise ReconcileError(f"tree drift detected: final {final_tree} != verified {verified_tree}")

    # Verify check_release_holds.py --require-none-open on candidate commit BEFORE updating HEAD.
    check_cmd = [
        sys.executable, "-I", str(SCRIPT_DIR / "check_release_holds.py"),
        "check", "-C", repo,
        "--expected", expected,
        "--base", base,
        "--rev", current_parent,
        "--require-none-open",
    ]
    for wp in in_scope:
        check_cmd.extend(["--wp", wp])
    verify_pre = subprocess.run(check_cmd, capture_output=True, text=True, check=False)
    if verify_pre.returncode != 0:
        raise ReconcileError(
            f"pre-ref-update check_release_holds.py failed (rc={verify_pre.returncode}):\n"
            f"{verify_pre.stdout}\n{verify_pre.stderr}"
        )

    # Atomic compare-and-swap update of HEAD (current branch ref if symbolic, else detached HEAD).
    sym_ref = _git(repo, ["symbolic-ref", "-q", "HEAD"], ok=(0, 1)).stdout.decode("utf-8").strip()
    target_ref = sym_ref or "HEAD"
    _git(repo, ["update-ref", "-m", "wp32: reconcile first-parent holds", target_ref, current_parent, rev])

    # Confirm HEAD^{tree} == T_verified and working tree remains clean.
    head_after = _git(repo, ["rev-parse", "HEAD"]).stdout.decode("ascii").strip()
    head_tree_after = _git(repo, ["rev-parse", "HEAD^{tree}"]).stdout.decode("ascii").strip()
    if head_after != current_parent or head_tree_after != verified_tree:
        raise ReconcileError("HEAD mismatch after update-ref")
    if _git(repo, ["status", "--porcelain", "-uall"]).stdout:
        raise ReconcileError("working tree unexpectedly dirty after update-ref")

    # Final authoritative check against HEAD.
    check_cmd_head = [
        sys.executable, "-I", str(SCRIPT_DIR / "check_release_holds.py"),
        "check", "-C", repo,
        "--expected", expected,
        "--base", base,
        "--rev", "HEAD",
        "--require-none-open",
    ]
    for wp in in_scope:
        check_cmd_head.extend(["--wp", wp])
    verify_head = subprocess.run(check_cmd_head, capture_output=True, text=True, check=False)
    if verify_head.returncode != 0:
        raise ReconcileError(
            f"post-update check_release_holds.py failed (rc={verify_head.returncode}):\n"
            f"{verify_head.stdout}\n{verify_head.stderr}"
        )

    report["steps"] = emitted
    report["final_rev"] = head_after
    report["tree_unchanged"] = True
    report["holds_check"] = "PASS"
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--expected", required=True, help="Path to expected.json (schema 1)")
    parser.add_argument("--base", required=True, help="Base commit OID (e.g. 5e4b400a0)")
    parser.add_argument("--rev", default="HEAD", help="Revision to inspect (execute requires HEAD)")
    parser.add_argument("-C", "--repo", default=".", help="Git repository/worktree directory")
    parser.add_argument("--wp", action="append", default=[], help="Restrict reconciliation to named WP (repeatable)")
    parser.add_argument("--exclude-wp", action="append", default=[], help="Exclude named WP from reconciliation (repeatable)")
    parser.add_argument("--dry-run", action="store_true", help="Compute plan without creating commits or updating refs")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON report")
    args = parser.parse_args(argv)

    try:
        report = reconcile(
            repo=args.repo,
            expected=args.expected,
            base_arg=args.base,
            rev_arg=args.rev,
            include_wps=args.wp or None,
            exclude_wps=args.exclude_wp or None,
            dry_run=args.dry_run,
        )
    except (ReconcileError, holds.InputError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    mode = "DRY-RUN" if report["dry_run"] else "APPLIED"
    print(
        f"reconcile_first_parent_holds [{mode}]: "
        f"{report['total_open_paths']} open path(s) across {report['wps_to_reconcile']} WP(s) "
        f"({report['planned_commits']} commits)"
    )
    print(f"  verified_tree: {report['verified_tree']}")
    print(f"  start_rev:     {report['start_rev']}")
    print(f"  final_rev:     {report['final_rev']}")
    for step in report["steps"]:
        suffix = ""
        if "revert_commit" in step:
            suffix = f" -> {step['revert_commit'][:12]} + {step['restore_commit'][:12]}"
        print(f"  {step['wp']}: {step['open_count']} path(s){suffix}")
    print("PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
