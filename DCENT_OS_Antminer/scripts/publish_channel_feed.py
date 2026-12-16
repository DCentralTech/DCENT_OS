#!/usr/bin/env python3
"""Publish a channel feed with the old-or-new-never-absent invariant (A3c).

The feed host serves a fixed URL (``beta.json``) whose content must change
every release. The atomic publishers are strictly no-replace, so an
improvised rm+mv leaves a crash window with NO feed at all — the exact
defect ADV-R5-09 struck. This publisher never rm+mv's the live name:

1. Artifacts-first: every artifact file lands no-replace (identical bytes
   skip; a differing same-name artifact refuses) — the feed never
   references bytes that are not already durable on the host.
2. The outgoing generation is assembled whole under a staging directory
   (``.feed.next/``), fsynced, including the new ``beta.json``.
3. Identity-verified exchange: the staged directory's entries are
   RENAME_EXCHANGE'd into the live directory one by one (the
   release_set_publication discipline); every exchange is verified by
   (st_dev, st_ino) identity, and an interrupted exchange leaves the
   LIVE name pointing at a COMPLETE envelope — old or new, never absent.
4. Quarantine: the displaced old generation moves aside under
   ``.feed.quarantine-<generation>/`` for inspection; it is never deleted
   by this tool.
5. Deterministic ``.feed.next`` consumption on entry: a leftover staging
   directory from a crashed run is quarantined, not trusted.

Usage:
  python3 publish_channel_feed.py --feed-root DIR --generation <id>
      [--dry-run]

The feed root layout: ``<root>/beta.json`` (the live feed) plus the
artifact files the feed references, all regular files at the root.
``--generation`` names the incoming generation directory that contains the
NEW beta.json + every new artifact file (the release train's output).
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "dcent-toolbox/src"))

from atomic_publish_directory import (  # noqa: E402
    DirectoryPublishError,
    linux_exchange_paths,
    linux_rename_directory_noreplace,
)
from durable_file_io import fsync_directory  # noqa: E402

LIVE_FEED_NAME = "beta.json"
STAGING_NAME = ".feed.next"
QUARANTINE_PREFIX = ".feed.quarantine-"


class PublishError(Exception):
    """Refusal from the publish law; the live feed is untouched."""


def _regular_file(path: Path, label: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise PublishError(f"{label} must be a regular non-symlink file: {path}")


def _consume_stale_staging(root: Path, generation: str) -> None:
    staging = root / STAGING_NAME
    if not staging.exists():
        return
    quarantine = root / f"{QUARANTINE_PREFIX}{generation}-stale"
    if quarantine.exists():
        raise PublishError(f"stale quarantine already exists: {quarantine}")
    os.rename(staging, quarantine)
    fsync_directory(root)


def _stage_artifacts_first(root: Path, generation_dir: Path, staging: Path) -> list[str]:
    """Copy generation files into the live root no-replace; return staged names."""
    staged: list[str] = []
    for source in sorted(generation_dir.iterdir()):
        name = source.name
        if name == LIVE_FEED_NAME or name.startswith("."):
            continue  # the feed itself stages last, inside the exchange set
        _regular_file(source, "generation artifact")
        target = root / name
        if target.exists():
            if target.read_bytes() == source.read_bytes():
                staged.append(name)  # identical artifact already durable
                continue
            raise PublishError(
                f"artifact {name} already published with DIFFERENT bytes — "
                "artifact names are immutable; refuse to overwrite"
            )
        linux_rename_directory_noreplace(_open_parent(source), source.name, _open_parent(target), name)
        staged.append(name)
    fsync_directory(root)
    return staged


def _open_parent(path: Path) -> int:
    return os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)


def publish(feed_root: Path, generation: str, *, dry_run: bool = False) -> dict:
    root = Path(feed_root)
    generation_dir = root / generation if not Path(generation).is_absolute() else Path(generation)
    if not generation_dir.is_dir() or generation_dir.is_symlink():
        raise PublishError(f"generation directory missing or not a directory: {generation_dir}")
    live = root / LIVE_FEED_NAME
    if live.exists():
        _regular_file(live, "live feed")
    new_feed = generation_dir / LIVE_FEED_NAME
    _regular_file(new_feed, "generation feed")

    _consume_stale_staging(root, generation)
    staged_artifacts = _stage_artifacts_first(root, generation_dir, root / STAGING_NAME)

    # Assemble the outgoing generation whole (feed + its artifact set is
    # already artifacts-first in the root; the staging step pins the exact
    # new feed bytes for the exchange).
    staging = root / STAGING_NAME
    staging.mkdir(mode=0o755)
    os.rename(new_feed, staging / LIVE_FEED_NAME)
    fsync_directory(staging)
    if dry_run:
        return {"status": "dry-run", "staged_artifacts": staged_artifacts}

    # The exchange is between two FILES in the same directory: the live
    # beta.json and the staged .feed.next/beta.json. After this single
    # atomic renameat2(RENAME_EXCHANGE) the live name holds the NEW
    # complete envelope; the old bytes sit at the staged name for
    # quarantine. There is no intermediate state in which the live name
    # is absent or partial.
    staged_feed_name = f"{STAGING_NAME}/{LIVE_FEED_NAME}"
    parent_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if live.exists():
            first_identity = _identity(parent_fd, LIVE_FEED_NAME)
            second_identity = _identity(parent_fd, staged_feed_name)
            linux_exchange_paths(parent_fd, LIVE_FEED_NAME, parent_fd, staged_feed_name)
            _verify_exchange(parent_fd, LIVE_FEED_NAME, first_identity,
                             staged_feed_name, second_identity)
        else:
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            renameat2 = libc.renameat2
            renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
            renameat2.restype = ctypes.c_int
            if renameat2(parent_fd, os.fsencode(staged_feed_name),
                         parent_fd, os.fsencode(LIVE_FEED_NAME), 1) != 0:  # RENAME_NOREPLACE
                raise PublishError(f"first publish rename failed: errno {ctypes.get_errno()}")
    finally:
        os.close(parent_fd)
    fsync_directory(root)

    # Quarantine the displaced generation (the staged directory now holds
    # the OLD feed; never delete anything).
    displaced = root / STAGING_NAME
    if displaced.exists():
        quarantine = root / f"{QUARANTINE_PREFIX}{generation}"
        if not quarantine.exists():
            os.rename(displaced, quarantine)
            fsync_directory(root)

    return {"status": "published", "staged_artifacts": staged_artifacts,
            "live": LIVE_FEED_NAME, "generation": generation}


def _identity(parent_fd: int, name: str) -> tuple[int, int]:
    stat = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    return stat.st_dev, stat.st_ino


def _verify_exchange(parent_fd: int, first_name: str, first_identity: tuple[int, int],
                     second_name: str, second_identity: tuple[int, int]) -> None:
    observed_first = _identity(parent_fd, first_name)
    observed_second = _identity(parent_fd, second_name)
    if observed_first == second_identity and observed_second == first_identity:
        return
    raise PublishError(
        f"exchange outcome unexpected: live={observed_first} staging={observed_second} "
        f"(expected live={second_identity} staging={first_identity})"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--feed-root", type=Path, required=True)
    parser.add_argument("--generation", required=True,
                        help="generation directory name inside the feed root (or an absolute path)")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        result = publish(args.feed_root, args.generation, dry_run=args.dry_run)
    except (PublishError, DirectoryPublishError, OSError) as error:
        parser.exit(1, f"publish refused: {error}\n")
    import json
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
