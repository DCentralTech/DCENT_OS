#!/usr/bin/env python3
"""Export the release-train install-route catalog for the toolbox (C2 lane).

Campaign:  lane C2
("Homer friendly" pleb install). The toolbox's guided install flow needs the
authoritative per-model install routes — the SAME data
``release_train.py --plan`` composes — without importing the firmware repo at
runtime (the toolbox ships to PyPI as a standalone package).

This exporter is the single generation point for
``../dcent-toolbox/src/dcent_toolbox/data/install_route_catalog.json``:

  * train targets and their publish postures come from ``release_train.TARGETS``
    (never re-typed here);
  * admission rings come from the same ``board_desc.rs`` parser the train uses
    (``release_train.load_admissions``);
  * the generated JSON records the exporting git HEAD so a drift test can pin
    the catalog to the commit that produced it.

Run from ``DCENT_OS_Antminer/scripts`` (or anywhere; paths resolve via
``__file__``):

    python3 export_install_route_catalog.py            # write the toolbox copy
    python3 export_install_route_catalog.py --check    # verify no drift

The toolbox side fails CLOSED when the catalog is absent or malformed, and
cross-checks every row against the generated hardware-enablement matrix at
runtime — the catalog carries routes, the matrix stays the install authority.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

sys.path.insert(0, SCRIPT_DIR)
import release_train as train  # noqa: E402

SCHEMA_VERSION = 1
DEFAULT_OUTPUT = os.path.normpath(
    os.path.join(
        os.path.dirname(SCRIPT_DIR),  # DCENT_OS_Antminer
        "..",
        "dcent-toolbox",
        "src",
        "dcent_toolbox",
        "data",
        "install_route_catalog.json",
    )
)

# Friendly model display names for the catalog rows. Presentation only — every
# installability FACT in the catalog is composed from release_train data.
DISPLAY_NAMES = {
    "s9": "Antminer S9",
    "s9i": "Antminer S9i",
    "s9j": "Antminer S9j",
    "s9se": "Antminer S9 SE (C43)",
    "s9k": "Antminer S9k (C43)",
    "s15": "Antminer S15 (BM1391)",
    "t15": "Antminer T15 (BM1391)",
    "am2-s19jpro": "Antminer S19j Pro (XIL Zynq control board)",
    "am3-s19kpro": "Antminer S19k Pro",
    "am3-s19xp": "Antminer S19 XP",
    "am3-s19jxp": "Antminer S19j XP",
    "am2-s19pro": "Antminer S19 Pro",
    "s17-s17pro": "Antminer S17 / S17 Pro",
    "s17plus": "Antminer S17+",
    "t17": "Antminer T17",
    "t17plus": "Antminer T17+",
}

# Guide document per train target (docs/guides/ in the toolbox). Empty string
# means no dedicated quickstart yet — surfaced honestly by the toolbox.
GUIDES = {
    "s9": "quickstart-s9.md",
    "s9i": "quickstart-native-am1-sd.md",
    "s9j": "quickstart-native-am1-sd.md",
    "s9se": "quickstart-native-am1-sd.md",
    "s9k": "quickstart-native-am1-sd.md",
    "s15": "quickstart-bm1391-sd.md",
    "t15": "quickstart-bm1391-sd.md",
    "am2-s19jpro": "quickstart-s19j-pro.md",
    "am3-s19kpro": "quickstart-s19k-pro.md",
    "s17-s17pro": "quickstart-s17-family-sd-trial.md",
    "s17plus": "quickstart-s17-family-sd-trial.md",
    "t17": "quickstart-s17-family-sd-trial.md",
    "t17plus": "quickstart-s17-family-sd-trial.md",
}


def _source_git_head(dcentos_dir: str) -> str:
    """HEAD of the newest commit that touched the catalog's source files.

    Recording the branch HEAD would force a regen on every unrelated commit;
    pinning to the last commit that changed release_train.py / board_desc.rs
    keeps ``--check`` stable until the sources actually change.
    """
    sources = [
        "scripts/export_install_route_catalog.py",
        "scripts/release_train.py",
        "scripts/release_producer.py",
        "scripts/release_capsule_target_policy.py",
        "dcentrald/dcentrald-common/src/board_desc.rs",
    ]
    service_registry = "../dcent-toolbox/src/dcent_toolbox/core/cv1835_service_products.py"
    if os.path.isfile(os.path.join(dcentos_dir, service_registry)):
        sources.append(service_registry)
    # Ask Git about the source set as a whole. Taking the first nonempty
    # per-file result could pin release_train.py while newer policy changes
    # lived in board_desc.rs or release_producer.py.
    # Windows-created linked worktrees may require Windows Git for this
    # read-only lookup; the query itself must be identical on both hosts.
    programs = ["git"]
    if os.name != "nt" and shutil.which("git.exe"):
        programs.append("git.exe")
    for program in programs:
        try:
            completed = subprocess.run(
                [program, "log", "-1", "--format=%H", "--", *sources],
                cwd=dcentos_dir, capture_output=True, text=True, check=True,
            )
            return completed.stdout.strip() or "unknown"
        except (OSError, subprocess.CalledProcessError):
            continue
    return "unknown"


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key in CHANNELS.json: {key!r}")
        result[key] = value
    return result


_CHANNEL_TO_RING = {
    "stable": "Stable",
    "beta": "Beta",
    "experimental": "Experimental",
    "lab-preview": "Lab preview",
    "unsupported": "Unsupported",
    "stock-read": "Unsupported",
    "management-only": "Unsupported",
}

_ROUTE_PRIORITY = {
    "first_install_and_self_update": 0,
    "self_update_only": 1,
    "sd_trial_boot_only": 2,
    "operator_staged": 3,
    "pending_adjudication": 4,
    "stock_read": 5,
}


def _route_rank(row: dict) -> tuple[int, str, str]:
    route_kind = str(row.get("route_kind") or row.get("install_route") or "")
    return (
        _ROUTE_PRIORITY.get(route_kind, 99),
        str(row.get("producer") or ""),
        str(row.get("sha256") or ""),
    )


def _build_channels_routes(
    channels_path: str | os.PathLike[str],
    dcentos_dir: str,
) -> tuple[list[dict], str, str, str]:
    """Derive RG-33 / D-commit routes strictly from an authoritative CHANNELS.json."""
    path = Path(channels_path)
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"CHANNELS.json must be an existing regular file: {path}")
    raw = path.read_bytes()
    channels_sha256 = hashlib.sha256(raw).hexdigest()
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    rows = doc.get("rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError("CHANNELS.json must contain a non-empty 'rows' list")

    freezes: set[str] = set()
    aliases = train.load_aliases(dcentos_dir)
    by_board = {t.board_target: t for t in train.TARGETS}
    validated_rows: list[tuple[dict, str, bool]] = []

    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("CHANNELS.json row must be a JSON object")
        source_commit = row.get("source_commit")
        if not isinstance(source_commit, str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", source_commit):
            raise ValueError(f"invalid source_commit in CHANNELS.json: {source_commit!r}")
        freezes.add(source_commit)

        board = row.get("board_target")
        if not isinstance(board, str) or not board.strip():
            raise ValueError("CHANNELS.json row missing board_target")

        is_stock_read = row.get("dcent_image") is False
        if is_stock_read:
            if (
                row.get("route_kind") != "stock_read"
                or row.get("starting_firmware") != "stock"
                or row.get("hashes") is not False
                or row.get("installable") is not False
                or row.get("sha256") is not None
                or row.get("producer") is not None
                or row.get("acknowledgement") is not None
                or row.get("channel") not in ("stock-read", "management-only")
                or not isinstance(row.get("executable_lane"), bool)
            ):
                raise ValueError(f"invalid stock-read row in CHANNELS.json for {board}")
        else:
            channel = row.get("channel")
            if channel not in ("beta", "experimental", "lab-preview"):
                raise ValueError(f"retired or unknown channel {channel!r} in CHANNELS.json for {board}")
            if row.get("executable_lane") is not True or row.get("risk_acknowledged") is True:
                raise ValueError(f"invalid executable/risk posture in CHANNELS.json for {board}")
            if row.get("hashes") is not True:
                raise ValueError(f"A7 requires hashes=true on every shipping image ({board})")
            if channel != "beta":
                if not isinstance(row.get("risk_warning"), str) or not row["risk_warning"].strip():
                    raise ValueError(f"missing risk_warning for non-beta row {board}")
                if row.get("risk_ack_required") is not True:
                    raise ValueError(f"missing risk_ack_required=true for non-beta row {board}")
            sha = row.get("sha256")
            if not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{64}", sha):
                raise ValueError(f"invalid sha256 in CHANNELS.json for {board}")
        validated_rows.append((row, board, is_stock_read))

    # Pick one primary row per board_target by canonical route priority so every
    # board's canonical train_name maps to its primary route and secondary media
    # rows (e.g. SD trial alongside sysupgrade) receive unique train_names.
    primary_row_id: dict[str, int] = {}
    by_board_rows: dict[str, list[tuple[int, dict]]] = {}
    for idx, (row, board, _is_sr) in enumerate(validated_rows):
        by_board_rows.setdefault(board, []).append((idx, row))
    for board, items in by_board_rows.items():
        best_idx, _ = min(items, key=lambda pair: _route_rank(pair[1]))
        primary_row_id[board] = best_idx

    used_train_names: set[str] = set()
    routes: list[dict] = []
    for idx, (row, board, is_stock_read) in enumerate(validated_rows):
        enriched = dict(row)
        target = by_board.get(board)
        route_kind = str(row.get("route_kind") or (target.install_route if target is not None else ""))
        channel = str(row.get("channel") or "unsupported")
        producer = str(row.get("producer") or "")
        is_primary = primary_row_id.get(board) == idx

        if "train_name" not in enriched or not isinstance(enriched["train_name"], str):
            base_name = target.name if (is_primary and target is not None) else (producer or board)
            candidate = base_name
            if candidate in used_train_names:
                suffix = "-sd" if route_kind == "sd_trial_boot_only" else f"-{route_kind}"
                candidate = f"{base_name}{suffix}"
            seq = 2
            while candidate in used_train_names:
                candidate = f"{base_name}-{seq}"
                seq += 1
            enriched["train_name"] = candidate
        used_train_names.add(enriched["train_name"])

        tname = enriched["train_name"]
        primary_tname = target.name if target is not None else tname
        base_display = DISPLAY_NAMES.get(primary_tname, primary_tname)
        if not is_primary and route_kind == "sd_trial_boot_only":
            display_name = f"{base_display} (SD boot trial)"
        elif not is_primary and route_kind == "operator_staged":
            display_name = f"{base_display} (sysupgrade staged)"
        else:
            display_name = DISPLAY_NAMES.get(tname, base_display)

        enriched.setdefault("display_name", display_name)
        enriched.setdefault("canonical_board_target", train.canonical_board_target(board, aliases))
        enriched.setdefault("install_route", route_kind)
        enriched.setdefault("admission_ring", _CHANNEL_TO_RING.get(channel, "Unsupported"))
        enriched.setdefault("blocked_reason", "" if enriched.get("executable_lane") else (target.blocked_reason if target is not None else ""))
        enriched.setdefault("train_notes", target.notes if target is not None else "")
        enriched.setdefault("guide", GUIDES.get(tname, GUIDES.get(primary_tname, "")))
        if is_stock_read:
            enriched.setdefault("artifact_kind", "none")
        else:
            enriched.setdefault(
                "artifact_kind",
                "sd_boot_trial" if route_kind == train.ROUTE_SD_TRIAL else "sysupgrade",
            )
        routes.append(enriched)

    if len(freezes) != 1:
        raise ValueError(f"CHANNELS.json mixes multiple source commits: {sorted(freezes)}")

    publish_state = doc.get("publish_state")
    if not isinstance(publish_state, str) or not publish_state.strip():
        publish_state = "v0_11_0_channels_derived"

    routes.sort(
        key=lambda r: (
            str(r.get("board_target", "")),
            str(r.get("starting_firmware", "")),
            str(r.get("route_kind", "")),
            str(r.get("sha256") or ""),
        )
    )
    return routes, publish_state, channels_sha256, path.name


def build_catalog(
    dcentos_dir: str | None = None,
    *,
    fail_closed: bool = False,
    channels_path: str | os.PathLike[str] | None = None,
) -> dict:
    """Compose the catalog from release_train.TARGETS + board_desc rings,
    fail-closed (WP-32 freeze F), or an authoritative CHANNELS.json (WP-60 commit D).
    """
    if fail_closed and channels_path is not None:
        raise ValueError("--fail-closed and --channels are mutually exclusive")

    dcentos_dir = dcentos_dir or train.DCENTOS_DIR

    if channels_path is not None:
        routes, publish_state, channels_sha256, channels_name = _build_channels_routes(
            channels_path, dcentos_dir
        )
        catalog = {
            "schema_version": SCHEMA_VERSION,
            "source": "DCENT_OS_Antminer/scripts/release_train.py",
            "admissions_source": (
                "DCENT_OS_Antminer/dcentrald/dcentrald-common/src/board_desc.rs"
            ),
            "channels_source": channels_name,
            "channels_sha256": channels_sha256,
            "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(
                timespec="seconds"
            ),
            "generated_from_git_head": _source_git_head(dcentos_dir),
            "publish_state": publish_state,
            "routes": routes,
        }
        service_registry = os.path.join(
            dcentos_dir, "../dcent-toolbox/src/dcent_toolbox/core/cv1835_service_products.py"
        )
        if os.path.isfile(service_registry):
            catalog["cv_service_candidates"] = train.cv_service_candidates()
        return catalog

    admissions = train.load_admissions(dcentos_dir)
    aliases = train.load_aliases(dcentos_dir)

    routes = []
    for target in train.TARGETS:
        ring = admissions.get(target.board_target, "Unknown")
        routes.append({
            "train_name": target.name,
            "display_name": DISPLAY_NAMES.get(target.name, target.name),
            "board_target": target.board_target,
            "canonical_board_target": train.canonical_board_target(
                target.board_target, aliases
            ),
            "install_route": target.install_route,
            "admission_ring": ring,
            "channel": "lab-preview" if ring == "LabPreview" else ring.lower(),
            "artifact_kind": (
                "sd_boot_trial"
                if target.install_route == train.ROUTE_SD_TRIAL
                else "sysupgrade"
            ),
            "executable_lane": False if fail_closed else bool(target.lane_command),
            "blocked_reason": (
                "Freeze commit F fail-closed catalog: unpublished until commit D CHANNELS.json."
                if fail_closed
                else target.blocked_reason
            ),
            "train_notes": target.notes,
            "guide": GUIDES.get(target.name, ""),
        })

    publish_state = (
        "unpublished"
        if fail_closed
        else "drop_1_published_2026_10_06_github_pre_release_v0_9_0_beta_1_28_of_29_images"
    )
    catalog = {
        "schema_version": SCHEMA_VERSION,
        "source": "DCENT_OS_Antminer/scripts/release_train.py",
        "admissions_source": (
            "DCENT_OS_Antminer/dcentrald/dcentrald-common/src/board_desc.rs"
        ),
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(
            timespec="seconds"
        ),
        "generated_from_git_head": _source_git_head(dcentos_dir),
        "publish_state": publish_state,
        "routes": sorted(routes, key=lambda row: row["train_name"]),
    }
    if fail_closed:
        catalog["fail_closed"] = True
    service_registry = os.path.join(
        dcentos_dir, "../dcent-toolbox/src/dcent_toolbox/core/cv1835_service_products.py"
    )
    if os.path.isfile(service_registry):
        catalog["cv_service_candidates"] = train.cv_service_candidates()
    return catalog


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT,
        help="output JSON path (default: the toolbox data copy)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the existing file matches a fresh export; exit 1 on drift",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--fail-closed",
        action="store_true",
        help="WP-32 freeze F mode: force executable_lane=false and publish_state=unpublished",
    )
    mode.add_argument(
        "--channels",
        default=None,
        help="WP-60 commit D mode: derive RG-33 routes strictly from <CHANNELS.json>",
    )
    args = parser.parse_args(argv)

    try:
        catalog = build_catalog(fail_closed=args.fail_closed, channels_path=args.channels)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    payload = json.dumps(catalog, indent=2, sort_keys=True) + "\n"

    def _stable(text: str) -> str:
        """Drop the volatile generation timestamp so --check is deterministic."""
        catalog_json = json.loads(text)
        catalog_json.pop("generated_utc", None)
        return json.dumps(catalog_json, indent=2, sort_keys=True)

    if args.check:
        try:
            with open(args.output, "r", encoding="utf-8") as handle:
                current = handle.read()
        except OSError:
            print(f"DRIFT: {args.output} is missing — regenerate it", file=sys.stderr)
            return 1
        try:
            matches = _stable(current) == _stable(payload)
        except json.JSONDecodeError:
            matches = False
        if not matches:
            print(
                f"DRIFT: {args.output} does not match expected catalog export — "
                "regenerate with export_install_route_catalog.py",
                file=sys.stderr,
            )
            return 1
        print("OK: install route catalog matches expected export")
        return 0

    with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(payload)
    print(f"wrote {args.output} ({len(catalog['routes'])} routes, publish_state={catalog['publish_state']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
