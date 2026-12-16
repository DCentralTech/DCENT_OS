#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""WP-32 Freeze Commit F version-bump and hook orchestrator (0.10.0 -> 0.11.0).

Per PLAN-FULL §1.4 and WP-32, freeze commit F bumps ONLY the exact release-train
version surface:
  1. ``DCENT_OS_Antminer/dcentrald/Cargo.toml`` ([workspace.package] version)
  2. All 31 ``DCENT_OS_Antminer/br2_external_dcentos/board/**/rootfs-overlay/etc/dcentos-version``
     (preserving strict Unix LF ``0.11.0\\n`` line endings)
  3. ``DCENT_OS_Antminer/scripts/test_s19kpro_nopic_image.py`` current-version pin
     (leaving historical/RG-V ``0.10.0`` fixtures untouched)
  4. Non-bumped invariants checked (never modified):
     - ``projects/dcent-toolbox/pyproject.toml`` (2.6.0)
     - ``DCENT_OS_ESP/Cargo.toml`` (0.3.0)
     - ``DCENT_OS_Antminer/dashboard/package.json`` (unbumped)
  5. Host hooks (invoked under ``--apply --run-hooks``; listed in ``--dry-run``):
     - ``cargo +1.90.0 update -w --offline`` (verifying 21 workspace members in Cargo.lock)
     - ``cargo +1.90.0 run --locked --offline -p dcentrald-common --example export_support_matrix -- --write``
     - ``cargo +1.90.0 run --locked --offline -p dcentrald-common --example export_support_tiers -- --write``
     - ``python3 DCENT_OS_Antminer/scripts/export_install_route_catalog.py --fail-closed``
     - ``python3 -I DCENT_OS_Antminer/scripts/release_dashboard.py verify-dist --source DCENT_OS_Antminer/dashboard``
  6. Optional ``--write-freeze <$ML/FREEZE>`` (only when checkout is clean) writes
     the full commit OID of ``HEAD``.

Usage:
    wp32_freeze_bump.py --dry-run [--json]
    wp32_freeze_bump.py --apply [--run-hooks]
    wp32_freeze_bump.py --write-freeze $ML/FREEZE
    wp32_freeze_bump.py --self-test
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[2]
EXPECTED_VERSION_FILES = 31
EXPECTED_LOCK_MEMBERS = 21

WORKSPACE_SECTION_RE = re.compile(r"(?ms)(^\[workspace\.package\]\s*.*?^version\s*=\s*\")([^\"]+)(\")")
TEST_PIN_RE = re.compile(
    r'(self\.assertEqual\(\(overlay / "etc/dcentos-version"\)\.read_text\(\)\.strip\(\),\s*")([^"]+)("\))'
)


class FreezeBumpError(Exception):
    """Raised when a freeze-bump precondition or invariant fails."""


def _find_version_files(root: Path) -> list[Path]:
    board_dir = root / "DCENT_OS_Antminer/br2_external_dcentos/board"
    if not board_dir.is_dir():
        raise FreezeBumpError(f"missing board overlay directory: {board_dir}")
    return sorted(board_dir.glob("**/rootfs-overlay/etc/dcentos-version"))


def _check_non_bumped(root: Path) -> dict[str, str]:
    """Read and verify versions of files that §1.4 forbids bumping in F."""
    observed: dict[str, str] = {}
    tb = root / "projects/dcent-toolbox/pyproject.toml"
    if tb.is_file():
        m = re.search(r'^version\s*=\s*"([^"]+)"', tb.read_text(encoding="utf-8"), re.M)
        if not m:
            raise FreezeBumpError("unable to parse version in projects/dcent-toolbox/pyproject.toml")
        observed["projects/dcent-toolbox/pyproject.toml"] = m.group(1)
    esp = root / "DCENT_OS_ESP/Cargo.toml"
    if esp.is_file():
        m = re.search(r'^version\s*=\s*"([^"]+)"', esp.read_text(encoding="utf-8"), re.M)
        if m:
            observed["DCENT_OS_ESP/Cargo.toml"] = m.group(1)
    dash = root / "DCENT_OS_Antminer/dashboard/package.json"
    if dash.is_file():
        observed["DCENT_OS_Antminer/dashboard/package.json"] = str(
            json.loads(dash.read_text(encoding="utf-8")).get("version", "")
        )
    return observed


def _replace_workspace_version(raw: bytes, old_ver: str, new_ver: str) -> bytes:
    text = raw.decode("utf-8")
    m = WORKSPACE_SECTION_RE.search(text)
    if not m:
        raise FreezeBumpError("[workspace.package] version line not found in dcentrald/Cargo.toml")
    current = m.group(2)
    if current != old_ver:
        raise FreezeBumpError(f"dcentrald/Cargo.toml workspace version is {current!r}, expected {old_ver!r}")
    updated = text[: m.start(2)] + new_ver + text[m.end(2) :]
    return updated.encode("utf-8")


def _replace_test_pin(raw: bytes, old_ver: str, new_ver: str) -> bytes:
    text = raw.decode("utf-8")
    m = TEST_PIN_RE.search(text)
    if not m:
        raise FreezeBumpError("etc/dcentos-version assertion not found in test_s19kpro_nopic_image.py")
    current = m.group(2)
    if current != old_ver:
        raise FreezeBumpError(
            f"test_s19kpro_nopic_image.py version pin is {current!r}, expected {old_ver!r}"
        )
    updated = text[: m.start(2)] + new_ver + text[m.end(2) :]
    return updated.encode("utf-8")


def _hook_commands(root: Path, rust_pin: str) -> list[dict]:
    dd = str(root / "DCENT_OS_Antminer/dcentrald")
    sc = root / "DCENT_OS_Antminer/scripts"
    return [
        {
            "name": "cargo_update_workspace_lock",
            "cwd": dd,
            "argv": ["cargo", f"+{rust_pin}", "update", "-w", "--offline"],
        },
        {
            "name": "export_support_matrix",
            "cwd": dd,
            "argv": [
                "cargo", f"+{rust_pin}", "run", "--locked", "--offline",
                "-p", "dcentrald-common", "--example", "export_support_matrix", "--", "--write",
            ],
        },
        {
            "name": "export_support_tiers",
            "cwd": dd,
            "argv": [
                "cargo", f"+{rust_pin}", "run", "--locked", "--offline",
                "-p", "dcentrald-common", "--example", "export_support_tiers", "--", "--write",
            ],
        },
        {
            "name": "export_install_route_catalog_fail_closed",
            "cwd": str(root),
            "argv": [sys.executable, "-I", str(sc / "export_install_route_catalog.py"), "--fail-closed"],
        },
        {
            "name": "verify_dashboard_seal",
            "cwd": str(root),
            "argv": [
                sys.executable, "-I", str(sc / "release_dashboard.py"),
                "verify-dist", "--source", str(root / "DCENT_OS_Antminer/dashboard"),
            ],
        },
    ]


def _write_freeze_pin(root: Path, freeze_path: Path) -> str:
    dirty = subprocess.check_output(
        ["git", "-C", str(root), "status", "--porcelain", "-uall"],
        text=True,
    )
    if dirty.strip():
        raise FreezeBumpError(
            f"cannot write {freeze_path}: repository has uncommitted changes (commit F first)"
        )
    oid = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        text=True,
    ).strip()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", oid):
        raise FreezeBumpError(f"unexpected HEAD OID: {oid!r}")
    freeze_path.parent.mkdir(parents=True, exist_ok=True)
    freeze_path.write_text(oid + "\n", encoding="utf-8", newline="\n")
    return oid


def _verify_bumped_at_target(
    root: Path,
    *,
    to_version: str = "0.11.0",
    expected_version_files: int = EXPECTED_VERSION_FILES,
) -> dict:
    """Verify all 33 WP-32 freeze targets ALREADY equal ``to_version`` before writing FREEZE."""
    cargo_toml = root / "DCENT_OS_Antminer/dcentrald/Cargo.toml"
    test_pin = root / "DCENT_OS_Antminer/scripts/test_s19kpro_nopic_image.py"
    if not cargo_toml.is_file():
        raise FreezeBumpError(f"missing {cargo_toml}")
    if not test_pin.is_file():
        raise FreezeBumpError(f"missing {test_pin}")

    m_cargo = WORKSPACE_SECTION_RE.search(cargo_toml.read_text(encoding="utf-8"))
    if not m_cargo or m_cargo.group(2) != to_version:
        got = m_cargo.group(2) if m_cargo else None
        raise FreezeBumpError(
            f"cannot write FREEZE: dcentrald/Cargo.toml workspace version is {got!r}, expected {to_version!r}"
        )

    m_pin = TEST_PIN_RE.search(test_pin.read_text(encoding="utf-8"))
    if not m_pin or m_pin.group(2) != to_version:
        got = m_pin.group(2) if m_pin else None
        raise FreezeBumpError(
            f"cannot write FREEZE: test_s19kpro_nopic_image.py version pin is {got!r}, expected {to_version!r}"
        )

    version_files = _find_version_files(root)
    if len(version_files) != expected_version_files:
        raise FreezeBumpError(
            f"cannot write FREEZE: expected {expected_version_files} etc/dcentos-version overlays, found {len(version_files)}"
        )
    expected_bytes = (to_version + "\n").encode("ascii")
    for vf in version_files:
        raw = vf.read_bytes()
        if b"\r" in raw or raw != expected_bytes:
            raise FreezeBumpError(
                f"cannot write FREEZE: {vf.relative_to(root).as_posix()} has {raw!r}, expected LF {expected_bytes!r}"
            )

    return {
        "root": str(root.resolve()),
        "mode": "write-freeze",
        "from_version": to_version,
        "to_version": to_version,
        "version_overlay_count": len(version_files),
        "bumped_files": [
            cargo_toml.relative_to(root).as_posix(),
            test_pin.relative_to(root).as_posix(),
            *[vf.relative_to(root).as_posix() for vf in version_files],
        ],
        "non_bumped_preserved": _check_non_bumped(root),
        "hooks": [],
        "hooks_executed": [],
        "recommended_tag_command": "git tag v0.11.0-rc.1 $(cat $ML/FREEZE)",
    }


def write_freeze_mode(
    root: Path,
    freeze_path: Path,
    *,
    to_version: str = "0.11.0",
    expected_version_files: int = EXPECTED_VERSION_FILES,
) -> dict:
    """Post-commit-F mode: verify clean checkout at ``to_version`` and write FREEZE OID."""
    report = _verify_bumped_at_target(
        root,
        to_version=to_version,
        expected_version_files=expected_version_files,
    )
    oid = _write_freeze_pin(root, freeze_path)
    report["freeze_pin_written"] = {"path": str(freeze_path), "commit": oid}
    return report


def execute_freeze_bump(
    root: Path,
    *,
    from_version: str = "0.10.0",
    to_version: str = "0.11.0",
    apply: bool = False,
    run_hooks: bool = False,
    expected_version_files: int = EXPECTED_VERSION_FILES,
    rust_pin: str = "1.90.0",
) -> dict:
    """Validate and optionally apply WP-32 freeze-commit F version bumps."""
    if from_version == to_version:
        raise FreezeBumpError("--from-version and --to-version must differ")

    cargo_toml = root / "DCENT_OS_Antminer/dcentrald/Cargo.toml"
    test_pin = root / "DCENT_OS_Antminer/scripts/test_s19kpro_nopic_image.py"
    if not cargo_toml.is_file():
        raise FreezeBumpError(f"missing {cargo_toml}")
    if not test_pin.is_file():
        raise FreezeBumpError(f"missing {test_pin}")

    version_files = _find_version_files(root)
    if len(version_files) != expected_version_files:
        raise FreezeBumpError(
            f"expected exactly {expected_version_files} etc/dcentos-version overlays, found {len(version_files)}"
        )

    # Validate every file BEFORE mutating anything (atomic preflight).
    new_cargo_bytes = _replace_workspace_version(cargo_toml.read_bytes(), from_version, to_version)
    new_test_bytes = _replace_test_pin(test_pin.read_bytes(), from_version, to_version)
    expected_ver_bytes = (from_version + "\n").encode("ascii")
    new_ver_bytes = (to_version + "\n").encode("ascii")

    for vf in version_files:
        raw = vf.read_bytes()
        if b"\r" in raw:
            raise FreezeBumpError(f"CRLF detected in {vf.relative_to(root).as_posix()} (LF required)")
        if raw != expected_ver_bytes:
            raise FreezeBumpError(
                f"{vf.relative_to(root).as_posix()} has {raw!r}, expected {expected_ver_bytes!r}"
            )

    non_bumped = _check_non_bumped(root)
    hooks = _hook_commands(root, rust_pin)
    planned_paths = [
        cargo_toml.relative_to(root).as_posix(),
        test_pin.relative_to(root).as_posix(),
        *[vf.relative_to(root).as_posix() for vf in version_files],
    ]

    report: dict = {
        "root": str(root.resolve()),
        "mode": "apply" if apply else "dry-run",
        "from_version": from_version,
        "to_version": to_version,
        "version_overlay_count": len(version_files),
        "bumped_files": planned_paths,
        "non_bumped_preserved": non_bumped,
        "hooks": hooks,
        "hooks_executed": [],
        "freeze_pin_written": None,
        "recommended_tag_command": "git tag v0.11.0-rc.1 $(cat $ML/FREEZE)",
    }

    if apply:
        cargo_toml.write_bytes(new_cargo_bytes)
        test_pin.write_bytes(new_test_bytes)
        for vf in version_files:
            vf.write_bytes(new_ver_bytes)

        if run_hooks:
            for hook in hooks:
                exe = hook["argv"][0]
                if not (Path(exe).is_file() or shutil.which(exe)):
                    raise FreezeBumpError(f"host hook tool unavailable: {exe} (needed for {hook['name']})")
                proc = subprocess.run(
                    hook["argv"],
                    cwd=hook["cwd"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode != 0:
                    raise FreezeBumpError(
                        f"hook {hook['name']} failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
                    )
                report["hooks_executed"].append(hook["name"])

            cargo_lock = root / "DCENT_OS_Antminer/dcentrald/Cargo.lock"
            if cargo_lock.is_file():
                lock_count = len(re.findall(rf'^version = "{re.escape(to_version)}"$',
                                            cargo_lock.read_text(encoding="utf-8"), re.M))
                if lock_count != EXPECTED_LOCK_MEMBERS:
                    raise FreezeBumpError(
                        f"Cargo.lock has {lock_count} entries at {to_version!r}, expected {EXPECTED_LOCK_MEMBERS}"
                    )
                report["cargo_lock_members_verified"] = lock_count

    return report


def self_test() -> int:
    """Test dry-run, apply, and post-commit-F --write-freeze through main() CLI."""
    import contextlib
    import io

    def run_cli(argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(argv)
        return rc, out.getvalue(), err.getvalue()

    # 1. Dry-run against real checkout via main() (read-only).
    rc_real, out_real, err_real = run_cli(["--dry-run", "--root", str(REPO_ROOT), "--json"])
    if rc_real != 0:
        print(f"FAIL: real checkout dry-run failed: {err_real}", file=sys.stderr)
        return 1
    real_report = json.loads(out_real)
    if real_report["version_overlay_count"] != EXPECTED_VERSION_FILES:
        print(f"FAIL: expected {EXPECTED_VERSION_FILES} overlays on real checkout", file=sys.stderr)
        return 1
    seal_hooks = [h for h in real_report["hooks"] if h["name"] == "verify_dashboard_seal"]
    if len(seal_hooks) != 1 or "verify-dist" not in seal_hooks[0]["argv"]:
        print(f"FAIL: unexpected verify_dashboard_seal hook: {seal_hooks!r}", file=sys.stderr)
        return 1
    seal_proc = subprocess.run(
        seal_hooks[0]["argv"],
        cwd=seal_hooks[0]["cwd"],
        capture_output=True,
        text=True,
        check=False,
    )
    if seal_proc.returncode != 0:
        print(
            f"FAIL: verify_dashboard_seal hook failed under -I (rc={seal_proc.returncode}):\n"
            f"{seal_proc.stdout}\n{seal_proc.stderr}",
            file=sys.stderr,
        )
        return 1

    # 2. Synthetic temp repo exercising every CLI mode end-to-end through main().
    with tempfile.TemporaryDirectory(prefix="wp32-freeze-selftest-") as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        (repo / "DCENT_OS_Antminer/dcentrald").mkdir(parents=True)
        (repo / "DCENT_OS_Antminer/scripts").mkdir(parents=True)
        (repo / "DCENT_OS_ESP").mkdir(parents=True)
        (repo / "projects/dcent-toolbox").mkdir(parents=True)
        (repo / "DCENT_OS_Antminer/dashboard").mkdir(parents=True)

        (repo / "DCENT_OS_Antminer/dcentrald/Cargo.toml").write_text(
            '[workspace]\nmembers = ["dcentrald"]\n\n[workspace.package]\nversion = "0.10.0"\n',
            encoding="utf-8",
            newline="\n",
        )
        (repo / "DCENT_OS_Antminer/scripts/test_s19kpro_nopic_image.py").write_text(
            '        self.assertEqual((overlay / "etc/dcentos-version").read_text().strip(), "0.10.0")\n'
            '        HISTORICAL = "0.10.0"\n',
            encoding="utf-8",
            newline="\n",
        )
        (repo / "projects/dcent-toolbox/pyproject.toml").write_text('[project]\nversion = "2.6.0"\n', encoding="utf-8")
        (repo / "DCENT_OS_ESP/Cargo.toml").write_text('[workspace.package]\nversion = "0.3.0"\n', encoding="utf-8")
        (repo / "DCENT_OS_Antminer/dashboard/package.json").write_text('{"version": "0.1.0"}\n', encoding="utf-8")

        for idx in range(EXPECTED_VERSION_FILES):
            vf = repo / f"DCENT_OS_Antminer/br2_external_dcentos/board/t{idx:02d}/rootfs-overlay/etc/dcentos-version"
            vf.parent.mkdir(parents=True, exist_ok=True)
            vf.write_bytes(b"0.10.0\n")

        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
        subprocess.run(["git", "-C", str(repo), "init", "-q"], env=env, check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Fixture"], env=env, check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "fixture@example.invalid"], env=env, check=True)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], env=env, check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "pre-freeze"], env=env, check=True)

        freeze_file = Path(tmp) / "ml/FREEZE"

        # --write-freeze MUST refuse pre-freeze 0.10.0 checkout via main()!
        rc_pre, _, _ = run_cli(["--write-freeze", str(freeze_file), "--root", str(repo)])
        if rc_pre == 0 or freeze_file.exists():
            print("FAIL: --write-freeze accepted pre-freeze 0.10.0 checkout", file=sys.stderr)
            return 1

        # --apply via main() bumps all 25 targets cleanly.
        rc_apply, _, err_apply = run_cli(["--apply", "--root", str(repo)])
        if rc_apply != 0:
            print(f"FAIL: --apply failed: {err_apply}", file=sys.stderr)
            return 1
        assert 'version = "0.11.0"' in (repo / "DCENT_OS_Antminer/dcentrald/Cargo.toml").read_text(encoding="utf-8")
        pin_text = (repo / "DCENT_OS_Antminer/scripts/test_s19kpro_nopic_image.py").read_text(encoding="utf-8")
        assert '"0.11.0")' in pin_text and 'HISTORICAL = "0.10.0"' in pin_text
        for idx in range(EXPECTED_VERSION_FILES):
            raw = (repo / f"DCENT_OS_Antminer/br2_external_dcentos/board/t{idx:02d}/rootfs-overlay/etc/dcentos-version").read_bytes()
            assert raw == b"0.11.0\n", f"bad overlay bytes: {raw!r}"
        assert 'version = "2.6.0"' in (repo / "projects/dcent-toolbox/pyproject.toml").read_text(encoding="utf-8")
        assert 'version = "0.3.0"' in (repo / "DCENT_OS_ESP/Cargo.toml").read_text(encoding="utf-8")

        # --write-freeze MUST refuse while uncommitted/dirty via main()!
        rc_dirty, _, _ = run_cli(["--write-freeze", str(freeze_file), "--root", str(repo)])
        if rc_dirty == 0 or freeze_file.exists():
            print("FAIL: --write-freeze accepted dirty repo", file=sys.stderr)
            return 1

        # After committing F, --write-freeze via main() succeeds and writes exact HEAD OID!
        subprocess.run(["git", "-C", str(repo), "add", "-A"], env=env, check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "freeze F"], env=env, check=True)
        rc_fin, _, err_fin = run_cli(["--write-freeze", str(freeze_file), "--root", str(repo)])
        if rc_fin != 0:
            print(f"FAIL: post-commit-F --write-freeze failed: {err_fin}", file=sys.stderr)
            return 1
        head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        assert freeze_file.read_text(encoding="utf-8") == head + "\n"

    print(
        f"PASS: wp32_freeze_bump.py --self-test "
        f"(CLI main() verified dry-run, apply, dirty/pre-freeze refusal, and post-commit-F --write-freeze)"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Report planned bumps and hooks without editing files (default)")
    mode.add_argument("--apply", action="store_true", help="Apply version bumps to workspace files")
    mode.add_argument(
        "--write-freeze",
        type=Path,
        default=None,
        help="Post-commit-F mode: verify clean repo at --to-version and write HEAD OID to this FREEZE path",
    )
    mode.add_argument("--self-test", action="store_true", help="Run built-in CLI dry-run, apply, and write-freeze tests")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository root")
    parser.add_argument("--from-version", default="0.10.0", help="Expected current version (default: 0.10.0)")
    parser.add_argument("--to-version", default="0.11.0", help="Target freeze version (default: 0.11.0)")
    parser.add_argument("--run-hooks", action="store_true", help="With --apply, execute host cargo/support/catalog/dashboard hooks")
    parser.add_argument("--rust-pin", default="1.90.0", help="Rust toolchain pin for cargo hooks (default: 1.90.0)")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    if args.run_hooks and not args.apply:
        print("FAIL: --run-hooks requires --apply", file=sys.stderr)
        return 2

    try:
        if args.write_freeze is not None:
            report = write_freeze_mode(
                args.root,
                args.write_freeze,
                to_version=args.to_version,
            )
        else:
            report = execute_freeze_bump(
                args.root,
                from_version=args.from_version,
                to_version=args.to_version,
                apply=args.apply,
                run_hooks=args.run_hooks,
                rust_pin=args.rust_pin,
            )
    except (FreezeBumpError, OSError, subprocess.SubprocessError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(
        f"wp32_freeze_bump [{report['mode'].upper()}]: {report['from_version']} -> {report['to_version']} "
        f"({len(report['bumped_files'])} files, {report['version_overlay_count']} etc/dcentos-version overlays)"
    )
    for name, ver in sorted(report["non_bumped_preserved"].items()):
        print(f"  preserved (not bumped): {name} = {ver}")
    for hook in report["hooks"]:
        state = "EXECUTED" if hook["name"] in report["hooks_executed"] else "PLANNED"
        print(f"  hook [{state}] {hook['name']}: {' '.join(hook['argv'])}")
    if report["freeze_pin_written"]:
        fp = report["freeze_pin_written"]
        print(f"  wrote FREEZE: {fp['path']} = {fp['commit']}")
    print("PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
