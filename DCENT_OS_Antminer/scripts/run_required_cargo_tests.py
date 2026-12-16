#!/usr/bin/env python3
"""Run a blocking-tier cargo test command, failing closed if 0 Rust tests execute.

Prevents a blocking roster entry from ever passing when a Rust test selector is
renamed, absent, ignored, or filtered out (`running 0 tests` / `0 passed`).
"""
import argparse
import re
import subprocess
import sys

TEST_LINE_RE = re.compile(r"^test (\S+)(?: - should panic)? \.\.\. (ok|FAILED|ignored)\b", re.M)
SUMMARY_RE = re.compile(
    r"^test result:\s+(ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;",
    re.M,
)


def validate_cargo_test_output(output: str, required_tests: tuple[str, ...] = ()) -> list[str]:
    """Return a list of blocking-guard errors (empty iff valid nonzero Rust passes)."""
    errors: list[str] = []
    summaries = SUMMARY_RE.findall(output)
    if not summaries:
        errors.append("no Rust test result summary line (`test result: ok. N passed; ...`) observed")
        return errors

    total_passed = 0
    for status, passed_s, failed_s, ignored_s in summaries:
        passed, failed, ignored = int(passed_s), int(failed_s), int(ignored_s)
        total_passed += passed
        if status != "ok" or failed > 0:
            errors.append(f"Rust test summary reported failure ({status}: {failed} failed)")
        if ignored > 0:
            errors.append(f"Rust test summary reported {ignored} ignored test(s)")

    if total_passed <= 0:
        errors.append("0 Rust tests passed (renamed, absent, or filtered-out selector)")

    passed_names: set[str] = set()
    non_ok_names: dict[str, str] = {}
    for name, outcome in TEST_LINE_RE.findall(output):
        if outcome == "ok":
            passed_names.add(name)
        else:
            non_ok_names[name] = outcome

    if total_passed > 0 and not passed_names and required_tests:
        errors.append("no individual `test <name> ... ok` lines observed for required selectors")

    for req in required_tests:
        if req not in passed_names:
            detail = f" (saw {non_ok_names[req]})" if req in non_ok_names else " (not executed)"
            errors.append(f"required Rust test did not pass: {req}{detail}")

    return errors


def parse_args(argv: list[str]) -> tuple[list[str], list[str]]:
    if "--" not in argv:
        raise SystemExit("Usage: run_required_cargo_tests.py [--require-test NAME]... -- <cargo cmd...>")
    sep = argv.index("--")
    own, cmd = argv[:sep], argv[sep + 1:]
    if not cmd:
        raise SystemExit("Supply the cargo test command after `--`")
    ap = argparse.ArgumentParser(prog="run_required_cargo_tests.py")
    ap.add_argument("--require-test", action="append", default=[], dest="required")
    ns = ap.parse_args(own)
    return ns.required, cmd


def main(argv: list[str] | None = None) -> int:
    required, cmd = parse_args(sys.argv[1:] if argv is None else argv)
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if proc.stdout:
        sys.stdout.write(proc.stdout)
        sys.stdout.flush()
    if proc.returncode != 0:
        return proc.returncode
    errors = validate_cargo_test_output(proc.stdout or "", tuple(required))
    if errors:
        for err in errors:
            print(f"ERROR: blocking Rust test guard: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
