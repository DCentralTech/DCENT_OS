#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Run one release test gate and prove it executed named, nonzero tests (``rtg``).

Release 0.11.0, WP-03 (PLAN-FULL section 5.1). ``cargo test FILTER`` exits 0
when FILTER matches nothing, and a substring filter can pass on a different
test than the one a gate means (``panic_hook`` also matches the existing
``panic_hook_chains_all_platform_teardowns`` at ``main.rs:6072``). This wrapper
turns "the command exited 0" into "the command exited 0 AND reported a nonzero
number of passing tests AND every named test ran and passed exactly once".

Usage::

    rtg --wp <WP> [--label L] [--expect NAME]... [--plain] -- <cmd...>
    release_test_gate.py --self-test

``rtg`` is the env.sh function ``python3 -I "$SC/release_test_gate.py"``.

Output (``ML`` must name an existing directory in the environment):

* ``$ML/<WP>/<L>.log``: the combined stdout+stderr of ``<cmd>``, byte for
  byte. The same bytes are echoed to this process's stdout (tee).
* ``$ML/<WP>/<L>.rc.json``: the receipt, with ``wp, label, cmd, rc, started,
  finished, duration_s, passed, failed, ignored, expects{name: status},
  verdict, reasons[], source{git_head, dirty}`` plus provenance extras
  (``cwd``, ``log_sha256``, ``tool_sha256``, ``expect_matches``),
  ``expect_results{name: [result record]}`` (below: Failure causes) and, in
  plain mode only (null otherwise), ``runner_markers`` and ``vacuous_lines``
  (below: --plain). Any older
  receipt for the same label is deleted before the command starts, so a run
  that dies half way never leaves a stale PASS next to a new log.

The default label is derived from the command: a slug of its words (a
``+toolchain`` word is skipped) plus the first 8 hex digits of the sha256 of
the NUL-joined argv, so it is deterministic and distinct per command.

Verdict FAIL (default mode) on any of:

* rc != 0 (a child killed by signal N is recorded as rc 128+N);
* a ``test result: FAILED`` line, or any ``error[`` text;
* `` [1-9][0-9]* failed`` (also at the start of a line, as pytest -q prints it);
* a unittest ``FAILED (`` summary, or a pytest summary with failed or errors;
* no nonzero pass evidence: no ``test result: ok. [1-9]`` line, no
  ``[1-9][0-9]* passed`` (whole number, not the tail of ``v2 passed``), and no
  unittest ``Ran N tests`` followed by an ``OK`` line where N minus the
  ``skipped`` and ``expected failures`` counts is at least 1 (a run in which
  every test was skipped, e.g. ``OK (skipped=5)``, executed nothing);
* an ``--expect NAME`` that is not reported by exactly one passing result
  line. Result lines are read from three runners:

  - libtest (cargo test): ``test <path> ... ok|FAILED|ignored``;
  - pytest -v: ``<file>.py::<Class>::<test>[<param>] PASSED|FAILED|ERROR|
    SKIPPED|XFAIL|XPASS`` (path = the node id; ERROR, e.g. at teardown,
    counts as FAILED; SKIPPED, XFAIL and XPASS are not a pass);
  - unittest -v: ``<test> (<module>.<Class>.<test>) ... ok|FAIL|ERROR|
    skipped '...'|expected failure|unexpected success`` (path = the dotted id
    with ``.`` turned into ``::``, e.g. ``__main__::T::test_a``; the
    two-line form of a test with a docstring and failing subtests are
    understood; FAIL, ERROR and unexpected success count as FAILED). A
    unittest line whose status is interleaved with the test's own output is
    ``unparsed`` (never a pass): run unittest with ``-b``.

  NAME matches a path that equals NAME, ends with ``::NAME``, or (a pytest
  node id given with its file) ends with ``/NAME``; never a substring. NAME is
  a ``::``-joined path (``T::test_a``, ``tests::alpha``), optionally prefixed
  with ``<file>.py::`` and suffixed with a pytest ``[param]``. Statuses: ok,
  missing, FAILED, ignored, unparsed, ambiguous:<n> (NAME matched n result
  lines, e.g. two leaves or two binaries);
* this process receiving SIGTERM/SIGINT/SIGHUP (forwarded to the command).

``--plain`` is for scripts without a test runner: the verdict is PASS only
when rc == 0 and the last non-blank output line is exactly ``PASS``. The test
runner markers above do not affect the plain verdict (a self-test may print
them as fixtures, and the release tier's static gate prints them), but a plain
receipt records them: ``runner_markers`` lists every output line that is a
test-runner result line or summary (libtest ``test x ... ok|FAILED|ignored``,
``running N tests``, ``test result:``; unittest ``Ran N test``, ``OK``,
``FAILED (failures=``, ``-v`` result lines; pytest ``collected N item``,
``-v`` result lines, ``N passed``/``N failed``, ``== FAILURES ==`` and the
other section bars; bats/TAP ``ok N``/``not ok N``/``1..N``), and
``vacuous_lines`` every output line that holds a vacuous marker (below).
release_red_on_base.sh refuses a plain test whose head or base receipt has
any runner marker (a plain test may not run a test runner, checked on its
output). In plain mode ``--expect LABEL`` names a CHECK LABEL of a
static/script contract: the script's ``PASS: <label>`` / ``FAIL: <label>``
lines (exact label text after ``PASS: ``/``FAIL: ``, trailing blanks ignored;
a ``FAIL: <label>: detail`` line also counts as a failure of LABEL). LABEL is
ok only when exactly one ``PASS: LABEL`` line and no failure line of it was
printed. A label is any text without control characters and without
leading/trailing blanks.

Failure causes (receipt ``expect_results``; red-on-base reads them, rtg's own
verdict does not depend on them). Every result line an ``--expect`` matched is
recorded as ``{path, runner, status, raw, subtest, cause, exceptions, report,
markers}``; a FAILED one carries the CAUSE of the failure, taken from the
runner's own failure report, and that report itself (``report``: the test's
failure block verbatim, at most 16 KiB: longer blocks keep their first 12 KiB
and last 4 KiB around an elision line):

* unittest: ``FAIL`` is ``assertion`` (unittest's own AssertionError
  classification); ``ERROR`` is ``error``; ``unexpected success`` is
  ``unexpected-success``. ``exceptions`` is the chain of exception types in
  the test's ``FAIL:``/``ERROR:`` traceback block.
* pytest: ``ERROR`` (setup, teardown) is ``error``. ``FAILED`` reads the
  test's block in the ``FAILURES`` section (default ``--tb=auto`` or
  ``--tb=long``: every exception ends with a ``<file>:<line>: <Type>``
  location line): final type ``AssertionError`` is ``assertion``, ``Failed``
  (``pytest.fail``, ``pytest.raises`` DID NOT RAISE) is ``explicit-fail``,
  anything else (``FileNotFoundError``, ``AttributeError`` ...) is ``error``.
* libtest, from the test's ``---- <path> stdout ----`` block (or an inline
  ``thread '<path>' panicked`` with --nocapture). LIBTEST RULE (the same line
  as Python: only the test's own assertion is red): ``assertion`` only when
  every panic of the block is an ASSERTION panic, i.e. its message starts with
  ``assertion failed`` (``assert!`` without a custom message,
  ``debug_assert!``, pre-1.73 ``assert_eq!``), ``assertion `left == right`
  failed`` or ``assertion `left != right` failed`` (``assert_eq!`` /
  ``assert_ne!``, with or without a custom message); ``did-not-panic`` for a
  ``#[should_panic]`` test whose block says ``test did not panic as
  expected``. Every other panic is ``panic`` (an ERROR for red-on-base):
  ``unwrap()``/``expect()`` on ``None``/``Err``, io/os errors, an explicit
  ``panic!``/``unreachable!``/``todo!``, and ``assert!(cond, "custom
  message")`` (its message does not say it is an assertion: write
  ``assert!(cond)`` or ``assert_eq!(.., .., "message")`` for a red-on-base
  test). A test that returned ``Err`` (``Error: ...`` and no panic) is
  ``error-return``.
* ``--plain`` check labels: ``FAIL: <label>`` is ``check-fail`` (``report``
  is the ``FAIL: <label>`` line; red-on-base adds the plain run's log).

An assertion or explicit fail whose exception chain also holds an
import/attribute/name/type error or a missing file (ImportError,
ModuleNotFoundError, AttributeError, NameError, UnboundLocalError, TypeError,
FileNotFoundError, NotADirectoryError: a test that caught it and failed) is
``assertion-after-error``. A FAILED line whose report cannot be found or
parsed (``--tb=short/line/native/no``, two failing tests with the same pytest
block title, no libtest block) is ``unknown``.

VACUOUS MARKERS: ``markers`` lists the vacuous markers found in the test's own
failure report (unittest ``FAIL:``/``ERROR:`` block, pytest ``FAILURES``
block including its captured output, libtest stdout block including the
assertion message, the ``FAIL: <label>`` line): ImportError,
ModuleNotFoundError, AttributeError, NameError, UnboundLocalError, TypeError,
FileNotFoundError, NotADirectoryError, IsADirectoryError, PermissionError,
``has no attribute``, ``No module named``, ``cannot import name``, ``name
'x' is not defined``, ``No such file or directory``, ``Not a directory``,
``Permission denied``, ``can't open file``, sh ``<name>: not found``,
``command not found``, ``unrecognized arguments``, ``invalid choice``, clap
``unexpected argument '``, ``unexpected keyword argument``, positional
argument count errors, io ``kind: NotFound`` / ``kind: PermissionDenied`` /
``(os error 2|13|20)``, pytest ``fixture '...' not found``. Python source
lines quoted in a traceback (the indented lines after a ``File "..."`` frame,
pytest's ``>`` and four-space source lines) and the text of an
``<Exception> not raised`` / ``DID NOT RAISE <class '...'>`` report are not
scanned: they name an exception the test expected, not one that happened. A
FAILED line whose cause would be ``assertion``, ``explicit-fail``,
``did-not-panic`` or ``check-fail`` but whose report holds a marker is
``vacuous-report``: an assertion that failed because something the test
needed was missing (an import, attribute, file, command or option, often in a
child process whose stderr is in the assertion message) is an error, never
red. Only ``assertion``, ``explicit-fail``, ``did-not-panic`` and
``check-fail`` are failures of the test's own check; every other cause is an
error of the run.

Exit status: 0 on PASS, 1 on FAIL (the command's own rc is in the receipt),
2 on a usage error (nothing is run, no receipt is written).
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCHEMA = 1
TOOL = Path(__file__).resolve()

WP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
EXPECT_RE = re.compile(
    r"^(?:[A-Za-z0-9_.][A-Za-z0-9_./-]*\.py::)?"
    r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*(?:\[[^\]\s]*\])?$"
)
# A --plain check label: printable text, no control character, no leading or
# trailing blank, at most 400 characters.
CHECK_LABEL_RE = re.compile(r"^[^\s\x00-\x1f\x7f](?:[^\x00-\x1f\x7f]{0,398}[^\s\x00-\x1f\x7f])?$")
CHECK_LINE_RE = re.compile(r"^(?P<status>PASS|FAIL): (?P<label>.*?)[ \t]*$")

# Failure markers (default mode).
CARGO_FAILED = "test result: FAILED"
RUSTC_ERROR = "error["
N_FAILED_RE = re.compile(r"(?:^|[ \t])[1-9][0-9]* failed")
UNITTEST_FAILED_RE = re.compile(r"^FAILED \((?:failures|errors)=")

# Pass evidence.
CARGO_OK_RE = re.compile(r"test result: ok\. [1-9]")
N_PASSED_RE = re.compile(r"(?<![0-9A-Za-z_.])[1-9][0-9]* passed\b")
UNITTEST_RAN_RE = re.compile(r"^Ran ([0-9]+) tests? in ")
UNITTEST_OK_RE = re.compile(r"^OK(?: \((?P<extra>[^)]*)\))?$")

# Counting.
CARGO_SUMMARY_RE = re.compile(
    r"test result: (?:ok|FAILED)\. ([0-9]+) passed(?:; ([0-9]+) failed)?(?:; ([0-9]+) ignored)?"
)
PYTEST_SUMMARY_RE = re.compile(
    r"^=*\s*(?P<body>[0-9]+ [a-z]+(?:, [0-9]+ [a-z]+)*) in [0-9.]+s(?:\s*\([^)]*\))?\s*=*$"
)
PYTEST_PART_RE = re.compile(r"([0-9]+) ([a-z]+)")
UNITTEST_FAILED_COUNTS_RE = re.compile(r"(failures|errors|skipped)=([0-9]+)")
UNITTEST_OK_SKIPPED_RE = re.compile(r"(skipped|expected failures)=([0-9]+)")

# One libtest result line: `test <path> ... ok`, `... FAILED`, `... ignored`.
TEST_LINE_RE = re.compile(
    r"^test (?P<path>\S+)(?: - should panic)? \.\.\. (?P<status>ok|FAILED|ignored)(?:[ ,<].*)?$"
)
# One pytest -v result line: `<file>.py::<...> PASSED   [ 50%]`.
PYTEST_LINE_RE = re.compile(
    r"^(?P<path>[^\s:]\S*\.py::\S+) (?P<status>PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)\b.*?(?:\s+\[\s*[0-9]+%\])?\s*$"
)
PYTEST_STATUS = {"PASSED": "ok", "FAILED": "FAILED", "ERROR": "FAILED",
                 "SKIPPED": "ignored", "XFAIL": "ignored", "XPASS": "ignored"}
# unittest -v: `test_a (mod.Class.test_a) ... ok`; a docstring puts the
# description and the status on the next line; failing subtests are reported
# on indented lines `  test_a (mod.Class.test_a) (i=1) ... FAIL`.
UNITTEST_HEAD = r"(?P<name>[A-Za-z_][A-Za-z0-9_]*) \((?P<id>[A-Za-z_][A-Za-z0-9_.]*)\)"
UNITTEST_LINE_RE = re.compile(r"^" + UNITTEST_HEAD + r" \.\.\. ?(?P<status>.*)$")
UNITTEST_DOC_HEAD_RE = re.compile(r"^" + UNITTEST_HEAD + r"$")
UNITTEST_SUBTEST_RE = re.compile(r"^\s+" + UNITTEST_HEAD + r" (?P<params>\(.*\)) \.\.\. (?P<status>.*)$")
UNITTEST_TAIL_RE = re.compile(r"^.* \.\.\. (?P<status>.*)$")

# Failure reports (causes; see the module docstring).
# unittest: `FAIL: test_a (mod.T.test_a)[ (i=1)]` after a `=====` line.
UNITTEST_BLOCK_RE = re.compile(r"^(?P<kind>FAIL|ERROR|UNEXPECTED SUCCESS): " + UNITTEST_HEAD + r"(?: (?P<params>\(.*\)))?$")
UNITTEST_RULE_RE = re.compile(r"^={10,}$")
UNITTEST_RAN_LINE_RE = re.compile(r"^Ran [0-9]+ tests? in ")
TRACEBACK_RE = re.compile(r"^Traceback \(most recent call last\):\s*$")
EXCEPTION_LINE_RE = re.compile(r"^(?P<type>[A-Za-z_][A-Za-z0-9_.]*)(?::|$)")
# pytest: `===== FAILURES =====` / `===== ERRORS =====` sections of `____ title ____`
# blocks; each exception of a --tb=auto/long report ends `<file>:<line>: <Type>`.
PYTEST_SECTION_RE = re.compile(r"^=+ (?P<title>.+?) =+$")
PYTEST_BLOCK_RE = re.compile(r"^_+ (?P<title>\S.*?) _+$")
PYTEST_CAPTURED_RE = re.compile(r"^-+ (?:Captured|generated) .* -+$")
PYTEST_LOCATION_RE = re.compile(r"^[^\s:>][^\s]*?:[0-9]+: (?P<type>[A-Za-z_][A-Za-z0-9_.]*)$")
# libtest: `---- <path> stdout ----` blocks; inline panics with --nocapture.
LIBTEST_BLOCK_RE = re.compile(r"^---- (?P<path>\S+) stdout ----$")
LIBTEST_BLOCK_END_RE = re.compile(r"^(?:---- .* ----|failures:|test result: .*)$")
LIBTEST_PANIC_RE = re.compile(r"^thread '(?P<path>[^']+)' panicked at ")
# The message of a panic: inline (`panicked at 'msg', file:l:c`, before Rust
# 1.73) or on the lines after `panicked at file:l:c:`.
LIBTEST_PANIC_INLINE_RE = re.compile(r"^thread '[^']+' panicked at '(?P<msg>.*)', \S+:[0-9]+:[0-9]+\s*$")
# Assertion panics (the test's own check): assert!/debug_assert! without a
# custom message, assert_eq!/assert_ne! with or without one.
LIBTEST_ASSERTION_RE = re.compile(r"^(?:assertion failed\b|assertion `left (?:==|!=) right` failed\b)")
LIBTEST_NO_PANIC_RE = re.compile(r"\btest did not panic as expected\b")
LIBTEST_ERROR_RETURN_RE = re.compile(r"^Error: ")
# Exceptions that mean the test never exercised its claim (a head-only API,
# helper or fixture file): an assertion raised while handling one is not red.
VACUOUS_EXCEPTIONS = frozenset({"ImportError", "ModuleNotFoundError", "AttributeError", "NameError",
                                "UnboundLocalError", "TypeError", "FileNotFoundError", "NotADirectoryError"})
# Vacuous markers in a failure report (module docstring: VACUOUS MARKERS).
# An exception name in a report, also right after an escaped newline or tab of a
# repr (pytest shows a child's stderr as `...\\nImportError: ...`).
_EXC = r"(?:(?<![A-Za-z0-9_])|(?<=\\[nrt])){}\b"
VACUOUS_MARKERS = tuple((name, re.compile(rx)) for name, rx in tuple(
    (exc, _EXC.format(exc)) for exc in ("ImportError", "ModuleNotFoundError", "AttributeError", "NameError",
                                        "UnboundLocalError", "TypeError", "FileNotFoundError", "NotADirectoryError",
                                        "IsADirectoryError", "PermissionError")) + (
    ("has no attribute", r"has no attribute"), ("No module named", r"No module named"),
    ("cannot import name", r"cannot import name"), ("is not defined", r"\bname '[^']*' is not defined"),
    ("No such file or directory", r"No such file or directory"), ("Not a directory", r"Not a directory"),
    ("Permission denied", r"Permission denied"), ("can't open file", r"can't open file"),
    ("not found", r"\S: not found\b"), ("command not found", r"command not found"),
    ("unrecognized arguments", r"unrecognized arguments"), ("invalid choice", r"invalid choice"),
    ("unexpected argument", r"unexpected argument '"),
    ("unexpected keyword argument", r"unexpected keyword argument"),
    ("positional argument", r"positional arguments? but [0-9]+ (?:was|were) given|missing [0-9]+ required positional"),
    ("io NotFound", r"kind: NotFound\b|\(os error 2\)"), ("io PermissionDenied", r"kind: PermissionDenied\b|\(os error 13\)"),
    ("os error 20", r"\(os error 20\)"), ("fixture not found", r"fixture '[^']*' not found"),
))
# Text that names an exception the test EXPECTED (and did not get): not a marker.
NOT_RAISED_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_.]* not raised\b|DID NOT RAISE <class '[^']*'>")
PY_FRAME_RE = re.compile(r"^(?P<indent>\s*)File \"[^\"]*\", line [0-9]+")
REPORT_CAP, REPORT_HEAD, REPORT_TAIL = 16384, 12288, 4096
# Test-runner result lines and summaries (a --plain receipt's runner_markers).
RUNNER_MARKERS = tuple((name, re.compile(rx)) for name, rx in (
    ("libtest running", r"^running [0-9]+ tests?\s*$"),
    ("libtest summary", r"\btest result: (?:ok|FAILED)\."),
    ("unittest summary", r"^Ran [0-9]+ tests? in "),
    ("unittest OK", r"^OK(?: \([a-z ]+=[0-9]+(?:, [a-z ]+=[0-9]+)*\))?\s*$"),
    ("unittest FAILED", r"^FAILED \((?:failures|errors|skipped|expected failures|unexpected successes)="),
    ("pytest collected", r"\bcollected [0-9]+ items?\b"),
    ("pytest section", r"^=+ (?:FAILURES|ERRORS|PASSES|short test summary info|test session starts|warnings summary) =+\s*$"),
    ("N passed", r"(?<![0-9A-Za-z_.])[1-9][0-9]* passed\b"),
    ("N failed", r"(?:^|[ \t])[1-9][0-9]* failed\b"),
    ("TAP result", r"^(?:not )?ok [0-9]+\b"),
    ("TAP plan", r"^1\.\.[0-9]+\s*$"),
))
MARKER_LINES_CAP = 50
# Causes that are a failure of the test's own check (a red-on-base red).
CHECK_FAILURE_CAUSES = frozenset({"assertion", "explicit-fail", "did-not-panic", "check-fail"})


def unittest_status(text: str) -> str | None:
    """Map a unittest -v status word to ok / FAILED / ignored (None: not a status)."""
    text = text.strip()
    if text == "ok":
        return "ok"
    if text in ("FAIL", "ERROR", "unexpected success"):
        return "FAILED"
    if text == "expected failure" or re.fullmatch(r"skipped(?: .*)?", text):
        return "ignored"
    return None


def unittest_path(name: str, test_id: str) -> str:
    # Python >= 3.11 prints the full id (`mod.Class.test`), older ones `mod.Class`.
    parts = test_id.split(".")
    if parts[-1] != name:
        parts.append(name)
    return "::".join(parts)


def _record(path: str, status: str, runner: str, raw: str, index: int, subtest: str | None = None) -> dict:
    return {"path": path, "status": status, "runner": runner, "raw": raw, "subtest": subtest, "line": index + 1,
            "cause": None, "exceptions": [], "report": None, "markers": []}


def result_records(lines: list[str], plain: bool = False) -> list[dict]:
    """One record per result line: libtest, pytest -v and unittest -v lines, or
    (plain mode) the PASS:/FAIL: check lines. Keys: path, status (ok, FAILED,
    ignored, unparsed), runner, raw (the runner's own status word), subtest
    (unittest subtest parameters or None) and line (1-based)."""
    results: list[dict] = []
    if plain:
        for index, line in enumerate(lines):
            match = CHECK_LINE_RE.match(line)
            if match and match.group("label"):
                ok = match.group("status") == "PASS"
                results.append(_record(match.group("label"), "ok" if ok else "FAILED", "check", match.group("status"), index))
        return results
    pending_doc: tuple[str, str] | None = None
    for index, line in enumerate(lines):
        doc, pending_doc = pending_doc, None
        match = TEST_LINE_RE.match(line)
        if match:
            results.append(_record(match.group("path"), match.group("status"), "libtest", match.group("status"), index))
            continue
        match = PYTEST_LINE_RE.match(line)
        if match:
            raw = match.group("status")
            results.append(_record(match.group("path"), PYTEST_STATUS[raw], "pytest", raw, index))
            continue
        match = UNITTEST_SUBTEST_RE.match(line)
        if match:
            raw = match.group("status").strip()
            if unittest_status(raw) == "FAILED":
                results.append(_record(unittest_path(match.group("name"), match.group("id")), "FAILED", "unittest", raw,
                                       index, match.group("params")))
            continue
        match = UNITTEST_LINE_RE.match(line)
        if match:
            raw = match.group("status")
            status = unittest_status(raw)
            path = unittest_path(match.group("name"), match.group("id"))
            if status is not None:
                results.append(_record(path, status, "unittest", raw.strip(), index))
            elif raw.strip():
                # The test's own output landed between `...` and the status.
                results.append(_record(path, "unparsed", "unittest", raw.strip(), index))
            # An empty status is followed by subtest lines (or nothing): no result.
            continue
        match = UNITTEST_DOC_HEAD_RE.match(line)
        if match:
            pending_doc = (match.group("name"), match.group("id"))
            continue
        if doc is not None:
            match = UNITTEST_TAIL_RE.match(line)
            if match:
                status = unittest_status(match.group("status"))
                results.append(_record(unittest_path(*doc), status or "unparsed", "unittest", match.group("status").strip(), index))
    return results


def result_lines(lines: list[str]) -> list[tuple[str, str]]:
    """(path, status) for every per-test result line of libtest, pytest -v and unittest -v."""
    return [(r["path"], r["status"]) for r in result_records(lines)]


def _traceback_types(block: list[str]) -> list[str]:
    """Exception types of every (chained) Python traceback in a unittest report block."""
    types: list[str] = []
    in_tb = False
    for line in block:
        if TRACEBACK_RE.match(line):
            in_tb = True
            continue
        if in_tb and line and not line[0].isspace():
            match = EXCEPTION_LINE_RE.match(line)
            if match:
                types.append(match.group("type"))
            in_tb = False
    return types


def _unittest_blocks(lines: list[str]) -> dict[tuple[str, str, str | None], list[list[str]]]:
    """(kind, path, subtest params) -> report blocks of the unittest summary."""
    blocks: dict[tuple[str, str, str | None], list[list[str]]] = {}
    current: list[str] | None = None
    after_rule = False
    for line in lines:
        if UNITTEST_RULE_RE.match(line):
            current, after_rule = None, True
            continue
        if UNITTEST_RAN_LINE_RE.match(line):
            current, after_rule = None, False
            continue
        if after_rule:
            after_rule = False
            match = UNITTEST_BLOCK_RE.match(line)
            if match:
                current = []
                key = (match.group("kind"), unittest_path(match.group("name"), match.group("id")), match.group("params"))
                blocks.setdefault(key, []).append(current)
                continue
        if current is not None:
            current.append(line)
    return blocks


def _pytest_blocks(lines: list[str]) -> dict[tuple[str, str], list[list[str]]]:
    """(FAILURES|ERRORS, block title) -> report blocks."""
    blocks: dict[tuple[str, str], list[list[str]]] = {}
    section: str | None = None
    current: list[str] | None = None
    for line in lines:
        match = PYTEST_SECTION_RE.match(line)
        if match and not line.startswith("_"):
            title = match.group("title")
            section = title if title in ("FAILURES", "ERRORS") else None
            current = None
            continue
        if section is None:
            continue
        match = PYTEST_BLOCK_RE.match(line)
        if match:
            current = []
            blocks.setdefault((section, match.group("title")), []).append(current)
            continue
        if current is not None:
            current.append(line)
    return blocks


def _pytest_types(block: list[str]) -> list[str]:
    types: list[str] = []
    for line in block:
        if PYTEST_CAPTURED_RE.match(line):
            break  # captured output is the test's own text, not the report
        match = PYTEST_LOCATION_RE.match(line)
        if match:
            types.append(match.group("type"))
    return types


def _pytest_title(nodeid: str) -> str | None:
    """The FAILURES block title of a node id: `f.py::C::t[p]` -> `C.t[p]`."""
    if ".py::" not in nodeid:
        return None
    rest = nodeid.split(".py::", 1)[1]
    name, bracket, param = rest.partition("[")
    return name.replace("::", ".") + bracket + param


def _libtest_texts(lines: list[str]) -> dict[str, list[list[str]]]:
    """test path -> failure texts (from `---- <path> stdout ----` and inline panics)."""
    texts: dict[str, list[list[str]]] = {}
    current: list[str] | None = None
    for index, line in enumerate(lines):
        match = LIBTEST_BLOCK_RE.match(line)
        if match:
            current = []
            texts.setdefault(match.group("path"), []).append(current)
            continue
        if current is not None and LIBTEST_BLOCK_END_RE.match(line):
            current = None
        if current is not None:
            current.append(line)
            continue
        match = LIBTEST_PANIC_RE.match(line)
        if match:
            tail = [line]
            for follow in lines[index + 1 : index + 6]:
                if not follow.strip() or TEST_LINE_RE.match(follow):
                    break
                tail.append(follow)
            texts.setdefault(match.group("path"), []).append(tail)
    return texts


def _short_types(types: list[str]) -> list[str]:
    return [t.rsplit(".", 1)[-1] for t in types]


def cap_report(lines: list[str]) -> str:
    """A failure report verbatim, capped at REPORT_CAP bytes (head and tail kept)."""
    data = "\n".join(lines).encode("utf-8", "replace")
    if len(data) <= REPORT_CAP:
        return data.decode("utf-8", "replace")
    head = data[:REPORT_HEAD].decode("utf-8", "ignore")
    tail = data[-REPORT_TAIL:].decode("utf-8", "ignore")
    return f"{head}\n[... rtg: {len(data) - REPORT_HEAD - REPORT_TAIL} bytes of the report elided ...]\n{tail}"


def _report_scan_lines(lines: list[str], runner: str) -> list[str]:
    """The lines of a failure report that are scanned for vacuous markers: not the
    Python source lines a traceback quotes (they show the test's code, not what
    happened)."""
    if runner not in ("unittest", "pytest"):
        return list(lines)
    out: list[str] = []
    frame_indent: int | None = None
    captured = False
    for line in lines:
        if runner == "pytest":
            if PYTEST_CAPTURED_RE.match(line):
                captured = True
            if not captured and (line.startswith(">") or line.startswith("    ")):
                continue
        match = PY_FRAME_RE.match(line)
        if match:
            frame_indent = len(match.group("indent"))
            continue
        if frame_indent is not None:
            indent = len(line) - len(line.lstrip(" "))
            if line.strip() and indent > frame_indent:
                continue  # the quoted source line and its caret line
            frame_indent = None
        out.append(line)
    return out


def vacuous_markers(lines: list[str], runner: str) -> list[str]:
    """Vacuous markers (module docstring) in a failure report."""
    text = NOT_RAISED_RE.sub(" ", "\n".join(_report_scan_lines(lines, runner)))
    return sorted({name for name, rx in VACUOUS_MARKERS if rx.search(text)})


def marker_lines(lines: list[str]) -> tuple[list[dict], list[dict]]:
    """(runner_markers, vacuous_lines) of a --plain run's output, each capped."""
    runner, vacuous = [], []
    for index, line in enumerate(lines):
        names = [name for name, rx in RUNNER_MARKERS if rx.search(line)]
        if TEST_LINE_RE.match(line):
            names.append("libtest result")
        if PYTEST_LINE_RE.match(line):
            names.append("pytest -v result")
        match = UNITTEST_LINE_RE.match(line)
        if match and unittest_status(match.group("status")) is not None:
            names.append("unittest -v result")
        if names and len(runner) < MARKER_LINES_CAP:
            runner.append({"line": index + 1, "text": line[:300], "markers": names})
        found = vacuous_markers([line], "check")
        if found and len(vacuous) < MARKER_LINES_CAP + 1:
            vacuous.append({"line": index + 1, "text": line[:300], "markers": found})
    return runner, vacuous


def _libtest_cause(texts: list[list[str]]) -> str:
    """LIBTEST RULE (module docstring): assertion / did-not-panic / panic / error-return / unknown."""
    panics: list[str] = []
    no_panic = error_return = False
    for text in texts:
        for index, line in enumerate(text):
            if LIBTEST_NO_PANIC_RE.search(line):
                no_panic = True
            if LIBTEST_ERROR_RETURN_RE.match(line):
                error_return = True
            if not LIBTEST_PANIC_RE.match(line):
                continue
            inline = LIBTEST_PANIC_INLINE_RE.match(line)
            if inline:
                panics.append(inline.group("msg"))
            else:
                follow = text[index + 1 : index + 2]
                panics.append(follow[0] if follow else "")
    if panics:
        return "assertion" if all(LIBTEST_ASSERTION_RE.match(p) for p in panics) and not no_panic else "panic"
    if no_panic and not error_return:
        return "did-not-panic"
    if error_return:
        return "error-return"
    return "unknown"


def classify_failures(lines: list[str], records: list[dict]) -> None:
    """Add `cause`, `exceptions`, `report` and `markers` to every FAILED record
    (see the module docstring)."""
    unittest_blocks = pytest_blocks = libtest_texts = None
    pytest_titles: dict[str, int] = {}
    for rec in records:
        if rec["status"] == "FAILED" and rec["runner"] == "pytest" and rec["raw"] == "FAILED":
            title = _pytest_title(rec["path"])
            if title is not None:
                pytest_titles[title] = pytest_titles.get(title, 0) + 1
    for rec in records:
        if rec["status"] != "FAILED":
            continue
        runner, raw = rec["runner"], rec["raw"]
        cause, types, report = "unknown", [], None
        if runner == "check":
            cause = "check-fail"
            report = ["FAIL: " + rec["path"]]
        elif runner == "unittest":
            if unittest_blocks is None:
                unittest_blocks = _unittest_blocks(lines)
            kind = {"FAIL": "FAIL", "ERROR": "ERROR", "unexpected success": "UNEXPECTED SUCCESS"}.get(raw)
            found = unittest_blocks.get((kind, rec["path"], rec["subtest"]), []) if kind else []
            if len(found) == 1:
                types = _traceback_types(found[0])
                report = found[0]
            if raw == "ERROR":
                cause = "error"
            elif raw == "unexpected success":
                cause = "unexpected-success"
            elif raw == "FAIL" and len(found) == 1 and types:
                cause = "assertion"
        elif runner == "pytest":
            if raw == "ERROR":
                cause = "error"
            else:
                if pytest_blocks is None:
                    pytest_blocks = _pytest_blocks(lines)
                title = _pytest_title(rec["path"])
                found = pytest_blocks.get(("FAILURES", title), []) if title else []
                if title and pytest_titles.get(title) == 1 and len(found) == 1:
                    report = found[0]
                    types = _pytest_types(found[0])
                    if types:
                        final = _short_types(types)[-1]
                        cause = {"AssertionError": "assertion", "Failed": "explicit-fail"}.get(final, "error")
        elif runner == "libtest":
            if libtest_texts is None:
                libtest_texts = _libtest_texts(lines)
            found = libtest_texts.get(rec["path"], [])
            if found:
                report = [line for text in found for line in text]
                cause = _libtest_cause(found)
        if cause in ("assertion", "explicit-fail") and any(t in VACUOUS_EXCEPTIONS for t in _short_types(types)[:-1]):
            cause = "assertion-after-error"
        markers = vacuous_markers(report, runner) if report is not None else []
        if cause in CHECK_FAILURE_CAUSES and markers:
            cause = "vacuous-report"
        rec["cause"] = cause
        rec["exceptions"] = types
        rec["report"] = cap_report(report) if report is not None else None
        rec["markers"] = markers


def expect_hits(name: str, path: str) -> bool:
    return path == name or path.endswith("::" + name) or (".py::" in name and path.endswith("/" + name))


def record_hits(name: str, rec: dict, plain: bool) -> bool:
    """Does result record `rec` report on --expect `name`? A --plain check label
    matches its exact PASS:/FAIL: line, and also a `FAIL: <label>: detail` line
    (a failure of that check can never count as its pass)."""
    if plain:
        return rec["path"] == name or (rec["raw"] == "FAIL" and rec["path"].startswith(name + ": "))
    return expect_hits(name, rec["path"])

FORWARDED_SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)


class UsageError(Exception):
    pass


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def default_label(cmd: list[str]) -> str:
    words: list[str] = []
    for token in cmd:
        if token.startswith("+"):
            continue
        base = token.rsplit("/", 1)[-1] if "/" in token else token
        slug = re.sub(r"[^A-Za-z0-9._]+", "-", base).strip("-.")
        if slug:
            words.append(slug)
    slug = "-".join(words)[:60].strip("-.")
    if not slug or not slug[0].isalnum():
        slug = "cmd-" + slug if slug else "cmd"
    digest = sha256_bytes("\0".join(cmd).encode("utf-8", "surrogateescape"))[:8]
    return f"{slug}-{digest}"


def parse_args(argv: list[str]) -> dict:
    if "--" not in argv:
        raise UsageError("missing `--` before the command")
    split = argv.index("--")
    opts, cmd = argv[:split], argv[split + 1 :]
    if not cmd or cmd[0] == "":
        raise UsageError("empty command after `--`")
    wp = None
    label = None
    expects: list[str] = []
    plain = False
    i = 0
    while i < len(opts):
        token = opts[i]
        name, eq, inline = token.partition("=")
        if name in ("--wp", "--label", "--expect"):
            if eq:
                value = inline
                i += 1
            else:
                if i + 1 >= len(opts):
                    raise UsageError(f"{name} needs a value")
                value = opts[i + 1]
                i += 2
            if name == "--wp":
                if wp is not None:
                    raise UsageError("--wp given twice")
                wp = value
            elif name == "--label":
                if label is not None:
                    raise UsageError("--label given twice")
                label = value
            else:
                expects.append(value)
            continue
        if token == "--plain":
            plain = True
            i += 1
            continue
        raise UsageError(f"unknown option {token!r}")
    if wp is None:
        raise UsageError("--wp is required")
    if not WP_RE.match(wp):
        raise UsageError(f"--wp {wp!r} must match {WP_RE.pattern}")
    if label is None:
        label = default_label(cmd)
    if not LABEL_RE.match(label):
        raise UsageError(f"--label {label!r} must match {LABEL_RE.pattern}")
    seen: list[str] = []
    for name in expects:
        if plain and not CHECK_LABEL_RE.match(name):
            raise UsageError(f"--plain --expect {name!r} is not a check label (printable text, no control "
                             "character, no leading or trailing blank, at most 400 characters)")
        if not plain and not EXPECT_RE.match(name):
            raise UsageError(f"--expect {name!r} is not a test path (segments joined by ::, optionally "
                             "<file>.py:: in front and a pytest [param] at the end)")
        if name not in seen:
            seen.append(name)
    return {"wp": wp, "label": label, "expects": seen, "plain": plain, "cmd": cmd}


def output_lines(text: str) -> list[str]:
    return [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]


def analyse(text: str, rc: int, plain: bool, expects: list[str]) -> dict:
    """Pure verdict function over the combined output and exit status."""

    lines = output_lines(text)
    reasons: list[str] = []
    passed = failed = ignored = 0
    if rc != 0:
        reasons.append(f"command exited with rc={rc}")

    # Counts (recorded in both modes; the verdict uses them only in default mode).
    unittest_ran = None
    unittest_ok = False
    for index, line in enumerate(lines):
        match = CARGO_SUMMARY_RE.search(line)
        if match:
            passed += int(match.group(1))
            failed += int(match.group(2) or 0)
            ignored += int(match.group(3) or 0)
            continue
        match = PYTEST_SUMMARY_RE.match(line.strip())
        if match:
            parts = {kind: int(count) for count, kind in PYTEST_PART_RE.findall(match.group("body"))}
            passed += parts.get("passed", 0)
            failed += parts.get("failed", 0) + parts.get("error", 0) + parts.get("errors", 0)
            ignored += parts.get("skipped", 0) + parts.get("deselected", 0)
            if not plain and (parts.get("error", 0) or parts.get("errors", 0)):
                reasons.append(f"pytest summary reports errors: {line.strip()!r}")
            continue
        match = UNITTEST_RAN_RE.match(line)
        if match:
            unittest_ran = int(match.group(1))
            continue
        if unittest_ran is not None:
            match = UNITTEST_OK_RE.match(line)
            if match:
                # Skipped and expected-failure tests executed nothing that
                # passed: `OK (skipped=5)` after `Ran 5 tests` is zero passes.
                skipped = sum(int(n) for _, n in UNITTEST_OK_SKIPPED_RE.findall(match.group("extra") or ""))
                executed = unittest_ran - skipped
                passed += max(executed, 0)
                ignored += skipped
                if executed >= 1:
                    unittest_ok = True
                unittest_ran = None
                continue
            if UNITTEST_FAILED_RE.match(line):
                counts = dict(UNITTEST_FAILED_COUNTS_RE.findall(line))
                bad = int(counts.get("failures", 0)) + int(counts.get("errors", 0))
                failed += bad
                passed += max(unittest_ran - bad - int(counts.get("skipped", 0)), 0)
                ignored += int(counts.get("skipped", 0))
                unittest_ran = None

    if plain:
        nonblank = [line for line in lines if line.strip()]
        final = nonblank[-1] if nonblank else None
        if final != "PASS":
            reasons.append(f"--plain: final non-blank line is not exactly PASS (got {final!r})")
    else:
        if any(CARGO_FAILED in line for line in lines):
            reasons.append("output contains `test result: FAILED`")
        if any(RUSTC_ERROR in line for line in lines):
            reasons.append("output contains `error[`")
        n_failed = [line for line in lines if N_FAILED_RE.search(line)]
        if n_failed:
            reasons.append(f"output reports failed tests: {n_failed[0].strip()!r}")
        unit_failed = [line for line in lines if UNITTEST_FAILED_RE.match(line)]
        if unit_failed:
            reasons.append(f"unittest summary reports failures: {unit_failed[0]!r}")
        evidence = (
            any(CARGO_OK_RE.search(line) for line in lines)
            or any(N_PASSED_RE.search(line) for line in lines)
            or unittest_ok
        )
        if not evidence:
            reasons.append(
                "no nonzero pass evidence (`test result: ok. [1-9]`, `N passed`, or unittest `Ran N tests` + `OK`"
                " with at least one test neither skipped nor an expected failure)"
            )

    records = result_records(lines, plain)
    statuses: dict[str, str] = {}
    matches: dict[str, list[str]] = {}
    details: dict[str, list[dict]] = {}
    hit_records = {name: [rec for rec in records if record_hits(name, rec, plain)] for name in expects}
    classify_failures(lines, [rec for recs in hit_records.values() for rec in recs])
    for name in expects:
        hits = [(rec["path"], rec["status"]) for rec in hit_records[name]]
        details[name] = hit_records[name]
        matches[name] = [f"{path} ... {status}" for path, status in hits]
        if not hits:
            status = "missing"
        elif any(status == "FAILED" for _, status in hits):
            status = "FAILED"
        elif len(hits) == 1 and hits[0][1] == "ok":
            status = "ok"
        elif all(status == "ignored" for _, status in hits):
            status = "ignored"
        elif all(status == "unparsed" for _, status in hits):
            status = "unparsed"
        else:
            status = f"ambiguous:{len(hits)}"
        statuses[name] = status
        if status != "ok":
            hint = " (unittest: run with -b so test output cannot split the result line)" if status == "unparsed" else ""
            need = "exactly one `PASS: <label>` line and no `FAIL: <label>` line" if plain else "exactly one passing result line"
            reasons.append(f"--expect {name}: {status} (needs {need}){hint}")

    runner_markers = vacuous_lines = None
    if plain:
        # Recorded, never part of the plain verdict (module docstring: --plain).
        runner_markers, vacuous_lines = marker_lines(lines)
    return {
        "passed": passed,
        "failed": failed,
        "ignored": ignored,
        "expects": statuses,
        "expect_matches": matches,
        "expect_results": details,
        "runner_markers": runner_markers,
        "vacuous_lines": vacuous_lines,
        "reasons": reasons,
        "verdict": "PASS" if not reasons else "FAIL",
    }


def git_source(cwd: str) -> dict:
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", LC_ALL="C")

    def git(*args: str) -> str | None:
        try:
            proc = subprocess.run(
                ["git", "--no-optional-locks", *args],
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=120,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0:
            return None
        return proc.stdout.decode("utf-8", "replace")

    head = git("rev-parse", "--verify", "HEAD")
    if head is None:
        return {"git_head": None, "dirty": None, "toplevel": None}
    top = git("rev-parse", "--show-toplevel")
    status = git("status", "--porcelain=v1", "--untracked-files=normal")
    return {
        "git_head": head.strip(),
        "dirty": None if status is None else bool(status.strip()),
        "toplevel": None if top is None else top.strip(),
    }


def write_json_atomic(path: Path, payload: dict) -> None:
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    umask = os.umask(0)
    os.umask(umask)
    try:
        os.fchmod(fd, 0o666 & ~umask)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def run_gate(args: dict) -> int:
    ml = os.environ.get("ML", "")
    if not ml:
        raise UsageError("ML is not set (source $ML/env.sh first)")
    ml_dir = Path(ml)
    if not ml_dir.is_dir():
        raise UsageError(f"ML={ml} is not a directory")
    out_dir = ml_dir / args["wp"]
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / f"{args['label']}.log"
    rc_path = out_dir / f"{args['label']}.rc.json"
    try:
        rc_path.unlink()
    except FileNotFoundError:
        pass

    cwd = os.getcwd()
    source = git_source(cwd)
    received: list[int] = []
    child: list[subprocess.Popen] = []

    def forward(signum, _frame):
        received.append(signum)
        if child and child[0].poll() is None:
            try:
                child[0].send_signal(signum)
            except ProcessLookupError:
                pass

    previous = {sig: signal.signal(sig, forward) for sig in FORWARDED_SIGNALS}
    started = utc_now()
    t0 = time.monotonic()
    captured = bytearray()
    echo = True
    with open(log_path, "wb") as log:
        try:
            proc = subprocess.Popen(
                args["cmd"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
        except OSError as exc:
            message = f"rtg: cannot execute {args['cmd'][0]!r}: {exc}\n".encode()
            log.write(message)
            captured += message
            sys.stderr.buffer.write(message)
            rc = 127 if isinstance(exc, FileNotFoundError) else 126
            proc = None
        if proc is not None:
            child.append(proc)
            fd = proc.stdout.fileno()
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                log.write(chunk)
                log.flush()
                captured += chunk
                if echo:
                    try:
                        sys.stdout.buffer.write(chunk)
                        sys.stdout.buffer.flush()
                    except (BrokenPipeError, OSError):
                        echo = False
            proc.stdout.close()
            raw_rc = proc.wait()
            rc = raw_rc if raw_rc >= 0 else 128 - raw_rc
    finished = utc_now()
    duration = round(time.monotonic() - t0, 3)
    for sig, handler in previous.items():
        signal.signal(sig, handler)

    result = analyse(bytes(captured).decode("utf-8", "replace"), rc, args["plain"], args["expects"])
    reasons = list(result["reasons"])
    for signum in dict.fromkeys(received):
        reasons.append(f"rtg interrupted by {signal.Signals(signum).name}")
    verdict = "PASS" if not reasons else "FAIL"
    payload = {
        "schema": SCHEMA,
        "wp": args["wp"],
        "label": args["label"],
        "cmd": args["cmd"],
        "cwd": cwd,
        "plain": args["plain"],
        "rc": rc,
        "started": started,
        "finished": finished,
        "duration_s": duration,
        "passed": result["passed"],
        "failed": result["failed"],
        "ignored": result["ignored"],
        "expects": result["expects"],
        "expect_matches": result["expect_matches"],
        "expect_results": result["expect_results"],
        "runner_markers": result["runner_markers"],
        "vacuous_lines": result["vacuous_lines"],
        "verdict": verdict,
        "reasons": reasons,
        "source": source,
        "log": str(log_path),
        "log_sha256": sha256_bytes(bytes(captured)),
        "tool_sha256": sha256_bytes(TOOL.read_bytes()),
    }
    write_json_atomic(rc_path, payload)
    summary = f"rtg: {args['wp']}/{args['label']}: {verdict} rc={rc} passed={result['passed']} failed={result['failed']}"
    if reasons:
        summary += " | " + "; ".join(reasons)
    print(summary, file=sys.stderr, flush=True)
    return 0 if verdict == "PASS" else 1


# --------------------------------------------------------------------------
# Self-test: every claimed failure mode, driven through the real CLI.
# --------------------------------------------------------------------------

CARGO_OK_1 = "running 1 test\ntest tests::alpha ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
PANIC_HOOK = (
    "running 1 test\n"
    "test tests::panic_hook_chains_all_platform_teardowns ... ok\n\n"
    "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 41 filtered out; finished in 0.01s\n"
)


def _selftest_cases() -> list[dict]:
    two_leaf = (
        "running 2 tests\ntest a::foo ... ok\ntest b::foo ... ok\n\n"
        "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
    )
    return [
        # --- positive controls -------------------------------------------------
        {"name": "cargo-pass", "out": CARGO_OK_1, "rc": 0, "verdict": "PASS", "passed": 1, "runner_markers": None},
        {"name": "expect-leaf-exact", "out": PANIC_HOOK, "rc": 0, "opts": ["--expect", "panic_hook_chains_all_platform_teardowns"], "verdict": "PASS"},
        {"name": "expect-full-path", "out": PANIC_HOOK, "rc": 0, "opts": ["--expect", "tests::panic_hook_chains_all_platform_teardowns"], "verdict": "PASS"},
        {"name": "expect-qualified-disambiguates", "out": two_leaf, "rc": 0, "opts": ["--expect", "a::foo"], "verdict": "PASS"},
        {"name": "expect-should-panic-and-timing", "out": "test x::boom - should panic ... ok\ntest x::slow ... ok <0.003s>\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n", "rc": 0, "opts": ["--expect", "boom", "--expect", "x::slow"], "verdict": "PASS"},
        {"name": "plain-pass", "out": "checking...\n12 checks ok\nPASS\n\n", "rc": 0, "opts": ["--plain"], "verdict": "PASS",
         "runner_markers": [], "vacuous_lines": []},
        {"name": "plain-ignores-fixture-markers", "out": "fixture: test result: FAILED\nerror[E0001]\nPASS\n", "rc": 0, "opts": ["--plain"], "verdict": "PASS"},
        {"name": "unittest-pass", "out": "...\n----------------------------------------------------------------------\nRan 3 tests in 0.004s\n\nOK\n", "rc": 0, "verdict": "PASS", "passed": 3},
        {"name": "unittest-pass-skipped", "out": "Ran 3 tests in 0.004s\n\nOK (skipped=1)\n", "rc": 0, "verdict": "PASS", "passed": 2},
        {"name": "unittest-pass-skipped-and-xfail", "out": "Ran 4 tests in 0.004s\n\nOK (skipped=2, expected failures=1)\n", "rc": 0, "verdict": "PASS", "passed": 1},
        {"name": "cargo-pass-short-summary", "out": "test t::a ... ok\ntest result: ok. 2 passed;\n", "rc": 0, "verdict": "PASS", "passed": 2},
        {"name": "pytest-pass", "out": "....\n5 passed in 0.12s\n", "rc": 0, "verdict": "PASS", "passed": 5},
        {"name": "pytest-pass-banner", "out": "============ 7 passed, 1 skipped in 1.02s ============\n", "rc": 0, "verdict": "PASS", "passed": 7},
        # --- failure modes -----------------------------------------------------
        {"name": "rc-nonzero", "out": CARGO_OK_1, "rc": 3, "verdict": "FAIL", "reason": "rc=3"},
        {"name": "rc-2-is-not-a-usage-error", "out": CARGO_OK_1, "rc": 2, "verdict": "FAIL", "reason": "rc=2"},
        {"name": "test-result-failed", "out": "test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\ntest result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n", "rc": 0, "verdict": "FAIL", "reason": "test result: FAILED"},
        {"name": "rustc-error", "out": "error[E0425]: cannot find value `x` in this scope\n" + CARGO_OK_1, "rc": 0, "verdict": "FAIL", "reason": "error["},
        {"name": "n-failed", "out": CARGO_OK_1 + "summary: 2 failed\n", "rc": 0, "verdict": "FAIL", "reason": "failed tests"},
        {"name": "n-failed-line-start", "out": "1 failed, 4 passed in 0.20s\n", "rc": 0, "verdict": "FAIL", "reason": "failed tests"},
        {"name": "zero-passed", "out": "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 12 filtered out; finished in 0.00s\n", "rc": 0, "verdict": "FAIL", "reason": "no nonzero pass evidence"},
        {"name": "no-output", "out": "", "rc": 0, "verdict": "FAIL", "reason": "no nonzero pass evidence"},
        {"name": "passed-substring-is-not-evidence", "out": "check_v2 passed\nstep 1.2 passed\n", "rc": 0, "verdict": "FAIL", "reason": "no nonzero pass evidence"},
        {"name": "expect-panic-hook-collision", "out": PANIC_HOOK, "rc": 0, "opts": ["--expect", "panic_hook"], "verdict": "FAIL", "reason": "--expect panic_hook: missing", "expects": {"panic_hook": "missing"}},
        {"name": "expect-inner-substring", "out": PANIC_HOOK, "rc": 0, "opts": ["--expect", "hook_chains_all_platform_teardowns"], "verdict": "FAIL", "reason": "missing"},
        {"name": "expect-path-suffix-not-segment", "out": PANIC_HOOK, "rc": 0, "opts": ["--expect", "sts::panic_hook_chains_all_platform_teardowns"], "verdict": "FAIL", "reason": "missing"},
        {"name": "expect-duplicate-report", "out": "test tests::alpha ... ok\n" + CARGO_OK_1, "rc": 0, "opts": ["--expect", "tests::alpha"], "verdict": "FAIL", "reason": "ambiguous:2"},
        {"name": "expect-two-leaves", "out": two_leaf, "rc": 0, "opts": ["--expect", "foo"], "verdict": "FAIL", "reason": "ambiguous:2"},
        {"name": "expect-failed", "out": "test m::beta ... FAILED\n" + CARGO_OK_1, "rc": 0, "opts": ["--expect", "beta"], "verdict": "FAIL", "reason": "--expect beta: FAILED"},
        {"name": "expect-ignored", "out": "test m::gamma ... ignored, needs hardware\n" + CARGO_OK_1, "rc": 0, "opts": ["--expect", "gamma"], "verdict": "FAIL", "reason": "--expect gamma: ignored"},
        {"name": "expect-one-missing-of-two", "out": CARGO_OK_1, "rc": 0, "opts": ["--expect", "alpha", "--expect", "delta"], "verdict": "FAIL", "reason": "--expect delta: missing", "expects": {"alpha": "ok", "delta": "missing"}},
        {"name": "plain-rc-nonzero", "out": "PASS\n", "rc": 1, "opts": ["--plain"], "verdict": "FAIL", "reason": "rc=1"},
        {"name": "plain-not-final", "out": "PASS\nmore output\n", "rc": 0, "opts": ["--plain"], "verdict": "FAIL", "reason": "final non-blank line"},
        {"name": "plain-not-exact", "out": "PASS \n", "rc": 0, "opts": ["--plain"], "verdict": "FAIL", "reason": "final non-blank line"},
        {"name": "plain-passed-word", "out": "PASSED\n", "rc": 0, "opts": ["--plain"], "verdict": "FAIL", "reason": "final non-blank line"},
        {"name": "plain-ignores-cargo-evidence", "out": CARGO_OK_1, "rc": 0, "opts": ["--plain"], "verdict": "FAIL", "reason": "final non-blank line"},
        {"name": "unittest-ran-zero", "out": "Ran 0 tests in 0.000s\n\nOK\n", "rc": 0, "verdict": "FAIL", "reason": "no nonzero pass evidence"},
        # Every test skipped (e.g. the AM2 weak-ECC NAND guards without gcc on PATH):
        # rc 0 and `OK`, but nothing executed.
        {"name": "unittest-all-skipped", "out": "sssss\n----------------------------------------------------------------------\nRan 5 tests in 0.001s\n\nOK (skipped=5)\n", "rc": 0, "verdict": "FAIL", "reason": "no nonzero pass evidence", "passed": 0},
        {"name": "unittest-all-expected-failures", "out": "Ran 2 tests in 0.001s\n\nOK (expected failures=2)\n", "rc": 0, "verdict": "FAIL", "reason": "no nonzero pass evidence", "passed": 0},
        {"name": "unittest-skipped-plus-xfail-is-zero", "out": "Ran 3 tests in 0.001s\n\nOK (skipped=2, expected failures=1)\n", "rc": 0, "verdict": "FAIL", "reason": "no nonzero pass evidence", "passed": 0},
        {"name": "pytest-all-skipped", "out": "sss\n3 skipped in 0.01s\n", "rc": 0, "verdict": "FAIL", "reason": "no nonzero pass evidence", "passed": 0},
        {"name": "unittest-failed-masked-rc", "out": "Ran 3 tests in 0.010s\n\nFAILED (failures=1)\n", "rc": 0, "verdict": "FAIL", "reason": "unittest summary reports failures"},
        {"name": "pytest-errors-masked-rc", "out": "4 passed, 1 error in 0.20s\n", "rc": 0, "verdict": "FAIL", "reason": "pytest summary reports errors"},
        # --- --expect over pytest -v and unittest -v result lines ---------------
        {"name": "pytest-expect-leaf", "out": PYTEST_V, "rc": 0, "opts": ["--expect", "test_a"], "verdict": "PASS"},
        {"name": "pytest-expect-class", "out": PYTEST_V, "rc": 0, "opts": ["--expect", "TestC::test_m"], "verdict": "PASS"},
        {"name": "pytest-expect-nodeid", "out": PYTEST_V, "rc": 0, "opts": ["--expect", "tests/test_tb.py::test_a"], "verdict": "PASS"},
        {"name": "pytest-expect-nodeid-suffix", "out": PYTEST_V.replace("tests/", "projects/dcent-toolbox/tests/"), "rc": 0,
         "opts": ["--expect", "tests/test_tb.py::test_a"], "verdict": "PASS"},
        {"name": "pytest-expect-param", "out": PYTEST_V, "rc": 0, "opts": ["--expect", "test_p[1]"], "verdict": "PASS"},
        {"name": "pytest-expect-param-bare-is-missing", "out": PYTEST_V, "rc": 0, "opts": ["--expect", "test_p"],
         "verdict": "FAIL", "reason": "--expect test_p: missing"},
        {"name": "pytest-expect-file-substring", "out": PYTEST_V, "rc": 0, "opts": ["--expect", "s/test_tb.py::test_a"],
         "verdict": "FAIL", "reason": "missing"},
        {"name": "pytest-expect-failed", "out": "tests/test_tb.py::test_b FAILED   [ 50%]\n" + PYTEST_V, "rc": 0,
         "opts": ["--expect", "test_b"], "verdict": "FAIL", "reason": "--expect test_b: FAILED", "expects": {"test_b": "FAILED"}},
        {"name": "pytest-expect-teardown-error", "out": "tests/test_tb.py::test_t PASSED   [ 50%]\ntests/test_tb.py::test_t ERROR    [ 50%]\n" + PYTEST_V,
         "rc": 0, "opts": ["--expect", "test_t"], "verdict": "FAIL", "reason": "--expect test_t: FAILED"},
        {"name": "pytest-expect-skipped", "out": "tests/test_tb.py::test_s SKIPPED (needs hw)   [ 50%]\n" + PYTEST_V, "rc": 0,
         "opts": ["--expect", "test_s"], "verdict": "FAIL", "reason": "--expect test_s: ignored"},
        {"name": "pytest-expect-xfail-xpass", "out": "x.py::test_xf XFAIL   [ 50%]\nx.py::test_xp XPASS   [ 60%]\n" + PYTEST_V, "rc": 0,
         "opts": ["--expect", "test_xf", "--expect", "test_xp"], "verdict": "FAIL", "reason": "--expect test_xp: ignored",
         "expects": {"test_xf": "ignored", "test_xp": "ignored"}},
        {"name": "pytest-summary-line-is-not-a-result", "out": "FAILED tests/test_tb.py::test_z - assert 0\n" + PYTEST_V, "rc": 0,
         "opts": ["--expect", "test_z"], "verdict": "FAIL", "reason": "--expect test_z: missing"},
        {"name": "unittest-expect-ok", "out": UNITTEST_V, "rc": 0, "opts": ["--expect", "T::test_ok"], "verdict": "PASS", "passed": 2},
        {"name": "unittest-expect-module-path", "out": UNITTEST_V, "rc": 0, "opts": ["--expect", "test_mod::T::test_ok"], "verdict": "PASS"},
        {"name": "unittest-expect-docstring", "out": UNITTEST_V, "rc": 0, "opts": ["--expect", "test_doc"], "verdict": "PASS"},
        {"name": "unittest-expect-old-id-format", "out": "test_ok (test_mod.T) ... ok\n\nRan 1 test in 0.001s\n\nOK\n", "rc": 0,
         "opts": ["--expect", "T::test_ok"], "verdict": "PASS"},
        {"name": "unittest-expect-fail", "out": "test_bad (__main__.T.test_bad) ... FAIL\n" + UNITTEST_V, "rc": 0,
         "opts": ["--expect", "test_bad"], "verdict": "FAIL", "reason": "--expect test_bad: FAILED", "expects": {"test_bad": "FAILED"}},
        {"name": "unittest-expect-error", "out": "test_bad (__main__.T.test_bad) ... ERROR\n" + UNITTEST_V, "rc": 0,
         "opts": ["--expect", "test_bad"], "verdict": "FAIL", "reason": "--expect test_bad: FAILED"},
        {"name": "unittest-expect-subtest-fail", "out": "test_sub (__main__.T.test_sub) ... \n  test_sub (__main__.T.test_sub) (i=1) ... FAIL\n" + UNITTEST_V,
         "rc": 0, "opts": ["--expect", "test_sub"], "verdict": "FAIL", "reason": "--expect test_sub: FAILED"},
        {"name": "unittest-expect-unexpected-success", "out": "test_x (__main__.T.test_x) ... unexpected success\n" + UNITTEST_V,
         "rc": 0, "opts": ["--expect", "test_x"], "verdict": "FAIL", "reason": "--expect test_x: FAILED"},
        {"name": "unittest-expect-skipped", "out": "test_s (__main__.T.test_s) ... skipped 'no hw'\ntest_e (__main__.T.test_e) ... expected failure\n" + UNITTEST_V,
         "rc": 0, "opts": ["--expect", "test_s", "--expect", "test_e"], "verdict": "FAIL", "reason": "--expect test_s: ignored",
         "expects": {"test_s": "ignored", "test_e": "ignored"}},
        {"name": "unittest-expect-interleaved-output", "out": "test_x (__main__.T.test_x) ... hello from the test\nok\n" + UNITTEST_V,
         "rc": 0, "opts": ["--expect", "test_x"], "verdict": "FAIL", "reason": "--expect test_x: unparsed", "expects": {"test_x": "unparsed"}},
        {"name": "unittest-expect-substring", "out": UNITTEST_V, "rc": 0, "opts": ["--expect", "est_ok"], "verdict": "FAIL", "reason": "missing"},
        {"name": "unittest-expect-docstring-interleaved", "out": "test_d (__main__.T.test_d)\nDoc line. ... printed by the test\nok\n" + UNITTEST_V,
         "rc": 0, "opts": ["--expect", "test_d"], "verdict": "FAIL", "reason": "--expect test_d: unparsed"},
        {"name": "pytest-prefixed-line-is-not-a-result", "out": "log: tests/test_tb.py::test_q PASSED\n" + PYTEST_V, "rc": 0,
         "opts": ["--expect", "test_q"], "verdict": "FAIL", "reason": "--expect test_q: missing"},
        # --- failure causes (expect_results), from real Python 3.14 / pytest 9 / cargo 1.90 output ---
        {"name": "cause-unittest", "out": UNITTEST_FAILS, "rc": 1, "verdict": "FAIL", "reason": "--expect test_err: FAILED",
         "opts": ["--expect", "test_fail", "--expect", "test_err", "--expect", "test_explicit", "--expect", "test_sub",
                  "--expect", "test_doc", "--expect", "test_xs", "--expect", "test_ok"],
         "causes": {"test_fail": ["assertion"], "test_err": ["error"], "test_explicit": ["assertion-after-error"],
                    "test_sub": ["assertion", "error"], "test_doc": ["assertion"], "test_xs": ["unexpected-success"],
                    "test_ok": [None]},
         "exceptions": {"test_err": [["ImportError"]], "test_explicit": [["FileNotFoundError", "AssertionError"]]}},
        {"name": "cause-pytest", "out": PYTEST_FAILS, "rc": 1, "verdict": "FAIL", "reason": "--expect test_fnf: FAILED",
         "opts": ["--expect", "test_assert", "--expect", "test_fnf", "--expect", "test_fail", "--expect", "test_chain",
                  "--expect", "test_attr", "--expect", "test_missing_fixture", "--expect", "TestC::test_m", "--expect", "test_p[2]",
                  "--expect", "test_raises"],
         "causes": {"test_assert": ["assertion"], "test_fnf": ["error"], "test_fail": ["explicit-fail"],
                    "test_chain": ["assertion-after-error"], "test_attr": ["error"], "test_missing_fixture": ["error"],
                    "TestC::test_m": ["assertion"], "test_p[2]": ["assertion"], "test_raises": ["explicit-fail"]},
         "exceptions": {"test_chain": [["FileNotFoundError", "Failed"]], "test_attr": [["AttributeError"]]}},
        {"name": "cause-pytest-captured-output-is-not-the-report",
         "out": "t.py::test_c FAILED [100%]\n\n" + "=" * 20 + " FAILURES " + "=" * 20 + "\n" + "_" * 10 + " test_c " + "_" * 10 + "\n\n"
                ">       open('fixture.json')\nE       FileNotFoundError: [Errno 2] No such file\n\nt.py:3: FileNotFoundError\n"
                + "-" * 10 + " Captured stdout call " + "-" * 10 + "\nt.py:9: AssertionError\n" + "=" * 10 + " 1 failed in 0.01s " + "=" * 10 + "\n",
         "rc": 1, "opts": ["--expect", "test_c"], "verdict": "FAIL", "reason": "FAILED", "causes": {"test_c": ["error"]}},
        {"name": "cause-pytest-tb-short-is-unknown",
         "out": "t.py::test_s FAILED [100%]\n\n" + "=" * 20 + " FAILURES " + "=" * 20 + "\n" + "_" * 10 + " test_s " + "_" * 10 + "\n"
                "t.py:2: in test_s\n    assert 1 == 2\nE   assert 1 == 2\n" + "=" * 10 + " 1 failed in 0.01s " + "=" * 10 + "\n",
         "rc": 1, "opts": ["--expect", "test_s"], "verdict": "FAIL", "reason": "FAILED", "causes": {"test_s": ["unknown"]}},
        {"name": "cause-pytest-same-title-is-unknown",
         "out": "a/test_x.py::test_t FAILED [ 50%]\nb/test_x.py::test_t FAILED [100%]\n\n" + "=" * 20 + " FAILURES " + "=" * 20 + "\n"
                + "_" * 10 + " test_t " + "_" * 10 + "\n\na/test_x.py:2: AssertionError\n" + "_" * 10 + " test_t " + "_" * 10
                + "\n\nb/test_x.py:2: ImportError\n" + "=" * 10 + " 2 failed in 0.01s " + "=" * 10 + "\n",
         "rc": 1, "opts": ["--expect", "a/test_x.py::test_t"], "verdict": "FAIL", "reason": "FAILED", "causes": {"a/test_x.py::test_t": ["unknown"]}},
        {"name": "cause-libtest", "out": LIBTEST_FAILS, "rc": 101, "verdict": "FAIL", "reason": "--expect assert_fails: FAILED",
         "opts": ["--expect", "assert_fails", "--expect", "unwrap_notfound", "--expect", "err_notfound",
                  "--expect", "should_panic_missing", "--expect", "prints_but_asserts"],
         "causes": {"assert_fails": ["assertion"], "unwrap_notfound": ["panic"], "err_notfound": ["error-return"],
                    "should_panic_missing": ["did-not-panic"], "prints_but_asserts": ["vacuous-report"]},
         "markers": {"assert_fails": [[]], "unwrap_notfound": [["No such file or directory", "io NotFound"]],
                     "prints_but_asserts": [["No such file or directory"]]},
         "report_contains": {"assert_fails": "assertion `left == right` failed\n  left: 500\n right: 100"}},
        # LIBTEST RULE: red only for assertion panics and a should_panic test that did not panic.
        {"name": "cause-libtest-rule", "out": LIBTEST_190, "rc": 101, "verdict": "FAIL", "reason": "FAILED",
         "opts": ["--expect", "assert_plain", "--expect", "assert_custom", "--expect", "assert_ne_fails", "--expect", "assert_eq_msg",
                  "--expect", "unwrap_none", "--expect", "explicit_panic", "--expect", "expect_err", "--expect", "should_panic_missing",
                  "--expect", "err_return", "--expect", "asserts_after_print", "--expect", "inline_assert", "--expect", "inline_panic"],
         "causes": {"assert_plain": ["assertion"], "assert_custom": ["panic"], "assert_ne_fails": ["assertion"],
                    "assert_eq_msg": ["assertion"], "unwrap_none": ["panic"], "explicit_panic": ["panic"], "expect_err": ["panic"],
                    "should_panic_missing": ["did-not-panic"], "err_return": ["error-return"],
                    "asserts_after_print": ["vacuous-report"], "inline_assert": ["assertion"], "inline_panic": ["panic"]},
         "markers": {"asserts_after_print": [["No such file or directory"]], "assert_plain": [[]]},
         "report_contains": {"should_panic_missing": "note: test did not panic as expected at src/lib.rs:21:8"}},
        {"name": "cause-libtest-report-capped", "out": "test big::t ... FAILED\n\nfailures:\n\n---- big::t stdout ----\n"
                + "".join(f"log line {i:05d} " + "x" * 60 + "\n" for i in range(600))
                + "\nthread 'big::t' panicked at src/lib.rs:1:1:\nassertion failed: done\n\nfailures:\n    big::t\n\n"
                + "test result: FAILED. 0 passed; 1 failed; 0 ignored;\n", "rc": 101, "verdict": "FAIL", "reason": "FAILED",
         "opts": ["--expect", "big::t"], "causes": {"big::t": ["assertion"]},
         "report_contains": {"big::t": "bytes of the report elided ...]"}, "report_max": 16600},
        # Vacuous markers in Python failure reports (real Python 3.14 unittest -v / pytest 9 -v output).
        {"name": "cause-unittest-markers", "out": UNITTEST_MARKERS, "rc": 1, "verdict": "FAIL", "reason": "FAILED",
         "opts": ["--expect", "test_mnf_chain", "--expect", "test_attr_chain", "--expect", "test_child_attr", "--expect", "test_child_sh",
                  "--expect", "test_not_raised", "--expect", "test_plain_fail"],
         "causes": {"test_mnf_chain": ["assertion-after-error"], "test_attr_chain": ["assertion-after-error"],
                    "test_child_attr": ["vacuous-report"], "test_child_sh": ["vacuous-report"], "test_not_raised": ["assertion"],
                    "test_plain_fail": ["assertion"]},
         "exceptions": {"test_mnf_chain": [["ModuleNotFoundError", "AssertionError"]], "test_attr_chain": [["AttributeError", "AssertionError"]]},
         "markers": {"test_child_attr": [["AttributeError", "has no attribute"]], "test_child_sh": [["not found"]],
                     "test_not_raised": [[]], "test_plain_fail": [[]]},
         "report_contains": {"test_child_sh": "AssertionError: 127 != 0 : sh: 1: verify_membership: not found"}},
        {"name": "cause-pytest-markers", "out": PYTEST_MARKERS, "rc": 1, "verdict": "FAIL", "reason": "FAILED",
         "opts": ["--expect", "test_child_import", "--expect", "test_raises_fnf", "--expect", "test_plain"],
         "causes": {"test_child_import": ["vacuous-report"], "test_raises_fnf": ["explicit-fail"], "test_plain": ["assertion"]},
         "markers": {"test_child_import": [["ImportError", "cannot import name"]], "test_raises_fnf": [[]], "test_plain": [[]]}},
        {"name": "cause-libtest-no-report-is-unknown", "out": "test a::b ... FAILED\n" + CARGO_OK_1, "rc": 0,
         "opts": ["--expect", "a::b"], "verdict": "FAIL", "reason": "FAILED", "causes": {"a::b": ["unknown"]}},
        {"name": "cause-unittest-no-report-is-unknown", "out": "test_x (m.T.test_x) ... FAIL\n" + UNITTEST_V, "rc": 0,
         "opts": ["--expect", "test_x"], "verdict": "FAIL", "reason": "FAILED", "causes": {"test_x": ["unknown"]}},
        # --- --plain check labels -------------------------------------------------
        {"name": "plain-label-ok", "out": "PASS: alpha check (x=1)\nPASS: beta\nchecks done\nPASS\n", "rc": 0,
         "opts": ["--plain", "--expect", "alpha check (x=1)"], "verdict": "PASS", "expects": {"alpha check (x=1)": "ok"},
         "causes": {"alpha check (x=1)": [None]}},
        {"name": "plain-label-failed", "out": "FAIL: alpha check (x=1)\nPASS: beta\nPASS\n", "rc": 0,
         "opts": ["--plain", "--expect", "alpha check (x=1)"], "verdict": "FAIL", "reason": "--expect alpha check (x=1): FAILED",
         "causes": {"alpha check (x=1)": ["check-fail"]}},
        {"name": "plain-label-fail-with-detail-counts", "out": "PASS: alpha\nFAIL: alpha: drift in x.rs\nPASS\n", "rc": 0,
         "opts": ["--plain", "--expect", "alpha"], "verdict": "FAIL", "reason": "--expect alpha: FAILED"},
        {"name": "plain-label-twice", "out": "PASS: alpha\nPASS: alpha\nPASS\n", "rc": 0,
         "opts": ["--plain", "--expect", "alpha"], "verdict": "FAIL", "reason": "--expect alpha: ambiguous:2"},
        {"name": "plain-label-missing", "out": "PASS: alphabet\nPASS: x alpha\nPASS\n", "rc": 0,
         "opts": ["--plain", "--expect", "alpha"], "verdict": "FAIL", "reason": "--expect alpha: missing"},
        {"name": "plain-label-ignores-runner-lines", "out": "test m::alpha ... ok\ntest result: ok. 1 passed;\nPASS\n", "rc": 0,
         "opts": ["--plain", "--expect", "alpha"], "verdict": "FAIL", "reason": "--expect alpha: missing",
         "runner_markers": ["test m::alpha ... ok", "test result: ok. 1 passed;"]},
        # --plain records test-runner output (never part of the plain verdict; red-on-base refuses it).
        {"name": "plain-runner-markers", "out": PLAIN_RUNNER, "rc": 0, "opts": ["--plain"], "verdict": "PASS",
         "runner_markers": PLAIN_RUNNER_MARKED,
         "vacuous_lines": ["note: grep: new.sh: No such file or directory"]},
        {"name": "plain-wrapper-label", "out": "test other::mul ... FAILED\ntest add::weak ... ok\ntest result: FAILED. 1 passed; 1 failed; 0 ignored;\n"
                "FAIL: add::weak detects the add bug\nFAIL\n", "rc": 0, "opts": ["--plain", "--expect", "add::weak detects the add bug"],
         "verdict": "FAIL", "reason": "--expect add::weak detects the add bug: FAILED",
         "runner_markers": ["test other::mul ... FAILED", "test add::weak ... ok", "test result: FAILED. 1 passed; 1 failed; 0 ignored;"],
         "vacuous_lines": []},
    ]


PYTEST_V = (
    "collecting ... collected 4 items\n\n"
    "tests/test_tb.py::test_a PASSED                                          [ 25%]\n"
    "tests/test_tb.py::TestC::test_m PASSED                                   [ 50%]\n"
    "tests/test_tb.py::test_p[1] PASSED                                       [ 75%]\n"
    "tests/test_tb.py::test_p[2] PASSED                                       [100%]\n\n"
    "============================== 4 passed in 0.02s ===============================\n"
)
UNITTEST_V = (
    "test_doc (test_mod.T.test_doc)\nDocstring line one. ... ok\n"
    "test_ok (test_mod.T.test_ok) ... ok\n\n"
    "----------------------------------------------------------------------\n"
    "Ran 2 tests in 0.001s\n\nOK\n"
)
# Trimmed real outputs (Python 3.14 unittest -v, pytest 9 -v, cargo 1.90 libtest).
_EQ = "=" * 70 + "\n"
_DASH = "-" * 70 + "\n"
UNITTEST_FAILS = (
    "test_doc (__main__.T.test_doc)\nDoc line. ... FAIL\n"
    "test_err (__main__.T.test_err) ... ERROR\n"
    "test_explicit (__main__.T.test_explicit) ... FAIL\n"
    "test_fail (__main__.T.test_fail) ... FAIL\n"
    "test_ok (__main__.T.test_ok) ... ok\n"
    "test_sub (__main__.T.test_sub) ... \n"
    "  test_sub (__main__.T.test_sub) (i=1) ... FAIL\n"
    "  test_sub (__main__.T.test_sub) (i=2) ... ERROR\n"
    "test_xs (__main__.T.test_xs) ... unexpected success\n\n"
    + _EQ + "ERROR: test_err (__main__.T.test_err)\n" + _DASH
    + "Traceback (most recent call last):\n  File \"test_u.py\", line 6, in test_err\n    from os import nope\n"
    "ImportError: cannot import name 'nope' from 'os' (/usr/lib/python3.14/os.py). Did you mean: 'popen'?\n\n"
    + _EQ + "ERROR: test_sub (__main__.T.test_sub) (i=2)\n" + _DASH
    + "Traceback (most recent call last):\n  File \"test_u.py\", line 16, in test_sub\n    if i == 2: raise KeyError(\"k\")\n"
    "               ^^^^^^^^^^^^^^^^^^^\nKeyError: 'k'\n\n"
    + _EQ + "FAIL: test_doc (__main__.T.test_doc)\nDoc line.\n" + _DASH
    + "Traceback (most recent call last):\n  File \"test_u.py\", line 19, in test_doc\n    assert False, \"plain assert\"\n"
    "           ^^^^^\nAssertionError: plain assert\n\n"
    + _EQ + "FAIL: test_explicit (__main__.T.test_explicit)\n" + _DASH
    + "Traceback (most recent call last):\n  File \"test_u.py\", line 9, in test_explicit\n    open(\"/nonexistent/x\")\n"
    "    ~~~~^^^^^^^^^^^^^^^^^^\nFileNotFoundError: [Errno 2] No such file or directory: '/nonexistent/x'\n\n"
    "During handling of the above exception, another exception occurred:\n\n"
    "Traceback (most recent call last):\n  File \"test_u.py\", line 11, in test_explicit\n    self.fail(\"fixture missing\")\n"
    "    ~~~~~~~~~^^^^^^^^^^^^^^^^^^^\nAssertionError: fixture missing\n\n"
    + _EQ + "FAIL: test_fail (__main__.T.test_fail)\n" + _DASH
    + "Traceback (most recent call last):\n  File \"test_u.py\", line 4, in test_fail\n    self.assertEqual(1, 2)\n"
    "    ~~~~~~~~~~~~~~~~^^^^^^\nAssertionError: 1 != 2\n\n"
    + _EQ + "FAIL: test_sub (__main__.T.test_sub) (i=1)\n" + _DASH
    + "Traceback (most recent call last):\n  File \"test_u.py\", line 15, in test_sub\n    if i == 1: self.assertEqual(i, 0)\n"
    "               ~~~~~~~~~~~~~~~~^^^^^^\nAssertionError: 1 != 0\n\n"
    + _EQ + "UNEXPECTED SUCCESS: test_xs (__main__.T.test_xs)\n" + _DASH
    + "Ran 7 tests in 0.004s\n\nFAILED (failures=4, errors=2, unexpected successes=1)\n"
)
# Real cargo 1.90 libtest output (plus two pre-1.73 inline panics): the LIBTEST RULE.
LIBTEST_190 = (
    'running 12 tests\n'
    'test tests::inline_assert ... FAILED\n'
    'test tests::inline_panic ... FAILED\n'
    'test tests::assert_custom ... FAILED\n'
    'test tests::assert_eq_msg ... FAILED\n'
    'test tests::assert_ne_fails ... FAILED\n'
    'test tests::err_return ... FAILED\n'
    'test tests::assert_plain ... FAILED\n'
    'test tests::asserts_after_print ... FAILED\n'
    'test tests::expect_err ... FAILED\n'
    'test tests::should_panic_missing - should panic ... FAILED\n'
    'test tests::explicit_panic ... FAILED\n'
    'test tests::unwrap_none ... FAILED\n'
    '\n'
    'failures:\n'
    '\n'
    '---- tests::assert_custom stdout ----\n'
    '\n'
    "thread 'tests::assert_custom' panicked at src/lib.rs:8:26:\n"
    'clamp must cap at 100, got 500\n'
    'note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n'
    '\n'
    '---- tests::assert_eq_msg stdout ----\n'
    '\n'
    "thread 'tests::assert_eq_msg' panicked at src/lib.rs:12:26:\n"
    'assertion `left == right` failed: cap\n'
    '  left: 500\n'
    ' right: 100\n'
    '\n'
    '---- tests::assert_ne_fails stdout ----\n'
    '\n'
    "thread 'tests::assert_ne_fails' panicked at src/lib.rs:10:28:\n"
    'assertion `left != right` failed\n'
    '  left: 5\n'
    ' right: 5\n'
    '\n'
    '---- tests::err_return stdout ----\n'
    'Error: "not wired"\n'
    '\n'
    '---- tests::assert_plain stdout ----\n'
    '\n'
    "thread 'tests::assert_plain' panicked at src/lib.rs:6:25:\n"
    'assertion failed: clamp(500) == 100\n'
    '\n'
    '---- tests::asserts_after_print stdout ----\n'
    'probe: No such file or directory\n'
    '\n'
    "thread 'tests::asserts_after_print' panicked at src/lib.rs:25:78:\n"
    'assertion `left == right` failed\n'
    '  left: 500\n'
    ' right: 100\n'
    '\n'
    '---- tests::expect_err stdout ----\n'
    '\n'
    "thread 'tests::expect_err' panicked at src/lib.rs:18:79:\n"
    'parse: "bad digit"\n'
    '\n'
    '---- tests::should_panic_missing stdout ----\n'
    'note: test did not panic as expected at src/lib.rs:21:8\n'
    '---- tests::explicit_panic stdout ----\n'
    '\n'
    "thread 'tests::explicit_panic' panicked at src/lib.rs:16:50:\n"
    'cap missing\n'
    '\n'
    '---- tests::unwrap_none stdout ----\n'
    '\n'
    "thread 'tests::unwrap_none' panicked at src/lib.rs:14:64:\n"
    'called `Option::unwrap()` on a `None` value\n'
    '\n'
    '---- tests::inline_assert stdout ----\n'
    "thread 'tests::inline_assert' panicked at 'assertion failed: x == 1', src/lib.rs:30:5\n"
    '\n'
    '---- tests::inline_panic stdout ----\n'
    "thread 'tests::inline_panic' panicked at 'boom', src/lib.rs:31:5\n"
    '\n'
    '\n'
    'failures:\n'
    '    tests::assert_custom\n'
    '    tests::assert_eq_msg\n'
    '    tests::assert_ne_fails\n'
    '    tests::assert_plain\n'
    '    tests::asserts_after_print\n'
    '    tests::err_return\n'
    '    tests::expect_err\n'
    '    tests::explicit_panic\n'
    '    tests::should_panic_missing\n'
    '    tests::unwrap_none\n'
    '\n'
    'test result: FAILED. 0 passed; 12 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n'
)
# Real Python 3.14 unittest -v output: chained errors, child-process errors in the message, assertRaises.
UNITTEST_MARKERS = (
    'test_attr_chain (__main__.T.test_attr_chain) ... FAIL\n'
    'test_child_attr (__main__.T.test_child_attr) ... FAIL\n'
    'test_child_sh (__main__.T.test_child_sh) ... FAIL\n'
    'test_mnf_chain (__main__.T.test_mnf_chain) ... FAIL\n'
    'test_not_raised (__main__.T.test_not_raised) ... FAIL\n'
    'test_plain_fail (__main__.T.test_plain_fail) ... FAIL\n'
    '\n'
    '======================================================================\n'
    'FAIL: test_attr_chain (__main__.T.test_attr_chain)\n'
    '----------------------------------------------------------------------\n'
    'Traceback (most recent call last):\n'
    '  File "test_gen_u.py", line 17, in test_attr_chain\n'
    '    mod_g.new_helper()\n'
    '    ^^^^^^^^^^^^^^^^\n'
    "AttributeError: module 'mod_g' has no attribute 'new_helper'\n"
    '\n'
    'The above exception was the direct cause of the following exception:\n'
    '\n'
    'Traceback (most recent call last):\n'
    '  File "test_gen_u.py", line 19, in test_attr_chain\n'
    '    raise AssertionError("no helper") from e\n'
    'AssertionError: no helper\n'
    '\n'
    '======================================================================\n'
    'FAIL: test_child_attr (__main__.T.test_child_attr)\n'
    '----------------------------------------------------------------------\n'
    'Traceback (most recent call last):\n'
    '  File "test_gen_u.py", line 23, in test_child_attr\n'
    '    self.assertEqual(p.returncode, 0, p.stderr)\n'
    '    ~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^\n'
    'AssertionError: 1 != 0 : Traceback (most recent call last):\n'
    '  File "<string>", line 1, in <module>\n'
    '    import mod_g; mod_g.new_helper()\n'
    '                  ^^^^^^^^^^^^^^^^\n'
    "AttributeError: module 'mod_g' has no attribute 'new_helper'\n"
    '\n'
    '\n'
    '======================================================================\n'
    'FAIL: test_child_sh (__main__.T.test_child_sh)\n'
    '----------------------------------------------------------------------\n'
    'Traceback (most recent call last):\n'
    '  File "test_gen_u.py", line 27, in test_child_sh\n'
    '    self.assertEqual(p.returncode, 0, p.stderr)\n'
    '    ~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^\n'
    'AssertionError: 127 != 0 : sh: 1: verify_membership: not found\n'
    '\n'
    '\n'
    '======================================================================\n'
    'FAIL: test_mnf_chain (__main__.T.test_mnf_chain)\n'
    '----------------------------------------------------------------------\n'
    'Traceback (most recent call last):\n'
    '  File "test_gen_u.py", line 11, in test_mnf_chain\n'
    '    import mod_nope_xyz  # noqa\n'
    '    ^^^^^^^^^^^^^^^^^^^\n'
    "ModuleNotFoundError: No module named 'mod_nope_xyz'\n"
    '\n'
    'During handling of the above exception, another exception occurred:\n'
    '\n'
    'Traceback (most recent call last):\n'
    '  File "test_gen_u.py", line 13, in test_mnf_chain\n'
    '    self.fail("helper module missing")\n'
    '    ~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^\n'
    'AssertionError: helper module missing\n'
    '\n'
    '======================================================================\n'
    'FAIL: test_not_raised (__main__.T.test_not_raised)\n'
    '----------------------------------------------------------------------\n'
    'Traceback (most recent call last):\n'
    '  File "test_gen_u.py", line 30, in test_not_raised\n'
    '    with self.assertRaises(FileNotFoundError):\n'
    '         ~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^\n'
    'AssertionError: FileNotFoundError not raised\n'
    '\n'
    '======================================================================\n'
    'FAIL: test_plain_fail (__main__.T.test_plain_fail)\n'
    '----------------------------------------------------------------------\n'
    'Traceback (most recent call last):\n'
    '  File "test_gen_u.py", line 34, in test_plain_fail\n'
    '    self.assertEqual(mod_g.guard(500), 100)\n'
    '    ~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^\n'
    'AssertionError: 500 != 100\n'
    '\n'
    '----------------------------------------------------------------------\n'
    'Ran 6 tests in 0.371s\n'
    '\n'
    'FAILED (failures=6)\n'
)
# Real pytest 9 -v output: a child's ImportError in the assertion repr, pytest.raises DID NOT RAISE.
PYTEST_MARKERS = (
    '============================= test session starts ==============================\n'
    'platform linux -- Python 3.14.4, pytest-9.0.2, pluggy-1.6.0 -- /usr/bin/python3\n'
    'rootdir: /tmp/gen\n'
    'plugins: anyio-4.11.0, typeguard-4.4.4\n'
    'collecting ... collected 3 items\n'
    '\n'
    'test_gen_p.py::test_child_import FAILED                                  [ 33%]\n'
    'test_gen_p.py::test_raises_fnf FAILED                                    [ 66%]\n'
    'test_gen_p.py::test_plain FAILED                                         [100%]\n'
    '\n'
    '=================================== FAILURES ===================================\n'
    '______________________________ test_child_import _______________________________\n'
    '\n'
    '    def test_child_import():\n'
    '        p = subprocess.run([sys.executable, "-c", "from mod_g import new_helper"], capture_output=True, text=True)\n'
    '>       assert p.returncode == 0\n'
    'E       assert 1 == 0\n'
    'E        +  where 1 = CompletedProcess(args=[\'/usr/bin/python3\', \'-c\', \'from mod_g import new_helper\'], returncode=1, stdout=\'\', stderr=\'Traceback (most recent call last):\\n  File "<string>", line 1, in <module>\\n    from mod_g import new_helper\\nImportError: cannot import name \\\'new_helper\\\' from \\\'mod_g\\\' (/tmp/gen/mod_g.py)\\n\').returncode\n'
    '\n'
    'test_gen_p.py:11: AssertionError\n'
    '_______________________________ test_raises_fnf ________________________________\n'
    '\n'
    '    def test_raises_fnf():\n'
    '>       with pytest.raises(FileNotFoundError):\n'
    '             ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n'
    "E       Failed: DID NOT RAISE <class 'FileNotFoundError'>\n"
    '\n'
    'test_gen_p.py:15: Failed\n'
    '__________________________________ test_plain __________________________________\n'
    '\n'
    '    def test_plain():\n'
    '>       assert mod_g.guard(500) == 100\n'
    'E       assert 500 == 100\n'
    'E        +  where 500 = <function guard at 0x71efd4bb2c40>(500)\n'
    'E        +    where <function guard at 0x71efd4bb2c40> = mod_g.guard\n'
    '\n'
    'test_gen_p.py:20: AssertionError\n'
    '=========================== short test summary info ============================\n'
    'FAILED test_gen_p.py::test_child_import - assert 1 == 0\n'
    "FAILED test_gen_p.py::test_raises_fnf - Failed: DID NOT RAISE <class 'FileNot...\n"
    'FAILED test_gen_p.py::test_plain - assert 500 == 100\n'
    '============================== 3 failed in 0.29s ===============================\n'
)
PLAIN_RUNNER = 'checking contracts\nrunning 2 tests\ntest a::b ... ok\ntest result: ok. 2 passed; 0 failed;\nRan 3 tests in 0.004s\nOK\nOK (skipped=1)\nFAILED (failures=1)\ncollecting ... collected 4 items\nx.py::test_a PASSED                [ 25%]\nt_a (m.T.t_a) ... ok\n============ FAILURES ============\n5 passed in 0.10s\nsummary: 1 failed\nok 1 - first\nnot ok 2 - second\n1..2\nPASS: 3 checks\nchecks ok\nOK computer\nokay 1\nnote: grep: new.sh: No such file or directory\nPASS\n'
PLAIN_RUNNER_MARKED = ['running 2 tests', 'test a::b ... ok', 'test result: ok. 2 passed; 0 failed;', 'Ran 3 tests in 0.004s', 'OK', 'OK (skipped=1)', 'FAILED (failures=1)', 'collecting ... collected 4 items', 'x.py::test_a PASSED                [ 25%]', 't_a (m.T.t_a) ... ok', '============ FAILURES ============', '5 passed in 0.10s', 'summary: 1 failed', 'ok 1 - first', 'not ok 2 - second', '1..2']
_PT_BAR = "_" * 20
PYTEST_FAILS = (
    "collecting ... collected 12 items\n\n"
    "test_p.py::test_assert FAILED                                            [  7%]\n"
    "test_p.py::test_fnf FAILED                                               [ 15%]\n"
    "test_p.py::test_fail FAILED                                              [ 23%]\n"
    "test_p.py::test_chain FAILED                                             [ 30%]\n"
    "test_p.py::test_attr FAILED                                              [ 38%]\n"
    "test_p.py::test_missing_fixture ERROR                                    [ 46%]\n"
    "test_p.py::TestC::test_m FAILED                                          [ 61%]\n"
    "test_p.py::test_p[1] PASSED                                              [ 69%]\n"
    "test_p.py::test_p[2] FAILED                                              [ 76%]\n"
    "test_p.py::test_raises FAILED                                            [ 92%]\n\n"
    "==================================== ERRORS ====================================\n"
    "____________________ ERROR at setup of test_missing_fixture ____________________\n"
    "file test_p.py, line 16\n  def test_missing_fixture(nope_fixture):\nE       fixture 'nope_fixture' not found\n\ntest_p.py:16\n"
    "=================================== FAILURES ===================================\n"
    + _PT_BAR + " test_assert " + _PT_BAR + "\n\n    def test_assert():\n>       assert [] == [\"x\"]\n"
    "E       AssertionError: assert [] == ['x']\nE         Right contains one more item: 'x'\n\ntest_p.py:3: AssertionError\n"
    + _PT_BAR + " test_fnf " + _PT_BAR + "\n\n    def test_fnf():\n>       open(\"/nonexistent/x\").read()\n"
    "E       FileNotFoundError: [Errno 2] No such file or directory: '/nonexistent/x'\n\ntest_p.py:5: FileNotFoundError\n"
    + _PT_BAR + " test_fail " + _PT_BAR + "\n\n    def test_fail():\n>       pytest.fail(\"explicit\")\nE       Failed: explicit\n\n"
    "test_p.py:7: Failed\n"
    + _PT_BAR + " test_chain " + _PT_BAR + "\n\n    def test_chain():\n        try:\n>           open(\"/nonexistent/x\")\n"
    "E           FileNotFoundError: [Errno 2] No such file or directory: '/nonexistent/x'\n\ntest_p.py:10: FileNotFoundError\n\n"
    "During handling of the above exception, another exception occurred:\n\n    def test_chain():\n"
    ">           pytest.fail(\"fixture missing\")\nE           Failed: fixture missing\n\ntest_p.py:12: Failed\n"
    + _PT_BAR + " test_attr " + _PT_BAR + "\n\n    def test_attr():\n        import os\n>       os.nope_attr\n"
    "E       AttributeError: module 'os' has no attribute 'nope_attr'\n\ntest_p.py:15: AttributeError\n"
    + _PT_BAR + " TestC.test_m " + _PT_BAR + "\n\nself = <test_p.TestC object at 0x72b990b48f50>\n\n    def test_m(self):\n"
    ">       assert 1 == 2, \"msg here\"\nE       AssertionError: msg here\nE       assert 1 == 2\n\ntest_p.py:25: AssertionError\n"
    + _PT_BAR + " test_p[2] " + _PT_BAR + "\n\np = 2\n\n>       assert p == 1\nE       assert 2 == 1\n\ntest_p.py:28: AssertionError\n"
    + _PT_BAR + " test_raises " + _PT_BAR + "\n\n    def test_raises():\n>       with pytest.raises(ValueError):\n"
    "E       Failed: DID NOT RAISE <class 'ValueError'>\n\ntest_p.py:32: Failed\n"
    "=========================== short test summary info ============================\n"
    "FAILED test_p.py::test_assert - AssertionError: assert [] == ['x']\n"
    "ERROR test_p.py::test_missing_fixture\n"
    "==================== 8 failed, 1 passed, 1 error in 0.08s =====================\n"
)
LIBTEST_FAILS = (
    "running 6 tests\n"
    "test tests::err_notfound ... FAILED\ntest tests::assert_fails ... FAILED\ntest tests::ok_one ... ok\n"
    "test tests::prints_but_asserts ... FAILED\ntest tests::should_panic_missing - should panic ... FAILED\n"
    "test tests::unwrap_notfound ... FAILED\n\nfailures:\n\n"
    "---- tests::err_notfound stdout ----\nError: Os { code: 2, kind: NotFound, message: \"No such file or directory\" }\n\n"
    "---- tests::assert_fails stdout ----\n\nthread 'tests::assert_fails' panicked at src/lib.rs:5:33:\n"
    "assertion `left == right` failed\n  left: 500\n right: 100\n"
    "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n\n"
    "---- tests::prints_but_asserts stdout ----\nmessage: No such file or directory\n\n"
    "thread 'tests::prints_but_asserts' panicked at src/lib.rs:9:87:\nassertion `left == right` failed\n  left: 1\n right: 2\n\n"
    "---- tests::should_panic_missing stdout ----\nnote: test did not panic as expected at src/lib.rs:8:32\n"
    "---- tests::unwrap_notfound stdout ----\n\nthread 'tests::unwrap_notfound' panicked at src/lib.rs:6:97:\n"
    "called `Result::unwrap()` on an `Err` value: Os { code: 2, kind: NotFound, message: \"No such file or directory\" }\n\n\n"
    "failures:\n    tests::assert_fails\n    tests::err_notfound\n    tests::prints_but_asserts\n"
    "    tests::should_panic_missing\n    tests::unwrap_notfound\n\n"
    "test result: FAILED. 1 passed; 5 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
)


def _selftest() -> int:
    failures: list[str] = []
    checks = 0

    def check(cond: bool, label: str) -> None:
        nonlocal checks
        checks += 1
        if cond:
            print(f"ok   {label}")
        else:
            print(f"FAIL {label}")
            failures.append(label)

    with tempfile.TemporaryDirectory(prefix="rtg-selftest-") as tmp:
        root = Path(tmp)
        ml = root / "ml"
        ml.mkdir()
        emit = root / "emit.py"
        emit.write_text(
            "import sys\n"
            "data = open(sys.argv[1], 'rb').read()\n"
            "sys.stdout.buffer.write(data)\n"
            "sys.stdout.flush()\n"
            "sys.exit(int(sys.argv[2]))\n",
            encoding="utf-8",
        )
        base_env = dict(os.environ, ML=str(ml))
        base_env.pop("PYTHONPATH", None)

        def rtg(opts: list[str], cmd: list[str], env: dict | None = None, cwd: Path | None = None):
            return subprocess.run(
                [sys.executable, "-I", str(TOOL), *opts, "--", *cmd],
                env=env or base_env,
                cwd=str(cwd or root),
                capture_output=True,
                timeout=120,
            )

        def receipt(wp: str, label: str) -> dict | None:
            path = ml / wp / f"{label}.rc.json"
            if not path.is_file():
                return None
            return json.loads(path.read_text(encoding="utf-8"))

        for case in _selftest_cases():
            name = case["name"]
            fixture = root / f"{name}.out"
            fixture.write_bytes(case["out"].encode("utf-8"))
            proc = rtg(
                ["--wp", "WP-T", "--label", name, *case.get("opts", [])],
                [sys.executable, "-I", str(emit), str(fixture), str(case["rc"])],
            )
            data = receipt("WP-T", name)
            if data is None:
                check(False, f"{name}: receipt written")
                continue
            ok = data["verdict"] == case["verdict"]
            if case["verdict"] == "PASS":
                ok = ok and proc.returncode == 0 and data["reasons"] == []
            else:
                ok = ok and proc.returncode == 1
                ok = ok and any(case["reason"] in reason for reason in data["reasons"])
            if "passed" in case:
                ok = ok and data["passed"] == case["passed"]
            if "expects" in case:
                ok = ok and data["expects"] == case["expects"]
            results = data.get("expect_results", {})
            for exp, causes in case.get("causes", {}).items():
                ok = ok and [r["cause"] for r in results.get(exp, [])] == causes
            for exp, chains in case.get("exceptions", {}).items():
                ok = ok and [r["exceptions"] for r in results.get(exp, [])] == chains
            for exp, marks in case.get("markers", {}).items():
                ok = ok and [r["markers"] for r in results.get(exp, [])] == marks
            for exp, text in case.get("report_contains", {}).items():
                ok = ok and all(isinstance(r["report"], str) and text in r["report"]
                                and len(r["report"].encode()) <= case.get("report_max", 16384) for r in results.get(exp, []))
            if "runner_markers" in case:
                got = data.get("runner_markers")
                want = case["runner_markers"]
                ok = ok and (got is None if want is None else [m["text"] for m in got] == want)
            if "vacuous_lines" in case:
                ok = ok and [m["text"] for m in data.get("vacuous_lines") or []] == case["vacuous_lines"]
            ok = ok and data["rc"] == case["rc"]
            check(ok, f"{name}: verdict {case['verdict']}" + (f" ({case.get('reason')})" if case["verdict"] == "FAIL" else ""))

        # Tee: the log and this process's stdout both carry the exact bytes.
        data = receipt("WP-T", "cargo-pass")
        log_bytes = (ml / "WP-T" / "cargo-pass.log").read_bytes()
        check(log_bytes == CARGO_OK_1.encode(), "tee: log equals the command output byte for byte")
        check(data is not None and data["log_sha256"] == sha256_bytes(log_bytes), "receipt: log_sha256 binds the log")
        required = {"wp", "label", "cmd", "rc", "started", "finished", "duration_s", "passed", "failed", "ignored", "expects", "verdict", "reasons", "source"}
        check(data is not None and required <= set(data) and {"git_head", "dirty"} <= set(data["source"]), "receipt: carries every 5.1 field")
        data = receipt("WP-T", "cause-unittest")
        sub = (data or {}).get("expect_results", {}).get("test_sub", [])
        check([(r["path"], r["runner"], r["raw"], r["subtest"]) for r in sub]
              == [("__main__::T::test_sub", "unittest", "FAIL", "(i=1)"), ("__main__::T::test_sub", "unittest", "ERROR", "(i=2)")],
              "receipt: expect_results binds every matched result line (full path, runner, raw status, subtest)")
        data = receipt("WP-T", "cause-pytest")
        node = (data or {}).get("expect_results", {}).get("TestC::test_m", [])
        check([(r["path"], r["runner"], r["raw"]) for r in node] == [("test_p.py::TestC::test_m", "pytest", "FAILED")],
              "receipt: a leaf expect records the full pytest node id it matched")
        fixture = root / "cargo-pass.out"
        proc = rtg(["--wp", "WP-T", "--label", "tee"], [sys.executable, "-I", str(emit), str(fixture), "0"])
        check(CARGO_OK_1.encode() in proc.stdout, "tee: output is echoed to stdout")

        # Combined output: stderr lands in the same log.
        proc = rtg(["--wp", "WP-T", "--label", "stderr"], ["sh", "-c", "echo 'test result: ok. 2 passed; 0 failed; 0 ignored;' >&2"])
        data = receipt("WP-T", "stderr")
        check(data is not None and data["verdict"] == "PASS" and data["passed"] == 2, "combined: stderr is captured and analysed")

        # Default label: deterministic, distinct, filesystem-safe.
        cmd_a = ["cargo", "+1.90.0", "test", "--locked", "-p", "dcentrald-common", "--lib"]
        cmd_b = cmd_a[:-1] + ["--bins"]
        label_a = default_label(cmd_a)
        check(label_a == default_label(list(cmd_a)) and label_a != default_label(cmd_b), "label: default is deterministic and distinct per command")
        check(bool(LABEL_RE.match(label_a)) and "1.90.0" not in label_a and label_a.startswith("cargo-test-"), f"label: default {label_a!r} is safe and skips +toolchain")
        proc = rtg(["--wp", "WP-T"], [sys.executable, "-I", str(emit), str(fixture), "0"])
        derived = default_label([sys.executable, "-I", str(emit), str(fixture), "0"])
        check(proc.returncode == 0 and (ml / "WP-T" / f"{derived}.rc.json").is_file(), "label: omitted --label writes <default>.rc.json")

        # A command that cannot start still yields a FAIL receipt (and the stale PASS is gone).
        stale = ml / "WP-T" / "nocmd.rc.json"
        stale.write_text('{"verdict": "PASS"}\n', encoding="utf-8")
        proc = rtg(["--wp", "WP-T", "--label", "nocmd"], [str(root / "does-not-exist")])
        data = receipt("WP-T", "nocmd")
        check(data is not None and data["verdict"] == "FAIL" and data["rc"] == 127 and proc.returncode == 1, "spawn failure: rc 127 FAIL receipt replaces a stale PASS")

        # Interrupted: SIGTERM to rtg is forwarded and the receipt says FAIL.
        sleeper = root / "sleeper.sh"
        sleeper.write_text("echo 'test result: ok. 1 passed; 0 failed;'\necho started > \"$1\"\nexec sleep 30\n", encoding="utf-8")
        marker = root / "sleeper.started"
        proc = subprocess.Popen(
            [sys.executable, "-I", str(TOOL), "--wp", "WP-T", "--label", "sigterm", "--", "sh", str(sleeper), str(marker)],
            env=base_env, cwd=str(root), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 20
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        proc.send_signal(signal.SIGTERM)
        code = proc.wait(timeout=30)
        data = receipt("WP-T", "sigterm")
        check(
            data is not None and data["verdict"] == "FAIL" and code != 0
            and any("SIGTERM" in r for r in data["reasons"]) and data["rc"] == 128 + signal.SIGTERM,
            "signal: SIGTERM is forwarded and recorded as FAIL",
        )

        # Source binding: git head and dirtiness of the working directory's repository.
        repo = root / "repo"
        repo.mkdir()
        genv = dict(base_env, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", HOME=str(root))
        git_ok = True
        for argv in (["init", "-q"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x"]):
            git_ok = git_ok and subprocess.run(["git", *argv], cwd=repo, env=genv, capture_output=True).returncode == 0
        if git_ok:
            head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, env=genv, capture_output=True, text=True).stdout.strip()
            rtg(["--wp", "WP-T", "--label", "git-clean"], [sys.executable, "-I", str(emit), str(fixture), "0"], env=genv, cwd=repo)
            (repo / "untracked.txt").write_text("x", encoding="utf-8")
            rtg(["--wp", "WP-T", "--label", "git-dirty"], [sys.executable, "-I", str(emit), str(fixture), "0"], env=genv, cwd=repo)
            clean, dirty = receipt("WP-T", "git-clean"), receipt("WP-T", "git-dirty")
            check(
                clean is not None and dirty is not None
                and clean["source"]["git_head"] == head and clean["source"]["dirty"] is False
                and dirty["source"]["dirty"] is True,
                "source: git_head and dirty describe the working directory",
            )
        else:
            check(False, "source: git fixture repository could be created")
        rtg(["--wp", "WP-T", "--label", "nogit"], [sys.executable, "-I", str(emit), str(fixture), "0"], cwd=ml)
        data = receipt("WP-T", "nogit")
        check(data is not None and data["source"]["git_head"] is None, "source: outside git records git_head null")

        # Usage errors: refuse before running anything.
        ran = root / "ran.marker"
        touch = ["sh", "-c", f"touch {ran}"]
        usage = [
            ("no-ML", ["--wp", "WP-T"], touch, {k: v for k, v in base_env.items() if k != "ML"}),
            ("ML-not-dir", ["--wp", "WP-T"], touch, dict(base_env, ML=str(root / "nope"))),
            ("no-wp", [], touch, None),
            ("bad-wp", ["--wp", "../x"], touch, None),
            ("bad-label", ["--wp", "WP-T", "--label", "../x"], touch, None),
            ("bad-expect", ["--wp", "WP-T", "--expect", "foo bar"], touch, None),
            ("bad-expect-path-without-py", ["--wp", "WP-T", "--expect", "tests/x::t"], touch, None),
            ("bad-expect-unclosed-param", ["--wp", "WP-T", "--expect", "x.py::t[1"], touch, None),
            ("unknown-option", ["--wp", "WP-T", "--fast"], touch, None),
            ("plain-label-leading-blank", ["--wp", "WP-T", "--plain", "--expect", " alpha"], touch, None),
            ("plain-label-trailing-blank", ["--wp", "WP-T", "--expect", "alpha ", "--plain"], touch, None),
            ("plain-label-control-char", ["--wp", "WP-T", "--plain", "--expect", "a\tb"], touch, None),
            ("plain-label-empty", ["--wp", "WP-T", "--plain", "--expect", ""], touch, None),
        ]
        for name, opts, cmd, env in usage:
            proc = rtg(opts, cmd, env=env)
            check(proc.returncode == 2 and not ran.exists(), f"usage: {name} exits 2 and runs nothing")
        proc = subprocess.run([sys.executable, "-I", str(TOOL), "--wp", "WP-T", "sh", "-c", f"touch {ran}"], env=base_env, capture_output=True)
        check(proc.returncode == 2 and not ran.exists(), "usage: missing `--` exits 2 and runs nothing")
        proc = subprocess.run([sys.executable, "-I", str(TOOL), "--wp", "WP-T", "--"], env=base_env, capture_output=True)
        check(proc.returncode == 2, "usage: empty command exits 2")

    print(f"self-test: {checks} checks, {len(failures)} failed")
    if failures:
        print("FAIL")
        return 1
    print("PASS")
    return 0


def main(argv: list[str]) -> int:
    if argv[:1] == ["--self-test"] and len(argv) == 1:
        return _selftest()
    if argv[:1] in (["-h"], ["--help"]):
        print(__doc__)
        return 0
    try:
        args = parse_args(argv)
        return run_gate(args)
    except UsageError as exc:
        print(f"rtg: usage error: {exc}", file=sys.stderr)
        print("usage: rtg --wp <WP> [--label L] [--expect NAME]... [--plain] -- <cmd...>", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
