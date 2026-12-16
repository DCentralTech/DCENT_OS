#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Prove every cargo-test selector used by the gates resolves to real tests (WP-03, RG-05).

``cargo test FILTER`` exits 0 when FILTER matches nothing, and ``-- --exact``
with a renamed test is the same silent green. A text-only gate that checks
"the workflow still contains this command" cannot see that. This gate
enumerates every cargo-test selector the gates use and resolves each one
against the test inventory of the tree it runs on.

Usage::

    check_gate_selectors.py [--static] [-C ROOT] [--package PKG]... [--json OUT]
        [--strict [--allow-unresolved SOURCE:WHAT]...] [--verbose]
    check_gate_selectors.py --cargo-list [-C ROOT] [--package PKG]...
        [--cargo "CMD"] [--json OUT]
    check_gate_selectors.py --compare PKG[:FEAT,FEAT] [--compare ...] [-C ROOT]
        [--cargo "CMD"]
    check_gate_selectors.py --list-selectors [-C ROOT]
    check_gate_selectors.py --self-test

``-C ROOT`` is the repository root (default: three levels above this
script). It is only read. ``--cargo`` is the command that replaces
``cargo [+toolchain]`` in ``--cargo-list`` and ``--compare`` (default
``cargo``), for example the host-limit wrapper
``"flock LOCK systemd-run --user --scope -p MemoryMax=16G timeout 540 cargo +1.90.0"``.

Sources (repository-relative):

* ``DCENT_OS_Antminer/scripts/ci_offline_gates.sh``, including the
  ``require_pattern`` pins that mirror workflow commands.
* ``DCENT_OS_Antminer/scripts/test_blocking_gates.sh`` (the roster heredoc).
* ``DCENT_OS_Antminer/scripts/release_tier.sh`` when present.
* Every other ``DCENT_OS_Antminer/scripts/**/*.sh`` that runs cargo tests
  (wrapper callers, ``run_wave_regressions.sh``, ``sim/bringup_ladder.sh``,
  ...). ``test_*.sh`` drivers are fixtures for other scripts and are only
  read when they call a wrapper.
* ``DCENT_OS_Antminer/Makefile`` recipes (``test-host``, ``test-api``, ...):
  each recipe line is a shell started in the Makefile's directory, with
  ``$(VAR)`` expanded from the Makefile's own assignments.
* ``DCENT_OS_Antminer/docs/release/never-regress-trace.json`` when present:
  every string holding a command, plus cargo selector objects
  (``kind: cargo``, or a ``package`` with one of ``exact_test`` / ``test`` /
  ``selector`` / ``test_name``; optional ``target`` ``lib`` | ``bins`` |
  ``tests`` | ``doc`` | ``bin:NAME`` | ``test:NAME``, ``features``,
  ``no_default_features``, ``exact``). An object is a single-test listing
  when it (or an enclosing object) says ``single``/``single_test``/``exact``
  true or ``kind`` is ``exact``/``single``. ``kind: python``/``static``/
  ``shell`` selectors are not cargo selectors.
* Registry pins in ``DCENT_OS_Antminer/scripts/test_*registry*.py``:
  ``EXPECTED_MODULE_TESTS`` {module: {leaf}}, ``expected_suites`` {suite:
  {leaf}} and a flat ``EXPECTED_TESTS`` {leaf} (the crate's src targets),
  as literal sets, lists, tuples, ``set()``/``frozenset(...)`` calls or
  names bound to one, with or without annotations. The crate is the
  ``CRATE_ROOT`` pathlib expression.
* ``.github/workflows/*.yml`` ``run:`` blocks, with step, job and workflow
  ``working-directory`` defaults.

Recognized invocations: ``cargo [+tc] [--locked|--offline|--frozen|-q|-v|
--color X|-Z X|--config X]... test|t ...`` (also ``"${CARGO:-cargo}"``);
``sh|bash .../run_exact_cargo_test.sh SELECTOR CARGO_ARGS...``;
``bash .../run_filtered_cargo_test.sh CARGO_ARGS -- FILTER [HARNESS]``;
``rtg`` / ``release_test_gate.py [--expect NAME]... -- <one of those>``.
Wrappers (``env [-u X]``, ``nice -n N``, ``ionice``, ``time -p``,
``stdbuf``, ``timeout``, ``flock``, ``systemd-run``, ``sudo``, ``nohup``,
``exec``, ``rustup run TC``, ...) are looked through; ``xargs`` makes the
selector ``unresolved``. Shell helpers (``f() {`` on one or two lines, or
``f() { ...; }``) that pass ``"$@"`` to cargo test, to a wrapper or to a
generic runner such as ``cargo "$@"`` are expanded at their call sites,
including ``x=$N`` / ``local x=$N`` bindings and ``shift N``. ``for`` loops
(also inline ones such as ``cd X && for c in A B; do ...; done``),
``while [IFS=..] read ... done <<HEREDOC`` rows, variables only ever
assigned literal values (one evaluation per value, e.g. ``case``
branches), ``X=$(cd ... && pwd)`` path variables, ``pushd``/``popd``,
double-quoted ``$( )`` and backtick substitutions are expanded. Comments,
``echo`` text and ``reject_pattern`` arguments are not selectors.

Failure classes (each one is proven by ``--self-test``, which also fails if
any declared class lacks a fixture):

* ``exact-zero`` / ``exact-multi``: an ``--exact`` or
  ``run_exact_cargo_test.sh`` selector matches 0 or more than 1 test.
* ``filter-zero``: a non-exact filter matches 0 tests.
* ``suite-empty``: a selector without a filter selects 0 tests.
* ``single-zero`` / ``single-multi``: a selector listed as single-test (trace
  listing, or a non-exact filter equal to a full test path) matches 0 or more
  than 1 test. This is the ``panic_hook`` substring collision.
* ``ignored-only``: the selector matches only ``#[ignore]`` tests and the run
  passes neither ``--include-ignored`` nor ``--ignored``, so libtest lists
  them but executes 0 tests.
* ``expect-zero`` / ``expect-multi`` / ``expect-ignored`` /
  ``expect-collision``: an ``rtg --expect NAME`` leaf does not name exactly
  one test of the run, names an ``#[ignore]`` test the run does not execute,
  or its substring also names other tests of the run.
* ``registry-zero`` / ``registry-multi``: a registry pin does not resolve to
  exactly one test of that module, suite or crate.
* ``unknown-package`` / ``unknown-target`` / ``unknown-feature`` /
  ``required-features`` / ``no-workspace``: the selector names a package,
  target, feature or workspace that does not exist, or a target whose
  ``required-features`` are not enabled.
* ``unqualified-exact`` / ``wrapper-usage``: the wrapper scripts would refuse
  the arguments (exit 2), or (``run_exact_cargo_test.sh`` given ``--`` in its
  cargo args) its own inventory check would fail.
* ``trace-malformed``: a trace ``kind: cargo`` selector without a package or
  a single-word test name.
* ``cargo-error`` (``--cargo-list`` only): cargo itself failed.

Warnings: ``unresolved`` (a value the scanner cannot expand),
``unrecognized`` (a command that runs cargo test in a shape the scanner does
not model, or ``cargo test "$@"`` outside a recognized helper) -- with
``--strict`` both fail unless ``--allow-unresolved SOURCE:LINE``,
``SOURCE:SELECTOR`` (the exact ``selector:`` text) or ``SOURCE:GLOB`` (that
text as a ``*`` pattern) names them;
``leaf-collision`` (a non-exact filter equal to a test's leaf name also
matches others); ``non-harness`` (a ``harness = false`` target cannot be
listed); ``macro-unexpanded`` and ``module-missing`` (inventory blind
spots); ``target-model`` (``--cargo-list`` only: cargo built a different
set of test targets than the static model selected).

``--static`` (default) builds the inventory by parsing Rust sources: crate
targets from Cargo.toml (lib, bins, ``tests/*.rs`` and ``tests/*/main.rs``,
explicit ``[[bin]]``/``[[test]]``), the module tree with ``#[path]``,
inline modules, ``include!`` and rustc's mod-rs/non-mod-rs directory rules,
``#[cfg]``/``#![cfg]`` evaluated against the resolver-2 unified feature set
of the run, ``#[test]``/``#[tokio::test]``/``#[rstest]``-style attributes,
``#[ignore]``, and tests emitted by local ``macro_rules!`` (including tests
inside a ``mod $m { }`` the macro emits). No compilation. ``--cargo-list``
replaces the inventory with ground truth: the test binaries ``cargo test
--no-run --message-format=json`` builds for the selector's own arguments
(so cargo, not the static model, decides the target set) plus ``<test
binary> --list``; a binary whose harness the manifests do not declare is
never executed. ``--compare`` diffs the two inventories for whole packages.

Exit status: 0 when no failure was found, 1 on any failure, 2 on usage or
input errors. The last line is ``PASS: ...`` or ``FAIL: ...``.
"""

from __future__ import annotations

import argparse
import ast
import bisect
import fnmatch
import functools
import glob
import itertools
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

try:  # Python >= 3.11
    import tomllib as _tomllib
except ModuleNotFoundError:  # pragma: no cover - exercised on 3.10 only
    _tomllib = None


SCRIPTS_REL = "DCENT_OS_Antminer/scripts"
DEFAULT_WS_REL = "DCENT_OS_Antminer/dcentrald"
TRACE_REL = "DCENT_OS_Antminer/docs/release/never-regress-trace.json"
WORKFLOWS_REL = ".github/workflows"
FIXED_SHELL = ("ci_offline_gates.sh", "test_blocking_gates.sh", "release_tier.sh")
WRAPPER_EXACT = "run_exact_cargo_test.sh"
WRAPPER_FILTER = "run_filtered_cargo_test.sh"
RTG_SCRIPT = "release_test_gate.py"
WRAPPER_SCRIPTS = {WRAPPER_EXACT, WRAPPER_FILTER, "test_run_exact_cargo_test.sh"}
# Release wrappers that run `[--] CMD...` (host cargo slot; root suites).
RUN_WRAPPERS = {"release_slot.sh", "release_root.sh"}

TEST_ATTRS = {"test", "rstest", "test_case", "quickcheck", "wasm_bindgen_test"}
FAIL_CLASSES = (
    "exact-zero", "exact-multi", "filter-zero", "suite-empty", "single-zero",
    "single-multi", "ignored-only", "expect-zero", "expect-multi", "expect-ignored",
    "expect-collision", "registry-zero", "registry-multi", "unknown-package",
    "unknown-target", "unknown-feature", "required-features", "no-workspace",
    "unqualified-exact", "wrapper-usage", "trace-malformed", "cargo-error",
)
WARN_CLASSES = (
    "unresolved", "unrecognized", "leaf-collision", "non-harness", "macro-unexpanded",
    "module-missing", "target-model",
)
# --strict turns these warnings into failures (unless --allow-unresolved names them).
STRICT_CLASSES = ("unresolved", "unrecognized")
# Selectors that are unresolvable by construction. `--strict` keeps them warnings
# (each is printed with the entry that allows it) unless --no-default-allow is
# given; a NOTE names an entry whose file exists but that matched nothing, so a
# stale entry is visible. Same syntax as --allow-unresolved.
STRICT_ALLOW = (
    # Matrix working-directory: filterless whole-workspace suites of sibling workspaces.
    ".github/workflows/dcentos-avalon-gates.yml:cargo +1.90.0 test --workspace --no-fail-fast",
    ".github/workflows/sibling-crates-tests.yml:cargo test --workspace --no-fail-fast",
    # One suite per dcentrald/tests/wave*.rs file, listed by `find` at run time.
    "DCENT_OS_Antminer/scripts/run_wave_regressions.sh:"
    "run_test 'dcentrald::$test_name' -p dcentrald --test '$test_name'",
    # The release tier's dispatcher runs the rows of its literal suite table,
    # which are scanned as selectors themselves.
    "DCENT_OS_Antminer/scripts/release_tier.sh:"
    "*release_slot.sh -- timeout * cargo +1.90.0 test --locked --offline --no-run *",
    "DCENT_OS_Antminer/scripts/release_tier.sh:"
    "*release_slot.sh -- timeout * cargo +1.90.0 test --locked --offline --no-fail-fast *",
    # Embedded Python snippet inside release_red_on_base.sh checking argv tokens.
    "DCENT_OS_Antminer/scripts/release_red_on_base.sh:== cargo and test in 'im[argv][1:4]:'",
)


class InputError(Exception):
    """Unusable input: exit 2."""


class ProseError(Exception):
    """Text that mentions cargo test but is not a runnable selector."""


# --------------------------------------------------------------------------
# Minimal TOML reader (fallback for Python 3.10; Cargo.toml subset)
# --------------------------------------------------------------------------

_TOML_BARE = re.compile(r"[A-Za-z0-9_-]+")
_TOML_ATOM = re.compile(r"[+\-]?[0-9A-Za-z_.:+\-]+")
_TOML_ESC = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}


class _MiniToml:
    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0
        self.n = len(text)

    def error(self, msg: str) -> InputError:
        line = self.s.count("\n", 0, self.i) + 1
        return InputError(f"TOML line {line}: {msg}")

    def parse(self) -> dict:
        root: dict = {}
        cur = root
        while True:
            self.skip_blank()
            if self.i >= self.n:
                return root
            if self.s.startswith("[[", self.i):
                self.i += 2
                keys = self.keypath("]]")
                tbl = root
                for k in keys[:-1]:
                    tbl = self.descend(tbl, k)
                arr = tbl.setdefault(keys[-1], [])
                if not isinstance(arr, list):
                    raise self.error("array of tables over a value")
                cur = {}
                arr.append(cur)
            elif self.s[self.i] == "[":
                self.i += 1
                keys = self.keypath("]")
                tbl = root
                for k in keys:
                    tbl = self.descend(tbl, k)
                cur = tbl
            else:
                keys = self.keypath("=")
                val = self.value()
                tbl = cur
                for k in keys[:-1]:
                    tbl = self.descend(tbl, k)
                tbl[keys[-1]] = val
                self.end_of_line()

    def descend(self, tbl: dict, key: str) -> dict:
        val = tbl.setdefault(key, {})
        if isinstance(val, list):
            if not val or not isinstance(val[-1], dict):
                raise self.error(f"{key!r} is not a table")
            val = val[-1]
        if not isinstance(val, dict):
            raise self.error(f"{key!r} is not a table")
        return val

    def skip_ws(self) -> None:
        while self.i < self.n and self.s[self.i] in " \t":
            self.i += 1

    def skip_blank(self) -> None:
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r\n":
                self.i += 1
            elif c == "#":
                j = self.s.find("\n", self.i)
                self.i = self.n if j < 0 else j + 1
            else:
                break

    def end_of_line(self) -> None:
        self.skip_ws()
        if self.i < self.n and self.s[self.i] == "#":
            j = self.s.find("\n", self.i)
            self.i = self.n if j < 0 else j
        if self.i < self.n and self.s[self.i] not in "\r\n":
            raise self.error("unexpected text after value")

    def keypath(self, terminator: str) -> list[str]:
        keys = []
        while True:
            self.skip_ws()
            keys.append(self.key())
            self.skip_ws()
            if self.s.startswith(terminator, self.i):
                self.i += len(terminator)
                return keys
            if self.i < self.n and self.s[self.i] == ".":
                self.i += 1
                continue
            raise self.error(f"expected {terminator!r}")

    def key(self) -> str:
        if self.i >= self.n:
            raise self.error("missing key")
        c = self.s[self.i]
        if c == '"':
            return self.basic()
        if c == "'":
            return self.literal()
        m = _TOML_BARE.match(self.s, self.i)
        if not m:
            raise self.error("bad key")
        self.i = m.end()
        return m.group()

    def basic(self) -> str:
        self.i += 1
        out = []
        while True:
            if self.i >= self.n:
                raise self.error("unterminated string")
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\\":
                out.append(self.escape())
                continue
            out.append(c)
            self.i += 1

    def escape(self) -> str:
        e = self.s[self.i + 1:self.i + 2]
        if e in _TOML_ESC:
            self.i += 2
            return _TOML_ESC[e]
        if e in ("u", "U"):
            width = 4 if e == "u" else 8
            digits = self.s[self.i + 2:self.i + 2 + width]
            self.i += 2 + width
            return chr(int(digits, 16))
        raise self.error("bad escape")

    def literal(self) -> str:
        j = self.s.find("'", self.i + 1)
        if j < 0:
            raise self.error("unterminated literal string")
        val = self.s[self.i + 1:j]
        self.i = j + 1
        return val

    def value(self):
        self.skip_ws()
        s = self.s
        if self.i >= self.n:
            raise self.error("missing value")
        if s.startswith('"""', self.i):
            self.i += 3
            if s.startswith("\n", self.i):
                self.i += 1
            out = []
            while True:
                if self.i >= self.n:
                    raise self.error("unterminated multi-line string")
                if s.startswith('"""', self.i):
                    self.i += 3
                    return "".join(out)
                c = s[self.i]
                if c == "\\":
                    if s[self.i + 1:self.i + 2] in ("\n", " ", "\t", "\r"):
                        self.i += 1
                        while self.i < self.n and s[self.i] in " \t\r\n":
                            self.i += 1
                        continue
                    out.append(self.escape())
                    continue
                out.append(c)
                self.i += 1
        if s.startswith("'''", self.i):
            j = s.find("'''", self.i + 3)
            if j < 0:
                raise self.error("unterminated multi-line literal")
            val = s[self.i + 3:j]
            self.i = j + 3
            return val[1:] if val.startswith("\n") else val
        c = s[self.i]
        if c == '"':
            return self.basic()
        if c == "'":
            return self.literal()
        if c == "[":
            self.i += 1
            arr = []
            while True:
                self.skip_blank()
                if self.i < self.n and s[self.i] == "]":
                    self.i += 1
                    return arr
                arr.append(self.value())
                self.skip_blank()
                if self.i < self.n and s[self.i] == ",":
                    self.i += 1
                    continue
                if self.i < self.n and s[self.i] == "]":
                    self.i += 1
                    return arr
                raise self.error("bad array")
        if c == "{":
            self.i += 1
            tbl: dict = {}
            self.skip_ws()
            if self.i < self.n and s[self.i] == "}":
                self.i += 1
                return tbl
            while True:
                keys = self.keypath("=")
                val = self.value()
                inner = tbl
                for k in keys[:-1]:
                    inner = inner.setdefault(k, {})
                inner[keys[-1]] = val
                self.skip_ws()
                if self.i < self.n and s[self.i] == ",":
                    self.i += 1
                    continue
                if self.i < self.n and s[self.i] == "}":
                    self.i += 1
                    return tbl
                raise self.error("bad inline table")
        m = _TOML_ATOM.match(s, self.i)
        if not m:
            raise self.error("bad value")
        self.i = m.end()
        atom = m.group()
        if atom == "true":
            return True
        if atom == "false":
            return False
        try:
            return int(atom.replace("_", ""), 0)
        except ValueError:
            try:
                return float(atom.replace("_", ""))
            except ValueError:
                return atom


def toml_loads(text: str, force_mini: bool = False) -> dict:
    if _tomllib is not None and not force_mini:
        try:
            return _tomllib.loads(text)
        except _tomllib.TOMLDecodeError as exc:
            raise InputError(f"TOML: {exc}") from exc
    return _MiniToml(text).parse()


# --------------------------------------------------------------------------
# Rust source model
# --------------------------------------------------------------------------

_RS_LEX = re.compile(
    r"//[^\n]*"
    r"|/\*"
    r"|(?<![A-Za-z0-9_])(?:b|c)?r(#*)\""
    r"|(?<![A-Za-z0-9_])(?:b|c)?\""
    r"|'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,8}\}|[^\n])|[^\\'\n])'"
)
_RS_BLOCK = re.compile(r"/\*|\*/")
_RS_STR_BODY = re.compile(r'(?:[^"\\]|\\.)*"', re.S)
_RS_BRACKETS = re.compile(r"[()\[\]{}]")
_RS_NL = re.compile(r"\n")
_RS_WS = re.compile(r"\s*")
_RS_ATTR = re.compile(r"#\s*(!)?\s*\[")
_RS_VIS = r"(?:pub\s*(?:\([^)]*\)\s*)?)?"
_RS_QUAL = r"(?:(?:async|const|unsafe|default|safe|extern\s*(?:\"[^\"]*\"\s*)?)\s+)*"
_RS_FN = re.compile(_RS_VIS + _RS_QUAL + r"fn\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)")
_RS_MOD = re.compile(_RS_VIS + r"(?:unsafe\s+)?mod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*([;{])")
_RS_MACRO_RULES = re.compile(r"macro_rules\s*!\s*(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*([({\[])")
_RS_MACRO_CALL = re.compile(
    r"((?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*)([A-Za-z_][A-Za-z0-9_]*)\s*!\s*([({\[])"
)
_RS_BLOCK_ITEM = re.compile(
    _RS_VIS + r"(?:unsafe\s+)?(?:impl|trait|struct|enum|union|auto\s+trait)\b"
)
_RS_SEMI_ITEM = re.compile(_RS_VIS + r"(?:use|const|static|type|extern\s+crate|let)\b")
_RS_WORD = re.compile(r"[A-Za-z0-9_]+")
_RS_SKIP_BLOCK = re.compile(r"[{;(\[]")
_RS_SKIP_SEMI = re.compile(r"[;({\[]")
_RS_ATTR_PATH = re.compile(r"\s*((?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*[A-Za-z_][A-Za-z0-9_]*)")
_RS_PRED_TOK = re.compile(r'"(?:[^"\\]|\\.)*"|[A-Za-z_][A-Za-z0-9_]*|[(),=]')
_RS_MACRO_TEST = re.compile(
    r"#\s*\[\s*((?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*[A-Za-z_][A-Za-z0-9_]*)[^\]]*\]\s*"
    r"((?:#\s*\[[^\]]*\]\s*)*)" + _RS_VIS + _RS_QUAL + r"fn\s+(\$?[A-Za-z_][A-Za-z0-9_]*)"
)
_RS_STRING_LIT = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _blank(seg: str) -> str:
    if "\n" not in seg:
        return " " * len(seg)
    return re.sub(r"[^\n]", " ", seg)


class RustFile:
    """One source file with comments removed (``src``), comments and literal
    contents removed (``clean``, same offsets) and a bracket match table."""

    __slots__ = ("path", "src", "clean", "match", "_nl")

    def __init__(self, path: Path, text: str) -> None:
        self.path = path
        src_parts: list[str] = []
        clean_parts: list[str] = []
        pos = 0
        n = len(text)
        while True:
            m = _RS_LEX.search(text, pos)
            if not m:
                break
            start = m.start()
            tok = m.group()
            src_parts.append(text[pos:start])
            clean_parts.append(text[pos:start])
            if tok.startswith("//"):
                end = m.end()
                seg = _blank(text[start:end])
                src_parts.append(seg)
                clean_parts.append(seg)
            elif tok == "/*":
                depth = 1
                j = m.end()
                while depth:
                    mm = _RS_BLOCK.search(text, j)
                    if not mm:
                        j = n
                        break
                    depth += 1 if mm.group() == "/*" else -1
                    j = mm.end()
                end = j
                seg = _blank(text[start:end])
                src_parts.append(seg)
                clean_parts.append(seg)
            else:
                if m.group(1) is not None:  # raw string
                    close = text.find('"' + m.group(1), m.end())
                    end = n if close < 0 else close + 1 + len(m.group(1))
                elif tok.endswith('"'):
                    mm = _RS_STR_BODY.match(text, m.end())
                    end = mm.end() if mm else n
                else:  # char literal
                    end = m.end()
                lit = text[start:end]
                src_parts.append(lit)
                quote = '"' if tok.endswith('"') else "'"
                if len(lit) >= 2:
                    clean_parts.append(quote + _blank(lit[1:-1]) + quote)
                else:
                    clean_parts.append(_blank(lit))
            pos = end
        src_parts.append(text[pos:])
        clean_parts.append(text[pos:])
        self.src = "".join(src_parts)
        self.clean = "".join(clean_parts)
        self.match: dict[int, int] = {}
        stack: list[int] = []
        clean = self.clean
        for mb in _RS_BRACKETS.finditer(clean):
            p = mb.start()
            if clean[p] in "([{":
                stack.append(p)
            elif stack:
                self.match[stack.pop()] = p
        self._nl: list[int] | None = None

    def line_of(self, pos: int) -> int:
        if self._nl is None:
            self._nl = [m.start() for m in _RS_NL.finditer(self.src)]
        return bisect.bisect_left(self._nl, pos) + 1


@dataclass(frozen=True)
class RawTest:
    name: str
    file: str
    line: int
    conds: tuple
    ignore: object  # True, False, or a predicate tree


@dataclass
class TargetInventory:
    tests: list
    notes: list  # (class, message) inventory blind spots


@dataclass
class _Mod:
    path: tuple
    dir: Path
    rel: str | None


def _attr_info(attrs: list[str]) -> dict:
    info = {"cfgs": [], "path": None, "test": False, "ignore": False}
    for body in attrs:
        m = _RS_ATTR_PATH.match(body)
        if not m:
            continue
        apath = re.sub(r"\s+", "", m.group(1))
        rest = body[m.end():]
        last = apath.split("::")[-1]
        if apath == "cfg":
            pred = _parse_cfg_body(rest)
            info["cfgs"].append(pred)
        elif apath == "path":
            lit = _RS_STRING_LIT.search(rest)
            if lit:
                info["path"] = lit.group(1)
        elif apath == "ignore":
            info["ignore"] = True
        elif apath == "cfg_attr":
            parsed = _parse_cfg_attr(rest)
            if parsed is not None:
                pred, inner = parsed
                if "ignore" in inner and info["ignore"] is not True:
                    info["ignore"] = pred
                if inner & TEST_ATTRS:
                    info["test"] = True
                    info["cfgs"].append(pred)
        elif last in TEST_ATTRS and not apath.startswith("cfg"):
            info["test"] = True
    return info


def _pred_tokens(text: str) -> list[str]:
    return _RS_PRED_TOK.findall(text)


def _parse_pred(tokens: list[str], i: int):
    if i >= len(tokens):
        raise ValueError("truncated cfg")
    t = tokens[i]
    if t in ("all", "any", "not") and i + 1 < len(tokens) and tokens[i + 1] == "(":
        i += 2
        args = []
        while i < len(tokens) and tokens[i] != ")":
            node, i = _parse_pred(tokens, i)
            args.append(node)
            if i < len(tokens) and tokens[i] == ",":
                i += 1
        return (t, tuple(args)), i + 1
    if i + 2 < len(tokens) and tokens[i + 1] == "=":
        val = tokens[i + 2]
        if val.startswith('"'):
            val = val[1:-1]
        return ("kv", t, val), i + 3
    return ("id", t), i + 1


def _parse_cfg_body(rest: str):
    toks = _pred_tokens(rest)
    if len(toks) < 3 or toks[0] != "(":
        return ("id", "__malformed_cfg__")
    try:
        node, _ = _parse_pred(toks, 1)
    except (ValueError, IndexError):
        return ("id", "__malformed_cfg__")
    return node


def _parse_cfg_attr(rest: str):
    toks = _pred_tokens(rest)
    if len(toks) < 3 or toks[0] != "(":
        return None
    try:
        pred, i = _parse_pred(toks, 1)
    except (ValueError, IndexError):
        return None
    inner = {t for t in toks[i:] if re.match(r"[A-Za-z_]", t)}
    return pred, inner


@dataclass(frozen=True)
class CfgCtx:
    features: frozenset
    os: str = "linux"
    arch: str = "x86_64"
    env: str = "gnu"
    family: str = "unix"
    width: str = "64"
    endian: str = "little"
    vendor: str = "unknown"
    debug: bool = True


def ctx_for_target(features, triple: str | None, release: bool) -> CfgCtx:
    if not triple:
        return CfgCtx(frozenset(features), debug=not release)
    parts = triple.split("-")
    arch = parts[0]
    for prefix, canon in (("armv", "arm"), ("thumbv", "arm"), ("i686", "x86"),
                          ("i586", "x86"), ("riscv32", "riscv32"), ("riscv64", "riscv64")):
        if arch.startswith(prefix):
            arch = canon
    rest = "-".join(parts[1:])
    os_name = "none"
    for cand in ("linux", "windows", "darwin", "espidf", "freebsd", "android"):
        if cand in rest:
            os_name = "macos" if cand == "darwin" else cand
    env = "musl" if "musl" in rest else ("gnu" if "gnu" in rest else "")
    family = "unix" if os_name in ("linux", "macos", "freebsd", "android", "espidf") else (
        "windows" if os_name == "windows" else "")
    width = "32" if arch in ("arm", "x86", "riscv32", "xtensa") else "64"
    return CfgCtx(frozenset(features), os=os_name, arch=arch, env=env, family=family,
                  width=width, debug=not release)


@functools.lru_cache(maxsize=None)
def cfg_eval(node, ctx: CfgCtx) -> bool:
    kind = node[0]
    if kind == "all":
        return all(cfg_eval(a, ctx) for a in node[1])
    if kind == "any":
        return any(cfg_eval(a, ctx) for a in node[1])
    if kind == "not":
        return not cfg_eval(node[1][0], ctx) if node[1] else True
    if kind == "id":
        name = node[1]
        if name == "test":
            return True
        if name == "unix":
            return ctx.family == "unix"
        if name == "windows":
            return ctx.family == "windows"
        if name == "debug_assertions":
            return ctx.debug
        return False
    key, val = node[1], node[2]
    if key == "feature":
        return val in ctx.features
    table = {
        "target_os": ctx.os, "target_arch": ctx.arch, "target_env": ctx.env,
        "target_family": ctx.family, "target_pointer_width": ctx.width,
        "target_endian": ctx.endian, "target_vendor": ctx.vendor, "panic": "unwind",
    }
    if key in table:
        return table[key] == val
    if key == "target_has_atomic":
        return val in ("8", "16", "32", "64", "ptr")
    return False


class RustCrateParser:
    """Collect the test functions of one crate target from its root file."""

    def __init__(self, cache: dict) -> None:
        self.files = cache
        self.tests: list[RawTest] = []
        self.notes: list[tuple] = []
        self.macros: dict[str, list] = {}
        self.root_dir: Path | None = None

    def load(self, path: Path) -> RustFile | None:
        key = str(path)
        if key in self.files:
            return self.files[key]
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            self.files[key] = None
            return None
        rf = RustFile(path, text)
        self.files[key] = rf
        return rf

    def parse(self, root: Path) -> TargetInventory:
        rf = self.load(root)
        if rf is None:
            self.notes.append(("module-missing", f"target root {root} is missing"))
            return TargetInventory([], self.notes)
        self.scan(rf, 0, len(rf.clean), _Mod((), root.parent, None), (), 0)
        return TargetInventory(self.tests, self.notes)

    def _close(self, rf: RustFile, pos: int, end: int) -> int:
        close = rf.match.get(pos)
        if close is None or close >= end:
            return -1
        return close

    def skip_block_item(self, rf: RustFile, p: int, end: int) -> int:
        while True:
            m = _RS_SKIP_BLOCK.search(rf.clean, p, end)
            if not m:
                return end
            q = m.start()
            if rf.clean[q] == ";":
                return q + 1
            close = self._close(rf, q, end)
            if close < 0:
                return end
            if rf.clean[q] == "{":
                return close + 1
            p = close + 1

    def skip_semi_item(self, rf: RustFile, p: int, end: int) -> int:
        while True:
            m = _RS_SKIP_SEMI.search(rf.clean, p, end)
            if not m:
                return end
            q = m.start()
            if rf.clean[q] == ";":
                return q + 1
            close = self._close(rf, q, end)
            if close < 0:
                return end
            p = close + 1

    def scan(self, rf: RustFile, start: int, end: int, mod: _Mod, conds: tuple, depth: int) -> None:
        if depth > 64:
            self.notes.append(("module-missing", f"module nesting too deep at {rf.path}"))
            return
        clean = rf.clean
        p = start
        attrs: list[str] = []
        local = list(conds)
        while p < end:
            p = _RS_WS.match(clean, p).end()
            if p >= end:
                break
            c = clean[p]
            if c == "#":
                m = _RS_ATTR.match(clean, p)
                if m:
                    bpos = m.end() - 1
                    close = self._close(rf, bpos, end)
                    if close < 0:
                        break
                    body = rf.src[bpos + 1:close].strip()
                    if m.group(1):
                        info = _attr_info([body])
                        local.extend(info["cfgs"])
                    else:
                        attrs.append(body)
                    p = close + 1
                    continue
                p += 1
                attrs = []
                continue
            if c in ";,":
                p += 1
                attrs = []
                continue
            m = _RS_MOD.match(clean, p)
            if m:
                p = self.handle_mod(rf, m, end, mod, tuple(local), attrs, depth)
                attrs = []
                continue
            m = _RS_FN.match(clean, p)
            if m:
                fn_end = self.skip_block_item(rf, m.end(), end)
                info = _attr_info(attrs)
                if info["test"]:
                    self.tests.append(RawTest(
                        "::".join(mod.path + (m.group(1),)), str(rf.path),
                        rf.line_of(m.start(1)), tuple(local) + tuple(info["cfgs"]),
                        info["ignore"]))
                p = fn_end
                attrs = []
                continue
            m = _RS_MACRO_RULES.match(clean, p)
            if m:
                bpos = m.end() - 1
                close = self._close(rf, bpos, end)
                if close < 0:
                    break
                self.macros[m.group(1)] = self.macro_rules(rf, bpos, close)
                p = close + 1
                attrs = []
                continue
            m = _RS_BLOCK_ITEM.match(clean, p)
            if m:
                p = self.skip_block_item(rf, m.end(), end)
                attrs = []
                continue
            m = _RS_SEMI_ITEM.match(clean, p)
            if m:
                p = self.skip_semi_item(rf, m.end(), end)
                attrs = []
                continue
            m = _RS_MACRO_CALL.match(clean, p)
            if m:
                p = self.handle_macro_call(rf, m, end, mod, tuple(local), attrs, depth)
                attrs = []
                continue
            if c in "([{":
                close = self._close(rf, p, end)
                p = end if close < 0 else close + 1
            else:
                w = _RS_WORD.match(clean, p)
                p = w.end() if w else p + 1
            attrs = []

    def handle_mod(self, rf, m, end, mod: _Mod, conds: tuple, attrs, depth) -> int:
        name = m.group(1)
        info = _attr_info(attrs)
        child_conds = conds + tuple(info["cfgs"])
        if m.group(2) == "{":
            bpos = m.end() - 1
            close = self._close(rf, bpos, end)
            if close < 0:
                return end
            if info["path"] is not None:
                cdir = mod.dir / info["path"]
            else:
                cdir = (mod.dir / mod.rel / name) if mod.rel else (mod.dir / name)
            self.scan(rf, bpos + 1, close, _Mod(mod.path + (name,), cdir, None),
                      child_conds, depth + 1)
            return close + 1
        if info["path"] is not None:
            fpath = Path(os.path.normpath(mod.dir / info["path"]))
            crel = None
        else:
            base = (mod.dir / mod.rel) if mod.rel else mod.dir
            f1 = base / f"{name}.rs"
            f2 = base / name / "mod.rs"
            if f1.is_file():
                fpath, crel = f1, name
            elif f2.is_file():
                fpath, crel = f2, None
            else:
                fpath, crel = None, None
        child_rf = self.load(fpath) if fpath is not None else None
        if child_rf is None:
            self.notes.append(("module-missing", (
                f"module {'::'.join(mod.path + (name,))} declared at "
                f"{rf.path}:{rf.line_of(m.start())} has no source file"), child_conds))
            return m.end()
        self.scan(child_rf, 0, len(child_rf.clean),
                  _Mod(mod.path + (name,), fpath.parent, crel), child_conds, depth + 1)
        return m.end()

    def macro_rules(self, rf: RustFile, open_pos: int, close_pos: int) -> list:
        rules = []
        clean = rf.clean
        p = open_pos + 1
        while p < close_pos:
            p = _RS_WS.match(clean, p).end()
            if p >= close_pos or clean[p] not in "([{":
                break
            pat_close = self._close(rf, p, close_pos + 1)
            if pat_close < 0:
                break
            q = _RS_WS.match(clean, pat_close + 1).end()
            if not clean.startswith("=>", q):
                break
            q = _RS_WS.match(clean, q + 2).end()
            if q >= close_pos or clean[q] not in "([{":
                break
            body_close = self._close(rf, q, close_pos + 1)
            if body_close < 0:
                break
            pattern = rf.src[p + 1:pat_close]
            body = rf.src[q + 1:body_close]
            # Inline modules the rule body emits (`mod $m { ... }`): a test
            # inside one is named <caller module>::<m>::<test>, not
            # <caller module>::<test>.
            body_mods = []
            for mm in re.finditer(r"\bmod\s+(\$?[A-Za-z_][A-Za-z0-9_]*)\s*\{", rf.clean[q + 1:body_close]):
                open_abs = q + 1 + mm.end() - 1
                close_abs = rf.match.get(open_abs, body_close)
                body_mods.append((mm.end() - 1, close_abs - (q + 1), mm.group(1)))
            tests = []
            for mt in _RS_MACRO_TEST.finditer(body):
                apath = re.sub(r"\s+", "", mt.group(1))
                if apath.split("::")[-1] in TEST_ATTRS and not apath.startswith("cfg"):
                    ignored = bool(re.search(r"#\s*\[\s*ignore\b", mt.group(2) or ""))
                    enclosing = tuple(name for o, c, name in sorted(body_mods)
                                      if o < mt.start() < c)
                    tests.append((mt.group(3), ignored, enclosing))
            if "$(" in pattern:
                pvars = None
            else:
                pvars = []
                for piece in pattern.split(","):
                    piece = piece.strip()
                    if not piece:
                        continue
                    mv = re.match(r"\$([A-Za-z_][A-Za-z0-9_]*)\s*:", piece)
                    pvars.append(mv.group(1) if mv else None)
            rules.append((pvars, tests))
            p = body_close + 1
            p = _RS_WS.match(clean, p).end()
            if p < close_pos and clean[p] == ";":
                p += 1
        return rules

    def split_args(self, rf: RustFile, open_pos: int, close_pos: int) -> list[str]:
        args = []
        clean = rf.clean
        p = open_pos + 1
        seg_start = p
        while p < close_pos:
            c = clean[p]
            if c in "([{":
                close = rf.match.get(p, close_pos)
                p = close + 1
                continue
            if c == ",":
                args.append(rf.src[seg_start:p].strip())
                seg_start = p + 1
            p += 1
        tail = rf.src[seg_start:close_pos].strip()
        if tail:
            args.append(tail)
        return args

    def handle_macro_call(self, rf, m, end, mod: _Mod, conds: tuple, attrs, depth) -> int:
        name = m.group(2)
        bpos = m.end() - 1
        close = self._close(rf, bpos, end)
        if close < 0:
            return end
        nxt = _RS_WS.match(rf.clean, close + 1).end()
        after = nxt + 1 if nxt < end and rf.clean[nxt] == ";" else close + 1
        info = _attr_info(attrs)
        call_conds = conds + tuple(info["cfgs"])
        if name == "include" and not m.group(1):
            body = rf.src[bpos + 1:close].strip()
            lit = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', body)
            if lit is None:
                self.notes.append(("macro-unexpanded", (
                    f"include! with a computed path at {rf.path}:{rf.line_of(m.start())}"), call_conds))
                return after
            inc = Path(os.path.normpath(rf.path.parent / lit.group(1)))
            inc_rf = self.load(inc)
            if inc_rf is None:
                self.notes.append(("module-missing", (
                    f"include!({lit.group(1)!r}) at {rf.path}:{rf.line_of(m.start())} "
                    "has no source file"), call_conds))
                return after
            # rustc's expand_include re-roots module resolution at the included
            # file's directory (relative: None) for `mod x;` and `#[path]` inside it.
            self.scan(inc_rf, 0, len(inc_rf.clean), _Mod(mod.path, inc.parent, None),
                      call_conds, depth + 1)
            return after
        rules = self.macros.get(name)
        if rules and any(tests for _, tests in rules):
            args = self.split_args(rf, bpos, close)
            chosen = None
            for pvars, tests in rules:
                if pvars is not None and len(pvars) == len(args):
                    chosen = (pvars, tests)
                    break
            if chosen is None:
                self.notes.append(("macro-unexpanded", (
                    f"{name}! at {rf.path}:{rf.line_of(m.start())} uses a rule the "
                    "scanner cannot expand"), call_conds))
                return after
            pvars, tests = chosen

            def resolve(token):
                if not token.startswith("$"):
                    return token
                var = token[1:]
                if var not in pvars:
                    return None
                arg = args[pvars.index(var)]
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", arg):
                    self.notes.append(("macro-unexpanded", (
                        f"{name}! at {rf.path}:{rf.line_of(m.start())} names a test "
                        "or module with a non-identifier"), call_conds))
                    return None
                return arg

            for token, ignored, enclosing in tests:
                parts = [resolve(t) for t in enclosing + (token,)]
                if any(p is None for p in parts):
                    continue
                self.tests.append(RawTest("::".join(mod.path + tuple(parts)), str(rf.path),
                                          rf.line_of(m.start(2)), call_conds, ignored))
            return after
        if rf.clean[bpos] == "{" and name != "macro_rules":
            self.scan(rf, bpos + 1, close, mod, call_conds, depth + 1)
        return after


def evaluate_inventory(inv: TargetInventory, ctx: CfgCtx) -> tuple[list, list]:
    """Return ([(name, ignored, file, line)], [(class, message)]) under ctx."""
    out = []
    for t in inv.tests:
        if all(cfg_eval(c, ctx) for c in t.conds):
            ign = t.ignore if isinstance(t.ignore, bool) else cfg_eval(t.ignore, ctx)
            out.append((t.name, bool(ign), t.file, t.line))
    notes = []
    for note in inv.notes:
        cls, msg = note[0], note[1]
        conds = note[2] if len(note) > 2 else ()
        if all(cfg_eval(c, ctx) for c in conds):
            notes.append((cls, msg))
    return out, notes


# --------------------------------------------------------------------------
# Cargo workspace model
# --------------------------------------------------------------------------

@dataclass
class Target:
    kind: str  # lib | bin | test
    name: str
    root: Path
    harness: bool = True
    test_default: bool = True
    required: tuple = ()


@dataclass
class Dep:
    key: str
    path: Path | None
    features: tuple
    default_features: bool
    optional: bool
    kind: str  # normal | dev | build


@dataclass
class Package:
    name: str
    dir: Path
    features: dict
    targets: list
    deps: list

    def dep(self, key: str):
        for d in self.deps:
            if d.key == key:
                return d
        return None

    def optional_names(self) -> set:
        return {d.key for d in self.deps if d.optional}


class Workspace:
    def __init__(self, root: Path, members: list, default_members: list) -> None:
        self.root = root
        self.members = members
        self.default_members = default_members
        self.by_name = {p.name: p for p in members}
        self.by_dir = {os.path.normpath(str(p.dir)): p for p in members}

    def pkg_at(self, path: Path | None):
        if path is None:
            return None
        return self.by_dir.get(os.path.normpath(str(path)))


def _target_entries(manifest: dict, key: str) -> list:
    val = manifest.get(key, [])
    return val if isinstance(val, list) else []


def load_package(pdir: Path, manifest: dict, ws_manifest: dict | None, ws_root: Path) -> Package:
    pkg = manifest.get("package", {})
    name = pkg.get("name")
    if not isinstance(name, str):
        raise InputError(f"{pdir / 'Cargo.toml'}: [package] has no name")
    features = {k: list(v) for k, v in manifest.get("features", {}).items()}
    targets: list[Target] = []
    lib = manifest.get("lib")
    lib_path = pdir / (lib.get("path") if isinstance(lib, dict) and lib.get("path") else "src/lib.rs")
    if (isinstance(lib, dict) and lib.get("path")) or lib_path.is_file():
        lt = lib if isinstance(lib, dict) else {}
        targets.append(Target("lib", lt.get("name", name.replace("-", "_")), lib_path,
                              bool(lt.get("harness", True)), bool(lt.get("test", True)),
                              tuple(lt.get("required-features", ()))))

    def infer(kind_dir: Path, main_name: str | None) -> dict:
        found = {}
        if main_name is not None and (pdir / "src" / "main.rs").is_file():
            found[main_name] = pdir / "src" / "main.rs"
        if kind_dir.is_dir():
            for f in sorted(kind_dir.iterdir()):
                if f.is_file() and f.suffix == ".rs":
                    found[f.stem] = f
                elif f.is_dir() and (f / "main.rs").is_file():
                    found[f.name] = f / "main.rs"
        return found

    inferred_bins = infer(pdir / "src" / "bin", name)
    explicit_bins = _target_entries(manifest, "bin")
    bins: dict[str, Target] = {}
    if pkg.get("autobins", True) is not False:
        for bname, bpath in inferred_bins.items():
            bins[bname] = Target("bin", bname, bpath)
    for entry in explicit_bins:
        bname = entry.get("name")
        if not bname:
            continue
        bpath = pdir / entry["path"] if entry.get("path") else inferred_bins.get(
            bname, pdir / "src" / "bin" / f"{bname}.rs")
        bins[bname] = Target("bin", bname, bpath, bool(entry.get("harness", True)),
                             bool(entry.get("test", True)),
                             tuple(entry.get("required-features", ())))
    targets.extend(bins[k] for k in sorted(bins))

    inferred_tests = infer(pdir / "tests", None)
    tests: dict[str, Target] = {}
    if pkg.get("autotests", True) is not False:
        for tname, tpath in inferred_tests.items():
            tests[tname] = Target("test", tname, tpath)
    for entry in _target_entries(manifest, "test"):
        tname = entry.get("name")
        if not tname:
            continue
        tpath = pdir / entry["path"] if entry.get("path") else inferred_tests.get(
            tname, pdir / "tests" / f"{tname}.rs")
        tests[tname] = Target("test", tname, tpath, bool(entry.get("harness", True)),
                              bool(entry.get("test", True)),
                              tuple(entry.get("required-features", ())))
    targets.extend(tests[k] for k in sorted(tests))

    ws_deps = (ws_manifest or {}).get("workspace", {}).get("dependencies", {})
    deps: list[Dep] = []

    def add_deps(table: dict, kind: str) -> None:
        for key, spec in table.items():
            if isinstance(spec, str):
                deps.append(Dep(key, None, (), True, False, kind))
                continue
            if not isinstance(spec, dict):
                continue
            path = None
            feats = list(spec.get("features", []))
            default = spec.get("default-features", spec.get("default_features", True))
            if spec.get("workspace") is True:
                base = ws_deps.get(key, {})
                if isinstance(base, dict):
                    if base.get("path"):
                        path = Path(os.path.normpath(ws_root / base["path"]))
                    feats = list(base.get("features", [])) + feats
                    default = base.get("default-features", base.get("default_features", default))
            elif spec.get("path"):
                path = Path(os.path.normpath(pdir / spec["path"]))
            deps.append(Dep(key, path, tuple(feats), bool(default), bool(spec.get("optional")), kind))

    for kind, section in (("normal", "dependencies"), ("dev", "dev-dependencies"),
                          ("build", "build-dependencies")):
        add_deps(manifest.get(section, {}), kind)
    for spec, tables in manifest.get("target", {}).items():
        host_ok = True
        if spec.startswith("cfg("):
            host_ok = cfg_eval(_parse_cfg_body(spec[3:]), CfgCtx(frozenset()))
        elif "linux" not in spec:
            host_ok = False
        if not host_ok or not isinstance(tables, dict):
            continue
        for kind, section in (("normal", "dependencies"), ("dev", "dev-dependencies")):
            add_deps(tables.get(section, {}), kind)
    return Package(name, pdir, features, targets, deps)


_WS_CACHE: dict = {}


def load_workspace(start_dir: Path, repo_root: Path) -> Workspace | None:
    """Find the cargo workspace that owns start_dir (walking up to repo_root)."""
    cur = Path(os.path.normpath(start_dir))
    root_res = Path(os.path.normpath(repo_root))
    first_manifest = None
    while True:
        cand = cur / "Cargo.toml"
        if cand.is_file():
            if first_manifest is None:
                first_manifest = cand
            data = _read_manifest(cand)
            if "workspace" in data:
                return _workspace_from(cur, data, repo_root)
        if cur == root_res or cur.parent == cur or root_res not in cur.parents:
            break
        cur = cur.parent
    if first_manifest is not None:
        return _workspace_from(first_manifest.parent, None, repo_root)
    return None


@functools.lru_cache(maxsize=None)
def _read_manifest_cached(path: str) -> dict:
    return toml_loads(Path(path).read_text(encoding="utf-8"))


def _read_manifest(path: Path) -> dict:
    return _read_manifest_cached(str(path))


def _workspace_from(root: Path, ws_manifest: dict | None, repo_root: Path) -> Workspace:
    key = str(root)
    if key in _WS_CACHE:
        return _WS_CACHE[key]
    members: list[Package] = []
    default_members: list[Package] = []
    if ws_manifest is None:
        manifest = _read_manifest(root / "Cargo.toml")
        pkg = load_package(root, manifest, None, root)
        members = [pkg]
        default_members = [pkg]
    else:
        wsec = ws_manifest.get("workspace", {})
        excludes = {os.path.normpath(str(root / e)) for e in wsec.get("exclude", [])}
        dirs: list[Path] = []
        for pattern in wsec.get("members", []):
            for hit in sorted(glob.glob(str(root / pattern))):
                d = Path(os.path.normpath(hit))
                if (d / "Cargo.toml").is_file() and str(d) not in excludes and d not in dirs:
                    dirs.append(d)
        if "package" in ws_manifest and root not in dirs:
            dirs.insert(0, root)
        for d in dirs:
            manifest = ws_manifest if d == root else _read_manifest(d / "Cargo.toml")
            members.append(load_package(d, manifest, ws_manifest, root))
        by_dir = {os.path.normpath(str(p.dir)): p for p in members}
        dm = wsec.get("default-members")
        if dm:
            for pattern in dm:
                for hit in sorted(glob.glob(str(root / pattern))):
                    p = by_dir.get(os.path.normpath(hit))
                    if p is not None and p not in default_members:
                        default_members.append(p)
        elif "package" in ws_manifest:
            default_members = [by_dir[os.path.normpath(str(root))]]
        else:
            default_members = list(members)
    ws = Workspace(root, members, default_members)
    _WS_CACHE[key] = ws
    return ws


def unify_features(ws: Workspace, selected: list, requests: dict, all_features: bool,
                   no_default: bool) -> dict:
    """Resolver-2 style feature unification over workspace path packages."""
    enabled: dict[str, set] = {p.name: set() for p in ws.members}
    active_deps: set = set()
    activated: set = set()

    def link(pkg: Package, dep: Dep) -> None:
        key = (pkg.name, dep.key)
        if key in active_deps:
            return
        active_deps.add(key)
        target = ws.pkg_at(dep.path)
        if target is None:
            return
        if dep.default_features and "default" in target.features:
            add(target, "default")
        for f in dep.features:
            add(target, f)
        activate(target, False)

    def add(pkg: Package, feat: str) -> None:
        if feat.startswith("dep:"):
            d = pkg.dep(feat[4:])
            if d is not None:
                link(pkg, d)
            return
        if "/" in feat:
            dname, sub = feat.split("/", 1)
            weak = dname.endswith("?")
            dname = dname.rstrip("?")
            d = pkg.dep(dname)
            if d is None:
                return
            if not weak:
                link(pkg, d)
            if (pkg.name, d.key) in active_deps:
                target = ws.pkg_at(d.path)
                if target is not None:
                    add(target, sub)
            return
        bucket = enabled.setdefault(pkg.name, set())
        if feat in bucket:
            return
        bucket.add(feat)
        for sub in pkg.features.get(feat, []):
            add(pkg, sub)
        if feat not in pkg.features:
            d = pkg.dep(feat)
            if d is not None and d.optional:
                link(pkg, d)

    def activate(pkg: Package, with_dev: bool) -> None:
        key = (pkg.name, with_dev)
        if key in activated:
            return
        activated.add(key)
        for d in pkg.deps:
            if d.optional or d.kind == "build":
                continue
            if d.kind == "dev" and not with_dev:
                continue
            link(pkg, d)

    for pkg in selected:
        if not no_default and "default" in pkg.features:
            add(pkg, "default")
        if all_features:
            for f in sorted(pkg.features):
                add(pkg, f)
            for name in sorted(pkg.optional_names()):
                add(pkg, name)
        for f in sorted(requests.get(pkg.name, ())):
            add(pkg, f)
    for pkg in selected:
        activate(pkg, True)
    return enabled


# --------------------------------------------------------------------------
# cargo test argument model
# --------------------------------------------------------------------------

_CARGO_VALUE = {
    "-p", "--package", "--exclude", "--bin", "--test", "--example", "--bench",
    "--features", "-F", "--target", "--manifest-path", "--color", "-j", "--jobs",
    "--message-format", "--profile", "--target-dir", "-Z", "--config", "--lockfile-path",
}
_HARNESS_VALUE = {"--skip", "--test-threads", "--format", "--color", "--logfile", "-Z",
                  "--shuffle-seed"}


@dataclass
class CargoTest:
    packages: list = field(default_factory=list)
    workspace: bool = False
    exclude: list = field(default_factory=list)
    lib: bool = False
    bins: bool = False
    bin_names: list = field(default_factory=list)
    tests: bool = False
    test_names: list = field(default_factory=list)
    examples: bool = False
    benches: bool = False
    all_targets: bool = False
    doc: bool = False
    features: list = field(default_factory=list)
    all_features: bool = False
    no_default: bool = False
    manifest_path: str | None = None
    target: str | None = None
    release: bool = False
    no_run: bool = False
    filters: list = field(default_factory=list)
    exact: bool = False
    skips: list = field(default_factory=list)
    ignored: str = "default"
    list_mode: bool = False

    def explicit_targets(self) -> bool:
        return any((self.lib, self.bins, self.bin_names, self.tests, self.test_names,
                    self.examples, self.benches, self.all_targets, self.doc))


def parse_cargo_test(argv: list) -> CargoTest:
    ct = CargoTest()
    if "--" in argv:
        k = argv.index("--")
        cargo_side, harness = argv[:k], argv[k + 1:]
    else:
        cargo_side, harness = list(argv), []
    positionals = []
    i = 0
    while i < len(cargo_side):
        a = cargo_side[i]
        opt, eq, val = a.partition("=")
        if a.startswith("-") and eq and opt in _CARGO_VALUE:
            value = val
            i += 1
        elif a in _CARGO_VALUE:
            if i + 1 >= len(cargo_side):
                raise ProseError(f"{a} without a value")
            value = cargo_side[i + 1]
            opt = a
            i += 2
        elif a.startswith("-"):
            flag = a
            i += 1
            if flag == "--lib":
                ct.lib = True
            elif flag == "--bins":
                ct.bins = True
            elif flag == "--tests":
                ct.tests = True
            elif flag == "--examples":
                ct.examples = True
            elif flag == "--benches":
                ct.benches = True
            elif flag == "--all-targets":
                ct.all_targets = True
            elif flag == "--doc":
                ct.doc = True
            elif flag in ("--workspace", "--all"):
                ct.workspace = True
            elif flag == "--all-features":
                ct.all_features = True
            elif flag == "--no-default-features":
                ct.no_default = True
            elif flag in ("--release", "-r"):
                ct.release = True
            elif flag == "--no-run":
                ct.no_run = True
            elif re.fullmatch(r"-j[0-9]+", flag) or re.fullmatch(r"-p[A-Za-z0-9_-]+", flag):
                if flag.startswith("-p"):
                    ct.packages.append(flag[2:])
            continue
        else:
            positionals.append(a)
            i += 1
            continue
        if opt in ("-p", "--package"):
            ct.packages.append(value.split("@")[0])
        elif opt == "--exclude":
            ct.exclude.append(value)
        elif opt == "--bin":
            ct.bin_names.append(value)
        elif opt == "--test":
            ct.test_names.append(value)
        elif opt in ("--example", "--bench"):
            ct.examples = ct.examples or opt == "--example"
        elif opt in ("--features", "-F"):
            ct.features.extend(f for f in re.split(r"[\s,]+", value) if f)
        elif opt == "--target":
            ct.target = value
        elif opt == "--manifest-path":
            ct.manifest_path = value
        elif opt == "--profile" and value == "release":
            ct.release = True
    if len(positionals) > 1:
        raise ProseError(f"more than one positional ({positionals!r})")
    ct.filters.extend(positionals)
    i = 0
    while i < len(harness):
        a = harness[i]
        opt, eq, _ = a.partition("=")
        if a in _HARNESS_VALUE:
            if a == "--skip" and i + 1 < len(harness):
                ct.skips.append(harness[i + 1])
            i += 2
            continue
        if a.startswith("-") and eq and opt in _HARNESS_VALUE:
            if opt == "--skip":
                ct.skips.append(a.split("=", 1)[1])
            i += 1
            continue
        if a == "--exact":
            ct.exact = True
        elif a == "--ignored":
            ct.ignored = "only"
        elif a == "--include-ignored":
            ct.ignored = "include"
        elif a == "--list":
            ct.list_mode = True
        elif not a.startswith("-"):
            ct.filters.append(a)
        i += 1
    return ct


# --------------------------------------------------------------------------
# Selectors and their extraction
# --------------------------------------------------------------------------

@dataclass
class Selector:
    source: str
    line: int
    origin: str            # shell | workflow | make | trace | registry
    raw: str
    cwd: str | None        # repo-relative; None when unknown
    via: str               # cargo | run_exact | run_filtered | registry | none
    argv: list             # cargo test argv (without `cargo test`)
    expects: list = field(default_factory=list)
    single: bool = False
    unresolved: str = ""   # non-empty: why it cannot be evaluated
    wrapper_error: str = ""
    registry: dict | None = None
    strict_workspace: bool = False
    preset: list = field(default_factory=list)  # [(severity, class, message)] found while scanning

    def key(self) -> tuple:
        return (self.cwd, tuple(self.argv), tuple(self.expects), self.single, self.via,
                self.unresolved, self.wrapper_error, json.dumps(self.registry, sort_keys=True),
                tuple(tuple(p) for p in self.preset))


_SHELL_OPS = {";", "&&", "||", "|", "(", ")", "&", ";;", "|&", "&;"}
_LEAD_WORDS = {"if", "then", "do", "else", "elif", "while", "until", "!", "{", "}", "fi", "done"}
# Commands that run their trailing words as a command:
# name -> (options that take a separate value, positional words before the command).
_WRAPPERS = {
    "env": ({"-u", "--unset", "-C", "--chdir"}, 0),
    "nice": ({"-n", "--adjustment"}, 0),
    "ionice": ({"-c", "--class", "-n", "--classdata"}, 0),
    "time": ({"-f", "--format", "-o", "--output"}, 0),
    "nohup": (set(), 0),
    "exec": ({"-a"}, 0),
    "command": (set(), 0),
    "stdbuf": ({"-i", "-o", "-e", "--input", "--output", "--error"}, 0),
    "setsid": (set(), 0),
    "unbuffer": (set(), 0),
    "chrt": (set(), 1),
    "taskset": (set(), 1),
    "timeout": ({"-s", "-k", "--signal", "--kill-after"}, 1),
    "flock": ({"-w", "-E", "--timeout", "--conflict-exit-code"}, 1),
    "systemd-run": ({"-p", "--property", "-u", "--unit", "-E", "--setenv", "--slice", "-M",
                     "--machine", "--uid", "--gid", "--working-directory", "--description"}, 0),
    "sudo": ({"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D"}, 0),
    "doas": ({"-u", "-C"}, 0),
    "xargs": ({"-n", "-I", "-P", "-d", "-L", "-a", "-s", "-E", "--max-args", "--replace",
               "--max-procs", "--delimiter", "--max-lines", "--arg-file", "--max-chars",
               "--eof"}, 0),
}
_DECL_WORDS = {"local", "declare", "typeset", "readonly", "export"}
_NON_EXEC_WORDS = {"echo", "printf", ":", "[", "[[", "test", "true", "false"}
_CARGO_GLOBAL_FLAGS = {"--locked", "--offline", "--frozen", "-q", "--quiet", "-v", "-vv",
                       "--verbose"}
_CARGO_GLOBAL_VALUES = {"--color", "-Z", "--config"}
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_POSREF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*|[1-9])\}|\$([A-Za-z_][A-Za-z0-9_]*|[1-9])")
_TEMPLATE_ARGS = ("$@", "${@}", "$*", "${*}")
_TRIGGER = re.compile(r"cargo|run_exact_cargo_test\.sh|run_filtered_cargo_test\.sh|"
                      r"release_test_gate\.py|\brtg\b")
RECURSE_COMMANDS = {"require_pattern"}
_HEREDOC = re.compile(r"(?<!<)<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
_SELF_DIR = re.compile(
    r'\$\(\s*dirname\s+(?:--\s+)?"?\$(?:0|\{0\}|\{BASH_SOURCE(?:\[0\])?\}|BASH_SOURCE)"?\s*\)'
    r'|\$\{(?:0|BASH_SOURCE(?:\[0\])?)%/\*\}')
_PV_CD = re.compile(
    r'^\s*(?:(?:export|local|readonly)\s+)?([A-Za-z_][A-Za-z0-9_]*)=\$\(\s*(?:CDPATH=\S*\s+)?'
    r'(?:builtin\s+)?cd\s+(?:-[PL]\s+)?(?:--\s+)?("?)([^"\s;&)]*)\2\s*(?:&&|;)\s*pwd'
    r'(?:\s+-[PL])?\s*\)\s*$')
_PV_PWD = re.compile(r'^\s*(?:(?:export|local|readonly)\s+)?([A-Za-z_][A-Za-z0-9_]*)='
                     r'(?:\$\(\s*pwd(?:\s+-[PL])?\s*\)|"\$\(\s*pwd(?:\s+-[PL])?\s*\)")\s*$')
_PV_PLAIN = re.compile(r'^\s*(?:(?:export|local|readonly)\s+)?([A-Za-z_][A-Za-z0-9_]*)=("?)'
                       r'(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?(?:/[^"\s;&|]*)?)\2\s*$')


def _shell_scan_quotes(text: str, state: str | None) -> tuple[str | None, str]:
    """Return (quote state at end, text with quoted spans and comments blanked)."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if state is None:
            if c == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if c in "'\"":
                state = c
                out.append(" ")
            elif c == "#" and (i == 0 or text[i - 1] in " \t;&|()"):
                out.append(" " * (n - i))
                break
            else:
                out.append(c)
        elif state == "'":
            if c == "'":
                state = None
            out.append(" ")
        else:
            if c == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if c == '"':
                state = None
            out.append(" ")
        i += 1
    return state, "".join(out)


def _backticks(text: str) -> str:
    """Rewrite `cmd` substitutions (outside single quotes) as $(cmd)."""
    if "`" not in text:
        return text
    out = []
    state = None
    open_tick = False
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and state != "'" and i + 1 < len(text):
            out.append(text[i:i + 2])
            i += 2
            continue
        if state is None and c in "'\"":
            state = c
        elif state == c:
            state = None
        if c == "`" and state != "'":
            out.append(")" if open_tick else "$(")
            open_tick = not open_tick
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _quoted_substitutions(text: str) -> list:
    """Inner text of each $( ... ) inside double quotes (outside single quotes).

    Unquoted substitutions are split into separate commands by the tokenizer;
    a double-quoted one stays inside one word, so it is scanned on its own.
    """
    found = []
    state = None
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\" and state != "'" and i + 1 < n:
            i += 2
            continue
        if state is None and c in "'\"":
            state = c
        elif state == c:
            state = None
        elif state == '"' and text.startswith("$(", i) and not text.startswith("$((", i):
            depth = 0
            j = i + 1
            while j < n:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            found.append(text[i + 2:j])
            i = j
        i += 1
    return found


@dataclass
class LogicalLine:
    start: int
    text: str
    phys: list            # [(lineno, text)]
    bare: str             # quotes and comments blanked
    heredoc: list | None = None   # body rows [(lineno, text)] owned by this line
    in_heredoc: bool = False


def assemble_shell(lines: list) -> list:
    out: list[LogicalLine] = []
    i = 0
    n = len(lines)
    while i < n:
        start = i
        state = None
        buf = []
        bare_parts = []
        while True:
            lineno, text = lines[i]
            cont = state is None and text.endswith("\\") and not text.endswith("\\\\")
            state, bare = _shell_scan_quotes(text[:-1] if cont else text, state)
            buf.append(text[:-1] if cont else text)
            bare_parts.append(bare)
            i += 1
            if i >= n or i - start > 5000:  # embedded program text can be long
                break
            if state is None and not cont:
                break
        if state is not None:
            # Unbalanced quote: fall back to one physical line each.
            for k in range(start, i):
                lineno, text = lines[k]
                out.append(LogicalLine(lineno, text, [lines[k]],
                                       _shell_scan_quotes(text, None)[1]))
            continue
        joined = "\n".join(buf)
        bare = "\n".join(bare_parts)
        ll = LogicalLine(lines[start][0], joined, lines[start:i], bare)
        out.append(ll)
        hd = next((h for h in _HEREDOC.finditer(joined)
                   if bare[h.start():h.start() + 2] == "<<"), None)
        if hd is not None:
            tag = hd.group(3)
            strip_tabs = hd.group(1) == "-"
            body = []
            while i < n:
                lineno, text = lines[i]
                i += 1
                if (text.lstrip("\t") if strip_tabs else text).strip() == tag:
                    break
                body.append((lineno, text))
            ll.heredoc = body
            for lineno, text in body:
                out.append(LogicalLine(lineno, text, [(lineno, text)],
                                       _shell_scan_quotes(text, None)[1], in_heredoc=True))
    return out


_OP_RUN = re.compile(r"&&|\|\||;;|\|&|&;|[;&|()]")


def shell_tokens(text: str) -> list:
    lexer = shlex.shlex(_backticks(text), posix=True, punctuation_chars=";&|()")
    lexer.whitespace_split = True
    lexer.commenters = "#"
    out = []
    for tok in lexer:
        # shlex groups adjacent punctuation (`()`, `);`, `)|`): split it into operators.
        if tok and len(tok) > 1 and all(c in ";&|()" for c in tok) and tok not in _SHELL_OPS:
            out.extend(_OP_RUN.findall(tok))
        else:
            out.append(tok)
    return out


def split_commands(tokens: list) -> list:
    return [cmd for cmd, _ in split_commands_at(tokens)]


def split_commands_at(tokens: list) -> list:
    """[(command tokens, index of its first token)]"""
    cmds = []
    cur: list = []
    first = 0
    for k, t in enumerate(tokens):
        if t in _SHELL_OPS:
            if cur:
                cmds.append((cur, first))
            cur = []
            first = k + 1
        else:
            cur.append(t)
    if cur:
        cmds.append((cur, first))
    return cmds


def _basename(token: str) -> str:
    return token.rstrip("/").rsplit("/", 1)[-1]


def _is_cargo_word(token: str) -> bool:
    if _basename(token) == "cargo":
        return True
    m = re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=]([^}]*)\}", token)
    return bool(m) and _basename(m.group(1)) == "cargo"


def _skip_wrappers(tokens: list, i: int, seen: list | None = None) -> int:
    while i < len(tokens):
        t = tokens[i]
        if _ASSIGN.match(t) or t in _LEAD_WORDS:
            i += 1
            continue
        name = _basename(t)
        if name == "rustup" and i + 2 < len(tokens) and tokens[i + 1] == "run":
            if seen is not None:
                seen.append(name)
            i += 3
            continue
        spec = _WRAPPERS.get(name)
        if spec is None:
            break
        if seen is not None:
            seen.append(name)
        values, positional = spec
        i += 1
        while i < len(tokens):
            a = tokens[i]
            if a == "--":
                i += 1
                break
            if not a.startswith("-") or (a == "-" and name != "env"):
                break
            i += 2 if a in values else 1
        i += positional
    return i


def find_invocation(tokens: list, functions: dict, depth: int = 0):
    """Return (via, argv, expects) or None for one simple command."""
    if depth > 6:
        return None
    i = _skip_wrappers(tokens, 0)
    if i >= len(tokens):
        return None
    t = tokens[i]
    base = _basename(t)
    if base in ("sh", "bash", "dash") and i + 1 < len(tokens):
        nb = _basename(tokens[i + 1])
        if nb in (WRAPPER_EXACT, WRAPPER_FILTER) or nb in RUN_WRAPPERS:
            i += 1
            t, base = tokens[i], nb
    if base in RUN_WRAPPERS:
        rest = tokens[i + 1:]
        return find_invocation(rest[1:] if rest[:1] == ["--"] else rest, functions, depth + 1)
    if base.startswith("python") and i + 1 < len(tokens):
        j = i + 1
        while j < len(tokens) and tokens[j] in ("-I", "-u", "-B", "-E", "-s", "-S", "-X"):
            j += 1
        if j < len(tokens) and _basename(tokens[j]) == RTG_SCRIPT:
            i, t, base = j, tokens[j], RTG_SCRIPT
        elif j < len(tokens) and _basename(tokens[j]) == "run_required_cargo_tests.py":
            rest = tokens[j + 1:]
            if "--" in rest:
                return find_invocation(rest[rest.index("--") + 1:], functions, depth + 1)
    if _is_cargo_word(t):
        j = i + 1
        if j < len(tokens) and tokens[j].startswith("+"):
            j += 1
        pre: list = []
        while j < len(tokens):
            a = tokens[j]
            if a in _CARGO_GLOBAL_FLAGS:
                pre.append(a)
                j += 1
            elif a.split("=", 1)[0] in _CARGO_GLOBAL_VALUES:
                k = 1 if "=" in a else 2
                pre.extend(tokens[j:j + k])
                j += k
            else:
                break
        if j < len(tokens) and tokens[j] in ("test", "t"):
            return ("cargo", pre + tokens[j + 1:], [])
        return None
    if base == WRAPPER_EXACT:
        return ("run_exact", tokens[i + 1:], [])
    if base == WRAPPER_FILTER:
        return ("run_filtered", tokens[i + 1:], [])
    if t == "rtg" or base == RTG_SCRIPT:
        rest = tokens[i + 1:]
        expects = []
        k = 0
        while k < len(rest) and rest[k] != "--":
            a = rest[k]
            if a == "--expect" and k + 1 < len(rest):
                expects.append(rest[k + 1])
                k += 2
            elif a.startswith("--expect="):
                expects.append(a.split("=", 1)[1])
                k += 1
            elif a == "--plain" or ("=" in a and a.startswith("--")):
                k += 1
            elif a.startswith("-"):
                k += 2
            else:
                k += 1
        if k >= len(rest):
            return None
        inner = find_invocation(rest[k + 1:], functions, depth + 1)
        if inner is None:
            return None
        return (inner[0], inner[1], expects + inner[2])
    if t in functions:
        return find_invocation(_expand_function(functions[t], tokens[i + 1:]), functions,
                               depth + 1)
    return None


def _expand_function(fn: tuple, call_args: list) -> list:
    """Instantiate a helper template: "$@" is the arguments after `shift`, and
    $N / a variable bound to $N (before or after a shift) is that argument."""
    nshift, template, posmap = fn
    rest = call_args[nshift:]

    def rep(m):
        name = m.group(1) or m.group(2)
        n = nshift + int(name) if name.isdigit() else posmap.get(name)
        if n is None or not 0 < n <= len(call_args):
            return m.group(0)
        return call_args[n - 1]

    out = []
    for tok in template:
        if tok in _TEMPLATE_ARGS:
            out.extend(rest)
        elif "$" in tok:
            out.append(_POSREF.sub(rep, tok))
        else:
            out.append(tok)
    return out


class ShellContext:
    def __init__(self, root: Path, source: str, origin: str, path_vars: dict,
                 strict_workspace: bool, single: bool = False, expects: tuple = ()) -> None:
        self.root = root
        self.source = source
        self.origin = origin
        self.path_vars = dict(path_vars)  # updated as `X=$(cd ... && pwd)` lines are read
        self.strict_workspace = strict_workspace
        self.single = single
        self.expects = expects
        self.literals: dict = {}
        self.in_pattern = False  # scanning a require_pattern string, not a command line


def _subst(token: str, bindings: dict) -> str:
    def rep(m):
        name = m.group(1) or m.group(2)
        return bindings.get(name, m.group(0))
    return _VAR.sub(rep, token)


def _resolve_cd(cwd: str | None, target: str, path_vars: dict) -> str | None:
    """Resolve a `cd` target. Path variables hold repository-root-relative values."""
    anchored = re.match(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(.*)$", target)
    if anchored and anchored.group(1) in path_vars:
        base, rest = path_vars[anchored.group(1)], anchored.group(2)
        target = _subst(rest.lstrip("/"), path_vars)
        cwd = base
    else:
        target = _subst(target, path_vars)
    if "$" in target or "`" in target or target == "-":
        return cwd if not anchored else None
    if target.startswith("/"):
        return None
    if cwd is None:
        return None
    joined = os.path.normpath(os.path.join(cwd or ".", target or "."))
    if joined.startswith(".."):
        return None
    return "" if joined == "." else joined


def _locate(phys: list, needles: list, default: int) -> int:
    """Line of the first needle, preferring a line where it is not quoted text
    (so `echo "... cargo test ..."` does not claim a selector's line)."""
    for needle in needles:
        if not needle:
            continue
        for lineno, text in phys:
            if needle in text and needle in _shell_scan_quotes(text, None)[1]:
                return lineno
        for lineno, text in phys:
            if needle in text:
                return lineno
    return default


def _assignments(tokens: list):
    """Yield NAME=VALUE words of an assignment-only command (incl. local/export)."""
    for cmd in split_commands(tokens):
        words = cmd[1:] if cmd and cmd[0] in _DECL_WORDS else cmd
        if words and all(_ASSIGN.match(w) or w.startswith("-") for w in words):
            for w in words:
                if _ASSIGN.match(w):
                    yield w.split("=", 1)


def _literal_table(lls: list, path_vars: dict, toks: dict) -> dict:
    """NAME -> [(value, line)] for variables only ever assigned literal values.

    A selector that uses $NAME is evaluated once per value (case-branch and
    single-assignment variables). One non-literal assignment drops NAME.
    """
    values: dict = {}
    bad: set = set()
    for idx, ll in enumerate(lls):
        if ll.in_heredoc:
            continue
        for m in re.finditer(r"(?:^|[\s;&|(])(?:read|getopts|mapfile|readarray)\b([^;&|\n]*)", ll.bare):
            for w in m.group(1).split():
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", w):
                    bad.add(w)
        if "=" not in ll.bare:
            continue
        tokens = toks[idx]
        if tokens is None:
            continue
        for name, val in _assignments(tokens):
            if name in path_vars:
                continue
            if "$" in val or "`" in val or re.search(rf"(^|[\s;&|(]){name}=\(", ll.text) \
                    or re.search(rf"(^|[\s;&|(]){name}\+=", ll.text):
                bad.add(name)
                continue
            entry = values.setdefault(name, [])
            if val not in [v for v, _ in entry]:
                entry.append((val, _locate(ll.phys, [val.split("\n")[0]], ll.start)))
    return {k: v for k, v in values.items() if k not in bad}


def _split_unquoted(text: str, token: str, value: str) -> list:
    """Word-split a substituted value unless the variable is double-quoted."""
    m = _VAR.fullmatch(token)
    if m and re.search(r"\s", value):
        name = m.group(1) or m.group(2)
        if f'"${name}"' not in text and f'"${{{name}}}"' not in text:
            return value.split()
    return [value]


def _word_values(word: str, sctx: ShellContext) -> list | None:
    """[(value, assignment line or None)] a `for` word expands to, or None
    when it cannot be expanded."""
    w = _subst(word, sctx.path_vars)
    if any(c in w for c in "*?[") or "`" in w:
        return None
    if "$" not in w:
        return [(w, None)]
    m = _VAR.fullmatch(w)
    if m and (m.group(1) or m.group(2)) in sctx.literals:
        out = []
        for val, line in sctx.literals[m.group(1) or m.group(2)]:
            out.extend((v, line) for v in val.split())
        return out
    return None


def _loop_head(tokens: list, k: int, sctx: ShellContext, phys: list, start: int):
    """Parse a for/while/until head at tokens[k]; return (kind, data, body_start)."""
    word = tokens[k]
    j = k + 1
    if word == "for":
        if j + 1 < len(tokens) and tokens[j + 1] == "in":
            var = tokens[j]
            words = []
            j += 2
            while j < len(tokens) and tokens[j] not in _SHELL_OPS and tokens[j] != "do":
                words.append(tokens[j])
                j += 1
            bindings = []
            for w in words:
                vals = _word_values(w, sctx)
                if vals is None:
                    bindings.append(({}, None))  # leaves $var unexpanded: unresolved
                    continue
                for v, line in vals:
                    bindings.append(({var: v}, line or _locate(phys, [v], start)))
            return "for", bindings, j
        return "for", [({}, None)], j
    if word == "while":
        while j < len(tokens) and (_ASSIGN.match(tokens[j]) or tokens[j] == "!"):
            j += 1
        if j < len(tokens) and tokens[j] == "read":
            j += 1
            names = []
            while j < len(tokens) and tokens[j] not in _SHELL_OPS and tokens[j] != "do":
                a = tokens[j]
                if a.startswith("-"):
                    j += 2 if a in ("-d", "-n", "-N", "-p", "-t", "-u", "-a") else 1
                    continue
                names.append(a)
                j += 1
            return "read", names, j
    return "other", None, j


_LOOP_WORD = re.compile(r"\b(?:for|while|until|select|done)\b")


def _find_loops(lls: list, toks: dict, sctx: ShellContext) -> list:
    """Loops as (start_line, start_tok, end_line, end_tok, [(bindings, line_hint)]).

    A command at (line, token) is inside the loop when it lies strictly after
    the head and before `done`. for-loops bind their words; while-read loops
    bind the rows of the heredoc on their `done` line.
    """
    loops = []
    stack = []
    for idx, ll in enumerate(lls):
        if ll.in_heredoc or not _LOOP_WORD.search(ll.bare):
            continue
        tokens = toks[idx]
        if tokens is None:
            continue
        for cmd, at in split_commands_at(tokens):
            k = 0
            while k < len(cmd):
                w = cmd[k]
                if w in ("for", "while", "until", "select") and (k == 0 or cmd[k - 1] in _LEAD_WORDS):
                    kind, data, nxt = _loop_head(cmd, k, sctx, ll.phys, ll.start)
                    stack.append((idx, at + k, kind, data))
                    k = nxt
                    continue
                if w == "done" and (k == 0 or cmd[k - 1] in _LEAD_WORDS):
                    if stack:
                        sidx, stok, kind, data = stack.pop()
                        if kind == "for":
                            bindings = data
                        elif kind == "read":
                            bindings = []
                            own = any(t.startswith("<<") and not t.startswith("<<<")
                                      for t in cmd[k + 1:])
                            if ll.heredoc is not None and data and own:
                                for lineno, row in ll.heredoc:
                                    parts = row.split(None, len(data) - 1)
                                    if parts:
                                        bindings.append(({n: (parts[q] if q < len(parts) else "")
                                                          for q, n in enumerate(data)}, lineno))
                        else:
                            bindings = []
                        loops.append((sidx, stok, idx, at + k, bindings))
                k += 1
    return loops


def _function_template(cmds: list, funcs: dict):
    """(shift count, template tokens, {var: absolute $N}) for a helper body, or None."""
    shifts = 0
    posmap: dict = {}
    template = None
    fallback = None
    for cmd in cmds:
        if not cmd:
            continue
        if cmd[0] == "shift":
            if template is None and fallback is None:
                shifts += int(cmd[1]) if len(cmd) > 1 and cmd[1].isdigit() else 1
            continue
        words = cmd[1:] if cmd[0] in _DECL_WORDS else cmd
        if words and all(_ASSIGN.match(w) for w in words):
            for w in words:
                name, val = w.split("=", 1)
                mp = re.fullmatch(r"\$\{?([1-9])\}?", val)
                if mp and template is None and fallback is None:
                    posmap[name] = shifts + int(mp.group(1))
            continue
        if not any(t in _TEMPLATE_ARGS for t in cmd):
            continue
        at = _skip_wrappers(cmd, 0)
        inv = find_invocation(cmd, funcs)
        if inv is None:
            # A generic runner such as `cargo "$@"` or `rustup run TC cargo "$@"`.
            if at < len(cmd) and _is_cargo_word(cmd[at]) and any(
                    t in _TEMPLATE_ARGS for t in cmd[at + 1:]):
                template = template or cmd[at:]
            continue
        if inv[0] == "cargo" and "--list" in cmd:
            fallback = fallback or cmd[at:]
        else:
            template = template or cmd[at:]
    chosen = template or fallback
    return None if chosen is None else (shifts, chosen, posmap)


_FN_HEAD = re.compile(r"\s*(?:function\s+([A-Za-z_][\w-]*)\s*(?:\(\))?|([A-Za-z_][\w-]*)\s*\(\))\s*"
                      r"(\{)?\s*$")
_FN_ONE = re.compile(r"\s*(?:function\s+([A-Za-z_][\w-]*)\s*(?:\(\))?|([A-Za-z_][\w-]*)\s*\(\))\s*"
                     r"\{(.*)\}\s*;?\s*$", re.S)


def _find_functions(lls: list, toks: dict) -> tuple[dict, set]:
    """Shell helpers whose body runs `cargo test ... "$@"` (directly or through
    another helper) become selector templates; returns (functions, body lines)."""
    funcs: dict = {}
    body_idx: set = set()
    for _ in range(3):  # a helper may call one defined after it
        before = dict(funcs)
        k = 0
        while k < len(lls):
            ll = lls[k]
            if ll.in_heredoc:
                k += 1
                continue
            one = _FN_ONE.match(ll.bare)
            if one:
                inner = ll.text[one.start(3):one.end(3)]
                try:
                    cmds = split_commands(shell_tokens(inner))
                except ValueError:
                    cmds = []
                got = _function_template(cmds, funcs)
                if got is not None:
                    funcs[one.group(1) or one.group(2)] = got
                    body_idx.add(k)
                k += 1
                continue
            m = _FN_HEAD.match(ll.bare)
            if not m:
                k += 1
                continue
            indent = len(ll.text) - len(ll.text.lstrip())
            end = k + 1
            while end < len(lls):
                t = lls[end].text
                if t.strip() == "}" and len(t) - len(t.lstrip()) == indent:
                    break
                end += 1
            cmds = []
            lines_with_args = []
            for j in range(k + 1, min(end, len(lls))):
                if lls[j].in_heredoc or toks[j] is None:
                    continue
                cmds.extend(split_commands(toks[j]))
                if any(t in _TEMPLATE_ARGS for t in toks[j]):
                    lines_with_args.append(j)
            got = _function_template(cmds, funcs)
            if got is not None:
                funcs[m.group(1) or m.group(2)] = got
                body_idx.update(lines_with_args)
            k = end + 1
        if funcs == before:
            break
    return funcs, body_idx


def _looks_like_cargo_test(cmd: list) -> bool:
    lead = _skip_wrappers(cmd, 0)
    if lead < len(cmd) and cmd[lead] in _NON_EXEC_WORDS:
        return False
    for k, t in enumerate(cmd):
        if t.startswith("-") or _ASSIGN.match(t) or re.search(r"\s", t):
            continue
        if "cargo" in _basename(t).lower() and any(w in ("test", "t") for w in cmd[k + 1:]):
            return True
    return False


def _update_path_vars(ll: LogicalLine, sctx: ShellContext, cwd: str | None) -> None:
    text = _SELF_DIR.sub("${__SELF_DIR}", ll.text)
    m = _PV_CD.match(text)
    if m:
        got = _resolve_cd(cwd, m.group(3), sctx.path_vars)
        if got is not None:
            sctx.path_vars[m.group(1)] = got
        else:
            sctx.path_vars.pop(m.group(1), None)
        return
    m = _PV_PWD.match(text)
    if m:
        if cwd is not None:
            sctx.path_vars[m.group(1)] = cwd
        return
    m = _PV_PLAIN.match(text)
    if m:
        ref = re.match(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", m.group(3))
        if ref and ref.group(1) in sctx.path_vars:
            got = _resolve_cd(None, m.group(3), sctx.path_vars)
            if got is not None:
                sctx.path_vars[m.group(1)] = got


def scan_shell_lines(lines: list, sctx: ShellContext, cwd: str | None,
                     functions: dict | None = None) -> list:
    lls = assemble_shell(lines)
    toks = _LazyTokens(lls)
    if functions is None:
        sctx.literals = _literal_table(lls, sctx.path_vars, toks)
        functions, fn_body = _find_functions(lls, toks)
    else:
        fn_body = set()
    loops = _find_loops(lls, toks, sctx)
    selectors: list[Selector] = []
    dirstack: list = []
    for idx, ll in enumerate(lls):
        if not ll.in_heredoc:
            _update_path_vars(ll, sctx, cwd)
        if not _TRIGGER.search(ll.text) and not re.search(r"(^|\s)(cd|pushd|popd)(\s|$)", ll.bare) \
                and not any(re.search(rf"(^|[\s;&|(]){re.escape(f)}(\s|$)", ll.bare)
                            for f in functions):
            continue
        tokens = toks[idx]
        if tokens is None:
            continue
        for sub in _quoted_substitutions(_backticks(ll.text)):
            if _TRIGGER.search(sub):
                nested = scan_shell_lines([(ll.start, sub)], sctx, cwd, functions)
                for s in nested:
                    s.line = _locate(ll.phys, [sub.split("\n")[0][:60]], ll.start)
                selectors.extend(nested)
        head = None if ll.in_heredoc else (_FN_HEAD.match(ll.bare) or _FN_ONE.match(ll.bare))
        defname = (head.group(1) or head.group(2)) if head else None
        for cmd, at in split_commands_at(tokens):
            if defname is not None and at == 0 and cmd in ([defname], ["function", defname]):
                continue  # `name() {` defines the helper; it does not call it
            lead = _skip_wrappers(cmd, 0)
            word = cmd[lead] if lead < len(cmd) else ""
            if word in ("cd", "pushd") and lead + 1 < len(cmd):
                if not ll.in_heredoc:
                    target = cmd[lead + 1] if cmd[lead + 1] != "--" else (
                        cmd[lead + 2] if lead + 2 < len(cmd) else "")
                    if word == "pushd":
                        dirstack.append(cwd)
                    cwd = _resolve_cd(cwd, target, sctx.path_vars)
                continue
            if word == "popd":
                if not ll.in_heredoc:
                    cwd = dirstack.pop() if dirstack else None
                continue
            in_fn = idx in fn_body
            enclosing = []
            for sidx, stok, eidx, etok, bindings in loops:
                inside = ((sidx < idx < eidx) or (sidx == idx == eidx and stok < at < etok)
                          or (sidx == idx < eidx and at > stok) or (sidx < idx == eidx and at < etok))
                if inside and bindings and _uses_any(cmd, {n for b, _ in bindings for n in b}):
                    enclosing.append(bindings)
            variants = [({}, None)]
            if enclosing:
                variants = []
                for combo in itertools.product(*enclosing):
                    merged: dict = {}
                    hint = None
                    for b, lineno in combo:
                        merged.update(b)
                        hint = lineno or hint
                    variants.append((merged, hint))
                    if len(variants) > 5000:
                        break
            for bindings, line_hint in variants:
                env = dict(sctx.path_vars)
                env.update(bindings)
                concrete = [_subst(t, env) if "$" in t else t for t in cmd]
                for lit, lit_hint in _literal_variants(concrete, sctx.literals):
                    final: list = []
                    for t in concrete:
                        if "$" in t:
                            final.extend(_split_unquoted(ll.text, t, _subst(t, lit)))
                        else:
                            final.append(t)
                    selectors.extend(_command_selectors(final, ll, sctx, cwd, functions,
                                                        line_hint, in_fn, (lit, lit_hint)))
    # Variants of a variable the selector does not use (e.g. require_pattern's
    # "$workflow" file argument) produce identical selectors: keep one.
    unique: dict = {}
    for sel in selectors:
        unique.setdefault((sel.line, sel.raw) + sel.key(), sel)
    return list(unique.values())


def _uses_any(tokens: list, names: set) -> bool:
    return any((m.group(1) or m.group(2)) in names
               for t in tokens if "$" in t for m in _VAR.finditer(t))


class _LazyTokens(dict):
    """Logical line index -> shell tokens, computed on first use (None when
    the line does not tokenize)."""

    def __init__(self, lls: list) -> None:
        super().__init__()
        self.lls = lls

    def __missing__(self, idx):
        try:
            value = shell_tokens(self.lls[idx].text)
        except ValueError:
            value = None
        self[idx] = value
        return value


def _literal_variants(tokens: list, literals: dict, limit: int = 512) -> list:
    names = []
    for t in tokens:
        for m in _VAR.finditer(t):
            name = m.group(1) or m.group(2)
            if name in literals and name not in names:
                names.append(name)
    if not names:
        return [({}, None)]
    out = []
    for combo in itertools.product(*[literals[n] for n in names]):
        out.append(({n: v for n, (v, _) in zip(names, combo)},
                    combo[0][1] if len(names) == 1 else None))
        if len(out) >= limit:
            break
    return out


def _unrecognized(sctx: ShellContext, ll: LogicalLine, cwd, tokens: list, line_hint,
                  why: str) -> Selector:
    raw = " ".join(shlex.quote(t) for t in tokens)
    sel = Selector(sctx.source, line_hint or _locate(ll.phys, ["cargo"], ll.start), sctx.origin,
                   raw, cwd, "none", [], strict_workspace=sctx.strict_workspace)
    sel.preset.append(("WARN", "unrecognized", why))
    return sel


def _command_selectors(tokens, ll: LogicalLine, sctx: ShellContext, cwd, functions,
                       line_hint, in_fn: bool = False, literal=({}, None)) -> list:
    seen: list = []
    lead = _skip_wrappers(tokens, 0, seen)
    inv = find_invocation(tokens, functions)
    if inv is None:
        word = tokens[lead] if lead < len(tokens) else ""
        nested_ok = word in RECURSE_COMMANDS or (
            _basename(word) in ("sh", "bash", "dash") and "-c" in tokens[lead + 1:lead + 2])
        out = []
        if nested_ok:
            for tok in tokens[lead + 1:]:
                if (" " in tok or "\t" in tok) and _TRIGGER.search(tok):
                    line = line_hint or _locate(ll.phys, [tok.split("\n")[0][:60]], ll.start)
                    saved, sctx.in_pattern = sctx.in_pattern, sctx.in_pattern or word in RECURSE_COMMANDS
                    try:
                        sub = scan_shell_lines([(line, tok)], sctx, cwd, functions)
                    finally:
                        sctx.in_pattern = saved
                    for s in sub:
                        s.line = line
                    out.extend(sub)
        elif not in_fn and _looks_like_cargo_test(tokens):
            out.append(_unrecognized(sctx, ll, cwd, tokens[lead:], line_hint,
                                     "a cargo test command in a shape the scanner does not "
                                     "recognize; its selector is not checked"))
        return out
    via, argv, expects = inv
    raw = " ".join(shlex.quote(t) for t in tokens[lead:])
    if any(t in _TEMPLATE_ARGS for t in argv):
        if in_fn or sctx.in_pattern:
            return []  # a helper's (or pinned wrapper's) own template text
        return [_unrecognized(sctx, ll, cwd, tokens[lead:], line_hint,
                              'cargo test with "$@" outside a helper function the scanner '
                              "recognizes; the selectors its callers pass are not checked")]
    # Values bound once in this file may also appear inside an expanded helper.
    argv = [_subst(t, {k: v[0][0] for k, v in sctx.literals.items() if len(v) == 1})
            if "$" in t else t for t in argv]
    sel = Selector(sctx.source, ll.start, sctx.origin, raw, cwd, via, [],
                   list(sctx.expects) + list(expects), sctx.single,
                   strict_workspace=sctx.strict_workspace)
    if via == "run_exact":
        if not argv:
            sel.wrapper_error = "run_exact_cargo_test.sh needs SELECTOR and cargo args"
            sel.argv = []
            needles = [WRAPPER_EXACT]
        else:
            exact = argv[0]
            cargo_args = list(argv[1:])
            if "--" in cargo_args:
                sel.wrapper_error = (
                    "run_exact_cargo_test.sh runs `cargo test ARGS SELECTOR -- --list`; a `--` "
                    "among its cargo args puts SELECTOR and --list on the harness side, so the "
                    "wrapper's inventory check finds no `SELECTOR: test` line")
                cargo_args = cargo_args[:cargo_args.index("--")]
            sel.argv = cargo_args + [exact, "--", "--exact", "--include-ignored"]
            if "::" not in exact and "$" not in exact:
                sel.wrapper_error = ("run_exact_cargo_test.sh refuses a selector that is not "
                                     f"fully qualified: {exact}")
            needles = [exact]
    elif via == "run_filtered":
        if "--" not in argv or argv.index("--") + 1 >= len(argv) or not argv[argv.index("--") + 1]:
            sel.wrapper_error = "run_filtered_cargo_test.sh needs CARGO_ARGS -- FILTER"
            sel.argv = [a for a in argv if a != "--"]
            needles = [WRAPPER_FILTER]
        else:
            k = argv.index("--")
            sel.argv = list(argv[:k]) + [argv[k + 1], "--"] + list(argv[k + 2:])
            needles = [argv[k + 1]]
    else:
        sel.argv = list(argv)
        try:
            ct = parse_cargo_test(argv)
            needles = list(ct.filters) + ["cargo"]
        except ProseError:
            needles = ["cargo"]
    if "cargo" in needles and len(re.findall(r"\bcargo\b", ll.bare)) > 1:
        # Several cargo commands share this logical line (a Makefile recipe):
        # prefer this one's own unquoted target, then package, not an echo.
        named = [f"{a} {b}" for a, b in zip(sel.argv, sel.argv[1:]) if a in ("--test", "--bin")]
        named += [f"{a} {b}" for a, b in zip(sel.argv, sel.argv[1:]) if a in ("-p", "--package")]
        needles = [n for n in needles if n != "cargo"] + named + ["cargo"]
    unresolved = [t for t in sel.argv + sel.expects if "$" in t or "`" in t]
    if unresolved:
        sel.unresolved = f"unexpanded shell value(s): {' '.join(unresolved)}"
    elif "xargs" in seen:
        sel.unresolved = "xargs appends words read from standard input to the command"
    lit_values, lit_hint = literal
    if not line_hint and lit_hint and any(v in sel.argv + sel.expects for v in lit_values.values()):
        line_hint = lit_hint  # the selector text comes from that assignment
    sel.line = line_hint or _locate(ll.phys, needles, ll.start)
    return [sel]


def _path_vars(scripts_rel: str, self_dir: str | None = None) -> dict:
    project = os.path.dirname(SCRIPTS_REL)
    here = self_dir if self_dir is not None else scripts_rel
    return {
        "SCRIPT_DIR": here, "script_dir": here, "SC": scripts_rel, "__SELF_DIR": here,
        "PROJECT_DIR": project, "project_dir": project, "PROJECT_ROOT": project,
        "DD": DEFAULT_WS_REL, "WT": "", "MAIN": "", "REPO_ROOT": "", "GITHUB_WORKSPACE": "",
    }


def _rel_cwd(path_vars: dict, value: str) -> str | None:
    if "${{" in value:
        if re.fullmatch(r"\$\{\{\s*github\.workspace\s*\}\}", value.strip()):
            return ""
        return None
    return _resolve_cd("", value, path_vars)


def scan_shell_file(root: Path, rel: str, strict_workspace: bool = False) -> list:
    path = root / rel
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = list(enumerate(text.splitlines(), 1))
    here = os.path.dirname(rel)
    sctx = ShellContext(root, rel, "shell", _path_vars(SCRIPTS_REL, here), strict_workspace)
    return scan_shell_lines(lines, sctx, here)


# ---------------------------------------------------------------- Makefile

_MAKE_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?::{1,3}=|\?=|=)\s*(.*)$")
_MAKE_RULE = re.compile(r"^[^\t#=][^=]*?:(?!=)")


def scan_makefile(root: Path, rel: str) -> list:
    """cargo test selectors in the recipes of a Makefile (each recipe line is
    its own shell, started in the Makefile's directory)."""
    text = (root / rel).read_text(encoding="utf-8", errors="replace")
    mdir = os.path.dirname(rel)
    lines = text.splitlines()
    variables: dict = {"CURDIR": "${CURDIR}", "MAKE": "make"}

    def expand(value: str, depth: int = 0) -> str:
        if depth > 8:
            return value

        def rep(m):
            name = m.group(1) or m.group(2)
            return expand(variables[name], depth + 1) if name in variables else m.group(0)
        return re.sub(r"(?<!\$)\$\(([A-Za-z_][A-Za-z0-9_]*)\)|(?<!\$)\$\{([A-Za-z_][A-Za-z0-9_]*)\}",
                      rep, value)

    for line in lines:
        if line.startswith("\t"):
            continue
        m = _MAKE_ASSIGN.match(line.split("#", 1)[0].rstrip()) if not line.startswith(
            ("export ", "override ")) else None
        if m and not _MAKE_RULE.match(line.split("=", 1)[0] + "="):
            variables[m.group(1)] = m.group(2).strip()
    out: list = []
    pv = _path_vars(SCRIPTS_REL)
    pv["CURDIR"] = mdir
    in_recipe = False
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.startswith("\t"):
            in_recipe = bool(_MAKE_RULE.match(line)) and not line.startswith(".")
            i += 1
            continue
        if not in_recipe:
            i += 1
            continue
        group = []
        while i < len(lines):
            body = lines[i][1:] if lines[i].startswith("\t") else lines[i]
            group.append((i + 1, body))
            i += 1
            if not body.endswith("\\"):
                break
        first_no, first = group[0]
        group[0] = (first_no, re.sub(r"^[@+\-]+", "", first))
        shell = [(n, expand(t).replace("$$", "$")) for n, t in group]
        if not any(_TRIGGER.search(t) for _, t in shell):
            continue
        sctx = ShellContext(root, rel, "make", pv, False)
        out.extend(scan_shell_lines(shell, sctx, mdir))
    return out


# ---------------------------------------------------------------- workflows

_YAML_KEY = re.compile(
    r"^(?P<ind>[ ]*)(?P<dash>-[ ]+)?(?P<key>[A-Za-z0-9_.\-]+|\"[^\"]*\"|'[^']*')[ ]*:(?:[ ]+(?P<val>.*?))?[ ]*$"
)
_BLOCK_IND = re.compile(r"^[|>][+-]?[0-9]?[+-]?$")


def _yaml_unquote(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if len(val) >= 2 and val[0] == val[-1] == '"':
        try:
            return json.loads(val)
        except ValueError:
            return val[1:-1]
    if " #" in val:
        val = val.split(" #", 1)[0].rstrip()
    return val


def workflow_runs(text: str) -> list:
    """Return [(lines [(lineno, text)], cwd value or None)] for every run: step."""
    lines = text.splitlines()
    n = len(lines)
    stack: list = []   # (indent, key, item_id)
    items: dict = {}
    item_job: dict = {}
    job_defaults: dict = {}
    wf_default = None
    next_item = 0
    i = 0
    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        m = _YAML_KEY.match(line)
        if not m:
            i += 1
            continue
        ind = len(m.group("ind"))
        key = m.group("key").strip("\"'")
        if m.group("dash"):
            while stack and stack[-1][0] >= ind:
                stack.pop()
            next_item += 1
            stack.append((ind, "-", next_item))
            kind = ind + len(m.group("dash"))
        else:
            kind = ind
            while stack and stack[-1][0] >= kind:
                stack.pop()
        path = [e[1] for e in stack if e[1] != "-"] + [key]
        item = next((e[2] for e in reversed(stack) if e[1] == "-"), None)
        stack.append((kind, key, item))
        val = m.group("val") or ""
        block = None
        j = i + 1
        if _BLOCK_IND.match(val.strip()):
            block = []
            block_indent = None
            while j < n:
                nxt = lines[j]
                if not nxt.strip():
                    block.append((j + 1, ""))
                    j += 1
                    continue
                nind = len(nxt) - len(nxt.lstrip(" "))
                if nind <= kind:
                    break
                if block_indent is None:
                    block_indent = nind
                block.append((j + 1, nxt[min(nind, block_indent):]))
                j += 1
            while block and not block[-1][1]:
                block.pop()
            if val.strip().startswith(">") and block:
                # Folded scalar: the lines are one command separated by spaces.
                block = [(block[0][0], " ".join(t for _, t in block if t))]
            value = None
        else:
            cont = []
            while j < n and val and val[0] not in "[{":
                nxt = lines[j]
                if not nxt.strip():
                    break
                nind = len(nxt) - len(nxt.lstrip(" "))
                if nind <= kind or _YAML_KEY.match(nxt) or nxt.lstrip().startswith("- "):
                    break
                cont.append(nxt.strip())
                j += 1
            value = _yaml_unquote(" ".join([val] + cont)) if val else ""
        if item is not None:
            items.setdefault(item, {})[key] = (value, i + 1, block)
            if path and path[0] == "jobs" and len(path) > 1:
                item_job.setdefault(item, path[1])
        if path[-3:] == ["defaults", "run", "working-directory"] and value:
            if len(path) == 3:
                wf_default = value
            elif path[0] == "jobs" and len(path) >= 5:
                job_defaults[path[1]] = value
        i = j if block is not None or j > i + 1 else i + 1
    runs = []
    for item_id in sorted(items):
        fields = items[item_id]
        if "run" not in fields:
            continue
        value, lineno, block = fields["run"]
        cwd = None
        wd = fields.get("working-directory")
        if wd and wd[0]:
            cwd = wd[0]
        elif item_job.get(item_id) in job_defaults:
            cwd = job_defaults[item_job[item_id]]
        elif wf_default:
            cwd = wf_default
        else:
            cwd = "."
        run_lines = block if block is not None else [(lineno, value or "")]
        runs.append((run_lines, cwd))
    return runs


def scan_workflows(root: Path) -> list:
    out = []
    wdir = root / WORKFLOWS_REL
    if not wdir.is_dir():
        return out
    pv = _path_vars(SCRIPTS_REL)
    for path in sorted(wdir.glob("*.yml")) + sorted(wdir.glob("*.yaml")):
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        if not _TRIGGER.search(text):
            continue
        for run_lines, cwd_value in workflow_runs(text):
            if not any(_TRIGGER.search(t) for _, t in run_lines):
                continue
            cwd = _rel_cwd(pv, cwd_value)
            sctx = ShellContext(root, rel, "workflow", pv, True)
            sels = scan_shell_lines(run_lines, sctx, cwd)
            for s in sels:
                if cwd is None and not s.unresolved:
                    s.unresolved = f"working-directory {cwd_value!r} is an expression"
            out.extend(sels)
    return out


# ---------------------------------------------------------------- trace JSON

def _json_line(raw: str, needle: str, cursor: list) -> int:
    enc = json.dumps(needle)[1:-1]
    pos = raw.find(enc, cursor[0])
    if pos < 0:
        pos = raw.find(enc)
    if pos < 0:
        return 1
    cursor[0] = pos + 1
    return raw.count("\n", 0, pos) + 1


def _single_flag(obj: dict) -> bool:
    for k in ("single", "single_test", "exact"):
        if obj.get(k) is True:
            return True
    kind = obj.get("kind") or obj.get("selector_kind")
    return isinstance(kind, str) and kind.lower() in ("exact", "single", "single-test",
                                                     "single_test")


_TRACE_NAME_KEYS = ("exact_test", "test", "selector", "test_name")


def _structured_argv(obj: dict):
    """(argv, name, problems) for a structured cargo selector object, or None.

    An object is a cargo selector when it says `kind: cargo`, or when it has a
    `package` and a test-name key. `problems` lists why a selector object
    cannot be run as written (trace-malformed / unknown-target findings).
    """
    kind = obj.get("kind")
    is_cargo = isinstance(kind, str) and kind.lower() == "cargo"
    pkg = obj.get("package")
    name_key = next((k for k in _TRACE_NAME_KEYS if isinstance(obj.get(k), str)), None)
    if not is_cargo and not (isinstance(pkg, str) and name_key is not None):
        return None
    if isinstance(kind, str) and not is_cargo:
        return None  # kind: python / static / shell selectors are not cargo tests
    problems = []
    if not isinstance(pkg, str) or not pkg.strip():
        problems.append(("trace-malformed", "cargo selector has no `package` string"))
    name = obj.get(name_key).strip() if name_key else ""
    if not name or re.search(r"\s", name):
        problems.append(("trace-malformed", "cargo selector has no single-word test name in "
                         + " / ".join(_TRACE_NAME_KEYS)))
    if problems:
        return [], name, problems
    argv = ["-p", pkg.strip()]
    target = obj.get("target")
    if target is not None:
        t = target.strip() if isinstance(target, str) else ""
        m = re.fullmatch(r"(?:--)?(bin|test)[:\s=]\s*([A-Za-z0-9_-]+)", t)
        flags = {"lib": "--lib", "--lib": "--lib", "bins": "--bins", "--bins": "--bins",
                 "tests": "--tests", "--tests": "--tests", "doc": "--doc", "--doc": "--doc"}
        if t in flags:
            argv.append(flags[t])
        elif m:
            argv += [f"--{m.group(1)}", m.group(2)]
        else:
            return [], name, [("unknown-target", f"trace target {target!r} is not lib, bins, "
                               "tests, doc, bin:NAME or test:NAME")]
    feats = obj.get("features")
    if isinstance(feats, list) and feats:
        argv += ["--features", ",".join(str(f) for f in feats)]
    elif isinstance(feats, str) and feats.strip():
        argv += ["--features", feats.strip()]
    if obj.get("no_default_features") is True:
        argv.append("--no-default-features")
    exact = obj.get("exact") is True or name_key == "exact_test"
    argv.append(name)
    if exact:
        argv += ["--", "--exact"]
    return argv, name, []


def scan_trace(root: Path) -> list:
    path = root / TRACE_REL
    if not path.is_file():
        return []
    raw = path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise InputError(f"{TRACE_REL}: invalid JSON: {exc}") from exc
    out: list = []
    cursor = [0]
    pv = _path_vars(SCRIPTS_REL)

    def walk(node, single: bool) -> None:
        if isinstance(node, dict):
            here = single or _single_flag(node)
            struct = _structured_argv(node)
            if struct is not None:
                argv, name, problems = struct
                line = _json_line(raw, name or json.dumps(node)[:40], cursor) if name else \
                    _json_line(raw, next((str(v) for v in node.values() if isinstance(v, str)), ""),
                               cursor)
                sel = Selector(TRACE_REL, line, "trace",
                               " ".join(argv) or json.dumps(node, sort_keys=True), DEFAULT_WS_REL,
                               "cargo", argv, [], here)
                sel.preset = [("FAIL", cls, msg) for cls, msg in problems]
                out.append(sel)
            for k in node:
                walk(node[k], here)
        elif isinstance(node, list):
            for v in node:
                walk(v, single)
        elif isinstance(node, str) and re.search(r"\s", node.strip()) and _TRIGGER.search(node):
            line = _json_line(raw, node, cursor)
            sctx = ShellContext(root, TRACE_REL, "trace", pv, False, single)
            sels = scan_shell_lines([(line, node)], sctx, DEFAULT_WS_REL)
            for s in sels:
                s.line = line
            out.extend(sels)

    walk(data, False)
    return out


# ---------------------------------------------------------------- registries

_REGISTRY_VARS = {"EXPECTED_MODULE_TESTS": "module", "expected_suites": "suite",
                  "EXPECTED_TESTS": "crate"}


def _py_path(node, env: dict, file_rel: str):
    """Repository-relative path of a pathlib expression, or None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        a = _py_path(node.left, env, file_rel)
        b = _py_path(node.right, env, file_rel)
        if a is None or b is None:
            return None
        return os.path.normpath(os.path.join(a, b))
    if isinstance(node, ast.Call) and not node.args and isinstance(node.func, ast.Attribute) \
            and node.func.attr in ("resolve", "absolute"):
        return _py_path(node.func.value, env, file_rel)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Path" \
            and len(node.args) == 1:
        arg = node.args[0]
        if isinstance(arg, ast.Name) and arg.id == "__file__":
            return file_rel
        return _py_path(arg, env, file_rel)
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        base = _py_path(node.value, env, file_rel)
        return None if base is None else (os.path.dirname(base) or ".")
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) \
            and node.value.attr == "parents" and isinstance(node.slice, ast.Constant) \
            and isinstance(node.slice.value, int):
        base = _py_path(node.value.value, env, file_rel)
        if base is None:
            return None
        for _ in range(node.slice.value + 1):
            base = os.path.dirname(base) or "."
        return base
    return None


def _py_strings(node, consts: dict, depth: int = 0):
    """[(string, line)] of a literal set/list/tuple (or set()/frozenset(...)/a
    module-level name bound to one), or None when it is not literal."""
    if depth > 4:
        return None
    if isinstance(node, (ast.Set, ast.List, ast.Tuple)):
        out = []
        for e in node.elts:
            if not (isinstance(e, ast.Constant) and isinstance(e.value, str)):
                return None
            out.append((e.value, e.lineno))
        return out
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
            and node.func.id in ("set", "frozenset", "sorted", "tuple", "list") and not node.keywords:
        if not node.args:
            return []
        if len(node.args) == 1:
            return _py_strings(node.args[0], consts, depth + 1)
        return None
    if isinstance(node, ast.Name) and node.id in consts:
        return _py_strings(consts[node.id], consts, depth + 1)
    return None


def scan_registries(root: Path) -> list:
    """Test-name pins in DCENT_OS_Antminer/scripts/test_*registry*.py.

    EXPECTED_MODULE_TESTS {module: {leaf}} and expected_suites {suite: {leaf}}
    name tests of one module of the crate library or one integration suite;
    a flat EXPECTED_TESTS {leaf} names tests of the crate's own src targets.
    The crate is CRATE_ROOT, evaluated from its pathlib expression.
    """
    out = []
    sdir = root / SCRIPTS_REL
    if not sdir.is_dir():
        return out
    for path in sorted(sdir.glob("test_*registry*.py")):
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        if not any(v in text for v in _REGISTRY_VARS):
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError as exc:
            raise InputError(f"{rel}: {exc}") from exc
        env: dict = {}
        consts: dict = {}
        for node in tree.body:
            target = value = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                target, value = node.target, node.value
            if isinstance(target, ast.Name):
                consts[target.id] = value
                got = _py_path(value, env, rel)
                if got is not None:
                    env[target.id] = got
        pins = []
        for node in ast.walk(tree):
            target = value = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                target, value = node.target, node.value
            if isinstance(target, ast.Name) and target.id in _REGISTRY_VARS:
                pins.append((_REGISTRY_VARS[target.id], target.id, node.lineno, value))
        if not pins:
            continue
        crate = env.get("CRATE_ROOT")

        def unresolved(line, why):
            sel = Selector(rel, line, "registry", why, None, "registry", [], [], True)
            sel.unresolved = why
            out.append(sel)

        if crate is None or crate.startswith(".."):
            unresolved(pins[0][2], "registry pins: CRATE_ROOT is not a path expression the "
                       "scanner can evaluate")
            continue
        crate_dir = os.path.normpath(crate)
        for kind, var, line, value in pins:
            if kind == "crate":
                groups = [(None, value, line)]
            else:
                if isinstance(value, ast.Name) and value.id in consts:
                    value = consts[value.id]
                if not isinstance(value, ast.Dict):
                    unresolved(line, f"registry {var} is not a literal dict")
                    continue
                groups = []
                for k, v in zip(value.keys, value.values):
                    if not isinstance(k, ast.Constant) or not isinstance(k.value, str):
                        unresolved(line, f"registry {var} has a non-literal key")
                        continue
                    groups.append((k.value, v, k.lineno))
            for scope, vnode, gline in groups:
                items = _py_strings(vnode, consts)
                if items is None:
                    unresolved(gline, f"registry {var}"
                               + (f"[{scope!r}]" if scope else "") + " is not a literal collection")
                    continue
                for name, lineno in items:
                    reg = {"kind": kind, "crate_dir": crate_dir, "scope": scope, "test": name}
                    out.append(Selector(rel, lineno, "registry",
                                        f"{kind} {scope or '*'}: {name}", crate_dir,
                                        "registry", [], [], True, registry=reg))
    return out


MAKEFILES = ("DCENT_OS_Antminer/Makefile",)


def discover_callers(root: Path) -> list:
    """Every DCENT_OS_Antminer/scripts/**/*.sh that runs cargo tests: wrapper
    callers, helper runners and direct `cargo test` lines. `test_*.sh`
    drivers are fixtures for other scripts (fake cargo shims) unless they call
    a wrapper."""
    sdir = root / SCRIPTS_REL
    found = []
    if not sdir.is_dir():
        return found
    for path in sorted(sdir.rglob("*.sh")):
        rel = path.relative_to(root).as_posix()
        if path.name in WRAPPER_SCRIPTS or rel in {f"{SCRIPTS_REL}/{n}" for n in FIXED_SHELL}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if WRAPPER_EXACT in text or WRAPPER_FILTER in text:
            found.append(rel)
        elif not path.name.startswith("test_") and re.search(r"cargo|\brtg\b|" + RTG_SCRIPT, text):
            found.append(rel)
    return found


def collect_selectors(root: Path) -> tuple[list, list]:
    sources = []
    selectors: list[Selector] = []
    for name in FIXED_SHELL:
        rel = f"{SCRIPTS_REL}/{name}"
        if (root / rel).is_file():
            sources.append(rel)
            selectors.extend(scan_shell_file(root, rel))
    for rel in discover_callers(root):
        got = scan_shell_file(root, rel)
        if got:
            sources.append(rel)
            selectors.extend(got)
    for rel in MAKEFILES:
        if (root / rel).is_file():
            got = scan_makefile(root, rel)
            if got:
                sources.append(rel)
                selectors.extend(got)
    if (root / TRACE_REL).is_file():
        sources.append(TRACE_REL)
        selectors.extend(scan_trace(root))
    reg = scan_registries(root)
    sources.extend(sorted({s.source for s in reg}))
    selectors.extend(reg)
    wf = scan_workflows(root)
    sources.extend(sorted({s.source for s in wf}))
    selectors.extend(wf)
    return selectors, sources


# --------------------------------------------------------------------------
# Inventory providers
# --------------------------------------------------------------------------

class StaticInventory:
    def __init__(self) -> None:
        self.files: dict = {}
        self.parsed: dict = {}
        self.evaluated: dict = {}

    def target_tests(self, pkg: Package, target: Target, ctx: CfgCtx):
        key = str(target.root)
        inv = self.parsed.get(key)
        if inv is None:
            inv = RustCrateParser(self.files).parse(target.root)
            self.parsed[key] = inv
        ekey = (key, ctx)
        got = self.evaluated.get(ekey)
        if got is None:
            got = evaluate_inventory(inv, ctx)
            self.evaluated[ekey] = got
        return got


class CargoLister:
    """Ground truth: cargo test --no-run plus `<test binary> --list`."""

    def __init__(self, cargo_cmd: list, verbose: bool = False) -> None:
        self.cargo_cmd = cargo_cmd
        self.verbose = verbose
        self.builds: dict = {}
        self.lists: dict = {}

    @staticmethod
    def build_args(argv: list) -> list:
        side = argv[:argv.index("--")] if "--" in argv else list(argv)
        out = []
        i = 0
        while i < len(side):
            a = side[i]
            opt = a.split("=", 1)[0]
            if opt == "--message-format" or a in ("-q", "--quiet", "--no-fail-fast", "--no-run",
                                                    "--offline"):
                i += 2 if a == "--message-format" else 1
                continue
            if opt == "--manifest-path":
                # The caller runs cargo in the directory the manifest path resolved to.
                i += 1 if "=" in a else 2
                continue
            if a in _CARGO_VALUE:
                out += [a, side[i + 1]] if i + 1 < len(side) else [a]
                i += 2
                continue
            if a.startswith("-"):
                out.append(a)
            i += 1
        return out

    def run(self, cwd: Path, argv: list):
        args = self.build_args(argv)
        key = (str(cwd), tuple(args))
        if key in self.builds:
            return self.builds[key]
        lock = [] if ("--locked" in args or "--frozen" in args) else ["--locked"]
        # --locked/--offline: listing must never rewrite Cargo.lock or touch the network.
        cmd = self.cargo_cmd + ["test", "--no-run", "--offline", "--message-format=json"] + lock + args
        if self.verbose:
            print(f"cargo-list: (cd {cwd} && {shlex.join(cmd)})", file=sys.stderr)
        proc = subprocess.run(cmd, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, check=False)
        if proc.returncode != 0:
            tail = [ln for ln in proc.stderr.splitlines() if ln.strip()][-6:]
            result = (None, f"cargo exited {proc.returncode}: " + " | ".join(tail))
            self.builds[key] = result
            return result
        artifacts = []
        for line in proc.stdout.splitlines():
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if obj.get("reason") != "compiler-artifact" or not obj.get("executable"):
                continue
            if not obj.get("profile", {}).get("test"):
                continue
            kinds = obj.get("target", {}).get("kind", [])
            kind = ("bin" if "bin" in kinds else "test" if "test" in kinds else
                    "example" if "example" in kinds else "bench" if "bench" in kinds else "lib")
            artifacts.append((obj.get("manifest_path", ""), kind,
                              obj.get("target", {}).get("name", ""), obj["executable"]))
        result = (artifacts, None)
        self.builds[key] = result
        return result

    def list_exe(self, exe: str, cwd: Path):
        if exe in self.lists:
            return self.lists[exe]
        names = []
        ignored = set()
        for extra in ([], ["--ignored"]):
            proc = subprocess.run([exe, "--list", *extra], cwd=str(cwd), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, check=False, timeout=120)
            if proc.returncode != 0:
                self.lists[exe] = None
                return None
            got = [ln[:-len(": test")] for ln in proc.stdout.splitlines() if ln.endswith(": test")]
            if extra:
                ignored = set(got)
            else:
                names = got
        result = [(n, n in ignored) for n in names]
        self.lists[exe] = result
        return result


# --------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------

@dataclass
class Finding:
    severity: str
    cls: str
    source: str
    line: int
    message: str
    raw: str

    def sort_key(self):
        return (self.source, self.line, self.severity, self.cls, self.message)


@dataclass
class Result:
    selector: Selector
    kind: str
    findings: list
    matched: int | None = None
    packages: list = field(default_factory=list)
    executed: int | None = None


class Evaluator:
    def __init__(self, root: Path, mode: str = "static", cargo_cmd: list | None = None,
                 verbose: bool = False) -> None:
        self.root = root
        self.mode = mode
        self.static = StaticInventory()
        self.lister = CargoLister(cargo_cmd or ["cargo"], verbose) if mode == "cargo-list" else None
        self.cache: dict = {}

    # -- helpers -------------------------------------------------------
    def workspace_for(self, sel: Selector, ct: CargoTest):
        base = sel.cwd
        if base is None:
            return None, None, "working directory is unknown"
        start = self.root / base if base else self.root
        if ct.manifest_path:
            mp = Path(os.path.normpath(start / ct.manifest_path))
            if not mp.is_file():
                return None, None, f"--manifest-path {ct.manifest_path} does not exist from {base or '.'}"
            ws = load_workspace(mp.parent, self.root)
            return ws, mp.parent, None
        ws = load_workspace(start, self.root)
        if ws is None:
            if sel.strict_workspace:
                return None, None, f"no Cargo.toml at or above {base or '.'}"
            ws = load_workspace(self.root / DEFAULT_WS_REL, self.root)
            if ws is None:
                return None, None, f"no Cargo.toml at or above {base or '.'}"
            return ws, ws.root, None
        return ws, start, None

    def select_packages(self, ws: Workspace, ct: CargoTest, cwd: Path):
        errors = []
        if ct.packages:
            pkgs = []
            for name in ct.packages:
                hits = [p for p in ws.members if p.name == name] if not any(
                    ch in name for ch in "*?[") else [p for p in ws.members
                                                      if re.fullmatch(glob.translate(name) if hasattr(glob, "translate") else re.escape(name).replace(r"\*", ".*"), p.name)]
                if not hits:
                    errors.append(f"package {name!r} is not a member of {self._rel(ws.root)}")
                for h in hits:
                    if h not in pkgs:
                        pkgs.append(h)
            return pkgs, errors
        if ct.workspace:
            return [p for p in ws.members if p.name not in ct.exclude], errors
        here = ws.pkg_at(cwd)
        if here is not None:
            return [here], errors
        cur = Path(os.path.normpath(cwd))
        while cur != ws.root and ws.root in cur.parents:
            cur = cur.parent
            here = ws.pkg_at(cur)
            if here is not None:
                return [here], errors
        return list(ws.default_members), errors

    def _rel(self, path: Path) -> str:
        try:
            return Path(os.path.normpath(path)).relative_to(self.root).as_posix() or "."
        except ValueError:
            return str(path)

    def feature_requests(self, pkgs: list, ws: Workspace, ct: CargoTest):
        req: dict = {p.name: set() for p in pkgs}
        errors = []
        for f in ct.features:
            if "/" in f:
                pname, feat = f.split("/", 1)
                target = ws.by_name.get(pname)
                if target is None:
                    owner = [p for p in pkgs if p.dep(pname) is not None]
                    if not owner:
                        errors.append(f"feature {f!r}: no selected package depends on {pname!r}")
                    for p in owner:
                        req[p.name].add(f)
                    continue
                if feat not in target.features and feat not in target.optional_names():
                    errors.append(f"feature {f!r}: package {pname!r} has no feature {feat!r}")
                    continue
                if target in pkgs:
                    req[target.name].add(feat)
                else:
                    for p in pkgs:
                        req[p.name].add(f)
                continue
            owners = [p for p in pkgs if f in p.features or f in p.optional_names()]
            if not owners:
                errors.append(f"none of the selected packages "
                              f"({', '.join(p.name for p in pkgs)}) has feature {f!r}")
            for p in owners:
                req[p.name].add(f)
        return req, errors

    def select_targets(self, pkgs: list, ct: CargoTest, enabled: dict):
        chosen = []
        errors = []

        def have(p, t):
            return set(t.required) <= enabled.get(p.name, set())

        if not ct.explicit_targets():
            for p in pkgs:
                for t in p.targets:
                    if t.test_default and have(p, t):
                        chosen.append((p, t))
            return chosen, errors
        if ct.doc and not (ct.lib or ct.bins or ct.bin_names or ct.tests or ct.test_names
                           or ct.all_targets):
            if not any(t.kind == "lib" for p in pkgs for t in p.targets):
                errors.append("--doc: no library target in the selected packages")
            return chosen, errors
        if ct.lib or ct.all_targets:
            libs = [(p, t) for p in pkgs for t in p.targets if t.kind == "lib"]
            if not libs and ct.lib:
                errors.append("--lib: no library target in "
                              + ", ".join(p.name for p in pkgs))
            chosen += libs
        if ct.bins or ct.all_targets:
            chosen += [(p, t) for p in pkgs for t in p.targets if t.kind == "bin" and have(p, t)]
        if ct.tests or ct.all_targets:
            chosen += [(p, t) for p in pkgs for t in p.targets
                       if t.test_default and have(p, t) and (p, t) not in chosen]
        for kind, names in (("bin", ct.bin_names), ("test", ct.test_names)):
            for name in names:
                hits = [(p, t) for p in pkgs for t in p.targets if t.kind == kind and t.name == name]
                if not hits:
                    errors.append(f"no {kind} target named {name!r} in "
                                  + ", ".join(p.name for p in pkgs))
                    continue
                for p, t in hits:
                    if not have(p, t):
                        missing = sorted(set(t.required) - enabled.get(p.name, set()))
                        errors.append(f"{kind} target {name!r} requires features "
                                      f"{', '.join(missing)}")
                        continue
                    if (p, t) not in chosen:
                        chosen.append((p, t))
        return chosen, errors

    # -- main ----------------------------------------------------------
    def evaluate(self, sel: Selector) -> Result:
        key = sel.key()
        cached = self.cache.get(key)
        if cached is not None:
            kind, items, matched, pkgnames, executed = cached
            return Result(sel, kind, [Finding(sev, cls, sel.source, sel.line, msg, sel.raw)
                                      for sev, cls, msg in items], matched, pkgnames, executed)
        res = self._evaluate(sel)
        self.cache[key] = (res.kind, [(f.severity, f.cls, f.message) for f in res.findings],
                           res.matched, res.packages, res.executed)
        return res

    def _evaluate(self, sel: Selector) -> Result:
        items: list = []

        def fail(cls, msg):
            items.append(("FAIL", cls, msg))

        def warn(cls, msg):
            items.append(("WARN", cls, msg))

        def done(kind, matched=None, pkgs=()):
            return Result(sel, kind, [Finding(s, c, sel.source, sel.line, m, sel.raw)
                                      for s, c, m in items], matched, [p.name for p in pkgs])

        if sel.via == "registry":
            return self._evaluate_registry(sel, fail, warn, done)
        for sev, cls, msg in sel.preset:
            (fail if sev == "FAIL" else warn)(cls, msg)
        if sel.via == "none":
            return done("unrecognized")
        if sel.preset and not sel.argv:
            return done("error")
        if sel.unresolved:
            warn("unresolved", sel.unresolved)
            return done("unresolved")
        if sel.wrapper_error:
            fail("unqualified-exact" if "fully qualified" in sel.wrapper_error else "wrapper-usage",
                 sel.wrapper_error)
            if not sel.argv:
                return done("wrapper")
        try:
            ct = parse_cargo_test(sel.argv)
        except ProseError:
            return done("prose")
        ws, cwd, err = self.workspace_for(sel, ct)
        if ws is None:
            fail("no-workspace", err)
            return done("error")
        pkgs, errors = self.select_packages(ws, ct, cwd)
        for e in errors:
            fail("unknown-package", e)
        if not pkgs:
            return done("error")
        req, ferrs = self.feature_requests(pkgs, ws, ct)
        for e in ferrs:
            fail("unknown-feature", e)
        enabled = unify_features(ws, pkgs, req, ct.all_features, ct.no_default)
        targets, terrs = self.select_targets(pkgs, ct, enabled)
        for e in terrs:
            fail("required-features" if "requires features" in e else "unknown-target", e)
        if ct.no_run:
            return done("build", None, pkgs)
        doc_only = ct.doc and not targets
        if doc_only:
            return done("doc", None, pkgs)
        if any(c in ("unknown-package", "unknown-target", "unknown-feature", "required-features")
               for _, c, _ in items):
            return done("error", None, pkgs)
        tests: list = []   # (name, ignored, label, file, line)
        if self.mode == "cargo-list":
            got = self._cargo_tests(ws, cwd, sel, ct, targets, warn)
            if isinstance(got, str):
                fail("cargo-error", got)
                return done("error", None, pkgs)
            tests = got
        else:
            for p, t in targets:
                if not t.harness:
                    warn("non-harness", f"{p.name} {t.kind} {t.name} has harness = false; "
                         "its tests cannot be listed")
                    continue
                ctx = ctx_for_target(enabled.get(p.name, set()), ct.target, ct.release)
                found, notes = self.static.target_tests(p, t, ctx)
                for cls, msg in notes:
                    warn(cls, msg)
                for name, ign, f, ln in found:
                    tests.append((name, ign, f"{p.name}:{t.kind}:{t.name}", f, ln))
        kind, matched, executed = self._match(sel, ct, tests, fail, warn)
        res = done(kind, matched, pkgs)
        res.executed = executed
        return res

    def _cargo_tests(self, ws, cwd, sel, ct, targets, warn):
        """Ground truth: the test binaries cargo itself builds for this command
        (target selection included), each listed with `--list`. A target set
        that differs from the static model is reported as `target-model`."""
        result, error = self.lister.run(cwd, sel.argv)
        if error:
            return error
        modeled = {(p.name, t.kind, t.name) for p, t in targets}
        by_manifest = {os.path.normpath(str(p.dir / "Cargo.toml")): p for p in ws.members}
        tests = []
        built = set()
        unknown = []
        for manifest, kind, tname, exe in result:
            pkg = by_manifest.get(os.path.normpath(manifest))
            if pkg is None:
                continue
            if kind == "lib":
                lib = next((t for t in pkg.targets if t.kind == "lib"), None)
                tname = lib.name if lib else tname
            key = (pkg.name, kind, tname)
            built.add(key)
            tgt = next((t for t in pkg.targets if t.kind == kind and t.name == tname), None)
            if tgt is None:
                unknown.append(f"{pkg.name}:{kind}:{tname}")
                continue  # never execute a binary whose harness is unknown
            if not tgt.harness:
                warn("non-harness", f"{pkg.name} {kind} {tname} has harness = false; "
                     "its tests cannot be listed")
                continue  # `--list` would run its main()
            listed = self.lister.list_exe(exe, pkg.dir)
            if listed is None:
                return f"{exe} --list failed"
            for name, ign in listed:
                tests.append((name, ign, f"{pkg.name}:{kind}:{tname}", "", 0))
        missing = sorted(":".join(k) for k in modeled - built
                         if next((t for p, t in targets if (p.name, t.kind, t.name) == k)).harness)
        extra = sorted(":".join(k) for k in built - modeled)
        if missing or extra:
            warn("target-model", "cargo's target set differs from the static model: "
                 + "; ".join(([f"not built by cargo: {', '.join(missing)}"] if missing else [])
                             + ([f"built by cargo only: {', '.join(extra)}"] if extra else []))
                 + ("; not listed (unknown harness): " + ", ".join(unknown) if unknown else ""))
        return tests

    def _match(self, sel, ct: CargoTest, tests, fail, warn):
        """Resolve the filters against `tests` = [(name, ignored, label, file, line)].

        Returns (kind, matched, executed): `matched` counts the tests the
        filters select (what `-- --list` prints), `executed` the ones libtest
        actually runs. Without --include-ignored/--ignored an #[ignore] test
        is listed but reported `ignored`, so a selector that only matches
        ignored tests is the same silent green as one that matches nothing.
        """
        if ct.skips:
            tests = [t for t in tests if not any((t[0] == s) if ct.exact else (s in t[0])
                                                 for s in ct.skips)]
        if ct.ignored == "only":
            tests = [t for t in tests if t[1]]
        names = [t[0] for t in tests]
        runs_ignored = ct.ignored in ("include", "only")
        no_ignored = "the run passes neither --include-ignored nor --ignored"

        def describe(hits):
            hits = list(hits)
            if all(isinstance(h, str) for h in hits):
                shown = sorted(set(hits))[:6]
            else:  # (name, label): name the target when one path occurs in several
                count: dict = {}
                for n, _ in hits:
                    count[n] = count.get(n, 0) + 1
                shown = sorted({(f"{n} ({lab})" if count[n] > 1 else n) for n, lab in hits})[:6]
            more = "" if len(hits) <= 6 else f" (+{len(hits) - 6} more)"
            return ", ".join(shown) + more

        def all_ignored(hit_tests) -> bool:
            return bool(hit_tests) and not runs_ignored and all(t[1] for t in hit_tests)

        matched_union = set()
        if ct.filters:
            for flt in ct.filters:
                hit_tests = [t for t in tests if (t[0] == flt if ct.exact else flt in t[0])]
                hits = [t[0] for t in hit_tests]
                matched_union.update(hits)
                if ct.exact:
                    if not hits:
                        fail("exact-zero", f"exact selector {flt!r} matches 0 tests")
                    elif len(hits) > 1:
                        fail("exact-multi", f"exact selector {flt!r} matches {len(hits)} tests "
                             f"(the same path in several targets): "
                             f"{describe((t[0], t[2]) for t in hit_tests)}")
                    elif all_ignored(hit_tests):
                        fail("ignored-only", f"exact selector {flt!r} names an #[ignore] test "
                             f"and {no_ignored}: libtest executes 0 tests")
                    continue
                full = flt in names
                leaf = (not full) and any(n.rsplit("::", 1)[-1] == flt for n in names)
                if sel.single or full:
                    why = "listed as single-test" if sel.single else "names one full test path"
                    if not hits:
                        fail("single-zero", f"filter {flt!r} ({why}) matches 0 tests")
                    elif len(hits) > 1:
                        fail("single-multi", f"filter {flt!r} ({why}) matches {len(hits)} tests "
                             f"by substring: {describe(hits)}")
                    elif all_ignored(hit_tests):
                        fail("ignored-only", f"filter {flt!r} ({why}) names an #[ignore] test "
                             f"and {no_ignored}: libtest executes 0 tests")
                    continue
                if not hits:
                    fail("filter-zero", f"filter {flt!r} matches 0 tests")
                elif all_ignored(hit_tests):
                    fail("ignored-only", f"filter {flt!r} matches {len(hits)} test(s), all "
                         f"#[ignore], and {no_ignored}: libtest executes 0 tests "
                         f"({describe(hits)})")
                elif leaf and len(hits) > 1:
                    warn("leaf-collision", f"filter {flt!r} equals a test leaf name but matches "
                         f"{len(hits)} tests: {describe(hits)}")
            run_tests = [t for t in tests if t[0] in matched_union]
            kind = "exact" if ct.exact else ("single" if sel.single else "filter")
        else:
            run_tests = list(tests)
            if sel.single:
                fail("single-zero", "selector listed as single-test has no test filter")
            elif not names:
                fail("suite-empty", "selector without a filter selects 0 tests")
            elif all_ignored(run_tests):
                fail("ignored-only", f"selector without a filter selects {len(names)} test(s), "
                     f"all #[ignore], and {no_ignored}: libtest executes 0 tests")
            kind = "suite"
        for exp in sel.expects:
            exact_hits = [t for t in run_tests if t[0] == exp or t[0].endswith("::" + exp)]
            exact_names = {t[0] for t in exact_hits}
            sub_hits = [t[0] for t in run_tests if exp in t[0] and t[0] not in exact_names]
            if not exact_hits:
                fail("expect-zero", f"--expect {exp!r} names no test of this run")
            elif len(exact_hits) > 1:
                fail("expect-multi", f"--expect {exp!r} names {len(exact_hits)} tests: "
                     f"{describe((t[0], t[2]) for t in exact_hits)}")
            elif all_ignored(exact_hits):
                fail("expect-ignored", f"--expect {exp!r} names an #[ignore] test and "
                     f"{no_ignored}: release_test_gate.py sees it `ignored`, not `ok`")
            elif sub_hits:
                fail("expect-collision", f"--expect {exp!r} is also a substring of "
                     f"{len(sub_hits)} other test(s) of this run: {describe(sub_hits)}")
        executed = sum(1 for t in run_tests if runs_ignored or not t[1])
        return kind, len(run_tests), executed

    def _evaluate_registry(self, sel, fail, warn, done):
        reg = sel.registry
        if reg is None:
            warn("unresolved", sel.unresolved)
            return done("unresolved")
        pdir = self.root / reg["crate_dir"]
        ws = load_workspace(pdir, self.root)
        pkg = ws.pkg_at(pdir) if ws else None
        if pkg is None:
            fail("unknown-package", f"registry crate {reg['crate_dir']} is not a workspace member")
            return done("error")
        enabled = unify_features(ws, [pkg], {}, False, False)
        if reg["kind"] == "module":
            targets = [t for t in pkg.targets if t.kind == "lib"]
            argv = ["-p", pkg.name, "--lib"]
        elif reg["kind"] == "suite":
            targets = [t for t in pkg.targets if t.kind == "test" and t.name == reg["scope"]]
            argv = ["-p", pkg.name, "--test", str(reg["scope"])]
        else:  # crate: the package's own src targets
            targets = [t for t in pkg.targets if t.kind in ("lib", "bin")]
            argv = ["-p", pkg.name] + (["--lib"] if any(t.kind == "lib" for t in targets)
                                       else []) + (["--bins"] if any(
                                           t.kind == "bin" for t in targets) else [])
        if not targets:
            fail("unknown-target", f"registry {reg['kind']} {reg['scope']!r} has no target in "
                 f"{pkg.name}")
            return done("error", None, [pkg])
        names = []
        if self.mode == "cargo-list":
            fake = Selector(sel.source, sel.line, "registry", sel.raw, self._rel(ws.root),
                            "cargo", argv)
            got = self._cargo_tests(ws, ws.root, fake, parse_cargo_test(argv),
                                    [(pkg, t) for t in targets], warn)
            if isinstance(got, str):
                fail("cargo-error", got)
                return done("error", None, [pkg])
            names = [g[0] for g in got]
        else:
            ctx = ctx_for_target(enabled.get(pkg.name, set()), None, False)
            for t in targets:
                found, _ = self.static.target_tests(pkg, t, ctx)
                names += [f[0] for f in found]
        leaf = reg["test"]
        if reg["kind"] == "module":
            hits = [n for n in names if n.startswith(reg["scope"] + "::")
                    and n.rsplit("::", 1)[-1] == leaf]
        else:
            hits = [n for n in names if n.rsplit("::", 1)[-1] == leaf]
        where = {"module": f"module {reg['scope']}", "suite": f"integration suite {reg['scope']}",
                 "crate": "the crate's src targets"}[reg["kind"]]
        if not hits:
            fail("registry-zero", f"registry pin {leaf!r} names no test in {where} of {pkg.name}")
        elif len(hits) > 1:
            fail("registry-multi", f"registry pin {leaf!r} names {len(hits)} tests in {where}: "
                 + ", ".join(sorted(hits)))
        return done("registry", len(hits), [pkg])


# --------------------------------------------------------------------------
# Driver
# --------------------------------------------------------------------------

def _allowed(f: Finding, allow: list) -> str | None:
    """The --allow-unresolved entry naming f: SOURCE:LINE, SOURCE:SELECTOR (the
    exact `selector:` text) or SOURCE:GLOB (a SELECTOR pattern with `*`)."""
    for entry in allow:
        src, _, what = entry.partition(":")
        if src != f.source:
            continue
        if what.isdigit() and int(what) == f.line:
            return entry
        want, raw = " ".join(what.split()), " ".join(f.raw.split())
        if want == raw or ("*" in want and fnmatch.fnmatchcase(raw, want)):
            return entry
    return None


def run_gate(root: Path, mode: str, packages: list, strict: bool, verbose: bool,
             cargo_cmd: list | None, out=sys.stdout, allow: list | None = None) -> tuple[int, dict]:
    allow = list(allow or [])
    used: set = set()
    selectors, sources = collect_selectors(root)
    if packages and mode != "static":
        # Resolve package sets statically first so --cargo-list never builds a
        # package outside the requested set.
        pre = Evaluator(root, "static")
        selectors = [sel for sel in selectors
                     if (got := pre.evaluate(sel)).packages and set(got.packages) <= set(packages)]
    ev = Evaluator(root, mode, cargo_cmd, verbose)
    results = []
    for sel in selectors:
        res = ev.evaluate(sel)
        if packages and (not res.packages or not set(res.packages) <= set(packages)):
            continue
        results.append(res)
    findings = []
    for res in results:
        for f in res.findings:
            if strict and f.cls in STRICT_CLASSES:
                entry = _allowed(f, allow)
                if entry is None:
                    f.severity = "FAIL"
                else:
                    used.add(entry)
                    f.message += f" (allowed by --allow-unresolved {entry})"
            findings.append(f)
    # Inventory blind spots are reported once per message, not once per selector.
    seen = set()
    unique = []
    for f in sorted(findings, key=Finding.sort_key):
        k = (f.severity, f.cls, f.message) if f.cls in ("macro-unexpanded", "module-missing",
                                                        "non-harness") else (
            f.severity, f.cls, f.source, f.line, f.message, f.raw)
        if k in seen:
            continue
        seen.add(k)
        unique.append(f)
    fails = [f for f in unique if f.severity == "FAIL"]
    warns = [f for f in unique if f.severity == "WARN"]
    for f in fails + (warns if verbose or strict else [w for w in warns if w.cls != "unresolved"]):
        print(f"{f.severity} {f.source}:{f.line}: {f.cls}: {f.message}", file=out)
        print(f"    selector: {f.raw}", file=out)
    for entry in allow:
        if strict and entry not in used and (root / entry.partition(":")[0]).is_file():
            print(f"NOTE --allow-unresolved {entry!r} matched no unresolved selector", file=out)
    kinds: dict = {}
    for res in results:
        kinds[res.kind] = kinds.get(res.kind, 0) + 1
    unresolved = [f for f in warns if f.cls == "unresolved"]
    if unresolved and not (verbose or strict):
        print(f"WARN {len(unresolved)} selector(s) use values the scanner cannot expand "
              "(--verbose lists them)", file=out)
    summary = (f"{len(results)} selectors from {len(sources)} sources ("
               + ", ".join(f"{k} {v}" for k, v in sorted(kinds.items())) + f"); mode {mode}; "
               f"{len(fails)} failure(s), {len(warns)} warning(s)")
    receipt = {
        "schema": 1,
        "mode": mode,
        "sources": sources,
        "counts": {"selectors": len(results), "kinds": dict(sorted(kinds.items())),
                   "failures": len(fails), "warnings": len(warns)},
        "failures": [vars(f) for f in fails],
        "warnings": [vars(f) for f in warns],
        "selectors": [
            {"source": r.selector.source, "line": r.selector.line, "origin": r.selector.origin,
             "via": r.selector.via, "cwd": r.selector.cwd, "argv": r.selector.argv,
             "expects": r.selector.expects, "single": r.selector.single, "kind": r.kind,
             "matched": r.matched, "executed": r.executed, "packages": r.packages,
             "verdict": "FAIL" if any(f.severity == "FAIL" for f in r.findings) else "ok"}
            for r in sorted(results, key=lambda r: (r.selector.source, r.selector.line,
                                                    r.selector.raw))
        ],
    }
    if fails:
        print(f"FAIL: check_gate_selectors: {summary}", file=out)
        return 1, receipt
    print(f"PASS: check_gate_selectors: {summary}", file=out)
    return 0, receipt


def run_compare(root: Path, specs: list, cargo_cmd: list, verbose: bool, out=sys.stdout) -> int:
    ws = load_workspace(root / DEFAULT_WS_REL, root)
    if ws is None:
        raise InputError(f"no cargo workspace at {DEFAULT_WS_REL}")
    lister = CargoLister(cargo_cmd, verbose)
    static = StaticInventory()
    bad = 0
    for spec in specs:
        name, _, feats = spec.partition(":")
        pkg = ws.by_name.get(name)
        if pkg is None:
            raise InputError(f"--compare: {name!r} is not a member of {DEFAULT_WS_REL}")
        features = [f for f in re.split(r"[\s,]+", feats) if f]
        argv = ["-p", name, "--tests"] + (["--features", ",".join(features)] if features else [])
        enabled = unify_features(ws, [pkg], {name: set(features)}, False, False)
        ctx = ctx_for_target(enabled.get(name, set()), None, False)
        artifacts, error = lister.run(ws.root, argv)
        if error:
            print(f"FAIL compare {spec}: {error}", file=out)
            bad += 1
            continue
        truth: dict = {}
        for manifest, kind, tname, exe in artifacts:
            if os.path.normpath(manifest) != os.path.normpath(str(pkg.dir / "Cargo.toml")):
                continue
            if kind == "lib":
                lib = next((t for t in pkg.targets if t.kind == "lib"), None)
                tname = lib.name if lib else tname
            tgt = next((t for t in pkg.targets if t.kind == kind and t.name == tname), None)
            if tgt is not None and not tgt.harness:
                continue
            listed = lister.list_exe(exe, pkg.dir)
            truth[(kind, tname)] = {n: i for n, i in (listed or [])}
        model: dict = {}
        for t in pkg.targets:
            if not t.test_default or not t.harness or not set(t.required) <= enabled.get(name, set()):
                continue
            found, _ = static.target_tests(pkg, t, ctx)
            model[(t.kind, t.name)] = {n: i for n, i, _, _ in found}
        total_static = sum(len(v) for v in model.values())
        total_truth = sum(len(v) for v in truth.values())
        diffs = 0
        for tk in sorted(set(truth) | set(model)):
            a = model.get(tk)
            b = truth.get(tk)
            if a is None or b is None:
                print(f"DIFF {spec} {tk[0]}:{tk[1]}: target "
                      f"{'missing from static model' if a is None else 'not built by cargo'}"
                      f" ({len(a or b)} tests)", file=out)
                diffs += 1
                continue
            missing = sorted(set(b) - set(a))
            extra = sorted(set(a) - set(b))
            ign = sorted(n for n in set(a) & set(b) if a[n] != b[n])
            for label, names in (("missing from static", missing), ("extra in static", extra),
                                 ("ignored flag differs", ign)):
                if names:
                    diffs += 1
                    print(f"DIFF {spec} {tk[0]}:{tk[1]}: {len(names)} {label}: "
                          + ", ".join(names[:12]) + (" ..." if len(names) > 12 else ""), file=out)
        verdict = "agree" if diffs == 0 else "DISAGREE"
        print(f"compare {spec}: static {total_static} tests / cargo {total_truth} tests in "
              f"{len(truth)} targets: {verdict}", file=out)
        bad += 1 if diffs else 0
    if bad:
        print(f"FAIL: check_gate_selectors --compare: {bad} spec(s) disagree", file=out)
        return 1
    print("PASS: check_gate_selectors --compare: static inventory equals cargo --list", file=out)
    return 0


def default_root() -> Path:
    return Path(__file__).resolve().parents[3]


# --------------------------------------------------------------------------
# Self-test
# --------------------------------------------------------------------------

FIXTURE: dict = {
    "DCENT_OS_Antminer/dcentrald/Cargo.toml": """\
[workspace]
resolver = "2"
members = ["fixd", "fixhal", "fixcommon", "fixtool"]
default-members = ["fixd", "fixhal", "fixcommon"]
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/Cargo.toml": """\
[package]
name = "fixhal"
version = "0.1.0"
edition = "2021"

[features]
default = []
sim-hal = []
extra = ["sim-hal"]  # a comment

[dependencies]
fixcommon = { path = "../fixcommon" }

[[test]]
name = "manual"
harness = false

[[test]]
name = "needs_extra"
required-features = ["extra"]
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/src/lib.rs": """\
//! fixture lib { unbalanced braces in docs are fine
pub mod i2c;
#[cfg(feature = "sim-hal")]
pub mod sim;
#[cfg(not(test))]
mod prod_only {
    #[test]
    fn never_listed() {}
}
#[path = "elsewhere/psu_impl.rs"]
pub mod psu;
mod inline_parent {
    #[path = "deep.rs"]
    mod deep;
}
#[cfg(feature = "extra")]
mod extra_mod {
    #[test]
    fn extra_mod_case() {}
}
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/src/i2c.rs": """\
pub const BRACE: char = '{';
pub const CLOSE: char = '}';
pub const S: &str = "}{ not a brace";
pub const R: &str = r#"fn fake_test() { "#;
pub fn lifetimes<'a>(x: &'a str) -> &'a str { x }
/* outer /* nested } */ still comment { */
#[cfg(test)]
mod tests;
#[cfg(all(test, feature = "sim-hal"))]
mod sim_tests {
    #[test]
    fn deadline_holds() {}
    #[tokio::test(flavor = "multi_thread")]
    async fn async_deadline() {}
}
pub fn helper() {
    #[test]
    fn inner_unnameable() {}
}
#[cfg(test)]
mod included_host {
    include!("i2c/host_inc.rs");
}
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/src/i2c/host_inc.rs": """\
// rustc re-roots `mod` resolution at this file's directory (src/i2c/).
#[path = "../elsewhere/oracle.rs"]
mod oracle;
mod sibling;
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/src/i2c/sibling.rs": """\
#[test]
fn sibling_case() {}
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/src/elsewhere/oracle.rs": """\
#[test]
fn oracle_case() {}
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/src/i2c/tests.rs": """\
use super::*;
#[test]
fn isr_offsets_pinned() {}
#[test]
#[ignore = "soak"]
fn slow_soak() {}
#[cfg(feature = "extra")]
#[test]
fn extra_only() {}
mod nested;
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/src/i2c/tests/nested.rs": """\
#[test]
fn nested_case() {}
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/src/elsewhere/psu_impl.rs": """\
#[cfg(test)]
mod psu_tests;
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/src/elsewhere/psu_tests.rs": """\
#[test]
fn power_off_cuts() {}
#[test]
fn power_off_cuts_twice() {}
#[test]
fn cold_boot_rollback() {}
#[test]
#[ignore = "bench"]
fn parked_soak() {}
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/src/inline_parent/deep.rs": """\
#[test]
fn deep_case() {}
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/src/sim.rs": """\
include!("sim_generated.rs");
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/src/sim_generated.rs": """\
#[test]
fn included_case() {}
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/tests/pic16_admission.rs": """\
#![cfg(feature = "sim-hal")]
mod common;
#[test]
fn safe_off_requires_dispatch_stop() {}
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/tests/common/mod.rs": """\
#[test]
fn common_helper_test() {}
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/tests/dup.rs": """\
mod i2c {
    mod tests {
        #[test]
        fn isr_offsets_pinned() {}
    }
}
mod other {
    #[test]
    fn isr_offsets_pinned() {}
}
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/tests/manual.rs": "fn main() {}\n",
    "DCENT_OS_Antminer/dcentrald/fixhal/tests/parked.rs": """\
#[test]
#[ignore]
fn parked_suite_case() {}
""",
    "DCENT_OS_Antminer/dcentrald/fixhal/tests/needs_extra.rs": """\
#[test]
fn extra_suite_case() {}
""",
    "DCENT_OS_Antminer/dcentrald/fixd/Cargo.toml": """\
[package]
name = "fixd"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "fixd"
path = "src/main.rs"

[features]
sim-hal = ["fixhal/sim-hal"]

[dependencies]
fixhal = { path = "../fixhal" }
""",
    "DCENT_OS_Antminer/dcentrald/fixd/src/main.rs": """\
mod bm1391_mining;
mod s19j_hybrid_mining;
macro_rules! native_pool_test {
    ($name:ident, $target:literal) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() {
            let _ = $target;
        }
    };
}
macro_rules! gen_mod {
    ($m:ident) => {
        mod $m {
            #[test]
            fn check() {}
        }
    };
}
fn install_cut_hash_on_crash_panic_hook() {}
fn main() {}
#[cfg(test)]
gen_mod!(alpha);
#[cfg(test)]
mod tests {
    #[test]
    fn panic_hook_chains_all_platform_teardowns() {}
    #[test]
    fn watchdog_armed_on_all_mining_entry_paths() {}
    native_pool_test!(am3_s21_native_pool, "am3-s21");
    native_pool_test!(lonely);
}
""",
    "DCENT_OS_Antminer/dcentrald/fixd/src/bm1391_mining.rs": """\
pub(crate) fn panic_hook_best_effort_teardown() {}
#[cfg(test)]
mod tests {
    #[test]
    fn panic_hook_best_effort_teardown_is_idempotent() {}
}
""",
    "DCENT_OS_Antminer/dcentrald/fixd/src/s19j_hybrid_mining.rs": """\
#[cfg(test)]
mod tests {
    #[test]
    fn hacker_mode_preserves_inherited_and_explicit_targets_with_voltage_off() {}
    #[test]
    fn quiet_idle() {}
    #[test]
    fn quiet_idle_pwm_default_home_path() {}
}
""",
    "DCENT_OS_Antminer/dcentrald/fixcommon/Cargo.toml": """\
[package]
name = "fixcommon"
version = "0.1.0"
edition = "2021"

[features]
default = ["dflt"]
dflt = []

[[test]]
name = "manual_fc"
harness = false
""",
    "DCENT_OS_Antminer/dcentrald/fixcommon/tests/manual_fc.rs": "fn main() {}\n",
    "DCENT_OS_Antminer/dcentrald/fixcommon/src/lib.rs": """\
pub mod runtime_policy {
    #[cfg(test)]
    mod tests {
        #[test]
        fn runtime_policy_defaults() {}
    }
}
pub mod mutation_disposition {
    #[cfg(test)]
    mod tests {
        #[test]
        fn disposition_is_monotonic() {}
    }
}
#[cfg(all(test, feature = "dflt"))]
mod default_gated {
    #[test]
    fn default_feature_case() {}
}
#[cfg(test)]
mod ghost;
#[cfg(feature = "never_enabled")]
mod ghost_cfg_off;
""",
    "DCENT_OS_Antminer/dcentrald/fixtool/Cargo.toml": """\
[package]
name = "fixtool"
version = "0.1.0"
edition = "2021"

[dev-dependencies]
fixtool = { path = ".", features = ["self-test-helpers"] }

[features]
self-test-helpers = []
""",
    "DCENT_OS_Antminer/dcentrald/fixtool/src/lib.rs": """\
#[cfg(feature = "self-test-helpers")]
#[test]
fn dev_dependency_enables_this() {}
""",
    "DCENT_OS_Antminer/scripts/ci_offline_gates.sh": """\
#!/bin/sh
PROJECT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$PROJECT_DIR"
wf='../../.github/workflows/gates.yml'
# cargo test -p nonexistent_in_a_comment --lib
require_pattern "$wf" \\
    'sh ../scripts/run_exact_cargo_test.sh s19j_hybrid_mining::tests::hacker_mode_preserves_inherited_and_explicit_targets_with_voltage_off --locked -p fixd --bin fixd' \\
    'good exact pin'
require_pattern "$wf" \\
    'sh ../scripts/run_exact_cargo_test.sh s19j_hybrid_mining::tests::hacker_mode_opts_back_into_hashrate_but_voltage_stays_off --locked -p fixd --bin fixd' \\
    'dangling exact pin'
require_pattern "$wf" 'sh ../scripts/run_exact_cargo_test.sh tests::am3_s21_native_pool --locked -p fixd --bin fixd' 'macro test'
require_pattern "$wf" 'sh ../scripts/run_exact_cargo_test.sh psu::psu_tests::cold_boot_rollback --locked -p fixhal --lib' 'path attr'
require_pattern "$wf" 'sh ../scripts/run_exact_cargo_test.sh i2c::tests::nested::nested_case --locked -p fixhal --lib' 'non-mod-rs nesting'
require_pattern "$wf" 'sh ../scripts/run_exact_cargo_test.sh inline_parent::deep::deep_case --locked -p fixhal --lib' 'inline path'
require_pattern "$wf" 'sh ../scripts/run_exact_cargo_test.sh sim::included_case --locked -p fixhal --features sim-hal --lib' 'include!'
require_pattern "$wf" 'sh ../scripts/run_exact_cargo_test.sh i2c::tests::isr_offsets_pinned --locked -p fixhal' 'same path in two targets'
require_pattern "$wf" 'sh ../scripts/run_exact_cargo_test.sh panic_hook_chains_all_platform_teardowns --locked -p fixd --bin fixd' 'unqualified'
require_pattern "$wf" 'bash ../scripts/run_filtered_cargo_test.sh -p fixhal --lib -- no_such_module::tests' 'zero filter'
require_pattern "$wf" 'bash ../scripts/run_filtered_cargo_test.sh -p fixhal --lib' 'missing filter'
require_pattern "$wf" 'cargo test -p fixhal --test pic16_admission' 'suite without its feature'
require_pattern "$wf" 'cargo test -p fixhal --features sim-hal --test pic16_admission' 'suite with feature'
require_pattern "$wf" 'cargo test -p fixhal --test needs_extra' 'required features'
require_pattern "$wf" 'cargo test -p fixnope --lib' 'unknown package'
require_pattern "$wf" 'cargo test -p fixd --bin nope' 'unknown bin'
require_pattern "$wf" 'cargo test -p fixd --lib' 'no lib'
require_pattern "$wf" 'cargo test -p fixhal --features no-such-feature --lib' 'unknown feature'
require_pattern "$wf" 'cargo test -p fixd --bin fixd s19j_hybrid_mining::tests::quiet_idle' 'full path collision'
require_pattern "$wf" 'cargo test -p fixhal --lib power_off_cuts' 'leaf collision warning'
require_pattern "$wf" 'cargo test -p fixtool --lib dev_dependency_enables_this' 'dev-dependency feature'
require_pattern "$runner" 'cargo test "$@" "$exact_test" -- --list' 'wrapper template text'
reject_pattern "$wf" 'cargo test -p fixd stale_name_that_must_not_exist' 'banned text'
fail 'direct cargo filters: bare cargo test FILTER still present in scoped workflows'
echo "cargo test -p not_a_selector_in_echo --lib"
cargo test -p fixhal --lib -- --exact psu::psu_tests::parked_soak
cargo test -p fixhal --lib parked_soak
cargo test -p fixhal --lib parked_soak -- --include-ignored
cargo test -p fixhal --lib psu::psu_tests::parked_soak
cargo test -p fixhal --test parked
cargo test -p fixhal --lib power_off_cuts -- --skip power_off_cuts
cargo test -p fixhal --lib -- --ignored isr_offsets_pinned
cargo test -p fixhal extra_suite_case
cargo test -p fixcommon --no-default-features --lib default_feature_case
cargo test -p fixcommon --lib default_feature_case
cargo test -p fixhal --features fixhal/nope --lib
cargo test dev_dependency_enables_this
sh ../scripts/run_exact_cargo_test.sh psu::psu_tests::cold_boot_rollback --locked -p fixhal --lib -- --test-threads=1
sh ../scripts/run_exact_cargo_test.sh alpha::check --locked -p fixd --bin fixd
cargo test -p fixd --bin fixd -- --exact check
cargo -C dcentrald test -p fixhal --lib
cargo test "$@"
wf='../../.github/workflows/second-value-of-wf.yml'
""",
    "DCENT_OS_Antminer/scripts/test_blocking_gates.sh": """\
#!/bin/bash
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR/.." || exit 1
while IFS= read -r line; do :; done <<'ROSTER'
python3 scripts/test_something.py ## G=main L=test_something.py
cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p fixcommon --lib runtime_policy ## G=cargo L=fixcommon runtime_policy
cargo +1.90.0 test --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p fixcommon --lib amlogic_gpio437:: ## G=cargo L=fixcommon amlogic_gpio437
ROSTER
""",
    "DCENT_OS_Antminer/scripts/release_tier.sh": """\
#!/bin/bash
cd "$SCRIPT_DIR/../dcentrald"
rtg --wp WP-X --label adm --expect safe_off_requires_dispatch_stop -- cargo +1.90.0 test --locked --offline -p fixhal --features sim-hal --test pic16_admission
rtg --wp WP-X --label q --expect quiet_idle -- cargo +1.90.0 test --locked --offline -p fixd --bin fixd
rtg --wp WP-X --label m --expect missing_leaf -- cargo +1.90.0 test --locked --offline -p fixhal --lib
python3 -I "$SC/release_test_gate.py" --wp WP-X --expect panic_hook -- cargo +1.90.0 test --locked -p fixd --bin fixd
for crate in fixhal fixcommon; do
    rtg --wp WP-X --label "$crate" -- cargo +1.90.0 test --locked --offline -p "$crate"
done
cargo +1.90.0 test --locked -p "$UNKNOWN_PKG" --lib
cargo +1.90.0 test --no-run --locked -p fixhal
cargo test -p fixhal --doc
rtg --wp WP-X --label dup --expect isr_offsets_pinned -- cargo +1.90.0 test --locked --offline -p fixhal
rtg --wp WP-X --label park --expect parked_soak -- cargo +1.90.0 test --locked --offline -p fixhal --lib
rtg --wp WP-X --label slot -- bash "$SC/release_slot.sh" -- timeout 540 cargo +1.90.0 test -p fixhal --lib gone_in_slot
""",
    "DCENT_OS_Antminer/scripts/run_spine_like.sh": """\
#!/bin/sh
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR/../dcentrald"
suite() {
    expected=$1
    shift
    inventory=$(cargo test --locked -j2 --features sim-hal "$@" -- --list)
    cargo test --locked -j2 --features sim-hal "$@" -- --include-ignored --test-threads=1
}
suite 2 -p fixhal --lib i2c::sim_tests
suite 1 -p fixhal --lib no_such_suite_filter
while read -r target exact; do
    sh "$SCRIPT_DIR/run_exact_cargo_test.sh" "$exact" --locked -j2 -p fixd --bin fixd
done <<'ROWS'
row-a tests::watchdog_armed_on_all_mining_entry_paths
row-b tests::renamed_away_row
ROWS
for selector in watchdog_armed_on_all_mining_entry_paths \\
    no_such_refusal_selector; do
    bash "$SCRIPT_DIR/run_filtered_cargo_test.sh" --locked -p fixd --bin fixd -- "$selector" --include-ignored
done
""",
    "DCENT_OS_Antminer/scripts/run_shapes.sh": """\
#!/bin/sh
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WS="$SCRIPT_DIR/../dcentrald"
cd "$WS"
cargo_run() {
    if command -v rustup >/dev/null 2>&1; then
        rustup run 1.90.0 cargo "$@"
    else
        cargo "$@"
    fi
}
run_pin() {
    label=$1
    exact_test=$2
    shift 2
    printf '%s\\n' "$label"
    cargo_run test --locked "$@" "$exact_test" -- --exact --include-ignored
}
ct() { cargo test --locked "$@"; }
PIN=psu::psu_tests::gone_pin
case "$1" in
    a) model_test='psu::psu_tests::cold_boot_rollback' ;;
    b) model_test='psu::psu_tests::gone_case' ;;
esac
run_pin "label" "$PIN" -p fixhal --lib
run_pin "label" "$model_test" -p fixhal --lib
ct -p fixhal --lib gone_oneliner
nice -n 5 env -u RUSTFLAGS cargo --locked test -p fixhal --lib gone_wrapped
out="$(cargo test -p fixhal --lib gone_substituted)"
out2=`cargo test -p fixhal --lib gone_backtick`
while IFS=" " read -r label name; do
    run_pin "$label" "$name" -p fixhal --lib
done <<'ROWS'
r1 psu::psu_tests::power_off_cuts
r2 psu::psu_tests::gone_row
ROWS
cd "$WS" && for c in fixhal fixcommon; do cargo test -p "$c" --lib runtime_policy_defaults; done
echo x | xargs cargo test -p fixhal --lib
while read -r row; do
    cargo test -p fixhal --lib "$row"
done < <(python3 - <<'PY'
print("rows come from python, not from this heredoc")
PY
)
for unused in one two; do
    cargo test -p fixhal --lib gone_loop_body
done
FEATS="--features sim-hal"
cargo test -p fixhal $FEATS --lib -- --exact i2c::sim_tests::deadline_holds
cd "$WS/fixhal" && cargo test --lib runtime_policy_defaults
PY='
""" + "x = 1\n" * 260 + """'
cargo test -p fixhal --lib gone_after_long_quote
: it's the last line
""",
    "DCENT_OS_Antminer/Makefile": """\
CRATES := fixhal fixcommon
.PHONY: test-host test-gone
test-host:
\t@cd "$(CURDIR)/dcentrald" && for c in $(CRATES); do \\
\t\techo "[test-host] $$c"; \\
\t\tcargo test --locked -p $$c --quiet || exit 1; \\
\tdone
test-gone:
\t@cd "$(CURDIR)/dcentrald" && cargo test --locked -p fixhal --lib gone_make_filter
""",
    "DCENT_OS_Antminer/scripts/test_fix_surface_registry.py": """\
from pathlib import Path
REPO_ROOT = Path(__file__).resolve().parents[3]
DCENTOS_ROOT = REPO_ROOT / "projects" / "dcentos"
CRATE_ROOT = DCENTOS_ROOT / "dcentrald" / "fixhal"
EXPECTED_MODULE_TESTS = {
    "psu": {
        "cold_boot_rollback",
        "clamp_room_temp_c10_bounds_and_quantization",
    },
    "i2c": set(),
    "inline_parent": {"isr_offsets_pinned"},
}


def check():
    expected_suites = {
        "dup": {"isr_offsets_pinned"},
        "no_such_suite": {"anything"},
    }
    return expected_suites


EXPECTED_TESTS: frozenset = frozenset({
    "deep_case",
    "gone_leaf",
})
""",
    "DCENT_OS_Antminer/scripts/test_fix_orphan_registry.py": """\
EXPECTED_MODULE_TESTS = {"psu": {"cold_boot_rollback"}}
""",
    "DCENT_OS_Antminer/scripts/test_fix_ghost_registry.py": """\
from pathlib import Path
CRATE_ROOT = Path(__file__).resolve().parents[1] / "dcentrald" / "fixghost"
EXPECTED_TESTS = {"anything"}
""",
    "DCENT_OS_Antminer/docs/release/never-regress-trace.json": """\
{
  "schema": 1,
  "items": [
    {
      "id": "panic-hook-teardown",
      "single_test": true,
      "command": "cargo +1.90.0 test --locked -p fixd --bin fixd panic_hook"
    },
    {
      "id": "isr-offsets",
      "package": "fixhal",
      "target": "lib",
      "exact_test": "i2c::tests::isr_offsets_pinned",
      "tier": "blocking"
    },
    {
      "id": "renamed-item",
      "package": "fixhal",
      "target": "lib",
      "exact_test": "i2c::tests::isr_offsets_renamed",
      "tier": "blocking"
    },
    {
      "id": "gone-single",
      "single_test": true,
      "selector": {"package": "fixhal", "target": "lib", "test": "i2c::tests::gone_single"}
    },
    {
      "id": "single-suite",
      "single_test": true,
      "command": "cargo +1.90.0 test --locked -p fixcommon --lib"
    },
    {
      "id": "malformed",
      "selector": {"kind": "cargo", "target": "lib", "test": "i2c::tests::nested::nested_case", "exact": true}
    },
    {
      "id": "bad-target",
      "selector": {"kind": "cargo", "package": "fixhal", "target": "library", "test": "deep_case"}
    },
    {
      "id": "python-item",
      "selector": {"kind": "python", "file": "x.py", "test": "test_python_only", "exact": true}
    }
  ]
}
""",
    ".github/workflows/gates.yml": """\
name: fixture gates
on: [workflow_dispatch]
defaults:
  run:
    working-directory: DCENT_OS_Antminer
jobs:
  offline:
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: DCENT_OS_Antminer/dcentrald
    steps:
      - name: cargo test -p name_is_not_a_command
        run: |
          sh ../scripts/run_exact_cargo_test.sh s19j_hybrid_mining::tests::hacker_mode_opts_back_into_hashrate_but_voltage_stays_off --locked -p fixd --bin fixd
          cargo test --locked -p fixhal --features sim-hal --lib -- i2c::sim_tests
          # cargo test -p commented_out_in_a_workflow
          echo "OK (cargo test --no-run --workspace, generic)"
      - name: from the project dir
        working-directory: DCENT_OS_Antminer
        run: cd dcentrald && cargo test --locked -p fixcommon --lib mutation_disposition::
      - name: wrong dir
        working-directory: projects/nowhere
        run: cargo test -p fixhal --lib
      - name: matrix
        working-directory: ${{ matrix.dir }}
        run: cargo test --locked -p fixhal --lib
  other:
    runs-on: ubuntu-latest
    steps:
      - run: >-
          cargo +1.90.0 test --locked
          --manifest-path dcentrald/Cargo.toml
          -p fixcommon --lib
""",
}

# (class, file suffix, line or a substring unique to that fixture line) every check
# must report on the fixture; nothing else may fail.
EXPECTED_FAILS = {
    ("exact-zero", "ci_offline_gates.sh", 10),
    ("exact-zero", "gates.yml", 15),
    ("exact-multi", "ci_offline_gates.sh", 17),
    ("unqualified-exact", "ci_offline_gates.sh", 18),
    ("exact-zero", "ci_offline_gates.sh", 18),
    ("filter-zero", "ci_offline_gates.sh", 19),
    ("wrapper-usage", "ci_offline_gates.sh", 20),
    ("suite-empty", "ci_offline_gates.sh", 21),
    ("required-features", "ci_offline_gates.sh", 23),
    ("unknown-package", "ci_offline_gates.sh", 24),
    ("unknown-target", "ci_offline_gates.sh", 25),
    ("unknown-target", "ci_offline_gates.sh", 26),
    ("unknown-feature", "ci_offline_gates.sh", 27),
    ("single-multi", "ci_offline_gates.sh", 28),
    ("filter-zero", "test_blocking_gates.sh", 7),
    ("expect-collision", "release_tier.sh", 4),
    ("expect-zero", "release_tier.sh", 5),
    ("expect-zero", "release_tier.sh", 6),
    ("filter-zero", "run_spine_like.sh", 11),
    ("exact-zero", "run_spine_like.sh", 16),
    ("filter-zero", "run_spine_like.sh", 19),
    ("registry-zero", "test_fix_surface_registry.py", 8),
    ("registry-multi", "test_fix_surface_registry.py", 17),
    ("single-multi", "never-regress-trace.json", 7),
    ("exact-zero", "never-regress-trace.json", 20),
    ("no-workspace", "gates.yml", 24),
    # #[ignore] tests are listed but not executed without --include-ignored/--ignored.
    ("ignored-only", "ci_offline_gates.sh", "--lib -- --exact psu::psu_tests::parked_soak"),
    ("ignored-only", "ci_offline_gates.sh", "--lib parked_soak\n"),
    ("ignored-only", "ci_offline_gates.sh", "--test parked\n"),
    ("ignored-only", "ci_offline_gates.sh", "--lib psu::psu_tests::parked_soak\n"),
    ("expect-ignored", "release_tier.sh", "--expect parked_soak"),
    # harness --skip / --ignored filtering, required-features on default targets,
    # --no-default-features, PKG/FEAT validation, default-members of a virtual workspace.
    ("filter-zero", "ci_offline_gates.sh", "power_off_cuts -- --skip power_off_cuts"),
    ("filter-zero", "ci_offline_gates.sh", "-- --ignored isr_offsets_pinned"),
    ("filter-zero", "ci_offline_gates.sh", "cargo test -p fixhal extra_suite_case"),
    ("filter-zero", "ci_offline_gates.sh", "--no-default-features --lib default_feature_case"),
    ("unknown-feature", "ci_offline_gates.sh", "--features fixhal/nope"),
    ("filter-zero", "ci_offline_gates.sh", "cargo test dev_dependency_enables_this"),
    ("wrapper-usage", "ci_offline_gates.sh", "--lib -- --test-threads=1"),
    # a test emitted inside a macro-generated `mod $m { }` is alpha::check, not check
    ("exact-zero", "ci_offline_gates.sh", "-- --exact check"),
    ("expect-multi", "release_tier.sh", "--label dup --expect isr_offsets_pinned"),
    ("filter-zero", "release_tier.sh", "gone_in_slot"),
    ("registry-zero", "test_fix_surface_registry.py", '"inline_parent": {"isr_offsets_pinned"}'),
    ("registry-zero", "test_fix_surface_registry.py", '"gone_leaf"'),
    ("unknown-target", "test_fix_surface_registry.py", '"no_such_suite"'),
    ("unknown-package", "test_fix_ghost_registry.py", 3),
    ("single-zero", "never-regress-trace.json", "i2c::tests::gone_single"),
    ("single-zero", "never-regress-trace.json", '"command": "cargo +1.90.0 test --locked -p fixcommon'),
    ("trace-malformed", "never-regress-trace.json", '"kind": "cargo", "target": "lib"'),
    ("unknown-target", "never-regress-trace.json", '"target": "library"'),
    # helper templates, positional/literal/case/heredoc variables, wrappers, substitutions
    ("exact-zero", "run_shapes.sh", "PIN=psu::psu_tests::gone_pin"),
    ("exact-zero", "run_shapes.sh", "model_test='psu::psu_tests::gone_case'"),
    ("filter-zero", "run_shapes.sh", "gone_oneliner"),
    ("filter-zero", "run_shapes.sh", "gone_wrapped"),
    ("filter-zero", "run_shapes.sh", "gone_substituted"),
    ("filter-zero", "run_shapes.sh", "gone_backtick"),
    ("exact-zero", "run_shapes.sh", "r2 psu::psu_tests::gone_row"),
    ("filter-zero", "run_shapes.sh", 'for c in fixhal fixcommon'),
    ("filter-zero", "Makefile", "gone_make_filter"),
    ("filter-zero", "run_shapes.sh", "    cargo test -p fixhal --lib gone_loop_body"),
    ("filter-zero", "run_shapes.sh", 'cd "$WS/fixhal" && cargo test --lib runtime_policy_defaults'),
    # a 260-line single-quoted program text must not desynchronize quote tracking
    ("filter-zero", "run_shapes.sh", "gone_after_long_quote"),
}
EXPECTED_WARNS = {
    ("leaf-collision", "ci_offline_gates.sh", 29),
    ("unresolved", "release_tier.sh", 10),
    ("unresolved", "gates.yml", 27),
    ("unrecognized", "ci_offline_gates.sh", "cargo -C dcentrald test"),
    ("unrecognized", "ci_offline_gates.sh", 'cargo test "$@"\n'),
    ("unresolved", "run_shapes.sh", "xargs cargo test"),
    ("unresolved", "run_shapes.sh", 'cargo test -p fixhal --lib "$row"'),
    ("unresolved", "test_fix_orphan_registry.py", 1),
}
# Inventory blind spots are reported once per message, on whichever selector met them first.
EXPECTED_NOTES = {
    ("module-missing", "module ghost declared"),
    ("macro-unexpanded", "native_pool_test! at"),
    ("non-harness", "fixhal test manual has harness = false"),
}
EXPECTED_HAL_SIM_LIB = {
    "i2c::sim_tests::deadline_holds", "i2c::sim_tests::async_deadline",
    "i2c::tests::isr_offsets_pinned", "i2c::tests::slow_soak", "i2c::tests::nested::nested_case",
    "psu::psu_tests::power_off_cuts", "psu::psu_tests::power_off_cuts_twice",
    "psu::psu_tests::cold_boot_rollback", "psu::psu_tests::parked_soak",
    "inline_parent::deep::deep_case", "sim::included_case",
    "i2c::included_host::sibling::sibling_case", "i2c::included_host::oracle::oracle_case",
}


def _expected_lines(entries: set) -> set:
    """Resolve (class, file suffix, marker) entries to (class, file name, line)."""
    out = set()
    for cls, suffix, where in entries:
        if isinstance(where, int):
            out.add((cls, suffix, where))
            continue
        rel = next(k for k in FIXTURE if k.endswith("/" + suffix) or k == suffix)
        text = FIXTURE[rel]
        pos = text.find(where)
        if pos < 0 or text.find(where, pos + 1) >= 0:
            raise AssertionError(f"self-test marker {where!r} is not unique in {suffix}")
        out.add((cls, Path(rel).name, text.count("\n", 0, pos) + 1))
    return out


def _write_fixture(base: Path, files: dict) -> None:
    for rel, content in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def _fake_cargo_script(base: Path) -> tuple[list, Path]:
    """A fake `cargo` (python script) and fake test binaries for --cargo-list plumbing.

    It builds the fixcommon library test binary plus a test target the static
    model does not know (`ghost_it`), which must be reported, never executed.
    """
    exe = base / "fake-bin" / "fixcommon-test"
    exe.parent.mkdir(parents=True, exist_ok=True)
    exe.write_text(
        "#!/bin/sh\n"
        "if [ \"$2\" = \"--ignored\" ]; then exit 0; fi\n"
        "printf '%s\\n' 'runtime_policy::tests::runtime_policy_defaults: test' "
        "'mutation_disposition::tests::disposition_is_monotonic: test' '' '2 tests, 0 benchmarks'\n",
        encoding="utf-8")
    exe.chmod(0o755)
    manual = base / "fake-bin" / "manual-fc"
    manual.write_text(f"#!/bin/sh\ntouch {shlex.quote(str(base / 'fake-bin' / 'manual-ran'))}\n",
                      encoding="utf-8")
    manual.chmod(0o755)
    ghost = base / "fake-bin" / "ghost-it"
    ghost.write_text(f"#!/bin/sh\ntouch {shlex.quote(str(base / 'fake-bin' / 'ghost-ran'))}\n",
                     encoding="utf-8")
    ghost.chmod(0o755)
    script = base / "fake-bin" / "fake_cargo.py"
    manifest = base / "DCENT_OS_Antminer/dcentrald/fixcommon/Cargo.toml"
    log = base / "fake-bin" / "calls.log"
    script.write_text(
        "import json, sys\n"
        "args = sys.argv[1:]\n"
        f"open({str(log)!r}, 'a').write(' '.join(args) + '\\n')\n"
        "if 'fixcommon' not in args:\n"
        "    sys.stderr.write('error: package ID specification did not match\\n'); sys.exit(101)\n"
        f"print(json.dumps({{'reason': 'compiler-artifact', 'manifest_path': {str(manifest)!r}, "
        "'target': {'kind': ['lib'], 'name': 'fixcommon'}, 'profile': {'test': True}, "
        f"'executable': {str(exe)!r}}}))\n"
        f"print(json.dumps({{'reason': 'compiler-artifact', 'manifest_path': {str(manifest)!r}, "
        "'target': {'kind': ['test'], 'name': 'ghost_it'}, 'profile': {'test': True}, "
        f"'executable': {str(ghost)!r}}}))\n"
        f"print(json.dumps({{'reason': 'compiler-artifact', 'manifest_path': {str(manifest)!r}, "
        "'target': {'kind': ['test'], 'name': 'manual_fc'}, 'profile': {'test': True}, "
        f"'executable': {str(manual)!r}}}))\n",
        encoding="utf-8")
    return [sys.executable, "-I", str(script)], exe


def self_test() -> int:
    failures: list[str] = []
    seen_fail: set = set()
    seen_warn: set = set()

    def check(cond: bool, label: str) -> None:
        if not cond:
            failures.append(label)

    class _Buf:
        def __init__(self) -> None:
            self.lines: list[str] = []

        def write(self, s):
            self.lines.append(s)

        def last(self) -> str:
            got = "".join(self.lines).rstrip().splitlines()
            return got[-1] if got else ""

    def gate(base: Path, mode: str, packages=(), strict=False, cargo=None, allow=None):
        buf = _Buf()
        rc, receipt = run_gate(base, mode, list(packages), strict, False, cargo, out=buf, allow=allow)
        seen_fail.update(f["cls"] for f in receipt["failures"])
        seen_warn.update(f["cls"] for f in receipt["warnings"])
        return rc, receipt, buf

    def triples(items) -> set:
        return {(f["cls"], Path(f["source"]).name, f["line"]) for f in items}

    # 1. TOML fallback parser agrees with tomllib on Cargo-shaped input.
    sample = (
        'str = """\nmulti \\\n  line"""\nnum = 1_000\nflt = 1.5\nflag = true\n'
        '[package]\nname = "x" # c\nversion = "0.1.0"\n'
        '[features]\ndefault = ["a",\n  "b", # c\n]\na = []\n"b" = ["dep:z", "y?/q"]\n'
        "[target.'cfg(unix)'.dependencies]\nz = { path = \"../z\", optional = true, "
        'features = ["f"] }\n[[bin]]\nname = "one"\n[[bin]]\nname = "two"\npath = \'src/two.rs\'\n'
    )
    mini = toml_loads(sample, force_mini=True)
    check(mini["features"]["default"] == ["a", "b"], "mini TOML: multi-line array")
    check(mini["target"]["cfg(unix)"]["dependencies"]["z"]["optional"] is True,
          "mini TOML: quoted table key and inline table")
    check([b["name"] for b in mini["bin"]] == ["one", "two"], "mini TOML: array of tables")
    check(mini["str"] == "multi line" and mini["num"] == 1000 and mini["flag"] is True,
          "mini TOML: multi-line string, integer, boolean")
    if _tomllib is not None:
        check(mini == _tomllib.loads(sample), "mini TOML equals tomllib on the sample")
        for rel, text in FIXTURE.items():
            if rel.endswith("Cargo.toml"):
                check(toml_loads(text, force_mini=True) == _tomllib.loads(text),
                      f"mini TOML equals tomllib on {rel}")

    # 2. Cargo test argument model and shell command shapes.
    ct = parse_cargo_test(["--locked", "-p", "a", "--features=x,y", "-F", "z", "--lib", "flt",
                           "--", "--exact", "--skip", "s", "--test-threads=1", "f2"])
    check(ct.packages == ["a"] and ct.features == ["x", "y", "z"] and ct.lib,
          "parse_cargo_test: packages, features, --lib")
    check(ct.filters == ["flt", "f2"] and ct.exact and ct.skips == ["s"],
          "parse_cargo_test: filters on both sides of --, --exact, --skip")
    try:
        parse_cargo_test(["FILTER", "still", "present"])
        check(False, "parse_cargo_test: prose with several positionals must be rejected")
    except ProseError:
        pass
    for shape, want in (
            ('"${CARGO:-cargo}" +1.90.0 --offline test -p a f', ["--offline", "-p", "a", "f"]),
            ("ionice -c3 time -p stdbuf -oL timeout -s KILL 9 cargo t -p a f", ["-p", "a", "f"]),
            ("flock /l systemd-run --user --scope -p MemoryMax=1G sudo -u x cargo test f", ["f"])):
        got = find_invocation(shell_tokens(shape), {})
        check(got is not None and got[1] == want, f"find_invocation({shape!r}) = {got}")
    check(shell_tokens("f() { a; }") == ["f", "(", ")", "{", "a", ";", "}"],
          "grouped shell punctuation is split into operators")

    with tempfile.TemporaryDirectory(prefix="check_gate_selectors.") as tmp:
        base = Path(tmp)
        _write_fixture(base, FIXTURE)
        _WS_CACHE.clear()

        # 3. Static inventory: module tree, #[path], include!, cfg, macros, ignore.
        ws = load_workspace(base / DEFAULT_WS_REL, base)
        hal = ws.by_name["fixhal"]
        lib = next(t for t in hal.targets if t.kind == "lib")
        inv = StaticInventory()
        ctx_sim = ctx_for_target({"sim-hal"}, None, False)
        found, hal_notes = inv.target_tests(hal, lib, ctx_sim)
        names = {f[0] for f in found}
        check(not hal_notes, f"fixture module tree resolves completely, notes: {hal_notes}")
        check(names == EXPECTED_HAL_SIM_LIB,
              f"static inventory of fixhal --lib --features sim-hal: got {sorted(names)}")
        check({f[0] for f in found if f[1]} == {"i2c::tests::slow_soak", "psu::psu_tests::parked_soak"},
              "#[ignore] is recorded")
        found_plain, _ = inv.target_tests(hal, lib, ctx_for_target(set(), None, False))
        check({f[0] for f in found_plain} == EXPECTED_HAL_SIM_LIB - {
            "i2c::sim_tests::deadline_holds", "i2c::sim_tests::async_deadline",
            "sim::included_case"}, "cfg(feature) and cfg(all(test, feature)) are evaluated")
        found_extra, _ = inv.target_tests(hal, lib, ctx_for_target({"extra", "sim-hal"}, None, False))
        check({"i2c::tests::extra_only", "extra_mod::extra_mod_case"} <= {f[0] for f in found_extra},
              "features enable gated tests")
        fixd = ws.by_name["fixd"]
        dfound, _ = inv.target_tests(fixd, fixd.targets[0], ctx_for_target(set(), None, False))
        dnames = {f[0] for f in dfound}
        check("tests::am3_s21_native_pool" in dnames, "macro_rules! test generator is expanded")
        check("alpha::check" in dnames and "check" not in dnames,
              f"a macro-emitted `mod $m` nests its tests: {sorted(dnames)}")
        enabled = unify_features(ws, [ws.by_name["fixd"]], {"fixd": {"sim-hal"}}, False, False)
        check("sim-hal" in enabled["fixhal"], "dep/feature propagation (fixd sim-hal -> fixhal)")
        tool = ws.by_name["fixtool"]
        en_tool = unify_features(ws, [tool], {}, False, False)
        check("self-test-helpers" in en_tool["fixtool"], "dev-dependency on self enables features")

        # 4. The gate over the whole fixture: exact expected findings.
        sels, sources = collect_selectors(base)
        for src in ("run_spine_like.sh", "run_shapes.sh", "Makefile"):
            check(any(s.endswith("/" + src) for s in sources), f"{src} is discovered as a source")
        check(not any("nonexistent_in_a_comment" in s.raw or "not_a_selector_in_echo" in s.raw
                      or "stale_name_that_must_not_exist" in s.raw or "name_is_not_a_command" in s.raw
                      or "commented_out_in_a_workflow" in s.raw or "test_python_only" in s.raw
                      for s in sels),
              "comments, echo text, reject_pattern, step names and python selectors are not "
              "cargo selectors")
        keys = [(s.source, s.line, s.raw) + s.key() for s in sels]
        check(len(keys) == len(set(keys)),
              "a variable with several literal values that the selector does not use "
              "(require_pattern \"$wf\") yields no duplicate selectors")
        check(sum(1 for s in sels if s.source.endswith("Makefile") and not s.unresolved
                  and "--quiet" in s.argv) == 2, "Makefile recipe loop over $(CRATES) expands")
        rc, receipt, buf = gate(base, "static")
        got_fails = triples(receipt["failures"])
        got_warns = triples(receipt["warnings"])
        want_fails = _expected_lines(EXPECTED_FAILS)
        check(rc == 1, "gate exits 1 on the fixture")
        for exp in sorted(want_fails - got_fails, key=str):
            failures.append(f"missing expected failure {exp}")
        for extra in sorted(got_fails - want_fails, key=str):
            failures.append(f"unexpected failure {extra}")
        want_warns = _expected_lines(EXPECTED_WARNS)
        for exp in sorted(want_warns - got_warns, key=str):
            failures.append(f"missing expected warning {exp}")
        for extra in sorted({w for w in got_warns - want_warns if w[0] in STRICT_CLASSES}, key=str):
            failures.append(f"unexpected {extra[0]} warning {extra} (fails under --strict)")
        check(not any("ghost_cfg_off" in w["message"] for w in receipt["warnings"]),
              "an inventory note under an inactive #[cfg] is not reported")
        ct_line = _expected_lines({("x", "run_shapes.sh", "ct() {")}).pop()[2]
        check(not any(Path(sl["source"]).name == "run_shapes.sh" and sl["line"] == ct_line
                      for sl in receipt["selectors"]),
              "a one-line helper definition `ct() { ... }` is not itself a selector")
        for cls, needle in sorted(EXPECTED_NOTES):
            check(any(w["cls"] == cls and needle in w["message"] for w in receipt["warnings"]),
                  f"missing expected {cls} warning ({needle})")
        check(any(f["cls"] == "expect-multi" and "(fixhal:test:dup)" in f["message"]
                  and "(fixhal:lib:fixhal)" in f["message"] for f in receipt["failures"]),
              "a path found in several targets is reported with each target")
        check(buf.last().startswith("FAIL: "), "last output line is FAIL: ...")
        kinds = receipt["counts"]["kinds"]
        check(kinds.get("doc") == 1 and kinds.get("build") == 1,
              f"--doc and --no-run selectors are classified, got {kinds}")
        by_raw = {(Path(s["source"]).name, s["line"]): s for s in receipt["selectors"]}
        inc = by_raw.get(("ci_offline_gates.sh", _expected_lines(
            {("x", "ci_offline_gates.sh", "parked_soak -- --include-ignored")}).pop()[2]))
        check(inc is not None and inc["verdict"] == "ok" and inc["executed"] == 1,
              f"--include-ignored runs an #[ignore] test: {inc}")
        rc_s, receipt_s, _ = gate(base, "static", strict=True,
                                  allow=[f"{SCRIPTS_REL}/release_tier.sh:10",
                                         f"{SCRIPTS_REL}/run_shapes.sh:*test -p fixhal --lib"])
        strict_fails = triples(receipt_s["failures"])
        check(("unresolved", "gates.yml", 27) in strict_fails
              and _expected_lines({("unrecognized", "ci_offline_gates.sh", 'cargo test "$@"\n')})
              <= strict_fails, "--strict turns unresolved and unrecognized into failures")
        allowed = {("unresolved", "release_tier.sh", 10)} | _expected_lines(
            {("unresolved", "run_shapes.sh", "xargs cargo test")})
        check(not allowed & strict_fails and _expected_lines(
            {("unresolved", "run_shapes.sh", 'cargo test -p fixhal --lib "$row"')}) <= strict_fails,
              "--allow-unresolved keeps exactly the named selectors (by line and by glob) warnings")
        rc_t, receipt_t, _ = gate(base, "static", strict=True,
                                  allow=[f"{SCRIPTS_REL}/run_shapes.sh:cargo test -p fixhal --lib"])
        check(not _expected_lines({("unresolved", "run_shapes.sh", "xargs cargo test")})
              & triples(receipt_t["failures"]), "--allow-unresolved matches the exact selector text")

        # 5. A clean tree passes with exit 0 and a final PASS line.
        clean = {k: v for k, v in FIXTURE.items()
                 if not k.startswith(("DCENT_OS_Antminer/scripts/", ".github/", "DCENT_OS_Antminer/docs/"))
                 and not k.endswith("/Makefile")}
        clean[f"{SCRIPTS_REL}/test_blocking_gates.sh"] = (
            "cd \"$SCRIPT_DIR/..\"\n"
            "cargo +1.90.0 test --locked --manifest-path dcentrald/Cargo.toml -p fixcommon --lib "
            "runtime_policy ## G=cargo\n"
            "sh ../scripts/run_exact_cargo_test.sh psu::psu_tests::cold_boot_rollback -p fixhal --lib\n")
        base2 = base / "clean"
        _write_fixture(base2, clean)
        _WS_CACHE.clear()
        rc2, receipt2, buf2 = gate(base2, "static")
        check(rc2 == 0 and receipt2["counts"]["selectors"] == 2 and not receipt2["failures"],
              f"clean fixture passes, got rc={rc2} {receipt2['failures']}")
        check(buf2.last().startswith("PASS: "), "last output line is PASS: ...")

        # 6. --cargo-list plumbing with a fake cargo and fake test binaries.
        cargo_cmd, _exe = _fake_cargo_script(base2)
        _WS_CACHE.clear()
        rc3, receipt3, _ = gate(base2, "cargo-list", ["fixcommon"], cargo=cargo_cmd)
        check(rc3 == 0 and receipt3["counts"]["selectors"] == 1,
              f"--cargo-list resolves from cargo --list output, got rc={rc3} {receipt3['failures']}")
        log = base2 / "fake-bin" / "calls.log"
        calls = log.read_text(encoding="utf-8").splitlines() if log.is_file() else []
        check(bool(calls) and all("fixcommon" in c and "--locked" in c and "--offline" in c
                                  and "--manifest-path" not in c for c in calls),
              f"--cargo-list builds only --package selectors, locked and offline: {calls}")
        check(any(w["cls"] == "target-model" and "ghost_it" in w["message"]
                  for w in receipt3["warnings"]),
              "--cargo-list reports a test target cargo built but the static model lacks")
        check(not (base2 / "fake-bin" / "ghost-ran").exists(),
              "--cargo-list never executes a test binary whose harness it does not know")
        check(any(w["cls"] == "non-harness" and "manual_fc" in w["message"]
                  for w in receipt3["warnings"]) and not (base2 / "fake-bin" / "manual-ran").exists(),
              "--cargo-list reports a harness = false binary and never executes it")
        bad = dict(clean)
        bad[f"{SCRIPTS_REL}/test_blocking_gates.sh"] = (
            "cd \"$SCRIPT_DIR/..\"\n"
            "cargo test --manifest-path dcentrald/Cargo.toml -p fixcommon --lib amlogic_gpio437::\n"
            "cargo test --manifest-path dcentrald/Cargo.toml -p fixhal --lib i2c::tests::isr_offsets_pinned\n")
        bad[f"{SCRIPTS_REL}/test_fix_surface_registry.py"] = (
            "from pathlib import Path\n"
            "DCENTOS_ROOT = Path(__file__).resolve().parents[1]\n"
            "CRATE_ROOT = DCENTOS_ROOT / \"dcentrald\" / \"fixhal\"\n"
            "EXPECTED_MODULE_TESTS = {\"psu\": {\"cold_boot_rollback\"}}\n")
        base3 = base / "bad"
        _write_fixture(base3, bad)
        cargo_cmd3, _ = _fake_cargo_script(base3)
        _WS_CACHE.clear()
        rc4, receipt4, _ = gate(base3, "cargo-list", cargo=cargo_cmd3)
        got4 = triples(receipt4["failures"])
        check(rc4 == 1 and got4 == {("filter-zero", "test_blocking_gates.sh", 2),
                                    ("cargo-error", "test_blocking_gates.sh", 3),
                                    ("cargo-error", "test_fix_surface_registry.py", 4)},
              f"--cargo-list fails a 0-match filter and cargo errors, got {sorted(got4)}")
        _WS_CACHE.clear()

    # 7. The built-in strict allowlist is well formed.
    for entry in STRICT_ALLOW:
        src, _, what = entry.partition(":")
        check(bool(src) and bool(what.strip()) and not src.startswith("/"),
              f"STRICT_ALLOW entry {entry!r} is SOURCE:WHAT")

    # 8. Every declared class is proven by a fixture above.
    for cls in FAIL_CLASSES:
        check(cls in seen_fail, f"failure class {cls} has no self-test fixture")
    for cls in WARN_CLASSES:
        check(cls in seen_warn, f"warning class {cls} has no self-test fixture")
    if failures:
        for f in failures:
            print(f"SELF-TEST FAIL: {f}")
        print(f"FAIL: check_gate_selectors self-test: {len(failures)} check(s) failed")
        return 1
    print(f"PASS: check_gate_selectors self-test: {len(EXPECTED_FAILS)} failure fixtures, "
          f"{len(EXPECTED_WARNS) + len(EXPECTED_NOTES)} warning fixtures, "
          f"{len(FAIL_CLASSES)} failure and {len(WARN_CLASSES)} warning classes proven, clean tree, "
          "cargo-list plumbing")
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--static", action="store_true", help="parse Rust sources (default)")
    mode.add_argument("--cargo-list", action="store_true", help="use cargo --no-run + --list")
    mode.add_argument("--compare", action="append", metavar="PKG[:FEATS]",
                      help="diff static vs cargo inventories for a package")
    mode.add_argument("--list-selectors", action="store_true", help="print selectors and exit")
    mode.add_argument("--self-test", action="store_true")
    ap.add_argument("-C", dest="root", type=Path, default=None, help="repository root")
    ap.add_argument("--package", action="append", default=[],
                    help="only evaluate selectors whose packages are all in this set")
    ap.add_argument("--cargo", default="cargo", help="cargo command prefix (shell words)")
    ap.add_argument("--json", type=Path, default=None, help="write a JSON receipt")
    ap.add_argument("--strict", action="store_true",
                    help="unresolved and unrecognized selectors fail")
    ap.add_argument("--allow-unresolved", action="append", default=[], metavar="SOURCE:WHAT",
                    help="with --strict, keep this unresolved/unrecognized selector a warning; "
                         "WHAT is its line number, its exact `selector:` text, or a `*` glob "
                         "of that text")
    ap.add_argument("--no-default-allow", action="store_true",
                    help="with --strict, do not apply the built-in STRICT_ALLOW entries")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    root = (args.root or default_root()).resolve()
    try:
        if not (root / SCRIPTS_REL).is_dir():
            raise InputError(f"{root} has no {SCRIPTS_REL}")
        cargo_cmd = shlex.split(args.cargo)
        if args.list_selectors:
            sels, sources = collect_selectors(root)
            for s in sels:
                print(f"{s.source}:{s.line}: [{s.origin}/{s.via}] cwd={s.cwd!r} "
                      f"argv={shlex.join(s.argv)}"
                      + (f" expects={s.expects}" if s.expects else "")
                      + (" single" if s.single else "")
                      + (f" UNRESOLVED({s.unresolved})" if s.unresolved else ""))
            print(f"{len(sels)} selectors from {len(sources)} sources")
            return 0
        if args.compare:
            return run_compare(root, args.compare, cargo_cmd, args.verbose)
        mode_name = "cargo-list" if args.cargo_list else "static"
        allow = list(args.allow_unresolved) + ([] if args.no_default_allow else list(STRICT_ALLOW))
        rc, receipt = run_gate(root, mode_name, args.package, args.strict, args.verbose, cargo_cmd,
                               allow=allow)
        if args.json:
            args.json.write_text(json.dumps(receipt, indent=1, sort_keys=True) + "\n",
                                 encoding="utf-8")
        return rc
    except InputError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
