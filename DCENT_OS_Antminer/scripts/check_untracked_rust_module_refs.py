#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Fail when Rust sources reference out-of-line module or include files that are absent.

Release 0.11.0, WP-01 replay gate. The inherited working tree mixes tracked
files with untracked modules they declare, so a replay commit can compile in
the dirty checkout and still fail to build from a clean clone. This gate runs
on the integration worktree before each replay commit (--tracked-only) and on
each replay commit itself (--rev).

What is checked, for every `.rs` file under --root:
  * `mod name;` with any visibility and any attributes (`#[cfg(...)]` gated
    modules are checked whether or not the cfg is active; fail closed).
  * `#[path = "..."] mod name;` and `#[cfg_attr(pred, path = "...")]`. rustc
    uses the first `path` attribute left after cfg expansion, so every
    cfg_attr path written before the first plain #[path] is checked, then the
    plain #[path] or, without one, the default `name.rs` / `name/mod.rs`.
    cfg_attr paths written after a plain #[path] can never apply and are not
    checked. The plain/default file is skipped only when the cfg_attr
    predicates are provably exhaustive: some `P` together with `not(P)`
    (compared as text without whitespace), or `all()`. A path value that is
    not a plain string literal makes the declaration UNCHECKED.
  * `include!`, `include_str!`, `include_bytes!` with one string literal (raw
    strings too, trailing comma allowed), resolved against the directory of
    the file that contains the macro call. Calls whose argument is not a single
    literal (`concat!`, `env!`, metavariables) are reported as UNCHECKED.
  * `mod`/`include*!` inside `macro_rules!` bodies are UNCHECKED: rustc
    resolves them at each expansion site, which this tool does not evaluate.
Comments (line, block with nesting, doc) and string, raw-string, byte-string
and character literals are masked before matching. Inline `mod x { ... }`
blocks are scopes, not references. Unbalanced brackets or unterminated
literals/comments make a file UNPARSED, and invalid UTF-8 or a tracked file
missing from the working tree makes it UNREADABLE; both fail.

Module resolution follows rustc (rustc_expand/src/module.rs), Rust 2018+.
Each module has a directory `dir` and an optional `relative` name:
  * Crate roots (lib.rs/main.rs/build.rs and src/bin/*.rs, src/bin/*/main.rs,
    tests|examples|benches/*.rs and */main.rs of a package, plus paths named
    by [lib]/[[bin]]/[[test]]/[[example]]/[[bench]] `path` and [package]
    `build` in Cargo.toml) and `mod.rs` files: children are `dir/name.rs` or
    `dir/name/mod.rs`.
  * A non-mod-rs file `foo.rs`: children are `dir/foo/name.rs` or
    `dir/foo/name/mod.rs`.
  * A file loaded through `#[path]` is treated as a mod-rs file (rustc
    comment: "all #[path] files are treated as though they are a mod.rs file"),
    so its children are its siblings, whatever its name.
  * `#[path = "p"]` on an out-of-line module outside any inline block is
    relative to the directory of the current file, for mod-rs and non-mod-rs
    files alike.
  * Inline `mod m { ... }` without #[path] moves into `dir/[relative/]m` and
    clears `relative`. So in a non-mod-rs file `src/a/b.rs`,
    `mod m { #[path = "x.rs"] mod y; }` resolves to `src/a/b/m/x.rs` and
    `mod m { mod y; }` to `src/a/b/m/y.rs` (the special non-mod-rs case of the
    Rust reference). Inline `#[path = "p"] mod m { ... }` uses `dir/p` as the
    directory (rustc keeps the last segment for inline path modules).
  * Items pulled in by a literal `include!("x.rs")` resolve `mod`/#[path]
    from the included file's own directory as a mod-rs file, whatever the
    include site (rustc_builtin_macros expand_include sets the expansion's
    module dir_path to the file's parent with `relative: None`; rust PR 69838).
Contexts are propagated from crate roots along resolved references. A scanned
file no reference reaches (dead code, or its parent lies outside --root) falls
back to the name rule (lib/main/mod/build.rs and files directly in tests,
examples, benches or src/bin are mod-rs; anything else is non-mod-rs). That
fallback is dropped again when the propagated graph reaches the file anyway.
A file reached in several contexts is checked in each. Both `name.rs` and
`name/mod.rs` existing is an AMBIGUOUS finding (rustc E0761).

Symbolic links. rustc joins paths without normalising them and the OS
resolves them, so `..` after a symlink climbs from the link target, and a
module file that is itself a symlink keeps the link's directory for its own
children. Paths are therefore never normalised lexically before a lookup.
  * Working tree: the OS resolves the path. A found file is identified by its
    physical directory plus its final name as written (the link name when the
    file itself is a symlink).
  * --tracked-only / --rev: the path is resolved one component at a time
    against the git entries. Every directory must be a tracked directory or a
    tracked symlink (mode 120000) whose stored target resolves the same way;
    the last component must be a tracked regular blob (100644/100755) or a
    chain of tracked symlinks that ends in one. An absolute link target, or
    one that leaves the repository, is OUTSIDE-REPO; more than 40 link hops
    (a loop) is MISSING. A scanned `.rs` entry that is itself a symlink must
    resolve the same way.
  * A regular file reached only through a symlinked module file is analysed
    under that link's module context and gets no fallback context of its own.

Universes:
  * default (working tree): scanned files are the `.rs` files under --root
    that git lists as tracked or untracked-but-not-ignored (`target/` and other
    ignored output is skipped); outside a git work tree every `.rs` file under
    --root is scanned (`.git` directories excluded). A target exists when the
    OS opens it as a file.
  * --tracked-only: the universe is the git index (GIT_INDEX_FILE is
    honoured) without intent-to-add entries (`git add -N`, which `git commit`
    omits). An index with unmerged entries is an error. Scanned files are the
    `.rs` entries under --root; their contents and Cargo.toml files are read
    from the working tree, so the verdict matches the next commit only where
    the working tree equals the index (the WP-01 replay checks that).
  * --rev REV: the universe is the tree of REV (`git ls-tree -r`); file
    contents, Cargo.toml files and symlink targets come from its blobs, so the
    verdict covers exactly what REV contains, whatever the working tree holds.
In the git universes a target the working tree has but the universe lacks is
UNTRACKED, any other absent target is MISSING, and one outside the repository
is OUTSIDE-REPO.
-C defaults to the work tree that contains --root.

Output is deterministic (sorted, repository-relative paths; bytes that are not
UTF-8 in file names print as \\xNN). Exit status: 0 = no findings (UNCHECKED
notes allowed; last line PASS), 1 = findings (last line FAIL), 2 = usage,
environment or internal error (no verdict line).
Stdlib only; runs as `python3 -I check_untracked_rust_module_refs.py`.
"""

from __future__ import annotations

import argparse
import bisect
import json
import os
import re
import subprocess
import sys
import tempfile
import traceback
from collections import deque
from dataclasses import dataclass, field

TOOL = "check_untracked_rust_module_refs"
INCLUDE_FORMS = ("include", "include_bytes", "include_str")
OPENERS = {"(": ")", "[": "]", "{": "}"}
TARGET_TABLES = frozenset({"lib", "bin", "test", "example", "bench"})
AUTO_TARGET_DIRS = frozenset({"tests", "examples", "benches"})
MOD_RS_NAMES = frozenset({"lib.rs", "main.rs", "mod.rs", "build.rs"})
LITERAL_MARK = "\x01"
OPAQUE_MARK = "\x02"
FINDING_ORDER = ("untracked", "outside-repo", "missing")
REGULAR_MODES = frozenset({"100644", "100755"})
LINK_MODE = "120000"
MAX_LINK_HOPS = 40  # Linux MAXSYMLINKS: open() fails with ELOOP beyond this


class UsageError(Exception):
    """Bad arguments or an unusable environment (exit 2)."""


class SourceError(Exception):
    """A Rust file this tool cannot tokenize reliably."""

    def __init__(self, offset: int, message: str) -> None:
        super().__init__(message)
        self.offset = offset
        self.message = message


# --------------------------------------------------------------------------
# Lexing: mask comments and literals, keep offsets.
# --------------------------------------------------------------------------

# Every top-level branch starts with a literal character so that sre can use
# its first-character prefix scan; identifier-boundary checks for the b/c/r
# prefixes are done in Python (see mask_source).
_LEX = re.compile(
    r"""
      //[^\n]*
    | /\*
    | "[^"\\]*(?:\\[\s\S][^"\\]*)*"
    | "
    | '(?:[^'\\\n]|\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,8}\}|[\s\S]))'
    | '(?:r\#)?[^\W\d]\w*
    | '
    | r\#*"
    | b'(?:[^'\\\n]|\\(?:x[0-9a-fA-F]{2}|[\s\S]))'
    | br\#*"
    | b"[^"\\]*(?:\\[\s\S][^"\\]*)*"
    | b"
    | cr\#*"
    | c"[^"\\]*(?:\\[\s\S][^"\\]*)*"
    | c"
    """,
    re.X,
)
_RAW_OPEN = re.compile(r'[bc]?r(\#*)"\Z')
_BLOCK_TOKEN = re.compile(r"/\*|\*/")
_BRACKET = re.compile(r"[(){}\[\]]")
_NOT_BRACKET = re.compile(r"[^(){}\[\]]+")
_ESCAPE = re.compile(
    r"\\(?:\r?\n[ \t\r\n]*|x([0-9a-fA-F]{2})|u\{([0-9a-fA-F_]{1,8})\}|([\s\S]))"
)
_SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", "'": "'", '"': '"'}

# Keyword patterns start with their literal (fast prefix search); the
# "not preceded by an identifier character, `$` or `r#`" rule is applied in
# Python by _keyword_boundary().
_MOD = re.compile(r"mod\s+(r\#)?([^\W\d]\w*)\s*([;{])")
_INCLUDE = re.compile(r"(include_bytes|include_str|include)\s*!\s*([(\[{])")
_MACRO_RULES = re.compile(r"macro_rules\s*!\s*(?:r\#)?[^\W\d]\w*\s*([(\[{])")
_MACRO_MOD = re.compile(r"mod\s+\$?(?:r\#)?[^\W\d]\w*\s*;")
_PATH_ATTR = re.compile(r"\s*path\s*=\s*\x01\s*\Z")
_PATH_HEAD = re.compile(r"\s*path\b")
_CFG_ATTR_HEAD = re.compile(r"\s*cfg_attr\s*\(")
_SINGLE_LITERAL = re.compile(r"\s*\x01\s*,?\s*\Z")


def _ident_char(char: str) -> bool:
    return char.isalnum() or char == "_"


def _keyword_boundary(code: str, start: int) -> bool:
    if start == 0:
        return True
    before = code[start - 1]
    if _ident_char(before) or before == "$":
        return False
    return not (before == "#" and start >= 2 and code[start - 2] == "r")


@dataclass(frozen=True)
class Literal:
    prefix: str
    raw: bool
    body: str

    def value(self) -> str | None:
        """The string value; None for b"/c" literals, invalid escapes, and
        values no file name can hold (NUL, surrogate code points)."""
        if self.prefix:
            return None
        if self.raw:
            return None if "\0" in self.body else self.body
        bad = False

        def replace(match: re.Match[str]) -> str:
            nonlocal bad
            if match.group(1):
                return chr(int(match.group(1), 16))
            if match.group(2):
                point = int(match.group(2).replace("_", ""), 16)
                if point > 0x10FFFF or 0xD800 <= point <= 0xDFFF:
                    bad = True
                    return ""
                return chr(point)
            if match.group(3) is not None:
                if match.group(3) not in _SIMPLE_ESCAPES:
                    bad = True
                    return ""
                return _SIMPLE_ESCAPES[match.group(3)]
            return ""

        text = _ESCAPE.sub(replace, self.body)
        return None if bad or "\0" in text else text


def _block_comment_end(src: str, start: int) -> int:
    depth = 0
    for match in _BLOCK_TOKEN.finditer(src, start):
        if match.group() == "/*":
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                return match.end()
    raise SourceError(start, "unterminated block comment")


def mask_source(src: str) -> tuple[str, dict[int, Literal]]:
    """Return (code, literals): comments become spaces, each string literal
    becomes LITERAL_MARK plus spaces, char literals and lifetimes become
    OPAQUE_MARK plus spaces. Offsets are preserved."""
    pieces: list[str] = []
    literals: dict[int, Literal] = {}
    copied = 0
    pos = 0
    search = _LEX.search
    while True:
        match = search(src, pos)
        if match is None:
            break
        start, end = match.span()
        text = match.group()
        first = text[0]
        if first in "bcr" and start > 0 and _ident_char(src[start - 1]):
            # The letter ends an identifier (`for"`, `xr#"`): rustc lexes the
            # identifier first, so resume right after this letter.
            pos = start + 1
            continue
        if first == "/":
            if text == "/*":
                end = _block_comment_end(src, start)
            pieces.append(src[copied:start])
            pieces.append(" " * (end - start))
        elif first == "'" or text.startswith("b'"):
            if text == "'":
                raise SourceError(start, "unterminated or invalid character literal")
            pieces.append(src[copied:start])
            pieces.append(OPAQUE_MARK + " " * (end - start - 1))
        else:
            raw = _RAW_OPEN.match(text)
            if raw:
                closing = '"' + raw.group(1)
                close = src.find(closing, end)
                if close < 0:
                    raise SourceError(start, "unterminated raw string literal")
                literal = Literal(first if first in "bc" else "", True, src[end:close])
                end = close + len(closing)
            else:
                if text in ('"', 'b"', 'c"'):
                    raise SourceError(start, "unterminated string literal")
                prefix = first if first in "bc" else ""
                literal = Literal(prefix, False, text[len(prefix) + 1:-1])
            literals[start] = literal
            pieces.append(src[copied:start])
            pieces.append(LITERAL_MARK + " " * (end - start - 1))
        copied = end
        pos = end
    pieces.append(src[copied:])
    return "".join(pieces), literals


class Brackets:
    """Bracket pairs over masked code, computed on demand after a whole-file
    balance check (so forward/backward depth counting is exact)."""

    def __init__(self, code: str, line_of) -> None:
        self.code = code
        self._close: dict[int, int] = {}
        self._open: dict[int, int] = {}
        only = _NOT_BRACKET.sub("", code)
        while True:
            reduced = only.replace("()", "").replace("[]", "").replace("{}", "")
            if reduced == only:
                break
            only = reduced
        if only:
            self._locate_error(line_of)

    def _locate_error(self, line_of) -> None:
        stack: list[int] = []
        code = self.code
        for match in _BRACKET.finditer(code):
            char = match.group()
            index = match.start()
            if char in OPENERS:
                stack.append(index)
                continue
            if not stack:
                raise SourceError(index, f"unbalanced '{char}'")
            opener = stack.pop()
            if OPENERS[code[opener]] != char:
                raise SourceError(
                    index, f"'{char}' closes '{code[opener]}' opened on line {line_of(opener)}"
                )
        raise SourceError(stack[-1], f"unclosed '{code[stack[-1]]}'")

    def close_of(self, opener: int) -> int:
        found = self._close.get(opener)
        if found is None:
            depth = 0
            for match in _BRACKET.finditer(self.code, opener):
                if match.group() in OPENERS:
                    depth += 1
                else:
                    depth -= 1
                    if depth == 0:
                        found = match.start()
                        break
            assert found is not None, "balanced code always closes"
            self._close[opener] = found
        return found

    def open_of(self, closer: int) -> int:
        found = self._open.get(closer)
        if found is None:
            depth = 0
            code = self.code
            index = closer
            while True:
                char = code[index]
                if char in ")]}":
                    depth += 1
                elif char in "([{":
                    depth -= 1
                    if depth == 0:
                        found = index
                        break
                index -= 1
            self._open[closer] = found
        return found


# --------------------------------------------------------------------------
# Parsing references out of one file.
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class PathPlan:
    """The files a module declaration can load. rustc takes the first `path`
    attribute left after cfg expansion: `variants` are the cfg_attr paths
    written before the first plain #[path], then that plain path; `default`
    says whether the name.rs / name/mod.rs lookup can apply."""

    variants: tuple[str, ...]
    default: bool
    plain: str | None


@dataclass(frozen=True)
class Frame:
    """An enclosing inline `mod name { ... }`."""

    name: str
    plan: PathPlan


@dataclass(frozen=True)
class Ref:
    line: int
    form: str  # "mod" or one of INCLUDE_FORMS
    name: str  # module name, or the include literal
    plan: PathPlan | None  # None for include forms
    frames: tuple[Frame, ...]
    text: str


@dataclass(frozen=True)
class Note:
    line: int
    text: str
    reason: str


@dataclass
class Parsed:
    refs: list[Ref] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)


def _render(src: str, start: int, end: int, limit: int = 200) -> str:
    text = " ".join(src[start:end].split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _ends_with_word(code: str, end: int, word: str) -> bool:
    start = end - len(word)
    if start < 0 or not code.startswith(word, start):
        return False
    return start == 0 or not (_ident_char(code[start - 1]) or code[start - 1] in "$#")


def _skip_space_back(code: str, index: int) -> int:
    while index > 0 and code[index - 1].isspace():
        index -= 1
    return index


def _attrs_before(code: str, index: int, brackets: Brackets) -> list[tuple[int, int]]:
    """Content spans of the outer attributes directly before `mod`, in source
    order, skipping `pub` / `pub(...)` visibility."""
    found: list[tuple[int, int]] = []
    while True:
        end = _skip_space_back(code, index)
        if end == 0:
            break
        char = code[end - 1]
        if char == "]":
            opener = brackets.open_of(end - 1)
            hash_end = _skip_space_back(code, opener)
            if hash_end == 0 or code[hash_end - 1] != "#":
                break  # an array or index expression, not an attribute
            found.append((opener + 1, end - 1))
            index = hash_end - 1
            continue
        if char == ")":
            before = _skip_space_back(code, brackets.open_of(end - 1))
            if _ends_with_word(code, before, "pub"):
                index = before - 3
                continue
            break
        if _ends_with_word(code, end, "pub"):
            index = end - 3
            continue
        break
    found.reverse()
    return found


def _split_top_level(code: str, start: int, end: int, brackets: Brackets) -> list[tuple[int, int]]:
    parts = []
    index = start
    part_start = start
    while index < end:
        char = code[index]
        if char in OPENERS:
            index = brackets.close_of(index) + 1
            continue
        if char == ",":
            parts.append((part_start, index))
            part_start = index + 1
        index += 1
    if code[part_start:end].strip():
        parts.append((part_start, end))
    return parts


def _predicate_text(code: str, start: int, end: int, literals: dict[int, Literal]) -> str:
    """A cfg predicate as whitespace-free text with string literals restored."""
    pieces = []
    index = start
    while True:
        mark = code.find(LITERAL_MARK, index, end)
        if mark < 0:
            pieces.append(code[index:end])
            break
        literal = literals[mark]
        pieces.append(code[index:mark])
        pieces.append(literal.prefix + json.dumps(literal.body))
        index = mark + 1
    return "".join("".join(pieces).split())


def _classify_attr(code: str, start: int, end: int, brackets: Brackets, literals) -> tuple[str, object]:
    """('path', str) | ('bad', None) | ('cfg', (((predicate, path), ...), bad)) | ('other', None)."""
    if _PATH_ATTR.match(code, start, end):
        literal = literals[code.index(LITERAL_MARK, start, end)]
        value = literal.value()
        return ("bad", None) if value is None else ("path", value)
    if _PATH_HEAD.match(code, start, end):
        return ("bad", None)
    head = _CFG_ATTR_HEAD.match(code, start, end)
    if head:
        opener = head.end() - 1
        closer = brackets.close_of(opener)
        parts = _split_top_level(code, opener + 1, closer, brackets)
        if not parts:
            return ("other", None)
        predicate = _predicate_text(code, parts[0][0], parts[0][1], literals)
        pairs: list[tuple[str, str]] = []
        bad = False
        for part_start, part_end in parts[1:]:
            kind, value = _classify_attr(code, part_start, part_end, brackets, literals)
            if kind == "path":
                pairs.append((predicate, value))  # type: ignore[arg-type]
            elif kind == "bad":
                bad = True
            elif kind == "cfg":
                inner, inner_bad = value  # type: ignore[misc]
                pairs.extend((f"all({predicate},{inner_predicate})", path) for inner_predicate, path in inner)
                bad = bad or inner_bad
        return ("cfg", (tuple(pairs), bad))
    return ("other", None)


def _exhaustive(predicates: list[str]) -> bool:
    found = set(predicates)
    return "all()" in found or any(f"not({predicate})" in found for predicate in found)


def parse_rust(src: str) -> Parsed:
    """Extract out-of-line references; raise SourceError when unsure."""
    if src.startswith("\ufeff"):
        src = " " + src[1:]
    if src.startswith("#!") and not src[2:].lstrip().startswith("["):
        newline = src.find("\n")
        src = " " * (len(src) if newline < 0 else newline) + ("" if newline < 0 else src[newline:])

    def line_of(offset: int) -> int:
        return src.count("\n", 0, offset) + 1

    try:
        code, literals = mask_source(src)
        brackets = Brackets(code, line_of)
    except SourceError as error:
        raise SourceError(error.offset, f"line {line_of(error.offset)}: {error.message}") from None

    macro_regions: list[tuple[int, int]] = []
    for match in _MACRO_RULES.finditer(code):
        if not _keyword_boundary(code, match.start()):
            continue
        opener = match.start(1)
        if macro_regions and opener < macro_regions[-1][1]:
            continue
        macro_regions.append((opener, brackets.close_of(opener)))
    macro_starts = [start for start, _ in macro_regions]

    def in_macro(offset: int) -> bool:
        slot = bisect.bisect_right(macro_starts, offset) - 1
        return slot >= 0 and macro_regions[slot][0] < offset < macro_regions[slot][1]

    parsed = Parsed()
    macro_reason = "inside a macro_rules! body; resolved at each expansion site"

    def plan_for(index: int) -> PathPlan | None:
        """None when a path attribute that can apply is not a plain literal."""
        pairs: list[tuple[str, str]] = []
        plain: str | None = None
        for start, end in _attrs_before(code, index, brackets):
            kind, value = _classify_attr(code, start, end, brackets, literals)
            if kind == "bad":
                return None
            if kind == "path":
                plain = value  # type: ignore[assignment]
                break  # first plain #[path] wins; later path attributes never apply
            if kind == "cfg":
                inner, bad = value  # type: ignore[misc]
                if bad:
                    return None
                pairs.extend(inner)
        fallback = not (pairs and _exhaustive([predicate for predicate, _ in pairs]))
        variants = tuple(path for _, path in pairs)
        if plain is not None and fallback:
            variants += (plain,)
        return PathPlan(variants, plain is None and fallback, plain)

    inlines: list[tuple[int, int, Frame | None]] = []
    mod_decls: list[tuple[int, re.Match[str], PathPlan | None]] = []
    for match in _MOD.finditer(code):
        start = match.start()
        if not _keyword_boundary(code, start) or in_macro(start):
            continue
        plan = plan_for(start)
        if match.group(3) == "{":
            opener = match.start(3)
            frame = None if plan is None else Frame(match.group(2), plan)
            inlines.append((opener, brackets.close_of(opener), frame))
        else:
            mod_decls.append((start, match, plan))

    for start, match, plan in mod_decls:
        line = line_of(start)
        text = _render(src, start, match.end())
        frames = tuple(frame for opener, closer, frame in inlines if opener < start < closer)
        if plan is None:
            parsed.notes.append(Note(line, text, "a path attribute (#[path] or cfg_attr path) is not a plain string literal"))
        elif any(frame is None for frame in frames):
            parsed.notes.append(Note(line, text, "inside an inline module whose path attribute is not a plain string literal"))
        else:
            if plan.plain is not None:
                text = f'#[path = "{plan.plain}"] {text}'
            parsed.refs.append(Ref(line, "mod", match.group(2), plan, frames, text))  # type: ignore[arg-type]

    for match in _INCLUDE.finditer(code):
        start = match.start()
        if not _keyword_boundary(code, start):
            continue
        opener = match.start(2)
        closer = brackets.close_of(opener)
        line = line_of(start)
        text = _render(src, start, closer + 1)
        if in_macro(start):
            parsed.notes.append(Note(line, text, macro_reason))
            continue
        value = None
        if _SINGLE_LITERAL.match(code, opener + 1, closer):
            value = literals[code.index(LITERAL_MARK, opener + 1, closer)].value()
        if value is None:
            parsed.notes.append(Note(line, text, "argument is not a single string literal (concat!/env!/macro)"))
        else:
            parsed.refs.append(Ref(line, match.group(1), value, None, (), text))

    for opener, closer in macro_regions:
        for match in _MACRO_MOD.finditer(code, opener, closer):
            if _keyword_boundary(code, match.start()):
                parsed.notes.append(Note(line_of(match.start()), _render(src, match.start(), match.end()), macro_reason))
    return parsed


# --------------------------------------------------------------------------
# Git universes and path lookup.
# --------------------------------------------------------------------------


def _git(args: list[str], cwd: str, env: dict[str, str] | None, stdin: bytes | None = None) -> bytes:
    run_env = dict(os.environ if env is None else env)
    run_env["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        result = subprocess.run(
            ["git", *args], cwd=cwd, env=run_env, input=stdin, capture_output=True, check=False
        )
    except OSError as error:
        raise UsageError(f"cannot run git: {error}") from None
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise UsageError(f"git {' '.join(args)} failed in {cwd}: {detail}")
    return result.stdout


def _toplevel(path: str, env: dict[str, str] | None) -> str:
    out = _git(["rev-parse", "--show-toplevel"], path, env).decode("utf-8", "surrogateescape").strip()
    if not out:
        raise UsageError(f"{path} is not inside a git work tree")
    return os.path.realpath(out)


def _nul_list(data: bytes) -> list[str]:
    return sorted({os.fsdecode(entry) for entry in data.split(b"\0") if entry})


def _cat_blobs(oids, cwd: str, env: dict[str, str] | None) -> dict[str, bytes]:
    wanted = sorted(set(oids))
    if not wanted:
        return {}
    out = _git(["cat-file", "--batch"], cwd, env, stdin="".join(f"{oid}\n" for oid in wanted).encode("ascii"))
    blobs: dict[str, bytes] = {}
    pos = 0
    for oid in wanted:
        newline = out.find(b"\n", pos)
        header = out[pos:newline if newline >= 0 else len(out)].decode("ascii", "replace").split(" ")
        if newline < 0 or len(header) != 3 or header[1] != "blob":
            raise UsageError(f"git cat-file cannot read blob {oid}: {' '.join(header)}")
        size = int(header[2])
        start = newline + 1
        blobs[oid] = out[start:start + size]
        pos = start + size + 1
    return blobs


@dataclass(frozen=True)
class TreeView:
    """Entries of the git index or of a commit tree."""

    entries: dict[str, tuple[str, str]]  # repo-relative path -> (mode, oid)
    links: dict[str, str]  # symlink entry -> stored link target
    dirs: frozenset[str]  # every directory that holds an entry


def _make_view(entries: dict[str, tuple[str, str]], top: str, env: dict[str, str] | None) -> TreeView:
    dirs: set[str] = set()
    for rel in entries:
        cut = rel.rfind("/")
        while cut > 0:
            prefix = rel[:cut]
            if prefix in dirs:
                break  # its ancestors were added with it
            dirs.add(prefix)
            cut = rel.rfind("/", 0, cut)
    link_oids = {rel: oid for rel, (mode, oid) in entries.items() if mode == LINK_MODE}
    blobs = _cat_blobs(link_oids.values(), top, env)
    links = {rel: os.fsdecode(blobs[oid]) for rel, oid in link_oids.items()}
    return TreeView(entries, links, frozenset(dirs))


def _index_view(top: str, env: dict[str, str] | None) -> TreeView:
    intent_to_add = set(_nul_list(_git(["diff-files", "-z", "--name-only", "--diff-filter=A"], top, env)))
    entries: dict[str, tuple[str, str]] = {}
    unmerged: set[str] = set()
    for record in _git(["ls-files", "-s", "-z"], top, env).split(b"\0"):
        if not record:
            continue
        meta, _, path = record.partition(b"\t")
        mode, oid, stage = meta.decode("ascii").split(" ")
        rel = os.fsdecode(path)
        if stage != "0":
            unmerged.add(rel)
        elif rel not in intent_to_add:
            entries[rel] = (mode, oid)
    if unmerged:
        raise UsageError(f"the index has {len(unmerged)} unmerged path(s), e.g. {min(unmerged)}; resolve them first")
    return _make_view(entries, top, env)


def _rev_view(top: str, rev: str, env: dict[str, str] | None) -> tuple[str, TreeView]:
    try:
        tree = _git(["rev-parse", "--verify", "--quiet", "--end-of-options", rev + "^{tree}"], top, env)
    except UsageError:
        raise UsageError(f"--rev {rev!r} does not name a commit or tree in {top}") from None
    tree_id = tree.decode("ascii").strip()
    entries: dict[str, tuple[str, str]] = {}
    for record in _git(["ls-tree", "-r", "-z", "--full-tree", tree_id], top, env).split(b"\0"):
        if not record:
            continue
        meta, _, path = record.partition(b"\t")
        mode, _kind, oid = meta.decode("ascii").split(" ")
        entries[os.fsdecode(path)] = (mode, oid)
    return tree_id, _make_view(entries, top, env)


@dataclass(frozen=True)
class Lookup:
    """Where a raw (unnormalised) path leads.

    canon: for "ok", the path rustc sees: physical directory plus the final
    name as written; otherwise the lexically normalised path, for display.
    physical: for "ok", the regular file at the end of every symlink.
    links: symlink hops taken (git universes only), for the report.
    detail: why resolution stopped, when the lexical display would hide it.
    """

    state: str  # ok | untracked | missing | outside-repo
    canon: str
    physical: str = ""
    links: tuple[str, ...] = ()
    detail: str = ""


class Universe:
    """Decides whether a referenced file exists for the chosen mode."""

    def __init__(self, top: str | None, view: TreeView | None) -> None:
        self.top = top
        self.view = view
        self._cache: dict[str, Lookup] = {}

    def lookup(self, raw: str) -> Lookup:
        found = self._cache.get(raw)
        if found is None:
            found = self._on_disk(raw) if self.view is None else self._walk(raw)
            self._cache[raw] = found
        return found

    @staticmethod
    def _on_disk(raw: str) -> Lookup:
        if os.path.isfile(raw):  # the OS resolves symlinks and `..` physically
            directory = os.path.realpath(os.path.dirname(raw))
            return Lookup("ok", os.path.join(directory, os.path.basename(raw)), os.path.realpath(raw))
        return Lookup("missing", os.path.normpath(raw))

    def _walk(self, raw: str) -> Lookup:
        assert self.top is not None and self.view is not None
        view = self.view
        top = self.top
        shown = os.path.normpath(raw)
        hops: list[str] = []

        def fail(state: str, detail: str = "") -> Lookup:
            if state == "absent":
                state = "untracked" if os.path.isfile(raw) else "missing"
            return Lookup(state, shown, "", tuple(hops), detail)

        prefix = top.rstrip(os.sep) + os.sep
        if not raw.startswith(prefix):
            return fail("outside-repo")
        pending = deque(raw[len(prefix):].split(os.sep))
        stack: list[str] = []
        canon: str | None = None
        while pending:
            part = pending.popleft()
            if part in ("", "."):
                continue
            if part == "..":
                if not stack:
                    return fail("outside-repo")
                stack.pop()
                continue
            rel = "/".join([*stack, part])
            last = not any(pending)
            entry = view.entries.get(rel)
            if entry is not None and entry[0] == LINK_MODE:
                target = view.links[rel]
                hops.append(f"{rel} -> {target}")
                if last and canon is None:
                    canon = os.path.join(top, *stack, part)
                if len(hops) > MAX_LINK_HOPS:
                    return fail("missing", f"more than {MAX_LINK_HOPS} symlink hops (ELOOP)")
                if target.startswith("/"):
                    return fail("outside-repo", "absolute symlink target")
                pending.extendleft(reversed(target.split("/")))
                continue
            if last:
                if entry is not None and entry[0] in REGULAR_MODES:
                    physical = os.path.join(top, *stack, part)
                    return Lookup("ok", canon or physical, physical, tuple(hops))
                return fail("absent")
            if rel not in view.dirs:
                # A later `..` would hide this hop in the normalised display.
                return fail("absent", f"{rel} is not a tracked directory" if ".." in pending else "")
            stack.append(part)
        return fail("absent")


class Source:
    """Reads file contents: from the working tree, or from REV's blobs."""

    def __init__(self, universe: Universe, rev_view: TreeView | None, env: dict[str, str] | None) -> None:
        self.universe = universe
        self.rev_view = rev_view
        self.env = env
        self._blobs: dict[str, bytes] = {}

    def _oid(self, path: str) -> str:
        found = self.universe.lookup(path)
        if found.state != "ok":
            raise FileNotFoundError(path)
        assert self.universe.top is not None and self.rev_view is not None
        rel = os.path.relpath(found.physical, self.universe.top).replace(os.sep, "/")
        return self.rev_view.entries[rel][1]

    def prefetch(self, paths: list[str]) -> None:
        if self.rev_view is None:
            return
        oids = []
        for path in paths:
            try:
                oids.append(self._oid(path))
            except FileNotFoundError:
                continue
        self._blobs.update(_cat_blobs(oids, self.universe.top or ".", self.env))

    def read(self, path: str) -> bytes:
        if self.rev_view is None:
            with open(path, "rb") as handle:
                return handle.read()
        oid = self._oid(path)
        if oid not in self._blobs:
            self._blobs.update(_cat_blobs([oid], self.universe.top or ".", self.env))
        return self._blobs[oid]


# --------------------------------------------------------------------------
# Resolution over the module graph.
# --------------------------------------------------------------------------


@dataclass(frozen=True, order=True)
class Ctx:
    """rustc module directory plus the non-mod-rs `relative` name ('' = none)."""

    dir: str
    rel: str


@dataclass(frozen=True, order=True)
class Item:
    file: str
    line: int
    kind: str
    text: str
    targets: tuple[str, ...] = ()
    on_disk: tuple[str, ...] = ()
    reason: str = ""


def _frame_contexts(ctx: Ctx, frames: tuple[Frame, ...]) -> list[Ctx]:
    """Module contexts inside nested inline modules (raw joins, no lexical
    normalisation: later lookups resolve `..` and symlinks physically)."""
    current = [ctx]
    for frame in frames:
        following: dict[Ctx, None] = {}
        for here in current:
            for path in frame.plan.variants:
                following[Ctx(os.path.join(here.dir, path), "")] = None
            if frame.plan.default:
                base = os.path.join(here.dir, here.rel) if here.rel else here.dir
                following[Ctx(os.path.join(base, frame.name), "")] = None
        current = list(following)
    return current


_Edge = tuple[str, Ctx, str]  # rustc-visible file, its module context, physical file
_Problem = tuple[str, int, str, str, tuple[Lookup, ...], str]  # file, line, kind, text, lookups, reason


@dataclass
class Coverage:
    contexts: dict[str, set[Ctx]] = field(default_factory=dict)
    derived: dict[str, set[Ctx]] = field(default_factory=dict)
    linked: set[str] = field(default_factory=set)  # physical files analysed through a symlink

    def covered(self, path: str) -> bool:
        return bool(self.contexts.get(path)) or path in self.linked


class ModuleGraph:
    def __init__(self, files: list[str], parsed: dict[str, Parsed], universe: Universe) -> None:
        self.files = files
        self.file_set = frozenset(files)
        self.parsed = parsed
        self.universe = universe
        self._memo: dict[tuple[str, Ctx], tuple[list[_Edge], list[_Problem]]] = {}

    def analyze(self, path: str, ctx: Ctx) -> tuple[list[_Edge], list[_Problem]]:
        key = (path, ctx)
        cached = self._memo.get(key)
        if cached is not None:
            return cached
        lookup = self.universe.lookup
        edges: list[_Edge] = []
        problems: list[_Problem] = []
        parsed = self.parsed.get(path)
        for ref in parsed.refs if parsed else ():
            if ref.plan is None:
                found = lookup(os.path.join(os.path.dirname(path), ref.name))
                if found.state != "ok":
                    problems.append((path, ref.line, found.state, ref.text, (found,), ""))
                elif ref.form == "include":
                    # rustc expand_include: items of an included file use the
                    # included file's directory, owned like a mod.rs file.
                    edges.append((found.canon, Ctx(os.path.dirname(found.canon), ""), found.physical))
                continue
            for here in _frame_contexts(ctx, ref.frames):
                for path_attr in ref.plan.variants:
                    found = lookup(os.path.join(here.dir, path_attr))
                    if found.state == "ok":
                        edges.append((found.canon, Ctx(os.path.dirname(found.canon), ""), found.physical))
                    else:
                        problems.append((path, ref.line, found.state, ref.text, (found,), ""))
                if not ref.plan.default:
                    continue
                base = os.path.join(here.dir, here.rel) if here.rel else here.dir
                flat = lookup(os.path.join(base, ref.name + ".rs"))
                nested = lookup(os.path.join(base, ref.name, "mod.rs"))
                if flat.state == "ok" and nested.state == "ok":
                    problems.append((path, ref.line, "ambiguous", ref.text, (flat, nested), ""))
                elif flat.state == "ok":
                    edges.append((flat.canon, Ctx(os.path.dirname(flat.canon), ref.name), flat.physical))
                elif nested.state == "ok":
                    edges.append((nested.canon, Ctx(os.path.dirname(nested.canon), ""), nested.physical))
                else:
                    states = (flat.state, nested.state)
                    kind = next(state for state in FINDING_ORDER if state in states)
                    problems.append((path, ref.line, kind, ref.text, (flat, nested), ""))
        result = (edges, problems)
        self._memo[key] = result
        return result

    def closure(self, seeds: list[tuple[str, Ctx]]) -> Coverage:
        coverage = Coverage()
        self.extend(coverage, seeds)
        return coverage

    def extend(self, coverage: Coverage, seeds: list[tuple[str, Ctx]]) -> None:
        queue: deque[tuple[str, Ctx]] = deque()
        for path, ctx in seeds:
            known = coverage.contexts.setdefault(path, set())
            if ctx not in known:
                known.add(ctx)
                queue.append((path, ctx))
        while queue:
            path, ctx = queue.popleft()
            for target, child, physical in self.analyze(path, ctx)[0]:
                if target not in self.file_set:
                    continue
                if physical != target and physical in self.file_set:
                    coverage.linked.add(physical)
                coverage.derived.setdefault(target, set()).add(child)
                known = coverage.contexts.setdefault(target, set())
                if child not in known:
                    known.add(child)
                    queue.append((target, child))


def _fallback_context(path: str) -> Ctx:
    parent = os.path.dirname(path)
    name = os.path.basename(path)
    parent_name = os.path.basename(parent)
    in_bin = parent_name == "bin" and os.path.basename(os.path.dirname(parent)) == "src"
    if name in MOD_RS_NAMES or parent_name in AUTO_TARGET_DIRS or in_bin:
        return Ctx(parent, "")
    return Ctx(parent, name[:-3])


_TOML_TABLE = re.compile(r"^\s*\[\[?\s*([A-Za-z0-9_.\-]+)\s*\]\]?\s*(?:#.*)?$")
_TOML_PATH = re.compile(r'^\s*(path|build)\s*=\s*"([^"\\]*)"\s*(?:#.*)?$')


def cargo_target_paths(text: str) -> list[str]:
    """`path` of [lib]/[[bin]]/[[test]]/[[example]]/[[bench]] and [package] `build`."""
    table = ""
    found = []
    for line in text.splitlines():
        header = _TOML_TABLE.match(line)
        if header:
            table = header.group(1)
            continue
        key = _TOML_PATH.match(line)
        if key and ((key.group(1) == "path" and table in TARGET_TABLES) or (key.group(1) == "build" and table == "package")):
            found.append(key.group(2))
    return found


class CrateRoots:
    def __init__(self, universe: Universe, source: Source, stop: str | None) -> None:
        self.universe = universe
        self.source = source
        self.stop = stop
        self._package: dict[str, str | None] = {}
        self._explicit: dict[str, frozenset[str]] = {}

    def package_dir(self, directory: str) -> str | None:
        trail = []
        result = None
        while True:
            if directory in self._package:
                result = self._package[directory]
                break
            trail.append(directory)
            if self.universe.lookup(os.path.join(directory, "Cargo.toml")).state == "ok":
                result = directory
                break
            parent = os.path.dirname(directory)
            if directory == self.stop or parent == directory:
                break
            directory = parent
        for visited in trail:
            self._package[visited] = result
        return result

    def explicit(self, package: str) -> frozenset[str]:
        if package not in self._explicit:
            try:
                paths = cargo_target_paths(self.source.read(os.path.join(package, "Cargo.toml")).decode("utf-8"))
            except (OSError, UnicodeDecodeError):
                paths = []
            targets = set()
            for path in paths:
                found = self.universe.lookup(os.path.join(package, path))
                targets.add(found.canon if found.state == "ok" else os.path.normpath(os.path.join(package, path)))
            self._explicit[package] = frozenset(targets)
        return self._explicit[package]

    def is_root(self, path: str) -> bool:
        package = self.package_dir(os.path.dirname(path))
        if package is None:
            return False
        if path in self.explicit(package):
            return True
        parts = os.path.relpath(path, package).split(os.sep)
        if parts in (["build.rs"], ["src", "lib.rs"], ["src", "main.rs"]):
            return True
        if parts[:2] == ["src", "bin"]:
            return len(parts) == 3 or (len(parts) == 4 and parts[3] == "main.rs")
        if parts[0] in AUTO_TARGET_DIRS:
            return len(parts) == 2 or (len(parts) == 3 and parts[2] == "main.rs")
        return False


# --------------------------------------------------------------------------
# Scanning.
# --------------------------------------------------------------------------


@dataclass
class Report:
    mode: str
    root: str
    scanned: int
    references: int
    contexts: int
    findings: list[Item]
    unchecked: list[Item]
    rev: str | None = None
    tree: str | None = None

    @property
    def ok(self) -> bool:
        return not self.findings


def _printable(text: str) -> str:
    """File names that are not UTF-8 arrive surrogate-escaped; print them as \\xNN."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


def _lookup_reason(lookups: tuple[Lookup, ...]) -> str:
    parts = []
    for found in lookups:
        hops = list(found.links)
        if len(hops) > 4:
            hops = [*hops[:2], f"... {len(hops) - 3} more ...", hops[-1]]
        if hops:
            parts.append("via symlink " + "; ".join(hops))
        if found.detail:
            parts.append(found.detail)
    return "; ".join(dict.fromkeys(parts))


def scan(root: str, repo: str | None = None, tracked_only: bool = False,
         env: dict[str, str] | None = None, rev: str | None = None) -> Report:
    if not os.path.isdir(root):
        raise UsageError(f"--root {root} is not a directory")
    root = os.path.realpath(root)
    in_git = tracked_only or rev is not None
    top: str | None = None
    if repo is not None:
        if not os.path.isdir(repo):
            raise UsageError(f"-C {repo} is not a directory")
        top = _toplevel(repo, env)
    elif in_git:
        top = _toplevel(root, env)
    else:
        try:
            top = _toplevel(root, env)
        except UsageError:
            top = None
    root_rel = "."
    if top is not None:
        root_rel = os.path.relpath(root, top)
        if root_rel == os.pardir or root_rel.startswith(os.pardir + os.sep):
            raise UsageError(f"--root {root} is outside the git work tree {top}")
        root_rel = root_rel.replace(os.sep, "/")

    view: TreeView | None = None
    tree_id: str | None = None
    if top is not None and rev is not None:
        tree_id, view = _rev_view(top, rev, env)
    elif top is not None and tracked_only:
        view = _index_view(top, env)

    rel_of: dict[str, str] = {}
    if view is not None:
        assert top is not None
        prefix = "" if root_rel == "." else root_rel + "/"
        for rel, (mode, _) in view.entries.items():
            if rel.endswith(".rs") and rel.startswith(prefix) and (mode in REGULAR_MODES or mode == LINK_MODE):
                rel_of[os.path.join(top, *rel.split("/"))] = rel
        files = sorted(rel_of)
    elif top is not None:
        listed = _nul_list(_git(["--literal-pathspecs", "ls-files", "-z", "-c", "-o", "--exclude-standard",
                                 "--", root_rel], top, env))
        files = sorted(os.path.join(top, *rel.split("/")) for rel in listed
                       if rel.endswith(".rs") and os.path.isfile(os.path.join(top, *rel.split("/"))))
    else:
        files = []
        for directory, subdirs, names in os.walk(root):
            subdirs[:] = sorted(name for name in subdirs if name != ".git")
            files.extend(os.path.join(directory, name) for name in names if name.endswith(".rs")
                         and os.path.isfile(os.path.join(directory, name)))
        files.sort()

    universe = Universe(top, view)
    source = Source(universe, view if rev is not None else None, env)
    base = top if top is not None else root

    def show(path: str) -> str:
        try:
            shown = os.path.relpath(path, base).replace(os.sep, "/")
        except ValueError:
            shown = path
        return _printable(shown)

    parsed: dict[str, Parsed] = {}
    problems: list[_Problem] = []
    source.prefetch(files)
    for path in files:
        if view is not None and view.entries[rel_of[path]][0] == LINK_MODE:
            found = universe.lookup(path)
            if found.state != "ok":
                problems.append((path, 0, found.state, "symlinked source does not resolve to a tracked regular file",
                                 (), _lookup_reason((found,))))
                continue
        try:
            data = source.read(path)
        except FileNotFoundError:
            problems.append((path, 0, "unreadable", "tracked source file is missing from the working tree", (), ""))
            continue
        except OSError as error:
            problems.append((path, 0, "unreadable", f"cannot read: {error.strerror}", (), ""))
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as error:
            line = data.count(b"\n", 0, error.start) + 1
            problems.append((path, line, "unreadable", "not valid UTF-8", (), ""))
            continue
        try:
            parsed[path] = parse_rust(text)
        except SourceError as error:
            line = text.count("\n", 0, error.offset) + 1
            problems.append((path, line, "unparsed", error.message, (), ""))

    graph = ModuleGraph(files, parsed, universe)
    roots = CrateRoots(universe, source, top)
    seeds = [(path, Ctx(os.path.dirname(path), "")) for path in files if roots.is_root(path)]
    coverage = graph.closure(seeds)
    fallback: list[str] = []
    for path in sorted(files, key=lambda item: (item.count(os.sep), item)):
        if not coverage.covered(path):
            fallback.append(path)
            graph.extend(coverage, [(path, _fallback_context(path))])
    dropped: set[str] = set()
    for path in reversed(fallback):
        if not (coverage.derived.get(path) or path in coverage.linked):
            continue
        trial = seeds + [(other, _fallback_context(other)) for other in fallback
                         if other != path and other not in dropped]
        trial_coverage = graph.closure(trial)
        if all(trial_coverage.covered(item) for item in files):
            dropped.add(path)
    if dropped:
        coverage = graph.closure(
            seeds + [(path, _fallback_context(path)) for path in fallback if path not in dropped]
        )
    contexts = coverage.contexts

    for path in files:
        for ctx in sorted(contexts.get(path, ())):
            problems.extend(graph.analyze(path, ctx)[1])
        for note in parsed[path].notes if path in parsed else ():
            problems.append((path, note.line, "unchecked", note.text, (), note.reason))

    findings: set[Item] = set()
    unchecked: set[Item] = set()
    for path, line, kind, text, lookups, reason in problems:
        item = Item(
            show(path), line, kind, text,
            tuple(show(found.canon) for found in lookups),
            tuple(show(found.canon) for found in lookups if found.state == "untracked"),
            reason or _lookup_reason(lookups),
        )
        (unchecked if kind == "unchecked" else findings).add(item)
    return Report(
        mode="rev" if rev is not None else "tracked-only" if tracked_only else "working-tree",
        root=show(root) if top is not None else ".",
        scanned=len(files),
        references=sum(len(item.refs) for item in parsed.values()),
        contexts=sum(len(value) for value in contexts.values()),
        findings=sorted(findings),
        unchecked=sorted(unchecked),
        rev=rev,
        tree=tree_id,
    )


def render_text(report: Report) -> list[str]:
    header = f"{TOOL}: mode={report.mode} root={report.root}"
    if report.rev is not None:
        header += f" rev={_printable(report.rev)} tree={report.tree}"
    lines = [
        header,
        f"scanned {report.scanned} .rs files, {report.references} out-of-line references, "
        f"{report.contexts} module contexts",
    ]
    for item in report.findings:
        line = f"FINDING {item.kind} {item.file}:{item.line}: {item.text}"
        if item.targets:
            line += " -> " + " | ".join(item.targets)
        if item.on_disk:
            line += " (on disk but untracked: " + ", ".join(item.on_disk) + ")"
        if item.reason:
            line += f" [{item.reason}]"
        lines.append(line)
    for item in report.unchecked:
        line = f"UNCHECKED {item.file}:{item.line}: {item.text}"
        if item.targets:
            line += " -> " + " | ".join(item.targets)
        lines.append(line + f" ({item.reason})")
    lines.append(f"findings={len(report.findings)} unchecked={len(report.unchecked)}")
    lines.append("PASS" if report.ok else "FAIL")
    return lines


def render_json(report: Report) -> str:
    def item_dict(item: Item) -> dict[str, object]:
        return {
            "file": item.file, "line": item.line, "kind": item.kind, "ref": item.text,
            "targets": list(item.targets), "on_disk": list(item.on_disk), "reason": item.reason,
        }

    payload = {
        "tool": TOOL, "mode": report.mode, "root": report.root, "rev": report.rev, "tree": report.tree,
        "scanned": report.scanned, "references": report.references, "contexts": report.contexts,
        "findings": [item_dict(item) for item in report.findings],
        "unchecked": [item_dict(item) for item in report.unchecked],
        "result": "PASS" if report.ok else "FAIL",
    }
    return json.dumps(payload, indent=2, sort_keys=True)


# --------------------------------------------------------------------------
# Self-test.
# --------------------------------------------------------------------------

_FIXTURE_LIB = """\
//! Fixture crate root. This doc line names `mod doc_ghost;` but is not code.
#![doc = include_str!("../README.md")]
pub mod foo;
#[cfg(feature = "extra")]
pub(crate) mod gated;
#[cfg(test)]
mod gated_missing;
#[path = "platform/linux_impl.rs"]
pub(crate) mod platform;
#[path = "nowhere/x.rs"]
pub mod nowhere;
mod fresh;
// mod commented_ghost;
/* outer /* nested: mod nested_ghost; */ still a comment: mod block_ghost; */
/// Outer doc: mod doc_ghost2;
const S: &str = "mod string_ghost;";
const R: &str = r#"he said "mod raw_ghost; ok"#;
const Q: char = '"'; mod after_char;
const B: &[u8] = b"mod bytes_ghost;";
fn lt<'a>(x: &'a str) -> &'a str { 'outer: loop { break 'outer x; } }
mod x { pub fn inner() {} }
mod outer_inline { mod deep; }
mod r#match;
mod ghost;
mod dup;
pub static DATA: &[u8] = include_bytes!("../data/blob.bin");
pub static TXT: &str = include_str!("../data/notes.txt");
pub static OUT: &str = include_str!("../../../../outside.txt");
pub static GEN: &str = include_str!(concat!(env!("OUT_DIR"), "/gen.txt"));
include!("generated/items.rs");
include!("generated/absent.rs");
macro_rules! mk { ($n:ident) => { mod $n; const _: &str = include_str!("nope.txt"); }; }
#[cfg_attr(unix, path = "sys/unix_impl.rs")]
#[cfg_attr(windows, path = "sys/windows_impl.rs")]
mod sys;
#[cfg_attr(feature = "lab", path = "lab_impl.rs")]
mod labmod;
#[cfg_attr(target_os = "linux", path = "os/linux.rs")]
#[cfg_attr(not(target_os = "linux"), path = "os/other.rs")]
mod os_impl;
#[cfg_attr(test, path = "t_only.rs")]
#[path = "p_first.rs"]
mod pfirst;
#[path = "p_second.rs"]
#[cfg_attr(test, path = "never_used.rs")]
mod psecond;
#[cfg_attr(test, path = concat!("bad", ".rs"))]
mod badcfg;
macro_rules! my_include_str { ($p:literal) => { $p }; }
const MINE: &str = my_include_str!("not/a/file.txt");
"""

_FIXTURE_FOO = """\
pub mod bar;
#[path = "foo_sibling.rs"]
mod sibling;
mod inline_blk {
    #[path = "other.rs"]
    mod inner;
}
#[cfg(test)]
mod tests {
    include!("foo_tests.rs");
}
"""

_FIXTURE_TRACKED = {
    ".gitignore": "target/\n",
    "ws/Cargo.toml": '[workspace]\nmembers = ["crate"]\n',
    "ws/crate/Cargo.toml": (
        '[package]\nname = "fx"\nversion = "0.0.0"\nedition = "2021"\nbuild = "build.rs"\n\n'
        '[[bin]]\nname = "tool"\npath = "tools/tool.rs"  # explicit target\n'
    ),
    "ws/crate/README.md": "fixture\n",
    "ws/crate/build.rs": 'fn main() { let _ = include_str!("build_data.txt"); }\n',
    "ws/crate/build_data.txt": "x\n",
    "ws/crate/data/blob.bin": "\0\1",
    "ws/crate/src/lib.rs": _FIXTURE_LIB,
    "ws/crate/src/foo.rs": _FIXTURE_FOO,
    "ws/crate/src/foo/bar.rs": "pub fn bar() {}\n",
    "ws/crate/src/foo_sibling.rs": "pub fn sibling() {}\n",
    "ws/crate/src/foo/inline_blk/other.rs": "pub fn other() {}\n",
    "ws/crate/src/foo_tests.rs": '#[path = "../shared/oracle.rs"]\nmod oracle;\n',
    "ws/crate/shared/oracle.rs": "\n",
    "ws/crate/src/gated.rs": "pub fn gated() {}\n",
    "ws/crate/src/platform/linux_impl.rs": "mod helper;\n",
    "ws/crate/src/platform/helper.rs": "pub fn helper() {}\n",
    "ws/crate/src/after_char.rs": "\n",
    "ws/crate/src/outer_inline/deep.rs": "\n",
    "ws/crate/src/dup.rs": "\n",
    "ws/crate/src/dup/mod.rs": "\n",
    "ws/crate/src/generated/items.rs": "mod via_include;\n",
    "ws/crate/src/generated/via_include.rs": "\n",
    "ws/crate/src/sys/unix_impl.rs": "\n",
    "ws/crate/src/lab_impl.rs": "\n",
    "ws/crate/src/os/linux.rs": "\n",
    "ws/crate/src/os/other.rs": "\n",
    "ws/crate/src/p_first.rs": "\n",
    "ws/crate/src/p_second.rs": "\n",
    "ws/crate/src/orphan.rs": "mod child;\n",
    "ws/crate/src/orphan/child.rs": "\n",
    # Reached only from an orphan through #[path]: its `mod sib;` child is a
    # sibling (src/sib.rs), not src/shallow_host/sib.rs as its own name-rule
    # fallback would say. The fallback-drop pass must remove that context.
    "ws/crate/src/stray/deep.rs": '#[path = "../shallow_host.rs"]\nmod host;\n',
    "ws/crate/src/shallow_host.rs": "mod sib;\n",
    "ws/crate/src/sib.rs": "\n",
    "ws/crate/tools/tool.rs": "mod tool_util;\nfn main() {}\n",
    "ws/crate/tools/tool_util.rs": "\n",
    "ws/crate/tests/it.rs": "mod common;\nmod shared;\n",
    "ws/crate/tests/shared.rs": "mod sub;\n",
    "ws/crate/tests/shared/sub.rs": "\n",
    "ws/crate/tests/common/mod.rs": "pub mod fixtures;\n",
    "ws/crate/tests/common/fixtures.rs": "\n",
}

_FIXTURE_UNTRACKED = {
    "ws/crate/src/fresh.rs": "pub fn fresh() {}\n",
    "ws/crate/src/labmod.rs": "\n",
    "ws/crate/data/notes.txt": "notes\n",
    "ws/crate/target/debug/out.rs": "mod ignored_ghost;\n",
}

_BROKEN_FILES: dict[str, bytes] = {
    "src/lib.rs": b"mod a;\nmod b;\nmod c;\nmod d;\nmod e;\nmod f;\nmod g;\n",
    "src/a.rs": b"fn a() {}\n/* never closed mod hidden;\n",
    "src/b.rs": b"fn b() {\n",
    "src/c.rs": b'const C: &str = "never closed;\n',
    "src/d.rs": b"fn d() {}\n// \xff\xfe\n",
    "src/e.rs": b"fn e() {}\n",
    "src/f.rs": b"fn f() {\n    let x = (1, 2];\n}\n",
    "src/g.rs": b"fn g() { let q = '; }\n",
    os.fsdecode(b"src/bin/x\xff.rs"): b"mod missing;\n",  # file name that is not UTF-8
}

_LINKS_LIB = """\
mod a;
mod b;
#[path = "link/x.rs"]
mod x;
mod c;
#[path = "tlink/y.rs"]
mod y;
#[path = "tlink/../top.rs"]
mod top;
mod cyc;
mod abs;
#[path = "scratch/../near.rs"]
mod near;
mod ca0;
mod cb0;
"""

# Symlink fixture: name -> (kind, value); kind is "file" or "link".
_LINKS_TRACKED = {
    "Cargo.toml": ("file", '[package]\nname = "lk"\nversion = "0.0.0"\nedition = "2021"\n'),
    "src/lib.rs": ("file", _LINKS_LIB),
    "real/a.rs": ("file", "\n"),
    "real/c.rs": ("file", "mod cc;\n"),
    "real/x.rs": ("file", "\n"),
    "real/y.rs": ("file", "mod z;\n"),
    "real/z.rs": ("file", "\n"),
    "src/c/cc.rs": ("file", "\n"),
    "top.rs": ("file", "\n"),
    "src/near.rs": ("file", "\n"),
    "src/b.rs": ("link", "../other/b.rs"),  # tracked link, untracked target
    "src/c.rs": ("link", "../real/c.rs"),  # tracked link, tracked target
    "src/tlink": ("link", "../real"),  # tracked directory link
    "src/cyc.rs": ("link", "cyc.rs"),  # loop
    "src/abs.rs": ("link", None),  # absolute target, filled in at run time
    "real/chain_end.rs": ("file", "\n"),
    # Linux follows at most 40 links per lookup (MAXSYMLINKS): ca0 needs 40, cb0 needs 41.
    **{f"src/ca{i}.rs": ("link", f"ca{i + 1}.rs" if i < 39 else "../real/chain_end.rs") for i in range(40)},
    **{f"src/cb{i}.rs": ("link", f"cb{i + 1}.rs" if i < 40 else "../real/chain_end.rs") for i in range(41)},
}

_LINKS_UNTRACKED = {
    "src/a.rs": ("link", "../real/a.rs"),  # untracked link, tracked target
    "src/link": ("link", "../real"),  # untracked directory link
    "other/b.rs": ("file", "\n"),
    "src/scratch/junk.txt": ("file", "x\n"),  # a directory a clean clone lacks
}


def _fixture_env(ceiling: str) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CEILING_DIRECTORIES": ceiling,
        "GIT_AUTHOR_NAME": "modrefs self-test",
        "GIT_AUTHOR_EMAIL": "selftest@invalid",
        "GIT_COMMITTER_NAME": "modrefs self-test",
        "GIT_COMMITTER_EMAIL": "selftest@invalid",
    })
    return env


def _write(path: str, content: str | bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    data = content.encode("utf-8") if isinstance(content, str) else content
    with open(path, "wb") as handle:
        handle.write(data)


def _line(text: str, prefix: str) -> int:
    hits = [number for number, line in enumerate(text.splitlines(), 1) if line.startswith(prefix)]
    if len(hits) != 1:
        raise AssertionError(f"fixture marker {prefix!r} matched {len(hits)} lines")
    return hits[0]


def _git_init(path: str, temp: str, env: dict[str, str]) -> None:
    os.makedirs(path, exist_ok=True)
    _git(["init", "-q", "--template=", "-b", "main", path], temp, env)


def self_test() -> bool:
    failures: list[str] = []
    checks = 0

    def expect(condition: bool, message: str) -> None:
        nonlocal checks
        checks += 1
        if not condition:
            failures.append(message)

    def project(report: Report) -> tuple[set, set]:
        return (
            {(i.file, i.line, i.kind, i.targets) for i in report.findings},
            {(i.file, i.line, i.text) for i in report.unchecked},
        )

    tool = [sys.executable, "-I", os.path.abspath(__file__)]

    def cli(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(tool + list(args), env=env, capture_output=True, text=True, check=False)

    with tempfile.TemporaryDirectory(prefix="modrefs-selftest-") as temp:
        temp = os.path.realpath(temp)
        env = _fixture_env(temp)
        repo = os.path.join(temp, "repo")
        _git_init(repo, temp, env)
        for rel, content in {**_FIXTURE_TRACKED, **_FIXTURE_UNTRACKED}.items():
            _write(os.path.join(repo, *rel.split("/")), content)
        _write(os.path.join(temp, "outside.txt"), "outside\n")
        _git(["add", "--", *sorted(_FIXTURE_TRACKED)], repo, env)
        ws = os.path.join(repo, "ws")

        lib = "ws/crate/src/lib.rs"
        src = "ws/crate/src/"
        L = lambda prefix: _line(_FIXTURE_LIB, prefix)  # noqa: E731
        both_missing = lambda name: (src + name + ".rs", src + name + "/mod.rs")  # noqa: E731
        common = {
            (lib, L("#[cfg(test)]") + 1, "missing", both_missing("gated_missing")),
            (lib, L("pub mod nowhere;"), "missing", (src + "nowhere/x.rs",)),
            # tests/shared.rs is its own cargo test crate (children beside it)
            # and also `mod shared;` of tests/it.rs (children in shared/).
            ("ws/crate/tests/shared.rs", 1, "missing", ("ws/crate/tests/sub.rs", "ws/crate/tests/sub/mod.rs")),
            (lib, L("mod r#match;"), "missing", both_missing("match")),
            (lib, L("mod ghost;"), "missing", both_missing("ghost")),
            (lib, L("mod dup;"), "ambiguous", both_missing("dup")),
            (lib, L('include!("generated/absent.rs")'), "missing", (src + "generated/absent.rs",)),
            # Every cfg_attr path is checked, and so is the default file:
            # unix/windows does not cover every target (fail closed).
            (lib, L("mod sys;"), "missing", (src + "sys/windows_impl.rs",)),
            (lib, L("mod sys;"), "missing", both_missing("sys")),
            # A cfg_attr path before the plain #[path] applies when its cfg holds.
            (lib, L("mod pfirst;"), "missing", (src + "t_only.rs",)),
        }
        tracked_only = {
            (lib, L("mod fresh;"), "untracked", both_missing("fresh")),
            (lib, L("pub static TXT"), "untracked", ("ws/crate/data/notes.txt",)),
            (lib, L("pub static OUT"), "outside-repo", ("../outside.txt",)),
            # The default file of a cfg_attr(path) module is checked (fail closed).
            (lib, L("mod labmod;"), "untracked", both_missing("labmod")),
        }
        notes = {
            (lib, L("pub static GEN"), 'include_str!(concat!(env!("OUT_DIR"), "/gen.txt"))'),
            (lib, L("macro_rules! mk"), "mod $n;"),
            (lib, L("macro_rules! mk"), 'include_str!("nope.txt")'),
            (lib, L("mod badcfg;"), "mod badcfg;"),
        }

        # 1. Tracked-only: the untracked module/include, the outside-repo include,
        #    and every missing/ambiguous reference; nothing from comments,
        #    strings, inline modules, the ignored target/ file, resolved paths,
        #    an exhaustive cfg_attr pair (os_impl), a cfg_attr after the plain
        #    #[path] (psecond) or the orphan-reached sibling (shallow_host).
        report = scan(ws, repo=repo, tracked_only=True, env=env)
        got, got_notes = project(report)
        expect(got == common | tracked_only, f"tracked-only findings mismatch:\n  got  {sorted(got)}\n  want {sorted(common | tracked_only)}")
        expect(got_notes == notes, f"tracked-only unchecked mismatch:\n  got  {sorted(got_notes)}\n  want {sorted(notes)}")
        fresh = [i for i in report.findings if i.line == L("mod fresh;")]
        expect(bool(fresh) and fresh[0].on_disk == (src + "fresh.rs",), f"untracked finding must name the on-disk file: {fresh}")
        expect(not report.ok, "tracked-only fixture must fail")

        # 2. Working tree: untracked files count as present, outside-repo is a file.
        report = scan(ws, repo=repo, tracked_only=False, env=env)
        got, got_notes = project(report)
        expect(got == common, f"working-tree findings mismatch:\n  got  {sorted(got)}\n  want {sorted(common)}")
        expect(got_notes == notes, f"working-tree unchecked mismatch: {sorted(got_notes)}")
        expect(report.scanned == len([p for p in {**_FIXTURE_TRACKED, **_FIXTURE_UNTRACKED} if p.endswith(".rs")]) - 1,
               f"working tree must scan tracked + untracked .rs but not ignored target/: {report.scanned}")

        # 3. CLI: findings exit 1 with FAIL; JSON mode carries the same findings.
        run = cli(env, "--root", ws, "--tracked-only", "-C", repo)
        lines = run.stdout.splitlines()
        expect(run.returncode == 1 and lines[-1:] == ["FAIL"], f"CLI must exit 1/FAIL: rc={run.returncode} {lines[-1:]}")
        expect(f"FINDING untracked {lib}:{L('mod fresh;')}: mod fresh; -> {src}fresh.rs | {src}fresh/mod.rs "
               f"(on disk but untracked: {src}fresh.rs)" in lines, "CLI must print the untracked finding line")
        run = cli(env, "--root", ws, "--tracked-only", "-C", repo, "--json")
        try:
            payload = json.loads(run.stdout)
        except ValueError:
            payload = {}
        want_count = len(common | tracked_only)
        expect(run.returncode == 1 and payload.get("result") == "FAIL" and len(payload.get("findings", ())) == want_count,
               f"CLI --json must report {want_count} findings and FAIL: rc={run.returncode}")

        # 4. Passing case: track and create every target, drop the ambiguity and
        #    the outside include; the same scan is then clean (exit 0, PASS),
        #    with -C left to default to the work tree containing --root.
        for rel in ("src/gated_missing.rs", "src/nowhere/x.rs", "src/match.rs", "src/ghost.rs",
                    "src/generated/absent.rs", "tests/sub.rs", "src/sys/windows_impl.rs", "src/sys.rs",
                    "src/t_only.rs"):
            _write(os.path.join(ws, "crate", *rel.split("/")), "\n")
        os.remove(os.path.join(ws, "crate", "src", "dup", "mod.rs"))
        with open(os.path.join(repo, *lib.split("/")), "w", encoding="utf-8") as handle:
            handle.write("".join(line for line in _FIXTURE_LIB.splitlines(True) if not line.startswith("pub static OUT")))
        _git(["add", "-A", "--", "ws/crate/src", "ws/crate/data", "ws/crate/tests"], repo, env)
        report = scan(ws, tracked_only=True, env=env)
        expect(report.ok and not report.findings, f"clean fixture must pass tracked-only: {report.findings}")
        expect(len(report.unchecked) == 4, f"clean fixture keeps 4 unchecked notes: {report.unchecked}")
        expect(scan(ws, tracked_only=False, env=env).ok, "clean fixture must pass on the working tree")
        run = cli(env, "--root", ws, "--tracked-only")
        expect(run.returncode == 0 and run.stdout.splitlines()[-1:] == ["PASS"],
               f"clean CLI must exit 0/PASS: rc={run.returncode} {run.stdout[-200:]} {run.stderr[-300:]}")

        # 4b. --rev reads the commit, not the working tree: commit the clean
        #     state, delete a module file from disk only; REV still passes
        #     (Cargo.toml [[bin]] path read from its blob too) while the index
        #     scan reports the file missing from the working tree.
        _git(["commit", "-q", "-m", "clean fixture"], repo, env)
        os.remove(os.path.join(ws, "crate", "src", "ghost.rs"))
        report = scan(ws, rev="HEAD", env=env)
        expect(report.ok and len(report.unchecked) == 4 and report.tree is not None,
               f"--rev HEAD must pass from blobs: {report.findings} {report.unchecked}")
        report = scan(ws, tracked_only=True, env=env)
        got = {(i.file, i.line, i.kind) for i in report.findings}
        expect(got == {(src + "ghost.rs", 0, "unreadable")}, f"tracked-only must read the working tree: {sorted(got)}")

        # 5. Unparseable and unreadable sources fail closed; a file name that is
        #    not UTF-8 is reported (escaped) instead of crashing the printer.
        broken = os.path.join(temp, "broken")
        _git_init(broken, temp, env)
        for rel, content in _BROKEN_FILES.items():
            _write(os.path.join(broken, *rel.split("/")), content)
        _git(["add", "--", *sorted(_BROKEN_FILES)], broken, env)
        os.remove(os.path.join(broken, "src", "e.rs"))
        bad_name = "src/bin/x\\xff.rs"
        expected_broken = {
            ("src/a.rs", 2, "unparsed"), ("src/b.rs", 1, "unparsed"), ("src/c.rs", 1, "unparsed"),
            ("src/d.rs", 2, "unreadable"), ("src/f.rs", 2, "unparsed"), ("src/g.rs", 1, "unparsed"),
            (bad_name, 1, "missing"),
        }
        report = scan(broken, tracked_only=True, env=env)
        got_broken = {(i.file, i.line, i.kind) for i in report.findings}
        want = expected_broken | {("src/e.rs", 0, "unreadable")}
        expect(got_broken == want, f"broken tracked-only mismatch:\n  got  {sorted(got_broken)}\n  want {sorted(want)}")
        report = scan(broken, tracked_only=False, env=env)
        got_broken = {(i.file, i.line, i.kind) for i in report.findings}
        want = expected_broken | {("src/lib.rs", 5, "missing")}
        expect(got_broken == want, f"broken working-tree mismatch:\n  got  {sorted(got_broken)}\n  want {sorted(want)}")
        run = cli(env, "--root", broken, "--tracked-only")
        lines = run.stdout.splitlines()
        expect(run.returncode == 1 and lines[-1:] == ["FAIL"]
               and any(line.startswith(f"FINDING missing {bad_name}:1: mod missing;") for line in lines),
               f"non-UTF-8 file name must print escaped with a FAIL verdict: rc={run.returncode} "
               f"{lines[-2:]} {run.stderr[-300:]}")

        # 6. Symlinks, --tracked-only: every hop must be a tracked entry.
        links = os.path.join(temp, "links")
        _git_init(links, temp, env)
        abs_target = os.path.join(temp, "abs_target.rs")
        _write(abs_target, "\n")
        for rel, (kind, value) in {**_LINKS_TRACKED, **_LINKS_UNTRACKED}.items():
            path = os.path.join(links, *rel.split("/"))
            if kind == "file":
                _write(path, value)  # type: ignore[arg-type]
            else:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                os.symlink(abs_target if value is None else value, path)
        _git(["add", "--", *sorted(_LINKS_TRACKED)], links, env)
        lk = "src/lib.rs"
        K = lambda prefix: _line(_LINKS_LIB, prefix)  # noqa: E731
        link_tracked = {
            # (1) untracked symlink to a tracked file
            (lk, K("mod a;"), "untracked", ("src/a.rs", "src/a/mod.rs")),
            # (2) tracked symlink to an untracked file
            (lk, K("mod b;"), "untracked", ("src/b.rs", "src/b/mod.rs")),
            ("src/b.rs", 0, "untracked", ()),
            # (3) untracked directory symlink in a #[path]
            (lk, K("mod x;"), "untracked", ("src/link/x.rs",)),
            # loop and absolute target
            (lk, K("mod cyc;"), "missing", ("src/cyc.rs", "src/cyc/mod.rs")),
            ("src/cyc.rs", 0, "missing", ()),
            (lk, K("mod abs;"), "outside-repo", ("src/abs.rs", "src/abs/mod.rs")),
            ("src/abs.rs", 0, "outside-repo", ()),
            # 41 link hops is ELOOP for the kernel; 40 (ca0) still resolves.
            (lk, K("mod cb0;"), "missing", ("src/cb0.rs", "src/cb0/mod.rs")),
            ("src/cb0.rs", 0, "missing", ()),
            # `scratch/..` needs src/scratch, which only the working tree has.
            (lk, K("mod near;"), "untracked", ("src/near.rs",)),
            # Not findings: tracked file link c (children in src/c/, not
            # real/c/), tracked dir link y (children beside real/y.rs), and
            # `tlink/../top.rs`, which is <repo>/top.rs physically, not src/top.rs.
        }
        report = scan(links, tracked_only=True, env=env)
        got, _ = project(report)
        expect(got == link_tracked, f"symlink tracked-only mismatch:\n  got  {sorted(got)}\n  want {sorted(link_tracked)}")
        b_items = [i for i in report.findings if i.file == lk and i.line == K("mod b;")]
        expect(bool(b_items) and "src/b.rs -> ../other/b.rs" in b_items[0].reason,
               f"a finding through a symlink must name the hop: {b_items}")
        near = [i for i in report.findings if i.file == lk and i.line == K("mod near;")]
        expect(bool(near) and "src/scratch is not a tracked directory" in near[0].reason,
               f"a hop hidden by `..` must be named: {near}")
        report = scan(links, tracked_only=False, env=env)
        got, _ = project(report)
        want = {(lk, K("mod cyc;"), "missing", ("src/cyc.rs", "src/cyc/mod.rs")),
                (lk, K("mod cb0;"), "missing", ("src/cb0.rs", "src/cb0/mod.rs"))}  # the OS agrees on the hop limit
        expect(got == want, f"symlink working-tree mismatch:\n  got  {sorted(got)}\n  want {sorted(want)}")

        # 7. Index details and --rev: intent-to-add entries are not tracked,
        #    --rev reads blobs, unmerged index entries and bad revisions are
        #    usage errors (exit 2).
        state = os.path.join(temp, "state")
        _git_init(state, temp, env)
        _write(os.path.join(state, "Cargo.toml"), '[package]\nname = "st"\nversion = "0.0.0"\n')
        _write(os.path.join(state, "src", "lib.rs"), "mod a;\n")
        _write(os.path.join(state, "src", "a.rs"), "\n")
        _git(["add", "--", "Cargo.toml", "src"], state, env)
        _git(["commit", "-q", "-m", "one"], state, env)
        _write(os.path.join(state, "src", "lib.rs"), "mod a;\nmod b;\n")
        _git(["add", "--", "src/lib.rs"], state, env)
        _git(["commit", "-q", "-m", "two"], state, env)
        _write(os.path.join(state, "src", "lib.rs"), "mod a;\nmod ita;\n")
        _write(os.path.join(state, "src", "ita.rs"), "\n")
        _git(["add", "-N", "--", "src/ita.rs"], state, env)
        got = {(i.file, i.line, i.kind) for i in scan(state, tracked_only=True, env=env).findings}
        expect(got == {("src/lib.rs", 2, "untracked")}, f"an intent-to-add file is not tracked: {sorted(got)}")
        got = {(i.file, i.line, i.kind) for i in scan(state, rev="HEAD", env=env).findings}
        expect(got == {("src/lib.rs", 2, "missing")}, f"--rev must read lib.rs from the commit: {sorted(got)}")
        expect(scan(state, rev="HEAD~1", env=env).ok, "--rev HEAD~1 must pass")
        run = cli(env, "--root", state, "--rev", "HEAD")
        expect(run.returncode == 1 and run.stdout.splitlines()[-1:] == ["FAIL"], f"CLI --rev HEAD must FAIL: rc={run.returncode}")
        run = cli(env, "--root", state, "--rev", "HEAD~1")
        expect(run.returncode == 0 and run.stdout.splitlines()[-1:] == ["PASS"], f"CLI --rev HEAD~1 must PASS: rc={run.returncode}")
        run = cli(env, "--root", state, "--rev", "no-such-rev")
        expect(run.returncode == 2 and "no-such-rev" in run.stderr, f"an unknown --rev must exit 2: rc={run.returncode}")
        oid = _git(["hash-object", "-w", "--stdin"], state, env, stdin=b"\n").decode("ascii").strip()
        _git(["update-index", "--index-info"], state, env,
             stdin=f"100644 {oid} 1\tsrc/conflict.rs\n100644 {oid} 2\tsrc/conflict.rs\n".encode("ascii"))
        run = cli(env, "--root", state, "--tracked-only")
        expect(run.returncode == 2 and "unmerged" in run.stderr, f"an unmerged index must exit 2: rc={run.returncode} {run.stderr[-200:]}")

        # 8. Usage errors exit 2: --tracked-only outside a work tree, missing root.
        plain = os.path.join(temp, "plain")
        _write(os.path.join(plain, "lib.rs"), "mod gone;\n")
        run = cli(env, "--root", plain, "--tracked-only")
        expect(run.returncode == 2, f"--tracked-only outside git must exit 2: rc={run.returncode}")
        run = cli(env, "--root", os.path.join(temp, "absent"))
        expect(run.returncode == 2, f"missing --root must exit 2: rc={run.returncode}")
        report = scan(plain, env=env)
        expect({(i.file, i.kind) for i in report.findings} == {("lib.rs", "missing")},
               f"non-git working-tree scan must walk the directory: {report.findings}")

    for failure in failures:
        print(f"SELF-TEST FAIL: {failure}", file=sys.stderr)
    print(f"{TOOL} self-test: {checks - len(failures)}/{checks} checks passed")
    if failures:
        print("FAIL")
        return False
    print("PASS")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="check_untracked_rust_module_refs.py",
        description="Fail when Rust sources reference out-of-line modules or include files "
                    "that are missing (or, with --tracked-only / --rev, not in the git index / commit).",
    )
    parser.add_argument("--root", help="directory whose .rs files are scanned")
    parser.add_argument("--tracked-only", action="store_true",
                        help="scan only index entries and require referenced targets to be in the index "
                             "(contents read from the working tree)")
    parser.add_argument("--rev", metavar="REV",
                        help="scan the tree of REV and require referenced targets to be in it "
                             "(contents read from its blobs)")
    parser.add_argument("-C", dest="repo", help="git work tree (default: the one containing --root)")
    parser.add_argument("--json", action="store_true", help="print a JSON report instead of text")
    parser.add_argument("--self-test", action="store_true", help="run the built-in fixture tests")
    args = parser.parse_args(argv)
    try:
        sys.stdout.reconfigure(errors="backslashreplace")  # type: ignore[union-attr]
    except (AttributeError, ValueError):
        pass
    if args.self_test and (args.root or args.repo or args.tracked_only or args.json or args.rev):
        parser.error("--self-test takes no other options")
    if not args.self_test and not args.root:
        parser.error("--root is required")
    try:
        if args.self_test:
            return 0 if self_test() else 1
        report = scan(args.root, repo=args.repo, tracked_only=args.tracked_only, rev=args.rev)
        output = render_json(report) if args.json else "\n".join(render_text(report))
    except UsageError as error:
        print(f"{TOOL}: error: {error}", file=sys.stderr)
        return 2
    except Exception as error:  # noqa: BLE001 - never end without a verdict or an error line
        traceback.print_exc(file=sys.stderr)
        print(f"{TOOL}: error: internal failure ({type(error).__name__}: {error}); no verdict", file=sys.stderr)
        return 2
    print(output)
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
