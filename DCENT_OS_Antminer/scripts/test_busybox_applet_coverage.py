#!/usr/bin/env python3
"""Pin busybox applet coverage for every shipped overlay script (wave-8 M1).

Defect class this pins (K1 twin finding D1, drop-1 amlogic capsules):
a shipped script invoked a busybox applet that the image's busybox was never
configured to provide (`stat -c` in mutation-policy.sh vs
`# CONFIG_STAT is not set` in Buildroot's default busybox config), so the
fail-closed gate refused on ANY platform. This test models each product
family's EFFECTIVE busybox applet set (full config, or Buildroot default +
wired fragments) and fails when a shipped shell script (or the /bin-/scoped
command strings of a shipped python helper) uses a command that nothing on
that family's image resolves: not an applet, not a shell builtin, not a
shipped overlay file, not a same-tree shell function, not a probed-optional
command (command -v/which-guarded), not a reviewed packaged tool.

Families whose busybox config is a FRAGMENT (only `=y` overrides, e.g.
board/zynq/busybox.config) get exact checks only for the pinned
busybox-default-OFF applet set; everything else is advisory (busybox Kconfig
defaults most applets ON, so absence of a line is not absence of the applet).
"""
from __future__ import annotations

import io
import re
import shlex
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[3]
DCENTOS_ROOT = REPO_ROOT / "projects" / "dcentos"
BR2_EXTERNAL = DCENTOS_ROOT / "br2_external_dcentos"
CONFIGS_DIR = BR2_EXTERNAL / "configs"
BOARD_DIR = BR2_EXTERNAL / "board"
BUILDROOT_DEFAULT_BUSYBOX = DCENTOS_ROOT / "buildroot" / "package" / "busybox" / "busybox.config"

ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
CMD_RE = re.compile(r"^(?:(?:/(?:usr/)?s?bin|s?bin)/)?([a-z][a-z0-9][a-z0-9_.-]*)$")
PUNCT = set("();|&")
RESERVED_HEAD = {"if", "while", "until", "for", "case"}
RESERVED_FLOW = {
    "then", "do", "done", "else", "elif", "fi", "esac", "in", "!", "{", "}",
}
SHELL_BUILTINS = {
    ":", ".", "[", "break", "cd", "command", "continue", "eval", "exec",
    "exit", "export", "getopts", "hash", "local", "pwd", "readonly",
    "return", "set", "shift", "source", "test", "trap", "type", "unset",
    "read", "wait", "jobs", "fg", "bg", "kill", "times", "umask",
}
HEREDOC_RE = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
PROBE_RE = re.compile(r"\b(?:command\s+-v|which)\s+([A-Za-z0-9_.-]+)")
PY_BIN_RE = re.compile(r"[\"'](/(?:usr/)?(?:s?bin)/[A-Za-z0-9_.-]+)[\"']")

# Packaged (non-busybox) binaries the shipped scripts legitimately invoke.
# Every entry names its provider so the review trail stays auditable.
REVIEWED_PACKAGED_TOOLS = {
    "python3":       "BR2_PACKAGE_PYTHON3=y in dcentos-common.fragment (storage gates, dashboard)",
    "dropbear":      "BR2_PACKAGE_DROPBEAR=y in dcentos-common.fragment",
    "fw_printenv":   "libubootenv/uboot env tools (guarded or fail-closed where absent)",
    "fw_setenv":     "libubootenv/uboot env tools (guarded or fail-closed where absent)",
    "fw_saveenv":    "libubootenv/uboot env tools (guarded or fail-closed where absent)",
    "udevd":         "eudev daemon (S10udevd)",
    "udevadm":       "eudev client (S10udevd)",
    "seed-entropy":  "br2_external packages/seed-entropy (installed by package, not overlay)",
    "dcentrald":     "Rust daemon installed by per-board post-build",
    "ubiattach":     "mtd/ubi target tools packaged with the storage lanes",
    "ubidetach":     "mtd/ubi target tools packaged with the storage lanes",
    "ubimkvol":      "mtd/ubi target tools packaged with the storage lanes",
    "ubirmvol":      "mtd/ubi target tools packaged with the storage lanes",
    "ubinfo":        "mtd/ubi target tools packaged with the storage lanes",
    "flash_erase":   "mtd-utils target tool; only reached behind fail-closed storage gates (S99upgrade)",
    "nandwrite":     "mtd-utils target tool; only reached behind fail-closed storage gates (S99upgrade)",
    "flashcp":       "mtd-utils target tool; only reached behind fail-closed storage gates",
    "i2cdetect":     "i2c-tools, lab/diag surfaces only (dcent-shell, test_suite)",
    "i2cdump":       "i2c-tools, lab/diag surfaces only (dcent-shell)",
    "i2cset":        "i2c-tools, lab/diag surfaces only (dcent-shell)",
    "i2cget":        "i2c-tools, lab/diag surfaces only (dcent-shell)",
}

PACKAGED_TOOL_CONFIG = {
    "openssl": ("BR2_PACKAGE_OPENSSL", "BR2_PACKAGE_LIBOPENSSL", "BR2_PACKAGE_LIBOPENSSL_BIN"),
}

# busybox applets whose upstream Kconfig default is OFF: using one of these
# without an explicit =y (full config or fragment) is a defect even in
# fragment mode. Evidence-backed set only (ntpd: board/amlogic/
# busybox-ntpd.fragment exists precisely because defaults leave it off).
BUSYBOX_DEFAULT_OFF_APPLETS = {"ntpd"}

# Documented per-family deferred-applet decisions (NOT defects). Each entry
# must cite where the decision is recorded.
FAMILY_DEFERRED_APPLETS = {
    "dcentos_am3_bb_defconfig": {
        "ntpd": "deferred for BB (real AM335x RTC) — see board/amlogic/busybox-ntpd.fragment header",
    },
    "dcentos_am3_bb_s19jpro_defconfig": {
        "ntpd": "deferred for BB (real AM335x RTC) — see board/amlogic/busybox-ntpd.fragment header",
    },
}


def strip_heredocs(text: str) -> str:
    out = []
    lines = text.splitlines(keepends=True)
    i = 0
    while i < len(lines):
        line = lines[i]
        marker = HEREDOC_RE.search(line)
        if marker:
            delim = marker.group(1)
            out.append(line[: marker.start()] + "\n")
            i += 1
            while i < len(lines):
                if lines[i].rstrip("\r\n").strip() == delim:
                    break
                i += 1
            i += 1  # skip the delimiter line itself
            continue
        out.append(line)
        i += 1
    return "".join(out)


def tokenize_line(line: str):
    lexer = shlex.shlex(io.StringIO(line), posix=True, punctuation_chars="();|&")
    lexer.whitespace_split = True
    lexer.commenters = "#"
    tokens = []
    while True:
        try:
            tok = lexer.get_token()
        except ValueError:
            return None  # unparseable line; caller treats it conservatively
        if tok == lexer.eof:
            break
        tokens.append(tok)
    return tokens


def logical_lines(text: str):
    """Split into logical lines, stripping unquoted comments, joining
    backslash continuations and multi-line quoted regions (awk programs
    etc.) so every emitted line tokenizes standalone."""
    joined = []
    buffer = ""
    for raw in text.splitlines():
        line = buffer + raw if buffer else raw
        buffer = ""
        quote = ""
        cut = None
        index = 0
        while index < len(line):
            char = line[index]
            if char == "\\" and index + 1 < len(line):
                index += 2
                continue
            if quote:
                if char == quote:
                    quote = ""
            elif char in ("'", '"'):
                quote = char
            elif char == "#" and (index == 0 or line[index - 1] in " \t"):
                # Unquoted comment start: an apostrophe later in a comment
                # must not corrupt quote parity for the rest of the script.
                cut = index
                break
            index += 1
        if cut is not None:
            line = line[:cut]
        if quote:
            buffer = line + "\n"
            continue
        if line.endswith("\\") and not line.endswith("\\\\"):
            buffer = line[:-1] + " "
            continue
        joined.append(line)
    if buffer:
        joined.append(buffer)
    return joined


def extract_script_invocations(text: str):
    """Return ((command, arguments), functions, probes) for static shell calls."""
    body = strip_heredocs(text)
    body = re.sub(r"\$\(\([^()]*\)\)", " 0 ", body)  # arithmetic expansions
    body = re.sub(r"\$\{[^}]*\}", "", body)  # parameter expansions (incl. :? messages)
    body = body.replace("$(", " ( ").replace("`", " ")
    commands = []
    functions = set()
    probed = set()
    for match in PROBE_RE.finditer(text):
        probed.add(match.group(1))
    expect = True
    in_case = 0
    paren_depth = 0
    skipping_for_list = False
    for raw_line in logical_lines(body):
        stripped = raw_line.strip()
        continuation = stripped.endswith("&&") or stripped.endswith("||") \
            or stripped.endswith("|")
        tokens = tokenize_line(raw_line)
        if tokens is None:
            continue  # unparseable: skip (never fabricates coverage)
        # Track open subshells across lines.
        for tok in tokens:
            if tok == "(":
                paren_depth += 1
            elif tok == ")" and paren_depth > 0:
                paren_depth -= 1
        i = 0
        n = len(tokens)
        while i < n:
            tok = tokens[i]
            if tok and all(ch in PUNCT for ch in tok):
                expect = True
                skipping_for_list = False
                i += 1
                continue
            if tok in RESERVED_HEAD:
                if tok == "case":
                    in_case += 1
                if tok == "for":
                    skipping_for_list = True
                expect = True
                i += 1
                continue
            if tok == "esac":
                in_case = max(0, in_case - 1)
                expect = True
                i += 1
                continue
            if tok in RESERVED_FLOW:
                if tok == "do":
                    skipping_for_list = False
                expect = True
                i += 1
                continue
            if skipping_for_list:
                i += 1
                continue
            if not expect:
                i += 1
                continue
            if ASSIGN_RE.match(tok):
                i += 1
                continue
            nxt = tokens[i + 1] if i + 1 < n else None
            if nxt == "()":
                functions.add(tok)
                expect = False
                i += 2
                continue
            if in_case and nxt in (")", "|"):
                i += 1
                continue
            if not tok or "$" in tok or tok[0].isdigit():
                expect = False
                i += 1
                continue
            match = CMD_RE.match(tok)
            if match:
                end = i + 1
                while end < n and not (
                    tokens[end] and all(ch in PUNCT for ch in tokens[end])
                ):
                    end += 1
                commands.append((tok, tuple(tokens[i + 1:end])))
            expect = False
            i += 1
        if not continuation and paren_depth == 0:
            expect = True
    return commands, functions, probed


def extract_script_commands(text: str):
    """Preserve the applet census API while exposing option-aware calls."""
    invocations, functions, probed = extract_script_invocations(text)
    return [CMD_RE.match(name).group(1) for name, _ in invocations], functions, probed


def required_busybox_features(text: str):
    """Required subfeatures of literal static calls, not a shell interpreter.

    Recognize direct/path-qualified stat, busybox stat and plain command,
    exec or env wrappers. Generated command strings are outside this parser.
    Presence probes do not establish stat's option support.
    """
    invocations, functions, _ = extract_script_invocations(text)
    required = set()
    for command, arguments in invocations:
        name = CMD_RE.match(command).group(1)
        args = list(arguments)
        external = "/" in command
        while name in {"command", "exec", "env"}:
            external = True
            if name == "command" and args and args[0] in {"-v", "-V"}:
                break
            if name == "command" and args and args[0] == "-p":
                args.pop(0)
            if name == "env":
                while args and ASSIGN_RE.match(args[0]):
                    args.pop(0)
            if args and args[0] == "--":
                args.pop(0)
            if not args or args[0].startswith("-"):
                break
            match = CMD_RE.match(args.pop(0))
            if match is None:
                break
            name = match.group(1)
        if name == "busybox" and args:
            name = args.pop(0)
            external = True
        if name != "stat" or (name in functions and not external):
            continue
        for option in args:
            if option == "--":
                break
            if option in {"-c", "--format"} or option.startswith("--format=") \
                    or re.match(r"^-[A-Za-z]*c", option):
                required.add("CONFIG_FEATURE_STAT_FORMAT")
                break
    return required


def effective_config_symbols(config_texts, *, prefix="CONFIG_"):
    """Apply configuration layers in order, including later explicit disables."""
    symbol = re.escape(prefix) + r"[A-Za-z0-9_]+"
    assignment = re.compile(rf"^\s*({symbol})=(.*)\s*$")
    unset = re.compile(rf"^\s*#\s*({symbol})\s+is not set\s*$")
    symbols = {}
    for text in config_texts:
        for line in text.splitlines():
            enabled = assignment.match(line)
            disabled = unset.match(line)
            if enabled:
                symbols[enabled.group(1)] = enabled.group(2).strip()
            elif disabled:
                symbols[disabled.group(1)] = "n"
    return symbols


def busybox_config_texts(composed: str, read_text=None):
    """Last defconfig assignment selects the base and ordered fragment list.

    A full BusyBox base still receives its configured fragments. These are
    config-layer semantics, not an implementation of every Kconfig default.
    """
    if read_text is None:
        read_text = lambda path: path.read_text(encoding="utf-8")
    bases = re.findall(r'^BR2_PACKAGE_BUSYBOX_CONFIG="([^"]*)"', composed, re.M)
    fragments = re.findall(
        r'^BR2_PACKAGE_BUSYBOX_CONFIG_FRAGMENT_FILES="([^"]*)"', composed, re.M
    )
    base = substitute_br2_path(bases[-1]) if bases and bases[-1] else BUILDROOT_DEFAULT_BUSYBOX
    texts = [read_text(base)]
    if fragments:
        texts.extend(read_text(substitute_br2_path(entry)) for entry in fragments[-1].split())
    return texts


def missing_busybox_features(required, symbols):
    # Sparse bases may rely on upstream defaults; require an explicit positive
    # dependency for shipped option use rather than infer an installed feature.
    return {symbol for symbol in required if symbols.get(symbol) != "y"}


def parse_busybox_config(text: str):
    """Return (applets_on, disabled, is_fragment).

    busybox config symbols use underscores where applet names use dashes
    (CONFIG_START_STOP_DAEMON -> `start-stop-daemon`), so both spellings are
    recorded for every symbol.
    """
    on = set()
    disabled = set()
    for line in text.splitlines():
        line = line.strip()
        enabled = re.match(r"^CONFIG_([A-Za-z0-9_]+)=y$", line)
        if enabled:
            symbol = enabled.group(1)
            if symbol == "SH_IS_ASH":
                # busybox selects the `sh` applet as an ash alias, not CONFIG_SH.
                on.add("sh")
                continue
            if not symbol.startswith("FEATURE_") and symbol not in (
                "STATIC", "DESKTOP", "NOMMU", "EXTRA_CFLAGS",
            ):
                lowered = symbol.lower()
                on.add(lowered)
                on.add(lowered.replace("_", "-"))
            continue
        off = re.match(r"^#\s*CONFIG_([A-Za-z0-9_]+)\s+is not set$", line)
        if off:
            symbol = off.group(1)
            if not symbol.startswith("FEATURE_"):
                lowered = symbol.lower()
                disabled.add(lowered)
                disabled.add(lowered.replace("_", "-"))
    return on, disabled, ("is not set" not in text)


def substitute_br2_path(raw: str) -> Path:
    return Path(raw.replace("$(BR2_EXTERNAL_DCENTOS_PATH)", str(BR2_EXTERNAL)))


def composed_defconfig_text(name: str) -> str:
    parts = [(CONFIGS_DIR / "dcentos-common.fragment").read_text(encoding="utf-8")]
    if name.startswith("dcentos_am3_") and not name.startswith("dcentos_am3_bb"):
        parts.append((CONFIGS_DIR / "dcentos_am3_aml_common.fragment").read_text(encoding="utf-8"))
    parts.append((CONFIGS_DIR / name).read_text(encoding="utf-8"))
    return "\n".join(parts)


def family_model(name: str):
    """Return (applet set info, overlay chain, deferred) for a defconfig."""
    composed = composed_defconfig_text(name)
    config_texts = busybox_config_texts(composed)
    _, _, is_fragment = parse_busybox_config(config_texts[0])
    symbols = effective_config_symbols(config_texts)
    effective_text = "\n".join(
        f"# {symbol} is not set" if value == "n" else f"{symbol}={value}"
        for symbol, value in symbols.items()
    )
    applets, disabled, _ = parse_busybox_config(effective_text)
    chain = []
    for overlay_list in re.findall(r'^BR2_ROOTFS_OVERLAY="([^"]+)"', composed, re.M):
        for entry in overlay_list.split():
            chain.append(substitute_br2_path(entry))
    return applets, disabled, is_fragment, chain, FAMILY_DEFERRED_APPLETS.get(name, {})


def gather_global_names():
    """Shipped command names + shell function names across all overlays."""
    shipped = set()
    functions = set()
    overlay_roots = sorted(
        set(BOARD_DIR.glob("*/rootfs-overlay")) | set(BOARD_DIR.glob("*/*/rootfs-overlay"))
    )
    for root in overlay_roots:
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            if re.search(r"(^|/)(bin|sbin|libexec)/", relative):
                shipped.add(path.name)
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            first_line = text.splitlines()[0] if text else ""
            if text.startswith("#!") and re.search(r"\bsh\b", first_line):
                _, funcs, _ = extract_script_commands(text)
                functions |= funcs
    return shipped, functions


GLOBAL_SHIPPED, GLOBAL_FUNCTIONS = gather_global_names()


def unresolved_for_family(name: str):
    applets, disabled, is_fragment, chain, deferred = family_model(name)
    packaged = effective_config_symbols([composed_defconfig_text(name)], prefix="BR2_")
    problems = {}
    for overlay in chain:
        if not overlay.is_dir():
            problems.setdefault("(missing overlay)", set()).add(str(overlay))
            continue
        for path in sorted(overlay.rglob("*")):
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            relative = f"{overlay.name}/{path.relative_to(overlay).as_posix()}"
            first_line = text.splitlines()[0] if text else ""
            is_shell = text.startswith("#!") and re.search(r"\bsh\b", first_line)
            used = []
            probed = set()
            if is_shell:
                commands, _, probed = extract_script_commands(text)
                used = commands
            elif path.suffix == ".py":
                used = [Path(m.group(1)).name for m in PY_BIN_RE.finditer(text)]
            for command in used:
                if command in SHELL_BUILTINS or command in RESERVED_FLOW or command in probed:
                    continue
                if command in PACKAGED_TOOL_CONFIG:
                    if any(packaged.get(symbol) != "y" for symbol in PACKAGED_TOOL_CONFIG[command]):
                        problems.setdefault(command, set()).add(relative)
                    continue
                if command in GLOBAL_SHIPPED or command in GLOBAL_FUNCTIONS:
                    continue
                if command in REVIEWED_PACKAGED_TOOLS:
                    continue
                if command in deferred:
                    continue
                if is_fragment:
                    if command in BUSYBOX_DEFAULT_OFF_APPLETS and command not in applets:
                        problems.setdefault(command, set()).add(relative)
                    continue
                if command not in applets:
                    problems.setdefault(command, set()).add(relative)
    return problems, is_fragment


def missing_features_for_family(name: str):
    symbols = effective_config_symbols(busybox_config_texts(composed_defconfig_text(name)))
    _, _, _, chain, _ = family_model(name)
    problems = {}
    for overlay in chain:
        if not overlay.is_dir():
            raise FileNotFoundError(overlay)
        for path in sorted(overlay.rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            first_line = text.splitlines()[0] if text else ""
            if not (text.startswith("#!") and re.search(r"\bsh\b", first_line)):
                continue
            for symbol in missing_busybox_features(required_busybox_features(text), symbols):
                relative = f"{overlay.name}/{path.relative_to(overlay).as_posix()}"
                problems.setdefault(symbol, set()).add(relative)
    return problems


class BusyboxFeatureParserTests(unittest.TestCase):
    def test_stat_format_literal_call_shapes(self):
        positive = (
            "stat -c '%u' file", "/bin/stat -c%a file",
            "/usr/bin/stat --format='%h' file", "stat --format '%s' file",
            "uid=$(stat -c '%u' file)", "stat -Lc '%i' file",
            "busybox stat -c '%a' file", "/bin/busybox stat --format=%u file",
            "command stat -c %s file", "exec stat -c %s file",
            "env LC_ALL=C stat -c %u file", "command -p /bin/stat -c %a file",
        )
        for script in positive:
            with self.subTest(script=script):
                self.assertEqual(required_busybox_features(script), {"CONFIG_FEATURE_STAT_FORMAT"})

    def test_comments_data_and_other_stat_options_do_not_require_format(self):
        negative = (
            "# stat -c %u file", "echo 'stat -c %u file'",
            "printf '%s\n' 'stat --format=%a file'",
            "cat <<'TEXT'\nstat -c %u file\nTEXT\n",
            "stat -t file", "stat -L file", "stat -f file",
            "/usrbin/stat -c %u file", "/usrsbin/stat -c %u file",
            "stat -- -c", "command -v stat", "notstat -c %u file",
            "stat() { :; }; stat -c %u file",
        )
        for script in negative:
            with self.subTest(script=script):
                self.assertEqual(required_busybox_features(script), set())

    def test_config_layers_preserve_explicit_disable_and_order(self):
        required = required_busybox_features("stat -c %u file")
        base = "CONFIG_STAT=y\n# CONFIG_FEATURE_STAT_FORMAT is not set\n"
        enable = "CONFIG_FEATURE_STAT_FORMAT=y\n"
        disable = "# CONFIG_FEATURE_STAT_FORMAT is not set\n"
        self.assertEqual(missing_busybox_features(required, effective_config_symbols([base])), required)
        self.assertEqual(missing_busybox_features(required, effective_config_symbols([base, enable])), set())
        self.assertEqual(missing_busybox_features(required, effective_config_symbols([base, enable, disable])), required)
        self.assertEqual(missing_busybox_features(required, effective_config_symbols([base, disable, enable])), set())

    def test_full_base_still_receives_ordered_fragments(self):
        composed = ('BR2_PACKAGE_BUSYBOX_CONFIG="/base"\n'
                    'BR2_PACKAGE_BUSYBOX_CONFIG_FRAGMENT_FILES="/enable /disable"\n')
        files = {"/base": "CONFIG_STAT=y\n", "/enable": "CONFIG_FEATURE_STAT_FORMAT=y\n",
                 "/disable": "# CONFIG_FEATURE_STAT_FORMAT is not set\n"}
        texts = busybox_config_texts(composed, lambda path: files[str(path)])
        self.assertEqual(texts, [files["/base"], files["/enable"], files["/disable"]])
        self.assertEqual(effective_config_symbols(texts)["CONFIG_FEATURE_STAT_FORMAT"], "n")

    def test_last_fragment_assignment_replaces_prior_list(self):
        composed = ('BR2_PACKAGE_BUSYBOX_CONFIG="/base"\n'
                    'BR2_PACKAGE_BUSYBOX_CONFIG_FRAGMENT_FILES="/ignored"\n'
                    'BR2_PACKAGE_BUSYBOX_CONFIG_FRAGMENT_FILES="/enable"\n')
        files = {"/base": "CONFIG_STAT=y\n", "/enable": "CONFIG_FEATURE_STAT_FORMAT=y\n"}
        self.assertEqual(busybox_config_texts(composed, lambda path: files[str(path)]),
                         [files["/base"], files["/enable"]])

    def test_old_stat_only_fragment_misses_real_policy_requirement(self):
        policy = (BOARD_DIR / "amlogic" / "rootfs-overlay" / "usr" / "libexec" /
                  "dcentos" / "mutation-policy.sh").read_text(encoding="utf-8")
        required = required_busybox_features(policy)
        self.assertEqual(required, {"CONFIG_FEATURE_STAT_FORMAT"})
        # Active assignment projection of the historical f66bd95b fragment;
        # the actual production policy drives the requirement, not its header.
        old_fragment = "CONFIG_STAT=y\n"
        base = "# CONFIG_STAT is not set\n# CONFIG_FEATURE_STAT_FORMAT is not set\n"
        old_symbols = effective_config_symbols([base, old_fragment])
        self.assertEqual(old_symbols["CONFIG_STAT"], "y")
        self.assertEqual(missing_busybox_features(required, old_symbols), required)
        fixed_symbols = effective_config_symbols([base, old_fragment + "CONFIG_FEATURE_STAT_FORMAT=y\n"])
        self.assertEqual(missing_busybox_features(required, fixed_symbols), set())


class BusyboxAppletCoverage(unittest.TestCase):
    maxDiff = None

    def test_classic_openssl_uses_the_composed_binary_selection(self):
        name = "dcentos_am3_s19jpro_aml_defconfig"
        composed = composed_defconfig_text(name)
        self.assertNotIn("openssl", unresolved_for_family(name)[0])
        # Enabling libcrypto alone leaves the absolute `/usr/bin/openssl`
        # call in the real Classic boot verifier unresolved.
        with patch(__name__ + ".composed_defconfig_text", return_value=(
                composed + "\n# BR2_PACKAGE_LIBOPENSSL_BIN is not set\n")):
            problems, is_fragment = unresolved_for_family(name)
        self.assertFalse(is_fragment)
        self.assertEqual(problems["openssl"], {"rootfs-overlay/usr/libexec/dcentos/classic-native-boot.py"})

    def test_every_family_resolves_every_unguarded_command(self):
        failures = []
        advisory = []
        for defconfig in sorted(CONFIGS_DIR.glob("dcentos_*_defconfig")):
            problems, is_fragment = unresolved_for_family(defconfig.name)
            if not problems:
                continue
            rendered = "; ".join(
                f"{command} <- {sorted(files)[:3]}" for command, files in sorted(problems.items())
            )
            if is_fragment:
                advisory.append(f"{defconfig.name}: {rendered}")
            else:
                failures.append(f"{defconfig.name}: {rendered}")
        self.assertEqual(
            failures, [],
            "shipped scripts use commands no image component provides "
            "(applet-coverage defects):\n" + "\n".join(failures),
        )

    def test_every_family_provides_required_shell_features(self):
        failures = []
        for defconfig in sorted(CONFIGS_DIR.glob("dcentos_*_defconfig")):
            problems = missing_features_for_family(defconfig.name)
            if problems:
                failures.append(f"{defconfig.name}: " + "; ".join(
                    f"{symbol} <- {sorted(paths)[:3]}" for symbol, paths in sorted(problems.items())
                ))
        self.assertEqual(failures, [],
                         "shipped shell options lack positive effective BusyBox feature support:\n" +
                         "\n".join(failures))

    def test_stat_applet_reaches_every_default_config_family(self):
        """The D1 pin: mutation-policy + friends need `stat`, default busybox
        ships it OFF, so every family without a full busybox.config must wire
        the shared stat fragment."""
        for defconfig in sorted(CONFIGS_DIR.glob("dcentos_*_defconfig")):
            applets, _, is_fragment, _, _ = family_model(defconfig.name)
            if is_fragment:
                continue  # fragment families list applets explicitly or take defaults
            self.assertIn(
                "stat", applets,
                f"{defconfig.name}: busybox `stat` not enabled but the shared "
                "common/amlogic overlays ship stat-consuming fail-closed helpers "
                "(mutation-policy.sh, dcentrald-deploy-recovery.sh, ...)",
            )

    def test_stat_fragment_is_wired_into_amlogic_common_and_bb(self):
        wiring = {
            "dcentos_am3_aml_common.fragment": "board/common/busybox-stat.fragment",
            "dcentos_am3_bb_defconfig": "board/common/busybox-stat.fragment",
            "dcentos_am3_bb_s19jpro_defconfig": "board/common/busybox-stat.fragment",
        }
        for filename, fragment in wiring.items():
            text = (CONFIGS_DIR / filename).read_text(encoding="utf-8")
            self.assertIn(
                fragment, text,
                f"{filename} no longer wires {fragment} — the D1 fix regressed",
            )

    def test_fragment_families_do_not_use_default_off_applets(self):
        """Fragment-mode families get the exact check for the pinned
        default-OFF applet set (ntpd today)."""
        for defconfig in sorted(CONFIGS_DIR.glob("dcentos_*_defconfig")):
            problems, is_fragment = unresolved_for_family(defconfig.name)
            if is_fragment:
                self.assertEqual(
                    problems, {},
                    f"{defconfig.name} (fragment busybox config) uses a "
                    "default-OFF applet without enabling it: {problems}",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
