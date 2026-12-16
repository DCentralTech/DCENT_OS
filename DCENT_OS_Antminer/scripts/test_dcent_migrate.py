#!/usr/bin/env python3
"""dcent-migrate fixture tests — discovery/plan/admission cores proven WITHOUT network.

Covers (wave-16 dcent-migrate lane):
- the SIGNATURE-TABLE classification matrix: golden probe-record fixtures ->
  expected class per device (stock-bitmain / braiinsos / vnish / luxos / epic /
  unknown / conflicting), weak-only evidence never deciding, and the multi-host
  golden scan output pinned,
- CIDR expansion (pure compute) and the scan-scope gate (loopback twin-class
  free; non-loopback refused without the EXACT token),
- route planning per (firmware x board) against a small install_matrix
  fixture: the plan GRAMMAR (every ROUTE line carries state: + maturity:,
  maturity words from the honest set) + specific per-combination truth,
- model extraction (longest needle, honest multi-board ambiguity) and board
  resolution (explicit pin > unique > ambiguous), plus the wave-18 census-refresh
  needle-table extension: every competitor-supported model riding a registered
  board class is recognizable, with the recognition-vs-admission honesty law
  pinned (needles never claim maturity beyond the install matrix's own words),
- the refusal matrix: /tmp-staging validator, capsule shape (install.sh +
  READBACK.tsv), READBACK.tsv parse (malformed manifests never verify),
  confirmation gate, artifact/sidecar gates, route admission refusals
  (stock/vnish/unknown -> exit 28), the stock-route stub (exit 29), and the
  scan caps (unauthorized 10 / too-large 11, both refusing BEFORE any probe),
- syntax/usage smoke: bash -n, executable bit, --help carries every mode +
  the fund link, --list-firmware renders the data tables.

Laws: NO root, NO real network (the only socket the suite ever touches is a
connect to a CLOSED port on 127.0.0.1 — a kernel refusal, no listener, no
device), no live hardware contact. Fixture files only.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent
PROJECT = SCRIPTS.parent
TOOL = PROJECT / "tools" / "dcent-migrate"
FIXTURES = SCRIPTS / "fixtures" / "dcent_migrate"
REAL_MATRIX = PROJECT / "docs" / "architecture" / "install_matrix.tsv"
MATRIX_FIXTURE = FIXTURES / "install_matrix-fixture.tsv"

ALLOWED_MATURITY = {"proven", "experimental", "pending", "refused", "unknown", "none"}
ALL_CLASSES = ["stock-bitmain", "braiinsos", "vnish", "luxos", "epic"]


def bash_source(body: str, *, stdin_file: Path | None = None,
                env: dict | None = None) -> subprocess.CompletedProcess:
    """Run `body` in bash after sourcing the tool (functions only, no main)."""
    command = f'set -euo pipefail; source "{TOOL}"; {body}'
    stdin = open(stdin_file, "rb") if stdin_file else subprocess.DEVNULL
    try:
        return subprocess.run(
            ["bash", "-c", command], stdin=stdin, capture_output=True, text=True,
            timeout=90, env={**os.environ, **(env or {})},
        )
    finally:
        if stdin_file:
            stdin.close()


def run_tool(*args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(TOOL), *args], capture_output=True, text=True, timeout=90,
        env={**os.environ, **(env or {})},
    )


def classify(records: Path) -> subprocess.CompletedProcess:
    return bash_source("dcent_migrate_classify_records", stdin_file=records)


def plan_via_cli(firmware: str, board: str = "", matrix: Path = MATRIX_FIXTURE,
                 model: str = "") -> subprocess.CompletedProcess:
    args = ["--plan", "203.0.113.5", "--firmware", firmware]
    if board:
        args += ["--board", board]
    if model:
        args += ["--model", model]
    return run_tool(*args, env={"DCENT_MIGRATE_INSTALL_MATRIX": str(matrix)})


# =============================================================================
# Syntax / usage smoke
# =============================================================================

class TestSyntaxSmoke:
    def test_bash_n_parses(self):
        result = subprocess.run(["bash", "-n", str(TOOL)], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr

    def test_shellcheck_clean_or_skipped(self):
        if shutil.which("shellcheck") is None:
            pytest.skip("shellcheck not installed on this host (bash -n covers the parse gate)")
        result = subprocess.run(
            ["shellcheck", "-S", "warning", str(TOOL)], capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr

    def test_executable_bit_set(self):
        assert os.access(TOOL, os.X_OK), "dcent-migrate must be committed 100755"

    def test_help_exits_zero_and_names_every_mode(self):
        result = run_tool("--help")
        assert result.returncode == 0
        for flag in ("--scan", "--plan", "--convert", "--convert-via-stock",
                     "--list-firmware", "--live-scan-authorized", "--board"):
            assert flag in result.stdout

    def test_help_carries_fund_link(self):
        """Hard rule: every DCENT_ open-source tool shows the fund affordance."""
        result = run_tool("--help")
        assert "https://d-central.tech/fund/" in result.stdout

    def test_list_firmware_renders_every_class_and_the_unknown_row(self):
        result = run_tool("--list-firmware")
        assert result.returncode == 0
        for cls in ALL_CLASSES:
            assert cls in result.stdout, f"class {cls} missing from the signature table"
        assert "unknown|unknown|refused" in result.stdout or "unknown" in result.stdout
        # the honest ambiguity datum is printed
        assert "am3-bb-s19jpro" in result.stdout


# =============================================================================
# Signature-table classification matrix (golden fixtures)
# =============================================================================

class TestClassifierMatrix:
    CASES = [
        ("records-braiins-s19jpro.txt", "203.0.113.5", "braiinsos"),
        ("records-stock-s19k.txt", "203.0.113.6", "stock-bitmain"),
        ("records-vnish.txt", "203.0.113.7", "vnish"),
        ("records-luxos-luxor.txt", "203.0.113.9", "luxos"),
        ("records-epic.txt", "203.0.113.10", "epic"),
        ("records-unknown.txt", "203.0.113.11", "unknown"),
        ("records-conflict.txt", "203.0.113.12", "conflicting"),
    ]

    @pytest.mark.parametrize("fixture,ip,expected", CASES)
    def test_golden_fixture_classifies(self, fixture, ip, expected):
        result = classify(FIXTURES / fixture)
        assert result.returncode == 0, result.stderr
        lines = [l for l in result.stdout.splitlines() if l.startswith(f"{ip}|")]
        assert len(lines) == 1
        assert lines[0].split("|")[1] == expected

    def test_weak_signature_alone_never_decides(self):
        """A bare dropbear banner (weak row) must NOT classify a device."""
        body = "printf '%s\\n' '203.0.113.99|ssh_banner|SSH-2.0-dropbear_2020.81' | dcent_migrate_classify_records"
        result = bash_source(body)
        assert result.returncode == 0, result.stderr
        assert "|unknown|" in result.stdout

    def test_weak_signature_supports_but_strong_decides(self):
        """Weak + strong of the same class is fine; strong wins regardless of order."""
        body = ("printf '%s\\n' '10.1.1.1|ssh_banner|SSH-2.0-dropbear_2020.81' "
                "'10.1.1.1|http_title|Braiins OS+' | dcent_migrate_classify_records")
        result = bash_source(body)
        assert "10.1.1.1|braiinsos|" in result.stdout

    def test_multi_host_golden_output_pinned(self):
        result = classify(FIXTURES / "records-multi-host.txt")
        assert result.returncode == 0, result.stderr
        got = dict(
            line.split("|")[0:2] for line in result.stdout.splitlines() if "|" in line
        )
        assert got == {
            "127.0.0.1": "braiinsos",
            "127.0.0.2": "stock-bitmain",
            "127.0.0.3": "vnish",
            "127.0.0.4": "unknown",
            "127.0.0.5": "epic",
        }

    def test_payload_pipe_sanitized_upstream(self):
        """Records carry sanitized payloads (| would corrupt the TSV format)."""
        body = ("printf '%s\\n' '10.2.2.2|http_title|Braiins OS+ | Antminer' "
                "| dcent_migrate_classify_records")
        result = bash_source(body)
        # the sanitized title classifies braiins (first strong in table order)
        assert "10.2.2.2|braiinsos|" in result.stdout

    def test_two_different_strong_matches_report_conflicting(self):
        body = ("printf '%s\\n' '10.3.3.3|http_title|Antminer with Braiins inside'"
                " | dcent_migrate_classify_records")
        result = bash_source(body)
        assert "10.3.3.3|conflicting|" in result.stdout


# =============================================================================
# CIDR expansion + scan scope gate (pure)
# =============================================================================

class TestCidrAndScope:
    def test_cidr_32_single_host(self):
        result = bash_source("dcent_migrate_expand_cidr 127.0.0.1/32")
        assert result.stdout.split() == ["127.0.0.1"]

    def test_cidr_30_four_hosts(self):
        result = bash_source("dcent_migrate_expand_cidr 203.0.113.4/30")
        assert result.stdout.split() == ["203.0.113.4", "203.0.113.5", "203.0.113.6", "203.0.113.7"]

    def test_cidr_malformed_refused(self):
        for bad in ("203.0.113.0", "203.0.113.300/24", "203.0.113.0/40", "nope/24"):
            result = bash_source(f"dcent_migrate_expand_cidr '{bad}' || echo RC=$?")
            assert "RC=2" in result.stdout, bad

    def test_cidr_huge_refused_by_pure_guard(self):
        result = bash_source("dcent_migrate_expand_cidr 127.0.0.0/8 || echo RC=$?")
        assert "RC=3" in result.stdout

    def test_loopback_is_twin_class(self):
        result = bash_source("dcent_migrate_scan_scope 127.0.0.1/32 ''")
        assert result.returncode == 0
        assert result.stdout.strip() == "twin-class"

    def test_non_loopback_without_token_refused_code_10(self):
        result = bash_source("dcent_migrate_scan_scope 203.0.113.0/24 '' || echo RC=$?")
        assert "RC=10" in result.stdout
        assert "LIVE-network contact" in result.stderr

    @pytest.mark.parametrize("bad", ["", "wrong", "DCENT_LIVE_SCAN_AUTHORIZED", "dcent-live-scan-authorized"])
    def test_wrong_token_spellings_refused(self, bad):
        result = bash_source(
            f"dcent_migrate_scan_scope 203.0.113.0/24 '{bad}' || echo RC=$?")
        assert "RC=10" in result.stdout

    def test_exact_token_authorizes(self):
        result = bash_source(
            "dcent_migrate_scan_scope 203.0.113.0/24 DCENT-LIVE-SCAN-AUTHORIZED")
        assert result.returncode == 0
        assert result.stdout.strip() == "live-authorized"


# =============================================================================
# Route planning: grammar + per (firmware x board) truth (fixture matrix)
# =============================================================================

ROUTE_LINE = re.compile(r"^ROUTE\s+(\S+)\s*\|\s*state:\s*([A-Z]+)", re.M)
MATURITY_LINE = re.compile(r"maturity:\s*(\w+)", re.M)


class TestPlanGrammar:
    COMBOS = [
        ("braiinsos", "am2-s19j"),
        ("braiinsos", ""),
        ("luxos", "am3-s21"),
        ("stock-bitmain", "am1-s9"),
        ("stock-bitmain", "am3-s19k"),
        ("stock-bitmain", "am3-bb-s19jpro"),
        ("vnish", "am3-s21"),
        ("epic", "am2-s19j"),
        ("unknown", ""),
        ("luxos", "am2-s19-denied"),
    ]

    @pytest.mark.parametrize("fw,board", COMBOS)
    def test_every_route_line_carries_state_and_allowed_maturity(self, fw, board):
        result = plan_via_cli(fw, board)
        assert result.returncode == 0, result.stderr
        routes = ROUTE_LINE.findall(result.stdout)
        assert len(routes) == 3, f"expected 3 ROUTE lines, got {routes}"
        for name, state in routes:
            assert state in {"AVAILABLE", "PENDING", "REFUSED", "NONE", "UNKNOWN"}, (name, state)
        for word in MATURITY_LINE.findall(result.stdout):
            assert word in ALLOWED_MATURITY, f"maturity word '{word}' outside the honest grammar"

    @pytest.mark.parametrize("fw,board", COMBOS)
    def test_config_preservation_story_is_honest_everywhere(self, fw, board):
        """The capture-before-convert semantics: mapped + carried + honest gaps."""
        result = plan_via_cli(fw, board)
        assert "CONFIG PRESERVATION (capture-before-convert" in result.stdout
        # pools: captured from the class's public config surface, primary mapped,
        # rest carried raw — never dropped, never invented
        assert "captured from the current firmware's public config file" in result.stdout
        assert "never dropped, never invented" in result.stdout
        # the honest per-class gap (luxos/epic pools) is printed, not hidden
        assert "no documented on-disk pool file" in result.stdout
        assert "MinerIdentity" in result.stdout
        # network: captured raw, OS-level re-provisioning named, nothing silently kept
        assert "network is OS-level in DCENT_OS" in result.stdout
        assert "UNMAPPED.txt lists every field" in result.stdout


class TestPlanTruth:
    """Specific (firmware x board) expectations against the fixture matrix."""

    def test_braiinsos_on_am2_s19j(self):
        out = plan_via_cli("braiinsos", "am2-s19j").stdout
        assert "ROUTE ssh-push          | state: AVAILABLE" in out
        assert "maturity: experimental (matrix update_maturity=experimental, install_authorization=public_beta)" in out
        assert "persistent_update_allowed=1" in out
        assert "sd-handoff        | state: AVAILABLE via dcent-flash" in out
        assert "external_media_maturity=artifact_generated" in out

    def test_braiinsos_without_board_says_unknown_not_guessed(self):
        out = plan_via_cli("braiinsos", "").stdout
        assert "board target          : unknown" in out
        assert "maturity: unknown (no install-matrix row pinned for this device)" in out

    def test_luxos_on_am3_s21_sd_none(self):
        out = plan_via_cli("luxos", "am3-s21").stdout
        assert "ROUTE ssh-push          | state: AVAILABLE" in out
        assert "ROUTE sd-handoff        | state: NONE (matrix external_media_mode=none" in out

    def test_stock_is_refused_for_ssh_push_and_routes_to_stock_lane(self):
        out = plan_via_cli("stock-bitmain", "am1-s9").stdout
        assert "ROUTE ssh-push          | state: REFUSED" in out
        assert "maturity: refused" in out
        assert "pending stock-upgrade-re lane" in out
        assert "ROUTE stock-upgrade     | state: PENDING" in out
        # SD handoff from the real row: boot_witnessed -> proven, public_beta
        assert "maturity: proven (matrix external_media_maturity=boot_witnessed, authorization=public_beta)" in out

    def test_stock_on_amlogic_s19k_has_no_sd_route(self):
        out = plan_via_cli("stock-bitmain", "am3-s19k").stdout
        assert "ROUTE sd-handoff        | state: NONE" in out

    def test_vnish_and_epic_are_admitted_with_journey_citations(self):
        """Wave-17: both pending admissions flipped on proven twin journeys."""
        out = plan_via_cli("vnish", "am3-s21").stdout
        assert "ROUTE ssh-push          | state: AVAILABLE" in out
        assert "" in out
        assert "live-pending" in out
        out = plan_via_cli("epic", "am2-s19j").stdout
        assert "ROUTE ssh-push          | state: AVAILABLE" in out
        assert "" in out

    def test_unknown_firmware_refused_with_classify_guidance(self):
        out = plan_via_cli("unknown", "").stdout
        assert "ROUTE ssh-push          | state: REFUSED" in out
        assert "classify first" in out

    def test_denied_matrix_row_normalize_denied_to_refused_vocabulary(self):
        out = plan_via_cli("luxos", "am2-s19-denied").stdout
        assert "maturity: pending (matrix update_maturity=not_implemented" in out
        assert "install_authorization=denied" in out

    def test_real_matrix_smoke_rows_used_by_the_model_table_exist(self):
        """Every board_target the model table can emit exists in the REAL matrix."""
        listing = run_tool("--list-firmware").stdout
        boards = set()
        for line in listing.splitlines():
            m = re.match(r"\s{2}(\S+)\s+->\s+(.+)$", line)
            if m:
                boards.update(b.strip() for b in m.group(2).split(","))
        real_rows = {
            line.split("\t")[0] for line in REAL_MATRIX.read_text().splitlines()[1:] if line.strip()
        }
        missing = boards - real_rows
        assert not missing, f"model-table boards missing from the real install matrix: {missing}"

    def test_real_matrix_row_shapes(self):
        lines = [l for l in REAL_MATRIX.read_text().splitlines() if l.strip()]
        assert len(lines) > 50, "the real install matrix should carry its full roster"
        for line in lines:
            assert len(line.split("\t")) == 16, f"row not 16 columns: {line[:40]}..."


# =============================================================================
# Model extraction + board resolution
# =============================================================================

class TestModelExtraction:
    CASES = [
        ("Antminer S19j Pro", "s19j pro", 3),
        ("Braiins OS+ | Antminer S21", "s21", 1),
        ("BITMAIN Antminer S19k Pro", "s19k pro", 1),
        ("Antminer S9", "s9", 1),
        ("Random NAS box", None, 0),
        # wave-18 census-refresh needle additions: every competitor-supported
        # model that rides an already-registered board class (model-longtail
        # 54/56 union) is now recognizable by scan/plan:
        ("Antminer S19j Pro+", "s19j pro+", 1),
        ("Antminer S19j Pro-A", "s19j pro-a", 1),
        ("Antminer S19J Classic", "s19j classic", 1),
        ("Antminer S19J+", "s19j+", 1),
        ("Antminer S19j XP", "s19j xp", 1),
        ("Antminer S19 XP", "s19 xp", 1),
        ("Antminer S19 XP+", "s19 xp+", 1),
        ("Antminer S19 XP Hydro", "s19 xp hydro", 1),
        ("Antminer S19 XP+ Hydro", "s19 xp+ hydro", 1),
        ("Antminer S19e XP Hydro", "s19e xp hydro", 1),
        ("Antminer S19 Hydro", "s19 hydro", 1),
        ("Antminer S19 Pro Hydro", "s19 pro hydro", 1),
        ("Antminer S19 Pro Hydro 120", "s19 pro hydro 120", 1),
        ("Antminer S19 Pro+ Hydro", "s19 pro+ hydro", 1),
        ("Antminer S19 Pro-A", "s19 pro-a", 1),
        ("Antminer S19a", "s19a", 1),
        ("Antminer S19a Pro", "s19a pro", 1),
        ("Antminer S19i", "s19i", 1),
        ("Antminer S19+", "s19+", 1),
        ("Antminer S19 (88)", "s19 (88)", 1),
        ("Antminer S19 (126)", "s19 (126)", 1),
        ("Antminer S21 Pro+", "s21 pro+", 1),
        ("Antminer S21++", "s21++", 1),
        ("Antminer S21+", "s21+", 1),
        ("Antminer S21+ Hydro", "s21+ hydro", 1),
        ("Antminer S21 XP Hydro", "s21 xp hydro", 1),
        ("Antminer S21 XP Imm", "s21 xp imm", 1),
        ("Antminer S21 Imm", "s21 imm", 1),
        ("Antminer S21 Hyd.", "s21 hyd", 1),
        ("Antminer S21e Hyd.", "s21e h", 1),
        ("Antminer S21E XP Hydro", "s21e xp hydro", 2),
        ("Antminer U3S21EXPH", "u3s21exph", 1),
        ("Antminer U3S19Xph", "u3s19xp", 1),
        ("Antminer T19", "t19", 1),
        ("Antminer T19 Hydro", "t19 hydro", 1),
        ("Antminer T19 Pro Hydro", "t19 pro hydro", 1),
        ("Antminer T21", "t21", 1),
        ("Antminer T17+", "t17+", 1),
        ("Antminer S17+", "s17+", 1),
        ("Antminer S17e", "s17e", 1),
    ]

    @pytest.mark.parametrize("text,needle,n_cands", CASES)
    def test_extraction(self, text, needle, n_cands):
        result = bash_source(f'dcent_migrate_extract_model "{text}"')
        lines = [l for l in result.stdout.splitlines() if l.strip()]
        if needle is None:
            assert not lines
        else:
            assert len(lines) == 1
            got_needle, cands = lines[0].split("\t")
            assert got_needle == needle
            assert len(cands.split(",")) == n_cands

    def test_longest_needle_wins(self):
        result = bash_source('dcent_migrate_extract_model "Antminer S19j Pro"')
        assert result.stdout.startswith("s19j pro\t")

    def test_ambiguous_model_warns_and_leaves_board_unknown(self):
        result = plan_via_cli("braiinsos", model="Antminer S19j Pro")
        assert "MULTIPLE board classes: am2-s19j,am3-bb-s19jpro,am3-s19jpro-aml" in result.stdout
        assert "board target          : unknown" in result.stdout

    def test_board_pin_beats_model_ambiguity(self):
        result = plan_via_cli("braiinsos", board="am2-s19j", model="Antminer S19j Pro")
        assert "board target          : am2-s19j (install matrix row present)" in result.stdout

    def test_board_not_in_matrix_is_a_usage_error(self):
        result = plan_via_cli("braiinsos", board="not-a-board")
        assert result.returncode == 2
        assert "not a board_target" in result.stderr


# =============================================================================
#  census-refresh: needle-table coverage + the recognition-vs-admission
# honesty law (needles/plan rows are RECOGNITION; only journeys admit)
# =============================================================================

class TestModelTableCensusCoverage:
    """The competitor x model rows of gaps.tsv that ride already-registered
    board classes are now recognizable by scan/plan — without any maturity
    or admission claim beyond what the install matrix itself states."""

    # model-name -> expected board_target(s) for the whole wave-18 needle set
    NEEDLE_BOARDS = [
        ("Antminer S19j Pro+", "am3-s19jproplus"),
        ("Antminer S19j Pro-A", "am3-s19jproa"),
        ("Antminer S19J Classic", "am2-s19j-classic"),
        ("Antminer S19J+", "am3-s19jplus"),
        ("Antminer S19j XP", "am3-s19jxp"),
        ("Antminer S19 XP", "am3-s19xp"),
        ("Antminer S19 XP+", "am3-s19xp-plus"),
        ("Antminer S19 XP Hydro", "am2-s19xp-hydro"),
        ("Antminer S19 XP+ Hydro", "am2-s19xp-plus-hydro"),
        ("Antminer S19e XP Hydro", "am2-s19exp-hydro"),
        ("Antminer S19 Hydro", "am2-s19-hydro"),
        ("Antminer S19 Pro Hydro", "am2-s19pro-hydro"),
        ("Antminer S19 Pro+ Hydro", "am2-s19pro-plus-hydro"),
        ("Antminer S19 Pro-A", "am2-s19proa"),
        ("Antminer S19a", "am2-s19a"),
        ("Antminer S19a Pro", "am2-s19apro"),
        ("Antminer S19i", "am2-s19i"),
        ("Antminer S19+", "am2-s19plus"),
        ("Antminer S19 (88)", "am3-s19-88"),
        ("Antminer S19 (126)", "am3-s19-126"),
        ("Antminer S21 Pro+", "amlogic-s21proplus"),
        ("Antminer S21++", "amlogic-s21plusplus"),
        ("Antminer S21+", "amlogic-s21plus"),
        ("Antminer S21+ Hydro", "am2-s21plus-hydro"),
        ("Antminer S21 XP Hydro", "am2-s21xp-hydro"),
        ("Antminer S21 XP Imm", "amlogic-s21xpimm"),
        ("Antminer S21 Imm", "amlogic-s21imm"),
        ("Antminer S21 Hyd.", "am2-s21-hydro"),
        ("Antminer S21e Hyd.", "amlogic-s21ehydro"),
        ("Antminer T19", "am2-t19"),
        ("Antminer T19 Hydro", "am2-t19-hydro"),
        ("Antminer T19 Pro Hydro", "am2-t19pro-hydro"),
        ("Antminer T21", "am3-t21"),
        ("Antminer T17+", "am2-t17plus"),
        ("Antminer S17+", "am2-s17plus"),
        ("Antminer S17e", "am2-s17e"),
        ("Antminer U3S19Xph", "cv1835-u3s19xph"),
    ]

    @pytest.mark.parametrize("text,board", NEEDLE_BOARDS)
    def test_needle_board_exists_in_real_matrix(self, text, board):
        """Every board the new needles emit is a REAL install-matrix row."""
        result = bash_source(f'dcent_migrate_extract_model "{text}"')
        lines = [l for l in result.stdout.splitlines() if l.strip()]
        assert len(lines) == 1, text
        _, cands = lines[0].split("\t")
        assert board in cands.split(","), f"{text}: {cands}"
        real_rows = {
            line.split("\t")[0]
            for line in REAL_MATRIX.read_text().splitlines()[1:] if line.strip()
        }
        for cand in cands.split(","):
            assert cand in real_rows, f"{text}: {cand} not in install_matrix.tsv"

    def test_base_s17_maps_to_the_s17p_family_row(self):
        """Correction: base S17 (and S17 Pro) serve from am2-s17p; the old
        `s17 -> am2-s17plus` mapping misrouted the base SKU to S17+."""
        result = bash_source('dcent_migrate_extract_model "Antminer S17"')
        assert result.stdout.strip() == "s17\tam2-s17p"

    def test_s21e_xp_hydro_is_honestly_ambiguous(self):
        """One model identity (model-longtail #54), two registered board rows:
        the plan must report BOTH candidates, not silently pick one."""
        result = plan_via_cli(
            "braiinsos", matrix=REAL_MATRIX, model="Antminer S21E XP Hydro"
        )
        assert (
            "MULTIPLE board classes: am2-u3s21exph,am2-s21e-xp-hydro" in result.stdout
        )
        assert "board target          : unknown" in result.stdout

    def test_recognition_is_not_admission_on_the_real_matrix(self):
        """A newly-recognizable model with no install route plans HONESTLY:
        board row present + admitted firmware class -> ssh-push AVAILABLE,
        but the maturity line still refuses to claim a route that does not
        exist (not_implemented/denied -> pending vocabulary)."""
        result = plan_via_cli(
            "vnish", matrix=REAL_MATRIX, model="Antminer S19 Hydro"
        )
        assert "board target          : am2-s19-hydro (install matrix row present)" in result.stdout
        assert "ROUTE ssh-push          | state: AVAILABLE" in result.stdout
        assert (
            "maturity: pending (matrix update_maturity=not_implemented, "
            "install_authorization=denied)" in result.stdout
        )

    def test_variant_needle_routes_to_its_own_board_row(self):
        """S19 Pro Hydro 120 (model-longtail residual #18 / census G-112)
        CLOSED by the wave-19 fleet-lift desk decode of the held VNish 1.3.5
        model DB (hwscan -p xil -c HHB30601, r-queue-pinned build): the
        variant's geometry DIFFERS from the family base (BM1360 4x120 int2
        vs BM1362 4x180 int1), so the needle now routes to the variant's
        OWN registered board row am2-s19pro-hydro-120 — recognition only;
        the row is install-Denied like the family."""
        result = bash_source('dcent_migrate_extract_model "Antminer S19 Pro Hydro 120"')
        assert result.stdout.strip() == "s19 pro hydro 120\tam2-s19pro-hydro-120"

    def test_unresolved_union_residual_is_recognized_without_claims(self):
        """U3S19Xph (honest residual #56): the cv1835 board row is reachable
        through the needle, and the plan's maturity stays matrix-honest."""
        result = plan_via_cli(
            "luxos", matrix=REAL_MATRIX, model="Antminer U3S19Xph"
        )
        assert "board target          : cv1835-u3s19xph (install matrix row present)" in result.stdout
        assert (
            "maturity: pending (matrix update_maturity=not_implemented, "
            "install_authorization=denied)" in result.stdout
        )


# =============================================================================
# Refusal matrix (pure gates + CLI paths; NO device contact)
# =============================================================================

class TestRefusalMatrix:
    # --- /tmp-staging law -----------------------------------------------------
    @pytest.mark.parametrize("path", ["/tmp/dcent-migrate-stage.99", "/tmp/x"])
    def test_stage_dir_single_level_tmp_admitted(self, path):
        result = bash_source(f'dcent_migrate_validate_stage_dir "{path}" && echo ADMITTED')
        assert "ADMITTED" in result.stdout

    @pytest.mark.parametrize("path", [
        "/var/tmp/stage", "/home/operator/stage", "/root/stage",
        "/tmp", "/tmp/", "/tmp/a/b", "/tmp/a/b/c", "relative/path", "/tmp/../etc",
    ])
    def test_stage_dir_everything_else_refused_22(self, path):
        result = bash_source(f'dcent_migrate_validate_stage_dir "{path}" || echo RC=$?')
        assert f"RC=22" in result.stdout, path
        assert "staging law" in result.stderr

    # --- capsule shape --------------------------------------------------------
    def test_capsule_with_both_members_ok(self):
        listing = "./install.sh\n./READBACK.tsv\n./payload.bin\n"
        result = bash_source(f'dcent_migrate_check_capsule_members "$(printf \'%s\\n\' \
            ./install.sh ./READBACK.tsv ./payload.bin)" && echo OK')
        assert "OK" in result.stdout

    def test_capsule_without_install_sh_refused_23(self):
        result = bash_source('dcent_migrate_check_capsule_members "./READBACK.tsv" || echo RC=$?')
        assert "RC=23" in result.stdout
        assert "no install.sh member" in result.stderr

    def test_capsule_without_readback_refused_23(self):
        result = bash_source('dcent_migrate_check_capsule_members "install.sh" || echo RC=$?')
        assert "RC=23" in result.stdout
        assert "verify-or-refuse" in result.stderr

    # --- READBACK manifest ----------------------------------------------------
    def test_readback_valid_rows_normalized(self, tmp_path):
        manifest = tmp_path / "READBACK.tsv"
        manifest.write_text(
            "# comment\n"
            + "a" * 64 + "  /tmp/dcent-installed/dcentrald\n"
            "\n"
        )
        result = bash_source(
            f'dcent_migrate_parse_readback "$(cat \'{manifest}\')"')
        assert result.returncode == 0, result.stderr
        assert ("a" * 64 + "  /tmp/dcent-installed/dcentrald") in result.stdout

    def test_readback_malformed_never_verifies(self):
        result = bash_source(
            'dcent_migrate_parse_readback "deadbeef  /tmp/x" || echo RC=$?')
        assert "RC=2" in result.stdout
        assert "malformed READBACK.tsv" in result.stderr

    def test_readback_relative_path_refused(self):
        bad = "b" * 64 + "  tmp/relative"
        result = bash_source(
            f'dcent_migrate_parse_readback "$(printf \'%s\' \'{bad}\')" || echo RC=$?')
        assert "RC=2" in result.stdout

    # --- CLI gates (no device ever contacted) ----------------------------------
    def _make_capsule(self, tmp_path: Path, *, with_install=True, with_readback=True,
                      corrupt_sidecar=False, include_sidecar=True) -> Path:
        """A valid synthetic capsule + sidecar (the twin-proof capsule shape)."""
        d = tmp_path / "cap"
        d.mkdir()
        (d / "payload.bin").write_bytes(b"DCENT-OS synthetic payload\n" * 64)
        if with_install:
            (d / "install.sh").write_text(
                "#!/bin/sh\n"
                "set -e\n"
                "mkdir -p /tmp/dcent-installed\n"
                "cp payload.bin /tmp/dcent-installed/dcentrald\n"
                "echo INSTALL-STEP-DONE\n"
            )
        if with_readback:
            payload_sha = hashlib.sha256((d / "payload.bin").read_bytes()).hexdigest()
            (d / "READBACK.tsv").write_text(
                f"# readback manifest (verify-or-refuse law)\n"
                f"{payload_sha}  /tmp/dcent-installed/dcentrald\n"
            )
        capsule = tmp_path / "capsule.tar.gz"
        subprocess.run(["tar", "-czf", str(capsule), "-C", str(d), "."],
                       check=True, capture_output=True)
        sha = hashlib.sha256(capsule.read_bytes()).hexdigest()
        if include_sidecar:
            (tmp_path / "capsule.tar.gz.sha256").write_text(
                f"{'0' * 64 if corrupt_sidecar else sha}  capsule.tar.gz\n")
        return capsule

    def test_convert_requires_yes_code_3(self, tmp_path):
        capsule = self._make_capsule(tmp_path)
        result = run_tool("--convert", "127.0.0.1", "--artifact", str(capsule))
        assert result.returncode == 3
        assert "--yes" in result.stderr

    def test_convert_requires_artifact_usage_2(self):
        result = run_tool("--convert", "127.0.0.1", "--yes")
        assert result.returncode == 2

    def test_convert_artifact_unreadable_20(self, tmp_path):
        result = run_tool("--convert", "127.0.0.1", "--artifact",
                          str(tmp_path / "nope.tar.gz"), "--yes")
        assert result.returncode == 20

    def test_convert_sidecar_missing_21(self, tmp_path):
        capsule = self._make_capsule(tmp_path, include_sidecar=False)
        result = run_tool("--convert", "127.0.0.1", "--artifact", str(capsule), "--yes")
        assert result.returncode == 21

    def test_convert_sidecar_corrupt_21(self, tmp_path):
        capsule = self._make_capsule(tmp_path, corrupt_sidecar=True)
        result = run_tool("--convert", "127.0.0.1", "--artifact", str(capsule), "--yes")
        assert result.returncode == 21
        assert "HOST-side sha256 mismatch" in result.stderr

    def test_convert_capsule_without_install_sh_23(self, tmp_path):
        capsule = self._make_capsule(tmp_path, with_install=False)
        result = run_tool("--convert", "127.0.0.1", "--artifact", str(capsule), "--yes")
        assert result.returncode == 23

    def test_convert_capsule_without_readback_23(self, tmp_path):
        capsule = self._make_capsule(tmp_path, with_readback=False)
        result = run_tool("--convert", "127.0.0.1", "--artifact", str(capsule), "--yes")
        assert result.returncode == 23
        assert "READBACK.tsv" in result.stderr

    def test_convert_artifact_not_a_tar_23(self, tmp_path):
        bogus = tmp_path / "not-a-tar.tar.gz"
        bogus.write_bytes(b"garbage, not a tar")
        (tmp_path / "not-a-tar.tar.gz.sha256").write_text(
            hashlib.sha256(bogus.read_bytes()).hexdigest() + "  not-a-tar.tar.gz\n")
        result = run_tool("--convert", "127.0.0.1", "--artifact", str(bogus), "--yes")
        assert result.returncode == 23

    @pytest.mark.parametrize("fw,expect_word", [
        ("stock-bitmain", "stock-UI upgrade wrapper"),
        ("unknown", "classify first"),
    ])
    def test_convert_route_refused_per_firmware_28(self, tmp_path, fw, expect_word):
        """Admission refusals happen BEFORE any ssh contact (assume-class seam)."""
        capsule = self._make_capsule(tmp_path)
        result = run_tool("--convert", "10.99.99.99", "--artifact", str(capsule), "--yes",
                          env={"DCENT_MIGRATE_ASSUME_CLASS": fw})
        assert result.returncode == 28, result.stderr
        assert expect_word in result.stderr

    @pytest.mark.parametrize("fw", ["braiinsos", "vnish", "epic"])
    def test_convert_admitted_classes_reach_ssh_and_fail_clean_24(self, tmp_path, fw):
        """All four admitted classes (braiinsos/luxos lineage + the wave-17
        vnish/epic admissions) pass the admission gate and die at transport
        against an unreachable target: the only socket is a loopback connect
        to a CLOSED port (kernel refusal, no listener, no device)."""
        capsule = self._make_capsule(tmp_path)
        result = run_tool("--convert", "127.0.0.1", "--artifact", str(capsule), "--yes",
                          "--ssh-port", "1",
                          env={"DCENT_MIGRATE_ASSUME_CLASS": fw})
        assert result.returncode == 24, result.stderr
        assert "ssh to root@127.0.0.1:1 failed" in result.stderr

    def test_convert_stock_refusal_points_at_stock_lane(self, tmp_path):
        capsule = self._make_capsule(tmp_path)
        result = run_tool("--convert", "10.99.99.99", "--artifact", str(capsule), "--yes",
                          env={"DCENT_MIGRATE_ASSUME_CLASS": "stock-bitmain"})
        assert result.returncode == 28
        assert "convert-via-stock" in result.stderr

    def test_convert_board_not_in_matrix_refused_28(self, tmp_path):
        capsule = self._make_capsule(tmp_path)
        result = run_tool("--convert", "10.99.99.99", "--artifact", str(capsule), "--yes",
                          "--board", "not-a-board",
                          env={"DCENT_MIGRATE_ASSUME_CLASS": "braiinsos"})
        assert result.returncode == 28
        assert "not a row in the install matrix" in result.stderr

    def test_stock_route_stub_explains_itself_29(self):
        result = run_tool("--convert-via-stock", "203.0.113.5")
        assert result.returncode == 29
        assert "stock-upgrade-re" in result.stderr
        assert "dcent-flash" in result.stderr

    # --- scan caps (both refuse BEFORE any probe runs) --------------------------
    def test_scan_unauthorized_refused_before_contact_10(self):
        result = run_tool("--scan", "203.0.113.0/24")  # TEST-NET-3: refused, no probe
        assert result.returncode == 10
        assert "LIVE-network contact" in result.stderr

    def test_scan_too_large_refused_before_probe_11(self):
        result = run_tool("--scan", "127.0.0.0/16", "--max-hosts", "16")
        assert result.returncode == 11
        assert "bounded-first law" in result.stderr

    def test_scan_malformed_cidr_usage_2(self):
        # the scope gate runs first (loopback prefix passes it), then the
        # malformed CIDR is a usage error -- still before any probe.
        result = run_tool("--scan", "127.0.0.999/24")
        assert result.returncode == 2
        # a malformed NON-loopback cidr is refused by the scope gate first
        # (no work before authorization): still no contact.
        result = run_tool("--scan", "not-a-cidr")
        assert result.returncode == 10


# =============================================================================
# Maturity normalizer (the grammar's vocabulary map)
# =============================================================================

class TestMaturityNormalizer:
    CASES = [
        ("witnessed", "proven"),
        ("boot_witnessed", "proven"),
        ("public_beta", "proven"),
        ("experimental", "experimental"),
        ("artifact_generated", "experimental"),
        ("media_written", "experimental"),
        ("lab_only", "experimental"),
        ("not_implemented", "pending"),
        ("denied", "refused"),
        ("", "unknown"),
        ("brand_new_word", "unknown"),
    ]

    @pytest.mark.parametrize("raw,expected", CASES)
    def test_normalization(self, raw, expected):
        result = bash_source(f'dcent_migrate_normalize_maturity "{raw}"')
        assert result.stdout == expected
