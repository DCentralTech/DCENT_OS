#!/usr/bin/env python3
"""dcent-migrate ADMISSIONS tests — wave-17 lane (MIGRATE-ADMISSIONS).

Covers the three wave-17 deliverables of the converter, all WITHOUT any
device, twin run, or live hardware:

1. PORT-SCOPED PROBING (the scan-noise fix):
   - the probe-role table as pure data (ssh banner / http GET / api listen),
     unknown ports defaulting to the zero-byte ssh read,
   - port-list validation (role suffixes preserved; malformed refused),
   - BEHAVIOR against throwaway loopback listeners the suite itself owns:
     an api-role port receives ZERO bytes, an ssh-role port receives ZERO
     bytes (a banner is read, never written), an http-role port receives
     exactly one plain GET. Loopback-only, our own sockets, no auth — the
     passive-only law pinned from the receiving side.

2. CONFIG CAPTURE / EMIT FORMAT (the conversion comfort rail):
   - the mapper over golden capture fixtures per class: vnish cgminer.conf +
     network.conf -> [pool] + [general] with every other field carried in
     UNMAPPED.txt; braiins bosminer.toml -> [pool]; epic nmconnection ->
     honest nothing-mappable artifact (no [pool] invented);
   - the import artifact is valid TOML, only daemon-allowed sections
     ([pool], [general]), values byte-equal to the captured source;
   - the ready-to-POST request body equals the import artifact;
   - corruption honesty: unparseable source, sha mismatch, and missing file
     never map or invent anything.

3. ADMISSION VERDICT PINS (the two flipped rows + the evidence join):
   - the admission table row states agree with --list-firmware, the plan
     output, and the committed twin-journey verdict files in
      (VERDICT: PASS + the
     cited dir exists) — the data, the docs and the evidence cannot drift
     apart silently.

Laws: NO root, NO real network (loopback sockets are the suite's OWN
throwaway listeners on 127.0.0.1 — no device, no twin, no auth attempts),
no live hardware contact. Fixture files only.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent
PROJECT = SCRIPTS.parent
TOOL = PROJECT / "tools" / "dcent-migrate"
FIXTURES = SCRIPTS / "fixtures" / "dcent_migrate"
EVIDENCE_ROOT = PROJECT.parents[1] / ""
REAL_MATRIX = PROJECT / "docs" / "architecture" / "install_matrix.tsv"

ALLOWED_IMPORT_SECTIONS = {"general", "pool"}


def bash_source(body: str, *, stdin_file: Path | None = None,
                env: dict | None = None) -> subprocess.CompletedProcess:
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


# =============================================================================
# 1. Port-scoped probing: the role table + validation (pure)
# =============================================================================

class TestProbeRoleTable:
    @pytest.mark.parametrize("port,role", [
        (22, "ssh"), (2222, "ssh"),
        (80, "http"), (8080, "http"), (443, "http"), (8000, "http"),
        (4028, "api"), (4029, "api"), (4030, "api"),
    ])
    def test_table_roles(self, port, role):
        result = bash_source(f"dcent_migrate_probe_role {port}")
        assert result.stdout == role

    def test_unknown_port_defaults_to_zero_byte_ssh_read(self):
        """The quiet default: an unknown port gets a banner READ (sends
        nothing) — never an HTTP GET (the noise this table prevents)."""
        result = bash_source("dcent_migrate_probe_role 18022")
        assert result.stdout == "ssh"

    def test_miner_typical_default_set(self):
        result = bash_source('printf "%s" "$DEFAULT_PORTS"')
        assert result.stdout == "22,80,4028,4029"


class TestPortListValidation:
    def test_plain_list_preserved(self):
        result = bash_source('dcent_migrate_validate_ports "22,80"')
        assert result.stdout == "22,80"

    def test_role_suffixes_preserved(self):
        result = bash_source('dcent_migrate_validate_ports "18022:ssh,18080:http,14028:api"')
        assert result.stdout == "18022:ssh,18080:http,14028:api"

    def test_empty_input_echoes_default(self):
        result = bash_source('dcent_migrate_validate_ports ""')
        assert result.stdout == "22,80,4028,4029"

    @pytest.mark.parametrize("bad", [
        "18022:ftp", "18022:", "notaport", "0", "70000", "22:ssh:extra",
    ])
    def test_malformed_refused(self, bad):
        result = bash_source(f'dcent_migrate_validate_ports "{bad}" || echo RC=$?')
        assert "RC=2" in result.stdout, bad

    def test_empty_entries_tolerated(self):
        """Trailing/double commas are harmless typos, not refusals."""
        result = bash_source('dcent_migrate_validate_ports "22,,80,"')
        assert result.stdout == "22,80"

    def test_cli_malformed_ports_is_usage_error(self):
        result = run_tool("--scan", "127.0.0.1/32", "--probe-ports", "22:ftp")
        assert result.returncode == 2
        assert "malformed port list" in result.stderr


# =============================================================================
# 1b. Port-scoped probing: BEHAVIOR against the suite's own loopback listeners
# =============================================================================

class ByteCountingListener:
    """A throwaway 127.0.0.1 TCP listener owned by the test itself. It accepts
    ONE connection, records every byte the peer sends, optionally sends a
    banner first (like an sshd), and closes. No device involved."""

    def __init__(self, *, banner: bytes = b"") -> None:
        self.banner = banner
        self.received = b""
        self.connected = threading.Event()
        self.done = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        self.sock.settimeout(10)
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        self.connected.set()
        conn.settimeout(4)
        if self.banner:
            try:
                conn.sendall(self.banner)
            except OSError:
                pass
        try:
            self.received = conn.recv(4096)
        except OSError:
            self.received = b""
        try:
            conn.close()
        except OSError:
            pass
        self.done.set()

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class TestProbeBehaviorLoopback:
    """The noise law, pinned from the RECEIVING side. The only sockets are
    the suite's own throwaway listeners on 127.0.0.1 (no device, no auth)."""

    def test_api_role_port_receives_zero_bytes(self):
        listener = ByteCountingListener()
        try:
            result = bash_source(
                f"migrate_probe_one 127.0.0.1 {listener.port}:api")
            assert result.returncode == 0
            assert listener.connected.wait(5)
            assert listener.done.wait(6)
            assert listener.received == b"", "the api-role probe MUST send zero bytes"
            assert result.stdout == ""  # no spontaneous banner was sent
        finally:
            listener.close()

    def test_ssh_role_port_receives_zero_bytes_and_reads_banner(self):
        listener = ByteCountingListener(banner=b"SSH-2.0-dropbear_2020.81\r\n")
        try:
            result = bash_source(
                f"migrate_probe_one 127.0.0.1 {listener.port}:ssh")
            assert result.returncode == 0
            assert listener.connected.wait(5)
            assert listener.done.wait(6)
            assert listener.received == b"", "the ssh-role probe MUST send zero bytes"
            # the banner the device volunteered is recorded passively
            assert "ssh_banner" in result.stdout
            assert "dropbear_2020.81" in result.stdout
        finally:
            listener.close()

    def test_http_role_port_receives_exactly_one_get(self):
        listener = ByteCountingListener()
        try:
            result = bash_source(
                f"migrate_probe_one 127.0.0.1 {listener.port}:http")
            assert result.returncode == 0
            assert listener.done.wait(6)
            assert listener.received.startswith(b"GET /"), listener.received[:32]
        finally:
            listener.close()

    def test_unknown_port_sends_nothing(self):
        """Unsuffixed custom port -> default ssh role -> zero bytes out."""
        listener = ByteCountingListener(banner=b"SSH-2.0-x\r\n")
        try:
            result = bash_source(
                f"migrate_probe_one 127.0.0.1 {listener.port}")
            assert result.returncode == 0
            assert listener.done.wait(6)
            assert listener.received == b""
        finally:
            listener.close()


# =============================================================================
# 2. Config capture / emit format (the mapper over golden fixtures)
# =============================================================================

VNISH_CGMINER = (
    "{\n"
    '  "pools": [\n'
    '    {"url": "stratum+tcp://primary.example.test:3333",\n'
    '     "user": "fixtureworker", "pass": "pw1"},\n'
    '    {"url": "stratum+tcp://failover.example.test:3333",\n'
    '     "user": "fixtureworker", "pass": "pw1"}\n'
    "  ],\n"
    '  "bitmain-freq": 550,\n'
    '  "api-listen": true\n'
    "}\n"
)
VNISH_NETWORK = "hostname=fixture-rig\ndhcp=false\nipaddress=203.0.113.50\n"
BRAIINS_BOSMINER = (
    "[format]\nversion = \"4.0\"\n\n"
    "[[group]]\nname = \"Default\"\n\n"
    "[[group.pool]]\nenabled = true\n"
    "url = \"stratum+tcp://braiins-fixture.example.test:3336\"\n"
    "user = \"bworker\"\npassword = \"x\"\n\n"
    "[[group.pool]]\nenabled = false\n"
    "url = \"stratum+tcp://disabled.example.test:3333\"\n"
    "user = \"bworker\"\npassword = \"x\"\n\n"
    "[autotuning]\nenabled = true\n"
)
EPIC_NMCONNECTION = (
    "[connection]\nid=eth0\ntype=ethernet\n\n"
    "[ipv4]\nmethod=manual\naddress1=192.168.100.222/24,192.168.100.1\n"
)
# LuxOS active pool drop-in (wave 18): the .79 live-capture layout —
# conf.d groups.toml overlays /config/luxminer.toml; same [[group.pool]]
# array-of-tables shape as Braiins bosminer.toml.
LUXOS_GROUPS = (
    "[[group]]\nname = \"default\"\n\n"
    "[[group.pool]]\n"
    "url = \"stratum+tcp://luxos-fixture-primary.example.test:700\"\n"
    "user = \"lworker\"\npassword = \"x\"\n\n"
    "[[group.pool]]\nenabled = false\n"
    "url = \"stratum+tcp://luxos-fixture-failover.example.test:700\"\n"
    "user = \"lworker\"\npassword = \"x\"\n"
)
LUXOS_NETWORK = "hostname=luxos-fixture\ndhcp=true\n"


def build_capture_dir(tmp_path: Path, files: dict[str, str], *,
                      cls: str = "vnish", corrupt_sha: str | None = None,
                      status: str = "ok") -> Path:
    """Assemble a capture dir the way the convert stage writes it."""
    capdir = tmp_path / "capture"
    (capdir / "raw").mkdir(parents=True)
    lines = []
    for i, (path, content) in enumerate(files.items(), start=1):
        raw_name = f"raw/{i:02d}-{path.rsplit('/', 1)[-1]}"
        (capdir / raw_name).write_text(content, encoding="utf-8")
        sha = hashlib.sha256(content.encode()).hexdigest()
        if corrupt_sha:
            sha = corrupt_sha
        lines.append(f"{cls}\t{path}\t{sha}\t{status}\t{raw_name}")
    (capdir / "capture-manifest.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return capdir


def render_capture(capdir: Path) -> subprocess.CompletedProcess:
    return bash_source(f'dcent_migrate_render_capture "{capdir}"')


def parse_toml_sections(text: str) -> dict[str, dict[str, str]]:
    """Minimal TOML reader for flat [section] key = "value" artifacts."""
    sections: dict[str, dict[str, str]] = {}
    current = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections[current] = {}
        elif "=" in line and current is not None:
            k, _, v = line.partition("=")
            v = v.strip()
            if v.startswith('"') and v.endswith('"'):
                v = v[1:-1]
            sections[current][k.strip()] = v
    return sections


class TestConfigMapperVnish:
    def _run(self, tmp_path: Path) -> Path:
        capdir = build_capture_dir(tmp_path, {
            "/config/cgminer.conf": VNISH_CGMINER,
            "/config/network.conf": VNISH_NETWORK,
        })
        result = render_capture(capdir)
        assert result.returncode == 0, result.stderr
        assert "[pool]" in result.stdout and "[general]" in result.stdout
        return capdir

    def test_primary_pool_maps_exact(self, tmp_path):
        capdir = self._run(tmp_path)
        sections = parse_toml_sections((capdir / "dcent-config-import.toml").read_text())
        assert sections["pool"] == {
            "url": "stratum+tcp://primary.example.test:3333",
            "worker": "fixtureworker",
            "password": "pw1",
        }
        assert sections["general"] == {"hostname": "fixture-rig"}

    def test_only_daemon_allowed_sections_emitted(self, tmp_path):
        capdir = self._run(tmp_path)
        sections = parse_toml_sections((capdir / "dcent-config-import.toml").read_text())
        assert set(sections) <= ALLOWED_IMPORT_SECTIONS

    def test_request_body_equals_artifact(self, tmp_path):
        capdir = self._run(tmp_path)
        request = json.loads((capdir / "config-import-request.json").read_text())
        assert request["config_toml"] == (capdir / "dcent-config-import.toml").read_text()

    def test_everything_else_carried_in_unmapped(self, tmp_path):
        capdir = self._run(tmp_path)
        unmapped = (capdir / "UNMAPPED.txt").read_text()
        assert "pools[1]" in unmapped            # failover slot carried, not dropped
        assert "stratum+tcp://failover.example.test:3333" in unmapped
        assert "bitmain-freq" in unmapped        # tuning field carried
        assert "api-listen" in unmapped
        assert "dhcp" in unmapped and "ipaddress" in unmapped  # network carried
        assert "hostname" not in unmapped.split("why")[-1]     # hostname WAS mapped


class TestConfigMapperBraiins:
    def test_first_enabled_group_pool_maps(self, tmp_path):
        capdir = build_capture_dir(
            tmp_path, {"/etc/bosminer.toml": BRAIINS_BOSMINER}, cls="braiinsos")
        result = render_capture(capdir)
        assert result.returncode == 0, result.stderr
        sections = parse_toml_sections((capdir / "dcent-config-import.toml").read_text())
        assert sections["pool"]["url"] == "stratum+tcp://braiins-fixture.example.test:3336"
        assert sections["pool"]["worker"] == "bworker"
        assert sections["pool"]["password"] == "x"
        unmapped = (capdir / "UNMAPPED.txt").read_text()
        assert "disabled.example.test" in unmapped   # disabled pool carried raw
        assert "autotuning" in unmapped              # tuning section carried raw


class TestConfigMapperLuxos:
    """Wave 18: the LuxOS capture rows — active pool groups (conf.d
    groups.toml, the .79 live-capture layout) + Bitmain-derived
    network.conf. Same honesty rules as every other class."""

    def _run(self, tmp_path: Path) -> Path:
        capdir = build_capture_dir(tmp_path, {
            "/config/luxminer.conf.d/groups.toml": LUXOS_GROUPS,
            "/config/network.conf": LUXOS_NETWORK,
        }, cls="luxos")
        result = render_capture(capdir)
        assert result.returncode == 0, result.stderr
        assert "[pool]" in result.stdout and "[general]" in result.stdout
        return capdir

    def test_first_group_pool_maps_exact(self, tmp_path):
        capdir = self._run(tmp_path)
        sections = parse_toml_sections((capdir / "dcent-config-import.toml").read_text())
        assert sections["pool"] == {
            "url": "stratum+tcp://luxos-fixture-primary.example.test:700",
            "worker": "lworker",
            "password": "x",
        }
        assert sections["general"] == {"hostname": "luxos-fixture"}

    def test_only_daemon_allowed_sections_emitted(self, tmp_path):
        capdir = self._run(tmp_path)
        sections = parse_toml_sections((capdir / "dcent-config-import.toml").read_text())
        assert set(sections) <= ALLOWED_IMPORT_SECTIONS

    def test_disabled_failover_and_network_carried_in_unmapped(self, tmp_path):
        capdir = self._run(tmp_path)
        unmapped = (capdir / "UNMAPPED.txt").read_text()
        assert "luxos-fixture-failover.example.test" in unmapped  # carried, not dropped
        assert "dhcp" in unmapped                                 # network carried raw

    def test_request_body_equals_artifact(self, tmp_path):
        capdir = self._run(tmp_path)
        request = json.loads((capdir / "config-import-request.json").read_text())
        assert request["config_toml"] == (capdir / "dcent-config-import.toml").read_text()

    def test_unparseable_groups_toml_never_maps(self, tmp_path):
        capdir = build_capture_dir(
            tmp_path, {"/config/luxminer.conf.d/groups.toml": "[[[ not toml"},
            cls="luxos")
        result = render_capture(capdir)
        assert result.returncode == 0, result.stderr
        sections = parse_toml_sections((capdir / "dcent-config-import.toml").read_text())
        assert "pool" not in sections
        assert "unparseable TOML" in (capdir / "UNMAPPED.txt").read_text()


class TestConfigMapperEpic:
    def test_nothing_invented_when_no_pool_file(self, tmp_path):
        """ePIC pools live behind their authenticated web API: the mapper
        emits an honest nothing-mappable artifact, never a pool."""
        capdir = build_capture_dir(
            tmp_path,
            {"/etc/NetworkManager/system-connections/eth0.nmconnection": EPIC_NMCONNECTION},
            cls="epic")
        result = render_capture(capdir)
        assert result.returncode == 0, result.stderr
        artifact = (capdir / "dcent-config-import.toml").read_text()
        sections = parse_toml_sections(artifact)
        assert "pool" not in sections
        assert "no field could be mapped honestly" in artifact
        unmapped = (capdir / "UNMAPPED.txt").read_text()
        assert "method" in unmapped and "address1" in unmapped
        assert (capdir / "raw/01-eth0.nmconnection").read_text() == EPIC_NMCONNECTION


class TestConfigMapperHonesty:
    def test_unparseable_source_never_maps(self, tmp_path):
        capdir = build_capture_dir(
            tmp_path, {"/config/cgminer.conf": "{ not json at all"})
        result = render_capture(capdir)
        assert result.returncode == 0, result.stderr
        sections = parse_toml_sections((capdir / "dcent-config-import.toml").read_text())
        assert sections == {}
        unmapped = (capdir / "UNMAPPED.txt").read_text()
        assert "unparseable" in unmapped

    def test_sha_mismatch_never_maps(self, tmp_path):
        capdir = build_capture_dir(
            tmp_path, {"/config/cgminer.conf": VNISH_CGMINER},
            corrupt_sha="f" * 64)
        result = render_capture(capdir)
        assert result.returncode == 0, result.stderr
        sections = parse_toml_sections((capdir / "dcent-config-import.toml").read_text())
        assert sections == {}
        assert "sha mismatch" in (capdir / "UNMAPPED.txt").read_text()

    def test_missing_capture_recorded_not_invented(self, tmp_path):
        capdir = build_capture_dir(
            tmp_path, {"/config/network.conf": VNISH_NETWORK}, status="missing")
        # a 'missing' status has no raw file; emulate the real layout
        raw_file = capdir / "raw/01-network.conf"
        if raw_file.exists():
            raw_file.unlink()
        result = render_capture(capdir)
        assert result.returncode == 0, result.stderr
        unmapped = (capdir / "UNMAPPED.txt").read_text()
        assert "status=missing" in unmapped
        sections = parse_toml_sections((capdir / "dcent-config-import.toml").read_text())
        assert sections == {}

    def test_empty_pools_array_maps_nothing(self, tmp_path):
        capdir = build_capture_dir(
            tmp_path, {"/config/cgminer.conf": '{"pools": [], "bitmain-freq": 500}'})
        result = render_capture(capdir)
        assert result.returncode == 0, result.stderr
        sections = parse_toml_sections((capdir / "dcent-config-import.toml").read_text())
        assert "pool" not in sections
        assert "bitmain-freq" in (capdir / "UNMAPPED.txt").read_text()


class TestCaptureTable:
    def test_admitted_classes_have_capture_rows(self):
        for cls in ("braiinsos", "luxos", "vnish", "epic"):
            result = bash_source(f'dcent_migrate_capture_paths {cls}')
            assert result.stdout.strip() != "", cls

    def test_luxos_rows_pin_the_live_capture_layout(self):
        """Wave 18: luxos capture rows are the .79 live-capture surface —
        the ACTIVE pool drop-in plus the Bitmain-derived network file."""
        result = bash_source("dcent_migrate_capture_paths luxos")
        rows = result.stdout.strip().splitlines()
        assert "/config/luxminer.conf.d/groups.toml|" in rows[0]
        assert any(r.startswith("/config/network.conf|") for r in rows)
        # the back-compat cgminer.conf shim is deliberately NOT a capture
        # source (it can hold stale data the active drop-ins supersede)
        assert not any("cgminer.conf" in r for r in rows)

    def test_stock_has_no_rows_the_route_is_refused(self):
        result = bash_source("dcent_migrate_capture_paths stock-bitmain")
        assert result.stdout.strip() == ""


# =============================================================================
# 3. Admission verdict pins (table + plan + committed evidence agree)
# =============================================================================

# Per-class twin-journey evidence roots (the admission-note citations).
TWIN_EVIDENCE_ROOTS = {
    "vnish": PROJECT.parents[1] / "",
    "epic": PROJECT.parents[1] / "",
    "luxos": PROJECT.parents[1] / "",
}


class TestAdmissionVerdictPins:
    ADMITTED = {
        "braiinsos", "luxos", "vnish", "epic",
    }

    def test_list_firmware_shows_every_admitted_state(self):
        out = run_tool("--list-firmware").stdout
        for cls in self.ADMITTED:
            assert cls in out
        # the flipped rows carry their honest twin-journey citation
        assert "" in out
        assert "" in out
        assert "live-pending" in out
        # stock stays refused; unknown stays refused
        assert "stock-bitmain|restricted|refused" in out.replace(" ", "") or \
            ("stock-bitmain" in out and "refused" in out)
        assert "unknown|unknown|refused" in out.replace(" ", "") or \
            ("unknown" in out and "refused" in out)

    @pytest.mark.parametrize("cls,board", [
        ("vnish", "am3-s21"),
        ("epic", "am3-s19kpro"),
        ("braiinsos", "am2-s19j"),
        ("luxos", "am3-s21"),
    ])
    def test_plan_ssh_push_available_for_every_admitted_class(self, cls, board):
        out = run_tool("--plan", "203.0.113.5", "--firmware", cls, "--board", board,
                       env={"DCENT_MIGRATE_INSTALL_MATRIX": str(REAL_MATRIX)}).stdout
        assert "ROUTE ssh-push          | state: AVAILABLE" in out

    def test_plan_names_the_luxos_capture_surface(self):
        out = run_tool("--plan", "203.0.113.5", "--firmware", "luxos",
                       env={"DCENT_MIGRATE_INSTALL_MATRIX": str(REAL_MATRIX)}).stdout
        # the config-preservation block names the luxos capture surface
        assert "groups.toml" in out
        assert "/config/network.conf" in out

    @pytest.mark.parametrize("cls", sorted(ADMITTED))
    def test_admission_note_cites_existing_evidence(self, cls):
        """The flip's citation must point at real committed evidence (the
        note, the evidence dir, and the verdict file cannot drift)."""
        result = bash_source(f'dcent_migrate_admission_for {cls}')
        shell, state, note = result.stdout.split("\t")
        assert state == "admitted"
        if cls in TWIN_EVIDENCE_ROOTS:
            root = TWIN_EVIDENCE_ROOTS[cls]
            assert f"docs/dev/{root.parent.name}" in note, cls
            assert root.joinpath(cls, "evidence-verdict.txt").is_file(), \
                f"admission note cites evidence that does not exist: {cls}"

    @pytest.mark.parametrize("cls", ["vnish", "epic", "luxos"])
    def test_journey_verdict_files_pin_pass_and_the_negative_leg(self, cls):
        verdict = (TWIN_EVIDENCE_ROOTS[cls] / cls / "evidence-verdict.txt").read_text()
        assert "VERDICT: PASS" in verdict
        assert f"classified: {cls}, expect {cls}" in verdict
        assert "negative(tamper) rc=27 (expect 27)" in verdict
        assert "config-preservation rc=0" in verdict
        assert "probe-noise rc=0" in verdict
        # the config-preservation proof transcript is committed too
        proof = (TWIN_EVIDENCE_ROOTS[cls] / cls / "evidence-config-proof.log").read_text()
        assert "FAIL" not in proof
        # and the probe-noise transcript
        noise = (TWIN_EVIDENCE_ROOTS[cls] / cls / "evidence-probe-noise.log").read_text()
        assert "ZERO bytes sent to the api-class port" in noise
        assert "FAIL" not in noise

    def test_luxos_journey_config_proof_pins_the_drop_in_mapping(self):
        """The luxos config-preservation transcript names the exact capture
        rows and mapping truth (groups.toml pools + network.conf hostname)."""
        root = TWIN_EVIDENCE_ROOTS["luxos"] / "luxos"
        proof = (root / "evidence-config-proof.log").read_text()
        assert "manifest carries both luxos rows" in proof
        assert "groups.toml first enabled group.pool" in proof
        assert "network.conf hostname" in proof
        bundle = root / "evidence-capture-bundle"
        assert "luxos:/config/luxminer.conf.d/groups.toml" in \
            (bundle / "dcent-config-import.toml").read_text()

    def test_overall_verdict_file_pins_both_journeys(self):
        overall = (PROJECT.parents[1] / "").read_text()
        assert "OVERALL: PASS" in overall

    def test_admission_rows_are_data_the_tool_refuses_to_smooth(self, tmp_path):
        """A non-admitted class (stock/unknown) still refuses convert (28)."""
        # stock: no usable shell for the route; unknown: classify first
        for cls, word in (("stock-bitmain", "stock-UI upgrade wrapper"),
                          ("unknown", "classify first")):
            result = run_tool("--convert", "10.99.99.99", "--yes",
                              "--artifact", str(_tiny_capsule(tmp_path)),
                              env={"DCENT_MIGRATE_ASSUME_CLASS": cls})
            assert result.returncode == 28
            assert word in result.stderr


def _tiny_capsule(tmp: Path) -> Path:
    """A minimal valid capsule + sidecar (the convert gates must pass before
    admission is consulted; refusals here are admission-driven)."""
    root = tmp / "dcent-migrate-admissions-tiny-capsule"
    root.mkdir(exist_ok=True)
    d = root / "cap"
    d.mkdir(exist_ok=True)
    (d / "payload.bin").write_bytes(b"tiny payload\n")
    (d / "install.sh").write_text(
        "#!/bin/sh\nset -e\nmkdir -p /tmp/dcent-installed\n"
        "cp payload.bin /tmp/dcent-installed/dcentrald\n")
    sha = hashlib.sha256((d / "payload.bin").read_bytes()).hexdigest()
    (d / "READBACK.tsv").write_text(f"{sha}  /tmp/dcent-installed/dcentrald\n")
    cap = root / "capsule.tar.gz"
    subprocess.run(["tar", "-czf", str(cap), "-C", str(d), "."],
                   check=True, capture_output=True)
    (root / "capsule.tar.gz.sha256").write_text(
        hashlib.sha256(cap.read_bytes()).hexdigest() + "  capsule.tar.gz\n")
    return cap


# =============================================================================
# 4. Fleet-batch inheritance (wave 18): a luxos-class twin plans AND converts
#    through the class-agnostic batch layer with ZERO batch-layer code
#    changes. The batch layer (dcent-toolbox fleet_batch) is imported
#    unmodified and driven with the REAL dcent-migrate subprocess paths
#    against the suite's own loopback twin (same laws as the journey: twin
#    binds 127.0.0.1 only, no live hardware, no auth attempts).
# =============================================================================

TOOLBOX_SRC = PROJECT.parents[1] / "projects/dcent-toolbox/src"
TWIN_SCRIPT = (PROJECT.parents[1]
               / "")
TWIN_PYTHON = os.environ.get("DCENT_TWIN_PYTHON",
                             f"{Path.home()}/.venvs/dcent/bin/python")


def _import_fleet_batch():
    sys.path.insert(0, str(TOOLBOX_SRC))
    try:
        from dcent_toolbox.core import fleet_batch  # noqa: PLC0415
        return fleet_batch
    except ImportError as exc:  # pragma: no cover - environment guard
        pytest.skip(f"dcent-toolbox package not importable: {exc}")


class TestFleetBatchInheritanceLuxos:
    """The wave-18 proof: the new admission + capture rows flow through the
    fleet batch layer untouched. One luxos twin, one batch run."""

    def test_luxos_twin_plans_and_converts_through_the_batch(self, tmp_path):
        fleet = _import_fleet_batch()

        # --- the twin (loopback only; the suite owns it) ----------------------
        import subprocess as sp
        d = tmp_path / "fleet-inherit"
        (d / "twin-root/tmp").mkdir(parents=True)
        sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                "-f", str(d / "twin_key"), "-C", "fleet-inherit-luxos"],
               check=True, capture_output=True)
        known_hosts = d / "known_hosts"
        known_hosts.write_text("")
        twin = sp.Popen(
            [TWIN_PYTHON, str(TWIN_SCRIPT), "--class", "luxos",
             "--ssh-port", "2222", "--http-port", "8080",
             "--root", str(d / "twin-root"),
             "--authorized-key", str(d / "twin_key.pub"),
             "--journal", str(d / "journal.jsonl"),
             "--listen-secs", "120"],
            stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
        old_env = os.environ.get("DCENT_MIGRATE_KNOWN_HOSTS")
        os.environ["DCENT_MIGRATE_KNOWN_HOSTS"] = str(known_hosts)
        try:
            ready = False
            for _ in range(100):
                line = twin.stdout.readline()
                if "TWIN-READY" in line:
                    ready = True
                    break
                if twin.poll() is not None:
                    break
            assert ready, "luxos twin failed to start for the batch test"

            # --- 1. passive scan -> records (the batch's classification input)
            scan = sp.run(
                [str(TOOL), "--scan", "127.0.0.1/32",
                 "--ports", "2222,8080", "--jobs", "1",
                 "--records", str(d / "records.txt")],
                capture_output=True, text=True, timeout=60)
            assert scan.returncode == 0, scan.stderr
            records = (d / "records.txt").read_text()
            assert "LuxOS Dashboard" in records  # classified from the title

            # --- 2. DRY-RUN batch: the plan matrix must show luxos AVAILABLE
            #     (records-first; zero device contact in dry-run)
            targets_csv = d / "targets.csv"
            targets_csv.write_text(
                "ip,ssh_port,http_port,firmware_class,board,label\n"
                "127.0.0.1,2222,8080,,am3-bb-s19jpro,luxos-twin,\n")
            targets = fleet.parse_targets(str(targets_csv))
            dry = fleet.run_batch_convert(
                targets, migrate_bin=str(TOOL), artifact="",
                records_file=str(d / "records.txt"), dry_run=True)
            row = dry.plan_rows[0]
            assert row.firmware_class == "luxos"
            assert row.ssh_push_state == "AVAILABLE"
            assert fleet.route_state(row) == "convert"
            assert dry.results[0].verdict == fleet.VERDICT_DRY_RUN_PLANNED

            # --- 3. LIVE batch: the real --convert through the batch executor
            cap = _tiny_capsule(d)
            report = fleet.run_batch_convert(
                targets, migrate_bin=str(TOOL), artifact=str(cap),
                identity=str(d / "twin_key"),
                records_file=str(d / "records.txt"),
                max_parallel=1, timeout_s=120)
            result = report.results[0]
            assert result.firmware_class == "luxos", result
            assert result.verdict == "converted", result
            assert result.readback == fleet.READBACK_VERIFIED
            assert report.summary()["converted"] == 1
            assert fleet.batch_exit_code(report) == fleet.BATCH_EXIT_FULL_SUCCESS

            # --- 4. the capture rail ran inside the batch convert too: the
            #     luxos rows were captured and mapped (groups.toml -> [pool])
            bundle = Path(str(cap) + ".capture")
            manifest = (bundle / "capture-manifest.tsv").read_text()
            assert "/config/luxminer.conf.d/groups.toml" in manifest
            assert "/config/network.conf" in manifest
            import_toml = (bundle / "dcent-config-import.toml").read_text()
            assert "[pool]" in import_toml
            assert 'hostname = "luxos-twin"' in import_toml
        finally:
            twin.terminate()
            try:
                twin.wait(timeout=10)
            except sp.TimeoutExpired:  # pragma: no cover
                twin.kill()
            if old_env is None:
                os.environ.pop("DCENT_MIGRATE_KNOWN_HOSTS", None)
            else:
                os.environ["DCENT_MIGRATE_KNOWN_HOSTS"] = old_env


# =============================================================================
# 5. Fleet-batch NON-TABLE PORTS (wave-19 fleet-lift): the batch layer now
#    emits ``port:role`` suffixes (fleet_batch.build_convert_command), so a
#    twin bound OUTSIDE the tool's probe-role table plans AND converts
#    through the batch layer. The wave-18 finding this closes: an
#    unsuffixed non-table port defaults to the zero-byte ssh read inside
#    --convert's classify probe — no HTTP title, class falls to unknown,
#    exit 28 (the wave-17 7-twin farm predated port scoping, so only the
#    inheritance test surfaced it). Same laws as section 4: twin binds
#    127.0.0.1 only, no live hardware, no auth attempts.
# =============================================================================

NON_TABLE_SSH_PORT = 18481   # not in MIGRATE_PROBE_ROLES (22/2222 only ssh rows)
NON_TABLE_HTTP_PORT = 18480  # not in MIGRATE_PROBE_ROLES (the wave-18 example port)


class TestFleetBatchNonTablePorts:
    """One luxos twin bound on NON-table ports, end to end through the
    batch layer: scan (suffixed) -> dry-run plan from records -> LIVE
    convert whose classify probe reads the title on 18480 ONLY because the
    batch argv suffixed the roles."""

    def test_twin_on_non_table_ports_plans_and_converts_via_batch(self, tmp_path):
        fleet = _import_fleet_batch()

        # --- the twin (loopback only; non-table port pair) ---------------------
        import subprocess as sp
        d = tmp_path / "fleet-nontable"
        (d / "twin-root/tmp").mkdir(parents=True)
        sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                "-f", str(d / "twin_key"), "-C", "fleet-nontable-luxos"],
               check=True, capture_output=True)
        known_hosts = d / "known_hosts"
        known_hosts.write_text("")
        twin = sp.Popen(
            [TWIN_PYTHON, str(TWIN_SCRIPT), "--class", "luxos",
             "--ssh-port", str(NON_TABLE_SSH_PORT),
             "--http-port", str(NON_TABLE_HTTP_PORT),
             "--root", str(d / "twin-root"),
             "--authorized-key", str(d / "twin_key.pub"),
             "--journal", str(d / "journal.jsonl"),
             "--listen-secs", "120"],
            stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
        old_env = os.environ.get("DCENT_MIGRATE_KNOWN_HOSTS")
        os.environ["DCENT_MIGRATE_KNOWN_HOSTS"] = str(known_hosts)
        try:
            ready = False
            for _ in range(100):
                line = twin.stdout.readline()
                if "TWIN-READY" in line:
                    ready = True
                    break
                if twin.poll() is not None:
                    break
            assert ready, "luxos twin failed to start on the non-table ports"

            # --- 0. the batch argv suffixes roles (the fix itself) ------------
            target_one = fleet.BatchTarget(
                "127.0.0.1", ssh_port=NON_TABLE_SSH_PORT,
                http_port=NON_TABLE_HTTP_PORT)
            cmd = fleet.build_convert_command(
                target_one, str(TOOL), "/c.tar.gz", None, "root")
            assert cmd[cmd.index("--ports") + 1] == \
                f"{NON_TABLE_SSH_PORT}:ssh,{NON_TABLE_HTTP_PORT}:http"

            # --- 0b. the NEGATIVE control (why the fix is load-bearing): the
            #     tool alone with PLAIN non-table ports cannot classify — the
            #     classify probe defaults 18480 to the zero-byte ssh read, no
            #     title, class unknown, convert refuses 28 pre-contact.
            neg = run_tool(
                "--convert", "127.0.0.1", "--yes",
                "--artifact", str(_tiny_capsule(d)),
                "--ssh-port", str(NON_TABLE_SSH_PORT),
                "--ports", f"{NON_TABLE_SSH_PORT},{NON_TABLE_HTTP_PORT}",
                env={"DCENT_MIGRATE_KNOWN_HOSTS": str(known_hosts)})
            assert neg.returncode == 28, neg.stderr
            assert "not admitted" in neg.stderr or "cannot classify" in neg.stderr

            # --- 1. passive scan with role-suffixed ports -> records ---------
            scan = sp.run(
                [str(TOOL), "--scan", "127.0.0.1/32",
                 "--ports", f"{NON_TABLE_SSH_PORT}:ssh,{NON_TABLE_HTTP_PORT}:http",
                 "--jobs", "1", "--records", str(d / "records.txt")],
                capture_output=True, text=True, timeout=60)
            assert scan.returncode == 0, scan.stderr
            records = (d / "records.txt").read_text()
            assert "LuxOS Dashboard" in records  # title READ on 18480

            # --- 2. DRY-RUN batch: plan matrix says luxos AVAILABLE ----------
            targets_csv = d / "targets.csv"
            targets_csv.write_text(
                "ip,ssh_port,http_port,firmware_class,board,label\n"
                f"127.0.0.1,{NON_TABLE_SSH_PORT},{NON_TABLE_HTTP_PORT},"
                ",am3-bb-s19jpro,luxos-nontable,\n")
            targets = fleet.parse_targets(str(targets_csv))
            dry = fleet.run_batch_convert(
                targets, migrate_bin=str(TOOL), artifact="",
                records_file=str(d / "records.txt"), dry_run=True)
            row = dry.plan_rows[0]
            assert row.firmware_class == "luxos"
            assert row.ssh_push_state == "AVAILABLE"
            assert fleet.route_state(row) == "convert"
            assert dry.results[0].verdict == fleet.VERDICT_DRY_RUN_PLANNED

            # --- 3. LIVE batch: converts through the non-table ports ---------
            cap = _tiny_capsule(d)
            report = fleet.run_batch_convert(
                targets, migrate_bin=str(TOOL), artifact=str(cap),
                identity=str(d / "twin_key"),
                records_file=str(d / "records.txt"),
                max_parallel=1, timeout_s=120)
            result = report.results[0]
            assert result.verdict == "converted", result
            assert result.readback == fleet.READBACK_VERIFIED
            assert result.exit_code == 0
            assert fleet.batch_exit_code(report) == fleet.BATCH_EXIT_FULL_SUCCESS
        finally:
            twin.terminate()
            try:
                twin.wait(timeout=10)
            except sp.TimeoutExpired:  # pragma: no cover
                twin.kill()
            if old_env is None:
                os.environ.pop("DCENT_MIGRATE_KNOWN_HOSTS", None)
            else:
                os.environ["DCENT_MIGRATE_KNOWN_HOSTS"] = old_env
