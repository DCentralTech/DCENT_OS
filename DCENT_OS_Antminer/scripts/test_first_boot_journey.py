#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Journey-pinning tests for the operator first-boot journey (wave 18, lane
``first-boot-journey``).

Three layers, all offline and root-free:

1. THE FIRST-BOOT FIX LAWS — the three structural native-SD first-boot bugs
   this lane found and fixed stay fixed in the shipped tree bytes:
   the storage verifier demands no ``removable`` sysfs value, admits the
   kernel mount's own MMP feature bit (and nothing else new), and the SSH
   namespace preparer materializes exactly the two standard volatile
   /etc/dropbear symlink targets while refusing every foreign link.
2. THE DONATION-CONFIG LAW — the donation route the journey asserted
   (DungeonMaster primary on pool.d-central.tech + Braiins fallback, 0%
   opt-in default) is pinned from BOTH the baked S17 default config and the
   wizard's /data write path: the API's write_toml_section round-trips a
   full config, so the committed evidence must show the [donation] block
   intact in the wizard-written /data/dcentrald.toml.
3. THE JOURNEY EVIDENCE PINS — the committed twin-run transcript + journey
   journal under `` must
   carry the verdict lines the JOURNEY.md stage table claims: the onboarding
   state machine walk (phase first_boot -> configured, needs_setup true ->
   false), every wizard step 200, the donation assert INTACT, work frames
   on the chain seam, the status API reporting is_mining true, and the
   twin-scope minutes-to-mining measure present. A dead or drifting
   transcript fails here, not in prose.

Run from the scripts/ cwd (house rule for dcentos script tests).
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent                                  # DCENT_OS_Antminer
REPO_ROOT = HERE.parents[2]                            # worktree root
EVIDENCE = REPO_ROOT / "docs" / "dev" / "2026-10-16-first-boot-journey" / "evidence"
VERIFIER = (
    PROJECT / "br2_external_dcentos/board/zynq/native-sd/rootfs-overlay"
    / "usr/libexec/dcentos/native-zynq-sd-storage.py"
)
SSH_PREPARER = (
    PROJECT / "br2_external_dcentos/board/zynq/native-sd/rootfs-overlay"
    / "usr/libexec/dcentos/native-zynq-sd-ssh.py"
)
BAKED_DEFAULT = PROJECT / "dcentrald/configs/dcentrald_s17pro_am2_baked_default.toml"

DONATION_LAW = {
    "pool_url": "stratum+tcp://pool.d-central.tech:3333",
    "worker": "DungeonMaster",
    "fallback_pool_url": "stratum+tcp://stratum.braiins.com:3333",
    "fallback_worker": "DungeonMaster",
    "fallback_enabled": "true",
    "enabled": "false",
    "percent": "0.0",
}


def _load(path: Path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ── 1. the first-boot fix laws ─────────────────────────────────────────────

def test_storage_verifier_never_demands_the_impossible_removable_flag():
    """Linux never sets GENHD_FL_REMOVABLE for mmc block devices (the 'As
    discussed on lkml' law); the historical removable==1 demand bricked
    every native-SD first boot. The verifier must not read or demand it."""
    source = VERIFIER.read_text()
    assert '"/sys/class/block/mmcblk0/removable"' not in source
    assert 'removable.strip() != "1"' not in source
    assert "actual removable SD node" not in source
    # the card-class law that replaced it stays
    assert 'sd_type.strip() != "SD"' in source


def test_storage_verifier_admits_exactly_the_kernel_mmp_bit():
    """The pinned donor kernel's rw ext4 mount flips incompat 0x242 -> 0x246
    (MMP) on disk; the boot-time --verify re-read runs after that mount, so
    the allowlist must admit 0x246 — and no wider mask."""
    source = VERIFIER.read_text()
    assert "incompat & ~0x246" in source
    assert "incompat & ~0x242" not in source


def test_ssh_preparer_materializes_only_the_two_volatile_dropbear_links():
    """The base carrier ships /etc/dropbear -> /var/run/dropbear (volatile);
    the preparer replaces exactly the two standard absolute targets with a
    fresh real directory. Foreign links stay refused."""
    ssh = _load(SSH_PREPARER)
    assert ssh.VOLATILE_DROPBEAR_LINKS == frozenset(
        {"/var/run/dropbear", "/run/dropbear"}
    )
    assert callable(ssh.materialize_volatile_dropbear_directory)


# ── 2. the donation-config law ─────────────────────────────────────────────

def _donation_block(text: str) -> dict:
    fields = {}
    in_block = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_block = stripped == "[donation]"
            continue
        if in_block and "=" in stripped:
            key, _, value = stripped.partition("=")
            fields[key.strip()] = value.strip().strip('"')
    return fields


def test_baked_default_carries_the_donation_law():
    """The shipped S17 default must carry the donation route exactly —
    primary DungeonMaster on pool.d-central.tech, Braiins fallback visible,
    0% opt-in default (operator decision 2026-09-01, C6)."""
    fields = _donation_block(BAKED_DEFAULT.read_text())
    for key, expected in DONATION_LAW.items():
        assert fields.get(key) == expected, f"{key}={fields.get(key)!r}"


def test_journey_evidence_donation_block_is_intact_in_wizard_written_config():
    """The wizard's /data/dcentrald.toml write (a full-config round-trip)
    must preserve the donation block byte-for-byte in values — the
    committed transcript carries the post-wizard /data [donation] block."""
    transcript = (EVIDENCE / "firstboot-fb-ev2.log").read_text(errors="replace")
    assert "DONATION-ASSERT" in transcript
    # the echoed COMMAND precedes the output; the LAST marker is the output
    block = transcript.rsplit("DONATION-ASSERT", 1)[1]
    block = block.split("ETC-BLOCK", 1)[0]
    fields = _donation_block(block)
    for key, expected in DONATION_LAW.items():
        assert fields.get(key) == expected, f"{key}={fields.get(key)!r}"


# ── 3. the journey evidence pins ───────────────────────────────────────────

def _journal() -> dict:
    return json.loads((EVIDENCE / "firstboot-fb-ev2-journey.json").read_text())


def test_stage_a_first_boot_state_was_honest():
    journal = _journal()
    assert journal["A_api_status"] == 200
    assert journal["A_phase"] == "first_boot"
    assert journal["A_needs_setup"] is True
    assert journal["A_dash_status"] == 200
    assert journal["A_dash_redirect"] in (301, 302, 307, 308)


def test_stage_b_wizard_walked_the_onboarding_state_machine():
    journal = _journal()
    for key in (
        "B_step1_safety",
        "B_step2_circuit",
        "B_auth_setup",
        "B_step4_mode",
        "B_step5_pool",
        "B_complete",
    ):
        assert journal[key] == 200, key
    assert journal["B_post_phase"] == "configured"
    assert journal["B_post_device_ready"] is True
    assert "reboot to begin mining" in journal["B_complete_msg"].lower()


def test_stage_b_donation_assert_intact():
    journal = _journal()
    assert journal["B_donation_intact"] is True


def test_stage_c_work_dispatched_to_the_twin_chains():
    journal = _journal()
    assert journal["C_dispatch"] is True
    stamps = journal["stamps"]
    assert stamps["dispatch_seen"] and stamps["dispatch_seen"] > stamps["wizard_done"]
    transcript = (EVIDENCE / "firstboot-fb-ev2.log").read_text(errors="replace")
    # the responder transcript carries the S17 admission march (GetAddress 48)
    assert re.search(r"GetAddress #1: 48 chips",
                     (EVIDENCE / "firstboot-fb-ev2-resp0.log").read_text(
                         errors="replace"))
    assert "TWIN-SCOPE-MINT: s17-fabric.json" in transcript


def test_stage_d_share_round_trip_banked_honestly():
    """The share is a host-physics lottery (no SHA-NI — E13); the journal
    banks the stub stats whatever they are, and the pool DID issue the job
    that was dispatched."""
    journal = _journal()
    assert journal["D_jobs"] >= 1
    assert "D_accepted" in journal and "D_submits" in journal


def test_stage_e_status_api_reflects_mining_state():
    journal = _journal()
    body = journal["E_health_body"]
    # the banked body is a bounded excerpt; pin the mining truth by field
    assert re.search(r'"daemon": \{[^}]*"is_mining": true', body), body[:300]
    setup = journal["E_setup_status"]
    assert setup["phase"] == "configured"
    assert setup["device_ready"] is True
    assert setup["mining_ready"] is True
    assert setup["needs_setup"] is False


def test_minutes_to_mining_measured_and_twin_scoped():
    journal = _journal()
    minutes = journal["minutes_to_mining_twin"]
    assert isinstance(minutes, (int, float)) and 3.0 <= minutes <= 15.0
    stamps = journal["stamps"]
    assert stamps["boot_complete"] < stamps["api_up"] < stamps["wizard_done"]
    assert stamps["wizard_done"] < stamps["dispatch_seen"]


def test_service_march_and_console_only_diagnosis_are_in_the_transcripts():
    """The evidence set carries the before/after: probe1 = the CONSOLE-ONLY
    boot on the signed medium (the removable==1 brick), fb-ev2 = the wired
    medium's full service march."""
    probe = (EVIDENCE / "firstboot-probe1.log").read_text(errors="replace")
    assert "External-media safety gate refused all service startup" in probe
    assert "actual removable SD node required" in probe
    journey = (EVIDENCE / "firstboot-fb-ev2.log").read_text(errors="replace")
    assert "Native Zynq SD storage and writable configuration are ready." in journey
    assert "[init] Phase 3: Running init scripts..." in journey
    assert "[OK] S80dashboard" in journey
    assert "[OK] S82dcentrald" in journey
