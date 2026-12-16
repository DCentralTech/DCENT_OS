#!/usr/bin/env python3
"""Route-proof coverage checker — the machine-checkable companion of


Campaign: DCENT_OS superiority program, wave 8 (install-route
end-to-end desk proofs, GO-bar clause "each route class desk-proven
end-to-end" under operator adjudication ADJ-11).

The transition table below embeds, as data, every end-to-end desk-proof row
for every install-route class the channel feed can advertise.  For each row
the checker verifies that:

  * every cited MECHANISM file exists in-tree and every cited mechanism
    symbol greps true in its paired file;
  * every cited CHECK file (test/gate) exists and every cited test symbol
    greps true (covered rows only);
  * every GAP row carries a one-line cheapest-remedy proposal;
  * every GAP row's ``absent_files`` pin still holds (a gap that claims a
    mechanism is missing must fail loudly when that mechanism appears, so
    the proof cannot rot silently in either direction).

Paths are relative to ``DCENT_OS_Antminer``.  Sibling citations under
``../dcent-toolbox/`` are permitted (same workspace repo) and validated to
stay inside the repository root.

Exit codes: 0 = every citation healthy; 1 = rot detected (missing file or
symbol, stale gap pin, structural violation); 2 = usage error.

Dependency-free (stdlib only).  Desk-only: reads the tree, runs nothing.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().absolute()
PROJECT = SCRIPT_DIR.parents[1]
REPO_ROOT = PROJECT.parents[1]

# ---------------------------------------------------------------------------
# Route classes (from release_producer.py _table() + release_train ROUTE_*;
# cross-checked against the ADJ-11 adjudication's class A/B families).
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RouteClass:
    route_id: str
    feed_token: str
    artifact_kind: str
    family: str
    lanes: tuple
    description: str


ROUTES = (
    RouteClass(
        "RC0-SHARED",
        "(all)",
        "(all)",
        "shared",
        (),
        "Feed-publication and divergence machinery shared by every route class.",
    ),
    RouteClass(
        "RC1-ZYNQ-SYSUPGRADE-FIRST-INSTALL",
        "first_install_and_self_update",
        "sysupgrade-tar",
        "zynq",
        ("am1-s9",),
        "S9 first install from stock/BraiinsOS plus in-OS self-update "
        "(NAND A/B inactive-slot UBI write + U-Boot env flip).",
    ),
    RouteClass(
        "RC2-ZYNQ-SYSUPGRADE-SELF-UPDATE",
        "self_update_only",
        "sysupgrade-tar",
        "zynq",
        ("am2-s19jpro",),
        "Device-side channel OTA on an installed DCENT_OS am2 unit "
        "(daemon feed consumer -> staged download -> update job -> sysupgrade).",
    ),
    RouteClass(
        "RC3-ZYNQ-SD-TRIAL",
        "sd_trial_boot_only",
        "native-sd-image",
        "zynq",
        (
            "am1-s9i", "am1-s9j", "am1-s9se", "am1-s9k", "am1-s15", "am1-t15",
            "am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus",
            "am2-s19pro", "am2-s19", "am2-t19", "am2-s19a", "am2-s19plus",
            "am2-t17e", "am2-s17e",
        ),
        "Host-generated boot-only SD media; zero NAND writes; the feed never "
        "offers SD media to device consumers.",
    ),
    RouteClass(
        "RC4-AML-PACKAGE-SELF-UPDATE",
        "self_update_only",
        "sysupgrade-tar",
        "amlogic",
        ("am3-s19k", "am3-s19jproplus", "am3-s21", "am3-s21pro",
         "am3-s19jpro-aml"),
        "Amlogic signed runtime package rows labelled self-update; matrix "
        "policy is package-only (update_mechanism none, storage unknown).",
    ),
    RouteClass(
        "RC5-AML-PACKAGE-OPERATOR-STAGED",
        "operator_staged",
        "sysupgrade-tar",
        "amlogic",
        ("am3-s19xp", "am3-s19jxp", "am3-s19jproa", "am3-s21xp"),
        "Amlogic signed runtime package rows the operator stages by hand; "
        "device-side selection is refused by the feed-consumer route filter.",
    ),
    RouteClass(
        "RC6-BB-SD-PAYLOAD-OPERATOR-STAGED",
        "operator_staged",
        "sd-payload-tar",
        "beaglebone",
        ("am3-bb-s19jpro",),
        "BeagleBone SD-resident payload tar (operator-staged SD trial; NAND "
        "install forbidden on this lane).",
    ),
)


# ---------------------------------------------------------------------------
# Transition table (the desk proof, as data).
#
# Each citation is {"path": <proj-relative>, "symbols": [literal substrings]}.
# A GAP row sets gap=True, carries a remedy, and may pin absent_files.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Transition:
    route: str
    step: str
    state_from: str
    state_to: str
    mechanism: str
    mech: tuple = field(default_factory=tuple)
    check: str = ""
    checks: tuple = field(default_factory=tuple)
    evidence: str = ""
    gap: bool = False
    remedy: str = ""
    absent_files: tuple = field(default_factory=tuple)

    def as_dict(self) -> dict:
        return {
            "route": self.route,
            "step": self.step,
            "state_from": self.state_from,
            "state_to": self.state_to,
            "mechanism": self.mechanism,
            "mech": [dict(item) for item in self.mech],
            "check": self.check,
            "checks": [dict(item) for item in self.checks],
            "evidence": self.evidence,
            "gap": self.gap,
            "remedy": self.remedy,
            "absent_files": list(self.absent_files),
        }


def _c(path: str, *symbols: str) -> dict:
    return {"path": path, "symbols": list(symbols)}


TRANSITIONS = (
    # ---------------- RC0 shared feed machinery ----------------
    Transition(
        "RC0-SHARED", "advertise+sign",
        "built producer artifacts", "signed channel feed (beta.json)",
        "scripts/release_channel_feed.py::emit copies install_route verbatim "
        "from the drop manifest; scripts/release_train.py endgame calls "
        "check_feed_matrix_divergence.assert_reconciled pre-signing.",
        mech=(_c("scripts/release_channel_feed.py", "def emit",
                 "def payload_from_drop"),
              _c("scripts/release_train.py", "assert_reconciled")),
        check="scripts/test_release_channel_feed.py::FeedEmitterTests + "
              "scripts/test_release_train.py::EndgameDivergenceGateTests "
              "(signing refused while any advertised route diverges).",
        checks=(_c("scripts/test_release_channel_feed.py",
                   "class FeedEmitterTests",
                   "def test_unsigned_or_modified_drop_never_creates_feed"),
                _c("scripts/test_release_train.py",
                   "class EndgameDivergenceGateTests",
                   "def test_endgame_allows_admitted_route_to_reach_signing")),
        evidence="T0",
    ),
    Transition(
        "RC0-SHARED", "route-contract",
        "signed feed rows", "reconciled against canonical matrix",
        "scripts/check_feed_matrix_divergence.py (route-class contract: "
        "divergences() + assert_reconciled(); CLI exit 1 refuses publish).",
        mech=(_c("scripts/check_feed_matrix_divergence.py",
                 "def divergences", "def assert_reconciled"),),
        check="scripts/test_check_feed_matrix_divergence.py "
              "(RouteContractTests + live drop-1 pair pin + HEAD drift pin).",
        checks=(_c("scripts/test_check_feed_matrix_divergence.py",
                   "class RouteContractTests",
                   "def test_self_update_refused_over_mechanism_none",
                   "def test_operator_staged_admitted_passes"),),
        evidence="T0",
    ),
    Transition(
        "RC0-SHARED", "host-download",
        "signed feed advertises URL", "tester actually downloads bytes",
        "Publication URLs bake releases.d-central.tech (drop-1 feed), which "
        "does not exist; the documented OTA-offline posture holds the feed "
        "for the day it does.",
        mech=(_c("scripts/verify_beta_xil_publication_urls.sh", "mode=https"),),
        check="No executable check can pass until the host exists: "
              "scripts/verify_beta_xil_publication_urls.sh mode=https is the "
              "designated verifier.",
        gap=True,
        remedy="Operator decision (freeze checklist 6.1): stand up "
               "releases.d-central.tech then run verify_beta_xil_publication_"
               "urls.sh mode=https, or ratify the OTA-offline posture in the "
               "drop-2 announcement.",
    ),
    # ---------------- RC1 am1-s9 first-install + self-update ----------------
    Transition(
        "RC1-ZYNQ-SYSUPGRADE-FIRST-INSTALL", "offer",
        "published feed", "update offered to board",
        "dcentrald-api/src/channel_feed.rs::VerifiedChannelFeed::select_update "
        "(exact board_target + hardware_recipe + artifact_kind/sysupgrade-tar "
        "+ route filter).",
        mech=(_c("dcentrald/dcentrald-api/src/channel_feed.rs",
                 "fn select_update"),),
        check="channel_feed.rs tests: exact newer update selected; SD media "
              "never offered; replay/equal/floor refusals exact.",
        checks=(_c("dcentrald/dcentrald-api/src/channel_feed.rs",
                   "fn actual_signed_fixture_selects_exact_newer_update_but_never_sd_media",
                   "fn replayed_older_equal_and_floor_selections_refuse_with_exact_messages"),),
        evidence="T0",
    ),
    Transition(
        "RC1-ZYNQ-SYSUPGRADE-FIRST-INSTALL", "download",
        "update offered", "package bytes staged + digest-verified",
        "dcentrald-api/src/channel_download.rs Stage::retain + "
        "verify_package_bytes; update_job.rs::launch_pinned binds the "
        "selected digest into the worker handoff.",
        mech=(_c("dcentrald/dcentrald-api/src/channel_download.rs",
                 "fn verify_package_bytes", "fn retain("),
              _c("dcentrald/dcentrald-api/src/update_job.rs",
                 "fn launch_pinned"),),
        check="update_job.rs tests: signed https package reaches real worker "
              "only with exact selection; replayed older feed refused before "
              "any stage or worker.",
        checks=(_c("dcentrald/dcentrald-api/src/update_job.rs",
                   "fn signed_https_package_reaches_real_worker_only_with_exact_selection",
                   "fn replayed_signed_older_feed_is_refused_before_any_stage_or_worker"),),
        evidence="T0",
    ),
    Transition(
        "RC1-ZYNQ-SYSUPGRADE-FIRST-INSTALL", "signature+manifest",
        "package bytes", "signature + manifest verified",
        "board/zynq/rootfs-overlay/usr/sbin/sysupgrade verifies MANIFEST.sig "
        "against /etc/dcentos/release_ed25519.pub (openssl pkeyutl) and binds "
        "manifest payload sha256s (validate_manifest_payload_binding).",
        mech=(_c("br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin/sysupgrade",
                 "MANIFEST.sig", "validate_manifest_payload_binding"),),
        check="scripts/test_verify_sysupgrade_signature.sh (offline signed-"
              "contract regression) + scripts/test_sysupgrade_manifest_json.py.",
        checks=(_c("scripts/test_verify_sysupgrade_signature.sh",
                   "signed sysupgrade contract"),
                _c("scripts/test_sysupgrade_manifest_json.py",
                   "class ManifestAdmissionTests", "class VersionAdmissionTests")),
        evidence="T0",
    ),
    Transition(
        "RC1-ZYNQ-SYSUPGRADE-FIRST-INSTALL", "admission",
        "verified package", "admitted to board/env/UBI",
        "sysupgrade board pin EXPECTED_BOARD=am1-s9 vs /etc/dcentos/"
        "board_target; helpers sysupgrade-{archive-admission,ubi-identity,"
        "ubi-node,uboot-env-admission}.sh gate tar members, UBI semantics, "
        "node identities and the U-Boot env map.",
        mech=(_c("br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin/sysupgrade",
                 "EXPECTED_BOARD=am1-s9"),
              _c("scripts/lib/sysupgrade_archive_admission.sh",
                 "dcent_sysupgrade_archive_admit"),
              _c("br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos/sysupgrade-uboot-env-admission.sh",
                 "dcent_zynq_uboot_env_admit"),
              _c("br2_external_dcentos/board/zynq/post-build.sh",
                 "sysupgrade-archive-admission.sh"),),
        check="scripts/test_sysupgrade_uboot_env_admission.sh, "
              "test_sysupgrade_ubi_identity.sh, test_sysupgrade_ubi_node.sh, "
              "test_sysupgrade_mount_identity.sh.",
        checks=(_c("scripts/test_sysupgrade_uboot_env_admission.sh",
                   "dcent_zynq_uboot_env_admit"),
                _c("scripts/test_sysupgrade_ubi_identity.sh",
                   "dcent_ubi_identity_admit"),
                _c("scripts/test_sysupgrade_ubi_node.sh",
                   "dcent_ubi_node_admit"),
                _c("scripts/test_sysupgrade_mount_identity.sh",
                   "mount")),  # mount-identity gate exercised by name below
        evidence="T0",
    ),
    Transition(
        "RC1-ZYNQ-SYSUPGRADE-FIRST-INSTALL", "install",
        "admitted", "inactive UBI slot written + boot env flipped",
        "sysupgrade writes kernel/rootfs to the INACTIVE slot via "
        "dcent_ubi_update_volume (ubiupdatevol) inside the transaction "
        "lock/workspace, then flips firmware=/first_boot=/upgrade_stage with "
        "fw_setenv; geometry ceilings via sysupgrade-zynq-geometry.sh.",
        mech=(_c("br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin/sysupgrade",
                 "dcent_ubi_update_volume", "fw_setenv"),
              _c("br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin/sysupgrade",
                 "payload_fits_ubi_volume"),),
        check="scripts/test_sysupgrade_transaction_lock.sh, "
              "test_sysupgrade_transaction_workspace.sh, "
              "test_sysupgrade_package_input.sh, test_sysupgrade_resource_"
              "ledger.sh, test_zynq_sysupgrade_geometry.sh (host, T0); "
              "offline full-transaction harness scripts/test_zynq_nandsim_"
              "geometry.sh + stage1_first_install_offline_nandsim_harness.sh "
              "(canonical-env guest, T1; OFFLINE_NANDSIM_PROOF_OK sentinels "
              "retained under output/beta-xil-20260617/offline-evidence-*).",
        checks=(_c("scripts/test_sysupgrade_transaction_lock.sh",
                   "dcent_sysupgrade_lock_acquire"),
                _c("scripts/test_sysupgrade_transaction_workspace.sh",
                   "dcent_sysupgrade_workspace_create"),
                _c("scripts/test_zynq_sysupgrade_geometry.sh",
                   "geometry"),
                _c("scripts/test_zynq_nandsim_geometry.sh",
                   "nandsim"),
                _c("scripts/stage1_first_install_offline_nandsim_harness.sh",
                   "nandsim")),
        evidence="T0+T1",
    ),
    Transition(
        "RC1-ZYNQ-SYSUPGRADE-FIRST-INSTALL", "first-boot",
        "env flipped, rebooted", "slot committed as good",
        "board/zynq/rootfs-overlay/etc/init.d/S99upgrade clears upgrade_stage "
        "ONLY after the 5-point boot-success contract (network+SSH, daemon "
        "running, :80/:8080 answer, real /api/system/health uptime, "
        "same-PID survival window); S99verify is report-only.",
        mech=(_c("br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S99upgrade",
                 "MIN_HEALTHY_UPTIME_S", "upgrade_stage"),
              _c("br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S99verify",
                 "report-only"),),
        check="scripts/test_s99upgrade_commit_refusals.sh, "
              "test_s99upgrade_failed_health_no_commit.sh, "
              "test_s99upgrade_ssh_soft_pass.sh, "
              "test_s99verify_commit_authority.sh, test_s99_health_verdict.sh.",
        checks=(_c("scripts/test_s99upgrade_commit_refusals.sh",
                   "S99upgrade"),
                _c("scripts/test_s99upgrade_failed_health_no_commit.sh",
                   "S99upgrade"),
                _c("scripts/test_s99verify_commit_authority.sh",
                   "S99verify")),
        evidence="T0",
    ),
    Transition(
        "RC1-ZYNQ-SYSUPGRADE-FIRST-INSTALL", "rollback",
        "failed/undesired new slot", "known-good slot or stock restored",
        "am1-s9 auto-revert is NOT claimed: recovery is operator-mediated "
        "(serial/SD recovery + scripts/revert_to_stock_s9.sh + "
        "am1_nand_backup_* restore); version floor refuses downgrades "
        "(enforce_sysupgrade_version_floor; allow_signed_downgrade absent).",
        mech=(_c("scripts/revert_to_stock_s9.sh", "revert"),
              _c("scripts/am1_nand_backup_execute.py", "def main"),),
        check="scripts/test_s9_restore_containment.sh, "
              "scripts/test_validate_am1_nand_backup.py, "
              "scripts/test_ota_version_monotonicity.sh (rollback floor).",
        checks=(_c("scripts/test_s9_restore_containment.sh",
                   "restore"),
                _c("scripts/test_validate_am1_nand_backup.py",
                   "class Am1EvidenceTests"),
                _c("scripts/test_ota_version_monotonicity.sh",
                   "monotonicity")),
        evidence="T0",
    ),
    # ---------------- RC2 am2-s19jpro device-side self-update ----------------
    Transition(
        "RC2-ZYNQ-SYSUPGRADE-SELF-UPDATE", "offer",
        "published feed", "update offered to am2-s19j",
        "channel_feed.rs::select_update admits SelfUpdateOnly rows for the "
        "exact installed board (generic route filter; am1-s9 fixture proves "
        "the selection + refusal classes).",
        mech=(_c("dcentrald/dcentrald-api/src/channel_feed.rs",
                 "fn select_update"),),
        check="channel_feed.rs fixture tests + toolbox consumer "
              "dcent-toolbox/tests/test_channel_feed.py (catalog explicit-"
              "trust, no unsigned fallback) via scripts/test_channel_feed.sh.",
        checks=(_c("dcentrald/dcentrald-api/src/channel_feed.rs",
                   "fn replayed_older_equal_and_floor_selections_refuse_with_exact_messages"),
                _c("../dcent-toolbox/tests/test_channel_feed.py",
                    "def test_shared_actual_signed_fixture_and_catalog",
                    "def test_catalog_explicit_trust_has_no_unsigned_or_historical_fallback"),),
        evidence="T0",
    ),
    Transition(
        "RC2-ZYNQ-SYSUPGRADE-SELF-UPDATE", "download+apply",
        "update offered", "worker launched on pinned bytes",
        "channel_download staged download -> update_job.rs::launch_pinned -> "
        "board/common/rootfs-overlay/usr/libexec/dcentos/dcentos-update-job.py"
        "::launch_job (journal, digest re-measure, RAM reservation, fork "
        "worker running /usr/sbin/sysupgrade --stop-miner -f).",
        mech=(_c("br2_external_dcentos/board/common/rootfs-overlay/usr/libexec/dcentos/dcentos-update-job.py",
                 "def launch_job", "/usr/sbin/sysupgrade"),
              _c("dcentrald/dcentrald-api/src/update_job.rs",
                 "fn launch_pinned"),),
        check="update_job.rs tests (exact selection, replay refusal, receipt "
              "binding, boot-observation promotion) + test_update_job.py / "
              "test_update_observer.py on the helper scripts.",
        checks=(_c("dcentrald/dcentrald-api/src/update_job.rs",
                   "fn launch_receipt_must_bind_the_reserved_package_to_this_job_and_boot"),
                _c("scripts/test_update_job.py", "class UpdateJobTests"),
                _c("scripts/test_update_observer.py",
                   "class UpdateObserverTests")),
        evidence="T0",
    ),
    Transition(
        "RC2-ZYNQ-SYSUPGRADE-SELF-UPDATE", "signature+admission",
        "worker package", "verified + board/env admitted",
        "am2-s19jpro variant sysupgrade: same MANIFEST.sig contract plus the "
        "ambiguous-platform refusal (zynq-bm3-am2 requires guided "
        "DCENT_ALLOW_AM2_S19J_AMBIGUOUS_BOS_PLATFORM after host gates); "
        "am2-native-ota.sh joins every env write to the canonical writer.",
        mech=(_c("br2_external_dcentos/board/zynq/am2-s19jpro/rootfs-overlay/usr/sbin/sysupgrade",
                 "DCENT_ALLOW_AM2_S19J_AMBIGUOUS_BOS_PLATFORM",
                 "am2_ota_commit_script"),
              _c("br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos/am2-native-ota.sh",
                 "fw_setenv"),),
        check="scripts/test_media_gate_delegates.py (all three am2 callers "
              "join the canonical environment writer; commented/redirected/"
              "unverified calls refuse).",
        checks=(_c("scripts/test_media_gate_delegates.py",
                   "class MediaDelegateContracts",
                   "def test_all_three_actual_am2_callers_join_the_canonical_environment_writer"),),
        evidence="T0",
    ),
    Transition(
        "RC2-ZYNQ-SYSUPGRADE-SELF-UPDATE", "install",
        "admitted", "inactive slot written + native env transaction",
        "scripts/lib/am2_ota_boot.py::transition mints the complete native "
        "boot-environment transaction (dcent_native_transaction nonce, "
        "dcent_native_dispatch with upgrade_stage handling); sysupgrade "
        "writes the inactive UBI slot then am2_ota_apply_environment commits.",
        mech=(_c("scripts/lib/am2_ota_boot.py",
                 "def transition", "dcent_native_transaction"),
              _c("br2_external_dcentos/board/zynq/am2-s19jpro/rootfs-overlay/usr/sbin/sysupgrade",
                 "am2_ota_apply_environment"),),
        check="scripts/test_am2_native_ota.py (complete forward+rollback "
              "transactions preserve unrelated keys; replay + command-"
              "injection refused) + the shared sysupgrade_* battery.",
        checks=(_c("scripts/test_am2_native_ota.py",
                   "def test_complete_forward_and_rollback_preserve_unrelated_keys_and_absence",
                   "def test_rollback_cannot_replay_an_older_update_or_inject_commands"),),
        evidence="T0 (canonical env WSL)",
    ),
    Transition(
        "RC2-ZYNQ-SYSUPGRADE-SELF-UPDATE", "first-boot",
        "env committed, rebooted", "slot committed as good",
        "am2 variant S99upgrade/S99verify boot-success contract (per-variant "
        "overlays under board/zynq/am2-s19jpro/rootfs-overlay/etc/init.d/) "
        "with board-target v6 verification.",
        mech=(_c("br2_external_dcentos/board/zynq/am2-s19jpro/rootfs-overlay/etc/init.d/S82dcentrald",
                 "dcentrald"),),
        check="scripts/test_s99verify_v6_board_target.sh + the shared S99 "
              "commit/health battery.",
        checks=(_c("scripts/test_s99verify_v6_board_target.sh",
                   "board_target"),),
        evidence="T0",
    ),
    Transition(
        "RC2-ZYNQ-SYSUPGRADE-SELF-UPDATE", "rollback",
        "failed new slot", "previous slot / stock",
        "scripts/lib/am2_ota_boot.py::rollback_script (nonce-bound, "
        "replay-proof) + U-Boot upgrade_stage/dcent_native_fallback A/B "
        "fallback; stock revert via revert_to_stock_xil.sh / _s19_am2.sh and "
        "am2_nand_backup_* restore.",
        mech=(_c("scripts/lib/am2_ota_boot.py", "def rollback_script"),
              _c("scripts/revert_to_stock_xil.sh", "revert-manifests"),),
        check="test_am2_native_ota.py::test_rollback_after_pending_committed_"
              "and_automatic_fallback + test_validate_am2_nand_backup.py.",
        checks=(_c("scripts/test_am2_native_ota.py",
                   "def test_rollback_after_pending_committed_and_automatic_fallback"),
                _c("scripts/test_validate_am2_nand_backup.py",
                   "class Am2NandBackupEvidenceTests")),
        evidence="T0",
    ),
    Transition(
        "RC2-ZYNQ-SYSUPGRADE-SELF-UPDATE", "apply-maturity-gate",
        "update offered", "in-firmware OTA maturity gate decision",
        "Drop-1 operator decision 4 promised an in-firmware OTA maturity "
        "gate 'in the next drop'; nothing is in the daemon at HEAD "
        "(toolbox --accept-risk covers host-side only).",
        mech=(_c("scripts/check_install_path_honesty.py",
                 "install"),),
        check="None at HEAD: no daemon-side maturity gate test exists; the "
              "deferral is recorded as freeze checklist item 5.3 (open).",
        gap=True,
        remedy="Land the daemon-side maturity gate or formally re-adjudicate "
               "the deferral in the drop-2 freeze commit (freeze checklist "
               "already owns the item; add the test name here when landed).",
    ),
    # ---------------- RC3 zynq SD boot trial ----------------
    Transition(
        "RC3-ZYNQ-SD-TRIAL", "offer",
        "published feed", "SD media NOT offered to devices",
        "channel_feed.rs::select_update refuses non-sysupgrade-tar / "
        "non-self-update rows: SD trial media is human-downloaded only.",
        mech=(_c("dcentrald/dcentrald-api/src/channel_feed.rs",
                 "fn select_update"),),
        check="channel_feed.rs test name is literally "
              "actual_signed_fixture_selects_exact_newer_update_but_never_"
              "sd_media (am1-s9i SD row refused).",
        checks=(_c("dcentrald/dcentrald-api/src/channel_feed.rs",
                   "fn actual_signed_fixture_selects_exact_newer_update_but_never_sd_media"),),
        evidence="T0",
    ),
    Transition(
        "RC3-ZYNQ-SD-TRIAL", "signature+manifest",
        "downloaded .img", "signed image verified on host",
        "scripts/sign_sd_image.py + scripts/verify_sd_image.sh with "
        "scripts/lib/sd_image_signing_gate.sh; typed boot-media manifest via "
        "scripts/write_sd_boot_media_manifest.py.",
        mech=(_c("scripts/lib/sd_image_signing_gate.sh",
                 "dcent_sd_require_complete_manifest_for_signing"),
              _c("scripts/write_sd_boot_media_manifest.py",
                   "def write_manifest"),),
        check="scripts/test_sd_signing_gate_static.sh, test_sign_sd_image.sh, "
              "test_sd_boot_media_manifest.py, test_sd_common_mbr_static.sh, "
              "test_sd_common_output_safety.sh.",
        checks=(_c("scripts/test_sd_signing_gate_static.sh",
                   "sd_image_signing_gate"),
                _c("scripts/test_sign_sd_image.sh", "sign"),
                _c("scripts/test_sd_boot_media_manifest.py",
                   "class BootMediaManifestTests"),
                _c("scripts/test_sd_common_mbr_static.sh", "mbr")),
        evidence="T0",
    ),
    Transition(
        "RC3-ZYNQ-SD-TRIAL", "install(write media)",
        "verified image", "bootable SD card",
        "scripts/write_sd_card.sh host writer + toolbox SD-card wizard "
        "(dcent sdcard); builder scripts/native_zynq_sd/* composes donor-exact "
        "boot assets (release_native_sd.py lane).",
        mech=(_c("scripts/write_sd_card.sh", "dd"),
              _c("scripts/native_zynq_sd/boot_assets.py",
                   "def _check"),),
        check="scripts/tests/test_native_zynq_sd_boot.py (donor-exact boot "
              "composition), test_release_native_sd.py (release lane), "
              "test_current_bm1398_sd_profiles.py (exact BM1398 profiles).",
        checks=(_c("scripts/tests/test_native_zynq_sd_boot.py",
                   "def test_actual_s9_legacy_kernel_and_raw_fpga"),
                _c("scripts/test_release_native_sd.py", "class NativeReleaseTests"),
                _c("scripts/test_current_bm1398_sd_profiles.py",
                   "class CurrentBm1398Tests")),
        evidence="T0",
    ),
    Transition(
        "RC3-ZYNQ-SD-TRIAL", "admission(ephemeral)",
        "SD inserted, booted", "no persistent mutation admitted",
        "board/common/rootfs-overlay/usr/libexec/dcentos/"
        "zynq-external-media-ephemeral.sh forces ephemeral posture for "
        "external-media boots (no durable writes from SD trial).",
        mech=(_c("br2_external_dcentos/board/common/rootfs-overlay/usr/libexec/dcentos/zynq-external-media-ephemeral.sh",
                 "ephemeral"),),
        check="scripts/test_zynq_external_media_ephemeral_policy.sh "
              "(mount-shim behavioral + ordered-policy static checks).",
        checks=(_c("scripts/test_zynq_external_media_ephemeral_policy.sh",
                   "zynq-external-media-ephemeral"),),
        evidence="T0",
    ),
    Transition(
        "RC3-ZYNQ-SD-TRIAL", "first-boot",
        "card in miner, power on", "DCENT_OS running from SD",
        "Boot composition proven desk-side (test_native_zynq_sd_boot.py + "
        "test_native_zynq_sd_ssh/startup/storage under scripts/tests/); "
        "physical cold boot on each SKU is live evidence, out of desk scope.",
        mech=(_c("scripts/native_zynq_sd/materialize_root.py", "def materialize"),),
        check="scripts/tests/test_native_zynq_sd_ssh.py + "
              "test_native_zynq_sd_startup.py + test_native_zynq_sd_storage.py "
              "(desk composition), test_guided_install.py SD-route rows.",
        checks=(_c("scripts/tests/test_native_zynq_sd_ssh.py",
                   "def test_actual_bind_and_fixed_operator_link_for_all_routes"),
                _c("scripts/tests/test_native_zynq_sd_startup.py",
                   "def test_complete_startup_orders_storage_before_readiness"),
                _c("scripts/tests/test_native_zynq_sd_storage.py",
                   "def test_exact_boot_and_target_data_identity"),
                _c("../dcent-toolbox/tests/test_guided_install.py",
                    "def test_catalog_loads_and_has_all_train_routes")),
        evidence="T0",
    ),
    Transition(
        "RC3-ZYNQ-SD-TRIAL", "rollback",
        "SD trial running", "stock/NAND state (unchanged)",
        "Rollback = power off and remove the card; the ephemeral policy "
        "guarantees the trial wrote nothing durable.",
        mech=(_c("br2_external_dcentos/board/common/rootfs-overlay/usr/libexec/dcentos/zynq-external-media-ephemeral.sh",
                 "ephemeral"),),
        check="scripts/test_zynq_external_media_ephemeral_policy.sh "
              "(same gate machine-checks the nothing-durable property).",
        checks=(_c("scripts/test_zynq_external_media_ephemeral_policy.sh",
                   "require_order"),),
        evidence="T0",
    ),
    Transition(
        "RC3-ZYNQ-SD-TRIAL", "matrix-ratification",
        "feed ships SD images for 4 BM1398 lanes", "matrix policy admits them",
        "am2-s19/s19a/s19plus/t19 SD lanes ship real artifacts while "
        "board_desc.rs still binds ZYNQ_RUNTIME_ONLY_ENABLEMENT (media "
        "denied/not_implemented) - ADJ-11 Class A, matrix-stale.",
        mech=(_c("dcentrald/dcentrald-common/src/install_matrix.rs",
                 "fn committed_install_matrix_json_matches_generator"),),
        check="The divergence is machine-detected (test_check_feed_matrix_"
              "divergence.py pins the 9 adjudicated rows; endgame gate "
              "refuses drop-2 until ratified) - the ratification itself is "
              "an operator action, not a test.",
        checks=(_c("scripts/test_check_feed_matrix_divergence.py",
                   "class HeadDriftPinTests"),),
        evidence="T0 (detection)",
        gap=True,
        remedy="Operator ratifies adjudication section 6.1 (Class A -> "
               "S17/s19pro media precedent), regen matrix+TSV+Rust pins, "
               "then the gate exits 0 (already sequenced before drop-2).",
    ),
    # ---------------- RC4 amlogic self_update rows ----------------
    Transition(
        "RC4-AML-PACKAGE-SELF-UPDATE", "offer",
        "published feed", "update offered to amlogic board",
        "channel_feed.rs::select_update admits SelfUpdateOnly rows for exact "
        "boards; an am3 device therefore SEES the offer (ADJ-11's "
        "device-visible false advertisement).",
        mech=(_c("dcentrald/dcentrald-api/src/channel_feed.rs",
                 "ChannelInstallRoute::SelfUpdateOnly"),),
        check="No test pins the amlogic offer/apply failure mode end-to-end "
              "(generic route-filter tests cover selection classes only).",
        checks=(_c("scripts/test_check_feed_matrix_divergence.py",
                   "def test_self_update_refused_over_mechanism_none"),),
        evidence="T0 (gate detects the label divergence)",
        gap=True,
        remedy="Cheapest: extend scripts/test_amlogic_native_package_targets."
               "py with a negative pin (no amlogic overlay ships usr/sbin/"
               "sysupgrade) + one channel_feed.rs test refusing amlogic "
               "self-update selection until storage policy is admitted; "
               "primary fix is the ADJ-11 Class B relabel.",
    ),
    Transition(
        "RC4-AML-PACKAGE-SELF-UPDATE", "signature+manifest",
        "operator-downloaded tar", "signed package verified",
        "scripts/verify_sysupgrade_signature.sh verifies any board's signed "
        "sysupgrade contract; matrix pins amlogic rows as never-public-"
        "install targets.",
        mech=(_c("scripts/verify_sysupgrade_signature.sh", "verify"),
              _c("dcentrald/dcentrald-common/src/install_matrix.rs",
                 "fn amlogic_rows_are_never_public_install_targets"),),
        check="scripts/test_verify_sysupgrade_signature.sh (am1-s9 fixture) "
              "+ install_matrix.rs amlogic triple-pin.",
        checks=(_c("scripts/test_verify_sysupgrade_signature.sh",
                   "MANIFEST.sig"),),
        evidence="T0",
    ),
    Transition(
        "RC4-AML-PACKAGE-SELF-UPDATE", "apply(install)",
        "offer accepted on device", "update job executes installer",
        "The device update job runs /usr/sbin/sysupgrade (board/common "
        "dcentos-update-job.py) - but NO amlogic overlay ships a sysupgrade "
        "binary, so the job fails fail-closed (command_failed; no brick). "
        "Persistent install is adjudicated package-only (mechanism: none).",
        mech=(_c("br2_external_dcentos/board/common/rootfs-overlay/usr/libexec/dcentos/dcentos-update-job.py",
                 "/usr/sbin/sysupgrade"),),
        check="No machine-check pins this absence; the absence itself is the "
              "adjudicated posture (triply pinned matrix-side).",
        absent_files=(
            "br2_external_dcentos/board/amlogic/rootfs-overlay/usr/sbin/sysupgrade",
        ),
        gap=True,
        remedy="Keep absence + pin it: one negative test asserting no amlogic "
               "board dir contains usr/sbin/sysupgrade (rot-detects both an "
               "accidental ship and a silent policy flip).",
    ),
    Transition(
        "RC4-AML-PACKAGE-SELF-UPDATE", "operator-install",
        "signed package + operator", "persistent DCENT_OS install",
        "scripts/install_amlogic_persistent.sh: backup/validate/dry-run ONLY "
        "(CLEAR_FOR_FLASH=false; flash steps 6-10 are the unreachable future "
        "mutation contract).",
        mech=(_c("scripts/install_amlogic_persistent.sh",
                 "CLEAR_FOR_FLASH=false"),),
        check="scripts/test_l12_amlogic_install.sh + "
              "test_amlogic_seven_mtd_package.py + test_classic_aml_signed_"
              "entry.py + test_classic_aml_upgrade_gate.py pin the "
              "package-only fail-closed posture.",
        checks=(_c("scripts/test_l12_amlogic_install.sh",
                   "test_amlogic_seven_mtd_package"),
                _c("scripts/test_amlogic_seven_mtd_package.py",
                   "class SevenMtdPackageTest"),
                _c("scripts/test_classic_aml_signed_entry.py",
                   "class SignedClassicEntryTest"),
                _c("scripts/test_classic_aml_upgrade_gate.py",
                   "class ClassicUpgradeGate")),
        evidence="T0",
        gap=True,
        remedy="ADJ-11 Class B resolution: relabel am3-s19jpro-aml to "
               "operator_staged and ratify Option 1 (honest package-only "
               "token) for the staged four; the signing gate already blocks "
               "drop-2 until this lands.",
    ),
    Transition(
        "RC4-AML-PACKAGE-SELF-UPDATE", "first-boot",
        "(if installed by lab path)", "boot commit",
        "board/amlogic/rootfs-overlay/etc/init.d/S99upgrade recovery-flag "
        "0x02->0x03 promote + firstboot WAL (require_ota_mutation_policy + "
        "require_amlogic_ota08_identity gates).",
        mech=(_c("br2_external_dcentos/board/amlogic/rootfs-overlay/etc/init.d/S99upgrade",
                 "require_amlogic_ota08_identity", "replay_pending_env_clear"),),
        check="scripts/test_amlogic_s99upgrade_wal_durability.sh + "
              "scripts/test_s19k_aml_install_safety.py (recovery-flag "
              "fixtures, WAL replay, commit refusals).",
        checks=(_c("scripts/test_amlogic_s99upgrade_wal_durability.sh",
                   "S99upgrade"),
                _c("scripts/test_s19k_aml_install_safety.py",
                   "class S19kAmlInstallSafetyTests")),
        evidence="T0",
    ),
    Transition(
        "RC4-AML-PACKAGE-SELF-UPDATE", "rollback",
        "unwanted DCENT state on amlogic", "stock restored",
        "scripts/recover_amlogic_to_stock.sh + restore_amlogic_mtd5_from_"
        "backup.sh + revert_to_stock_am3_aml_*.sh (recovery-flag 0x02 path; "
        "env restore + nvdata erase).",
        mech=(_c("scripts/recover_amlogic_to_stock.sh", "recover"),
              _c("scripts/restore_amlogic_mtd5_from_backup.sh", "mtd5"),),
        check="test_s19k_aml_install_safety.py recovery fixtures + "
              "test_amlogic_uninstall_containment.sh + test_amlogic_boot_"
              "safe_state.sh.",
        checks=(_c("scripts/test_s19k_aml_install_safety.py",
                   "recover_amlogic_to_stock"),
                _c("scripts/test_amlogic_uninstall_containment.sh",
                   "uninstall"),
                _c("scripts/test_amlogic_boot_safe_state.sh",
                   "S37board_setup")),
        evidence="T0",
    ),
    # ---------------- RC5 amlogic operator_staged rows ----------------
    Transition(
        "RC5-AML-PACKAGE-OPERATOR-STAGED", "offer",
        "published feed", "device refuses; operator is the route",
        "select_update's route filter refuses operator_staged rows "
        "('external-media or operator install route') - the device never "
        "self-offers these.",
        mech=(_c("dcentrald/dcentrald-api/src/channel_feed.rs",
                 "operator install route"),),
        check="channel_feed.rs fixture test (SD/operator rows refused) + "
              "test_check_feed_matrix_divergence.py "
              "test_operator_staged_admitted_passes (contract side).",
        checks=(_c("dcentrald/dcentrald-api/src/channel_feed.rs",
                   "fn actual_signed_fixture_selects_exact_newer_update_but_never_sd_media"),
                _c("scripts/test_check_feed_matrix_divergence.py",
                   "def test_operator_staged_admitted_passes")),
        evidence="T0",
    ),
    Transition(
        "RC5-AML-PACKAGE-OPERATOR-STAGED", "signature+staging",
        "operator holds tar", "package validated + staged",
        "scripts/prepare_s19k_aml_install_candidate.py / prepare_classic_aml_"
        "install_candidate.py / prepare_nopic_aml_install_candidate.py "
        "produce validated staged candidates; pre-flash profile validation "
        "via scripts/pre_flash_validate.sh (amlogic profiles).",
        mech=(_c("scripts/prepare_s19k_aml_install_candidate.py", "def main"),
              _c("scripts/pre_flash_validate.sh", "profile"),),
        check="scripts/test_s19k_aml_stage1_audit.py (staged candidate "
              "audit, non-authorizing), test_prepare_classic_aml_install_"
              "candidate.py, test_s19kpro_nopic_storage.py / test_bm1362_"
              "nopic_storage.py (nopic lanes), test_pre_flash_validate_"
              "amlogic_profiles.sh.",
        checks=(_c("scripts/test_s19k_aml_stage1_audit.py",
                   "def test_fixture_matrix_proves_ordering_and_remains_non_authorizing"),
                _c("scripts/test_prepare_classic_aml_install_candidate.py",
                   "def test_component_resize_alignment_and_exact_unrelated_bytes"),
                _c("scripts/test_s19kpro_nopic_storage.py",
                   "class StartupScripts"),
                _c("scripts/test_pre_flash_validate_amlogic_profiles.sh",
                   "pre_flash_validate")),
        evidence="T0",
    ),
    Transition(
        "RC5-AML-PACKAGE-OPERATOR-STAGED", "install",
        "staged package", "runtime applied to device",
        "The staged mechanism is deliberately undefined (matrix: "
        "update_mechanism none, storage_topology unknown); the train note "
        "says 'signed runtime package only; no supported persistent or "
        "media installation route'.",
        mech=(_c("scripts/release_train.py",
                 "Signed runtime package only"),),
        check="Endgame divergence gate refuses publishing these rows until "
              "the contract defines the mechanism (Option 1/2).",
        checks=(_c("scripts/test_check_feed_matrix_divergence.py",
                   "def test_self_update_refused_over_mechanism_none"),),
        evidence="T0 (gate holds the line)",
        gap=True,
        remedy="Same ADJ-11 Class B operator ratification (Option 1 "
               "recommended: ratify operator_staged as the honest "
               "package-only token in the same commit as the gate rule).",
    ),
    Transition(
        "RC5-AML-PACKAGE-OPERATOR-STAGED", "first-boot+rollback",
        "lab-installed amlogic unit", "commit + stock restore",
        "Same amlogic S99upgrade/S99verify machinery and stock-recovery "
        "scripts as RC4 (shared family overlay).",
        mech=(_c("br2_external_dcentos/board/amlogic/rootfs-overlay/etc/init.d/S99upgrade",
                 "commit_recovery_flag"),),
        check="test_amlogic_s99upgrade_wal_durability.sh + "
              "test_s19k_aml_install_safety.py + "
              "test_amlogic_uninstall_containment.sh (RC4 rows, shared).",
        checks=(_c("scripts/test_s19k_aml_install_safety.py",
                   "class S19kAmlInstallSafetyTests"),),
        evidence="T0",
    ),
    # ---------------- RC6 beaglebone SD payload ----------------
    Transition(
        "RC6-BB-SD-PAYLOAD-OPERATOR-STAGED", "offer",
        "published feed", "device refuses; operator is the route",
        "select_update refuses sd-payload-tar/operator_staged rows; the "
        "toolbox route catalog carries the row for the guided flow.",
        mech=(_c("dcentrald/dcentrald-api/src/channel_feed.rs",
                 "operator install route"),),
        check="channel_feed.rs fixture refusal test + toolbox catalog honesty "
              "(test_guided_install.py route rows).",
        checks=(_c("dcentrald/dcentrald-api/src/channel_feed.rs",
                   "fn actual_signed_fixture_selects_exact_newer_update_but_never_sd_media"),
                _c("../dcent-toolbox/tests/test_guided_install.py",
                    "def test_catalog_loads_and_has_all_train_routes")),
        evidence="T0",
    ),
    Transition(
        "RC6-BB-SD-PAYLOAD-OPERATOR-STAGED", "signature+staging",
        "operator holds payload tar", "payload validated + SD built",
        "scripts/build_am3_bb_sd_disk_image.sh (+ finalize_am3_bb_sd_p2_"
        "windows.ps1 / write_am3_bb_sd_physical_windows.ps1) builds the "
        "two-partition SD; check_am3_bb_hardware_contract.py enforces the BB "
        "contract.",
        mech=(_c("scripts/build_am3_bb_sd_disk_image.sh", "MLO"),
              _c("scripts/check_am3_bb_hardware_contract.py",
                   "def main"),),
        check="scripts/test_build_am3_bb_nand_recovery_media.py + "
              "test_am3_bb_hardware_contract.py + toolbox "
              "test_am3_bb_install_evidence.py.",
        checks=(_c("scripts/test_build_am3_bb_nand_recovery_media.py",
                   "def test_helper_requires_static_arm_executable_and_bounded_load_segments"),
                _c("scripts/test_am3_bb_hardware_contract.py",
                   "class HardwareContractGateTests"),
                _c("../dcent-toolbox/tests/test_am3_bb_install_evidence.py",
                    "def test_exact_archives_produce_evidence_not_install_authority")),
        evidence="T0",
    ),
    Transition(
        "RC6-BB-SD-PAYLOAD-OPERATOR-STAGED", "admission",
        "SD booted BB unit", "NAND install forbidden",
        "The canonical BB procedure is external-media/tmp-only: NAND, "
        "sysupgrade, fw_setenv, U-Boot mutation and Zynq/Amlogic installers "
        "are forbidden on this lane (BP-AM3-BB-GPIO59-WATCHDOG).",
        mech=(_c("scripts/build_am3_bb_nand_capsule.py", "def main"),),
        check="scripts/test_am3_bb_nand_window.py + toolbox "
              "test_am3_bb_nand_first_install.py (window/nand containment).",
        checks=(_c("scripts/test_am3_bb_nand_window.py", "class BBNandTests"),
                _c("../dcent-toolbox/tests/test_am3_bb_nand_first_install.py",
                    "def test_contract_pins_schema_package_type_and_mechanism")),
        evidence="T0",
    ),
    Transition(
        "RC6-BB-SD-PAYLOAD-OPERATOR-STAGED", "first-boot",
        "SD inserted, power on", "DCENT_OS running from SD",
        "Desk composition proven (initramfs payload, arch guard "
        "lib/buildroot_rootfs_arch_guard.sh); the physical SD-first cold "
        "boot is DEFERRED (feedback_am3_bb_79_sd_first_deferred: needs a "
        "different physical SD card or UART capture).",
        mech=(_c("scripts/lib/buildroot_rootfs_arch_guard.sh",
                 "arch"),),
        check="Composition/arch checks exist (test_am3_rootfs_dhcp.py, "
              "build scripts' tests); no desk check can prove the deferred "
              "physical cold boot.",
        checks=(_c("scripts/test_am3_rootfs_dhcp.py",
                   "class NetworkAuditTests"),),
        evidence="T0 (composition only)",
        gap=True,
        remedy="Either capture a UART-attended SD-first cold boot on .79 "
               "(live, operator-gated) or keep the route honestly labeled "
               "trial/staged in the catalog; do not claim boot.",
    ),
    Transition(
        "RC6-BB-SD-PAYLOAD-OPERATOR-STAGED", "rollback",
        "SD trial on BB", "LuxOS/stock restored",
        "Power off + remove card; LuxOS /tmp posture restore via "
        "scripts/revert_to_stock_am335x_bb.sh (+_s19jpro.sh) and "
        "am3_bb_nand_backup_* restore; am3_bb_sd_recovery_probe.sh.",
        mech=(_c("scripts/revert_to_stock_am335x_bb.sh", "revert"),
              _c("scripts/am3_bb_sd_recovery_probe.sh", "recovery"),),
        check="scripts/test_validate_am3_bb_nand_backup.py + "
              "test_build_am3_bb_nand_recovery_media.py (recovery media).",
        checks=(_c("scripts/test_validate_am3_bb_nand_backup.py",
                   "class Am3BbEvidenceTests"),
                _c("scripts/test_build_am3_bb_nand_recovery_media.py",
                   "def test_media_geometry_preserves_resident_loader_and_allocates_backup_capacity")),
        evidence="T0",
    ),
)


# ---------------------------------------------------------------------------
# Checker
# ---------------------------------------------------------------------------


def _resolve(relative: str) -> Path:
    candidate = (PROJECT / relative).resolve()
    root = REPO_ROOT.resolve()
    if root not in candidate.parents and candidate != root:
        raise ValueError(f"citation escapes the workspace repo: {relative}")
    return candidate


def _contains(path: Path, symbol: str) -> bool:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return symbol in text


def check_transitions(transitions=TRANSITIONS) -> list:
    """Return a list of failure strings (empty = healthy)."""
    failures = []
    route_ids = {route.route_id for route in ROUTES}
    seen = set()
    for row in transitions:
        label = f"[{row.route}/{row.step}]"
        if row.route not in route_ids:
            failures.append(f"{label} unknown route id")
        key = (row.route, row.step)
        if key in seen:
            failures.append(f"{label} duplicate step")
        seen.add(key)
        if not row.mechanism:
            failures.append(f"{label} missing mechanism description")
        for citation in row.mech:
            path = _resolve(citation["path"])
            if not path.is_file():
                failures.append(f"{label} mechanism file missing: {citation['path']}")
                continue
            for symbol in citation["symbols"]:
                if symbol and not _contains(path, symbol):
                    failures.append(
                        f"{label} mechanism symbol {symbol!r} not found in {citation['path']}"
                    )
        if row.gap:
            if not row.remedy:
                failures.append(f"{label} GAP row without cheapest-remedy proposal")
            if row.checks and not row.check:
                failures.append(f"{label} GAP row must describe its check textually")
            for absent in row.absent_files:
                path = _resolve(absent)
                if path.exists():
                    failures.append(
                        f"{label} stale gap pin (file now exists): {absent}"
                    )
        else:
            if not row.checks:
                failures.append(f"{label} covered row without a machine-check citation")
                continue
            if not row.evidence:
                failures.append(f"{label} covered row without evidence class")
            for citation in row.checks:
                path = _resolve(citation["path"])
                if not path.is_file():
                    failures.append(f"{label} check file missing: {citation['path']}")
                    continue
                for symbol in citation["symbols"]:
                    if symbol and not _contains(path, symbol):
                        failures.append(
                            f"{label} check symbol {symbol!r} not found in {citation['path']}"
                        )
    return failures


def summarize(transitions=TRANSITIONS) -> dict:
    covered = [row for row in transitions if not row.gap]
    gapped = [row for row in transitions if row.gap]
    per_route = {}
    for row in transitions:
        stats = per_route.setdefault(row.route, {"covered": 0, "gapped": 0})
        stats["gapped" if row.gap else "covered"] += 1
    return {
        "route_classes": len(ROUTES),
        "feed_lanes": sum(len(route.lanes) for route in ROUTES),
        "transitions": len(transitions),
        "covered": len(covered),
        "gapped": len(gapped),
        "per_route": per_route,
        "gap_steps": [f"{row.route}/{row.step}" for row in gapped],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify the K2 install-route desk-proof transition table."
    )
    parser.add_argument("--json", action="store_true",
                        help="machine-readable report")
    args = parser.parse_args(argv)

    failures = check_transitions(TRANSITIONS)
    summary = summarize(TRANSITIONS)
    if args.json:
        print(json.dumps({"summary": summary, "failures": failures}, indent=2))
    else:
        print(
            f"route classes: {summary['route_classes']}  "
            f"feed lanes: {summary['feed_lanes']}  "
            f"transitions: {summary['transitions']} "
            f"(covered {summary['covered']}, gapped {summary['gapped']})"
        )
        for route, stats in sorted(summary["per_route"].items()):
            print(
                f"  {route:40s} covered={stats['covered']} gapped={stats['gapped']}"
            )
        if summary["gap_steps"]:
            print("gap steps:")
            for step in summary["gap_steps"]:
                print(f"  ! {step}")
        if failures:
            print("FAILURES (proof rot):")
            for failure in failures:
                print(f"  x {failure}")
            return 1
        print("OK: every cited mechanism/check file+symbol exists; gap pins hold.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
