"""RG-41 decision sites on the Toolbox install, package, media and wizard entry paths."""

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


SOURCES = (
    "core/amlogic_sd_burn_card",
    "core/preflight", "core/installer", "core/guided_install", "core/install_preflight", "core/install_package",
    "core/sd_first_install", "core/stock_s19_first_install", "core/upgrade/executor",
    "cli/commands/install", "cli/commands/ota", "cli/commands/sdcard",
    "tui/widgets/install_wizard", "tui/tools/wrappers/install",
)


def policy_sites(root):
    policy_fields = {"install_authorization", "public_beta_install", "install_authorized",
                     "installable_artifact", "persistent_update_allowed", "admission_ring",
                     "accept_degraded_hardware", "accept_risk", "support_tier", "tier", "self_update_denied",
                     "customer_writable", "WRITE_BLOCK_STATUSES", "external_media_write_allowed", "signature_status", "assumed_origin"}
    sites = {}
    for path in SOURCES:
        tree = ast.parse((root / (path + ".py")).read_text(encoding="utf-8"))
        sites[path] = set()

        def visit(node, owner):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                owner = node.name
            if isinstance(node, (ast.If, ast.IfExp)):
                fields = {part.attr if isinstance(part, ast.Attribute) else part.id
                          for part in ast.walk(node.test) if isinstance(part, (ast.Attribute, ast.Name))}
                if path == "core/amlogic_sd_burn_card" and fields & {"vendor_recovery_only", "accept_s19xp_stock_erase"}:
                    sites[path].add(owner)
                literals = {part.value for part in ast.walk(node.test) if isinstance(part, ast.Constant)
                            and isinstance(part.value, str)}
                if (path == "core/preflight" and "nack" in literals) or fields & policy_fields or literals & {"accept_risk", "risk_warning", "denied", "Unsupported",
                                                         "accept_unsigned_package_lab_only", "assume_origin", "customer_writable"}:
                    sites[path].add(owner)
            if isinstance(node, ast.Raise) and node.exc:
                reason = ast.unparse(node.exc).lower()
                if any(term in reason for term in ("signature", "wrong target", "board mismatch", "refused")):
                    sites[path].add(owner)
            if isinstance(node, ast.Dict):
                if any(isinstance(key, ast.Constant) and key.value in {"state", "status", "verdict"}
                       and isinstance(value, ast.Constant) and isinstance(value.value, str)
                       and ("refus" in value.value or value.value == "blocked")
                       for key, value in zip(node.keys, node.values)):
                    sites[path].add(owner)
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Constant):
                if node.value.value in {"blocked", "refused", "denied", "structural_refusal", "invalid", "unverifiable"}:
                    sites[path].add(owner)
            if isinstance(node, ast.Call):
                call = ast.unparse(node.func)
                if (call.endswith((".blockers.append", ".blockers.extend"))
                        or (call == "_add_unique" and node.args and ast.unparse(node.args[0]).endswith(".blockers"))
                        or (call.endswith("build_namespace") and any(k.arg == "accept_risk" for k in node.keywords))
                        or call in {"first_install_write_block", "_artifact_ioc_preflight", "errors.append", "blockers.append", "_json_error", "_fleet_local_refusal",
                                    "_ioc_preflight_decision", "destructive_origin_error", "_risk_gated_verdict",
                                    "require_restore_verified_for_write", "warning_for_row", "plan_risk_ack_pending",
                                    "_apply_package_signature_gate", "acknowledge_plan_risk", "risk_review_subject"}
                        or any(k.arg in {"state", "verdict", "status"} and isinstance(k.value, ast.Constant)
                               and k.value.value in {"refused", "blocked", "denied"} for k in node.keywords)):
                    sites[path].add(owner)
            for child in ast.iter_child_nodes(node):
                visit(child, owner)

        visit(tree, "<module>")
    return sites


REVIEWED = {
    # RG-41 / W1-D17: S21, S21 Pro, T21 and aliases. Encrypted vendor stock
    # media erase the bootloader and reboot. Use the vendor SD/USB recovery
    # procedure. test_target_matrix_covers_the_public_amlogic_set and
    # test_cli_list_matrix exercise both refusal boundaries.
    "core/amlogic_sd_burn_card": "_admit_stock_burn_inputs _refuse_non_host_output build_card_image_bytes compose_aml_burn_card parse_fat16_members plan_aml_burn_card verify_aml_burn_card",
    "core/preflight": "check_hardware_identity",
    "core/installer": (
        "_apply_install_rail_gate _apply_install_risk_gate _apply_package_board_mismatch_override_gate "
        "_apply_package_signature_gate _apply_persistent_policy_gate _apply_route_override_compatibility_gate "
        "_attach_capability_profile _avalon_signpost_blocker _finalize_plan _handle_missing_ssh_access "
        "_install_fact_capability_verdict _origin_execution_error _persistent_policy_block "
        "create_install_plan execute_install external_media_inspection_hint resume_install"
    ),
    "core/guided_install": (
        "_route_verdict _channel_verdict _risk_gated_verdict build_guided_plan compat_verdict compat_verdict_for_image "
        "render_route_table_md"
    ),
    "core/install_preflight": (
        "check_model_support check_origin_firmware support_tier_for"
    ),
    "core/install_package": (
        "_load_from_tar _openpgp_parse_detached_signature_rsa read_published_sysupgrade_pair "
        "signature_status validate"
    ),
    "core/sd_first_install": (
        "_plan_current_native_image _plan_s9_sd_first_install"
    ),
    "core/stock_s19_first_install": "first_install_write_block plan_stock_s19_first_install",
    "core/upgrade/executor": "run_upgrade_target",
    "cli/commands/install": (
        "_apply_accept_risk_aliases _artifact_ioc_preflight _emit_esp_route_input_error "
        "_emit_evidence_gap_block _emit_guided_am2_persistent_block _emit_unknown_route_error "
        "_emit_xil25_non_fan_install_block _guided_am2_input_error _ioc_preflight_decision "
        "_live_audit_decision _load_validated_install_package _resolve_plan_risk_acknowledgements "
        "_revert_op _revert_to_stock_one _risk_acknowledgement_json_error _risk_pending_plans "
        "_run_auto_unlock_revert_phase plan_op revert_op run"
    ),
    "cli/commands/ota": (
        "_package_ota_rail _run_loaded_fleet_ota fleet_op run_update_fleet"
    ),
    "cli/commands/sdcard": (
        "_print_sd_first_envelope _run_native_sd_media _run_prebuilt_amlogic artifact_mode run_am1_artifact "
        "run_am1_sibling_artifact run_aml_burn run_bm1396 run_current_native run_first_boot "
        "run_verify_card run_write run_xilinx_dcent"
    ),
    "tui/widgets/install_wizard": (
        "_run_execute action_acknowledge_risk"
    ),
    "tui/tools/wrappers/install": "_run_install",
}


def channel_refusals(sources):
    """Find conditional refusals across the whole Toolbox, including newly added modules."""
    fields = {"maturity", "install_maturity", "admission_ring", "support_tier",
              "executable_lane", "install_authorization", "public_beta_install", "customer_writable"}
    pattern = re.compile(r"\b(?:" + "|".join(sorted(fields)) + r")\b")
    sites = set()
    for path in sorted(sources.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if not pattern.search(source):
            continue
        for owner in ast.walk(ast.parse(source)):
            if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for branch in ast.walk(owner):
                if not isinstance(branch, ast.If) or not pattern.search(ast.unparse(branch.test)):
                    continue
                for stmt in branch.body:
                    for node in ast.walk(stmt):
                        if not isinstance(node, (ast.Return, ast.Raise, ast.Call)):
                            continue
                        text = ast.unparse(node).lower()
                        if any(word in text for word in (
                            "refus", "denied", "blocker", "blocked", "not authorized", "cannot install",
                            "warn", "acknowledg", "risk_gated", "accept_risk",
                        )) or text == "return false":
                            sites.add((path.relative_to(sources).as_posix(), owner.name))
    return sites


def check_sites(root):
    sources = root / "projects/dcent-toolbox/src/dcent_toolbox"
    # Each entry is reviewed alongside a behavioral check. A channel comparison
    # in a new module must be classified even when the entry-point scan is stable.
    reviewed = {
        ("core/cv1835_emmc_install_transaction.py", "mint_cv_install_authority"):
            "exact eMMC authority: test_bundled_cv_install_authority_is_still_denied",
        ("core/guided_install.py", "_route_verdict"):
            "missing writer and source-specific eligibility: test_guided_install",
        ("core/guided_install.py", "_channel_verdict"):
            "Unsupported maturity needs acknowledgement on a technically eligible route",
        ("core/guided_install.py", "compat_verdict"):
            "B8 non-executable Nano 3S catalog entry (missing writer, not maturity): test_b8_nano3s_routes",
        ("core/installer.py", "_apply_install_risk_gate"):
            "--accept-risk: test_without_ack_json_stops_with_warning_and_flag",
        ("core/stock_s19_first_install.py", "first_install_write_block"):
            "first-install identity and write capability: test_wizard_execute_refuses_s19k_before_install_tool",
    }
    drift = channel_refusals(sources) ^ reviewed.keys()
    if drift:
        raise ValueError(f"Unreviewed channel decisions: {sorted(drift)}")
    observed = policy_sites(sources)
    expected = {key: set(names.split()) for key, names in REVIEWED.items()}
    for path in sorted(expected.keys() | observed.keys()):
        drift = expected.get(path, set()) ^ observed.get(path, set())
        if drift:
            raise ValueError(f"Review install decisions in {path}: {', '.join(sorted(drift))}")


_NATIVE_GAPS = {"am2-s17p", "am2-s17pro", "am2-s17plus", "am2-t17", "am2-t17plus",
                "am2-s19pro", "am2-s19", "am2-t19", "am2-s19a", "am2-s19plus",
                "am1-s9", "am1-s9i", "am1-s9j", "am1-s9se", "am1-s9k"}
_DS_REVISIONS = {"bitaxe-max": {"2.2", "102"}, "bitaxe-ultra": {"0.11", "201", "202", "203", "204", "205"},
                 "bitaxe-supra": {"400", "401"}, "nerdaxe": {"4004"}}
# These are the known TPS546 siblings of the DS4432U families above.
_TPS_SIBLINGS = {"bitaxe-ultra": {"207"}, "bitaxe-supra": {"402", "403"}}


def channel_rows(path, field):
    rows = json.loads(path.read_text(encoding="utf-8"))[field]
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"Missing release rows in {path.name}")
    result = {}
    freezes = set()
    for row in rows:
        key = tuple(row[name] for name in ("board_target", "starting_firmware", "route_kind", "sha256"))
        if (not all(isinstance(item, str) and item.strip() for item in key)
                or not re.fullmatch(r"[a-f0-9]{64}", key[-1]) or (*key, str(row.get("board_revision", ""))) in result):
            raise ValueError(f"Invalid or duplicate release tuple in {path.name}")
        freeze = row["source_commit"]
        if not isinstance(freeze, str) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", freeze):
            raise ValueError(f"Invalid source commit for {key[0]}")
        freezes.add(freeze)
        channel = row["channel"]
        if (channel not in {"beta", "experimental", "lab-preview"} or row["executable_lane"] is not True
                or row.get("hashes") is not True or row.get("risk_acknowledged") is not False):
            raise ValueError(f"Invalid release decision for {key[0]}")
        if channel != "beta" and (not isinstance(row.get("risk_warning"), str)
                                  or not row["risk_warning"].strip() or row.get("risk_ack_required") is not True):
            raise ValueError(f"Missing warning or acknowledgement for {key[0]}")
        revision = row.get("board_revision", "")
        if not isinstance(revision, str):
            raise ValueError(f"Invalid board revision for {key[0]}")
        ds_gap = revision in _DS_REVISIONS.get(key[0], set())
        if key[0] in _DS_REVISIONS and not ds_gap and revision not in _TPS_SIBLINGS.get(key[0], set()):
            raise ValueError(f"Unclassified ESP board revision for {key[0]}")
        if key[0] in _NATIVE_GAPS or ds_gap:
            receipt = row.get("verified_cut_receipt")
            if row.get("crash_cut_gap") is not True and not (isinstance(receipt, str)
                    and re.fullmatch(r"[a-f0-9]{64}", receipt)):
                raise ValueError(f"Missing gap disclosure or verified cut receipt for {key[0]}")
        if row.get("crash_cut_gap") is True:
            flag = row.get("acknowledgement") or ""
            required = "--accept-ds4432u-risk" if ds_gap else "--accept-crash-cut-gap"
            if flag != required or not row.get("risk_warning") or row.get("risk_ack_required") is not True:
                raise ValueError(f"Missing crash-cut acknowledgement for {key[0]}")
        result[(*key, revision)] = tuple(row.get(name) for name in (
            "source_commit", "channel", "hashes", "executable_lane", "risk_warning",
            "risk_ack_required", "risk_acknowledged", "crash_cut_gap", "acknowledgement", "verified_cut_receipt",
        ))
    if len(freezes) != 1:
        raise ValueError(f"Release decision rows mix source commits in {path.name}")
    return result


def check_catalog(catalog, channels):
    if channel_rows(catalog, "routes") != channel_rows(channels, "rows"):
        raise ValueError("Published route decisions differ from CHANNELS")


def self_test():
    row = dict(board_target="fixture", starting_firmware="fixture", route_kind="fixture",
               sha256="a" * 64, source_commit="b" * 40, channel="experimental", hashes=True,
               executable_lane=True, risk_warning="Unqualified fixture", risk_ack_required=True,
               risk_acknowledged=False, crash_cut_gap=True, acknowledgement="--accept-crash-cut-gap")
    with TemporaryDirectory() as tmp:
        catalog, channels = Path(tmp) / "catalog", Path(tmp) / "channels"
        new_module = Path(tmp) / "new_route.py"
        new_module.write_text("def plan(row):\n    if row.support_tier == 'lab':\n        return 'refused'\n")
        if channel_refusals(Path(tmp)) != {("new_route.py", "plan")}:
            raise AssertionError("Unregistered maturity refusal escaped discovery")
        try:
            check_catalog(catalog, channels)
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("Missing catalog accepted")
        channels.write_text(json.dumps({"rows": [row]}))
        catalog.write_text(json.dumps({"routes": [row]}))
        check_catalog(catalog, channels)
        # Both tables can agree on the same invalid decision. Exercise the
        # policy independently of the equality check between catalogs.
        for fault in (dict(board_target="am2-t17", crash_cut_gap=False, verified_cut_receipt=True),
                      dict(board_target="am1-s9se", crash_cut_gap=False),
                      dict(board_target="bitaxe-ultra", board_revision=None, crash_cut_gap=False),
                      dict(board_target="bitaxe-supra", board_revision="207", crash_cut_gap=False),
                      dict(board_target="bitaxe-ultra", board_revision="204", acknowledgement="--accept-risk")):
            both = [dict(row, **fault)]
            channels.write_text(json.dumps({"rows": both}))
            catalog.write_text(json.dumps({"routes": both}))
            try:
                check_catalog(catalog, channels)
            except ValueError:
                continue
            raise AssertionError(f"Accepted faulty policy in both tables: {fault}")
        channels.write_text(json.dumps({"rows": [row]}))
        for fault in ({"risk_acknowledged": True}, {"risk_warning": ""}, {"acknowledgement": "--accept-risk"},
                      {"hashes": False}, {"route_kind": "unreviewed"}):
            catalog.write_text(json.dumps({"routes": [dict(row, **fault)]}))
            try:
                check_catalog(catalog, channels)
            except ValueError:
                continue
            raise AssertionError(f"Accepted faulty decision: {fault}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rg", type=int, choices=(33, 41))
    parser.add_argument("--root", type=Path)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--channels", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.rg == 33 and args.catalog and args.channels:
        check_catalog(args.catalog, args.channels)
        return 0
    if args.rg == 41 and args.root:
        check_sites(args.root)
        path = args.root / "projects/dcent-toolbox/src/dcent_toolbox/core/guided_install.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.If) and "admission_ring" in ast.unparse(node.test):
                if any(isinstance(child, ast.keyword) and child.arg == "state" and
                       isinstance(child.value, ast.Constant) and child.value.value == "refused"
                       for stmt in node.body for child in ast.walk(stmt)):
                    print("W1-D33: guided install refuses on the Unsupported release channel.", file=sys.stderr)
                    return 1
        return 0
    parser.error("Select --self-test, --rg 33 --catalog PATH --channels PATH, or --rg 41 --root PATH")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, TypeError, ValueError, OSError, SyntaxError) as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)
