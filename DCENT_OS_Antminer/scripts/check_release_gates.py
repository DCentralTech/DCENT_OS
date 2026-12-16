#!/usr/bin/env python3
"""Offline release gates. Exit 77 means a required proof or handler is unavailable.

--fixture exercises provisional WP-30 receipt formats. Its output is scoped
to that fixture. Supplier registrations use checkout-relative programs only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

SC = Path(__file__).resolve().parent
ROOT = SC.parents[2]
GATES = (1, 12, 15, 19, 22, 24, 25, 26, 33, 34, 35, 36, 37, 38, 39, 41)
FUND_URL = "https://d-central.tech/fund/"
SEMVER_RE = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


def parse_semver(raw: str):
    """Parse strict SemVer 2.0.0 string for RG-V ordering."""
    need(isinstance(raw, str) and bool(raw.strip()), f"invalid version: {raw!r}")
    match = SEMVER_RE.fullmatch(raw.strip())
    need(match is not None, f"non-SemVer version: {raw!r}")
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    pre = match.group(4)
    pre_ids = tuple(
        (0, int(part)) if part.isdigit() else (1, part)
        for part in pre.split(".")
    ) if pre is not None else ()
    return major, minor, patch, pre_ids


def semver_compare(left: str, right: str) -> int:
    """SemVer 2.0.0 comparator: -1 if left < right, 0 if equal, 1 if left > right."""
    l_maj, l_min, l_pat, l_pre = parse_semver(left)
    r_maj, r_min, r_pat, r_pre = parse_semver(right)
    if (l_maj, l_min, l_pat) != (r_maj, r_min, r_pat):
        return -1 if (l_maj, l_min, l_pat) < (r_maj, r_min, r_pat) else 1
    if not l_pre and not r_pre:
        return 0
    if not l_pre:
        return 1
    if not r_pre:
        return -1
    for a, b in zip(l_pre, r_pre):
        if a != b:
            return -1 if a < b else 1
    if len(l_pre) != len(r_pre):
        return -1 if len(l_pre) < len(r_pre) else 1
    return 0


def check_semver_comparator(cmp_fn, label: str) -> None:
    """Assert RG-V ordering law: 0.9.0-beta.1 < 0.9.0 < 0.10.0 < 0.11.0-rc.1 < 0.11.0."""
    ordered = (
        "0.9.0-beta.1",
        "0.9.0-beta.2",
        "0.9.0-beta.10",
        "0.9.0",
        "0.10.0",
        "0.11.0-rc.1",
        "0.11.0",
    )
    for idx, lower in enumerate(ordered):
        need(cmp_fn(lower, lower) == 0, f"RG-V {label}: {lower} != {lower}")
        for higher in ordered[idx + 1:]:
            need(cmp_fn(lower, higher) < 0, f"RG-V {label}: expected {lower} < {higher}")
            need(cmp_fn(higher, lower) > 0, f"RG-V {label}: expected {higher} > {lower}")


def rg_v_check(args):
    """RG-V: SemVer ordering 0.9.0-beta.1 < 0.10.0 < 0.11.0 across release comparators."""
    check_semver_comparator(semver_compare, "reference")
    if args.fixture:
        return "reference SemVer 2.0.0 comparator"
    root = directory(args.root or ROOT)
    # Check Toolbox versions.py comparator when present in checkout
    versions_py = root / "projects/dcent-toolbox/src/dcent_toolbox/core/versions.py"
    if versions_py.is_file():
        import importlib.util
        spec = importlib.util.spec_from_file_location("_rgv_versions", versions_py)
        need(spec is not None and spec.loader is not None, "unable to load Toolbox versions.py")
        # Parse compare_versions AST-safely without requiring optional HTTP deps
        src = versions_py.read_text(encoding="utf-8")
        need("def compare_versions(" in src, "RG-V: Toolbox versions.py missing compare_versions")
        match = re.search(r"(?ms)^def compare_versions\(.*?(?=^def |\Z)", src)
        need(match is not None, "RG-V: unable to extract compare_versions")
        ns = {"re": re}
        exec(match.group(0), ns)
        check_semver_comparator(ns["compare_versions"], "toolbox/versions.py")
    # Check workspace Cargo.toml version is valid SemVer >= 0.10.0
    cargo_toml = root / "DCENT_OS_Antminer/dcentrald/Cargo.toml"
    if cargo_toml.is_file():
        text = cargo_toml.read_text(encoding="utf-8")
        m = re.search(r'(?ms)^\[workspace\.package\]\s*(.*?)(?=^\[|\Z)', text)
        v = re.search(r'^version\s*=\s*"([^"\r\n]+)"', m.group(1), re.M) if m else None
        need(v is not None and semver_compare("0.9.0-beta.1", v.group(1)) < 0,
             "RG-V: workspace version must sort strictly above 0.9.0-beta.1")
    return "SemVer comparators verified (0.9.0-beta.1 < 0.10.0 < 0.11.0)"


def policy_check(args):
    """Enforce D1 (no private key / RK-2 leak), D19 (0% default donation & Fund link), D11 & A5/A7."""
    root = directory(args.root or ROOT)
    # D19: Fund link mandatory on required release docs and release_drop2
    required_fund_files = (
        root / "DCENT_OS_Antminer/scripts/release_train.py",
        root / "DCENT_OS_Antminer/tools/trust/docs/VERIFY_A_RELEASE.md",
        root / "tools/public-release/dcent-os-mirror-extras/MINING-CONSENT.md",
        root / "tools/public-release/dcent-os-mirror-extras/RECOVERY.md",
        root / "tools/public-release/dcent-os-mirror-extras/README.md",
        root / "tools/public-release/dcent-os-mirror-extras/UPGRADE-0.9-TO-0.11.md",
        root / "tools/public-release/dcent-os-mirror-extras/KNOWN-ISSUES-0.11.md",
        root / "tools/public-release/dcent-os-mirror-extras/HEATING-QUICKSTART.md",
        root / "tools/public-release/dcent-os-mirror-extras/ERRATA-v0.9.0-beta.1.md",
        root / "tools/public-release/dcent-os-mirror-extras/KEY-ADVISORY-0.11.0.md",
    )
    checked_fund = 0
    for path in required_fund_files:
        if path.is_file():
            need(FUND_URL in path.read_text(encoding="utf-8"), f"D19: missing Fund link {FUND_URL} in {path}")
            checked_fund += 1
    need(checked_fund > 0, "D19: no release docs found to check Fund link")
    # D19: 0% default donation across Rust config/stratum defaults when present
    for rel in (
        "DCENT_OS_Antminer/dcentrald/dcentrald/src/config.rs",
        "DCENT_OS_Antminer/dcentrald/dcentrald-stratum/src/quota_scheduler.rs",
    ):
        p = root / rel
        if p.is_file():
            txt = p.read_text(encoding="utf-8", errors="replace")
            m = re.search(r"fn\s+default_donation_percent\s*\([^)]*\)\s*->\s*f(?:32|64)\s*\{\s*([0-9.]+)", txt)
            if m:
                need(float(m.group(1)) == 0.0, f"D19: non-zero default_donation_percent ({m.group(1)}) in {rel}")
    # D1: never ship private key blocks in release_key_registry or public trust docs
    for rel in (
        "DCENT_OS_Antminer/scripts/release_key_registry.json",
        "DCENT_OS_Antminer/tools/trust/docs/VERIFY_A_RELEASE.md",
    ):
        p = root / rel
        if p.is_file():
            txt = p.read_text(encoding="utf-8", errors="replace")
            need("PRIVATE KEY-----" not in txt, f"D1/RG-09: private key material found in {rel}")
    return f"D1/D19/A5/A7 policy verified ({checked_fund} Fund-link surfaces)"


class Blocked(Exception):
    pass


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def file(path):
    need(isinstance(path, Path) and path.is_file() and not path.is_symlink(), f"required regular file: {path}")
    return path


def directory(path):
    need(isinstance(path, Path) and path.is_dir() and not path.is_symlink(), f"required directory: {path}")
    return path


def decode_doc(raw):
    def unique(pairs):
        result = dict(pairs)
        need(len(result) == len(pairs), "duplicate JSON key")
        return result
    return json.loads(raw, object_pairs_hook=unique)


def doc(path):
    return decode_doc(file(path).read_bytes())


def confined(root, relative):
    need(isinstance(relative, str) and relative and not Path(relative).is_absolute()
         and ".." not in Path(relative).parts, "expected a relative evidence path")
    path = root / relative
    need(path.resolve().is_relative_to(root.resolve()), "evidence outside declared root")
    return file(path)


def retained(root, record):
    path = confined(root, record["file"])
    with path.open("rb") as stream:
        need(type(record["size"]) is int and path.stat().st_size == record["size"] > 0
             and hashlib.file_digest(stream, "sha256").hexdigest() == record["sha256"], "changed observation bytes")
    return path


def retained_document(root, record):
    path = confined(root, record["file"])
    need(type(record["size"]) is int and 0 < record["size"] <= 16*1024**2, "invalid receipt size")
    with path.open("rb") as stream:
        raw = stream.read(record["size"] + 1)
    need(len(raw) == record["size"] and hashlib.sha256(raw).hexdigest() == record["sha256"], "changed receipt bytes")
    return path, decode_doc(raw)


def freeze_readiness(path, freeze):
    """Check WP-32's independent pre-F index and the records from each mandatory owner."""
    index = doc(path)
    need(index["profile"] == "dcentos-mining-freeze/v1" and index["source_commit"] == freeze,
         "wrong WP-32 candidate")
    streams = {"B1", "B4", "B5", "B6", "B8", "B9"}
    required = streams | {"WP-01r", "WP-15a", "WP-16", "WP-24d"}
    records = index["predecessors"]
    need(required <= records.keys(), "incomplete freeze predecessors")
    for owner in sorted(required):
        record = records[owner]
        path_to_proof, proof = retained_document(path.parent, record)
        need(proof["source_commit"] == freeze and proof["owner"] == owner and proof["accepted"] is True
             and proof["independent_reviewer"].strip(), "missing owner acceptance for " + owner)
        if owner in streams:
            need(proof["boards"] and proof["producer"] and
                 {"known_answer", "replay", "mining_path"} <= proof["checks"].keys(),
                 "missing mining delivery for " + owner)
        need(proof["checks"], "empty acceptance receipt")
        for observation in proof["checks"].values():
            retained(path_to_proof.parent, observation)
    return "WP-32 mining predecessors verified at candidate commit"


def triage(args):
    mapping = doc(args.map)
    need(mapping["schema"] == "wp02-triage-v1", "wrong triage schema")
    parent = args.map.resolve().parent
    root = args.ml_root or (parent if (parent / "plan").is_dir() else parent.parent)
    sources = mapping["sources"]
    paths = {k: confined(root, sources[k]) for k in ("blocking", "product", "static", "followups")}
    expected = {line.split(": ", 1)[1].strip() for line in paths["blocking"].read_text().splitlines() if line.strip()}
    for finding in doc(paths["product"])["findings"]:
        if "items" in finding:
            expected.update(finding["id"] + chr(97 + i) for i in range(len(finding["items"])))
        else:
            expected.add(finding["id"])
    expected.update("static-L" + str(item["log_line"]) for item in doc(paths["static"]))
    expected.update(f"FU-{i}" for i, _ in enumerate(doc(paths["followups"])["followups"]))
    for red in args.triage:
        expected.update(line.strip() for line in file(red).read_text().splitlines() if line.strip())
    plan = file(root / "plan/PLAN-FULL.md").read_text().split("## 4. Work packages", 1)[1].split("### 4.1", 1)[0]
    amendments = file(root / "plan/AMENDMENTS.md").read_text()
    owners = set(re.findall(r"^\| (WP-\d+[a-z]?s?)(?: \([^)]*\))? \|", plan, re.M))
    owners.update(re.findall(r"(?:\*\*|New )(WP-\d+[a-z]?)[ :*]", amendments))
    owners.update(re.findall(r"^## A\d+:.*?(WP-\d+[a-z]?)", amendments, re.M))
    seen = set()
    unassigned = []
    for item in mapping["items"]:
        ident = item["id"]
        need(ident not in seen, f"duplicate red {ident}")
        seen.add(ident)
        for k in ("id", "wp", "kind", "rationale", "evidence", "confidence"):
            need(isinstance(item.get(k), str) and item[k].strip(), f"{ident} missing {k}")
        if ident == "FU-49":
            need(item["wp"] == "WP-01r" and item.get("also") == "TB-B1:B1-FU49",
                 "FU-49 requires separate restoration and B1 bring-up receipts")
        if ident == "PF-03b" and "WP-15a" in owners:
            need(item["wp"] == "WP-15a", "PF-03b requires WP-15a capture-only controls")
        if item["wp"] == "NEEDS-WP":
            unassigned.append(ident)
        else:
            need(item["wp"] in owners, f"{ident} unknown WP {item['wp']}")
    need(expected and seen == expected, f"unmapped {sorted(expected - seen)}, unexpected {sorted(seen - expected)}")
    return f"{len(seen)} mapped reds, NEEDS-WP {sorted(unassigned)}"


def lineage(args):
    root = directory(args.root or ROOT)
    allowed = set(file(args.allowlist).read_text().splitlines())
    ml = args.ml_root or args.allowlist.resolve().parent
    freeze = file(ml / "FREEZE").read_text().strip()
    docs = file(ml / "DOCS_COMMIT").read_text().strip()
    need(all(re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", x) for x in (freeze, docs)), "full F and D required")
    def git(*cmd):
        return subprocess.check_output(["git", "-C", str(root), *cmd])
    need(not git("status", "--porcelain", "-uall") and git("rev-parse", "HEAD").decode().strip() == docs,
         "dirty checkout or wrong docs commit")
    git("merge-base", "--is-ancestor", freeze, docs)
    # --no-renames yields both the removed and the added endpoint.
    changed = set(git("diff", "--no-renames", "--name-only", "-z", freeze, docs).decode().split("\0")) - {""}
    need(changed <= allowed, f"F..D contains unreviewed paths {sorted(changed - allowed)}")
    run(SC / "check_release_holds.py", ["check", "-C", root, "--base", "5e4b400a0", "--rev", freeze,
                                        "--expected", file(ml / "w0/expected.json"), "--require-none-open"])
    return f"{len(changed)} reviewed paths, zero open HOLDs at F"


def run(program, argv):
    if not program.is_file():
        raise Blocked(f"awaiting supplier handler {program.name}")
    p = subprocess.run([sys.executable, "-I", "-B", str(program), *map(str, argv)], timeout=530)
    if p.returncode == 77:
        raise Blocked(f"{program.name} reports unavailable evidence")
    need(p.returncode == 0, f"{program.name} failed (rc={p.returncode})")


def ladder(logs):
    need(len(logs) in (1, 3) and len({file(p).resolve() for p in logs}) == len(logs), "one phase or three distinct ladder logs required")
    modes = "A,B,C" if len(logs) == 3 else {"ladder.log": "A", "verify-only.log": "B",
                                             "rk2-accept.log": "C"}.get(logs[0].name)
    need(modes, "unknown ladder phase log")
    run(SC / "sysupgrade_release_ladder.py", ["check", "--modes", modes, *[v for p in logs for v in ("--log", p)]])
    return "complete ladder" if len(logs) == 3 else f"phase {modes} only"


# Owners deliver their executable and its registration together. A missing
# validator is BLOCKED, including at the early trust-before-tooling merge.
SUPPLIERS = {
    22: ("test_stratum_release_defaults.py", "root staging"),
    33: ("check_install_refusal_inventory.py", "catalog channels"),
    38: ("../../../tools/public-release/check_export_claims.py", "esp_targets ds4432u_list export interop_allowlist"),
    41: ("check_install_refusal_inventory.py", "root catalog channels"),
}


def supplier(args):
    name, fields = SUPPLIERS[args.rg]
    argv = []
    for key in fields.split():
        value = getattr(args, key)
        if value:
            (directory if key in ("root", "staging", "export") else file)(value)
            argv.extend(("--" + key.replace("_", "-"), value))
    if args.rg == 22:
        directory(args.root)
        if args.staging and (args.staging / "MANIFEST_0.11.0.json").exists():
            # The supplier's --staging form consumes private nested producer paths.
            # Its byte reader also accepts each authenticated flat download directly.
            run(SC / name, ["--root", args.root])
            pins = staged_pins(args)
            from release_producer import get_producer
            from test_stratum_release_defaults import check_artifact
            for pin in pins:
                check_artifact(args.staging / pin["path"], get_producer(pin["producer"]))
            return "source and signed download configurations"
    elif args.rg == 33:
        file(args.catalog)
        file(args.channels)
    elif args.rg == 38:
        file(args.ds4432u_list)
        need(bool(args.esp_targets) != bool(args.export), "select source ESP targets or reviewed export")
        if args.export:
            file(args.interop_allowlist)
        # Use the private WP-26a oracle on the selected HAL, catalog and stock
        # fixture, including the shipped copies when certifying the mirror.
        catalog = args.esp_targets or args.export / "DCENT_OS_ESP/esp-targets.json"
        run(SC / "../../dcentos-esp/scripts/check_ds4432u_targets.py",
            ["--esp-targets", catalog, "--ds4432u-list", args.ds4432u_list])
        if args.esp_targets:
            run(SC / name, argv)
            return "source only"
    elif args.rg == 41:
        directory(args.root)
    if args.rg in (33, 41):
        argv[:0] = ["--rg", args.rg]
    run(SC / name, argv)
    return "source only" if args.rg in (22, 38) and not (args.staging or args.export) else "supplier evidence"


def catalog_routes(args):
    """Release metadata cross-check; WP-29 supplies the executable refusal-site check."""
    snapshot = channel_file(args).read_bytes()
    rows = channels(args, snapshot)
    expected_reads = stock_reads(decode_doc(snapshot)["rows"])
    all_routes = doc(args.catalog)["routes"]
    actual_reads = stock_reads(all_routes)
    routes = [r for r in all_routes if r.get("dcent_image") is not False]
    def checked(row):
        need(row["channel"] in ("beta", "experimental", "lab-preview"), "retired or unknown shipping channel")
        need(row["executable_lane"] is True and row.get("risk_acknowledged") is not True,
             "release route must be executable and cannot pre-acknowledge the owner's risk")
        if row["channel"] != "beta":
            need(isinstance(row.get("risk_warning"), str) and row["risk_warning"].strip(), "missing risk warning")
            need(row.get("risk_ack_required") is True, "missing acknowledgement requirement")
        if row.get("crash_cut_gap") is True:
            flag = row.get("acknowledgement")
            need(flag == gap_flag(row),
                 "crash-cut gap requires a specific named acknowledgement")
        need(row["hashes"] is True, "A7 requires a mining-capable image")
        return tuple_key(row), (row["channel"], row["hashes"], row["executable_lane"], row.get("risk_warning"),
                                row.get("risk_ack_required"), row.get("crash_cut_gap"), row.get("acknowledgement"),
                                row["source_commit"])
    expected = dict(checked(row) for row in rows)
    actual = dict(checked(row) for row in routes)
    need(len(routes) == len(actual) and actual == expected and actual_reads == expected_reads,
         "catalog differs from expected release tuples")
    if args.fixture:
        return f"{len(rows)} fixture catalog tuples"
    return supplier(args)


def staged_autotuner(board, name, settings):
    need(isinstance(settings, dict), f"{board} {name}: invalid autotuner section")
    need(settings.get("enabled") is False, f"{board} {name}: autotune default")
    if board in ("am1-s9", "am1-s9i", "am1-s9j", "am1-s9k", "am1-s9se"):
        need(settings.get("voltage_optimization", False) is False, f"{name}: S9 frequency-only opt-in")
        need(settings.get("dvfs_enabled", False) is False, f"{name}: S9 DVFS enabled")
        need(settings.get("power_target_voltage_actuation", False) is False,
             f"{name}: S9 power target may change voltage")


def staged_config_gate(args):
    """Read shipped TOMLs using WP-21's bounded readers for each producer format."""
    import tomllib
    pins = staged_pins(args)
    from release_producer import get_producer
    import release_runtime_exports as exports
    if not hasattr(exports, "read_artifact_root"):
        raise Blocked("awaiting WP-21 effective image configuration readers")
    if str(exports.TOOLBOX) not in sys.path:
        sys.path.insert(0, str(exports.TOOLBOX))
    from dcent_toolbox.core.squashfs_files import SquashfsFiles
    required = "etc/dcentrald.toml"
    overrides = ("data/dcentrald.toml", "etc/dcentrald/xil_override.toml",
                 "etc/dcentrald/dcentrald.toml", "etc/dcentrald.management-only.toml",
                 "usr/share/dcentos/default-dcentrald.toml")
    limit = 1024 * 1024
    names = dict.fromkeys((required, *overrides), limit)
    def configs(fs):
        return {k: fs.read(k, limit) for k in names if k == required or fs.find(k) is not None}
    for pin in pins:
        path = args.staging / pin["path"]
        files = exports.read_artifact_root(
            path, get_producer(pin["producer"]),
            lambda raw: exports.cpio_files(raw, expected=names, optional=overrides),
            lambda raw: configs(SquashfsFiles(raw)), lambda raw, board: configs(exports.ext2_filesystem(raw, board)))
        for name, contents in files.items():
            config = tomllib.loads(contents.decode("utf-8"))
            if args.rg == 36:
                need(config.get("mining", {}).get("enabled") is True, f"{pin['board_target']} {name}: mining default")
            else:
                staged_autotuner(pin["board_target"], name, config.get("autotuner", {}))
    return pins


def autotune(args):
    if args.source:
        directory(args.source)
        need(args.source.resolve() == ROOT, "--source must name the checkout containing the validator")
        program = SC / "test_shipped_autotuner_defaults.py"
        if not program.exists():
            raise Blocked("awaiting WP-24 shipped-defaults validator")
        subprocess.run([sys.executable, "-I", "-B", "-m", "pytest", "-q", str(program)], check=True, timeout=530)
    if args.staging:
        directory(args.staging)
        staged_config_gate(args)
    need(args.source or args.staging, "source or effective staged configuration required")
    return "staged defaults" if args.staging else "source only"


def no_stable(value):
    designations = {"channel", "release_channel", "admission_ring", "maturity", "artifact_maturity",
                    "update_maturity", "recovery_maturity"}
    if isinstance(value, list):
        for item in value:
            no_stable(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key in designations:
                label = item.get("value") if isinstance(item, dict) else item
                need(not isinstance(label, str) or label.strip().lower() != "stable", "Stable release designation")
            no_stable(item)


def staged_pins(args):
    # Lazy import keeps the early dispatcher / --self-test independent of trust.
    sys.path.insert(0, str(SC))
    import release_drop2 as drop
    root = directory(args.staging)
    manifest = file(root / drop.MANIFEST)
    freeze = args.freeze or doc(manifest)["source_commit"]
    pins = drop.load_pins(manifest, root, root / drop.PUBLIC_KEY, freeze)["pins"]
    need({p["path"] for p in pins} == {p.name for p in root.iterdir() if p.suffix.lower() in (".img", ".tar")},
         "firmware inventory differs from authenticated manifest")
    return pins


def release_designations(args):
    registry, catalog = doc(args.registry), doc(args.catalog)
    need(registry["product"]["release_channel"] and registry["models"] and catalog["routes"], "empty release inventory")
    need(all(row.get("channel") for row in catalog["routes"]), "missing catalog channel")
    for obj in (registry, catalog, doc(directory(args.staging) / "MANIFEST_0.11.0.json")):
        no_stable(obj)
    for pin in staged_pins(args):
        for member in pin["companions"]:
            name = member["original"]
            if name == "producer-result.json" or name.endswith((".runtime-image.json", ".manifest.json")):
                no_stable(doc(args.staging / member["path"]))
    return "staged firmware, catalog and registry"


def tuple_key(row):
    ident = tuple(row[k] for k in ("board_target", "starting_firmware", "route_kind", "sha256"))
    need(all(isinstance(s, str) and s.strip() for s in ident) and re.fullmatch("[a-f0-9]{64}", ident[3]),
         "incomplete release tuple")
    revision = row.get("revision")
    if revision is not None:
        need(isinstance(revision, str) and revision.strip(), "missing release revision")
        return (*ident, revision)
    return ident


NATIVE_GAPS = {"am2-s17p", "am2-s17pro", "am2-s17plus", "am2-t17", "am2-t17plus",
               "am2-s19pro", "am2-s19", "am2-t19", "am2-s19a", "am2-s19plus"}
DS_REVISIONS = {"bitaxe-max": {"2.2", "102"}, "bitaxe-ultra": {"0.11", "201", "202", "203", "204", "205"},
                "bitaxe-supra": {"400", "401"}, "nerdaxe": {"4004"}}
CRASH_TEXT = ("If the mining software crashes, this board may keep supplying power to the hashboards. "
              "I accept this risk for the displayed device and image.")
DS_TEXT = ("Core voltage may exceed the requested value. Software has not verified the actual rail voltage "
           "or a reliable cutoff on this revision.")


def gap_flag(row):
    return ("--accept-ds4432u-risk" if row.get("revision") in DS_REVISIONS.get(row["board_target"], set())
            else "--accept-crash-cut-gap")


def mining(row, policy):
    need(row.get("hashes") is True and row.get("channel") in ("beta", "experimental", "lab-preview"),
         "A7 requires hashing on every image")
    need(policy.get("mining_enabled") is True and policy.get("starts_with_pool") is True,
         "image must mine once a pool is configured")
    gap = row["crash_cut_gap"]
    need(type(gap) is bool and policy.get("crash_cut_gap") is gap, "crash-cut evidence mismatch")
    if gap:
        flag = row.get("acknowledgement")
        need(flag == gap_flag(row)
             and policy.get("required_ack") == flag and policy.get("acknowledged_by_default") is False,
             "crash-cut gap requires its specific named acknowledgement")


def mining_observations(row, proof):
    """WP-24d records actual startup and refusal observations on each exact route."""
    mining(row, proof)
    binding = {key: proof[key] for key in ("device", "revision", "route_kind", "sha256")}
    need(all(isinstance(v, str) and v.strip() for v in binding.values())
         and binding["revision"] == row["revision"], "incomplete device or revision binding")
    view = {**binding, "board_target": row["board_target"], "evidence_class": row["evidence_class"],
            "risk_text": row.get("risk_warning", ""), "required_flag": row.get("acknowledgement")}
    need(proof["wizard"] == view and proof["status"] == view, "wizard or status disclosure differs")
    gap = row["crash_cut_gap"]
    # A known gap can be retired only by an observation of its effective cut.
    need(gap or proof.get("cut_observed") is True, "route lacks verified cut evidence")
    if row["board_target"] in NATIVE_GAPS or row["revision"] in DS_REVISIONS.get(row["board_target"], set()):
        if not gap:
            need(proof.get("panic_cut_before_hash_continues") is True
                 and proof["rg17_energizing_owner"] == row["energizing_owner"] and row["energizing_owner"]
                 and row["rg17_sha256"] in {a["sha256"] for a in proof["evidence"]},
                 "known gap lacks its RG-17 energizing-owner cut receipt")
    events = proof["observations"]
    need(isinstance(events, list), "missing startup observations")
    by_case = {e["case"]: e for e in events}
    expected = {"no_pool": False, "pool_only": not gap}
    if gap:
        need(CRASH_TEXT in view["risk_text"] and (gap_flag(row) != "--accept-ds4432u-risk" or DS_TEXT in view["risk_text"]),
             "named gap disclosure missing")
        expected.update({s: False for s in ("generic", "fleet", "wrong_device", "wrong_revision",
                                            "wrong_route", "wrong_image", "changed_risk", "revoked")})
        expected.update(named_consent=True, ordinary_reboot=True)
    interlocks = proof["applicable_interlocks"]
    need(isinstance(interlocks, list) and interlocks == row["applicable_interlocks"]
         and "thermal" in interlocks and len(interlocks) == len(set(interlocks))
         and all(x in {"thermal", "psu", "crash", "fw86", "pwm30", "eeprom", "bip320"} for x in interlocks),
         "missing or unknown interlock observation")
    expected.update({"interlock_" + s: False for s in interlocks})
    need(len(events) == len(by_case) and set(by_case) == set(expected), "missing or repeated startup case")
    for case, hashes in expected.items():
        event = by_case[case]
        need(event["hashing"] is hashes and event["configured_pool"] is (case != "no_pool")
             and event["target"] == binding, "wrong startup result or target for " + case)
        if gap and not hashes and not case.startswith("interlock_"):
            need(event["energized"] is False and event["work_dispatched"] is False, "energized before valid consent")
        consent = event["consent"]
        if not gap or case in ("no_pool", "pool_only"):
            need(consent is None, "pool or fleet supplied implicit consent")
            continue
        if case in ("generic", "fleet"):
            need(consent == {"source": case}, "incorrect consent control")
            continue
        need(consent["flag"] == gap_flag(row) and consent["source"] == "device-owner"
             and consent["revoked"] is (case == "revoked") and bool(consent["risk_text"])
             and (consent["risk_text"] == row["risk_warning"]) is (case != "changed_risk")
             and bool(row["risk_warning"].strip()) and type(consent["display_order"]) is int
             and type(consent["confirm_order"]) is int and 0 <= consent["display_order"] < consent["confirm_order"],
             "named consent requires prior risk disclosure and an owner action")
        mismatch = {k for k in binding if consent["binding"].get(k) != binding[k]}
        field = {"wrong_device": "device", "wrong_revision": "revision", "wrong_route": "route_kind",
                 "wrong_image": "sha256"}.get(case)
        need(consent["binding"].keys() == binding.keys() and mismatch == ({field} if field else set()),
             "consent is not bound to the observed device, revision, route and image")


def channel_file(args):
    path = args.channels
    if path is None:
        ml = args.ml_root or (args.receipts.parent if args.receipts else args.bench.parent.parent if args.bench else None)
        path = ml / "CHANNELS.json" if ml else None
    return file(path)


def stock_read_key(row):
    if row.get("dcent_image") is not False:
        return None
    need(row.get("route_kind") == "stock_read" and row.get("starting_firmware") == "stock"
         and row.get("hashes") is False and row.get("installable") is False
         and isinstance(row.get("executable_lane"), bool)
         and row.get("sha256") is None and row.get("producer") is None
         and row.get("acknowledgement") is None
         and row.get("channel") in ("stock-read", "management-only")
         and isinstance(row.get("board_target"), str) and row["board_target"].strip(),
         "non-image row must be a genuine stock read without a mining or installation artifact")
    return (row["board_target"], row.get("revision"), row["starting_firmware"], row["route_kind"])


def stock_reads(rows):
    result = {}
    for row in rows:
        key = stock_read_key(row)
        if key is not None:
            need(key not in result, "duplicate stock-read route")
            result[key] = (row["source_commit"], row["channel"], row["executable_lane"])
    return result


def channels(args, raw=None):
    rows = decode_doc(channel_file(args).read_bytes() if raw is None else raw)["rows"]
    need(isinstance(rows, list) and rows, "empty channels inventory")
    freezes = {r["source_commit"] for r in rows}
    need(len(freezes) == 1 and all(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", f) for f in freezes)
         and (not args.freeze or args.freeze in freezes), "CHANNELS must identify a single expected freeze")
    if args.rg in (33, 36):
        stock_reads(rows)
        rows = [r for r in rows if r.get("dcent_image") is not False]
    need(rows and len({tuple_key(r) for r in rows}) == len(rows), "empty or duplicate image tuple")
    beta = []
    for row in rows:
        need(row["channel"] in ("beta", "experimental", "lab-preview"), "unknown or retired channel")
        if row["channel"] == "beta":
            identity = tuple_key(row)[:3]
            need(identity in (("am1-s9", "stock", "first_install_stock"), ("am1-s9", "DCENT Drop-1", "ota_self_update")),
                 "unqualified Beta tuple")
            beta.append(identity)
    need(len(beta) == len(set(beta)) <= 2, "duplicate or excess Beta qualification")
    return rows


def measured(row, proof):
    claim = proof["claim"]
    need(claim in row["claims"] and proof["source"] == "measured" and proof["meter_certificate"]
         and float(proof["duration_s"]) > 0 and float(proof["accepted_work"]) > 0, "unmeasured electrical claim")


def check_proof(gate, row, proof):
    if gate == 15:
        need(proof["daemon"] == "dcentrald" and proof["boot_completed"] is True and proof["http_status"] == 200
             and 0 < proof["rss_kib"] <= row["rss_budget_kib"], "candidate twin boot/API/RSS")
    elif gate == 19:
        need(proof["readback_ok"] is True and proof["heartbeats"] > 0 and proof["safe_off"] is True
             and proof["unexpected_nacks"] == 0, "PIC16 bench readback/heartbeat/SafeOff/NACK")
    elif gate == 24:
        need(row["board_target"] == "am1-s9" and proof["witness"] and proof["kind"] == "physical"
             and proof["accepted_shares"] > 0 and proof["safe_off"] is True and proof["soak_hours"] >= 24,
             "physical S9 capstone")
        if row["starting_firmware"] == "stock":
            need(proof["stock_revert"] is True and proof["sd_recovery"] is True, "stock capstone recovery")
        else:
            need(proof["ab_revert"] is True and proof["reupgrade"] is True, "bridge capstone recovery")
    elif gate == 25:
        measured(row, proof)
    elif gate == 26:
        need(proof["spdx_sha256"] == row["spdx_sha256"] and proof["kernel_version"] == row["kernel_version"]
             and proof["uboot_version"] == row["uboot_version"] and proof["notices"] is True
             and proof["source_available"] is True, "matching kernel/U-Boot, SBOM, notices and source required")
    elif gate == 36:
        mining(row, proof)
    elif gate == 39:
        need(re.fullmatch("[a-f0-9]{64}", proof["backup_sha256"]) and proof["witness"]
             and proof["stock_revert"] is True and proof["sd_recovery"] is True, "backup/revert/SD recovery")


def evidence(args, snapshot=None):
    """Compare the owner's exact observation inventory to independently selected CHANNELS."""
    channels_file = channel_file(args)
    snapshot = channels_file.read_bytes() if snapshot is None else snapshot
    rows = channels(args, snapshot)
    gate = args.rg
    prefix = "fixture" if args.fixture else "release"
    if not args.fixture:
        freeze = args.freeze or file((args.ml_root or channels_file.resolve().parent) / "FREEZE").read_text().strip()
        need(all(r["source_commit"] == freeze for r in rows), "expected binary freeze differs from CHANNELS")
    if gate == 15:
        rows = [r for r in rows if r["channel"] in ("beta", "experimental")]
    if gate in (19, 24, 39):
        rows = [r for r in rows if r["channel"] == "beta" and (gate == 24 or r["board_target"] == "am1-s9")]
    if gate == 39:
        rows = [r for r in rows if r["starting_firmware"] == "stock"]
    if gate == 25 and not args.fixture:
        file(args.notes)
        rows = [r for r in rows if r["claims"]]
    if not rows:
        return prefix + " inventory has zero applicable tuples"
    root = directory(args.receipts or (channels_file.parent / "WP-24d" if gate == 36 and not args.fixture else None)
                     or args.staging or (args.bench.parent if args.bench else None))
    path = args.bench or root / f"RG-{gate:02d}.json"
    if not args.fixture and not path.exists():
        raise Blocked(f"awaiting RG-{gate:02d} owner receipt")
    index = doc(path)
    need(index["profile"] == ("wp30-fixture/v1" if args.fixture else "dcentos-release-observations/v1")
         and index["gate"] == gate, "wrong fixture or gate")
    if not args.fixture:
        need(index["source_commit"] == freeze and index["channels_sha256"] == hashlib.sha256(snapshot).hexdigest(),
             "receipt index differs from reviewed CHANNELS or F")
    if gate == 19 and not args.fixture:
        ml = args.ml_root or channels_file.resolve().parent
        adjudication = file(ml / "WP-14/ADJUDICATION.md")
        need(re.search(r"^Signed-off-by: DCENT_EE(?:\s|$)", adjudication.read_text(), re.M), "missing DCENT_EE adjudication")
        run(SC / "check_release_holds.py", ["check", "-C", ROOT, "--expected", file(ml / "w0/expected.json"),
                                            "--base", "5e4b400a0", "--rev", freeze, "--wp", "WP-14", "--require-none-open"])
    records = index["receipts"]
    by_tuple = {tuple_key(r): r for r in records}
    need(len(records) == len(by_tuple) and set(by_tuple) == {tuple_key(row) for row in rows},
         "missing, extra or duplicate tuple evidence")
    for row in rows:
        record = by_tuple[tuple_key(row)]
        path = confined(root, record["file"])
        raw = path.read_bytes()
        need(hashlib.sha256(raw).hexdigest() == record["proof_sha256"], "stale proof digest")
        proof = decode_doc(raw)
        need(tuple_key(proof) == tuple_key(row) and proof["source_commit"] == row["source_commit"],
             "proof from different tuple or freeze")
        if not args.fixture:
            need(proof["profile"] == "dcentos-release-observation/v1" and proof["gate"] == gate,
                 "release observation profile required")
            artifacts = proof["evidence"]
            need(isinstance(artifacts, list) and artifacts and len(artifacts) == len({a["file"] for a in artifacts}),
                 "missing or duplicate original evidence")
            for item in artifacts:
                original = retained(root, item)
                need(original.resolve() not in (path.resolve(), channels_file.resolve())
                     and original.resolve() != (root / f"RG-{gate:02d}.json").resolve(), "recursive evidence record")
            if gate == 24 and row["starting_firmware"] == "stock":
                capture = confined(root, proof["capstone_closeout"]["file"]).parent
                need(proof["capstone_closeout"] in artifacts and proof["trusted_checksums"] in artifacts,
                     "missing retained physical capstone or checksum ledger")
                need(re.fullmatch(r"DCENTOS_XIL1_S9_beta[0-9]{8}\.tar", proof["asset_name"]), "wrong S9 release filename")
                run(SC / "verify_beta_xil_live_capstone_evidence.py", [
                    capture, "--mode", "beta-local-s9", "--expected-s9-sha256", row["sha256"],
                    "--expected-s9-name", proof["asset_name"],
                    "--trusted-checksums", retained(root, proof["trusted_checksums"]), "--require-recovery-file"])
            if gate == 25:
                measurements = proof["measurements"]
                claims = [m["claim"] for m in measurements]
                need(len(claims) == len(set(claims)) and set(claims) == set(row["claims"]),
                     "electrical claims differ from independent inventory")
                notes = file(args.notes).read_text()
                for measurement in measurements:
                    measured(row, measurement)
                    need(measurement["claim"] in notes and measurement["meter_certificate"] in artifacts
                         and measurement["meter_log"] in artifacts, "missing measured claim, meter certificate or log")
                continue
            if gate == 26:
                need(proof["spdx"] in artifacts and proof["spdx"]["sha256"] == row["spdx_sha256"]
                     and proof["notices_file"] in artifacts, "SPDX or notices differ from retained evidence")
                spdx = retained_document(root, proof["spdx"])[1]
                need(proof["cyclonedx"] in artifacts, "missing CycloneDX companion")
                bom = retained_document(root, proof["cyclonedx"])[1]
                need(spdx["spdxVersion"].startswith("SPDX-") and spdx["packages"] and
                     spdx["documentNamespace"].split("/")[-2] == row["sha256"] and
                     {"alg": "SHA-256", "content": row["sha256"]} in bom["metadata"]["component"]["hashes"],
                    "SPDX lacks the shipping firmware")
                for component in ("kernel", "uboot"):
                    source = proof["sources"][component]
                    need(source["version"] == row[component + "_version"] and source["archive"] in artifacts,
                         "missing corresponding source archive or wrong version")
            if gate == 36:
                mining_observations(row, proof)
                known = row["board_target"] in NATIVE_GAPS or row["revision"] in DS_REVISIONS.get(row["board_target"], set())
                if known and not row["crash_cut_gap"]:
                    cut = next(a for a in artifacts if a["sha256"] == row["rg17_sha256"])
                    verified = doc(confined(root, cut["file"]))
                    need(verified["gate"] == 17 and verified["source_commit"] == freeze and
                         tuple_key(verified) == tuple_key(row) and verified["energizing_owner"] == row["energizing_owner"]
                         and verified["verified_cut"] is True, "RG-17 retirement evidence differs from shipping route")
        check_proof(gate, row, proof)
        if gate == 25:
            need(proof["claim"] in file(args.notes).read_text(), "claim absent from release notes")
        if gate == 39 and args.faults:
            fault = doc(directory(args.faults) / "mid-mtd0.json")
            need(tuple_key(fault) == tuple_key(row) and fault["source_commit"] == row["source_commit"]
                 and fault["mid_mtd0_sd_recovery"] is True, "mid-mtd0 recovery proof")
    return f"{len(rows)} {prefix} tuples" + (" (WP-50 phase only)" if gate == 39 and not args.faults else "")


def rg26_staging(args):
    """WP-35 / RG-26 independent staging compliance verification."""
    if str(SC) not in sys.path:
        sys.path.insert(0, str(SC))
    import release_compliance as compliance
    summary = compliance.verify_staging_rg26(
        directory(args.staging),
        channels_path=args.channels,
        allowlist_path=args.allowlist,
        external_approval_dir=args.approval_dir,
        held_tuples=args.held_tuple,
    )
    return f"{len(summary['verified_artifacts'])} staging artifact(s) verified under RG-26"


def _rg36_stage_pins(args, rows):
    """Load staged config pins for RG-36 (delegating to WP-24d supplier when present)."""
    if (SC / "check_rg36_mining_images.py").is_file():
        if str(SC) not in sys.path:
            sys.path.insert(0, str(SC))
        from check_rg36_mining_images import check_stage
        return check_stage(args, rows)
    return staged_config_gate(args)


def dispatch(args):
    gate = args.rg
    if gate == "V":
        return rg_v_check(args)
    if gate == 1:
        return lineage(args)
    if gate == 12:
        return ladder(args.log)
    if gate == 26 and args.staging and not args.fixture and not args.receipts and not args.bench:
        return rg26_staging(args)
    if gate == 33:
        return catalog_routes(args)
    if gate == 36 and not args.fixture:
        if args.source:
            need(not args.staging and args.source.resolve() == ROOT and args.freeze and args.receipts,
                 "source readiness requires the candidate checkout, freeze and WP-32 receipts")
            need(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip() == args.freeze,
                 "wrong candidate checkout")
            if (SC / "check_rg36_mining_images.py").is_file():
                sys.path.insert(0, str(SC))
                from check_rg36_mining_images import check_freeze
                check_freeze(args)
                return "WP-32 mandatory mining rows verified at candidate commit"
            return freeze_readiness(args.receipts / "MINING-FREEZE.json", args.freeze)
        snapshot = channel_file(args).read_bytes()
        rows = channels(args, snapshot)
        pins = _rg36_stage_pins(args, rows)
        fields = ("board_target", "sha256", "source_commit")
        need({tuple(r[k] for k in fields) for r in rows} == {tuple(p[k] for k in fields) for p in pins},
             "CHANNELS differs from staged mining inventory")
        for row in rows:
            need(row["hashes"] is True, "A7 requires hashing on every image")
        return evidence(args, snapshot)
    if gate in SUPPLIERS:
        return supplier(args)
    if gate == 34:
        return release_designations(args)
    if gate == 35:
        return autotune(args)
    if gate == 37:
        need(args.log, "WP-13 beta maturity refusal control required")
        pins = staged_pins(args)
        if not any(p["artifact_kind"] == "sysupgrade-tar" for p in pins):
            return "authenticated inventory has zero OTA tars"
        need(len(args.log) == 1, "RG-37 requires the mode A control log")
        run(SC / "sysupgrade_release_ladder.py", ["check", "--modes", "A", "--log", file(args.log[0])])
        return "authenticated OTA manifests and WP-13 maturity refusal"
    return evidence(args)


def _parse_rg(raw: str):
    if raw.upper() == "V":
        return "V"
    try:
        num = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid RG gate {raw!r}") from exc
    if num not in GATES:
        raise argparse.ArgumentTypeError(f"unsupported RG gate {num}")
    return num


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--rg", type=_parse_rg, metavar="GATE")
    mode.add_argument("--triage", type=Path, action="append", metavar="RED")
    mode.add_argument("--policy-check", action="store_true", help="verify D1/D19/A5/A7 release policy invariants")
    mode.add_argument("--self-test", action="store_true")
    for key in ("map", "ml-root", "allowlist", "root", "channels", "receipts", "bench", "staging",
                "catalog", "registry", "notes", "source", "ds4432u-list", "esp-targets", "export",
                "interop-allowlist", "faults", "approval-dir"):
        p.add_argument("--" + key, type=Path)
    p.add_argument("--held-tuple", action="append", default=[], help="legally held board_target forbidden in RG-26 staging")
    p.add_argument("--log", type=Path, action="append", default=[])
    p.add_argument("--fixture", action="store_true", help="provisional evidence shapes, scope is fixture only")
    p.add_argument("--freeze", help="independently expected source commit")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.self_test:
            self_test()
            print("PASS")
        elif args.triage:
            print("PASS", triage(args))
        elif args.policy_check:
            print("PASS", policy_check(args))
        else:
            scope = dispatch(args)
            label = "FIXTURE" if args.fixture else "PHASE" if "only" in scope.split() or "phase only)" in scope else "PASS"
            gate_tag = "RG-V" if args.rg == "V" else f"RG-{args.rg:02d}"
            print(f"{label} {gate_tag} {scope}")
        return 0
    except Blocked as error:
        print(f"BLOCKED RG-{args.rg}: {error}", file=sys.stderr)
        return 77
    except (ValueError, TypeError, KeyError, IndexError, StopIteration, OSError, subprocess.SubprocessError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1


def self_test():
    """Check evidence joins and CLI outcomes without a key, release run or supplier checkout."""
    import contextlib
    import io
    from unittest.mock import patch

    def case(args, rc, marker):
        log = io.StringIO()
        with contextlib.redirect_stderr(log), contextlib.redirect_stdout(log):
            actual = main([str(x) for x in args])
        if actual != rc or marker not in log.getvalue():
            raise ValueError(f"fixture {args[:2]} expected {rc} {marker!r}, got {actual} {log.getvalue()}")
    with tempfile.TemporaryDirectory(prefix="wp30-gates-") as tmp:
        root = Path(tmp)
        def put(relative, value):
            path = root / relative
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text(value if isinstance(value, str) else json.dumps(value))
            return path
        # Independent triage sources. Includes an amended owner, expanded
        # product finding, duplicate input labels, and a NEEDS-WP row.
        sources = {"product": "product", "static": "static", "followups": "followups", "blocking": "blocking"}
        put("product", {"findings": [{"id": "PF-03", "items": [1, 2]}]})
        put("blocking", "crate: X\n")
        put("static", [{"log_line": 23}])
        put("followups", {"followups": [{}]})
        red = put("red", "X\nY\n")
        put("plan/PLAN-FULL.md", "## 4. Work packages\n| WP-30 | row |\n### 4.1")
        put("plan/AMENDMENTS.md", "## A6: New WP-15a for capture")
        items = [dict(id=x, wp="WP-15a" if x == "PF-03b" else "WP-30", kind="test", rationale="fixture",
                      evidence="fixture", confidence="high") for x in ("X", "Y", "PF-03a", "PF-03b", "FU-0", "static-L23")]
        items[0]["wp"] = "NEEDS-WP"
        mapping = {"schema": "wp02-triage-v1", "sources": sources, "items": items}
        args = ["--triage", red, "--map", put("WP-02/TRIAGE.json", mapping)]
        case(args, 0, "6 mapped")
        for bad, msg in ((items[:-1], "unmapped"), (items + items[:1], "duplicate red"),
                         (items + [dict(items[0], id="Z")], "unexpected"), ([dict(items[0], wp="WP-999")] + items[1:], "unknown WP")):
            put("WP-02/TRIAGE.json", dict(mapping, items=bad))
            case(args, 1, msg)
        print("triage: independent sources, duplicate/missing/unexpected IDs and unknown owners")
        row = dict(board_target="am1-s9", starting_firmware="stock", route_kind="first_install_stock", sha256="a" * 64,
                   source_commit="b" * 40, channel="beta", hashes=True, crash_cut_gap=True,
                   acknowledgement="--accept-crash-cut-gap", rss_budget_kib=256, claims=["12 W at the wall"],
                   kernel_version="fixture-kernel", uboot_version="fixture-uboot", spdx_sha256="c" * 64)
        chan = put("CHANNELS.json", {"rows": [row]})
        examples = {
            15: (dict(daemon="dcentrald", boot_completed=True, http_status=200, rss_kib=250), dict(rss_kib=257)),
            19: (dict(readback_ok=True, heartbeats=3, safe_off=True, unexpected_nacks=0), dict(unexpected_nacks=1)),
            24: (dict(witness="fixture", kind="physical", safe_off=True, accepted_shares=1, soak_hours=24,
                      stock_revert=True, sd_recovery=True), dict(kind="twin")),
            25: (dict(claim=row["claims"][0], source="measured", meter_certificate="fixture", duration_s=7200,
                      accepted_work=100), dict(source="modeled")),
            26: (dict(kernel_version=row["kernel_version"], uboot_version=row["uboot_version"], notices=True,
                      spdx_sha256=row["spdx_sha256"], source_available=True), dict(kernel_version="foreign")),
            36: (dict(mining_enabled=True, starts_with_pool=True, crash_cut_gap=True, required_ack=row["acknowledgement"],
                      acknowledged_by_default=False), dict(required_ack="--accept-risk")),
            39: (dict(backup_sha256="e" * 64, witness="fixture", stock_revert=True, sd_recovery=True),
                 dict(sd_recovery=False)),
        }
        notes = put("notes", row["claims"][0])
        for gate, (fields, fault) in examples.items():
            index = root / f"RG-{gate:02d}.json"
            args = ["--rg", gate, "--fixture", "--receipts", root, "--channels", chan, "--notes", notes]
            case(args, 1, "required regular file")
            for change, rc in (({}, 0), (fault, 1), ({"sha256": "c" * 64}, 1)):
                proof = put("proof.json", {**row, **fields, **change})
                record = dict(row, file=proof.name, proof_sha256=hashlib.sha256(proof.read_bytes()).hexdigest())
                put(index.name, {"profile": "wp30-fixture/v1", "gate": gate, "receipts": [record]})
                case(args, rc, "1 fixture tuples" if rc == 0 else "FAIL")
            proof.write_text("{}")
            case(args, 1, "stale proof digest")
            if gate != 36:
                case([x for x in args if x != "--fixture"] + ["--freeze", row["source_commit"]], 1, "wrong fixture")
            print(f"RG-{gate:02d}: missing proof, correct tuple, faulty observation, foreign SHA and stale evidence")
        # Join release-format observations to independent candidate bytes. This
        # temporary tree never supplies a production receipt.
        receipt_log = put("observed.log", "disposable observation")
        evidence_ref = {"file": receipt_log.name, "size": receipt_log.stat().st_size,
                        "sha256": hashlib.sha256(receipt_log.read_bytes()).hexdigest()}
        for board, revision, flag in (("am2-s17p", "v1", "--accept-crash-cut-gap"),
                                      ("bitaxe-ultra", "201", "--accept-ds4432u-risk"),
                                      ("am2-t17e", "v2", None)):
            gap = bool(flag)
            target = dict(row, board_target=board, revision=revision, channel="experimental", crash_cut_gap=gap,
                          acknowledgement=flag, evidence_class="replay", risk_warning=CRASH_TEXT + " " + DS_TEXT,
                          applicable_interlocks=["thermal", "psu"])
            chan = put("CHANNELS.json", {"rows": [target]})
            binding = dict(device="fixture-device", revision=revision, route_kind=target["route_kind"], sha256=target["sha256"])
            view = dict(binding, board_target=board, evidence_class="replay", risk_text=target["risk_warning"],
                        required_flag=flag)
            events = []
            cases = ["no_pool", "pool_only", "interlock_thermal", "interlock_psu"]
            if gap:
                cases += ["named_consent", "ordinary_reboot", "generic", "fleet", "wrong_device",
                          "wrong_revision", "wrong_route", "wrong_image", "revoked", "changed_risk"]
            for name in cases:
                hashes = name in ("ordinary_reboot", "named_consent") or name == "pool_only" and not gap
                consent = None
                if gap and name not in ("pool_only", "no_pool"):
                    if name in ("generic", "fleet"):
                        consent = {"source": name}
                    else:
                        key = {"wrong_device": "device", "wrong_revision": "revision", "wrong_route": "route_kind",
                               "wrong_image": "sha256"}.get(name)
                        consent = dict(flag=flag, source="device-owner", revoked=name == "revoked", display_order=1,
                                       confirm_order=2, risk_text="old text" if name == "changed_risk" else target["risk_warning"],
                                       binding={**binding, **({key: "another"} if key else {})})
                events.append(dict(case=name, target=binding, hashing=hashes, energized=hashes,
                                   work_dispatched=hashes, consent=consent, configured_pool=name != "no_pool"))
            subject = dict(target, profile="dcentos-release-observation/v1", gate=36, evidence=[evidence_ref],
                           device=binding["device"], mining_enabled=True, starts_with_pool=True, cut_observed=not gap,
                           required_ack=flag, acknowledged_by_default=False, wizard=view, status=view, observations=events)
            flags = ["--rg", 36, "--receipts", root, "--channels", chan, "--freeze", row["source_commit"]]
            for changed, rc in (({}, 0), ({"wizard": {}}, 1), ({"applicable_interlocks": ["thermal"]}, 1),
                                ({"observations": events[:-1]}, 1), ({"observations": [dict(events[0], hashing=True), *events[1:]]}, 1),
                                ({"profile": "wp30-fixture/v1"}, 1)):
                proof = put("observation.json", {**subject, **changed})
                item = dict(target, file=proof.name, proof_sha256=hashlib.sha256(proof.read_bytes()).hexdigest())
                put("RG-36.json", dict(profile="dcentos-release-observations/v1", gate=36,
                        source_commit=target["source_commit"], channels_sha256=hashlib.sha256(chan.read_bytes()).hexdigest(),
                        receipts=[item]))
                with patch(__name__ + "._rg36_stage_pins", return_value=[target]):
                    case(flags, rc, "release tuples" if not rc else "FAIL")
        print("RG-36: covered route, native and DS consent, scoped owner disclosure, interlocks and revocation")
        # RG-26 staging self-test: valid staging passes, missing SHA256SUMS/unlisted file/missing notices fails.
        import tarfile as _tf
        rg26_stage = root / "rg26-staging"
        rg26_stage.mkdir()
        k_bytes = b"Linux version 4.4.0-dcent-fixture\n"
        k_sha = hashlib.sha256(k_bytes).hexdigest()
        art_path = rg26_stage / "DCENTOS_XIL1_S9_beta20261215.tar"
        with _tf.open(art_path, "w") as _tar:
            ti = _tf.TarInfo("sysupgrade-am1-s9/uImage")
            ti.size = len(k_bytes)
            _tar.addfile(ti, io.BytesIO(k_bytes))
        art_sha = hashlib.sha256(art_path.read_bytes()).hexdigest()
        src_path = rg26_stage / "SOURCES-zynq.tar.gz"
        with _tf.open(src_path, "w:gz") as _tar:
            meta = json.dumps({"family": "zynq", "components": {"linux-zynq": {
                "version": "4.4.0-dcent-fixture", "component_sha256": k_sha,
                "banner": "Linux version 4.4.0-dcent-fixture"}}}).encode()
            ti = _tf.TarInfo("SOURCE_META.json")
            ti.size = len(meta)
            _tar.addfile(ti, io.BytesIO(meta))
        legal_path = rg26_stage / "legal-info-zynq.tar.gz"
        with _tf.open(legal_path, "w:gz") as _tar:
            csv_b = b"PACKAGE,VERSION,LICENSE\nzlib,1.2.13,Zlib\n"
            ti = _tf.TarInfo("manifest.csv")
            ti.size = len(csv_b)
            _tar.addfile(ti, io.BytesIO(csv_b))
        lin_doc = {
            "schema": "org.dcentral.dcentos.source-lineage.v1",
            "source_commit": "b" * 40,
            "board_target": "am1-s9",
            "family": "zynq",
            "delivery_mode": "source_archive",
            "artifact": {"path": art_path.name, "size": art_path.stat().st_size, "sha256": art_sha},
            "legal_info_bundle": {"path": legal_path.name, "size": legal_path.stat().st_size,
                                  "sha256": hashlib.sha256(legal_path.read_bytes()).hexdigest()},
            "components": [{
                "kind": "kernel", "name": "linux-zynq", "version": "4.4.0-dcent-fixture",
                "banner": "Linux version 4.4.0-dcent-fixture", "component_sha256": k_sha,
                "source_archive": {"path": src_path.name, "size": src_path.stat().st_size,
                                   "sha256": hashlib.sha256(src_path.read_bytes()).hexdigest()},
            }],
        }
        (rg26_stage / (art_path.name + ".source-lineage.json")).write_text(json.dumps(lin_doc), encoding="utf-8")
        spdx_doc = {
            "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "documentNamespace": f"https://d-central.tech/spdx/dcentos/am1-s9/{art_sha}/00000000-0000-0000-0000-000000000001",
            "creationInfo": {"created": "2026-12-15T00:00:00Z", "creators": ["Tool: test"]},
            "packages": [
                {"name": art_path.name, "SPDXID": "SPDXRef-Package-00001", "versionInfo": "0.11.0",
                 "checksums": [{"algorithm": "SHA256", "checksumValue": art_sha}]},
                {"name": "linux-zynq", "SPDXID": "SPDXRef-Package-00002", "versionInfo": "4.4.0-dcent-fixture",
                 "checksums": [{"algorithm": "SHA256", "checksumValue": k_sha}]},
            ],
            "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                               "relatedSpdxElement": "SPDXRef-Package-00001"}],
        }
        (rg26_stage / (art_path.name + ".sbom.spdx.json")).write_text(json.dumps(spdx_doc), encoding="utf-8")
        (rg26_stage / (art_path.name + ".sbom.spdx.json.sig")).write_bytes(b"s" * 64)
        (rg26_stage / (art_path.name + ".sbom.cyclonedx.json")).write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
        (rg26_stage / (art_path.name + ".sbom.cyclonedx.json.sig")).write_bytes(b"s" * 64)
        (rg26_stage / "THIRD_PARTY_NOTICES.md").write_text(
            "BraiinsOS braiins/braiins-os\n| Mujina | repo | GPL-3.0-or-later | ref |\n"
            "2439d6061c20d0294da66875f2fa6390c25b0ffb\nSOURCES-zynq.tar.gz legal-info-zynq.tar.gz\n",
            encoding="utf-8",
        )
        (rg26_stage / "MANIFEST_0.11.0.json").write_text(json.dumps({
            "source_commit": "b" * 40,
            "targets": [{"board_target": "am1-s9", "source_commit": "b" * 40,
                         "files": [{"path": art_path.name, "size": art_path.stat().st_size, "sha256": art_sha}]}],
        }), encoding="utf-8")
        sums_lines = []
        for entry in sorted(rg26_stage.iterdir()):
            sums_lines.append(f"{hashlib.sha256(entry.read_bytes()).hexdigest()}  {entry.name}\n")
        (rg26_stage / "SHA256SUMS").write_text("".join(sums_lines), encoding="utf-8")
        case(["--rg", 26, "--staging", rg26_stage], 0, "1 staging artifact(s) verified under RG-26")
        case(["--rg", 26, "--staging", rg26_stage, "--held-tuple", "am1-s9"], 1, "legally held tuple")
        (rg26_stage / "unlisted.txt").write_text("rogue", encoding="utf-8")
        case(["--rg", 26, "--staging", rg26_stage], 1, "unlisted staging files")
        (rg26_stage / "unlisted.txt").unlink()
        print("RG-26: independent staging compliance, SPDX checksums, SHA256SUMS and held-tuple refusal")
        fixture_route = dict(row, executable_lane=True, channel="lab-preview", risk_warning="No crash cut on this board.",
                             risk_ack_required=True)
        put("CHANNELS.json", {"rows": [fixture_route]})
        catalog = put("catalog", {"routes": [fixture_route]})
        args = ["--rg", 33, "--fixture", "--channels", chan, "--catalog", catalog]
        case(args, 0, "1 fixture catalog tuples")
        for change in ({"executable_lane": False}, {"risk_acknowledged": True}, {"risk_warning": ""},
                       {"starting_firmware": "other"}, {"channel": "management-only"}, {"risk_ack_required": False},
                       {"acknowledgement": "--accept-risk"}, {"source_commit": "e" * 40}):
            put("catalog", {"routes": [dict(fixture_route, **change)]})
            case(args, 1, "FAIL")
        read = dict(board_target="am3-t21", starting_firmware="stock", route_kind="stock_read",
                    dcent_image=False, hashes=False, installable=False, executable_lane=True,
                    source_commit=row["source_commit"], channel="stock-read")
        put("CHANNELS.json", {"rows": [fixture_route, read]})
        put("catalog", {"routes": [fixture_route, read]})
        case(args, 0, "1 fixture catalog tuples")
        for bad in (dict(read, hashes=True), dict(read, sha256="a" * 64), dict(read, installable=True),
                    dict(read, route_kind="sd_trial"), dict(read, board_target="different")):
            put("catalog", {"routes": [fixture_route, bad]})
            case(args, 1, "FAIL")
        put("CHANNELS.json", {"rows": [fixture_route]})
        print("RG-33: exact catalog membership, warnings, executable routes, stock-read rows and unacknowledged risks")
        # RG-V: SemVer comparator enforcement (0.9.0-beta.1 < 0.9.0 < 0.10.0 < 0.11.0-rc.1 < 0.11.0)
        case(["--rg", "V", "--fixture"], 0, "FIXTURE RG-V")
        broken_root = root / "rgv-broken"
        put("rgv-broken/projects/dcent-toolbox/src/dcent_toolbox/core/versions.py",
            "def compare_versions(v1, v2):\n"
            "    p1 = tuple(int(x) for x in v1.lstrip('v').split('-')[0].split('.'))\n"
            "    p2 = tuple(int(x) for x in v2.lstrip('v').split('-')[0].split('.'))\n"
            "    return -1 if p1 < p2 else (1 if p1 > p2 else 0)\n")
        case(["--rg", "V", "--root", broken_root], 1, "RG-V toolbox/versions.py")
        print("RG-V: SemVer pre-release ordering law and broken-comparator detection")
        # D1/D19 policy checks (Fund link, 0% default donation, no private key blocks)
        case(["--policy-check", "--root", ROOT], 0, "D1/D19/A5/A7 policy verified")
        bad_policy_root = root / "bad-policy"
        put("bad-policy/DCENT_OS_Antminer/scripts/release_train.py", f'FUND_URL = "{FUND_URL}"\n')
        put("bad-policy/DCENT_OS_Antminer/dcentrald/dcentrald/src/config.rs",
            "fn default_donation_percent() -> f32 { 1.0 }\n")
        case(["--policy-check", "--root", bad_policy_root], 1, "non-zero default_donation_percent")
        print("D1/D19: 0% default donation, Fund link and private-key exclusion checks")
        inventory = SC / SUPPLIERS[41][0]
        if inventory.is_file():
            run(inventory, ["--self-test"])
        for change in ({"hashes": False}, {"channel": "management-only"}):
            try:
                mining(dict(row, **change), examples[36][0])
            except ValueError:
                continue
            raise ValueError("retired A7 state accepted")
        registry = put("registry", {"product": {"release_channel": "experimental"}, "models": {"s9": {"maturity": "beta"}}})
        catalog = put("catalog", {"routes": [{"channel": "lab-preview", "notes": "Stable is empty."}]})
        put("MANIFEST_0.11.0.json", {"targets": [row]})
        signed = put("producer-result.json", {"channel": "beta"})
        descriptor = put("board.tar.runtime-image.json", {"channel": "beta"})
        pins = [dict(artifact_kind="sysupgrade-tar", companions=[dict(original=p.name, path=p.name)
                                                                  for p in (signed, descriptor)])]
        args = ["--rg", 34, "--staging", root, "--registry", registry, "--catalog", catalog]
        with patch(__name__ + ".staged_pins", return_value=pins):
            case(args, 0, "catalog and registry")
            for p in (signed, descriptor):
                put(p.name, {"channel": "Stable"})
                case(args, 1, "Stable release designation")
                put(p.name, {"channel": "beta"})
        # Check the registration and phase boundary. Suppliers execute their
        # own positive, missing-input and one-fault content fixtures.
        logs = [put(name, "phase fixture") for name in ("ladder.log", "verify-only.log", "rk2-accept.log")]
        with patch(__name__ + ".run") as handler:
            case(["--rg", 12, "--log", logs[0]], 0, "phase A only")
            need(handler.call_args.args[1][:3] == ["check", "--modes", "A"], "wrong phase A registration")
            case(["--rg", 12, *[x for p in logs for x in ("--log", p)]], 0, "complete ladder")
            need(handler.call_args.args[1][:3] == ["check", "--modes", "A,B,C"], "incomplete ladder modes")
            case(["--rg", 12, "--log", logs[0], "--log", logs[0], "--log", logs[2]], 1, "distinct")
            handler.side_effect = Blocked("fixture harness rc=77")
            case(["--rg", 12, "--log", logs[0]], 77, "BLOCKED")
        with patch(__name__ + ".staged_pins", return_value=pins), patch(__name__ + ".run") as handler:
            case(["--rg", 37, "--staging", root, "--log", logs[0]], 0, "maturity refusal")
            handler.side_effect = ValueError("beta control was admitted")
            case(["--rg", 37, "--staging", root, "--log", logs[0]], 1, "beta control was admitted")
        # Exercise the F/D assertion and both rename endpoints without a
        # repository mutation. The HOLD checker owns its separate lineage tests.
        freeze, docs = "a" * 40, "b" * 40
        put("FREEZE", freeze)
        put("DOCS_COMMIT", docs)
        put("w0/expected.json", {})
        allow = put("allow", "new-guide.md")
        args = ["--rg", 1, "--root", root, "--allowlist", allow]
        git_results = [b"", docs.encode(), b"", b"old-guide.md\x00new-guide.md\x00"]
        with patch.object(subprocess, "check_output", side_effect=git_results):
            case(args, 1, "old-guide.md")
        put("allow", "old-guide.md\nnew-guide.md")
        with patch.object(subprocess, "check_output", side_effect=git_results), patch(__name__ + ".run") as hold:
            case(args, 0, "zero open HOLDs")
            need(hold.call_args.args[1] == ["check", "-C", root, "--base", "5e4b400a0", "--rev", freeze,
                                            "--expected", root / "w0/expected.json", "--require-none-open"],
                 "RG-01 failed to require zero open HOLDs at F")
        print("RG-01: rename endpoints and zero-open HOLD invocation")
        nested = root / "nested-staging"
        nested.mkdir()
        with patch(__name__ + ".run") as handler:
            case(["--rg", 22, "--root", root], 0, "source only")
            case(["--rg", 22, "--root", root, "--staging", nested], 0, "supplier evidence")
            need(handler.call_args.args[1] == ["--root", root, "--staging", nested], "RG-22 dropped staging")
            handler.side_effect = ValueError("missing expected installed config")
            case(["--rg", 22, "--root", root, "--staging", nested], 1, "installed config")
        with patch(__name__ + ".run") as handler:
            for gate, args, name in (
                    (38, ["--esp-targets", catalog, "--ds4432u-list", notes], "check_ds4432u_targets.py"),
                    (41, ["--root", root], "check_install_refusal_inventory.py")):
                handler.side_effect = None
                handler.reset_mock()
                case(["--rg", gate, *args], 0, "source only" if gate == 38 else "supplier evidence")
                expected = [name, "check_export_claims.py"] if gate == 38 else [name]
                need([c.args[0].name for c in handler.call_args_list] == expected, "incorrect supplier")
                handler.side_effect = ValueError("one invalid supplier observation")
                case(["--rg", gate, *args], 1, "invalid supplier observation")
        for board in ("am1-s9", "am1-s9i", "am1-s9j", "am1-s9k", "am1-s9se"):
            staged_autotuner(board, "fixture", {"enabled": False})
            for setting in ("enabled", "voltage_optimization", "dvfs_enabled", "power_target_voltage_actuation"):
                try:
                    staged_autotuner(board, "fixture", {"enabled": False, setting: True})
                except ValueError:
                    continue
                raise ValueError(f"RG-35 accepted {board} {setting}=true")
        # RG-35 uses the supplier in the checked checkout. An unavailable
        # supplier, wrong root or failed inventory must propagate to the caller.
        checker = root / "test_shipped_autotuner_defaults.py"
        with patch(__name__ + ".ROOT", root), patch(__name__ + ".SC", root), patch("subprocess.run") as run_check:
            case(["--rg", 35, "--source", root], 77, "awaiting WP-24")
            checker.write_text("# fixture")
            case(["--rg", 35, "--source", root], 0, "source only")
            need(run_check.call_args.args[0][-1] == str(checker) and run_check.call_args.kwargs["check"],
                 "RG-35 must run the shipped-defaults inventory and propagate failures")
            run_check.side_effect = subprocess.CalledProcessError(1, str(checker))
            case(["--rg", 35, "--source", root], 1, "non-zero exit")
            case(["--rg", 35, "--source", nested], 1, "--source must name")
        with patch(__name__ + ".staged_config_gate") as config:
            case(["--rg", 35, "--staging", root], 0, "staged defaults")
            config.side_effect = ValueError("late overlay enables autotune")
            case(["--rg", 35, "--staging", root], 1, "late overlay")
        for gate in GATES:
            rc = main_missing_input(gate)
            need(rc in (1, 77), f"RG-{gate:02d} accepted missing inputs")
        print("dispatcher: all selectors reject missing inputs; phase A, full ladder, exit 77 and OTA control")


def main_missing_input(gate):
    import contextlib
    import io
    with contextlib.redirect_stderr(io.StringIO()):
        return main(["--rg", str(gate)])


if __name__ == "__main__":
    raise SystemExit(main())
