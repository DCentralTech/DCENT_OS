#!/usr/bin/env python3
"""Offline liquid source checks; --rust runs the real pure Rust modules in WSL.

No Cargo, network, HAL, generated source copies, or retained test logs. Rust
mode holds the checkout's heavy lock nonblockingly for its entire execution;
exit 75 means the producer still owns the lock (acceptance has NOT run).
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

SRC = Path(__file__).resolve().parent
WORKSPACE = SRC.parent.parent
COMMON = WORKSPACE / "dcentrald-common" / "src"
FEEDBACK = COMMON / "hydro_cooling_feedback.rs"


class SourceChecks(unittest.TestCase):
    def test_minimum_sensor_counts_have_held_model_support(self):
        matrix = json.loads((WORKSPACE / "dcentrald-silicon-profiles/src/vnish_thermal_matrix_1_2_7.json").read_text(encoding="utf-8"))
        for model, count in [("s19pro-hydro", 4), ("s19pro-plus-hydro", 4),
                             ("s19xp-hydro", 4), ("s21-hydro", 2),
                             ("s21plus-hydro", 4), ("s21xp-hydro", 4),
                             ("s21e-hydro", 7), ("s21-imm", 4), ("s21xp-imm", 4)]:
            rows = [r for r in matrix["models"] if r["model_code"] == model]
            self.assertTrue(rows, model)
            self.assertTrue(all(len(r["sensors"]) >= count for r in rows), model)

    def test_report_shared_patch_applies_without_modifying_target(self):
        root = WORKSPACE.parents[2]
        report = (root / "REPORT.md").read_text(encoding="utf-8")
        patch = report.split("```diff\n", 1)[1].split("```", 1)[0]
        result = subprocess.run(["git", "apply", "--check", "-"], input=patch.encode("utf-8"), cwd=root, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", errors="replace"))

    def test_product_roster_matches_held_source_identities(self):
        text = FEEDBACK.read_text(encoding="utf-8")
        rows = re.findall(r'LiquidBoardRow \{ board_target: "([^"]+)", model_code: "([^"]+)", family: LiquidFamily::(\w+), board_names: &\[([^\]]*)\] \}', text)
        self.assertEqual(len(rows), 11)
        self.assertEqual(len({r[0] for r in rows}), 11)
        matrix = json.loads((WORKSPACE / "dcentrald-silicon-profiles/src/vnish_thermal_matrix_1_2_7.json").read_text(encoding="utf-8"))
        stock = (COMMON / "hydro_immersion_profiles.rs").read_text(encoding="utf-8")
        names = set(re.findall(r'board_name: "([^"]+)"', stock))
        names.update(row["btm_model"] for row in matrix["models"])
        for target, code, family, roster in rows:
            if family == "S9Hydro":
                self.assertEqual(roster, "")
                continue
            self.assertIn(code, {row["model_code"] for row in matrix["models"]})
            for name in re.findall(r'"([^"]+)"', roster):
                self.assertIn(name, names, (target, name))

    def test_all_families_have_named_executable_simulations(self):
        tests = (SRC / "liquid_tests.rs").read_text(encoding="utf-8")
        targets = re.findall(r'LiquidBoardRow \{ board_target: "([^"]+)"', FEEDBACK.read_text(encoding="utf-8"))
        for target in targets:
            self.assertRegex(tests, r'fn sim_\w+\(\) \{ sim\("' + re.escape(target) + r'"\); \}')

    def test_mining_view_exposes_no_mutation_or_reset_api(self):
        source = (SRC / "liquid.rs").read_text(encoding="utf-8")
        api = source.split("impl MiningCooling<'_> {", 1)[1].split("/// Stock STRONG", 1)[0]
        self.assertEqual(re.findall(r"pub fn (\w+)", api), ["permits_work"])
        self.assertIn("struct MiningCooling<'a> { monitor: &'a LiquidCooling }", source)
        self.assertNotIn("pub monitor:", source)
        self.assertNotRegex(source, r"pub fn (?:reset|rearm|operator_reset|enable|disable)\b")

    def test_stock_sensor_and_psu_constants_are_exact(self):
        text = FEEDBACK.read_text(encoding="utf-8")
        for definition in [
            "S9_HYDRO_MIN_PWM_PERCENT: u8 = 25;",
            "S19_HYDRO_APW11_VERSIONS: &[u8] = &[97, 98, 66, 100, 101, 102];",
            "S19_HYDRO_STOCK_VOLTAGE_RANGE: (u16, u16) = (1880, 2080);",
            "S19_HYDRO_NCT218_ASIC_INDICES: &[u16] = &[0, 12, 24, 79, 91, 103];",
            "S19_HYDRO_LM75A_ADDRESSES: &[u8] = &[0x48, 0x49];",
        ]:
            self.assertIn(definition, text)

    def test_changed_sources_remain_lf(self):
        for path in [FEEDBACK, SRC / "lib.rs", SRC / "liquid.rs", SRC / "liquid_tests.rs", Path(__file__)]:
            self.assertNotIn(b"\r\n", path.read_bytes(), str(path))


def rust_checks():
    if sys.platform != "linux":
        raise SystemExit("Run --rust from Linux, under the checkout's heavy build lock.")
    import fcntl
    import hashlib
    import os
    # Per-checkout heavy lock (same derivation as the pre-commit hook): defer
    # to THIS checkout's gate battery, not to every parallel lane on the desk.
    checkout_root = WORKSPACE.parents[2]
    lock_path = os.environ.get(
        "DCENT_HEAVY_LOCK",
        "/tmp/dcent-heavy.%s.lock"
        % hashlib.sha256(str(checkout_root).encode("utf-8")).hexdigest()[:16],
    )
    # Keep this descriptor alive through compile, test, and compile-fail cases.
    with open(lock_path, "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Rust acceptance deferred: producer owns %s" % lock_path, flush=True)
            return 75
        with tempfile.TemporaryDirectory(prefix="l16-liquid-", dir="/tmp") as scratch:
            scratch = Path(scratch)
            harness = scratch / "harness.rs"
            modules = "extern crate self as dcentrald_common;\n"
            for name, path in [("cooling_medium", COMMON / "cooling_medium.rs"),
                               ("hydro_immersion_profiles", COMMON / "hydro_immersion_profiles.rs"),
                               ("hydro_cooling_feedback", FEEDBACK), ("liquid", SRC / "liquid.rs")]:
                modules += f'#[path = {json.dumps(str(path))}] pub mod {name};\n'
            harness.write_text(modules, encoding="utf-8", newline="\n")
            # Direct installed toolchain path: never let rustup auto-install
            # or contact an update server in this offline acceptance runner.
            compiler = Path.home() / ".rustup/toolchains/1.90.0-x86_64-unknown-linux-gnu/bin/rustc"
            if not compiler.is_file():
                print("Rust acceptance deferred: local Rust 1.90.0 toolchain is absent", flush=True)
                return 75
            rustc = [str(compiler), "--edition=2021", "-A", "dead_code"]
            binary = scratch / "liquid-tests"
            subprocess.run(rustc + ["--test", str(harness), "-o", str(binary)], check=True)
            subprocess.run([str(binary), "--quiet"], check=True)
            library = scratch / "libliquid_acceptance.rlib"
            subprocess.run(rustc + ["--crate-name", "liquid_acceptance", "--crate-type=rlib", str(harness), "-o", str(library)], check=True)
            prefix = "use liquid_acceptance::{liquid::MiningCooling, hydro_cooling_feedback::*};\n"
            cases = [
                ("mint_reset_token", "fn main() { let _ = OperatorResetToken::mint_after_operator_physical_verification(); }", "E0624"),
                ("forge_reset_token", "fn main() { let _ = OperatorResetToken { _priv: () }; }", "E0451"),
                ("mining_reset", "fn attempt(v: MiningCooling<'_>, t: OperatorResetToken) { v.operator_reset(t, 1); } fn main() {}", "E0599"),
                ("mining_observe", "fn attempt(v: MiningCooling<'_>) { v.observe(1, &()); } fn main() {}", "E0599"),
                ("mining_replace_monitor", "fn attempt(v: MiningCooling<'_>) { let _ = v.monitor; } fn main() {}", "E0616"),
                ("mining_construct", "fn main() { let _ = MiningCooling::new(); }", "E0599"),
                ("mining_rearm", "fn attempt(v: MiningCooling<'_>) { v.rearm(); } fn main() {}", "E0599"),
            ]
            # Positive control proves the external crate/view is usable; a
            # missing import or broken link must not count as a negative pass.
            probe = scratch / "probe.rs"
            probe.write_text(prefix + "fn allowed(v: MiningCooling<'_>) -> bool { v.permits_work(0) } fn main() {}", encoding="utf-8", newline="\n")
            args = rustc + [str(probe), "--extern", f"liquid_acceptance={library}", "-o", str(scratch / "probe")]
            subprocess.run(args + ["-A", "unused_imports"], check=True)
            for name, source, code in cases:
                probe.write_text(prefix + source, encoding="utf-8", newline="\n")
                result = subprocess.run(args, capture_output=True, text=True)
                if result.returncode == 0 or f"error[{code}]" not in result.stderr:
                    print(f"FAIL compile-fail {name}: expected {code}\n{result.stderr}")
                    return 1
            print(f"compile-fail result: ok. {len(cases)} passed; 0 failed; 1 positive control passed", flush=True)
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", action="store_true")
    args = parser.parse_args()
    if args.rust:
        sys.exit(rust_checks())
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(SourceChecks))
    sys.exit(0 if result.wasSuccessful() else 1)
