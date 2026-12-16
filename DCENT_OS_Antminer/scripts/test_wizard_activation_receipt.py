"""Run the A7 wizard against the checkout's offline, lockfile-matched dashboard dependencies."""
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET


def test_wizard_pool_activation_receipt(tmp_path):
    dashboard = Path(__file__).resolve().parents[1] / "dashboard"
    suite = "src/components/wizard/MiningPoolActivation.test.tsx"
    case = "keeps untouched Heating recommendations out of setup and saves only deliberate pool input"
    report = tmp_path / "wizard.xml"
    cmd = ["node", "node_modules/vitest/vitest.mjs", "run", "--maxWorkers=1", "--minWorkers=1",
           "--reporter=junit", "--outputFile", str(report), suite]
    proc = subprocess.run(cmd, cwd=dashboard, capture_output=True, text=True, timeout=120)
    assert report.is_file(), proc.stdout + proc.stderr
    raw = report.read_text(encoding="utf-8")
    print(json.dumps({"cwd": str(dashboard), "command": cmd, "returncode": proc.returncode,
                      "suite": suite, "case": case, "junit": raw}))
    found = [node for node in ET.fromstring(raw).iter("testcase")
             if node.get("name") == case and node.get("classname", "").endswith(suite)]
    assert proc.returncode == 0 and len(found) == 1, raw + proc.stderr
    assert not any(found[0].find(tag) is not None for tag in ("error", "failure", "skipped"))
