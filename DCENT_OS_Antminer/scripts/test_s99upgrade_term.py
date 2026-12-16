"""Exercise the S99 TERM trap with the host shell and the deployed BusyBox shell."""

import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize("selector", ["--term-only", "--term-only-ash"], ids=["sh", "ash"])
def test_zynq_term_finishes_current_store_and_classification(selector):
    fixture = Path(__file__).with_name("test_s99upgrade_commit_refusals.sh")
    result = subprocess.run(
        ["timeout", "--kill-after=2", "30", "sh", str(fixture), selector],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=40,
    )
    assert result.returncode == 0, result.stdout
    assert result.stdout.splitlines()[-2:] == [
        "PASS: zynq_term_finishes_current_store_and_classification",
        "PASS",
    ]
