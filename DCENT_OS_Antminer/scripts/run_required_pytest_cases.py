"""Run individual blocking-tier cases, requiring every named case to pass."""
import sys
from pathlib import Path

import pytest


def case_key(nodeid, root):
    file, _, name = nodeid.partition("::")
    return (root / file).resolve(), name


class PassedCases:
    def __init__(self):
        self.passed = set()

    def pytest_configure(self, config):
        self.root = config.rootpath

    def pytest_runtest_logreport(self, report):
        if report.when == "call" and report.passed and not hasattr(report, "wasxfail"):
            self.passed.add(case_key(report.nodeid, self.root))


def main(cases):
    if not cases or any("::" not in case or case.startswith("-") for case in cases):
        raise SystemExit("Supply exact pytest node IDs")
    results = PassedCases()
    code = pytest.main(["-q", *cases], plugins=[results])
    if code:
        return code
    expected = {case_key(case, Path.cwd()) for case in cases}
    if results.passed != expected:
        print(f"Missing required passes: {sorted(expected - results.passed)}", file=sys.stderr)
        print(f"Unexpected passes: {sorted(results.passed - expected)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
