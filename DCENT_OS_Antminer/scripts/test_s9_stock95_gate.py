#!/usr/bin/env python3
"""Mandatory, corpus-free stock95 custody/bootstrap execution gate."""
import shutil
import subprocess
import sys
from pathlib import Path


def main() -> int:
    for tool in ("openssl", "sh", "mksquashfs", "unsquashfs"):
        if not shutil.which(tool):
            print(f"stock95 prerequisite missing: {tool}", file=sys.stderr)
            return 1
    root = Path(__file__).resolve().parent
    for name in ("test_s9_stock95.py", "test_s9_stock95_recovery_stream.py",
                 "test_s9_stock95_env_inventory.py", "test_s9_stock95_capsule.py",
                 "test_stock95_boot_environment_abi.py", "test_stock95_capsule_proof_admission.py"):
        result = subprocess.run([sys.executable, str(root / name)], check=False)
        if result.returncode:
            return result.returncode
    print("S9_STOCK95_CUSTODY_BOOTSTRAP_GATE_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
