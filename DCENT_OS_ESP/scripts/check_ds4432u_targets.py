"""RG-38 source policy. Check an ESP registry against its HAL, stock fixture and reviewed target list."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from target_matrix import MatrixError, validate_ds4432u_profiles


def check(registry, reviewed):
    rows = json.loads(registry.read_text(encoding="utf-8"))["targets"]
    root = registry.parent
    board = (root / "dcentaxe-hal/src/board.rs").read_text(encoding="utf-8")
    errors = validate_ds4432u_profiles(rows, board, root)
    affected = sorted(row["board_target"] for row in rows if row.get("ds4432u"))
    if not affected or affected != reviewed.read_text(encoding="utf-8").splitlines():
        errors.append("DS4432U target list must exactly match the reviewed set in sorted order")
    if errors:
        raise MatrixError("\n".join(errors))
    return affected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--esp-targets", type=Path, required=True)
    parser.add_argument("--ds4432u-list", type=Path, required=True)
    args = parser.parse_args()
    try:
        targets = check(args.esp_targets, args.ds4432u_list)
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 77
    except (OSError, ValueError, KeyError, TypeError, MatrixError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print("RG-38 DS4432U revisions verified for " + ", ".join(targets))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
