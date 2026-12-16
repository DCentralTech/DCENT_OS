"""Check the six guarded AM2 package manifests against independently supplied artifact digests."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile

PROJECT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT / "scripts"))
from portable_release_evidence import (
    MAX_EMBEDDED_MANIFEST_BYTES, MAX_FILE_BYTES, load_unique_json,
    verify_current_authority_contract,
)


def _package_manifest(package, expected_sha256, board):
    with package.open("rb") as source:
        size = source.seek(0, 2)
        if not 0 < size <= MAX_FILE_BYTES:
            raise ValueError("guarded package size is out of bounds")
        source.seek(0)
        raw = source.read(size + 1)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_sha256 or len(raw) != size:
        raise ValueError("package disagrees with independently supplied digest")
    name = f"sysupgrade-{board}/MANIFEST.json"
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        matches = [m for m in archive if Path(m.name).name == "MANIFEST.json"]
        if len(matches) != 1 or matches[0].name != name:
            raise ValueError("expected one canonical board manifest")
        member = matches[0]
        if not member.isfile() or not 0 < member.size <= MAX_EMBEDDED_MANIFEST_BYTES:
            raise ValueError("invalid board manifest member")
        with archive.extractfile(member) as source:
            manifest = load_unique_json(source.read(member.size), name)
    if not isinstance(manifest, dict) or type(manifest.get("schema")) is not int:
        raise ValueError("invalid sysupgrade manifest")
    verify_current_authority_contract(manifest)
    expected = {"board_target": board, "board": board, "version": "0.11.0",
                "package_type": "sysupgrade", "product": "DCENT_OS"}
    if any(manifest.get(key) != value for key, value in expected.items()):
        raise ValueError("crossed package identity or version")
    return {"sha256": digest, "artifact_maturity": manifest["artifact_maturity"]}


def check_matrix(index, directory):
    registry = json.loads((PROJECT / "docs/architecture/artifact_producers.json").read_bytes())
    products = {p["board_target"]: p["artifact_filename"] for p in registry["producers"]
                if p["install_contract"] == "guarded_am2_self_update"}
    if len(products) != 6 or not isinstance(index, dict) or index.keys() != products.keys():
        raise ValueError("expected a digest for each of six guarded selectors")
    return {board: _package_manifest(directory / name, index[board], board)
            for board, name in products.items()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("digests", type=Path, help="JSON object mapping selector to trusted package SHA256")
    parser.add_argument("directory", type=Path, help="directory containing the six registered OTA tar files")
    args = parser.parse_args()
    print(json.dumps(check_matrix(load_unique_json(args.digests.read_bytes(), "digests"), args.directory),
                     indent=2))
