"""Read the release verifier's exact-image admission for an Experimental ESP revision.

The expected digest is supplied independently by the release verifier. A producer
manifest or a digest obtained from inside the candidate package cannot grant admission.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

# Only normal build routes implemented by B7. The mixed-family registry remains
# the source for family policy. A row here alone cannot authorize any image.
PROFILES = {
    ("bitaxe-max", "2.2"): "Ds4432u",
    ("bitaxe-ultra", "205"): "Ds4432u",
    ("bitaxe-ultra", "207"): "Tps546",
    ("bitaxe-supra", "402"): "Tps546",
    ("bitaxe-supra", "403"): "Tps546",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_admission(path, expected):
    raw = Path(path).read_bytes()
    if not re.fullmatch("[0-9a-f]{64}", expected or "") or digest(raw) != expected:
        raise ValueError("independent revision admission digest mismatch")
    row = json.loads(raw)
    board, revision = row["target"], row["revision"]
    if row.get("controller") != PROFILES.get((board, revision)) or (board, revision) not in PROFILES:
        raise ValueError("unsupported controller or revision")
    if (row.get("schema") != 1 or row.get("tier") != "experimental"
            or row.get("profile") != "normal" or row.get("features") != [board]
            or row.get("runtime") != "mining" or row.get("route") != "esp-pool-single"
            or row.get("layout") not in ("standard", "n16r8")
            or not row.get("build_id") or not re.fullmatch("[0-9a-f]{40}", row.get("source", ""))):
        raise ValueError("revision admission is missing its normal mining build identity")
    for field in ("elf_sha256", "update_sha256", "factory_sha256", "producer_sha256",
                  "wp26a_sha256", "cutoff_receipt_sha256", "first_command_to_share_sha256"):
        if not re.fullmatch("[0-9a-f]{64}", row.get(field, "")):
            raise ValueError(f"missing exact-image verification for {field}")
    return row


def check_image(target, image, role, admission):
    if (role not in ("elf", "update") or target["board_target"] != admission["target"]
            or target.get("support_tier") != "experimental" or not target.get("ds4432u")
            or target["flash_layout"] != admission["layout"]):
        raise ValueError("Lab preview family, tier, role or layout mismatch")
    ds_revision = admission["revision"] in target["ds4432u"]["revisions"]
    if ds_revision != (admission["controller"] == "Ds4432u"):
        raise ValueError("Lab preview revision differs from the controller registry")
    if digest(image) != admission[role + "_sha256"]:
        raise ValueError(f"exact {role} differs from the reviewed image")
    for prefix, body in [
        ("DCENTAXE-RAIL-V1[", admission["target"] + "|scoped-consent-v1"),
        ("DCENTAXE-REV-V1[", admission["target"] + "|" + admission["revision"]),
    ]:
        if image.count(prefix.encode()) != 1 or (prefix + body + "]").encode() not in image:
            raise ValueError("missing, ambiguous or mismatched runtime policy stamp")


def catalog_entry(admission):
    return {"tier": "Experimental", "boardTarget": admission["target"], "revision": admission["revision"],
            "controller": admission["controller"], "buildId": admission["build_id"],
            "layout": admission["layout"], "route": admission["route"],
            "updateSha256": admission["update_sha256"], "factorySha256": admission["factory_sha256"],
            "install": "Lab preview", "maturityFlag": "--accept-risk",
            "electricalFlag": "--accept-ds4432u-risk" if admission["controller"] == "Ds4432u" else None}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("admission", type=Path)
    parser.add_argument("digest", help="SHA-256 obtained independently of the build")
    parser.add_argument("--producer", type=Path, required=True)
    parser.add_argument("--factory", type=Path, help="Check the assembled factory bytes before signing")
    args = parser.parse_args()
    row = load_admission(args.admission, args.digest)
    producer = args.producer.read_bytes()
    if digest(producer) != row["producer_sha256"]:
        parser.error("same-build producer differs from the admission")
    build = json.loads(producer)
    if any(build.get(k) != row[k] for k in ("target", "revision", "features", "layout", "profile", "build_id")):
        parser.error("producer build identity differs from the admission")
    if any(build["components"][k]["sha256"] != row[k + "_sha256"] for k in ("elf", "update", "factory")):
        parser.error("producer image identities differ from the admission")
    if args.factory and digest(args.factory.read_bytes()) != row["factory_sha256"]:
        parser.error("factory differs from the admitted image")
    print(json.dumps(catalog_entry(row), separators=(",", ":")))
