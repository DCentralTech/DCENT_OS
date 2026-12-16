#!/usr/bin/env python3
"""inventory.py — W9-F (wave 9, E-6): publishable zynq capsule inventory.

Enumerates the drop-1 beta publishable ZYNQ capsules from the release-train
cohort tree, hashes each artifact (sha256), and verifies custody against BOTH
the capsule's own DCENTOS_*_beta20261002.release.txt (sha256=) AND the signed
beta feed (beta.json embedded in the manifest sidecar). READ-ONLY over
output/ — never writes there. Output: scratch/inventory.json + markdown rows.

Run (WSL or Windows):  python3 inventory.py
"""
import hashlib
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRATCH = HERE / "scratch"
SCRATCH.mkdir(parents=True, exist_ok=True)

COHORT = Path("DCENT_OS_Antminer/output/.release-train/"
              "drop1-20261002-94057d1j")
RELEASES = COHORT / "cohort-zynq" / "capsule" / "releases"

# The publishable zynq set: board_target -> (capsule dir, artifact filename,
# family for the DTB prune profile). Derived from beta.json feed targets
# (zynq families am1/am2 only; am3-* are BeagleBone/Amlogic, out of scope)
# cross-checked against the cohort capsule tree on disk.
ZYNQ = {
    "am1-s9":      ("DCENTOS_XIL1_S9_beta20261002",     "dcentos-unit.tar",      "am1", "sysupgrade-tar"),
    "am1-s9i":     ("DCENTOS_XIL1_S9i_beta20261002",    "dcentos-sd.img",                  "am1", "native-sd-image"),
    "am1-s9j":     ("DCENTOS_XIL1_S9j_beta20261002",    "dcentos-sd.img",                  "am1", "native-sd-image"),
    "am1-s9k":     ("DCENTOS_XIL1_S9k_beta20261002",    "dcentos-sd.img",                  "am1", "native-sd-image"),
    "am1-s9se":    ("DCENTOS_XIL1_S9SE_beta20261002",   "dcentos-sd.img",                  "am1", "native-sd-image"),
    "am1-s15":     ("DCENTOS_XIL1_S15_beta20261002",    "dcentos-sd.img",                  "am1", "native-sd-image"),
    "am1-t15":     ("DCENTOS_XIL1_T15_beta20261002",    "dcentos-sd.img",                  "am1", "native-sd-image"),
    "am2-s17e":    ("DCENTOS_XIL2_S17e_beta20261002",   "dcentos-sd.img",                  "am2", "native-sd-image"),
    "am2-s17p":    ("DCENTOS_XIL2_S17_beta20261002",    "dcentos-s17pro-sd.img",           "am2", "native-sd-image"),
    "am2-s17plus": ("DCENTOS_XIL2_S17Plus_beta20261002","dcentos-s17plus-sd.img",          "am2", "native-sd-image"),
    "am2-s19":     ("DCENTOS_XIL3_S19_beta20261002",    "dcentos-s19-sd.img",              "am2", "native-sd-image"),
    "am2-s19a":    ("DCENTOS_XIL3_S19a_beta20261002",   "dcentos-s19a-sd.img",             "am2", "native-sd-image"),
    "am2-s19j":    ("DCENTOS_XIL3_S19jPro_beta20261002","dcentos-sysupgrade-am2-s19jpro.tar", "am2", "sysupgrade-tar"),
    "am2-s19plus": ("DCENTOS_XIL3_S19Plus_beta20261002","dcentos-s19plus-sd.img",          "am2", "native-sd-image"),
    "am2-s19pro":  ("DCENTOS_XIL3_S19Pro_beta20261002", "dcentos-s19pro-sd.img",           "am2", "native-sd-image"),
    "am2-t17":     ("DCENTOS_XIL2_T17_beta20261002",    "dcentos-t17-sd.img",              "am2", "native-sd-image"),
    "am2-t17e":    ("DCENTOS_XIL2_T17e_beta20261002",   "dcentos-sd.img",                  "am2", "native-sd-image"),
    "am2-t17plus": ("DCENTOS_XIL2_T17Plus_beta20261002","dcentos-t17plus-sd.img",          "am2", "native-sd-image"),
    "am2-t19":     ("DCENTOS_XIL3_T19_beta20261002",    "dcentos-t19-sd.img",              "am2", "native-sd-image"),
}


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def load_feed() -> dict:
    """beta.json sidecar (signed feed payload) from the cohort manifest."""
    man = json.loads((COHORT / "MANIFEST_DROP1_20261002.json").read_text())
    feed = json.loads((COHORT / "beta.json").read_text())
    payload = json.loads(feed["payload"])
    return {"manifest": man, "feed": payload}


def main() -> int:
    ref = load_feed()
    feed_by_target = {t["board_target"]: t for t in ref["feed"]["targets"]}
    man_by_target = {t["board_target"]: t for t in ref["manifest"]["targets"]}
    rows = []
    for i, (bt, (rel_dir, art, fam, kind)) in enumerate(sorted(ZYNQ.items()), 1):
        cdir = RELEASES / rel_dir
        art_path = cdir / art
        rel_txt = cdir / f"{rel_dir}.release.txt"
        rec = {
            "n": i, "board_target": bt, "release_name": rel_dir,
            "artifact_kind": kind, "family": fam,
            "artifact": art,
            "path": str(art_path),
            "size": art_path.stat().st_size if art_path.exists() else None,
            "rss_budget_kib": 32768,
        }
        # custody 1: release.txt sha256=
        want_rel = None
        if rel_txt.exists():
            for line in rel_txt.read_text().splitlines():
                if line.startswith("sha256="):
                    want_rel = line.split("=", 1)[1].strip()
                    for k in ("build_target", "firmware_version", "source_commit",
                              "channel", "release_image", "allow_unsigned"):
                        if line.startswith(k + "="):
                            rec[k] = line.split("=", 1)[1].strip()
        # custody 2: signed feed sha256
        ft = feed_by_target.get(bt)
        want_feed = ft["sha256"] if ft else None
        rec["feed_size"] = ft["size"] if ft else None
        # custody 3: manifest target artifact sha (first .tar/.img main artifact)
        want_man = None
        if bt in man_by_target:
            for f in man_by_target[bt]["files"]:
                if f["path"].endswith(art) or f["path"].endswith("/" + art):
                    want_man = f["sha256"]
                    break
        if not art_path.exists():
            rec["custody"] = "MISSING-ARTIFACT"
            rows.append(rec)
            continue
        got = sha256_file(art_path)
        rec["sha256"] = got
        ok = (want_rel == got) and (want_feed == got) and (want_man == got)
        rec["custody"] = ("OK" if ok else
                          f"MISMATCH rel={want_rel} feed={want_feed} man={want_man}")
        # daemon sidecar digest from the manifest (prebuilt-rust.dcentrald.bin)
        if bt in man_by_target:
            for f in man_by_target[bt]["files"]:
                if f["path"].endswith("prebuilt-rust.dcentrald.bin"):
                    rec["daemon_sidecar_sha256"] = f["sha256"]
                    break
        print(f"[{i:2d}/19] {bt:12s} {got[:16]}... {rec['custody']}", flush=True)
        rows.append(rec)
    out = {"drop": "drop1-20261002-94057d1j",
           "source_commit": ref["manifest"]["source_commit"],
           "release_channel": ref["manifest"]["release_channel"],
           "feed_profile": ref["feed"]["schema"],
           "capsules": rows}
    (SCRATCH / "inventory.json").write_text(json.dumps(out, indent=1))
    print(f"[inventory] wrote {SCRATCH/'inventory.json'}")
    bad = [r for r in rows if r.get("custody") != "OK"]
    print(f"[inventory] {len(rows)-len(bad)}/{len(rows)} custody OK")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
