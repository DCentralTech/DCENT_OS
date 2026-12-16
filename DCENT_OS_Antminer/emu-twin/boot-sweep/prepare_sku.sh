#!/usr/bin/env bash
# prepare_sku.sh — W9-F / WP-40: per-SKU / per-tuple boot-input preparation.
#
# Custody-first: the candidate artifact sha256 is verified against its release
# record and re-verified on the resized-copy PREFIX (the bytes we boot are the
# candidate's own bytes; QEMU -snapshot keeps writes off it).
# Boot inputs extracted READ-ONLY from the candidate:
#   native-sd-image : p1 vfat (uImage, devicetree.dtb, uEnv.txt, optional
#                     uramdisk.image.gz) via FAT byte-offset mtools (no host
#                     loop devices, no mount); kernel = uImage payload;
#                     root = p2 squashfs (or p1 uramdisk initrd);
#                     bootargs = capsule's own uEnv.txt bootargs.
#   sysupgrade-tar  : tar payload kernel (FIT) + root squashfs -> power-of-2
#                     MiB whole-disk SD (content-derived size); DTB from FIT
#                     fdt subimage. SHA256SUMS mismatches are FATAL.
# Then: DTB decompile -> prune_dtb.py family profile -> recompile; console
# serial slot derived from the DTB's serial0 alias.
#
# Usage:
#   bash prepare_sku.sh <board_target> [profile_override]
# Optional WP-40 env overrides (private staging + attempt dir):
#   SKU_DIR, INVENTORY_JSON, RELEASES_DIR, CANDIDATE_SRC, CANDIDATE_SHA256,
#   CANDIDATE_KIND, CANDIDATE_FAMILY, PREP_RELEASE_MODE=1, FIT_EXTRACT, DTC_BIN
set -euo pipefail

BT="${1:?board_target}"
# optional DTB profile override: "remove-pl" forces the am1-style amba_pl
# REMOVAL on an am2 SKU (disclosed in the run row)
PROFILE_OVERRIDE="${2:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="${SCRATCH_DIR:-$HERE/scratch}"
SKU="${SKU_DIR:-$SCRATCH/$BT}"
INVENTORY_JSON="${INVENTORY_JSON:-$SCRATCH/inventory.json}"
QEMU_DIR="$(dirname "$HERE")/qemu"
FIT_EXTRACT="${FIT_EXTRACT:-$QEMU_DIR/fit_extract.py}"
DTC_BIN="${DTC_BIN:-dtc}"
PREP_RELEASE_MODE="${PREP_RELEASE_MODE:-0}"

cd "$HERE"

if [ -n "${CANDIDATE_SRC:-}" ]; then
  SRC="$CANDIDATE_SRC"
  ORIG_SHA="${CANDIDATE_SHA256:?CANDIDATE_SHA256 required with CANDIDATE_SRC}"
  KIND="${CANDIDATE_KIND:?CANDIDATE_KIND required with CANDIDATE_SRC}"
  FAM="${CANDIDATE_FAMILY:-am1}"
  RELDIR="$(basename "$(dirname "$SRC")")"
  ART="$(basename "$SRC")"
  REL_TXT=""
else
  read -r RELDIR ART FAM KIND INV_PATH INV_SHA < <(python3 - "$BT" "$INVENTORY_JSON" <<'EOF'
import json, sys
bt, inv_path = sys.argv[1], sys.argv[2]
inv = json.load(open(inv_path))
for c in inv.get("capsules", []):
    if c["board_target"] == bt:
        print(
            c.get("release_name") or "-",
            c.get("artifact") or "-",
            c.get("family") or "am1",
            c.get("artifact_kind") or "sysupgrade-tar",
            c.get("path") or "-",
            c.get("sha256") or "-",
        )
        break
else:
    raise SystemExit(f"{bt} not in inventory")
EOF
  )
  RELEASES="${RELEASES_DIR:-DCENT_OS_Antminer/output/.release-train/drop1-20261002-94057d1j/cohort-zynq/capsule/releases}"
  if [ "$INV_PATH" != "-" ] && [ -f "$INV_PATH" ]; then
    SRC="$INV_PATH"
  else
    SRC="$RELEASES/$RELDIR/$ART"
  fi
  REL_TXT="$RELEASES/$RELDIR/$RELDIR.release.txt"
  if [ "$INV_SHA" != "-" ]; then
    ORIG_SHA="$INV_SHA"
  elif [ -f "$REL_TXT" ]; then
    ORIG_SHA="$(sed -n 's/^sha256=//p' "$REL_TXT" | head -1)"
  else
    echo "FATAL: no expected sha256 in inventory or release.txt for $BT"
    exit 1
  fi
fi

[ -f "$SRC" ] || { echo "FATAL: candidate artifact missing: $SRC"; exit 1; }
[ ! -L "$SRC" ] || [ "$PREP_RELEASE_MODE" != "1" ] || { echo "FATAL: candidate artifact must not be a symlink in release mode: $SRC"; exit 1; }
mkdir -p "$SKU"

# Initialize shared variables outside both branches so nounset (set -u) never
# fails on sysupgrade-tar preparations (closes sweep:prepare_sku.sh-INITRD-unbound).
INITRD=""
ROOT_SHA=""
SD_PREFIX_SIZE=0
SD_PREFIX_SHA=""
ORIG_SZ="$(stat -c %s "$SRC")"

echo "== prep $BT: $RELDIR / $ART ($KIND, family $FAM) =="

if [ "$KIND" = native-sd-image ] || [ "$KIND" = sd-image ]; then
  # pow2-MiB resized copy (QEMU SD model wants power-of-2 MiB). Copy is
  # scratch/attempt-local; original is never modified.
  SD="$SKU/sd-boot.img"
  NEED_COPY=1
  if [ -f "$SD" ] && [ "$(stat -c %s "$SD")" -ge "$ORIG_SZ" ]; then
    EXISTING_SHA="$(head -c "$ORIG_SZ" "$SD" | sha256sum | cut -d' ' -f1)"
    if [ "$EXISTING_SHA" = "$ORIG_SHA" ]; then
      NEED_COPY=0
    fi
  fi
  if [ "$NEED_COPY" = "1" ]; then
    rm -f "$SD"
    cp "$SRC" "$SD"
    python3 - "$SD" <<'EOF'
import sys, os
p = sys.argv[1]
sz = os.path.getsize(p)
mib = 1 << 20
n = 1
while n * mib < sz:
    n *= 2
with open(p, "ab") as f:
    f.truncate(n * mib)
print(f"resized to {n} MiB")
EOF
  fi
  GOT="$(head -c "$ORIG_SZ" "$SD" | sha256sum | cut -d' ' -f1)"
  [ "$GOT" = "$ORIG_SHA" ] || { echo "FATAL: resized-copy prefix sha mismatch (got=$GOT want=$ORIG_SHA)"; exit 1; }
  SD_PREFIX_SIZE="$ORIG_SZ"
  SD_PREFIX_SHA="$GOT"
  echo "custody: prefix sha == expected ($ORIG_SHA)"

  # MBR parse + p2 squashfs check
  python3 - "$SD" "$SKU" <<'EOF'
import json, struct, sys
sd, sku = sys.argv[1], sys.argv[2]
with open(sd, "rb") as f:
    mbr = f.read(512)
    assert mbr[510:512] == b"\x55\xaa", "no MBR"
    parts = []
    for i in range(4):
        e = mbr[446+16*i:446+16*(i+1)]
        if e[4] == 0:
            continue
        lba, cnt = struct.unpack_from("<II", e, 8)
        parts.append({"n": i+1, "type": e[4], "lba": lba, "sectors": cnt,
                      "start": lba*512, "size": cnt*512})
        print(f"p{i+1}: type={e[4]:#04x} lba={lba} sectors={cnt}")
    p2_list = [p for p in parts if p["n"] == 2]
    squashfs = False
    if p2_list:
        p2 = p2_list[0]
        f.seek(p2["start"])
        magic = f.read(4)
        squashfs = magic == b"hsqs"
        print(f"p2 magic {magic!r} squashfs={squashfs}")
with open(f"{sku}/mbr.json", "w") as out:
    json.dump({"partitions": parts, "p2_squashfs": squashfs}, out, indent=1)
EOF

  # p1 vfat read-only extraction via byte-offset mtools (NO host loop devices, NO mount)
  P1_START="$(python3 -c "import json;print(json.load(open('$SKU/mbr.json'))['partitions'][0]['start'])")"
  command -v mcopy >/dev/null 2>&1 || { echo "FATAL: mtools (mcopy) required for loop-free FAT extraction"; exit 1; }
  command -v mdir >/dev/null 2>&1 || { echo "FATAL: mtools (mdir) required for loop-free FAT extraction"; exit 1; }
  FAT_SPEC="$SD@@$P1_START"
  MTOOLS_SKIP_CHECK=1 mdir -i "$FAT_SPEC" :: | head -20
  rm -f "$SKU/uImage" "$SKU/devicetree.dtb" "$SKU/uEnv.txt" "$SKU/uramdisk.image.gz"
  MTOOLS_SKIP_CHECK=1 mcopy -n -i "$FAT_SPEC" ::/uImage "$SKU/uImage"
  MTOOLS_SKIP_CHECK=1 mcopy -n -i "$FAT_SPEC" ::/devicetree.dtb "$SKU/devicetree.dtb"
  MTOOLS_SKIP_CHECK=1 mcopy -n -i "$FAT_SPEC" ::/uEnv.txt "$SKU/uEnv.txt" 2>/dev/null || echo "(no uEnv.txt)"
  # initrd-route capsules (S9i/S9j class): rootfs rides p1's uramdisk.image.gz
  MTOOLS_SKIP_CHECK=1 mcopy -n -i "$FAT_SPEC" ::/uramdisk.image.gz "$SKU/uramdisk.image.gz" 2>/dev/null || true
  # Optional p1 manifest sidecar(s)
  for mf in $(MTOOLS_SKIP_CHECK=1 mdir -b -i "$FAT_SPEC" :: 2>/dev/null | grep -E '\.manifest\.json$' || true); do
    base="${mf##*/}"
    rm -f "$SKU/$base"
    MTOOLS_SKIP_CHECK=1 mcopy -n -i "$FAT_SPEC" "$mf" "$SKU/$base" 2>/dev/null || true
  done

  # manifest custody for uImage/devicetree.dtb (if the image ships one): mismatch is FATAL
  if ls "$SKU"/*.manifest.json >/dev/null 2>&1; then
    MAN="$(ls "$SKU"/*.manifest.json | head -1)"
    python3 - "$MAN" "$SKU" <<'EOF'
import hashlib, json, sys
man = json.loads(open(sys.argv[1]).read())
arts = man.get("artifacts", {})
for name in ("uImage", "devicetree.dtb"):
    want = arts.get(name, {}).get("sha256")
    if not want:
        continue
    got = hashlib.sha256(open(f"{sys.argv[2]}/{name}", "rb").read()).hexdigest()
    if got != want:
        raise SystemExit(f"FATAL: p1 manifest custody MISMATCH for {name}: got={got} want={want}")
    print(f"custody {name}: OK")
EOF
  fi

  # kernel: unwrap legacy uImage (or FIT) -> raw Image
  python3 - "$SKU" <<'EOF'
import struct, sys, pathlib
sku = pathlib.Path(sys.argv[1])
raw = (sku / "uImage").read_bytes()
if raw[:4] == b"\x27\x05\x19\x56":
    magic, hcrc, t, size, load, ep, dcrc = struct.unpack(">7I", raw[:28])
    os_, arch, typ, comp = struct.unpack(">4B", raw[28:32])
    name = raw[32:64].split(b"\0")[0].decode(errors="replace")
    (sku / "kernel.img").write_bytes(raw[64:64+size])
    print(f"uImage legacy: name={name!r} size={size} comp={comp} -> kernel.img")
    assert comp == 0, f"compressed uImage payload (comp={comp}) — handle me"
elif raw[:4] == b"\xd0\x0d\xfe\xed":
    (sku / "kernel.fitb").write_bytes(raw)
    print("uImage is a FIT container (d00dfeed) — fit_extract route")
else:
    raise SystemExit(f"unknown uImage magic {raw[:4]!r}")
EOF
  if [ -f "$SKU/kernel.fitb" ]; then
    rm -rf "$SKU/fit-out"
    python3 "$FIT_EXTRACT" "$SKU/kernel.fitb" "$SKU/fit-out"
    cp "$SKU/fit-out/kernel@1" "$SKU/kernel.img"
    [ -f "$SKU/fit-out/fdt@1" ] && cp "$SKU/fit-out/fdt@1" "$SKU/devicetree.dtb"
    rm -f "$SKU/kernel.fitb"
  fi

  BOOTARGS=""
  if [ -f "$SKU/uEnv.txt" ]; then
    BOOTARGS="$(sed -n 's/^dcent_bootargs=setenv bootargs //p' "$SKU/uEnv.txt" | head -1)"
    if [ -n "$BOOTARGS" ]; then
      BOOTARGS="$(printf '%s' "$BOOTARGS" | sed -E "s/\\$\{dcent_[a-z0-9_]+\}//g")"
    else
      BOOTARGS="$(sed -n 's/^bootargs=//p' "$SKU/uEnv.txt" | head -1)"
    fi
  fi
  [ -n "$BOOTARGS" ] || BOOTARGS="console=ttyPS0,115200 root=/dev/mmcblk0p2 rootfstype=squashfs ro rootwait earlyprintk"
  ROOTDEV=/dev/mmcblk0p2
  # initrd route: unwrap uImage-wrapped gzip ramdisk -> raw squashfs initrd
  if echo "$BOOTARGS" | grep -q "root=/dev/ram0" && [ -f "$SKU/uramdisk.image.gz" ]; then
    python3 - "$SKU" <<'EOF'
import gzip, struct, sys
from pathlib import Path
sku = Path(sys.argv[1])
raw = (sku / "uramdisk.image.gz").read_bytes()
assert raw[:4] == b"\x27\x05\x19\x56", f"not a uImage: {raw[:4]!r}"
size = struct.unpack(">I", raw[12:16])[0]
comp = raw[30]
payload = raw[64:64+size]
if payload[:3] == b"\x1f\x8b\x08":
    img = gzip.decompress(payload)
    how = "gzip-by-magic"
else:
    img = payload
    how = f"passthrough(comp={comp})"
(sku / "initrd.img").write_bytes(img)
print(f"initrd: uImage comp={comp} wrapped={size} unwrapped={len(img)} "
      f"magic={img[:4].hex()} via={how}")
EOF
    INITRD=initrd.img
    ROOTDEV=/dev/ram0
  fi

else  # sysupgrade-tar
  NEED_EXTRACT=1
  if [ -f "$SKU/caps/.extracted.sha256" ]; then
    if [ "$(cat "$SKU/caps/.extracted.sha256" 2>/dev/null || true)" = "$ORIG_SHA" ]; then
      NEED_EXTRACT=0
    fi
  fi
  if [ "$NEED_EXTRACT" = "1" ]; then
    rm -rf "$SKU/caps" "$SKU/fit-out"
    mkdir -p "$SKU/caps"
    cp "$SRC" "$SKU/capsule.tar"
    GOT="$(sha256sum "$SKU/capsule.tar" | cut -d' ' -f1)"
    [ "$GOT" = "$ORIG_SHA" ] || { echo "FATAL: tar copy sha mismatch (got=$GOT want=$ORIG_SHA)"; exit 1; }
    echo "custody: tar copy sha == expected ($ORIG_SHA)"
    python3 - "$SKU/capsule.tar" "$SKU/caps" <<'EOF'
import sys, tarfile
from pathlib import Path
tar_path, dst = Path(sys.argv[1]), Path(sys.argv[2])
with tarfile.open(tar_path, "r") as tf:
    for m in tf.getmembers():
        if not (m.isfile() or m.isdir()):
            raise SystemExit(f"FATAL: non-regular tar member refused: {m.name}")
    tf.extractall(dst, filter="data")
EOF
    printf '%s\n' "$ORIG_SHA" > "$SKU/caps/.extracted.sha256"
    touch "$SKU/caps/.extracted"
    rm -f "$SKU/capsule.tar"
  fi
  # payload: kernel (FIT) + root squashfs
  PAY="$(cd "$SKU/caps" && ls -d sysupgrade-* 2>/dev/null | head -1)"
  PAYDIR="$SKU/caps/${PAY:-.}"
  if [ -f "$PAYDIR/SHA256SUMS" ]; then
    (cd "$PAYDIR" && sha256sum -c SHA256SUMS) || { echo "FATAL: payload SHA256SUMS verification failed"; exit 1; }
  elif [ "$PREP_RELEASE_MODE" = "1" ]; then
    echo "FATAL: missing SHA256SUMS in release tar payload ($PAYDIR)"
    exit 1
  else
    echo "(no SHA256SUMS)"
  fi

  # Select manifest-declared members when MANIFEST.json is present, falling back to kernel*/root*
  read -r KERN ROOTF < <(python3 - "$PAYDIR" <<'EOF'
import json, os, sys
from pathlib import Path
paydir = Path(sys.argv[1])
kern, rootf = "", ""
manifest = paydir / "MANIFEST.json"
if manifest.is_file():
    try:
        doc = json.loads(manifest.read_text(encoding="utf-8"))
        entries = doc.get("payloads") or doc.get("files") or []
        if isinstance(entries, dict):
            entries = [{"role": k, "path": v.get("path", k) if isinstance(v, dict) else v} for k, v in entries.items()]
        for item in entries:
            if not isinstance(item, dict):
                continue
            p = str(item.get("path") or "").lstrip("./")
            role = str(item.get("role") or item.get("kind") or "").lower()
            parts = p.split("/")
            if len(parts) > 2 or ".." in parts:
                continue
            base = parts[-1]
            if not base:
                continue
            if role == "kernel" or base.startswith("kernel"):
                kern = kern or base
            elif role in ("root", "rootfs") or (base.startswith("root") and "SHA256" not in base):
                rootf = rootf or base
    except Exception:
        pass
if not kern:
    cands = sorted(p.name for p in paydir.iterdir() if p.is_file() and p.name.startswith("kernel"))
    kern = cands[0] if cands else ""
if not rootf:
    cands = sorted(p.name for p in paydir.iterdir() if p.is_file() and p.name.startswith("root") and "SHA256" not in p.name)
    rootf = cands[0] if cands else ""
print(kern or "-", rootf or "-")
EOF
  )
  [ "$KERN" != "-" ] && [ "$ROOTF" != "-" ] || { echo "FATAL: no kernel/root payload in $PAYDIR"; ls -la "$PAYDIR"; exit 1; }
  echo "payload: $KERN + $ROOTF"
  rm -rf "$SKU/fit-out"
  python3 "$FIT_EXTRACT" "$PAYDIR/$KERN" "$SKU/fit-out"
  rm -f "$SKU/kernel.img" "$SKU/devicetree.dtb"
  for cand in kernel@1 kernel; do
    [ -f "$SKU/fit-out/$cand" ] && cp "$SKU/fit-out/$cand" "$SKU/kernel.img" && break
  done
  for cand in fdt@1 fdt; do
    [ -f "$SKU/fit-out/$cand" ] && cp "$SKU/fit-out/$cand" "$SKU/devicetree.dtb" && break
  done
  [ -f "$SKU/kernel.img" ] && [ -f "$SKU/devicetree.dtb" ] || { echo "FATAL: FIT subimage extraction incomplete"; ls "$SKU/fit-out"; exit 1; }
  cp "$PAYDIR/$ROOTF" "$SKU/root.squashfs"
  ROOT_SHA="$(sha256sum "$SKU/root.squashfs" | cut -d' ' -f1)"

  # whole-disk power-of-2 MiB SD derived from rootfs content length (min 32 MiB)
  cp "$SKU/root.squashfs" "$SKU/sd-boot.img"
  python3 - "$SKU/sd-boot.img" <<'EOF'
import os, sys
p = sys.argv[1]
sz = os.path.getsize(p)
mib = 1 << 20
n = 32
while n * mib < sz:
    n *= 2
with open(p, "ab") as f:
    f.truncate(n * mib)
print(f"whole-disk SD padded to {n} MiB (content {sz} bytes)")
EOF
  SZ="$(stat -c %s "$SKU/root.squashfs")"
  GOT="$(head -c "$SZ" "$SKU/sd-boot.img" | sha256sum | cut -d' ' -f1)"
  [ "$GOT" = "$ROOT_SHA" ] || { echo "FATAL: whole-disk content sha mismatch"; exit 1; }
  SD_PREFIX_SIZE="$SZ"
  SD_PREFIX_SHA="$GOT"
  echo "custody: whole-disk squashfs prefix sha OK"
  # sysupgrade route: transport-provided bootargs (no uEnv in a tar) — seam
  BOOTARGS="console=ttyPS0,115200 root=/dev/mmcblk0 rootfstype=squashfs ro rootwait earlyprintk"
  ROOTDEV=/dev/mmcblk0
fi

# DTB: decompile -> family prune -> recompile
PRUNE_FAM="$FAM"
[ "$PROFILE_OVERRIDE" = remove-pl ] && PRUNE_FAM=am1
"$DTC_BIN" -I dtb -O dts -o "$SKU/raw.dts" "$SKU/devicetree.dtb" 2>"$SKU/dtc-warnings.txt" || true
[ -s "$SKU/raw.dts" ] || { echo "FATAL: dtc decompile produced empty raw.dts"; exit 1; }
python3 "$HERE/prune_dtb.py" "$PRUNE_FAM" "$SKU/raw.dts" "$SKU/pruned.dts" "$SKU/prune-report.json"
"$DTC_BIN" -I dts -O dtb -o "$SKU/pruned.dtb" "$SKU/pruned.dts" 2>>"$SKU/dtc-warnings.txt"
[ -s "$SKU/pruned.dtb" ] || { echo "FATAL: dtc recompile produced empty pruned.dtb"; exit 1; }

# console slot: serial0 alias -> uart base (e0000000 = first -serial,
# e0001000 = second; i3 discovery: QEMU zynq wiring is crossed vs DTB)
CON_SLOT="$(python3 - "$SKU/raw.dts" <<'EOF'
import re, sys
src = open(sys.argv[1]).read()
m = re.search(r'serial0\s*=\s*([^;]+);', src)
val = m.group(1).strip().strip('"') if m else ""
base = None
if "e0001000" in val:
    base = 0xE0001000
elif "e0000000" in val:
    base = 0xE0000000
else:
    label = val.lstrip("&")
    mm = re.search(r'^\s*' + re.escape(label) + r':\s*[\w@,.-]+\s*\{(.*?)reg\s*=\s*<0x([0-9a-fA-F]+)',
                   src, re.S | re.M)
    if mm:
        base = int(mm.group(2), 16)
print("first" if base in (None, 0xE0000000) else "second")
EOF
)"
echo "console slot: $CON_SLOT"

python3 - "$BT" "$SKU" "$BOOTARGS" "$ROOTDEV" "$CON_SLOT" "$FAM" "$KIND" "$PROFILE_OVERRIDE" "$INITRD" "$ORIG_SHA" "$ORIG_SZ" "$SD_PREFIX_SIZE" "$SD_PREFIX_SHA" "$ROOT_SHA" <<'EOF'
import hashlib, json, os, sys
from pathlib import Path
(bt, sku_s, bootargs, rootdev, con_slot, fam, kind, override, initrd,
 orig_sha, orig_sz, sd_prefix_sz, sd_prefix_sha, root_sha) = sys.argv[1:15]
sku = Path(sku_s)
def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
prune_fam = "am1" if override == "remove-pl" else fam
record = {
    "board_target": bt,
    "family": fam,
    "dtb_family": prune_fam,
    "artifact_kind": kind,
    "dtb_profile_override": override or None,
    "bootargs": bootargs,
    "root": rootdev,
    "console_slot": con_slot,
    "initrd": initrd or None,
    "kernel": "kernel.img",
    "dtb": "pruned.dtb",
    "sd": "sd-boot.img",
    "source_sha256": orig_sha,
    "source_size": int(orig_sz),
    "kernel_sha256": sha(sku / "kernel.img"),
    "dtb_raw_sha256": sha(sku / "devicetree.dtb"),
    "dtb_pruned_sha256": sha(sku / "pruned.dtb"),
    "initrd_sha256": sha(sku / initrd) if initrd else None,
    "root_sha256": root_sha or None,
    "sd_prefix_size": int(sd_prefix_sz),
    "sd_prefix_sha256": sd_prefix_sha or None,
    "sd_size": (sku / "sd-boot.img").stat().st_size,
    "status": "PREP_OK",
}
tmp = sku / "prep.json.tmp"
tmp.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
os.replace(tmp, sku / "prep.json")
print(f"prep.json written: bootargs={bootargs!r} console={con_slot} "
      f"override={override or 'none'} initrd={initrd or 'none'}")
EOF

echo "== prep $BT DONE =="
