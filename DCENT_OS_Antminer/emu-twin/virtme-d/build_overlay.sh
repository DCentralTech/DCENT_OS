#!/usr/bin/env bash
# build_overlay.sh — K1R: build the twin overlay cpio (appended after the
# REAL capsule root cpio — the kernel's initramfs unpacker layers later
# archives over earlier ones; capsule bytes are never modified).
#
# Overlay contents (all disclosed seams, wave8/k1r-classd-march.md §2):
#   usr/bin/stat               — static aarch64 shim (capsule defect 1)
#   etc/dcentos-early-init.sh  — the real init's own Phase-2 hook (defect 2
#                                /dev fix, /data ext4, plug population,
#                                tach pulsar launch)
#   usr/local/bin/k1r-tach-pulsar.sh — debugfs edge source (twin fans)
#
# W9-B (wave 9): W9B_TWIN_BIN=<path> additionally layers the TWIN-SCOPE
# rebuilt dcentrald binary over usr/local/bin/dcentrald (pathname shadowing
# via the SAME cpio layering law — the capsule cpio bytes underneath are
# untouched), refreshes etc/dcentos/dcentrald.md5 to describe the binary
# actually present, and stages etc/dcentos/TWIN-SCOPE-SWAP as an in-image
# disclosure. Output in that mode: scratch/root-aml2-w9b.cpio.gz (the
# stock root-aml2.cpio.gz is left byte-identical).
#
# W9-B2 (wave 9): W9B_RUNTIME_MANIFEST=<path> + W9B_RUNTIME_SIG=<path>
# additionally stage a TWIN-SCOPE-MINTED runtime-image pair over
# etc/dcentos/runtime-image.json/.sig (same pathname-shadowing law). The
# minted manifest describes THE TWIN BINARY ITSELF (board am3-s19k, channel
# beta, version 0.10.0, its own sha256/size) and is signed by a SESSION-LOCAL
# ed25519 keypair (private half never leaves /root/dcent-w9b/keys/, never
# printed); the twin binary is compiled with that session PUBLIC key as
# DCENT_OTA_PUBLIC_KEY_HEX/DCENT_MANIFEST_PUBLIC_KEY_HEX. The daemon's
# runtime-image admission then runs its FULL signature/registry/version/
# self-hash walk against the artifacts actually present — the gate is
# honored, not bypassed. Production release key material is NEVER touched.
#
# Output: scratch/overlay-k1r.cpio.gz and scratch/root-aml2.cpio.gz
# (= root-aml.cpio.gz ++ overlay). Run in WSL (needs aarch64 gcc).
set -euo pipefail

VD_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$VD_DIR/scratch"
OSRC="$VD_DIR/overlay-src"
OROOT="$SCRATCH/overlay-root"

rm -rf "$OROOT"
mkdir -p "$OROOT/usr/bin" "$OROOT/etc" "$OROOT/usr/local/bin"

echo "== K1R: static stat shim =="
aarch64-linux-gnu-gcc -static -Os -o "$OROOT/usr/bin/stat" \
    "$OSRC/k1r_stat_shim.c" 2>> "$SCRATCH/overlay-build.log" || {
    echo "FATAL: stat shim build failed"; exit 1; }
file "$OROOT/usr/bin/stat"

install -m 0755 "$OSRC/dcentos-early-init.sh"  "$OROOT/etc/dcentos-early-init.sh"
install -m 0755 "$OSRC/k1r-tach-pulsar.sh"     "$OROOT/usr/local/bin/k1r-tach-pulsar.sh"
install -m 0755 "$OSRC/k1r2-psu-pullups.py"    "$OROOT/usr/local/bin/k1r2-psu-pullups.py"
install -m 0755 "$OSRC/k1r3-psu-slave.py"      "$OROOT/usr/local/bin/k1r3-psu-slave.py"

# ---- W9-B3 C PSU wire slave (disclosed; only in W9B3_PSU_SLAVE=c mode) ----
# The F-5 vCPU-skew escalation (mission §13.3): a line-by-line C port of
# k1r3-psu-slave.py (same state machine/frame law/log lines; the only
# intended delta is the native syscall rate vs python's ~3k iters/s
# ceiling). Default stays "py" (python slave, unchanged rollback path);
# the select file tells early-init which engine to launch. Both binaries
# are ALWAYS staged so the guest can be re-selected without a rebuild.
mkdir -p "$OROOT/etc/dcentos"
if [ -f "$OSRC/k1r3-psu-slave-c.c" ]; then
    aarch64-linux-gnu-gcc -static -Os -DPSU_GUEST \
        -o "$OROOT/usr/local/bin/k1r3-psu-slave-c" \
        "$OSRC/k1r3-psu-slave-c.c" 2>> "$SCRATCH/overlay-build.log" || {
        echo "FATAL: C psu slave build failed"; exit 1; }
    chmod 0755 "$OROOT/usr/local/bin/k1r3-psu-slave-c"
    file "$OROOT/usr/local/bin/k1r3-psu-slave-c"
    echo "== W9-B3: C PSU wire slave staged (select=${W9B3_PSU_SLAVE:-py}) =="
fi
# W9-B3: dedicated SCL pull-up refresher (march53/54 root cause — the
# mockup has no passive pull-up; a single-vCPU stall inside the daemon's
# 20 ms clock_high poll = "SCL stuck low"). SCL-only (SDA is
# state-machine-owned by the slave); launched by early-init in engine=c
# mode only.
if [ -f "$OSRC/k1r3-scl-helper.c" ]; then
    aarch64-linux-gnu-gcc -static -Os \
        -o "$OROOT/usr/local/bin/k1r3-scl-helper" \
        "$OSRC/k1r3-scl-helper.c" 2>> "$SCRATCH/overlay-build.log" || {
        echo "FATAL: C scl helper build failed"; exit 1; }
    chmod 0755 "$OROOT/usr/local/bin/k1r3-scl-helper"
    echo "== W9-B3: SCL helper staged =="
fi
case "${W9B3_PSU_SLAVE:-py}" in
    c)  echo "c"  > "$OROOT/etc/dcentos/psu-slave-select"
        echo "W9B3: PSU slave engine = C (native syscall-rate wire loop)" \
            | tee -a "$SCRATCH/w9b-swap-manifest.txt" >/dev/null 2>&1 || true ;;
    *)  echo "py" > "$OROOT/etc/dcentos/psu-slave-select" ;;
esac

# ---- W9-B TWIN-SCOPE binary swap (disclosed; only in W9B_TWIN_BIN mode) ----
if [ -n "${W9B_TWIN_BIN:-}" ]; then
    if [ ! -f "$W9B_TWIN_BIN" ]; then
        echo "FATAL: W9B_TWIN_BIN=$W9B_TWIN_BIN does not exist" >&2; exit 1
    fi
    mkdir -p "$OROOT/etc/dcentos"
    install -m 0755 "$W9B_TWIN_BIN" "$OROOT/usr/local/bin/dcentrald"
    md5sum "$OROOT/usr/local/bin/dcentrald" | cut -d' ' -f1 \
        > "$OROOT/etc/dcentos/dcentrald.md5"
    TWIN_SHA=$(sha256sum "$W9B_TWIN_BIN" | cut -d' ' -f1)
    CAP_SHA=$(sha256sum "$SCRATCH/root-aml.cpio.gz" | cut -d' ' -f1)
    cat > "$OROOT/etc/dcentos/TWIN-SCOPE-SWAP" <<SWAPDOC
TWIN-SCOPE CAPSULE DAEMON SWAP (W9-B, wave 9, 2026-10-09)
This rootfs is NOT the unmodified drop-1 am3-s19k capsule: the initramfs
overlay shadows usr/local/bin/dcentrald with a rebuilt TWIN-SCOPE binary
(current source, carrying S19K_NATIVE_OWNER_EVIDENCE_MAX_AGE=15s, commit
f3fdf70d6; built aarch64-unknown-linux-musl, zig cc 0.13.0 + rust-lld,
rust 1.90.0). The capsule cpio underneath is byte-for-byte the drop-1
rootfs (sha256 $CAP_SHA). Twin binary sha256: $TWIN_SHA.
Stock capsule dcentrald md5 was 4b2d144bfcd1dcdfc894f082da5d3ac0
(16,739,856 bytes, v0.9.0); the binary present is the twin-scope rebuild.
Never published; never committed; session-local evidence only.
Kernel is virtme-foreign 5.4.242 — NOT the production kernel.
SWAPDOC
    {
        echo "W9B swap: bin=$W9B_TWIN_BIN"
        echo "  twin sha256: $TWIN_SHA"
        echo "  capsule cpio sha256 (unchanged): $CAP_SHA"
        echo "  stock dcentrald md5: 4b2d144bfcd1dcdfc894f082da5d3ac0"
        echo "  twin dcentrald md5: $(cat "$OROOT/etc/dcentos/dcentrald.md5")"
    } | tee "$SCRATCH/w9b-swap-manifest.txt"
fi

# ---- W9-B2 TWIN-SCOPE-MINT runtime-image pair (disclosed seam) ----
if [ -n "${W9B_RUNTIME_MANIFEST:-}" ] || [ -n "${W9B_RUNTIME_SIG:-}" ]; then
    test -n "${W9B_TWIN_BIN:-}" || {
        echo "FATAL: W9B_RUNTIME_* requires W9B_TWIN_BIN (the mint must describe the binary actually present)" >&2; exit 1; }
    test -f "${W9B_RUNTIME_MANIFEST:-/nonexistent}" || {
        echo "FATAL: W9B_RUNTIME_MANIFEST missing" >&2; exit 1; }
    test -f "${W9B_RUNTIME_SIG:-/nonexistent}" || {
        echo "FATAL: W9B_RUNTIME_SIG missing" >&2; exit 1; }
    # the manifest MUST describe the binary being staged (daemon hashes itself)
    MINT_SHA=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["daemon_sha256"])' "$W9B_RUNTIME_MANIFEST")
    MINT_SIZE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["daemon_size"])' "$W9B_RUNTIME_MANIFEST")
    test "$MINT_SHA" = "$TWIN_SHA" || {
        echo "FATAL: minted manifest daemon_sha256 $MINT_SHA != staged twin binary $TWIN_SHA" >&2; exit 1; }
    test "$MINT_SIZE" = "$(stat -c %s "$W9B_TWIN_BIN")" || {
        echo "FATAL: minted manifest daemon_size != staged twin binary size" >&2; exit 1; }
    SIG_SIZE=$(stat -c %s "$W9B_RUNTIME_SIG")
    test "$SIG_SIZE" -eq 64 || {
        echo "FATAL: runtime-image sig must be exactly 64 raw bytes (got $SIG_SIZE)" >&2; exit 1; }
    install -m 0644 "$W9B_RUNTIME_MANIFEST" "$OROOT/etc/dcentos/runtime-image.json"
    install -m 0644 "$W9B_RUNTIME_SIG"    "$OROOT/etc/dcentos/runtime-image.sig"
    SESSION_PUB=$(cat /root/dcent-w9b/keys/w9b2-session-ed25519.pub.hex 2>/dev/null || echo "unknown")
    cat >> "$OROOT/etc/dcentos/TWIN-SCOPE-SWAP" <<MINTDOC

TWIN-SCOPE-MINT RUNTIME IMAGE (W9-B2, wave 9, 2026-10-09)
etc/dcentos/runtime-image.json + .sig in this image are NOT the shipped
drop-1 pair (which describe the v0.9.0 stock binary). They were MINTED
for the twin binary above: board_target am3-s19k, channel beta, version
0.10.0, daemon_sha256/size = the twin binary present. The signature is
ed25519 by a SESSION-LOCAL keypair generated in this twin session
(private half never leaves /root/dcent-w9b/keys/); the twin binary's
compiled verify pin (DCENT_OTA_PUBLIC_KEY_HEX) is that session PUBLIC
key: $SESSION_PUB
The production release key was never touched. The daemon's admission law
(signature -> registry -> channel -> version -> self-hash) ran unchanged
against these artifacts. The stock pair remains recoverable verbatim from
the capsule cpio underneath this overlay.
MINTDOC
    {
        echo "W9B2 mint: manifest=$W9B_RUNTIME_MANIFEST sig=$W9B_RUNTIME_SIG"
        echo "  manifest/sig sha256: $(sha256sum "$W9B_RUNTIME_MANIFEST" | cut -d" " -f1) / $(sha256sum "$W9B_RUNTIME_SIG" | cut -d" " -f1)"
        echo "  session pub (disclosed, public by construction): $SESSION_PUB"
        echo "  manifest describes twin binary: sha256=$MINT_SHA size=$MINT_SIZE"
    } | tee -a "$SCRATCH/w9b-swap-manifest.txt"
fi

echo "== K1R: packing overlay cpio =="
(cd "$OROOT" && find . | cpio -o -H newc --owner=0:0 2>/dev/null) \
    | gzip -1 > "$SCRATCH/overlay-k1r.cpio.gz"

if [ -n "${W9B_TWIN_BIN:-}" ]; then
    cat "$SCRATCH/root-aml.cpio.gz" "$SCRATCH/overlay-k1r.cpio.gz" \
        > "$SCRATCH/root-aml2-w9b.cpio.gz"
    ls -la "$SCRATCH/overlay-k1r.cpio.gz" "$SCRATCH/root-aml2-w9b.cpio.gz"
    sha256sum "$SCRATCH/root-aml2-w9b.cpio.gz"
    echo "== W9-B: TWIN-SCOPE initrd ready (root-aml2-w9b.cpio.gz; stock root-aml2.cpio.gz untouched) =="
else
    cat "$SCRATCH/root-aml.cpio.gz" "$SCRATCH/overlay-k1r.cpio.gz" \
        > "$SCRATCH/root-aml2.cpio.gz"
    ls -la "$SCRATCH/overlay-k1r.cpio.gz" "$SCRATCH/root-aml2.cpio.gz"
    sha256sum "$SCRATCH/root-aml2.cpio.gz"
    echo "== K1R: overlay ready (root-aml2.cpio.gz) =="
fi
