#!/usr/bin/env python3
"""extract_kernel_config.py — K1 class-D helper: pull the embedded kernel
config (IKCONFIG) out of an arm64 kernel image, if CONFIG_IKCONFIG=y put it
there.

Kernel-images with CONFIG_IKCONFIG store the config gzipped between the
magic pair IKCFG_ST/IKCFG_EN (scripts/extract-ikconfig semantics). We also
try the gzip stream directly after either magic, tolerating the arm64 EFI
header offset.

Usage: extract_kernel_config.py <Image> <out-config-path>
Exit 0 + non-empty out file on success; non-zero otherwise.
License: GPL-3.0 (DCENT_OS emu-twin).
"""
import gzip
import sys

MAGIC_ST = b"IKCFG_ST"
MAGIC_EN = b"IKCFG_EN"


def try_gzip_at(blob: bytes, off: int) -> bytes:
    try:
        return gzip_z_decompress(blob[off:])
    except Exception:
        return b""


def gzip_z_decompress(data: bytes) -> bytes:
    # zlib cannot start mid-stream; gzip module finds the header itself.
    import io
    dec = gzip.GzipFile(fileobj=io.BytesIO(data))
    out = dec.read()
    return out if len(out) > 64 else b""


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: extract_kernel_config.py <Image> <out>", file=sys.stderr)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    blob = open(src, "rb").read()
    print(f"[ikconfig] image bytes={len(blob)}")
    idx = blob.find(MAGIC_ST)
    if idx < 0:
        print("[ikconfig] IKCFG_ST not found")
        return 1
    print(f"[ikconfig] IKCFG_ST at {idx}")
    start = idx + len(MAGIC_ST)
    end = blob.find(MAGIC_EN, start)
    span = end - start if end > 0 else len(blob) - start
    print(f"[ikconfig] IKCFG_EN at {end} (span {span} B)")
    cfg = b""
    try:
        cfg = gzip_z_decompress(blob[start:start + (span if end > 0 else 4 << 20)])
    except Exception as exc:  # noqa: BLE001
        print(f"[ikconfig] gzip decode failed: {exc}")
    if not cfg:
        # Fallback: raw gzip scan from the ST magic (some builds pad).
        for probe in range(start, min(start + 64, len(blob))):
            if blob[probe:probe + 2] == b"\x1f\x8b":
                cfg = try_gzip_at(blob, probe)
                if cfg:
                    print(f"[ikconfig] gzip stream found at +{probe - start}")
                    break
    if not cfg:
        print("[ikconfig] config stream not decodable")
        return 1
    with open(dst, "wb") as fh:
        fh.write(cfg)
    print(f"[ikconfig] wrote {len(cfg)} B to {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
