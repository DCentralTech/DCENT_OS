#!/usr/bin/env bash
# warm-target.sh — run ONE WSL cargo command against a persistent ext4-side
# CARGO_TARGET_DIR (wave 8 J2, R7 finding B2: /mnt/d 9p target IO measured
# 5.5x wall over CPU on warm test lanes; ext4 is native speed).
#
# USAGE (inside WSL, from any cargo workspace):
#   scripts/sim/warm-target.sh cargo test --locked -p dcentrald-hal --features sim-hal
#   scripts/sim/warm-target.sh --size    # print the warm dir size for this workspace
#   scripts/sim/warm-target.sh --clean   # delete the warm dir for this workspace
#
# LAWS (why this is a wrapper and not a global export):
#   * Per-command opt-in ONLY. Do NOT put CARGO_TARGET_DIR in a shell profile.
#     Hermetic producer builds are insulated (build-dcentrald.sh and
#     s19k_hermetic_build_inner.sh pin their own container-side
#     CARGO_TARGET_DIR via `docker run -e` / a hard assignment), but a global
#     host export could still reach non-hermetic host-side release lanes.
#     This wrapper never writes to any environment that outlives the command.
#   * The warm dir lives on the WSL ext4 vhdx (C:) — the disk that once
#     filled to 0 bytes free. Keep it capped: the script refuses to start a
#     new build past DCENT_WARM_TARGET_CAP_GIB (default 40) until --clean.
#   * This is a DEV-LOOP accelerator only. Release trains, gate runs that
#     need cold-compile honesty, and anything hermetic must keep their own
#     target policies untouched.
set -euo pipefail

WARM_ROOT=${DCENT_WARM_TARGET_ROOT:-/root/.cache/dcent-beta/cargo-warm}
CAP_GIB=${DCENT_WARM_TARGET_CAP_GIB:-40}

if ! grep -qi microsoft "/proc/version" 2>/dev/null; then
    echo "ERROR: warm-target.sh is a WSL-only dev-loop wrapper (ext4 target dir)" >&2
    exit 1
fi
if ! command -v cargo >/dev/null 2>&1 && [ ! -x "${HOME:-/root}/.cargo/bin/cargo" ]; then
    echo "ERROR: cargo not found (expected the rustup shim at ~/.cargo/bin)" >&2
    exit 1
fi

# One warm dir per cargo workspace, keyed by a stable hash of the workspace
# path, so sibling workspaces do not thrash each other's fingerprints.
workspace_dir=$(pwd)
key=$(printf '%s' "$workspace_dir" | cksum | cut -d' ' -f1)
warm_dir="$WARM_ROOT/ws-$key"

dir_size_gib() {
    [ -d "$warm_dir" ] || { echo 0; return; }
    du -sBM "$warm_dir" 2>/dev/null | cut -dM -f1 | awk '{printf "%.3f", $1/1024}'
}

case "${1:-}" in
    --size)
        printf '%s: %.1f GiB\n' "$warm_dir" "$(dir_size_gib)"
        exit 0
        ;;
    --clean)
        if [ -d "$warm_dir" ]; then
            rm -rf -- "$warm_dir"
            echo "warm-target: removed $warm_dir"
        else
            echo "warm-target: nothing to clean at $warm_dir"
        fi
        exit 0
        ;;
esac

if [ "$#" -eq 0 ]; then
    echo "usage: $0 [--size|--clean] <cargo command...>" >&2
    exit 2
fi

mkdir -p "$warm_dir"
size_gib=$(dir_size_gib)
if awk -v s="$size_gib" -v c="$CAP_GIB" 'BEGIN { exit !(s >= c) }'; then
    echo "ERROR: warm target $warm_dir is at ${size_gib} GiB (cap ${CAP_GIB} GiB)." >&2
    echo "Run '$0 --clean' or raise DCENT_WARM_TARGET_CAP_GIB after an operator-approved reclaim." >&2
    exit 1
fi

export CARGO_TARGET_DIR="$warm_dir"
printf 'warm-target: CARGO_TARGET_DIR=%s (%.1f GiB used, cap %s GiB)\n' \
    "$warm_dir" "$size_gib" "$CAP_GIB" >&2
exec "$@"
