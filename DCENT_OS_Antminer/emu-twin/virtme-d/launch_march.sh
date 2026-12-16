#!/usr/bin/env bash
# launch_march.sh <name> <console_port> <chain_base> [extra env as VAR=val...]
# K1R helper: starts a march run detached with its own log. WSL side.
set -u
VD_DIR="$(cd "$(dirname "$0")" && pwd)"
NAME="$1"; PORT="$2"; CPB="$3"; shift 3
for kv in "$@"; do export "$kv"; done
cd "$VD_DIR"
export TMO_BOOT="${TMO_BOOT:-200}"
export TMO_SETTLE="${TMO_SETTLE:-70}"
exec timeout 540 python3 march_aml2.py "$NAME" "$PORT" "$CPB"
