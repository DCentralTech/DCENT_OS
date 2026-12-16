#!/bin/sh
# Comprehensive no-egress gate: build once, then prove the daemon's default
# posture dials nothing outside loopback under strace inside private
# namespaces. Mirrors test_software_closeout_integration.sh (same build, same
# root/user-namespace discipline, same shared heavy-lock serialization).
#
# Tier: comprehensive/nightly (test_nightly_gates.sh), NOT the blocking
# battery — the offline daemon build takes minutes and the blocking tier's
# ten-minute serial budget is already marginal; the run also needs
# namespace+mount+chroot privileges and strace. Rationale is documented in
# test_no_egress_default_posture.py's module docstring.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR/.."

cargo +1.90.0 build --offline --locked -j2 --manifest-path dcentrald/Cargo.toml -p dcentrald --bin dcentrald
target_dir=$(cargo +1.90.0 metadata --offline --locked --no-deps --format-version 1 --manifest-path dcentrald/Cargo.toml | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
if [ "$(id -u)" -eq 0 ]; then
    python3 scripts/test_no_egress_default_posture.py --daemon "$target_dir/debug/dcentrald"
else
    # The private user namespace supplies fixture-local root ownership and
    # mount capability without elevating the invoking user on the host.
    unshare --user --map-root-user -- python3 scripts/test_no_egress_default_posture.py --daemon "$target_dir/debug/dcentrald"
fi
