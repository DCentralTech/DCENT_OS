#!/bin/sh
# The per-rail recovery-media catalog laws (E4 parity lane) — toolbox suite.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 -m pytest -q "$SCRIPT_DIR/../../dcent-toolbox/tests/test_recovery_media_publication.py"
