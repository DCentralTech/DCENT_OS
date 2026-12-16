#!/bin/sh
# Pure testable /proc/mtd nandsim-only inventory guard (WP-13).
#
# The guest harness always passes the literal /proc/mtd stream (never an env
# override); unit tests source this helper directly on synthetic inventory text
# to prove that any foreign (non-nandsim) MTD row causes an immediate refusal
# before format, attach, write, or cleanup.

dcent_nandsim_validate_mtd_inventory() {
    _expected_erasesize=$1
    awk -v expected="$_expected_erasesize" '
        NR == 1 && $1 == "dev:" { next }
        /^[[:space:]]*$/ { next }
        /^mtd[0-9]+:/ {
            count++
            label = $0
            sub(/^[^"]*"/, "", label)
            sub(/"[[:space:]]*$/, "", label)
            if (label !~ /^(NAND simulator partition [0-9]+|nandsim|NAND 256MiB)/) {
                printf "ERROR: foreign non-nandsim MTD row detected: %s\n", $0 > "/dev/stderr"
                bad = 1
            }
            if ($3 != expected) {
                printf "ERROR: unexpected MTD erasesize %s (expected %s): %s\n", $3, expected, $0 > "/dev/stderr"
                bad = 1
            }
            next
        }
        {
            printf "ERROR: malformed /proc/mtd row: %s\n", $0 > "/dev/stderr"
            bad = 1
        }
        END {
            if (bad || count == 0) exit 1
            exit 0
        }
    '
}
