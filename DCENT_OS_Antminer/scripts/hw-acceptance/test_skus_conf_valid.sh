#!/bin/sh
# Structural validator for the acceptance harness's single source of truth,
# skus.conf. dcent-accept.sh parses each row with `set -- $line` on IFS='|', so a
# row with the wrong column count or a malformed field silently MIS-ASSIGNS the
# per-SKU metadata (e.g. ENUM_EXPECT ends up holding a note fragment) and the
# whole acceptance flow then runs with wrong parameters against LIVE hardware.
# This fails such a typo offline. It also enforces the documented column
# vocabulary and the arch<->soc<->boot_chain pairings the harness assumes, so the
# "plug in and press Enter" flow is trustworthy for every SKU row.
set -u

here=$(CDPATH= cd "$(dirname "$0")" && pwd)
CONF="$here/skus.conf"
[ -r "$CONF" ] || { echo "FAIL: skus.conf not found at $CONF"; exit 1; }

fails=0
bad() { echo "  FAIL: $*"; fails=$((fails + 1)); }

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
grep -vE '^[[:space:]]*#|^[[:space:]]*$' "$CONF" > "$tmp"

rows=0
seen=" "
OLDIFS=$IFS
while IFS= read -r line; do
    [ -n "$line" ] || continue
    rows=$((rows + 1))

    # Exactly 11 columns => exactly 10 '|' separators. A wrong count is the
    # silent-misparse case (`set --` shifts every field after the gap).
    bars=$(printf '%s' "$line" | tr -cd '|' | wc -c | tr -d ' ')
    if [ "$bars" != "10" ]; then
        bad "row $rows: $bars '|' separators (need 10 for 11 columns): $line"
        continue
    fi

    IFS='|'
    # shellcheck disable=SC2086
    set -- $line
    IFS=$OLDIFS
    sku=$1; bt=$2; arch=$3; chip=$4; cid=$5; en=$6; soc=$7; bc=$8; rs=$9; pkg=${10}; note=${11}

    for pair in "sku=$sku" "board_target=$bt" "arch=$arch" "chip=$chip" \
                "chip_id=$cid" "enum_expect=$en" "soc=$soc" "boot_chain=$bc" \
                "release_state=$rs" "package=$pkg" "note=$note"; do
        [ -n "${pair#*=}" ] || bad "row $rows ($sku): empty ${pair%%=*}"
    done

    lc=$(printf '%s' "$sku" | tr 'A-Z' 'a-z')
    case "$seen" in *" $lc "*) bad "duplicate SKU token: $sku" ;; esac
    seen="$seen$lc "

    case "$arch" in armv7 | aarch64 | riscv64) : ;; *) bad "row $rows ($sku): arch '$arch' not armv7|aarch64|riscv64" ;; esac
    # RUNTIME-DISCOVERED mirrors the board_desc registry's AsicProtocol label
    # for targets that declare no concrete part (am1-s11, am2-s19i,
    # bcb100-s19jpro); the chip_id/enum_expect columns stay 0 (capture-first).
    # A3197S (round-5 G3, avalon-nano3s) is the desk-settled Canaan part label
    # (12x A3197S, chip-ID reg 0x244=0x00A3197A from the TNA-OS v0.4.7 RE) —
    # a concrete catalog identity, so it is named; the M60S's un-RE'd 0x1978
    # stays RUNTIME-DISCOVERED.
    case "$chip" in BM[0-9]* | A[0-9]*S | RUNTIME-DISCOVERED) : ;; *) bad "row $rows ($sku): chip '$chip' not BM<digits>|A<digits>S|RUNTIME-DISCOVERED" ;; esac
    case "$cid" in 0 | 0x[0-9a-fA-F]*) : ;; *) bad "row $rows ($sku): chip_id '$cid' not 0 or 0x<hex>" ;; esac
    case "$en" in '' | *[!0-9]*) bad "row $rows ($sku): enum_expect '$en' not a non-negative integer" ;; esac
    # stm32mp15 (BCB100) and cvitek (CV1835) are evidence-only platforms: their
    # rows are NOT-IMPLEMENTED, which dcent-accept.sh refuses before transport,
    # so these soc values never route a live action (see skus.conf header).
    # k230 (Canaan Nano 3S, round-5 G3) is the same class: evidence-retained,
    # NOT-IMPLEMENTED, refused before transport.
    case "$soc" in zynq | amlogic | am335x | stm32mp15 | cvitek | whatsminer | k230) : ;; *) bad "row $rows ($sku): soc '$soc' not zynq|amlogic|am335x|stm32mp15|cvitek|whatsminer|k230" ;; esac
    case "$bc" in nand-ab | single-image | external-media | none | evidence-only) : ;; *) bad "row $rows ($sku): boot_chain '$bc' not nand-ab|single-image|external-media|none|evidence-only" ;; esac
    case "$rs" in PRODUCTION | EXPERIMENTAL | NOT-IMPLEMENTED) : ;; *) bad "row $rows ($sku): release_state '$rs' invalid" ;; esac

    # Cross-field consistency the harness relies on. AM335x is ARMv7 but is a
    # distinct external-media-only route, never a Zynq A/B alias. The two
    # evidence-only platforms pair with their own inert boot_chain values.
    case "$arch/$soc" in armv7/zynq | armv7/am335x | aarch64/amlogic | armv7/stm32mp15 | aarch64/cvitek | aarch64/whatsminer | riscv64/k230) : ;; *) bad "row $rows ($sku): arch/soc mismatch '$arch/$soc'" ;; esac
    case "$soc/$bc" in
        zynq/nand-ab | amlogic/single-image | am335x/external-media | stm32mp15/none | cvitek/evidence-only) : ;;
        zynq/external-media)
            case "$sku/$bt" in
                S15/am1-s15 | T15/am1-t15 | S9i/am1-s9i | S9j/am1-s9j) : ;;
                *) bad "row $rows ($sku): unadmitted Zynq external-media target '$bt'" ;;
            esac
            ;;
        whatsminer/none) : ;;
        k230/none) : ;;
        *) bad "row $rows ($sku): soc/boot_chain mismatch '$soc/$bc'" ;;
    esac
    # am3-bb (exact) is the registry's generic AM335x row; am3-bb-* are its
    # carrier-specific rows. Any other AM335x target is unregistered.
    case "$soc/$bt" in am335x/am3-bb | am335x/am3-bb-*) : ;; am335x/*) bad "row $rows ($sku): AM335x board_target '$bt' must be am3-bb or start am3-bb-" ;; esac
done < "$tmp"

# 70 -> 71 wave-19 fleet-lift +1 (am2-s19pro-hydro-120, HHB30601 variant)
# 78 -> 79 round-5 u2l9h +1 (2026-11-06, amlogic-u2l9h evidence-only)
# 78 -> 79 round-5 G3 +1 (avalon-nano3s, the first Canaan/K230 row)
# 83 -> 84 / CV1835 +1 (cv1835-s19jxp)
[ "$rows" -eq 84 ] || bad "expected exactly 84 target SKU rows, found $rows"

# Registry reconciliation (lane R8a): every BoardDesc::all_registered()
# board_target must be covered exactly, resolving skus.conf board_targets
# through the registry's BOARD_TARGET_ALIASES (keep the sed below in sync with
# that table in board_desc.rs). Both directions fail: a registry target with no
# acceptance row hides an unevidenced SKU, and a row whose target the registry
# does not know is a typo riding the harness.
registry="$here/../../dcentrald/dcentrald-common/src/board_desc.rs"
[ -r "$registry" ] || { echo "FAIL: board_desc registry not found at $registry"; exit 1; }
regtmp=$(mktemp)
skutmp=$(mktemp)
trap 'rm -f "$tmp" "$regtmp" "$skutmp"' EXIT
{
    grep -o 'board_target: "[^"]*"' "$registry" | sed 's/board_target: "//;s/"$//'
    grep -oE 'am2_zynq_hydro_promoted\([[:space:]]*"[^"]*"' "$registry" | sed -E 's/.*"([^"]*)"/\1/'
    grep -A1 'am2_zynq_hydro_promoted(' "$registry" | grep -oE '^[[:space:]]*"am2-[^"]*"' | sed -E 's/.*"([^"]*)"/\1/'
} | sort -u > "$regtmp"
grep -vE '^[[:space:]]*#|^[[:space:]]*$' "$CONF" | awk -F'|' '{print $2}' \
    | sed 's/^am2-s19jpro-zynq$/am2-s19j/' | sort -u > "$skutmp"
reg_count=$(wc -l < "$regtmp" | tr -d ' ')
# 69 -> 70 wave-19 fleet-lift +1 (am2-s19pro-hydro-120)
# 77 -> 78 round-5 u2l9h +1 (2026-11-06, amlogic-u2l9h evidence-only)
# 77 -> 78 round-5 G3 +1 (avalon-nano3s)
# 82 -> 83  CV1835 +1 (cv1835-s19jxp)
[ "$reg_count" -eq 83 ] || bad "board_desc.rs registry extraction found $reg_count targets (expected 83) — extraction pattern drifted"
while IFS= read -r target; do
    grep -qxF "$target" "$skutmp" || bad "registry board_target '$target' has no skus.conf row (registry/skus coverage drift)"
done < "$regtmp"
while IFS= read -r target; do
    grep -qxF "$target" "$regtmp" || bad "skus.conf board_target '$target' is not in the board_desc registry (unknown target)"
done < "$skutmp"

if [ "$fails" -eq 0 ]; then
    echo "PASS: skus.conf structurally valid — $rows SKU rows; columns, vocabulary, arch/soc/boot_chain consistency, and board_desc registry coverage (all $reg_count targets) OK"
    exit 0
fi
echo "FAIL: $fails skus.conf validation error(s)"
exit 1
