#!/bin/sh
# Encode one complete read, preserving its status and every output byte.
dcent_am2_reply_bytes() {
    # A shell variable strips NUL and trailing LF. Inspect the actual bytes,
    # including a final success (NUL) or failure (!) byte from the command.
    { "$@" && printf '\000' || printf '!'; } | od -An -v -tx1 | tr -d ' \n'
}

dcent_am2_read_bit() {
    case "$(dcent_am2_reply_bytes "$@")" in
        3000|300a00) printf '0\n' ;;
        3100|310a00) printf '1\n' ;;
        *) return 1 ;;
    esac
}

# Resolve the raw OFF bit without letting inherited compatibility markers select it.
dcent_am2_off_level() (
    unset DCENT_AM2_PWR_CONTROL_ACTIVE_LOW DCENT_AM2_PWR_CONTROL_ACTIVE_HIGH
    dcent_am2_read_bit "$1" --am2-pwr-control-off-level
)

# Sysfs value is a logical bit. It is a raw observation only in native mode
# on a line still configured as output.
dcent_am2_raw_output() {
    [ "$(dcent_am2_read_bit cat "$1/active_low" 2>/dev/null)" = 0 ] || return 1
    case "$(dcent_am2_reply_bytes cat "$1/direction" 2>/dev/null)" in
        6f757400|6f75740a00) ;;  # out, with optional final LF
        *) return 1 ;;
    esac
    dcent_am2_read_bit cat "$1/value" 2>/dev/null
}

# The caller clears inherited markers even if this helper is missing. Export
# one compatibility marker only for the recipe returned by this daemon.
dcent_am2_prepare_cut() {
    AM2_OFF_LEVEL=$(dcent_am2_off_level "$1") || return 1
    case "$AM2_OFF_LEVEL" in
        0) export DCENT_AM2_PWR_CONTROL_ACTIVE_HIGH=1 ;;
        1) export DCENT_AM2_PWR_CONTROL_ACTIVE_LOW=1 ;;
    esac
}
