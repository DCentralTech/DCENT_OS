#!/bin/sh
# Sourced by S82. Before fork S82 owns the token. Once launch starts, only
# the supervisor may dispose of it. TERM during either handoff syscall is
# remembered until its result is known.
dcent_start_term() {
    case "$DCENT_START_PHASE" in
        preparing|launching) DCENT_START_INTERRUPTED=1; return ;;
        prepared) set -- abandon "$SESSION_TOKEN" interrupted-before-launch ;;
        transferred) set -- interrupt-start "$SESSION_TOKEN" "$CHILD_PIDFILE" ;;
        *) exit 143 ;;
    esac
    trap ':' TERM
    /bin/sh "$SESSION_LATCH_HELPER" "$@" >> "$LOGFILE" 2>&1 || true
    exit 143
}

dcent_start_phase() {
    DCENT_START_PHASE=$1
    if [ "$1" = preparing ]; then
        DCENT_START_INTERRUPTED=0
        trap 'dcent_start_term' TERM
    fi
    [ "$DCENT_START_INTERRUPTED" -eq 0 ] || dcent_start_term
}
