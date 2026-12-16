#!/bin/sh
# Shared exact-process identity and managed-stop contract for dcentrald init.
#
# This file is a sourced library. Current session supervisors publish
# "PID START_TICKS ADMISSION_TOKEN BOOT_ID" so terminal receipts are bound to
# both an exact process and an exact boot/session. Legacy two-field records are
# accepted only for exact-process shutdown and can never authorize a serialized
# helper receipt. No function treats signal delivery as process-death proof.

# Only this new exact-child software protocol uses these fixed volatile paths.
# No directory/file absence is interpreted as a physical SafeOff receipt.
DCENT_NATIVE_SD_IDLE_STOP_DIRECTORY=/run/dcentos/native-sd-idle-closeouts

dcent_read_child_identity() {
    DCENT_CHILD_PID=
    DCENT_CHILD_START_TICKS=
    DCENT_CHILD_SESSION_TOKEN=
    DCENT_CHILD_BOOT_ID=
    [ -r "$1" ] || return 1

    DCENT_IDENTITY_RECORD=$(awk '
        NF {
            rows++
            fields += NF
            if (rows == 1 && (NF == 2 || NF == 4)) {
                if (NF == 2) print $1 " " $2
                else print $1 " " $2 " " $3 " " $4
            }
        }
        END { if (rows != 1 || (fields != 2 && fields != 4)) exit 1 }
    ' "$1" 2>/dev/null) || return 1
    DCENT_CHILD_PID=${DCENT_IDENTITY_RECORD%% *}
    DCENT_IDENTITY_REMAINDER=${DCENT_IDENTITY_RECORD#* }
    DCENT_CHILD_START_TICKS=${DCENT_IDENTITY_REMAINDER%% *}
    case "$DCENT_CHILD_PID:$DCENT_CHILD_START_TICKS" in
        *[!0-9:]*|:*)
            DCENT_CHILD_PID=
            DCENT_CHILD_START_TICKS=
            return 1
            ;;
    esac
    if [ "$DCENT_IDENTITY_REMAINDER" != "$DCENT_CHILD_START_TICKS" ]; then
        DCENT_IDENTITY_REMAINDER=${DCENT_IDENTITY_REMAINDER#* }
        DCENT_CHILD_SESSION_TOKEN=${DCENT_IDENTITY_REMAINDER%% *}
        DCENT_CHILD_BOOT_ID=${DCENT_IDENTITY_REMAINDER#* }
        case "$DCENT_CHILD_SESSION_TOKEN:$DCENT_CHILD_BOOT_ID" in
            *[!A-Za-z0-9._:-]*|:*|*:) return 1 ;;
        esac
    fi
    return 0
}

dcent_child_identity_matches() {
    DCENT_IDENTITY_PID=$1
    DCENT_IDENTITY_START_TICKS=$2
    DCENT_IDENTITY_DAEMON=$3
    case "$DCENT_IDENTITY_PID:$DCENT_IDENTITY_START_TICKS" in
        *[!0-9:]*|:*) return 1 ;;
    esac
    [ "$(awk '{print $22}' "/proc/$DCENT_IDENTITY_PID/stat" 2>/dev/null)" \
        = "$DCENT_IDENTITY_START_TICKS" ] || return 1
    DCENT_IDENTITY_ACTUAL_EXE=$(readlink -f "/proc/$DCENT_IDENTITY_PID/exe" 2>/dev/null) \
        || return 1
    DCENT_IDENTITY_EXPECTED_EXE=$(readlink -f "$DCENT_IDENTITY_DAEMON" 2>/dev/null) \
        || return 1
    [ "$DCENT_IDENTITY_ACTUAL_EXE" = "$DCENT_IDENTITY_EXPECTED_EXE" ]
}

dcent_child_identity_is_live() {
    dcent_child_identity_matches "$1" "$2" "$3" || return 1
    DCENT_IDENTITY_STATE=$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null) || return 1
    [ "$DCENT_IDENTITY_STATE" != Z ]
}

dcent_pidof_dcentrald() {
    if [ "${DCENT_PROCESS_IDENTITY_TEST_AUTHORITY:-0}" = 1 ] \
        && [ "${DCENT_TEST_ONLY_PROCESS_IDENTITY:-0}" = 1 ] \
        && [ -n "${DCENT_TEST_PIDOF_COMMAND:-}" ]; then
        case "$DCENT_TEST_PIDOF_COMMAND" in
            /*) "$DCENT_TEST_PIDOF_COMMAND" dcentrald ;;
            *) return 1 ;;
        esac
        return
    fi
    pidof dcentrald
}

dcent_dcentrald_may_execute() {
    for DCENT_IDENTITY_PID in $(dcent_pidof_dcentrald 2>/dev/null || true); do
        case "$DCENT_IDENTITY_PID" in
            ''|*[!0-9]*) return 0 ;;
        esac
        DCENT_IDENTITY_STATE=$(awk '{print $3}' "/proc/$DCENT_IDENTITY_PID/stat" 2>/dev/null) \
            || return 0
        [ "$DCENT_IDENTITY_STATE" = Z ] || return 0
    done
    return 1
}

dcent_wait_child_identity_dead() {
    DCENT_IDENTITY_PID=$1
    DCENT_IDENTITY_START_TICKS=$2
    DCENT_IDENTITY_DAEMON=$3
    DCENT_IDENTITY_WAIT_LIMIT=$4
    DCENT_IDENTITY_WAITED=0
    while [ "$DCENT_IDENTITY_WAITED" -lt "$DCENT_IDENTITY_WAIT_LIMIT" ]; do
        dcent_child_identity_is_live "$DCENT_IDENTITY_PID" \
            "$DCENT_IDENTITY_START_TICKS" "$DCENT_IDENTITY_DAEMON" || return 0
        sleep 1
        DCENT_IDENTITY_WAITED=$((DCENT_IDENTITY_WAITED + 1))
    done
    ! dcent_child_identity_is_live "$DCENT_IDENTITY_PID" \
        "$DCENT_IDENTITY_START_TICKS" "$DCENT_IDENTITY_DAEMON"
}

# Linux exports uptime with two fractional digits. Use boot-relative time so
# sleep overshoot, commands and lock acquisition all spend the same budget.
dcent_stop_clock() {
    IFS=' ' read -r DCENT_STOP_UPTIME _ < /proc/uptime || return 1
    DCENT_STOP_WHOLE=${DCENT_STOP_UPTIME%.*}
    DCENT_STOP_FRACTION=${DCENT_STOP_UPTIME#*.}
    case "$DCENT_STOP_WHOLE" in ''|*[!0-9]*) return 1 ;; esac
    case "$DCENT_STOP_FRACTION" in [0-9][0-9]) ;; *) return 1 ;; esac
    DCENT_STOP_NOW=$((DCENT_STOP_WHOLE * 100 + 1$DCENT_STOP_FRACTION - 100))
}

dcent_stop_cap_deadline() {
    case "$1" in ''|*[!0-9]*|0?*) return 1 ;; esac
    [ "${#1}" -lt 19 ] || return 1
    if [ "$1" -lt "$DCENT_STOP_DEADLINE" ]; then DCENT_STOP_DEADLINE=$1; fi
}

dcent_stop_budget_begin() {
    # PID 1 deducts its sync/unmount reserve before passing the duration.
    # An ordinary operator stop gets the same 50 second ceiling.
    DCENT_STOP_BUDGET=${DCENTOS_STOP_BUDGET_SECONDS:-50}
    case "$DCENT_STOP_BUDGET" in
        0|[1-9]|[1-4][0-9]|50) ;;
        *) DCENT_STOP_BUDGET=50 ;;
    esac
    if ! dcent_stop_clock; then
        # Identity may still be readable if just the clock failed. Let the
        # exact owner receive TERM, but permit no timed escalation or receipt.
        DCENT_STOP_DEADLINE=0
        return 0
    fi
    DCENT_STOP_DEADLINE=$((DCENT_STOP_NOW + DCENT_STOP_BUDGET * 100))
    # PID 1 sampled CLOCK_BOOTTIME before spawning S82. Dispatch latency
    # spends that same budget. An ordinary stop can still run without it.
    if [ -n "${DCENTOS_STOP_DEADLINE_CS:-}" ]; then
        if ! dcent_stop_cap_deadline "$DCENTOS_STOP_DEADLINE_CS" \
            && [ -n "${DCENTOS_STOP_BUDGET_SECONDS:-}" ]; then
            DCENT_STOP_DEADLINE=0
        fi
    fi
    # Preserve any earlier local preflight or synchronous fallback cutoff.
    if [ -n "${1:-}" ]; then
        dcent_stop_cap_deadline "$1" || DCENT_STOP_DEADLINE=0
    fi
}

dcent_stop_in_budget() {
    dcent_stop_clock && [ "$DCENT_STOP_NOW" -lt "$DCENT_STOP_DEADLINE" ]
}

dcent_stop_pause_until() {
    dcent_stop_clock || return 1
    DCENT_STOP_WAIT_END=$1
    [ "$DCENT_STOP_WAIT_END" -le "$DCENT_STOP_DEADLINE" ] || DCENT_STOP_WAIT_END=$DCENT_STOP_DEADLINE
    DCENT_STOP_LEFT=$((DCENT_STOP_WAIT_END - DCENT_STOP_NOW))
    [ "$DCENT_STOP_LEFT" -gt 0 ] || return 1
    if [ "$DCENT_STOP_LEFT" -ge 100 ]; then
        sleep 1
    else
        # Some older BusyBox builds accept only integer sleep intervals.
        # Round a phase wait up only if the overall budget has a full tick.
        sleep "$(printf '0.%02d' "$DCENT_STOP_LEFT")" 2>/dev/null || {
            dcent_stop_clock && [ $((DCENT_STOP_DEADLINE - DCENT_STOP_NOW)) -ge 100 ] && sleep 1
        }
    fi
}

dcent_stop_wait_for_death() {
    while dcent_child_identity_is_live "$1" "$2" "$3"; do
        dcent_stop_pause_until "$4" || break
    done
    ! dcent_child_identity_is_live "$1" "$2" "$3"
}

dcent_wrapper_may_execute() {
    [ -e "$1" ] || return 1
    DCENT_WRAPPER_PID=$(cat "$1" 2>/dev/null) || return 0
    case "$DCENT_WRAPPER_PID" in
        ''|*[!0-9]*) return 0 ;;
    esac
    # PID1 waits synchronously for stop scripts and can retain an exited
    # supervisor as a zombie until that pass returns. kill -0 still succeeds
    # for it, although it can no longer execute a competing hardware writer.
    # Strip through the LAST ") " because Linux comm may contain spaces and
    # parentheses. Missing/unreadable/malformed proc data retains kill -0's
    # conservative live-process result; it never authorizes a safety receipt.
    DCENT_WRAPPER_STAT=$(cat "/proc/$DCENT_WRAPPER_PID/stat" 2>/dev/null) \
        || DCENT_WRAPPER_STAT=
    case "$DCENT_WRAPPER_STAT" in
        "$DCENT_WRAPPER_PID ("*)
            DCENT_WRAPPER_FIELDS=${DCENT_WRAPPER_STAT##*) }
            case "$DCENT_WRAPPER_FIELDS" in 'Z '*) return 1 ;; esac
            ;;
    esac
    kill -0 "$DCENT_WRAPPER_PID" 2>/dev/null
}

# Stop one common-session-latch supervised owner.
#
# Arguments: child-pidfile expected-exit-file daemon wrapper-pidfile
#            crash-latch safety-script logfile [grace] [reap] [receipt]
#            [earlier stop deadline in uptime centiseconds]
dcent_native_stop_lock_acquire() {
    DCENT_STOP_NATIVE_STATE=${DCENT_STOP_CRASH_LATCH%/*}
    DCENT_STOP_NATIVE_LOCK=$DCENT_STOP_NATIVE_STATE/.dcentrald-session-latch.lock
    [ -d "$DCENT_STOP_NATIVE_STATE" ] && [ ! -L "$DCENT_STOP_NATIVE_STATE" ] \
        && [ "$(stat -c '%u:%g:%a' "$DCENT_STOP_NATIVE_STATE" 2>/dev/null)" = 0:0:700 ] || return 1
    mkdir -m 700 "$DCENT_STOP_NATIVE_LOCK" 2>/dev/null || return 1
    DCENT_STOP_NATIVE_LOCK_ID=$(stat -c '%d:%i' "$DCENT_STOP_NATIVE_LOCK" 2>/dev/null) || return 1
    (umask 077; printf '%s\n' "$DCENT_STOP_RECEIPT_SESSION_TOKEN" \
        > "$DCENT_STOP_NATIVE_LOCK/admission-token") || return 1
    DCENT_STOP_NATIVE_TOKEN_ID=$(stat -c '%d:%i' "$DCENT_STOP_NATIVE_LOCK/admission-token" 2>/dev/null) || return 1
    sync || return 1
    DCENT_STOP_NATIVE_LOCK_HELD=1
}

dcent_native_stop_lock_release() {
    [ "${DCENT_STOP_NATIVE_LOCK_HELD:-0}" -eq 1 ] || return 0
    [ ! -L "$DCENT_STOP_NATIVE_LOCK" ] \
        && [ "$(stat -c '%d:%i' "$DCENT_STOP_NATIVE_LOCK" 2>/dev/null)" = "$DCENT_STOP_NATIVE_LOCK_ID" ] \
        && [ -f "$DCENT_STOP_NATIVE_LOCK/admission-token" ] && [ ! -L "$DCENT_STOP_NATIVE_LOCK/admission-token" ] \
        && [ "$(stat -c '%d:%i' "$DCENT_STOP_NATIVE_LOCK/admission-token" 2>/dev/null)" = "$DCENT_STOP_NATIVE_TOKEN_ID" ] \
        && [ "$(stat -c '%u:%g:%a:%h' "$DCENT_STOP_NATIVE_LOCK/admission-token" 2>/dev/null)" = 0:0:600:1 ] \
        && [ "$(cat "$DCENT_STOP_NATIVE_LOCK/admission-token" 2>/dev/null)" = "$DCENT_STOP_RECEIPT_SESSION_TOKEN" ] \
        || return 1
    rm -f "$DCENT_STOP_NATIVE_LOCK/admission-token" || return 1
    rmdir "$DCENT_STOP_NATIVE_LOCK" || return 1
    sync || return 1
    DCENT_STOP_NATIVE_LOCK_HELD=0
}

dcent_stop_managed_session() {
    DCENT_STOP_CHILD_PIDFILE=$1
    DCENT_STOP_EXPECTFILE=$2
    DCENT_STOP_DAEMON=$3
    DCENT_STOP_WRAPPER_PIDFILE=$4
    DCENT_STOP_CRASH_LATCH=$5
    DCENT_STOP_SAFETY_SCRIPT=$6
    DCENT_STOP_LOGFILE=$7
    DCENT_STOP_GRACE=${8:-35}
    DCENT_STOP_REAP=${9:-5}
    DCENT_STOP_RECEIPT=${10:-5}
    DCENT_STOP_HAD_IDENTITY=0
    DCENT_STOP_TIMED_OUT=0
    DCENT_STOP_NATIVE_LOCK_HELD=0
    DCENT_STOP_NATIVE_ACK_VALID=0
    DCENT_STOP_RECEIPT_PID=
    DCENT_STOP_RECEIPT_START_TICKS=
    DCENT_STOP_RECEIPT_SESSION_TOKEN=
    DCENT_STOP_RECEIPT_BOOT_ID=

    case "$DCENT_STOP_GRACE:$DCENT_STOP_REAP:$DCENT_STOP_RECEIPT" in
        *[!0-9:]*|:*)
            echo "  [FAIL] Invalid managed-stop timing contract" >&2
            return 1
            ;;
    esac
    # Already-installed callers pass the old 30/5/30 tuple explicitly.
    # Keep their production grace above the daemon's 32 s terminal receipt.
    # Short explicit fixture timings (including the exact BB gate) still run.
    if [ "$DCENT_STOP_GRACE:$DCENT_STOP_REAP:$DCENT_STOP_RECEIPT" = 30:5:30 ]; then
        DCENT_STOP_GRACE=35
        DCENT_STOP_RECEIPT=5
    fi
    dcent_stop_budget_begin "${11:-}" || return 1

    if dcent_read_child_identity "$DCENT_STOP_CHILD_PIDFILE"; then
        DCENT_STOP_PID=$DCENT_CHILD_PID
        DCENT_STOP_START_TICKS=$DCENT_CHILD_START_TICKS
        DCENT_STOP_RECEIPT_PID=$DCENT_CHILD_PID
        DCENT_STOP_RECEIPT_START_TICKS=$DCENT_CHILD_START_TICKS
        DCENT_STOP_RECEIPT_SESSION_TOKEN=$DCENT_CHILD_SESSION_TOKEN
        DCENT_STOP_RECEIPT_BOOT_ID=$DCENT_CHILD_BOOT_ID
        DCENT_STOP_HAD_IDENTITY=1
    else
        DCENT_STOP_PID=
        DCENT_STOP_START_TICKS=
    fi

    if [ "$DCENT_STOP_HAD_IDENTITY" -eq 1 ] \
        && ! dcent_child_identity_matches "$DCENT_STOP_PID" \
            "$DCENT_STOP_START_TICKS" "$DCENT_STOP_DAEMON"; then
        if dcent_dcentrald_may_execute; then
            echo "  [FAIL] Refusing a live dcentrald with stale or mismatched child identity" >&2
            return 1
        fi
        echo "  [WARN] Ignoring stale child identity; no process will be signaled"
        DCENT_STOP_PID=
        DCENT_STOP_START_TICKS=
    fi
    if [ -z "$DCENT_STOP_PID" ] && dcent_dcentrald_may_execute; then
        echo "  [FAIL] A live dcentrald exists without a verified supervisor identity" >&2
        return 1
    fi

    if [ -n "$DCENT_STOP_PID" ]; then
        DCENT_STOP_REQUEST_RECORDED=1
        printf '%s requested-stop\n' "$DCENT_STOP_PID" > "$DCENT_STOP_EXPECTFILE" \
            || DCENT_STOP_REQUEST_RECORDED=0
        if dcent_child_identity_matches "$DCENT_STOP_PID" "$DCENT_STOP_START_TICKS" \
            "$DCENT_STOP_DAEMON" && ! kill -TERM "$DCENT_STOP_PID" 2>/dev/null; then
            dcent_child_identity_is_live "$DCENT_STOP_PID" "$DCENT_STOP_START_TICKS" \
                "$DCENT_STOP_DAEMON" && return 1
        fi
        # A journal error still gives the exact daemon its orderly signal.
        # Its disposition remains unresolved, and cannot authorize escalation.
        [ "$DCENT_STOP_REQUEST_RECORDED" -eq 1 ] || return 1

        dcent_stop_clock || return 1
        DCENT_STOP_GRACE_END=$((DCENT_STOP_NOW + DCENT_STOP_GRACE * 100))
        if ! dcent_stop_wait_for_death "$DCENT_STOP_PID" "$DCENT_STOP_START_TICKS" \
            "$DCENT_STOP_DAEMON" "$DCENT_STOP_GRACE_END"; then
            if ! dcent_stop_in_budget || [ "$DCENT_STOP_NOW" -lt "$DCENT_STOP_GRACE_END" ]; then
                echo "  [FAIL] Stop budget expired while waiting for the exact TERM owner" >&2
                return 1
            fi
            echo "  [WARN] dcentrald did not exit in ${DCENT_STOP_GRACE}s; force killing"
            printf '%s forced-stop-timeout\n' "$DCENT_STOP_PID" > "$DCENT_STOP_EXPECTFILE" \
                || return 1
            DCENT_STOP_TIMED_OUT=1
            if dcent_child_identity_matches "$DCENT_STOP_PID" "$DCENT_STOP_START_TICKS" \
                "$DCENT_STOP_DAEMON"; then
                dcent_stop_in_budget || return 1
                kill -9 "$DCENT_STOP_PID" 2>/dev/null
            fi
        fi

        dcent_stop_clock || return 1
        DCENT_STOP_REAP_END=$((DCENT_STOP_NOW + DCENT_STOP_REAP * 100))
        if ! dcent_stop_wait_for_death "$DCENT_STOP_PID" "$DCENT_STOP_START_TICKS" \
            "$DCENT_STOP_DAEMON" "$DCENT_STOP_REAP_END"; then
            echo "  [FAIL] dcentrald PID $DCENT_STOP_PID remains live after SIGKILL" >&2
            return 1
        fi
    fi

    # Child identity is removed only after terminal classification. Native
    # initial-idle software closeout has its own exact acknowledgment; every
    # hardware/unknown path still requires serialized safety evidence.
    dcent_stop_clock || return 1
    DCENT_STOP_RECEIPT_END=$((DCENT_STOP_NOW + DCENT_STOP_RECEIPT * 100))
    # Leave five seconds for terminal evidence, lock release and cleanup.
    DCENT_STOP_LATEST_RECEIPT=$((DCENT_STOP_DEADLINE - 500))
    if [ "$DCENT_STOP_RECEIPT_END" -gt "$DCENT_STOP_LATEST_RECEIPT" ]; then
        DCENT_STOP_RECEIPT_END=$DCENT_STOP_LATEST_RECEIPT
    fi
    while [ -e "$DCENT_STOP_CHILD_PIDFILE" ]; do
        dcent_stop_pause_until "$DCENT_STOP_RECEIPT_END" || break
    done

    # A stop acknowledgment is keyed to the captured exact child/session.
    # An empty directory or stale different-session record never selects it.
    DCENT_STOP_NATIVE_ACK=$DCENT_NATIVE_SD_IDLE_STOP_DIRECTORY/$DCENT_STOP_RECEIPT_BOOT_ID.$DCENT_STOP_RECEIPT_PID.$DCENT_STOP_RECEIPT_START_TICKS.$DCENT_STOP_RECEIPT_SESSION_TOKEN
    if [ "$DCENT_STOP_HAD_IDENTITY" -eq 1 ] && [ "$DCENT_STOP_TIMED_OUT" -eq 0 ] \
        && [ -n "$DCENT_STOP_RECEIPT_SESSION_TOKEN" ] && [ -n "$DCENT_STOP_RECEIPT_BOOT_ID" ] \
        && [ ! -e "$DCENT_STOP_CHILD_PIDFILE" ] \
        && [ -d "$DCENT_NATIVE_SD_IDLE_STOP_DIRECTORY" ] && [ ! -L "$DCENT_NATIVE_SD_IDLE_STOP_DIRECTORY" ] \
        && [ -f "$DCENT_STOP_NATIVE_ACK" ] && [ ! -L "$DCENT_STOP_NATIVE_ACK" ]; then
        while dcent_wrapper_may_execute "$DCENT_STOP_WRAPPER_PIDFILE"; do
            dcent_stop_pause_until "$DCENT_STOP_RECEIPT_END" || break
        done
        if dcent_wrapper_may_execute "$DCENT_STOP_WRAPPER_PIDFILE"; then
            echo "  [FAIL] Native idle wrapper death remains unproven" >&2
            return 1
        fi
        # Keep new admissions excluded through acknowledgment, any existing
        # fallback and pidfile cleanup. Never delete a NEW session's identity.
        if ! dcent_stop_in_budget || ! dcent_native_stop_lock_acquire; then
            echo "  [FAIL] Native idle stop transaction lock is held or invalid" >&2
            return 1
        fi
        if ! dcent_dcentrald_may_execute && dcent_stop_in_budget \
            && "$DCENT_STOP_DAEMON" --consume-native-sd-idle-stop \
                "$DCENT_STOP_RECEIPT_PID" "$DCENT_STOP_RECEIPT_START_TICKS" \
                "$DCENT_STOP_RECEIPT_BOOT_ID" "$DCENT_STOP_RECEIPT_SESSION_TOKEN"; then
            DCENT_STOP_NATIVE_ACK_VALID=1
        fi
    fi

    # Existing terminal handling runs unchanged when no native acknowledgment
    # was accepted. The enclosing function releases only its own optional lock.
    dcent_managed_stop_terminal() {
        DCENT_STOP_RECEIPT_NEEDLE="session-$DCENT_STOP_RECEIPT_SESSION_TOKEN-boot-$DCENT_STOP_RECEIPT_BOOT_ID-pid-$DCENT_STOP_RECEIPT_PID-start-$DCENT_STOP_RECEIPT_START_TICKS-"
        if [ "$DCENT_STOP_NATIVE_ACK_VALID" -eq 1 ]; then
            echo "  [OK] Exact native SD initial-idle child software closeout observed; physical rail state remains unmeasured"
        elif [ "$DCENT_STOP_HAD_IDENTITY" -eq 1 ] \
            && [ -n "$DCENT_STOP_RECEIPT_SESSION_TOKEN" ] \
            && [ -n "$DCENT_STOP_RECEIPT_BOOT_ID" ] \
            && [ ! -e "$DCENT_STOP_CHILD_PIDFILE" ] \
            && [ -f "$DCENT_STOP_CRASH_LATCH" ] \
            && grep -Fq "$DCENT_STOP_RECEIPT_NEEDLE" "$DCENT_STOP_CRASH_LATCH"; then
            if grep -Fq 'safeoff-failed' "$DCENT_STOP_CRASH_LATCH"; then
                echo "  [FAIL] Session helper recorded emergency safe-off failure" >&2
                return 1
            fi
            echo "  [OK] Serialized session-helper safety receipt observed; physical disposition remains unresolved"
        else
            if dcent_dcentrald_may_execute; then
                echo "  [FAIL] A dcentrald process remains executable; refusing fallback safety writes" >&2
                return 1
            fi
            if dcent_wrapper_may_execute "$DCENT_STOP_WRAPPER_PIDFILE"; then
                echo "  [FAIL] Session wrapper remains live or unverifiable; refusing a competing fallback writer" >&2
                return 1
            fi
            # Keep the safety writer in the foreground through its disposition.
            # Its lock waits inherit this deadline from the stop caller.
            dcent_stop_in_budget || return 1
            if ! DCENTOS_SAFETY_DEADLINE_CS=$DCENT_STOP_DEADLINE \
                "$DCENT_STOP_SAFETY_SCRIPT" safety >> "$DCENT_STOP_LOGFILE" 2>&1; then
                echo "  [FAIL] Fallback emergency safety action failed" >&2
                return 1
            fi
            dcent_stop_in_budget || return 1
            echo "  [OK] Fallback safety action returned command/readback evidence; physical disposition remains unresolved"
        fi

        rm -f "$DCENT_STOP_WRAPPER_PIDFILE" "$DCENT_STOP_CHILD_PIDFILE" "$DCENT_STOP_EXPECTFILE"
        if [ "$DCENT_STOP_TIMED_OUT" -eq 1 ]; then
            echo "$(date): forced-stop-timeout: exact owner death observed before terminal safety receipt" \
                >> "$DCENT_STOP_LOGFILE"
        fi
        return 0
    }
    dcent_stop_in_budget && dcent_managed_stop_terminal
    DCENT_STOP_TERMINAL_RESULT=$?
    dcent_native_stop_lock_release || DCENT_STOP_TERMINAL_RESULT=1
    dcent_stop_in_budget || DCENT_STOP_TERMINAL_RESULT=1
    return "$DCENT_STOP_TERMINAL_RESULT"

}
