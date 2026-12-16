#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
#
# release_root.sh: run one root-only test suite the way release 0.11.0 allows.
#
# Release 0.11.0, WP-03 (PLAN-FULL section 5.1 "Root runs", review disposition
# execution 11). Some suites assert root-owned fixtures and only pass as root;
# the dcentrald daemon tests also write a real /data when run as root.
#
# Usage:
#   release_root.sh [--] <cmd...>
#   release_root.sh --self-test
#
# Sequence (all under one host-wide flock on /tmp/dcent-root-suites.lock):
#   1. Refuse (exit 3, nothing runs) if /data exists.
#   2. sudo -n env PATH="$PATH" CARGO_HOME=$HOME/.cargo RUSTUP_HOME=$HOME/.rustup
#        CARGO_TARGET_DIR=$CARGO_TARGET_DIR-root HOME=/root
#        GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*'
#        [CARGO_BUILD_JOBS=..] [CARGO_INCREMENTAL=..] <cmd...>
#      (sudo -n never prompts; CARGO_BUILD_JOBS keeps the host limit as root.)
#   3. Hand root-created files back to the checkout owner, the way
#      ~/bin/dcent-gates-as-root:63 does (find -xdev -user root -exec chown -h),
#      over DCENT_OS_Antminer, projects/dcent-toolbox, tools, scripts, the
#      checkout's REAL git dir (`git rev-parse --absolute-git-dir`: in a
#      worktree $REPO/.git is only a file), the common git dir, $HOME/.cargo
#      and $CARGO_TARGET_DIR-root (so a lane can purge its target dirs).
#   4. Re-scan the same roots: any root-owned file left -> exit 4 (listed).
#   5. /data present after the run -> exit 3 and say so (it is not removed).
#   Otherwise the command's exit status is returned.
#   Steps 3-5 ALWAYS run once sudo has started, also when this script gets
#   SIGTERM/SIGINT/SIGHUP (e.g. from `timeout 540`): the signal is forwarded to
#   sudo (which relays it to the command), the script waits for sudo to exit,
#   then hands files back and checks /data. Only an uncatchable SIGKILL skips
#   them, so wrap long suites as `timeout -k 60 540 release_root.sh -- ...`
#   only if the KILL fallback is acceptable.
#
# Refusals before running (exit 2): no command, CARGO_TARGET_DIR unset or not
# absolute, invoked as root, no git checkout (cwd or DCENT_REPO).
# The lock path and /data are constants: no environment variable changes them
# (the self-test runs a patched copy of this file).
set -u

PROG=release_root.sh
LOCK=/tmp/dcent-root-suites.lock
DATA=/data

refuse() {  # refuse <exit> <message>
    printf '%s: REFUSE: %s\n' "$PROG" "$2" >&2
    exit "$1"
}

present() { [ -e "$1" ] || [ -L "$1" ]; }

run_root() {
    [ "${1:-}" = "--" ] && shift
    [ "$#" -ge 1 ] && [ -n "$1" ] || refuse 2 "no command given (usage: $PROG [--] <cmd...>)"
    [ "$(id -u)" != 0 ] || refuse 2 "run as the unprivileged checkout owner, not as root"
    case "${CARGO_TARGET_DIR:-}" in
        /*) ;;
        *) refuse 2 "CARGO_TARGET_DIR must be set to an absolute path (source \$ML/env.sh)" ;;
    esac
    root_target="${CARGO_TARGET_DIR%/}-root"
    if [ -n "${DCENT_REPO:-}" ]; then
        repo=$DCENT_REPO
    else
        repo=$(git rev-parse --show-toplevel 2>/dev/null) || repo=''
    fi
    [ -n "$repo" ] && [ -d "$repo" ] || refuse 2 "not inside a git checkout and DCENT_REPO is unset"
    git_dir=$(git -C "$repo" rev-parse --absolute-git-dir 2>/dev/null) || refuse 2 "cannot resolve the git dir of $repo"
    common_dir=$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || refuse 2 "cannot resolve the common git dir of $repo"
    owner=$(stat -c %U:%G "$repo") || refuse 2 "cannot stat $repo"

    present "$LOCK" || (umask 000; : >>"$LOCK") || refuse 2 "cannot create $LOCK"
    exec {lockfd}<"$LOCK" || refuse 2 "cannot open $LOCK"
    if ! flock -n "$lockfd"; then
        printf '%s: another root suite holds %s; waiting\n' "$PROG" "$LOCK" >&2
        flock "$lockfd" || refuse 2 "flock $LOCK failed"
    fi

    if present "$DATA"; then
        ls -ld "$DATA" >&2
        refuse 3 "$DATA exists before the run; remove it (after checking what wrote it) and re-run"
    fi

    set -- env "PATH=$PATH" "CARGO_HOME=$HOME/.cargo" "RUSTUP_HOME=$HOME/.rustup" \
        "CARGO_TARGET_DIR=$root_target" HOME=/root \
        GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory "GIT_CONFIG_VALUE_0=*" \
        ${CARGO_BUILD_JOBS:+"CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS"} \
        ${CARGO_INCREMENTAL:+"CARGO_INCREMENTAL=$CARGO_INCREMENTAL"} \
        "$@"
    printf '%s: sudo -n %s\n' "$PROG" "$*" >&2
    # sudo runs as a child so a signal to this script cannot skip the
    # hand-back below. `traps` counts trapped signals: a `wait` cut short by a
    # trap is repeated (kill -0 cannot probe a root-owned sudo).
    child='' sig='' traps=0
    on_signal() {  # on_signal <received> <signal to forward>
        traps=$((traps + 1))
        [ -n "$sig" ] || sig=$1
        [ -n "$child" ] && kill -"$2" "$child" 2>/dev/null
    }
    trap 'on_signal TERM TERM' TERM
    trap 'on_signal INT TERM' INT   # an async child ignores SIGINT; sudo relays TERM
    trap 'on_signal HUP HUP' HUP
    sudo -n "$@" 0<&0 &
    child=$!
    [ -n "$sig" ] && kill -TERM "$child" 2>/dev/null
    while :; do
        before=$traps
        wait "$child"
        rc=$?
        [ "$traps" -eq "$before" ] && break
    done
    # From here on nothing may interrupt the hand-back and the /data check.
    trap '' TERM INT HUP
    if [ -n "$sig" ]; then
        printf '%s: interrupted by SIG%s (command rc=%s); handing files back and checking %s anyway\n' "$PROG" "$sig" "$rc" "$DATA" >&2
    fi

    roots=()
    for d in "$repo/DCENT_OS_Antminer" "$repo/projects/dcent-toolbox" "$repo/tools" "$repo/scripts" \
             "$git_dir" "$common_dir" "$HOME/.cargo" "$root_target"; do
        [ -e "$d" ] || continue
        case " ${roots[*]-} " in *" $d "*) continue ;; esac
        roots+=("$d")
    done
    if [ "${#roots[@]}" -gt 0 ]; then
        sudo -n find "${roots[@]}" -xdev -user root -exec chown -h "$owner" {} + 2>/dev/null
        left=$(sudo -n find "${roots[@]}" -xdev -user root -print 2>/dev/null | head -n 20)
    else
        left=''
    fi
    status=$rc
    if [ -n "$left" ]; then
        printf '%s: FAIL: root-owned files remain after chown-back to %s (first 20):\n%s\n' "$PROG" "$owner" "$left" >&2
        status=4
    fi
    if present "$DATA"; then
        ls -ld "$DATA" >&2
        printf '%s: FAIL: %s is present after the run (command rc=%s); it was not removed\n' "$PROG" "$DATA" "$rc" >&2
        status=3
    fi
    printf '%s: command rc=%s, exit %s\n' "$PROG" "$rc" "$status" >&2
    exit "$status"
}

# --------------------------------------------------------------------------
# Self-test: a fixture repository with a linked worktree (.git is a file), a
# fake `sudo` first on PATH that runs everything as the current user, a fake
# `chown` that records what it was asked to hand back, and a patched COPY of
# this script whose LOCK and DATA constants point into the fixture.
# --------------------------------------------------------------------------
self_test() {
    T=$(mktemp -d "${TMPDIR:-/tmp}/release-root-selftest.XXXXXX") || exit 1
    trap 'rm -rf "$T"' EXIT
    self="$T/release_root.sh"
    sed -e "s#^LOCK=/tmp/dcent-root-suites.lock\$#LOCK=$T/root.lock#" -e "s#^DATA=/data\$#DATA=$T/data#" "$(readlink -f "$0")" >"$self"
    { grep -qxF "LOCK=$T/root.lock" "$self" && grep -qxF "DATA=$T/data" "$self"; } \
        || { echo "self-test: could not patch LOCK/DATA in the copy"; echo FAIL; return 1; }
    mkdir -p "$T/bin" "$T/home/.cargo" "$T/home/.rustup" "$T/targets"
    cat >"$T/bin/sudo" <<'EOF'
#!/bin/bash
# Fake sudo for the release_root.sh self-test: -n is mandatory, every call is
# logged, `find -user root` is redirected to files named *.rootmade and its
# `chown` to a recorder that renames what it "hands back".
if [ "${1:-}" != "-n" ]; then echo "sudo: a password is required" >&2; exit 1; fi
shift
printf '%s\n' "$*" >>"$FAKE_SUDO_LOG"
if [ "$1" = find ]; then
    args=()
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -user) [ "$2" = root ] || { echo "fake sudo: find -user $2" >&2; exit 9; }; args+=(-name '*.rootmade'); shift 2 ;;
            chown) args+=("$FAKE_DIR/bin/fakechown"); shift ;;
            *) args+=("$1"); shift ;;
        esac
    done
    exec find "${args[@]}"
fi
exec "$@"
EOF
    cat >"$T/bin/fakechown" <<'EOF'
#!/bin/bash
[ "$1" = -h ] || exit 9
[ "$2" = "$FAKE_OWNER" ] || { echo "fakechown: owner $2 != $FAKE_OWNER" >&2; exit 9; }
shift 2
[ -n "${FAKE_CHOWN_FAIL:-}" ] && exit 1
for f in "$@"; do [ -e "$f" ] || continue; printf '%s\n' "$f" >>"$FAKE_CHOWN_LOG"; mv "$f" "$f.handed"; done
EOF
    # Fake id: the self-test must pass under any real uid (the blocking tier
    # runs as root); only the as-root refusal case reports uid 0.
    real_id=$(command -v id)
    printf '#!/bin/sh\n[ "$1" = -u ] && { echo "${FAKE_UID:-1000}"; exit 0; }\nexec "%s" "$@"\n' "$real_id" >"$T/bin/id"
    chmod +x "$T/bin/sudo" "$T/bin/fakechown" "$T/bin/id"
    genv=(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null HOME="$T/home" GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t)
    "${genv[@]}" git init -q "$T/main" && mkdir -p "$T/main/DCENT_OS_Antminer" && : >"$T/main/DCENT_OS_Antminer/keep" \
        && "${genv[@]}" git -C "$T/main" add -A && "${genv[@]}" git -C "$T/main" commit -q -m base \
        && "${genv[@]}" git -C "$T/main" worktree add -q --detach "$T/wt" HEAD >/dev/null 2>&1 \
        || { echo "self-test: cannot build the fixture repository"; echo FAIL; return 1; }
    wt=$T/wt
    gitdir=$(git -C "$wt" rev-parse --absolute-git-dir)
    common=$(git -C "$wt" rev-parse --path-format=absolute --git-common-dir)
    owner=$(stat -c %U:%G "$wt")
    fails=0; checks=0
    ok() { checks=$((checks + 1)); printf 'ok   %s\n' "$1"; }
    bad() { checks=$((checks + 1)); fails=$((fails + 1)); printf 'FAIL %s\n' "$1"; }
    reset() { rm -f "$T/sudo.log" "$T/chown.log" "$T/ran"; : >"$T/sudo.log"; : >"$T/chown.log"; rm -rf "$T/data"; }
    run() {  # run release_root.sh from the worktree with the fixture environment
        (cd "$wt" && timeout 30 env -u DCENT_REPO -u CARGO_BUILD_JOBS -u CARGO_INCREMENTAL \
            PATH="$T/bin:$PATH" HOME="$T/home" FAKE_DIR="$T" FAKE_SUDO_LOG="$T/sudo.log" \
            FAKE_CHOWN_LOG="$T/chown.log" FAKE_OWNER="$owner" CARGO_TARGET_DIR="$T/targets/lane" "$@")
    }

    [ -f "$wt/.git" ] && [ "$gitdir" != "$wt/.git" ] && ok "fixture: the worktree's .git is a file and its git dir is elsewhere" || bad "fixture: worktree shape"

    reset
    out=$(run CARGO_BUILD_JOBS=4 bash "$self" -- sh -c 'echo "ctd=$CARGO_TARGET_DIR home=$HOME jobs=$CARGO_BUILD_JOBS"; mkdir -p "$CARGO_TARGET_DIR"; : >"$CARGO_TARGET_DIR/d.rootmade"; : >"$0/DCENT_OS_Antminer/a.rootmade"; : >"$1/b.rootmade"; : >"$2/c.rootmade"; : >"$3/.cargo/e.rootmade"' "$wt" "$gitdir" "$common" "$T/home" 2>"$T/err"); rc=$?
    first=$(head -n 1 "$T/sudo.log")
    expect="env PATH=$T/bin:$PATH CARGO_HOME=$T/home/.cargo RUSTUP_HOME=$T/home/.rustup CARGO_TARGET_DIR=$T/targets/lane-root HOME=/root GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=* CARGO_BUILD_JOBS=4 sh -c"
    case "$first" in "$expect"*) ok "sudo: -n env carries PATH, CARGO_HOME, RUSTUP_HOME, CARGO_TARGET_DIR-root, CARGO_BUILD_JOBS" ;; *) bad "sudo: env line was: $first" ;; esac
    [ "$rc" -eq 0 ] && [ "$out" = "ctd=$T/targets/lane-root home=/root jobs=4" ] && ok "run: the command sees the root target dir and exits 0" || bad "run: rc=$rc out=$out"
    for f in "$wt/DCENT_OS_Antminer/a.rootmade" "$gitdir/b.rootmade" "$common/c.rootmade" "$T/targets/lane-root/d.rootmade" "$T/home/.cargo/e.rootmade"; do
        grep -qxF "$f" "$T/chown.log" && ok "chown-back: $(basename "$f") under $(dirname "$f" | sed "s#$T#<T>#")" || bad "chown-back missed $f"
    done
    findline=$(grep '^find ' "$T/sudo.log" | head -n 1)
    case " $findline " in *" $gitdir "*) ok "chown-back: the worktree's absolute git dir is an explicit find root" ;; *) bad "chown-back: git dir $gitdir not a find root: $findline" ;; esac
    case "$findline" in *" -xdev -user root -exec chown -h $owner {} +") ok "chown-back: find -xdev -user root -exec chown -h $owner {} +" ;; *) bad "chown-back: find shape: $findline" ;; esac

    # The lock and /data are constants: the old fixture variables do nothing.
    reset
    mkdir "$T/data"
    run RELEASE_ROOT_DATA="$T/nonexistent" RELEASE_ROOT_LOCK="$T/other.lock" bash "$self" -- touch "$T/ran" 2>"$T/err"; rc=$?
    [ "$rc" -eq 3 ] && [ ! -e "$T/ran" ] && [ ! -e "$T/other.lock" ] && ok "env: RELEASE_ROOT_DATA / RELEASE_ROOT_LOCK cannot disable the /data check or move the lock" || bad "env override honoured: rc=$rc"

    # Killed mid-run (timeout 540 sends SIGTERM): chown-back, re-scan and the
    # /data check still run, and the result is reported.
    for s in TERM INT HUP; do
        reset
        start=$(date +%s)
        if [ "$s" = TERM ]; then
            run timeout --preserve-status 2 bash "$self" -- sh -c 'mkdir "$0"; : >"$1/DCENT_OS_Antminer/k.rootmade"; exec sleep 30' "$T/data" "$wt" 2>"$T/err"; rc=$?
        else
            run bash "$self" -- sh -c 'mkdir "$0"; : >"$1/DCENT_OS_Antminer/k.rootmade"; : >"$2"; exec sleep 30' "$T/data" "$wt" "$T/started" 2>"$T/err" &
            job=$!
            i=0; while [ ! -e "$T/started" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i + 1)); done
            rpid=$(pgrep -f -n "release_root.sh -- sh -c mkdir" 2>/dev/null)
            [ -n "$rpid" ] && kill -"$s" "$rpid"
            wait "$job"; rc=$?
            rm -f "$T/started"
        fi
        took=$(( $(date +%s) - start ))
        [ "$rc" -eq 3 ] && [ "$took" -lt 15 ] && grep -qxF "$wt/DCENT_OS_Antminer/k.rootmade" "$T/chown.log" \
            && grep -q "interrupted by SIG$s" "$T/err" && grep -q 'present after the run' "$T/err" \
            && grep -c '^find ' "$T/sudo.log" | grep -qx 2 \
            && ok "signal: SIG$s mid-run still hands files back, re-scans and reports /data (exit 3)" \
            || bad "signal: SIG$s rc=$rc took=${took}s chown=$(cat "$T/chown.log") finds=$(grep -c '^find ' "$T/sudo.log")"
        rm -rf "$T/data" "$wt/DCENT_OS_Antminer/k.rootmade.handed"
    done
    reset
    run FAKE_CHOWN_FAIL=1 timeout --preserve-status 2 bash "$self" -- sh -c ': >"$0/DCENT_OS_Antminer/y.rootmade"; exec sleep 30' "$wt" 2>"$T/err"; rc=$?
    [ "$rc" -eq 4 ] && grep -q 'root-owned files remain' "$T/err" && grep -q 'y.rootmade' "$T/err" \
        && ok "signal: a killed run whose hand-back fails exits 4 and lists the files" || bad "signal: hand-back failure after kill rc=$rc"
    rm -f "$wt/DCENT_OS_Antminer/y.rootmade"

    reset
    run bash "$self" true 2>/dev/null; rc=$?
    [ "$rc" -eq 0 ] && grep -q '^env .* true$' "$T/sudo.log" && ok "usage: the leading -- is optional" || bad "usage: no -- rc=$rc"

    reset
    mkdir "$T/data"
    run bash "$self" -- touch "$T/ran" 2>"$T/err"; rc=$?
    [ "$rc" -eq 3 ] && [ ! -e "$T/ran" ] && [ ! -s "$T/sudo.log" ] && grep -q 'exists before the run' "$T/err" && ok "/data: present before -> exit 3, sudo never runs" || bad "/data before: rc=$rc"

    reset
    run bash "$self" -- mkdir "$T/data" 2>"$T/err"; rc=$?
    [ "$rc" -eq 3 ] && [ -d "$T/data" ] && grep -q 'present after the run' "$T/err" && ok "/data: created by the command -> exit 3, reported, not removed" || bad "/data after: rc=$rc"

    reset
    run bash "$self" -- sh -c 'exit 5' 2>/dev/null; rc=$?
    [ "$rc" -eq 5 ] && ok "status: the command's exit status is returned" || bad "status: rc=$rc"

    reset
    run FAKE_CHOWN_FAIL=1 bash "$self" -- sh -c ': >"$0/DCENT_OS_Antminer/z.rootmade"' "$wt" 2>"$T/err"; rc=$?
    [ "$rc" -eq 4 ] && grep -q 'root-owned files remain' "$T/err" && grep -q 'z.rootmade' "$T/err" && ok "chown-back: a failed hand-back is detected and fails (exit 4)" || bad "chown-back failure: rc=$rc"
    rm -f "$wt/DCENT_OS_Antminer/z.rootmade"

    reset
    (cd "$wt" && env -u CARGO_TARGET_DIR PATH="$T/bin:$PATH" HOME="$T/home" FAKE_SUDO_LOG="$T/sudo.log" bash "$self" -- touch "$T/ran") 2>/dev/null; rc=$?
    [ "$rc" -eq 2 ] && [ ! -e "$T/ran" ] && [ ! -s "$T/sudo.log" ] && ok "refuse: CARGO_TARGET_DIR unset" || bad "refuse: no CARGO_TARGET_DIR rc=$rc"
    run CARGO_TARGET_DIR=relative/dir bash "$self" -- touch "$T/ran" 2>/dev/null; rc=$?
    [ "$rc" -eq 2 ] && [ ! -e "$T/ran" ] && ok "refuse: relative CARGO_TARGET_DIR" || bad "refuse: relative CARGO_TARGET_DIR rc=$rc"

    reset
    mkdir -p "$T/nogit"
    (cd "$T/nogit" && env -u DCENT_REPO PATH="$T/bin:$PATH" HOME="$T/home" FAKE_SUDO_LOG="$T/sudo.log" CARGO_TARGET_DIR="$T/targets/lane" GIT_CEILING_DIRECTORIES="$T" bash "$self" -- touch "$T/ran") 2>/dev/null; rc=$?
    [ "$rc" -eq 2 ] && [ ! -e "$T/ran" ] && ok "refuse: outside a git checkout without DCENT_REPO" || bad "refuse: no repo rc=$rc"

    reset
    run FAKE_UID=0 bash "$self" -- touch "$T/ran" 2>/dev/null; rc=$?
    [ "$rc" -eq 2 ] && [ ! -e "$T/ran" ] && ok "refuse: invoked as root" || bad "refuse: as root rc=$rc"

    reset
    run bash "$self" -- 2>/dev/null; rc=$?
    [ "$rc" -eq 2 ] && [ ! -s "$T/sudo.log" ] && ok "refuse: empty command" || bad "refuse: empty command rc=$rc"

    reset
    : >"$T/root.lock"
    ( exec 9<"$T/root.lock"; flock 9; : >"$T/locked"; i=0; while [ ! -e "$T/unlock" ] && [ "$i" -lt 300 ]; do sleep 0.1; i=$((i + 1)); done ) &
    holder=$!
    i=0; while [ ! -e "$T/locked" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i + 1)); done
    run bash "$self" -- touch "$T/ran" 2>"$T/err" &
    waiter=$!
    sleep 1.5
    [ ! -e "$T/ran" ] && grep -q 'waiting' "$T/err" && ok "lock: waits while another root suite holds the lock" || bad "lock: ran while the lock was held"
    : >"$T/unlock"; wait "$holder"; wait "$waiter"; rc=$?
    [ "$rc" -eq 0 ] && [ -e "$T/ran" ] && ok "lock: runs once the lock is released" || bad "lock: after release rc=$rc"

    printf 'self-test: %s checks, %s failed\n' "$checks" "$fails"
    if [ "$fails" -ne 0 ]; then echo FAIL; return 1; fi
    echo PASS
}

case "${1:-}" in
    --self-test) [ "$#" -eq 1 ] || refuse 2 "--self-test takes no arguments"; self_test; exit $? ;;
    -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
esac
run_root "$@"
