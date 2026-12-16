#!/bin/sh
# Offline failure-injection test for the Amlogic firstboot WAL publication.
set -eu

TERM_ONLY=false
S99_SHELL=/bin/sh
POST_WRITE_ONLY=false
case "${1:-}" in
    --term-only) TERM_ONLY=true; shift ;;
    --term-only-ash)
        S99_SHELL=$(command -v busybox) || { echo "FAIL: BusyBox ash required" >&2; exit 1; }
        TERM_ONLY=true; shift
        ;;
    --post-write-error-only) POST_WRITE_ONLY=true; shift ;;
    '') ;;
    *) echo "Usage: $0 [--post-write-error-only|--term-only|--term-only-ash]" >&2; exit 2 ;;
esac
[ "$#" -eq 0 ] || { echo "Unexpected arguments" >&2; exit 2; }

ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
S99="$ROOT_DIR/br2_external_dcentos/board/amlogic/rootfs-overlay/etc/init.d/S99upgrade"
MUTATION_POLICY_HELPER="$ROOT_DIR/br2_external_dcentos/board/amlogic/rootfs-overlay/usr/libexec/dcentos/mutation-policy.sh"

if [ ! -f "$S99" ]; then
    if [ "$TERM_ONLY" = true ]; then echo "FIXTURE: required S99upgrade is missing at $S99" >&2; exit 1; fi
    echo "SKIP: Amlogic S99upgrade not found at $S99" >&2
    exit 0
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/dcent-amlogic-wal.XXXXXX")
mkdir -p "$WORK/identity"
# Exercise the WAL consumer with an explicit test-only OTA capability. The
# generated S21 image policy does not admit this legacy on-target writer.
# S19k is tested separately below because its evidenced `a lab unit` bootcmd ignores
# firstboot and uses the recovery byte as the sole revert arm.
printf 'am3-aml-s21\n' > "$WORK/identity/platform"
printf 'am3-s21\n' > "$WORK/identity/board_target"
ALIVE_PID=
cleanup() {
    if [ -n "$ALIVE_PID" ]; then
        kill "$ALIVE_PID" 2>/dev/null || true
        wait "$ALIVE_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'if [ -n "${TERM_LOG:-}" ] && [ -f "$TERM_LOG" ]; then cat "$TERM_LOG" >&2; fi; exit 143' TERM

SHIM="$WORK/shim"
mkdir -p "$SHIM" "$WORK/data"
: > "$WORK/mtd5"
: > "$WORK/flash.log"
printf 'ota-storage\n' > "$WORK/mutation_policy"
chmod 0600 "$WORK/mutation_policy"
export DCENTOS_MUTATION_POLICY_FILE="$WORK/mutation_policy"
export DCENTOS_MUTATION_POLICY_HELPER="$MUTATION_POLICY_HELPER"

cat > "$SHIM/nanddump" <<'EOF'
#!/bin/sh
start=0
length=1
while [ $# -gt 0 ]; do
    case "$1" in
        -s) start=$2; shift 2 ;;
        -l) length=$2; shift 2 ;;
        --bb=*|--omitoob) shift ;;
        *) shift ;;
    esac
done
start_dec=$((start))
if [ ! -f "$S99_TEST_FLAG_STATE" ]; then
    [ "$length" = 1 ] && printf '\002'
    exit 0
fi
dd if="$S99_TEST_FLAG_STATE" bs=1 skip="$start_dec" count="$length" 2>/dev/null
EOF

cat > "$SHIM/ip" <<'EOF'
#!/bin/sh
echo "2: eth0: <UP> mtu 1500"
echo "    inet 192.0.2.10/24 scope global eth0"
EOF

cat > "$SHIM/netstat" <<'EOF'
#!/bin/sh
echo "tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN"
EOF

cat > "$SHIM/pidof" <<'EOF'
#!/bin/sh
printf '%s\n' "$S99_TEST_PID"
EOF

cat > "$SHIM/wget" <<'EOF'
#!/bin/sh
case "$*" in
    *api/system/health*) printf '%s' '{"daemon":{"uptime_s":42}}' ;;
esac
exit 0
EOF

cat > "$SHIM/sleep" <<'EOF'
#!/bin/sh
exit 0
EOF

# Inject the crash-durability boundary failure. The recovery-flag writer must
# never run after the WAL staging sync cannot be proven.
cat > "$SHIM/sync" <<'EOF'
#!/bin/sh
count=0
[ ! -f "$S99_TEST_SYNC_COUNT" ] || count=$(cat "$S99_TEST_SYNC_COUNT")
count=$((count + 1))
printf '%s\n' "$count" > "$S99_TEST_SYNC_COUNT"
[ "$count" -ne "$S99_TEST_SYNC_FAIL_AT" ]
EOF

cat > "$SHIM/flash_erase" <<'EOF'
#!/bin/sh
echo "called: $0 $*" >> "$S99_TEST_FLASH_LOG"
if [ "${S99_TEST_PROGRAM_FAULT:-none}" != none ] || [ "${S99_TEST_TERM_CUT:-}" = erase ]; then
    cp "$S99_TEST_ERASED_BLOCK" "$S99_TEST_FLAG_STATE" || exit 1
fi
if [ "${S99_TEST_TERM_CUT:-}" = erase ]; then
    echo after-erase >> "$S99_TEST_FLASH_LOG"
    kill -TERM "$S99_TEST_START_PID" || exit 91
    if [ "$S99_TEST_SWEEP" = 1 ]; then kill -TERM "$$" || exit 91; fi
fi
exit 0
EOF

cat > "$SHIM/nandwrite" <<'EOF'
#!/bin/sh
echo "called: $0 $*" >> "$S99_TEST_FLASH_LOG"
last=
for arg in "$@"; do
    last=$arg
done
[ -n "$last" ] || exit 1
case "${S99_TEST_PROGRAM_FAULT:-none}" in
    full-copy-error) cp "$last" "$S99_TEST_FLAG_STATE" || exit 1; exit 1 ;;
    partial-copy-error)
        dd if="$last" of="$S99_TEST_FLAG_STATE" bs=2048 count=1 conv=notrunc 2>/dev/null || exit 1
        exit 1 ;;
    none) cp "$last" "$S99_TEST_FLAG_STATE" || exit 1 ;;
    *) exit 2 ;;
esac
exit 0
EOF

cat > "$SHIM/fw_setenv" <<'EOF'
#!/bin/sh
echo "called: $0 $*" >> "$S99_TEST_FLASH_LOG"
if [ "${1:-}" = "firstboot" ] && [ "${2:-}" = "0" ]; then
    if [ "${S99_TEST_TERM_CUT:-}" = companion ]; then
        echo companion-store >> "$S99_TEST_FLASH_LOG"
        kill -TERM "$S99_TEST_START_PID" && kill -TERM "$$" || exit 91
    fi
    printf '0\n' > "$S99_TEST_ENV_STATE"
fi
exit 0
EOF

cat > "$SHIM/fw_printenv" <<'EOF'
#!/bin/sh
value=1
[ ! -f "$S99_TEST_ENV_STATE" ] || value=$(cat "$S99_TEST_ENV_STATE")
echo "firstboot=$value"
EOF

chmod 0755 "$SHIM"/*

/bin/sleep 300 &
ALIVE_PID=$!
OUT="$WORK/s99.out"
PENDING="$WORK/data/.firstboot-pending"
S99_TEST_PROGRAM_FAULT=none
export S99_TEST_PROGRAM_FAULT

run_term_cases() {
    # Each case has its own complete file-backed block and WAL directory.
    # Signal only fixture PIDs. The second TERM exercises the writer's
    # disposition during an ordinary shutdown sweep.
    for name in after_erase replay partial s19k; do
        d="$WORK/$name"
        mkdir -p "$d/data" "$d/identity"
        printf 'am3-aml-s21\n' > "$d/identity/platform"
        printf 'am3-s21\n' > "$d/identity/board_target"
        dd if=/dev/zero bs=131072 count=1 2>/dev/null > "$d/before"
        printf '\002' | dd of="$d/before" bs=1 conv=notrunc 2>/dev/null
        printf '\252' | dd of="$d/before" bs=1 seek=4096 conv=notrunc 2>/dev/null
        cp "$d/before" "$d/flag"
        cp "$d/before" "$d/expected"
        printf '\003' | dd of="$d/expected" bs=1 conv=notrunc 2>/dev/null
        LC_ALL=C tr '\000-\377' '\377' < "$d/before" > "$d/erased"
        printf '1\n' > "$d/env"
        cut=erase
        fault=none
        sweep=1
        fail_at=999
        want_rc=143
        case "$name" in
            after_erase) sweep=0 ;;
            replay) cut=companion; cp "$d/expected" "$d/flag"; : > "$d/data/pending" ;;
            partial) fault=partial-copy-error; want_rc=1 ;;
            s19k)
                printf 'am3-aml-s19k\n' > "$d/identity/platform"
                printf 'am3-s19k\n' > "$d/identity/board_target"
                fail_at=1
                ;;
        esac
        case "$S99_SHELL" in
            /bin/sh) set -- /bin/sh "$S99" start ;;
            *)
                # Standalone BusyBox applets can take precedence over PATH.
                for cmd in ip netstat pidof wget sleep sync flash_erase nanddump nandwrite fw_printenv fw_setenv; do
                    printf '%s() { "$S99_TEST_SHIMS/%s" "$@"; }\n' "$cmd" "$cmd"
                done > "$d/fixture-functions"
                set -- "$S99_SHELL" ash -c '. "$S99_TEST_FUNCTIONS"; . "$0"' "$S99" start
                ;;
        esac
        set -- "$(command -v timeout)" --kill-after=2 30 /bin/sh -c 'export S99_TEST_START_PID=$$; exec "$@"' s99 "$@"
        rc=0
        TERM_LOG="$d/out"
        S99_TEST_SHIMS="$SHIM" S99_TEST_FUNCTIONS="$d/fixture-functions" \
        PATH="$SHIM:$PATH" S99_TEST_PID="$ALIVE_PID" S99_TEST_TERM_CUT="$cut" S99_TEST_SWEEP="$sweep" \
        S99_TEST_PROGRAM_FAULT="$fault" S99_TEST_ERASED_BLOCK="$d/erased" \
        S99_TEST_FLAG_STATE="$d/flag" S99_TEST_ENV_STATE="$d/env" \
        S99_TEST_FLASH_LOG="$d/flash.log" S99_TEST_SYNC_COUNT="$d/sync" S99_TEST_SYNC_FAIL_AT="$fail_at" \
        DCENTOS_SYSTEM_MTD="$WORK/mtd5" DCENTOS_LOCAL_RECOVERY_FLAGS_OFFSET=0x00000000 \
        DCENTOS_FIRSTBOOT_PENDING_FILE="$d/data/pending" DCENTOS_RECOVERY_STAGING_ROOT="$d/data" \
        DCENTOS_PLATFORM_FILE="$d/identity/platform" DCENTOS_BOARD_TARGET_FILE="$d/identity/board_target" \
        DCENTOS_BOOT_SUCCESS_WINDOW_S=1 \
            "$@" > "$d/out" 2>&1 || rc=$?
        case "$cut" in erase) witness=after-erase ;; companion) witness=companion-store ;; esac
        grep -Fx "$witness" "$d/flash.log" >/dev/null || {
            cat "$d/out" >&2; echo "FIXTURE: $name missed $witness" >&2; exit 1;
        }
        echo "aml_term_preserves_recovery_transaction reached $witness ($name)"
        [ "$rc" -eq "$want_rc" ] || { cat "$d/out" >&2; echo "FAIL: aml_term_preserves_recovery_transaction: $name exit $rc" >&2; exit 1; }
        if [ "$name" = partial ]; then
            set -- "$d/data"/.s99-recovery-flag.*
            [ "$#" = 1 ] && cmp -s "$1/eraseblock.before.bin" "$d/before" &&
                cmp -s "$1/eraseblock.expected.bin" "$d/expected" &&
                [ -f "$d/data/pending" ] && [ "$(cat "$d/env")" = 1 ] &&
                ! cmp -s "$d/expected" "$d/flag" || {
                    echo "FAIL: aml_term_preserves_recovery_transaction: partial program discarded evidence or intent" >&2; exit 1;
                }
        else
            cmp -s "$d/expected" "$d/flag" && [ "$(cat "$d/env")" = 0 ] && [ ! -e "$d/data/pending" ] || {
                cat "$d/out" >&2; echo "FAIL: aml_term_preserves_recovery_transaction: $name full block or WAL" >&2; exit 1;
            }
            if [ "$name" = replay ]; then
                ! grep -Eq '/(flash_erase|nandwrite) ' "$d/flash.log" || { echo "FAIL: aml_term_preserves_recovery_transaction: replay rewrote the block" >&2; exit 1; }
            else
                grep -Fq 'verified full-eraseblock rewrite' "$d/out" || { echo "FAIL: aml_term_preserves_recovery_transaction: $name skipped readback" >&2; exit 1; }
            fi
        fi
    done
    echo "PASS: aml_term_preserves_recovery_transaction"
}

if [ "$TERM_ONLY" = true ]; then
    run_term_cases
    echo PASS
    exit 0
fi

if [ "$POST_WRITE_ONLY" != true ]; then
set +e
PATH="$SHIM:$PATH" \
S99_TEST_PID="$ALIVE_PID" \
S99_TEST_FLASH_LOG="$WORK/flash.log" \
S99_TEST_SYNC_COUNT="$WORK/sync.count" \
S99_TEST_SYNC_FAIL_AT=1 \
S99_TEST_FLAG_STATE="$WORK/flag.state" \
S99_TEST_ENV_STATE="$WORK/env.state" \
DCENTOS_SYSTEM_MTD="$WORK/mtd5" \
DCENTOS_LOCAL_RECOVERY_FLAGS_OFFSET=0x00000000 \
DCENTOS_FIRSTBOOT_PENDING_FILE="$PENDING" \
DCENTOS_RECOVERY_STAGING_ROOT="$WORK/data" \
DCENTOS_PLATFORM_FILE="$WORK/identity/platform" \
DCENTOS_BOARD_TARGET_FILE="$WORK/identity/board_target" \
DCENTOS_BOOT_SUCCESS_WINDOW_S=1 \
    /bin/sh "$S99" start > "$OUT" 2>&1
rc=$?
set -e

if [ "$rc" -eq 0 ]; then
    cat "$OUT" >&2
    echo "FAIL: WAL durability failure did not fail closed" >&2
    exit 1
fi
grep -F "durable WAL intent was not proven" "$OUT" >/dev/null || {
    cat "$OUT" >&2
    echo "FAIL: durable-WAL refusal was not reported" >&2
    exit 1
}
if [ -s "$WORK/flash.log" ]; then
    cat "$OUT" >&2
    cat "$WORK/flash.log" >&2
    echo "FAIL: recovery flag/env mutation ran after WAL durability failure" >&2
    exit 1
fi
staging_left=$(find "$WORK/data" -name '.firstboot-pending.tmp.*' -print | head -1)
if [ -e "$PENDING" ] || [ -n "$staging_left" ]; then
    echo "FAIL: pre-publication WAL failure left a marker or staging file" >&2
    exit 1
fi

# Inject failure after rename. The marker may be visible, but the script must
# report directory durability as unproven and still refuse flash/env mutation.
: > "$WORK/flash.log"
rm -f "$WORK/sync.count" "$PENDING"
OUT_AFTER_RENAME="$WORK/s99-after-rename.out"
set +e
PATH="$SHIM:$PATH" \
S99_TEST_PID="$ALIVE_PID" \
S99_TEST_FLASH_LOG="$WORK/flash.log" \
S99_TEST_SYNC_COUNT="$WORK/sync.count" \
S99_TEST_SYNC_FAIL_AT=2 \
S99_TEST_FLAG_STATE="$WORK/flag.state" \
S99_TEST_ENV_STATE="$WORK/env.state" \
DCENTOS_SYSTEM_MTD="$WORK/mtd5" \
DCENTOS_LOCAL_RECOVERY_FLAGS_OFFSET=0x00000000 \
DCENTOS_FIRSTBOOT_PENDING_FILE="$PENDING" \
DCENTOS_RECOVERY_STAGING_ROOT="$WORK/data" \
DCENTOS_PLATFORM_FILE="$WORK/identity/platform" \
DCENTOS_BOARD_TARGET_FILE="$WORK/identity/board_target" \
DCENTOS_BOOT_SUCCESS_WINDOW_S=1 \
    /bin/sh "$S99" start > "$OUT_AFTER_RENAME" 2>&1
rc=$?
set -e

if [ "$rc" -eq 0 ]; then
    cat "$OUT_AFTER_RENAME" >&2
    echo "FAIL: post-rename directory-sync failure did not fail closed" >&2
    exit 1
fi
grep -F "marker is visible but directory durability is unproven" "$OUT_AFTER_RENAME" >/dev/null || {
    cat "$OUT_AFTER_RENAME" >&2
    echo "FAIL: post-rename durability uncertainty was not reported" >&2
    exit 1
}
if [ -s "$WORK/flash.log" ]; then
    cat "$OUT_AFTER_RENAME" >&2
    cat "$WORK/flash.log" >&2
    echo "FAIL: mutation ran after post-rename directory-sync failure" >&2
    exit 1
fi
if [ ! -f "$PENDING" ]; then
    echo "FAIL: post-rename failure did not leave the visible WAL for replay" >&2
    exit 1
fi
staging_left=$(find "$WORK/data" -name '.firstboot-pending.tmp.*' -print | head -1)
if [ -n "$staging_left" ]; then
    echo "FAIL: post-rename failure left a staging file" >&2
    exit 1
fi

fi
# The selected three-case lane uses the evidenced S19k companion-WAL profile.
# Default invocation preserves the existing S21 test-only capability fixtures.
if [ "$POST_WRITE_ONLY" = true ]; then
    printf 'am3-aml-s19k\n' > "$WORK/identity/platform"
    printf 'am3-s19k\n' > "$WORK/identity/board_target"
fi

# Healthy path regression: both sync boundaries succeed, then and only then
# the recovery flag and env are committed and the replay marker is cleared.
: > "$WORK/flash.log"
rm -f "$WORK/sync.count" "$PENDING"
dd if=/dev/zero of="$WORK/flag.state" bs=131072 count=1 2>/dev/null
printf '\002' | dd of="$WORK/flag.state" bs=1 count=1 conv=notrunc 2>/dev/null
printf '1\n' > "$WORK/env.state"
cp "$WORK/flag.state" "$WORK/healthy.expected"
printf '\003' | dd of="$WORK/healthy.expected" bs=1 count=1 conv=notrunc 2>/dev/null
OUT_SUCCESS="$WORK/s99-success.out"
set +e
PATH="$SHIM:$PATH" \
S99_TEST_PID="$ALIVE_PID" \
S99_TEST_FLASH_LOG="$WORK/flash.log" \
S99_TEST_SYNC_COUNT="$WORK/sync.count" \
S99_TEST_SYNC_FAIL_AT=999 \
S99_TEST_FLAG_STATE="$WORK/flag.state" \
S99_TEST_ENV_STATE="$WORK/env.state" \
DCENTOS_SYSTEM_MTD="$WORK/mtd5" \
DCENTOS_LOCAL_RECOVERY_FLAGS_OFFSET=0x00000000 \
DCENTOS_FIRSTBOOT_PENDING_FILE="$PENDING" \
DCENTOS_RECOVERY_STAGING_ROOT="$WORK/data" \
DCENTOS_PLATFORM_FILE="$WORK/identity/platform" \
DCENTOS_BOARD_TARGET_FILE="$WORK/identity/board_target" \
DCENTOS_BOOT_SUCCESS_WINDOW_S=1 \
    /bin/sh "$S99" start > "$OUT_SUCCESS" 2>&1
rc=$?
set -e

if [ "$rc" -ne 0 ]; then
    cat "$OUT_SUCCESS" >&2
    echo "FAIL: healthy WAL/commit path exited $rc" >&2
    exit 1
fi
grep -F "recovery flag promoted 0x02 -> 0x03" "$OUT_SUCCESS" >/dev/null || {
    cat "$OUT_SUCCESS" >&2
    echo "FAIL: healthy path did not commit recovery flag" >&2
    exit 1
}
if [ "$(od -An -tu1 -N1 "$WORK/flag.state" | tr -d ' ')" != "3" ]; then
    echo "FAIL: healthy path did not publish recovery flag 0x03" >&2
    exit 1
fi
if [ "$(wc -c < "$WORK/flag.state" | tr -d ' ')" != "131072" ] || \
   [ "$(od -An -tu1 -j1 -N1 "$WORK/flag.state" | tr -d ' ')" != "0" ]; then
    echo "FAIL: healthy path did not preserve the complete recovery eraseblock" >&2
    exit 1
fi
if ! cmp -s "$WORK/flag.state" "$WORK/healthy.expected"; then
    echo "FAIL: healthy complete-block bytes differ from intended image" >&2
    exit 1
fi
if [ "$(cat "$WORK/env.state")" != "0" ]; then
    echo "FAIL: healthy path did not clear firstboot env" >&2
    exit 1
fi
if [ -e "$PENDING" ]; then
    echo "FAIL: healthy path retained WAL marker after both commits" >&2
    exit 1
fi

echo "PASS postwrite healthy-control: exact full block and env/WAL completion"

# Model the documented API fact that nonzero write status does not imply
# unchanged media. Both fixtures mutate the ordinary file BEFORE returning 1.
# The sentinel at 4096 distinguishes a complete write from one programmed page.
dd if=/dev/zero bs=131072 count=1 2>/dev/null | LC_ALL=C tr '\000' '\377' > "$WORK/erased.block"
[ "$(wc -c < "$WORK/erased.block" | tr -d ' ')" = 131072 ] || exit 1
for FAULT in full-copy-error partial-copy-error; do
    rm -f "$PENDING" "$WORK/sync.count"
    : > "$WORK/flash.log"
    dd if=/dev/zero of="$WORK/flag.state" bs=131072 count=1 2>/dev/null
    printf '\002' | dd of="$WORK/flag.state" bs=1 count=1 conv=notrunc 2>/dev/null
    printf '\252' | dd of="$WORK/flag.state" bs=1 seek=4096 conv=notrunc 2>/dev/null
    cp "$WORK/flag.state" "$WORK/$FAULT.before"
    cp "$WORK/flag.state" "$WORK/$FAULT.expected"
    printf '\003' | dd of="$WORK/$FAULT.expected" bs=1 count=1 conv=notrunc 2>/dev/null
    printf '1\n' > "$WORK/env.state"
    OUT_ERROR="$WORK/$FAULT.out"
    set +e
    PATH="$SHIM:$PATH" \
    S99_TEST_PID="$ALIVE_PID" \
    S99_TEST_FLASH_LOG="$WORK/flash.log" \
    S99_TEST_SYNC_COUNT="$WORK/sync.count" S99_TEST_SYNC_FAIL_AT=999 \
    S99_TEST_FLAG_STATE="$WORK/flag.state" S99_TEST_ENV_STATE="$WORK/env.state" \
    S99_TEST_PROGRAM_FAULT="$FAULT" S99_TEST_ERASED_BLOCK="$WORK/erased.block" \
    DCENTOS_SYSTEM_MTD="$WORK/mtd5" DCENTOS_LOCAL_RECOVERY_FLAGS_OFFSET=0x00000000 \
    DCENTOS_FIRSTBOOT_PENDING_FILE="$PENDING" DCENTOS_RECOVERY_STAGING_ROOT="$WORK/data" \
    DCENTOS_PLATFORM_FILE="$WORK/identity/platform" DCENTOS_BOARD_TARGET_FILE="$WORK/identity/board_target" \
    DCENTOS_BOOT_SUCCESS_WINDOW_S=1 \
        /bin/sh "$S99" start > "$OUT_ERROR" 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 1 ] || { cat "$OUT_ERROR" >&2; echo "FAIL: $FAULT was not a write refusal" >&2; exit 1; }
    if [ "$FAULT" = full-copy-error ]; then
        cmp -s "$WORK/flag.state" "$WORK/$FAULT.expected" || { echo "FAIL: full-copy premise" >&2; exit 1; }
    else
        cp "$WORK/erased.block" "$WORK/$FAULT.partial"
        dd if="$WORK/$FAULT.expected" of="$WORK/$FAULT.partial" bs=2048 count=1 conv=notrunc 2>/dev/null
        cmp -s "$WORK/flag.state" "$WORK/$FAULT.partial" || { echo "FAIL: partial-page premise" >&2; exit 1; }
        if cmp -s "$WORK/flag.state" "$WORK/$FAULT.expected"; then echo "FAIL: partial unexpectedly complete" >&2; exit 1; fi
    fi
    echo "OBSERVED postwrite $FAULT: invocation_rc=1 complete_postimage_bytes=131072 flag=0x03 fixture_pattern_verified=true"
    [ -f "$PENDING" ] || { echo "FAIL: write error discarded the reconciliation WAL" >&2; exit 1; }
    [ "$(cat "$WORK/env.state")" = 1 ] || { echo "FAIL: write-error env commit" >&2; exit 1; }
    if grep -q '/fw_setenv ' "$WORK/flash.log"; then echo "FAIL: write-error env writer invoked" >&2; exit 1; fi
    if grep -q 'leftover 0x02 is recover_to_stock' "$OUT_ERROR"; then echo "FAIL: asserted unchanged flag after mutation" >&2; exit 1; fi
    grep -q 'NAND post-state is unverified' "$OUT_ERROR" || { echo "FAIL: missing uncertain-state report" >&2; exit 1; }
    TXNS=$(find "$WORK/data" -type d -name '.s99-recovery-flag.*')
    [ "$(printf '%s\n' "$TXNS" | wc -l | tr -d ' ')" = 1 ] && [ -n "$TXNS" ] || { echo "FAIL: exact retained transaction" >&2; exit 1; }
    TXN=$TXNS
    cmp -s "$TXN/eraseblock.before.bin" "$WORK/$FAULT.before" &&
    cmp -s "$TXN/eraseblock.before-duplicate.bin" "$WORK/$FAULT.before" &&
    cmp -s "$TXN/eraseblock.expected.bin" "$WORK/$FAULT.expected" || { echo "FAIL: retained evidence bytes" >&2; exit 1; }

    # Fresh invocation is essential: the first-write result alone is not proof.
    cp "$WORK/flag.state" "$WORK/$FAULT.pre-replay"
    : > "$WORK/flash.log"
    OUT_REPLAY="$WORK/$FAULT-replay.out"
    set +e
    PATH="$SHIM:$PATH" \
    S99_TEST_PID="$ALIVE_PID" S99_TEST_FLASH_LOG="$WORK/flash.log" \
    S99_TEST_SYNC_COUNT="$WORK/sync.count" S99_TEST_SYNC_FAIL_AT=999 \
    S99_TEST_FLAG_STATE="$WORK/flag.state" S99_TEST_ENV_STATE="$WORK/env.state" \
    S99_TEST_PROGRAM_FAULT=none S99_TEST_ERASED_BLOCK="$WORK/erased.block" \
    DCENTOS_SYSTEM_MTD="$WORK/mtd5" DCENTOS_LOCAL_RECOVERY_FLAGS_OFFSET=0x00000000 \
    DCENTOS_FIRSTBOOT_PENDING_FILE="$PENDING" DCENTOS_RECOVERY_STAGING_ROOT="$WORK/data" \
    DCENTOS_PLATFORM_FILE="$WORK/identity/platform" DCENTOS_BOARD_TARGET_FILE="$WORK/identity/board_target" \
    DCENTOS_BOOT_SUCCESS_WINDOW_S=1 \
        /bin/sh "$S99" start > "$OUT_REPLAY" 2>&1
    rc=$?
    set -e
    cmp -s "$WORK/flag.state" "$WORK/$FAULT.pre-replay" || { echo "FAIL: replay wrote recovery NAND" >&2; exit 1; }
    if grep -Eq '/(flash_erase|nandwrite) ' "$WORK/flash.log"; then echo "FAIL: replay attempted NAND mutation" >&2; exit 1; fi
    if [ "$FAULT" = full-copy-error ]; then
        [ "$rc" -eq 0 ] && [ ! -e "$PENDING" ] && [ ! -d "$TXN" ] && [ "$(cat "$WORK/env.state")" = 0 ] || {
            cat "$OUT_REPLAY" >&2; echo "FAIL: complete-image error did not reconcile on fresh boot" >&2; exit 1;
        }
        grep -q 'matches fresh complete intended eraseblock' "$OUT_REPLAY" || { echo "FAIL: no full reconciliation proof" >&2; exit 1; }
        grep -q '/fw_setenv firstboot 0' "$WORK/flash.log" || { echo "FAIL: no observed companion completion" >&2; exit 1; }
        echo "PASS postwrite full-copy-error: observed mutation, retained intent, fresh full reconciliation"
    else
        [ "$rc" -eq 1 ] && [ -f "$PENDING" ] && [ -d "$TXN" ] && [ "$(cat "$WORK/env.state")" = 1 ] || {
            cat "$OUT_REPLAY" >&2; echo "FAIL: partial post-state cleared intent or claimed success" >&2; exit 1;
        }
        [ ! -s "$WORK/flash.log" ] || { echo "FAIL: partial replay mutated env/media" >&2; exit 1; }
        cmp -s "$TXN/eraseblock.before.bin" "$WORK/$FAULT.before" &&
        cmp -s "$TXN/eraseblock.expected.bin" "$WORK/$FAULT.expected" || { echo "FAIL: partial evidence changed" >&2; exit 1; }
        grep -q 'recovery post-state is unverified' "$OUT_REPLAY" || { echo "FAIL: partial state not classified" >&2; exit 1; }
        echo "PASS postwrite partial-copy-error: first-page mutation retained, whole-block mismatch refused"
    fi
done
if [ "$POST_WRITE_ONLY" = true ]; then
    echo "PASS postwrite cases=3 invocations=5"
    exit 0
fi
# Reset only the ordinary fixture state before the prior regression cases.
rm -f "$PENDING"
rm -rf "$WORK/data"/.s99-recovery-flag.* "$WORK/data"/.s99-recovery-reconcile.*
printf 'am3-aml-s21\n' > "$WORK/identity/platform"
printf 'am3-s21\n' > "$WORK/identity/board_target"

# S19k exception regression: a failed WAL sync must not strand an otherwise
# healthy unit at recovery flag 0x02. The `a lab unit` bootcmd ignores firstboot, so
# the guarded recovery-byte promotion is authoritative and firstboot remains a
# companion write only. This exception must stay target-scoped.
: > "$WORK/flash.log"
rm -f "$WORK/sync.count" "$PENDING"
dd if=/dev/zero of="$WORK/flag.state" bs=131072 count=1 2>/dev/null
printf '\002' | dd of="$WORK/flag.state" bs=1 count=1 conv=notrunc 2>/dev/null
printf '1\n' > "$WORK/env.state"
printf 'am3-aml-s19k\n' > "$WORK/identity/platform"
printf 'am3-s19k\n' > "$WORK/identity/board_target"
OUT_S19K="$WORK/s99-s19k-companion.out"
set +e
PATH="$SHIM:$PATH" \
S99_TEST_PID="$ALIVE_PID" \
S99_TEST_FLASH_LOG="$WORK/flash.log" \
S99_TEST_SYNC_COUNT="$WORK/sync.count" \
S99_TEST_SYNC_FAIL_AT=1 \
S99_TEST_FLAG_STATE="$WORK/flag.state" \
S99_TEST_ENV_STATE="$WORK/env.state" \
DCENTOS_SYSTEM_MTD="$WORK/mtd5" \
DCENTOS_LOCAL_RECOVERY_FLAGS_OFFSET=0x00000000 \
DCENTOS_FIRSTBOOT_PENDING_FILE="$PENDING" \
DCENTOS_RECOVERY_STAGING_ROOT="$WORK/data" \
DCENTOS_PLATFORM_FILE="$WORK/identity/platform" \
DCENTOS_BOARD_TARGET_FILE="$WORK/identity/board_target" \
DCENTOS_MUTATION_POLICY_FILE="$WORK/mutation_policy" \
DCENTOS_MUTATION_POLICY_HELPER="$MUTATION_POLICY_HELPER" \
DCENTOS_BOOT_SUCCESS_WINDOW_S=1 \
    /bin/sh "$S99" start > "$OUT_S19K" 2>&1
rc=$?
set -e

if [ "$rc" -ne 0 ]; then
    cat "$OUT_S19K" >&2
    echo "FAIL: S19k companion-only WAL exception exited $rc" >&2
    exit 1
fi
grep -F "S19k bootcmd ignores firstboot; proceeding to 0x02->0x03" "$OUT_S19K" >/dev/null || {
    cat "$OUT_S19K" >&2
    echo "FAIL: S19k companion-only WAL exception was not reported" >&2
    exit 1
}
if [ "$(od -An -tu1 -N1 "$WORK/flag.state" | tr -d ' ')" != "3" ]; then
    echo "FAIL: S19k companion-only path did not publish recovery flag 0x03" >&2
    exit 1
fi
if [ "$(cat "$WORK/env.state")" != "0" ]; then
    echo "FAIL: S19k companion-only path did not clear firstboot env" >&2
    exit 1
fi
if [ -e "$PENDING" ]; then
    echo "FAIL: S19k companion-only path retained a WAL marker" >&2
    exit 1
fi

# A package target is not mutation authority. A mixed live platform:target
# pair must fail before WAL, recovery-flag, or environment mutation.
: > "$WORK/flash.log"
rm -f "$PENDING"
printf 'am3-aml-s21\n' > "$WORK/identity/platform"
printf 'am3-s19k\n' > "$WORK/identity/board_target"
printf '1\n' > "$WORK/env.state"
OUT_MIXED="$WORK/s99-mixed-identity.out"
set +e
PATH="$SHIM:$PATH" \
S99_TEST_PID="$ALIVE_PID" \
S99_TEST_FLASH_LOG="$WORK/flash.log" \
S99_TEST_SYNC_COUNT="$WORK/sync.count" \
S99_TEST_SYNC_FAIL_AT=999 \
S99_TEST_FLAG_STATE="$WORK/flag.state" \
S99_TEST_ENV_STATE="$WORK/env.state" \
DCENTOS_SYSTEM_MTD="$WORK/mtd5" \
DCENTOS_LOCAL_RECOVERY_FLAGS_OFFSET=0x00000000 \
DCENTOS_FIRSTBOOT_PENDING_FILE="$PENDING" \
DCENTOS_RECOVERY_STAGING_ROOT="$WORK/data" \
DCENTOS_PLATFORM_FILE="$WORK/identity/platform" \
DCENTOS_BOARD_TARGET_FILE="$WORK/identity/board_target" \
DCENTOS_MUTATION_POLICY_FILE="$WORK/mutation_policy" \
DCENTOS_MUTATION_POLICY_HELPER="$MUTATION_POLICY_HELPER" \
DCENTOS_BOOT_SUCCESS_WINDOW_S=1 \
    /bin/sh "$S99" start > "$OUT_MIXED" 2>&1
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
    cat "$OUT_MIXED" >&2
    echo "FAIL: mixed platform:target identity was admitted" >&2
    exit 1
fi
grep -F "live platform:target='am3-aml-s21:am3-s19k'" "$OUT_MIXED" >/dev/null || {
    cat "$OUT_MIXED" >&2
    echo "FAIL: mixed platform:target refusal was not explicit" >&2
    exit 1
}
if [ -s "$WORK/flash.log" ] || [ -e "$PENDING" ] || [ "$(cat "$WORK/env.state")" != "1" ]; then
    cat "$OUT_MIXED" >&2
    cat "$WORK/flash.log" >&2
    echo "FAIL: mixed identity reached NAND/env/WAL mutation" >&2
    exit 1
fi

run_term_cases
echo "AMLOGIC_S99UPGRADE_WAL_DURABILITY_OK"
