# Guest-only WP-19 fault cases. Called by the admitted nandsim harness after
# its normal am1-s9 ladder and post-flip assertions. All mutations use its
# simulator-owned nodes and its private /tmp.
run_wp19_s99_interruptions() (
    set -eu
    [ "$TARGET" = am1-s9 ] && [ "$REQUIRE_NANDSIM" = 1 ] || die "WP-19 requires the S9 nandsim guest"
    [ "$(uname -m)" = x86_64 ] || die "WP-19 ioctl cut fixture requires an x86_64 guest"
    for mtd in 4 5; do
        nandsim_mtd_is_owned "$mtd" || die "WP-19 refuses unowned mtd$mtd"
        require_nandsim_partition "$mtd"
    done
    for tool in dash gdb python3 sha256sum nanddump flash_erase nandwrite fw_setenv fw_printenv; do need_tool "$tool"; done
    export WP19_DIR="$WORKDIR/wp19" WP19_CONFIG="$OFFLINE_FW_ENV_CONFIG"
    mkdir -m 0700 "$WP19_DIR" "$WP19_DIR/bin" "$WP19_DIR/data"
    export WP19_ENV=$(command -v fw_setenv) WP19_READENV=$(command -v fw_printenv)
    export WP19_ERASE=$(command -v flash_erase) WP19_PROGRAM=$(command -v nandwrite)
    # Seed/read with real libubootenv. Check both the independent raw CRC
    # and the complete selected, CRC-valid old/new tuple after a hard cut.
    "$WP19_READENV" -c "$WP19_CONFIG" > "$WP19_DIR/old"
    sed -e '/^first_boot=/d' -e '/^upgrade_stage=/d' "$WP19_DIR/old" > "$WP19_DIR/desired"
    printf '%s\n' first_boot= upgrade_stage= > "$WP19_DIR/delete"
    cat > "$WP19_DIR/cut.gdb" <<'GDB'
set pagination off
set confirm off
set debuginfod enabled off
set startup-with-shell off
catch syscall ioctl
commands
  silent
  python
import os, signal, gdb
# Linux x86_64 MEMERASE / MEMERASE64 returns zero after the erase. A
# syscall-entry stop has rax=-ENOSYS. Accept only the owned MTD fd.
if int(gdb.parse_and_eval("$rsi")) in (0x40084d02, 0x40104d14) and int(gdb.parse_and_eval("$rax")) == 0:
    pid = gdb.selected_inferior().pid
    fd = int(gdb.parse_and_eval("$rdi"))
    if os.readlink("/proc/%d/fd/%d" % (pid, fd)) == "/dev/mtd4":
        mode = os.environ["WP19_CUT"]
        witness = os.path.join(os.environ["WP19_DIR"], mode + ".cut")
        if not os.path.exists(witness):
            with open(witness, "x") as f:
                print("fw_setenv erased mtd4, pid=%d mode=%s" % (pid, mode), file=f)
            if mode == "kill":
                os.kill(pid, signal.SIGKILL)
            else:
                os.kill(int(os.environ["WP19_START_PID"]), signal.SIGTERM)
  end
  continue
end
run
GDB
    export WP19_CUT=kill
    gdb -nx -q -batch -x "$WP19_DIR/cut.gdb" --args "$WP19_ENV" -c "$WP19_CONFIG" --script "$WP19_DIR/delete" > "$WP19_DIR/kill.trace" 2>&1 || :
    [ -s "$WP19_DIR/kill.cut" ] && grep -Fq SIGKILL "$WP19_DIR/kill.trace" || die "no witnessed hard cut inside fw_setenv"
    "$WP19_READENV" -c "$WP19_CONFIG" > "$WP19_DIR/selected" 2>"$WP19_DIR/selected.err" || die "post-cut env unreadable"
    [ ! -s "$WP19_DIR/selected.err" ] || die "uncertain CRC/default after cut"
    cmp -s "$WP19_DIR/selected" "$WP19_DIR/old" || cmp -s "$WP19_DIR/selected" "$WP19_DIR/desired" || die "post-cut selected env is mixed"
    nanddump --omitoob --bb=padbad -s 0 -l 262144 /dev/mtd4 > "$WP19_DIR/pair"
    python3 -I - "$WP19_DIR" <<'PY'
import pathlib, sys, zlib
d = pathlib.Path(sys.argv[1])
raw = (d / "pair").read_bytes()
if len(raw) != 262144:
    raise SystemExit("wrong redundant-env readback length")
observed = []
for offset in (0, 131072):
    block = raw[offset:offset+131072]
    if zlib.crc32(block[5:]) == int.from_bytes(block[:4], "little"):
        entries, sep, _ = block[5:].partition(b"\0\0")
        if not sep:
            raise SystemExit("malformed CRC-valid copy")
        observed.append(sorted(entries.split(b"\0")))
if sorted((d / "selected").read_bytes().splitlines()) not in observed:
    raise SystemExit("selected tuple has no matching CRC-valid raw copy")
print("WP19_ZYNQ_SELECTED_RAW_CRC_OK", len(observed))
PY
    # Re-arm the same trial through the supported environment writer.
    printf '%s\n' 'first_boot=yes' 'upgrade_stage=0' | "$WP19_ENV" -c "$WP19_CONFIG" --script -
    "$WP19_READENV" -c "$WP19_CONFIG" > "$WP19_DIR/rearmed"
    cmp -s "$WP19_DIR/old" "$WP19_DIR/rearmed" || die "could not restore trial precondition"

    # Only health endpoints are modeled. Both production S99 scripts run with
    # real flash tools. The companion env uses a dedicated variable on mtd4.
    cd "$WP19_DIR"
    printf '%s\n' '#!/bin/sh' 'echo "inet 192.0.2.1/24"' > bin/ip
    printf '%s\n' '#!/bin/sh' 'echo "tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN"' > bin/netstat
    printf '%s\n' '#!/bin/sh' 'echo "$WP19_HEALTH_PID"' > bin/pidof
    printf '%s\n' '#!/bin/sh' 'echo "{\"daemon\":{\"uptime_s\":42}}"' > bin/wget
    cat > bin/fw_setenv <<'SH'
#!/bin/sh
if [ "$1" = firstboot ]; then exec "$WP19_ENV" -c "$WP19_CONFIG" "$@"; fi
[ "$1" = -c ] && [ "$2" = "$WP19_CONFIG" ] && [ "$3" = --script ] && [ "$4" = - ] || exit 2
cat > "$WP19_DIR/admitted"
cmp -s "$WP19_DIR/delete" "$WP19_DIR/admitted" || exit 2
exec gdb -nx -q -batch -x "$WP19_DIR/cut.gdb" --args "$WP19_ENV" -c "$WP19_CONFIG" --script "$WP19_DIR/admitted"
SH
    cat > bin/fw_printenv <<'SH'
#!/bin/sh
if [ "$1" = firstboot ]; then exec "$WP19_READENV" -c "$WP19_CONFIG" "$@"; fi
exec "$WP19_READENV" "$@"
SH
    chmod 0755 bin/*
    sleep 300 &
    WP19_HEALTH_PID=$!
    export WP19_HEALTH_PID
    trap 'kill "$WP19_HEALTH_PID" 2>/dev/null || :; wait "$WP19_HEALTH_PID" 2>/dev/null || :' EXIT
    export PATH="$WP19_DIR/bin:$PATH" WP19_CUT=term
    printf 'dcent-s99upgrade-offline-test-v1\n' > offline
    printf 'ubi.mtd=%s root=ubi0:rootfs rootfstype=squashfs\n' "$MTD_NUM" > cmdline
    echo "$MTD_NUM" > ubi-mtd
    export DCENTOS_BOOT_SUCCESS_WINDOW_S=1 DCENTOS_FW_COMMIT_SETTLE_S=0 DCENTOS_FW_COMMIT_RETRIES=1
    export DCENTOS_S99_OFFLINE_TEST=1 DCENTOS_S99_OFFLINE_MARKER="$WP19_DIR/offline"
    export DCENTOS_S99_PROC_CMDLINE="$WP19_DIR/cmdline" DCENTOS_S99_UBI0_MTD_NUM="$WP19_DIR/ubi-mtd"
    export DCENTOS_FW_ENV_CONFIG="$WP19_CONFIG" DCENTOS_UBOOT_ENV_ADMISSION_HELPER="$UBOOT_ENV_ADMISSION_HELPER"
    export DCENTOS_UBOOT_ENV_PROC_MTD="$OFFLINE_UBOOT_ENV_PROC_MTD" DCENTOS_UBOOT_ENV_SYSFS_MTD_ROOT="$OFFLINE_UBOOT_ENV_SYSFS_MTD_ROOT"
    export DCENTOS_UPGRADE_COMMIT_MARKER="$WP19_DIR/decision" DCENTOS_ENV_FLIP_MIRROR="$WP19_DIR/mirror"
    rc=0
    dash -c 'export WP19_START_PID=$$; exec dash "$1" start' sh "$PROJECT_DIR/br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S99upgrade" > zynq.log 2>&1 || rc=$?
    cat zynq.log
    [ -s term.cut ] || die "fixture missed the real fw_setenv TERM cut"
    cat term.cut
    if [ "$rc" != 143 ] || [ ! -f decision ] || ! grep -Fxq committed decision; then
        echo "FAIL: s99_interrupted_commit_media_readback: TERM reached the admitted store without its verified classification" >&2
        return 1
    fi
    "$WP19_READENV" -c "$WP19_CONFIG" > readback
    cmp desired readback || die "Zynq TERM env readback drift"

    cat > bin/flash_erase <<'SH'
#!/bin/sh
[ "$#" = 3 ] && [ "$1" = /dev/mtd5 ] && [ "$2" = 0x00000000 ] && [ "$3" = 1 ] || exit 2
"$WP19_ERASE" "$@" || exit 1
echo after-erase > "$WP19_DIR/aml.cut"
kill -TERM "$WP19_START_PID"
SH
    cat > bin/nandwrite <<'SH'
#!/bin/sh
[ "$#" = 5 ] && [ "$1" = -p ] && [ "$2" = -s ] && [ "$3" = 0x00000000 ] && [ "$4" = /dev/mtd5 ] || exit 2
if [ "$WP19_CUT" = partial ]; then
    dd if="$5" of="$WP19_DIR/page" bs=2048 count=1 status=none || exit 2
    "$WP19_PROGRAM" -p -s "$3" "$4" "$WP19_DIR/page" || exit 2
    kill -KILL "$$"
fi
exec "$WP19_PROGRAM" "$@"
SH
    chmod 0755 bin/flash_erase bin/nandwrite
    printf '%s\n' am3-aml-s19k > platform
    printf '%s\n' am3-s19k > board
    printf '%s\n' ota-storage > policy
    chmod 0600 policy
    export DCENTOS_PLATFORM_FILE="$WP19_DIR/platform" DCENTOS_BOARD_TARGET_FILE="$WP19_DIR/board"
    export DCENTOS_MUTATION_POLICY_HELPER="$PROJECT_DIR/br2_external_dcentos/board/amlogic/rootfs-overlay/usr/libexec/dcentos/mutation-policy.sh"
    export DCENTOS_MUTATION_POLICY_FILE="$WP19_DIR/policy" DCENTOS_SYSTEM_MTD=/dev/mtd5 DCENTOS_LOCAL_RECOVERY_FLAGS_OFFSET=0x00000000
    export DCENTOS_FIRSTBOOT_PENDING_FILE="$WP19_DIR/data/pending" DCENTOS_RECOVERY_STAGING_ROOT="$WP19_DIR/data"
    dd if=/dev/zero of=before bs=131072 count=1 status=none
    printf '\002' | dd of=before bs=1 conv=notrunc status=none
    cp before expected
    printf '\003' | dd of=expected bs=1 conv=notrunc status=none
    for WP19_CUT in complete partial; do
        rm -f aml.cut
        "$WP19_ERASE" /dev/mtd5 0 1 >/dev/null
        "$WP19_PROGRAM" -p /dev/mtd5 before >/dev/null
        "$WP19_ENV" -c "$WP19_CONFIG" firstboot 1
        rc=0
        dash -c 'export WP19_START_PID=$$; exec dash "$1" start' sh "$PROJECT_DIR/br2_external_dcentos/board/amlogic/rootfs-overlay/etc/init.d/S99upgrade" > "aml.$WP19_CUT.log" 2>&1 || rc=$?
        cat "aml.$WP19_CUT.log"
        grep -Fxq after-erase aml.cut || die "Amlogic cut point absent"
        nanddump --omitoob --bb=padbad -s 0 -l 131072 /dev/mtd5 > block
        if [ "$WP19_CUT" = complete ]; then
            [ "$rc" = 143 ] && cmp -s block expected && [ ! -e data/pending ] &&
                [ "$("$WP19_READENV" -c "$WP19_CONFIG" firstboot)" = firstboot=0 ] || die "Amlogic TERM readback/WAL failed"
        else
            [ "$rc" = 1 ] && [ -f data/pending ] && ! cmp -s block expected || die "partial program was not retained"
            rc=0
            dash "$PROJECT_DIR/br2_external_dcentos/board/amlogic/rootfs-overlay/etc/init.d/S99upgrade" start > reconcile.log 2>&1 || rc=$?
            [ "$rc" = 1 ] && grep -Fq 'recovery post-state is unverified' reconcile.log &&
                [ -f data/pending ] && [ "$("$WP19_READENV" -c "$WP19_CONFIG" firstboot)" = firstboot=1 ] || die "torn Amlogic image admitted on replay"
        fi
        sha256sum block expected
    done
    cat kill.cut term.cut
    echo "WP19_S99_MEDIA_READBACK_OK"
)
