"""Root-only WP-19 fixture. Never execute the init under test outside the sealed chroot."""

import array
from contextlib import contextmanager
import ctypes
import errno
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import sysconfig
import tempfile
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


SCENARIOS = {
    "cooperative-reboot", "cooperative-poweroff", "resistant", "resistant-legacy", "residual", "writer",
    "external-failed", "external-interrupted", "external-missing", "external-unsafe", "external-unspawned",
}

# All identities, times and states are read from the kernel in the new namespace.
SHELL = """#!/bin/sh
set -eu
umask 077
event() {
    read -r now rest < /proc/uptime
    echo "WP19 $1 $now"
    case "$1" in
        request) echo "$now" > /run/request-time ;;
        start-term|gate-term|exact-child-term|residual-term)
            identity "$$"
            echo "WP19-ID $1 $$ $ticks" ;;
    esac
}
identity() {
    IFS= read -r line < "/proc/$1/stat" || return 1
    set -- ${line##*) }
    state=$1 ticks=${20}
}
start_live() {
    read -r pid birth < /run/start
    identity "$pid" && [ "$state" != Z ] && [ "$state" != X ] && [ "$ticks" = "$birth" ]
}
record_start() {
    identity "$$"
    echo "$$ $ticks" > /run/start
    echo "WP19-ID start $$ $ticks"
}
wait_file() { while [ ! -f "$1" ]; do /bin/sleep 0.10; done; }
wait_start_term() {
    # Base blocks in status(). Witness the missed signal inside that same
    # live start, then release it so the base failure can exit normally.
    polls=0
    while [ ! -f /run/start-term ]; do
        if [ "$polls" -ge 25 ]; then event missed-start-term; return 1; fi
        /bin/sleep 0.10
        polls=$((polls + 1))
    done
}
"""
STOP = """
if [ "$1" = stop ]; then
    if start_live; then event overlap; exit 2; fi
    event typed-stop
    exit 0
fi
"""
# The shell launches the actual worker using this executable pathname. Its comm
# and its executable inode therefore come from the kernel, independently of argv.
WORKER = """
if [ "$1" = residual ]; then
    trap 'event residual-term; /bin/sleep 4.5; event residual-complete; exit 0' TERM
else
    trap 'start_live || { event late-child-term; exit 2; }; event exact-child-term; : > /run/child-term; exit 0' TERM
fi
: > /run/worker-ready
while :; do /bin/sleep 0.10; done
"""
PUBLISH = """
/usr/local/bin/dcentrald /worker "$worker" &
workerpid=$!
wait_file /run/worker-ready
identity "$workerpid"
read -r boot < /proc/sys/kernel/random/boot_id
echo "$workerpid $ticks session-token $boot" > /var/run/dcentrald-child.pid
echo "WP19-ID published $workerpid $ticks"
event child-published
"""


def write_script(root, name, body):
    path = root / name.lstrip("/")
    path.write_text(SHELL + body)
    path.chmod(0o755)


def services(root, case):
    write_script(root, "etc/dcentos-early-init.sh", "exit 0\n")
    write_script(root, "bin/login", "exec /bin/sleep 80\n")
    write_script(root, "worker", WORKER)
    if case.startswith("external-"):
        (root / "etc/dcentos/external-media-ephemeral-root").touch()
        for name in ["S40network", "S50dropbear", "S82dcentrald"]:
            write_script(root, "etc/init.d/" + name, "event forbidden-successor\n")
        gate = "etc/init.d/S45persistent"
        if case == "external-failed":
            write_script(root, gate, """
if [ "$1" = stop ]; then event gate-stop; exit 0; fi
event gate-start
(/bin/sleep 0.8; event request; kill -USR2 1) &
exit 23
""")
        elif case == "external-interrupted":
            write_script(root, gate, STOP.replace("typed-stop", "gate-stop") + """
record_start
trap ': > /run/start-term; event gate-term; /bin/sleep 0.3; event gate-exit; exit 23' TERM
event gate-start
event request
kill -USR2 1
wait_start_term
""")
        elif case == "external-unspawned":
            # Leave S45 itself executable. Refuse its interpreter at spawn and
            # restore it before shutdown, so an erroneous stop would run.
            write_script(root, "etc/dcentos-early-init.sh", """
/bin/chmod 000 /bin/sh
(/bin/sleep 1; /bin/chmod 755 /bin/sh; event request; kill -USR2 1) &
""")
            write_script(root, gate, "event forbidden-gate\n")
        else:
            write_script(root, "etc/dcentos-early-init.sh",
                         "(/bin/sleep 0.8; event request; kill -USR2 1) &\n")
            if case == "external-unsafe":
                write_script(root, "unsafe-gate", "event forbidden-gate\n")
                (root / gate).symlink_to("/unsafe-gate")
        return
    if case == "residual":
        write_script(root, "usr/libexec/dcentos/dcentrald-session-latch.sh", """
trap ':' TERM
/usr/local/bin/dcentrald /worker residual &
child=$!
echo "$child" > /run/residual-pid
while :; do
    status=0
    wait "$child" || status=$?
    [ "$status" -gt 128 ] && continue
    [ "$status" = 0 ] || { event wrong-residual-status; exit 2; }
    event residual-exit
    exit 0
done
""")
        write_script(root, "etc/init.d/S82dcentrald", """
if [ "$1" = stop ]; then event typed-stop; exit 0; fi
/bin/sh /usr/libexec/dcentos/dcentrald-session-latch.sh supervise &
wait_file /run/worker-ready
read -r workerpid < /run/residual-pid
identity "$workerpid"
read -r boot < /proc/sys/kernel/random/boot_id
echo "$workerpid $ticks session-token $boot" > /var/run/dcentrald-child.pid
echo "WP19-ID published $workerpid $ticks"
event child-published
(/bin/sleep 0.8; event request; kill -USR2 1) &
""")
        return
    if case == "writer":
        write_script(root, "observer", """
trap '[ -f /run/classified ] || event broadcast-in-store; event unrelated-term; exit 0' TERM
: > /run/observer-ready
while :; do /bin/sleep 0.10; done
""")
        write_script(root, "etc/init.d/S10independent", """
if [ "$1" = start ]; then /bin/sh /observer & wait_file /run/observer-ready; exit 0; fi
event independent-stop
: > /run/independent-entered
""")
        write_script(root, "store", """
trap 'event writer-term; exit 9' TERM
printf 'header ' > /run/store
event store-admitted
: > /run/store-admitted
polls=0
while [ ! -f /run/independent-entered ]; do
    if [ "$polls" -ge 180 ]; then event missed-independent-stop; exit 8; fi
    /bin/sleep 0.10; polls=$((polls + 1))
done
/bin/sleep 1
echo payload >> /run/store
event store-finished
""")
        write_script(root, "etc/init.d/S99upgrade", """
if [ "$1" = stop ]; then
    if start_live; then event overlap; exit 2; fi
    [ -f /run/classified ] || { event stop-before-classification; exit 2; }
    event typed-stop
    exit 0
fi
record_start
trap 'event start-term; : > /run/start-term' TERM
/bin/sh /store &
writer=$!
wait_file /run/store-admitted
event request
kill -USR2 1
wait_start_term
wait "$writer" || { event forced-writer-exit; exit 3; }
read -r stored < /run/store
[ "$stored" = 'header payload' ] || { event invalid-store; exit 4; }
event classified
: > /run/classified
event start-exit
""")
        return
    if case.startswith("resistant"):
        # Orphan exit during the owned start and a live unrelated process
        # cannot count as completion or receive the exact-identity TERM.
        write_script(root, "unrelated", """
trap 'event unrelated-term; exit 0' TERM
: > /run/unrelated-ready
while :; do /bin/sleep 0.10; done
""")
        write_script(root, "etc/init.d/S10independent", """
if [ "$1" = start ]; then
    /usr/local/bin/dcentrald /unrelated &
    unrelated=$!
    wait_file /run/unrelated-ready
    identity "$unrelated"
    echo "$unrelated $ticks" > /run/unrelated
    (wait_file /run/start-term; event orphan-exit) &
    exit 0
fi
event independent-stop
: > /run/independent-entered
start_live || { event premature-start-exit; exit 2; }
read -r requested < /run/request-time
latest=$((${requested%.*} + 47))
while [ ! -f /run/child-term ]; do
    read -r now rest < /proc/uptime
    if [ "${now%.*}" -ge "$latest" ]; then event missed-exact-child-term; break; fi
    /bin/sleep 0.10
done
: > /run/release-start
""")
        # Keep a stale record for another real dcentrald inode through the
        # fallback's first probes, then publish the previously witnessed owner.
        stale = """
read -r exact < /var/run/dcentrald-child.pid
read -r decoy birth < /run/unrelated
echo "$decoy $((birth + 1)) session-token $boot" > /var/run/dcentrald-child.pid
(/bin/sleep 15; event exact-restored; echo "$exact" > /var/run/dcentrald-child.pid) &
""" if case == "resistant-legacy" else ""
        write_script(root, "etc/init.d/S82dcentrald", STOP + """
record_start
trap 'event start-term; : > /run/start-term' TERM
worker=resistant
""" + PUBLISH + stale + """
event request
kill -TERM 1
wait_start_term
event repeat-request
kill -USR2 1
read -r requested < /run/request-time
while [ ! -f /run/release-start ]; do
    read -r now rest < /proc/uptime
    elapsed=$((${now%.*} - ${requested%.*}))
    if [ "$elapsed" -ge 18 ] && [ ! -f /run/independent-entered ]; then
        event missed-independent-stop; break
    fi
    if [ "$elapsed" -ge 48 ]; then event missed-independent-release; break; fi
    /bin/sleep 0.10
done
event start-exit
""")
        return
    request = "-TERM" if case.endswith("reboot") else "-USR2"
    write_script(root, "etc/init.d/S82dcentrald", STOP + """
record_start
trap ': > /run/start-term; event start-term; /bin/sleep 0.5; event start-exit; exit 0' TERM
event request
kill """ + request + """ 1
wait_start_term
""")


def copy_elf(root, source, dest, libs):
    """Copy only the audited programs and their interpreter/DT_NEEDED files."""
    out = root / dest.lstrip("/")
    if out.exists():
        return
    out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, out)
    out.chmod(0o755)
    elf = subprocess.check_output(["/usr/bin/readelf", "-ldW", str(source)], text=True,
                                  env={"LC_ALL": "C"})
    for loader in re.findall(r"Requesting program interpreter: ([^\]]+)\]", elf):
        require(loader.startswith(("/lib/", "/lib64/")), "unexpected interpreter")
        copy_elf(root, loader, loader, libs)
    for name in re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", elf):
        require("/" not in name and name.startswith("lib"), "unexpected ELF dependency")
        dep = next((directory / name for directory in libs if (directory / name).is_file()), None)
        require(dep is not None, f"missing runtime library {name}")
        copy_elf(root, dep, str(dep), libs)


def libc_call(libc, call, *args):
    if getattr(libc, call)(*args) == -1:
        err = ctypes.get_errno()
        raise OSError(err, f"{call}: {os.strerror(err)}")


def mount(libc, source, target, fstype, flags, data=None):
    libc_call(libc, "mount", os.fsencode(source) if source else None, os.fsencode(target),
              os.fsencode(fstype) if fstype else None, ctypes.c_ulong(flags), data)


def restrict_syscalls(seccomp, case):
    # The installed filter persists across exec, clones and every fixture shell.
    # Even a production change that mounts proc/sysfs again cannot expose controls.
    ptr = ctypes.c_void_p
    seccomp.seccomp_init.restype = ptr
    seccomp.seccomp_rule_add.argtypes = [ptr, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    seccomp.seccomp_load.argtypes = [ptr]
    seccomp.seccomp_release.argtypes = [ptr]
    ctx = seccomp.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    require(ctx, "seccomp_init")
    for name in ("mount", "umount2", "fsopen", "fsconfig", "fsmount", "move_mount",
                 "open_tree", "mount_setattr", "chroot", "pivot_root", "unshare", "setns",
                 "mknod", "mknodat", "sync", "syncfs", "kexec_load", "kexec_file_load",
                 "clock_settime", "clock_adjtime", "adjtimex", "settimeofday",
                 "socket", "connect", "bind"):
        nr = seccomp.seccomp_syscall_resolve_name(name.encode())
        if nr == -1:
            require(name in {"fsopen", "fsconfig", "fsmount", "move_mount", "open_tree",
                             "mount_setattr", "kexec_file_load"}, f"unknown syscall {name}")
        else:
            require(seccomp.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, nr, 0) == 0,
                    "cannot restrict " + name)
    if case == "resistant-legacy":
        nr = seccomp.seccomp_syscall_resolve_name(b"pidfd_send_signal")
        require(nr >= 0 and seccomp.seccomp_rule_add(ctx, 0x50000 | errno.ENOSYS, nr, 0) == 0,
                "cannot force the legacy exact-owner TERM path")
    require(seccomp.seccomp_load(ctx) == 0, "seccomp_load")
    seccomp.seccomp_release(ctx)


def stage(root, binary, case, libc):
    # No host filesystem is bound into the chroot. A fresh proc for this PID
    # namespace is read-only. Both global control paths are independently masked.
    for name in ("bin", "sbin", "usr/local/bin", "usr/libexec/dcentos", "usr/bin", "etc/init.d", "etc/dcentos",
                 "kproc", "proc/device-tree", "masked/kernel/random", "dev", "sys/class",
                 "tmp", "run", "var/run"):
        (root / name).mkdir(parents=True, exist_ok=True)
    for name in ("console", "ttyPS0", "null", "zero"):
        (root / "dev" / name).touch()
    for name in ("i2cget", "i2cset", "i2cdump", "i2ctransfer", "devmem", "fw_setenv"):
        write_script(root, "usr/bin/" + name, "event forbidden-hardware; exit 125\n")
    arch = sysconfig.get_config_var("MULTIARCH")
    libs = [Path("/lib") / arch, Path("/usr/lib") / arch, Path("/lib64"), Path("/lib")]
    copy_elf(root, binary, "/sbin/init", libs)
    copy_elf(root, "/bin/dash", "/bin/sh", libs)
    copy_elf(root, "/bin/dash", "/usr/local/bin/dcentrald", libs)
    copy_elf(root, "/bin/sleep", "/bin/sleep", libs)
    if case == "external-unspawned":
        copy_elf(root, "/bin/chmod", "/bin/chmod", libs)
    services(root, case)
    proc = root / "kproc"
    mount(libc, "proc", proc, "proc", 1 | 2 | 4 | 8)  # ro,nosuid,nodev,noexec
    (root / "masked/kernel/random/boot_id").write_text("3be63923-864c-44c8-8741-211927a51b82\n")
    (root / "masked/kernel/sysrq").write_text("0\n")
    (root / "masked-trigger").touch()
    for src, dst in [("masked", "sys"), ("masked-trigger", "sysrq-trigger")]:
        mount(libc, root / src, proc / dst, None, 4096)  # bind
        mount(libc, None, proc / dst, None, 32 | 4096 | 1 | 2 | 4 | 8)
    # Hosts without an OF device tree cannot supply /proc/device-tree/compatible.
    # Give the fixture its own DT, keeping all process identities and stat records
    # kernel-generated. Service PIDs are captured at startup, below this range.
    public_proc = root / "proc"
    (public_proc / "device-tree/compatible").write_bytes(b"xlnx,zynq-7000\0")
    for name in ["self", "uptime", "mounts", "sys", "sysrq-trigger", *map(str, range(1, 257))]:
        (public_proc / name).symlink_to("/kproc/" + name)


def seal_and_exec(root, binary, case, sock_fd, host_ns):
    require(os.geteuid() == 0 and os.getpid() == 1, "expected private namespace PID 1")
    require(set(host_ns) == {"pid", "mnt", "net", "ipc", "uts"}, "incomplete namespace attestation")
    require(all(Path("/proc/self/ns", n).stat().st_ino != inode for n, inode in host_ns.items()),
            "unchanged namespace before setup")
    libc = ctypes.CDLL(None, use_errno=True)
    seccomp = ctypes.CDLL("libseccomp.so.2")
    # First mount operation, before even placing tmpfs on the empty scratch dir.
    mount(libc, None, "/", None, 16384 | (1 << 18))  # MS_REC | MS_PRIVATE
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        opts = line.split(" - ", 1)[0].split()[6:]
        require(not any(f.startswith(("shared:", "master:", "propagate_from:")) for f in opts),
                "mount propagation still reaches another namespace")
    require(root.parent == Path("/tmp") and root.name.startswith("wp19-pid1-")
            and root.stat().st_uid == 0 and stat.S_IMODE(root.stat().st_mode) == 0o700
            and not root.is_symlink() and not any(root.iterdir()), "unexpected scratch directory")
    mount(libc, "tmpfs", root, "tmpfs", 2 | 4, b"size=96m,mode=0755")
    stage(root, binary, case, libc)
    last_cap = int(Path("/proc/sys/kernel/cap_last_cap").read_text())
    os.chroot(root)
    os.chdir("/")
    for path in ("/kproc", "/proc/sys", "/proc/sysrq-trigger"):
        require(os.statvfs(path).f_flag & os.ST_RDONLY, f"writeable {path}")
    for source, target in [("/masked", "/proc/sys"), ("/masked-trigger", "/proc/sysrq-trigger")]:
        require(os.path.samefile(source, target), "global proc controls unmasked")
    require(os.path.samefile("/proc/self", "/proc/1") and os.path.samefile("/proc/1/root", "/"),
            "proc is not for fixture PID 1")
    require(os.statvfs("/").f_flag & os.ST_NODEV and
            all(stat.S_ISREG(p.stat().st_mode) for p in Path("/dev").iterdir()),
            "fixture exposes a real device")
    # Keep just CAP_SYS_BOOT, needed for the final *PID namespace* reboot.
    boot_cap = 22
    for cap in range(last_cap + 1):
        if cap != boot_cap:
            libc_call(libc, "prctl", 24, cap, 0, 0, 0)  # PR_CAPBSET_DROP
    # Linux capabilities v3; two u32 words each for effective/permitted/inheritable.
    hdr = (ctypes.c_uint32 * 2)(0x20080522, 0)
    caps = (ctypes.c_uint32 * 6)(1 << boot_cap, 1 << boot_cap, 0, 0, 0, 0)
    libc_call(libc, "capset", hdr, caps)
    libc_call(libc, "prctl", 38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
    restrict_syscalls(seccomp, case)
    status = dict(row.split(":", 1) for row in Path("/proc/self/status").read_text().splitlines()
                  if ":" in row)
    require(all(int(status[k], 16) == 1 << boot_cap for k in ("CapBnd", "CapEff", "CapPrm"))
            and int(status["NoNewPrivs"]) == 1 and int(status["Seccomp"]) == 2,
            "privilege confinement failed")
    with socket.socket(fileno=sock_fd) as control:
        pidfd = os.pidfd_open(1)
        control.sendmsg([b"sealed"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [pidfd]))])
        os.close(pidfd)
        require(control.recv(3) == b"run", "outer monitor did not authorize exec")
    # stdin is a pipe, stdout/stderr share the witness pipe. Python closes files
    # on exec by default and subprocess only passed this now-closed control fd.
    signal.pthread_sigmask(signal.SIG_SETMASK, [])
    os.execve("/sbin/init", ["/sbin/init"], {"PATH": "/bin:/usr/bin:/usr/local/bin", "LC_ALL": "C"})


class ContractFailure(RuntimeError):
    """Behavioral failure after a witnessed orderly exit in a sealed namespace."""


def verify_terminal(case, trace, rc):
    reboot = case == "cooperative-reboot" or case.startswith("resistant")
    terminal = "[init] Rebooting..." if reboot else "[init] Powering off..."
    # reboot(2): a non-initial PID namespace reports RESTART as SIGHUP,
    # and POWER_OFF/HALT as SIGINT to the parent of its namespace init.
    last_action = signal.SIGHUP if reboot else signal.SIGINT
    require("[init] Shutdown complete." in trace and terminal in trace, "missing kernel action")
    require(rc in {-last_action, 128 + last_action}, f"unexpected namespace termination {rc}")


def verify(case, trace):
    lines = trace.splitlines()
    events = {}
    identities = {}
    for line in lines:
        if line.startswith("WP19 "):
            _, name, timestamp = line.split()
            require(name not in events, f"duplicate witness {name}")
            events[name] = float(timestamp)
        elif line.startswith("WP19-ID "):
            _, name, pid, ticks = line.split()
            require(name not in identities and int(pid) > 1 and int(ticks) > 0, "invalid identity witness")
            identities[name] = (int(pid), int(ticks))

    def ordered(*names):
        for name in names:
            require(name in events, f"missing behavioral witness {name}")
        sequence = [list(events).index(name) for name in names]
        require(sorted(sequence) == sequence, f"wrong witness order {names}")

    def exact(earlier, later):
        require(earlier in identities and identities.get(later) == identities[earlier],
                f"{later} must acknowledge exactly the {earlier} PID and start ticks")

    ordered("request")
    require("missed-start-term" not in events, "the ready start witnessed missing PID 1 TERM and released itself")
    require("missed-exact-child-term" not in events, "independent stop witnessed the daemon TERM deadline expire")
    require(not events.keys() & {"missed-independent-stop", "missed-independent-release"},
            "live start witnessed missing independent stop progress")
    require(not events.keys() & {"overlap", "late-child-term", "forbidden-hardware",
                                 "forbidden-gate", "forbidden-successor", "premature-start-exit"},
            "unsafe service, TERM target, or start/stop overlap")
    if case == "writer":
        ordered("store-admitted", "request", "start-term", "independent-stop", "store-finished",
                "classified", "start-exit", "typed-stop", "unrelated-term")
        exact("start", "start-term")
        require(events["independent-stop"] - events["request"] >= 9.98, "writer missed settlement")
        require(not events.keys() & {"writer-term", "forced-writer-exit", "invalid-store",
                                     "broadcast-in-store", "stop-before-classification"},
                "interrupted admitted store or premature broadcast")
        require(trace.index("WP19 typed-stop") < trace.index("Sending SIGTERM to remaining processes")
                < trace.index("Sending SIGKILL"), "service cleanup must precede both sweeps")
    elif case.startswith("cooperative-"):
        ordered("request", "start-term", "start-exit", "typed-stop")
        exact("start", "start-term")
        require(events["start-exit"] - events["start-term"] >= 0.48, "start did not finish its handler")
    elif case.startswith("resistant"):
        ordered("child-published", "request", "start-term", "orphan-exit", "independent-stop",
                "start-exit", "typed-stop", "unrelated-term")
        ordered("request", "exact-child-term", "start-exit")
        exact("start", "start-term")
        exact("published", "exact-child-term")
        ordered("request", "repeat-request", "independent-stop")
        require(events["independent-stop"] - events["request"] >= 9.98,
                "resistant service was not held through settlement")
        require(events["exact-child-term"] - events["request"] <= 46, "late published-child TERM")
        if case == "resistant-legacy":
            ordered("independent-stop", "exact-restored", "exact-child-term")
    elif case == "residual":
        ordered("child-published", "request", "typed-stop", "residual-term", "residual-complete", "residual-exit")
        exact("published", "residual-term")
        require(events["residual-complete"] - events["residual-term"] >= 4.45,
                "residual owner did not survive the old three-second cutoff")
        require(trace.index("WP19 residual-exit") < trace.index("Sending SIGKILL"), "early sweep")
    elif case == "external-failed":
        ordered("gate-start", "request", "gate-stop")
        require("Boot complete." in trace and trace.index("Boot complete.") < trace.index("WP19 request"),
                "failed gate did not reach later main-loop shutdown")
    elif case == "external-interrupted":
        ordered("gate-start", "request", "gate-term", "gate-exit", "gate-stop")
        exact("start", "gate-term")
    else:
        ordered("request")
        require("Boot complete." in trace and "gate-start" not in events and "gate-stop" not in events,
                "unlaunched gate admitted")
        if case == "external-unspawned":
            require("S45persistent error: Permission denied" in trace, "missing real spawn failure")


def monitor(binary, case):
    require(os.geteuid() == 0, "requires release_root.sh")
    host_ns = {n: Path("/proc/self/ns", n).stat().st_ino for n in ("pid", "mnt", "net", "ipc", "uts")}
    host_sysrq = Path("/proc/sys/kernel/sysrq")
    baseline = host_sysrq.read_bytes()
    root = Path(tempfile.mkdtemp(prefix="wp19-pid1-", dir="/tmp"))
    # One host monotonic limit includes setup, witnesses and the final kernel
    # action. It cannot be reset by a service resuming or sending another signal.
    deadline = time.monotonic() + (54 if case.startswith("resistant") else 27 if case == "writer" else 20)
    trace = ""
    pidfd = None
    leader_verified = False
    proc = None
    parent_pid = os.getpid()
    libc = ctypes.CDLL(None, use_errno=True)

    def kill_on_parent_death():
        # Also cover a killed Rust harness/monitor before it can do its teardown.
        libc_call(libc, "prctl", 1, signal.SIGKILL, 0, 0, 0)
        if os.getppid() != parent_pid:
            os._exit(125)

    try:
        with _control_pair() as pair:
            monitor_sock, child_sock = pair
            cmd = ["/usr/bin/unshare", "--mount", "--pid", "--net", "--uts", "--ipc", "--fork",
                   "--kill-child=KILL", "--propagation", "unchanged", "--", "/usr/bin/python3",
                   "-I", "-B", str(Path(__file__).resolve()), "--inside", str(root), str(binary),
                   case, str(child_sock.fileno()), *(f"{k}={v}" for k, v in host_ns.items())]
            proc = subprocess.Popen(cmd, env={"LC_ALL": "C"}, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    pass_fds=(child_sock.fileno(),), preexec_fn=kill_on_parent_death)
            child_sock.close()
            monitor_sock.settimeout(max(0, deadline - time.monotonic()))
            msg, ancillary, flags, _ = monitor_sock.recvmsg(32, socket.CMSG_SPACE(array.array("i").itemsize))
            require(msg == b"sealed" and flags == 0 and len(ancillary) == 1, "fixture setup not sealed")
            level, kind, data = ancillary[0]
            fds = array.array("i")
            fds.frombytes(data)
            require((level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS) and len(fds) == 1,
                    "missing namespace pidfd")
            pidfd = fds[0]
            info = Path(f"/proc/self/fdinfo/{pidfd}").read_text()
            host_pid = int(re.search(r"^Pid:\s+(\d+)$", info, re.M)[1])
            leader = Path("/proc", str(host_pid))
            ns_pids = re.search(r"^NSpid:\s+([\d\t ]+)$", info, re.M)[1].split()
            require(len(ns_pids) >= 2 and ns_pids[-1] == "1" and host_pid > 1
                    and all((leader / "ns" / n).stat().st_ino != inode for n, inode in host_ns.items()),
                    "host could not verify the separate namespace leader")
            parent = re.search(r"^PPid:\s+(\d+)$", (leader / "status").read_text(), re.M)
            require(parent and int(parent[1]) == proc.pid, "foreign pidfd")
            leader_verified = True
            monitor_sock.sendall(b"run")
            trace = proc.communicate(timeout=max(0, deadline - time.monotonic()))[0].decode(errors="replace")
            require(select.select([pidfd], [], [], 0)[0], "namespace PID 1 still live")
            verify_terminal(case, trace, proc.returncode)
            try:
                verify(case, trace)
            except RuntimeError as failure:
                raise ContractFailure(f"{case}: {failure}\n{trace}") from failure
    except ContractFailure:
        raise
    except BaseException as exc:
        if leader_verified:
            try:
                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if proc:
            proc.kill()  # unshare's --kill-child covers failures before pidfd publication
            out = proc.communicate(timeout=2)[0].decode(errors="replace")
            trace = out or trace
        if isinstance(exc, subprocess.TimeoutExpired):
            raise RuntimeError(f"{case}: host teardown timeout, ineligible as a base-red witness\n{trace}") from exc
        raise RuntimeError(f"{case}: {exc}\n{trace}") from exc
    finally:
        if pidfd is not None:
            os.close(pidfd)
        require(host_sysrq.read_bytes() == baseline, "host kernel.sysrq changed")
        require(all(Path("/proc/self/ns", n).stat().st_ino == inode for n, inode in host_ns.items()),
                "monitor namespace changed")
        root.rmdir()  # fails closed if anything was ever written to the host mountpoint


@contextmanager
def _control_pair():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with a, b:
        yield a, b


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--inside":
        _, _, root, binary, case, fd, *ns = sys.argv
        require(case in SCENARIOS, "unknown scenario")
        seal_and_exec(Path(root), Path(binary), case, int(fd),
                      {k: int(v) for k, v in (s.split("=") for s in ns)})
    else:
        _, binary, case = sys.argv
        require(case in SCENARIOS, "unknown scenario")
        try:
            monitor(Path(binary).resolve(strict=True), case)
        except ContractFailure as failure:
            print(failure, file=sys.stderr)
            sys.exit(10)
