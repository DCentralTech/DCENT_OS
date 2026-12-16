#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build and run the disposable first/last-page AM2 ECC regression.

Runs as an ordinary user. Inputs are an ARM donor root directory and the exact
Debian 6.1.0-52-armmp extraction. No host MTD/module/node operations occur.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / 'am2_ecc_nandsim'
MODULE = Path('lib/modules/6.1.0-52-armmp/kernel/drivers/mtd/nand/raw/nandsim.ko')
KERNEL_SHA = 'dfa09c9f780d300017bf6ea1f24f487765c58a653c17d8ca64de9058faef0839'
MODULE_SHA = 'bd0948aff33b9471ae8c22fc49f4d7405b133795e700191ab51db5b5437003e5'
FIXTURE_SHAS = {
    'nandsim_ecc_seed.c': '15f88a71cd20fc2fd2a595998d4b0074697f3da07c16553715a99c2015a9002a',
    'init.sh': '7eca627f61cd4dc47f300450680b9329248fdc4f1c69dd59c4376cbc7eda8fc0',
    'am2_nand_window_pre_ecc_guard.c.inc': '04bfe6855f1c3c7e43a6ecf150d7532f3c525a3cb7217e8a706bdb77e07986bd',
}
CORRECTABLE_FIXTURE_SHAS = {
    'nandsim_ecc_correctable_seed.c': 'bcb0aebcabcc70697b18a7cc3130f6ba5e5d1c8b472f5c5c2bed376e3592f9f2',
    'init-correctable.sh': '590ebe29197886ec3d0151383776d41364b4fe1ffd83fdd238456d582ed0fb54',
    'am2_nand_window_pre_ecc_guard.c.inc': FIXTURE_SHAS['am2_nand_window_pre_ecc_guard.c.inc'],
}
FLAGS = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-static',
         '-march=armv7-a', '-mfpu=vfpv3-d16', '-mfloat-abi=hard']
BASELINE_WRAPPER = r'''#define main am2_pre_ecc_main
#include "baseline_source.c.inc"
#undef main
#include <sys/utsname.h>
#if !defined(__arm__) || !defined(__ARM_EABI__) || !defined(__ARM_PCS_VFP)
#error "The frozen control is an ARM hard-float simulator fixture only"
#endif
static int fixture_exact(const char *path, const char *text, size_t size)
{
    char buffer[512];
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    struct stat st;
    ssize_t n = read(fd, buffer, sizeof(buffer));
    int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && n >= 0 &&
             (size_t)n == size && !memcmp(buffer, text, size);
    close(fd);
    return ok;
}
int main(int argc, char **argv)
{
    struct utsname identity;
    const char *first = "console=ttyAMA0 root=/dev/ram0 rootfstype=squashfs "
                        "dcent_i01_guest=ecc-negative dcent_ecc_page=first\n";
    const char *last = "console=ttyAMA0 root=/dev/ram0 rootfstype=squashfs "
                       "dcent_i01_guest=ecc-negative dcent_ecc_page=last\n";
    const char *correctable_first = "console=ttyAMA0 root=/dev/ram0 rootfstype=squashfs "
                                   "dcent_i01_guest=ecc-correctable dcent_ecc_page=first\n";
    const char *correctable_last = "console=ttyAMA0 root=/dev/ram0 rootfstype=squashfs "
                                  "dcent_i01_guest=ecc-correctable dcent_ecc_page=last\n";
    if (argc != 5 || strcmp(argv[1], "read") || strcmp(argv[2], "dual10") ||
        strcmp(argv[3], "fpga1") || strcmp(argv[4], "/run/ecc/baseline.capture") ||
        getuid() != 0 || geteuid() != 0 || uname(&identity) ||
        strcmp(identity.release, "6.1.0-52-armmp") || strcmp(identity.machine, "armv7l") ||
        !fixture_exact("/proc/device-tree/compatible", "linux,dummy-virt", sizeof("linux,dummy-virt")) ||
        (!fixture_exact("/proc/cmdline", first, strlen(first)) &&
         !fixture_exact("/proc/cmdline", last, strlen(last)) &&
         !fixture_exact("/proc/cmdline", correctable_first, strlen(correctable_first)) &&
         !fixture_exact("/proc/cmdline", correctable_last, strlen(correctable_last))) ||
        !fixture_exact("/sys/module/nandsim/parameters/bch", "0\n", 2) ||
        !fixture_exact("/sys/module/nandsim/parameters/bbt", "0\n", 2) ||
        !fixture_exact("/sys/module/nandsim/parameters/bitflips", "0\n", 2) ||
        !fixture_exact("/sys/class/mtd/mtd2/name", "fpga1\n", 6)) {
        fputs("test-only pre-ECC control refused outside the exact read fixture\n", stderr);
        return 64;
    }
    /* All simulator/read-only gates precede the legacy helper's first device open. */
    return am2_pre_ecc_main(argc, argv);
}
'''


def file_sha(path):
    need(stat.S_ISREG(path.lstat().st_mode), 'expected a non-symlink regular file: ' + str(path))
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()


def fresh(path, data, mode=0o644):
    if type(data) is not bytes:
        data = (json.dumps(data, indent=2, sort_keys=True) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            need(written > 0, 'short write')
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def child_limits(cpu, memory, size):
    for kind, limit in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, cpu),
                        (resource.RLIMIT_AS, memory), (resource.RLIMIT_FSIZE, size)):
        resource.setrlimit(kind, (limit, limit))


def run_logged(command, directory, wall, cpu, memory, stdin=None, size=16 << 20, cwd=None):
    directory.mkdir()
    timed_out, process, usage = False, None, None
    started = time.monotonic()
    with (directory / 'stdout').open('xb') as out, (directory / 'stderr').open('xb') as err:
        try:
            process = subprocess.Popen(command, stdin=stdin if stdin is not None else subprocess.DEVNULL,
                stdout=out, stderr=err, cwd=cwd, start_new_session=True, close_fds=True,
                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8',
                     'TMPDIR': str(directory.resolve())},
                preexec_fn=lambda: child_limits(cpu, memory, size))
            deadline = started + wall
            while True:
                done, status, usage = os.wait4(process.pid, os.WNOHANG)
                if done:
                    process.returncode = os.waitstatus_to_exitcode(status)
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    os.killpg(process.pid, signal.SIGKILL)
                    _, status, usage = os.wait4(process.pid, 0)
                    process.returncode = os.waitstatus_to_exitcode(status)
                    break
                time.sleep(0.05)
        finally:
            if process is not None and process.returncode is None:
                os.killpg(process.pid, signal.SIGKILL)
                _, status, usage = os.wait4(process.pid, 0)
                process.returncode = os.waitstatus_to_exitcode(status)
            out.flush(); err.flush()
            os.fsync(out.fileno()); os.fsync(err.fileno())
    result = dict(command=command, returncode=process.returncode, timed_out=timed_out,
                  elapsed_seconds=time.monotonic() - started,
                  user_cpu_seconds=usage.ru_utime, system_cpu_seconds=usage.ru_stime,
                  maxRSS_KiB=usage.ru_maxrss, stdout=str(directory / 'stdout'), stderr=str(directory / 'stderr'))
    fresh(directory / 'result.json', result)
    return result


def static_arm(path):
    need(path.stat().st_size <= 4 << 20, 'oversized ARM fixture')
    data = path.read_bytes()
    need(len(data) >= 52 and data[:6] == b'\x7fELF\x01\x01', 'ARM fixture must be ELF32 little-endian')
    need(struct.unpack_from('<H', data, 18)[0] == 40, 'ARM fixture machine')
    flags = struct.unpack_from('<I', data, 36)[0]
    need(flags & 0xff000000 == 0x05000000 and flags & 0x400, 'ARM EABI5 hard-float required')
    offset = struct.unpack_from('<I', data, 28)[0]
    width, count = struct.unpack_from('<HH', data, 42)
    need(width == 32 and count > 0 and offset + width * count <= len(data), 'ARM program headers')
    need(not any(struct.unpack_from('<I', data, offset + i * width)[0] in (2, 3)
                 for i in range(count)), 'ARM fixtures must be static, without interpreter')


def ordinary_tree(root):
    need(root.is_dir() and not root.is_symlink(), 'donor must be a real directory')
    def unreadable(error):
        raise ValueError('donor must be recursively readable; stage an accessible copy: ' + str(error))
    for base, dirs, files in os.walk(root, followlinks=False, onerror=unreadable):
        for name in dirs + files:
            path = Path(base) / name
            mode = path.lstat().st_mode
            need(stat.S_ISDIR(mode) or stat.S_ISREG(mode) or stat.S_ISLNK(mode),
                 'donor must not contain devices, FIFOs or sockets')
            if not stat.S_ISLNK(mode):
                need(os.access(path, os.R_OK | (os.X_OK if stat.S_ISDIR(mode) else 0)),
                     'donor path is not readable: ' + str(path))


def compose(donor, kernel, guest, executables, cpio, work, init_source, init_sha):
    ordinary_tree(donor)
    # copytree preserves content/mode and symlinks, not donor ownership.
    shutil.copytree(donor, guest, symlinks=True)
    for relative in ('dev', 'proc', 'sys', 'tmp', 'i01', str(MODULE.parent)):
        cursor = guest
        for part in Path(relative).parts:
            cursor /= part
            if not os.path.lexists(cursor):
                cursor.mkdir(mode=0o755)
            need(stat.S_ISDIR(cursor.lstat().st_mode), 'copied donor parent must not be a symlink')
    roles = {'init': init_source, str(MODULE): kernel / MODULE,
             **{'i01/' + name: path for name, path in executables.items()}}
    for relative, source in roles.items():
        target = guest / relative
        if os.path.lexists(target):
            need(stat.S_ISREG(target.lstat().st_mode) or target.is_symlink(), 'unsafe copied target')
            target.unlink()
        shutil.copyfile(source, target)
        target.chmod(0o644 if relative == str(MODULE) else 0o755)
        need(file_sha(target) == file_sha(source), 'guest copy differs')
        if relative == str(MODULE):
            need(file_sha(target) == MODULE_SHA, 'unsupported copied nandsim module')
        if relative == 'init':
            need(file_sha(target) == init_sha, 'copied init differs')
    names = [b'.']
    for base, dirs, files in os.walk(guest, followlinks=False):
        for name in dirs + files:
            names.append(b'./' + os.fsencode(str((Path(base) / name).relative_to(guest))))
    fresh(work / 'cpio.names', b'\0'.join(sorted(names)) + b'\0')
    with (work / 'cpio.names').open('rb') as incoming:
        outcome = run_logged([str(cpio), '--null', '-o', '--format=newc', '--owner=0:0'],
                             work / 'pack', 120, 90, 1 << 30, stdin=incoming, size=256 << 20, cwd=guest)
    need(outcome['returncode'] == 0 and not outcome['timed_out'], 'cpio failed; see pack logs')
    raw = Path(outcome['stdout']).read_bytes()
    need(0 < len(raw) <= 256 << 20, 'initramfs extent')
    target = work / 'guest.cpio.gz'
    fresh(target, gzip.compress(raw, compresslevel=1, mtime=0), 0o444)
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--checkout', type=Path, default=HERE.parents[1])
    for name in ('donor', 'kernel', 'work', 'arm-cc', 'qemu', 'cpio'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--page', choices=('first', 'last', 'both'), default='both')
    parser.add_argument('--ecc-mode', choices=('uncorrectable', 'correctable'), default='uncorrectable')
    args = parser.parse_args()
    need(os.geteuid() != 0, 'run as an ordinary user; virtual guest root is sufficient')
    args.work = args.work.absolute()
    need('..' not in args.work.parts, 'work path must not contain ..')
    args.work = args.work.parent.resolve(strict=True) / args.work.name
    need(not os.path.lexists(args.work), 'work directory must be fresh')
    args.donor, args.kernel, args.checkout = (p.resolve(strict=True) for p in
                                              (args.donor, args.kernel, args.checkout))
    need(all(args.work != p and p not in args.work.parents and args.work not in p.parents
             for p in (args.donor, args.kernel)), 'work must be disjoint from donor and kernel')
    args.work.mkdir(mode=0o700)
    result = dict(accepted=False, errors=[], cases=[], compiler_runs=[], source_hashes={},
                  ecc_mode=args.ecc_mode,
                  scope='Disposable Debian NAND-simulator ECC capture regression; no physical device or model admission.')
    try:
        for tool in ('arm_cc', 'qemu', 'cpio'):
            path = getattr(args, tool).resolve(strict=True)
            need(path.is_file() and os.access(path, os.X_OK) and not path.stat().st_mode & 0o6000,
                 'tool must be an ordinary executable without set-ID bits: ' + tool)
            setattr(args, tool, path)
        if args.ecc_mode == 'uncorrectable':
            selected_shas = FIXTURE_SHAS
            seeder_name, seeder_file, init_file = 'ecc-seeder', 'nandsim_ecc_seed.c', 'init.sh'
            guest_marker, verifier = 'ecc-negative', verify
        else:
            selected_shas = CORRECTABLE_FIXTURE_SHAS
            seeder_name, seeder_file, init_file = 'ecc-correctable-seeder', 'nandsim_ecc_correctable_seed.c', 'init-correctable.sh'
            guest_marker, verifier = 'ecc-correctable', verify_correctable
        for name, expected in selected_shas.items():
            need(file_sha(FIXTURES / name) == expected, 'frozen fixture differs: ' + name)
        result['fixture_hashes'] = dict(selected_shas)
        need(file_sha(args.kernel / 'boot/vmlinuz-6.1.0-52-armmp') == KERNEL_SHA
             and file_sha(args.kernel / MODULE) == MODULE_SHA,
             'unsupported kernel/module: require exact Debian 6.1.180-1 armmp extraction')
        build = args.work / 'build'; build.mkdir()
        sources = {seeder_name + '.c': FIXTURES / seeder_file,
                   'baseline_source.c.inc': FIXTURES / 'am2_nand_window_pre_ecc_guard.c.inc',
                   'current-am2-nand-window.c': args.checkout / 'scripts/first_install/am2_nand_window.c'}
        for name, source in sources.items():
            result['source_hashes'][name] = file_sha(source)
            data = source.read_bytes()
            need(hashlib.sha256(data).hexdigest() == result['source_hashes'][name], 'source changed during staging')
            fresh(build / name, data)
        fresh(build / 'baseline_wrapper.c', BASELINE_WRAPPER.encode())
        result['baseline_wrapper_sha256'] = hashlib.sha256(BASELINE_WRAPPER.encode()).hexdigest()
        executables = {}
        for name, source in [(seeder_name, build / (seeder_name + '.c')),
                             ('baseline-am2-nand-window', build / 'baseline_wrapper.c'),
                             ('current-am2-nand-window', build / 'current-am2-nand-window.c')]:
            target = build / name
            record = run_logged([str(args.arm_cc), *FLAGS, str(source), '-o', str(target)],
                                build / (name + '.compile'), 120, 90, 2 << 30)
            result['compiler_runs'].append(record)
            need(record['returncode'] == 0 and not record['timed_out'], 'ARM compilation failed: ' + name)
            static_arm(target)
            target.chmod(0o755); executables[name] = target
        result['artifact_hashes'] = {name: file_sha(path) for name, path in executables.items()}
        archive = compose(args.donor, args.kernel, args.work / 'guest', executables, args.cpio,
                          args.work, FIXTURES / init_file, selected_shas[init_file])
        boot_kernel = args.work / 'kernel'
        shutil.copyfile(args.kernel / 'boot/vmlinuz-6.1.0-52-armmp', boot_kernel)
        boot_kernel.chmod(0o444)
        need(file_sha(boot_kernel) == KERNEL_SHA, 'unsupported copied boot kernel')
        result.update(kernel_sha256=file_sha(boot_kernel), initramfs_sha256=file_sha(archive))
        for page in ('first', 'last') if args.page == 'both' else (args.page,):
            command = [str(args.qemu), '-M', 'virt', '-accel', 'tcg', '-cpu', 'cortex-a15',
                       '-smp', '2', '-m', '1024', '-display', 'none', '-serial', 'stdio',
                       '-monitor', 'none', '-nic', 'none', '-no-reboot', '-kernel', str(boot_kernel),
                       '-initrd', str(archive), '-append', 'console=ttyAMA0 rdinit=/init '
                       'dcent_i01_guest=' + guest_marker + ' dcent_ecc_page=' + page + ' panic=-1']
            record = run_logged(command, args.work / page, 360, 300, 4 << 30)
            result['cases'].append(dict(page=page, run=record, accepted=False))
            need(record['returncode'] == 0 and not record['timed_out'], 'QEMU failed: ' + page)
            verdict = verifier(Path(record['stdout']).read_bytes(), page)
            need(verdict['accepted'] is True, 'semantic ECC verdict refused: ' + page)
            result['cases'][-1].update(accepted=True, verdict=verdict)
        result['accepted'] = (len(result['cases']) == (2 if args.page == 'both' else 1)
                              and all(case['accepted'] is True for case in result['cases']))
    except Exception as exc:
        result['errors'].append(type(exc).__name__ + ': ' + str(exc))
    finally:
        fresh(args.work / 'RESULT.json', result)
    print(json.dumps(dict(accepted=result['accepted'], result=str(args.work / 'RESULT.json'))))
    return 0 if result['accepted'] else 1


# The strict protocol gate is appended below; this driver never imports a
# session controller, private receipt or producer assertion implementation.

WINDOW, PAGE, ERASE = 2_097_152, 2_048, 131_072
PARTS = [('boot', 8 << 20), ('boot-failover', 12 << 20),
         ('fpga1', 2 << 20), ('fpga2', 2 << 20), ('uboot_env', 1 << 19),
         ('miner_cfg', 1 << 19), ('recovery', 87 << 20),
         ('firmware1', 57 << 20), ('firmware2', 57 << 20), ('factory', 30 << 20)]
BASELINE_STDOUT = b'state=captured\nwindow=fpga1\nbytes=2097152\nreboot_performed=false\n'
CURRENT_STDERR = b'am2-nand-window: NAND uncorrectable ECC; capture/readback invalid (errno=5)\n'
FOOTER = b'DCENT_ARM_GUEST_EXIT=0'


def need(value, message):
    if not value:
        raise ValueError(message)


def object_json(raw):
    need(type(raw) is bytes and 0 < len(raw) <= 32_768, 'JSON bound')

    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate JSON key')
            result[key] = value
        return result

    def nonfinite(value):
        raise ValueError('nonfinite JSON number: ' + value)

    result = json.loads(raw.decode('ascii'), object_pairs_hook=pairs, parse_constant=nonfinite)
    need(type(result) is dict, 'JSON object required')
    return result


def same(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return set(left) == set(right) and all(same(left[k], right[k]) for k in left)
    if type(left) is list:
        return len(left) == len(right) and all(same(a, b) for a, b in zip(left, right))
    return left == right


def blob(record, which):
    encoded, length, digest = (record[which + suffix] for suffix in ('_b64', '_bytes', '_sha256'))
    need(type(encoded) is str and len(encoded) <= 5_464 and type(length) is int
         and 0 <= length <= 4_096, 'PROCESS blob bound/type')
    need(type(digest) is str and len(digest) == 64 and set(digest) <= set('0123456789abcdef'),
         'PROCESS blob SHA type')
    raw = base64.b64decode(encoded, validate=True)
    need(base64.b64encode(raw).decode('ascii') == encoded, 'canonical base64')
    need(len(raw) == length and hashlib.sha256(raw).hexdigest() == digest, 'PROCESS blob bytes/SHA')
    return raw


def seed_fields(seed, page, target):
    fixed = dict(schema='AM2-QEMU-nandsim-deterministic-ECC-premise/v1', accepted=True,
                 device='/dev/mtd2', page=page, page_offset=target,
                 fresh_erased_data_bytes=WINDOW, fresh_erased_OOB_bytes=65_536,
                 normal_seed_written_bytes=WINDOW, normal_seed_verified_bytes=WINDOW,
                 raw_rewrite_bytes=PAGE, cleared_bit_positions_in_byte0=[1, 3],
                 raw_bit_errors=2, original_byte0=170, corrupted_byte0=160,
                 raw_data_exact=True, OOB_equal=True, normal_read_returned=PAGE,
                 before_failed=0, before_corrected=0, normal_data_equals_verified_raw=True,
                 hardware_or_production_qualification=False)
    need(set(seed) == set(fixed) | {'OOB_hex', 'after_failed', 'failed_delta', 'after_corrected'},
         'seeder exact keys')
    for key, value in fixed.items():
        need(same(seed[key], value), 'seeder fixed field: ' + key)
    need(type(seed['OOB_hex']) is str and len(seed['OOB_hex']) == 128
         and set(seed['OOB_hex']) <= set('0123456789abcdef'), 'seeder OOB extent')
    for key in ('after_failed', 'failed_delta', 'after_corrected'):
        need(type(seed[key]) is int and 0 <= seed[key] <= 0xffffffff, 'seeder counter: ' + key)
    need(seed['after_failed'] > 0 and seed['failed_delta'] == seed['after_failed'],
         'seeder genuine failed-counter premise')


def verify(console, page):
    need(type(page) is str and page in ('first', 'last'), 'page selector')
    need(type(console) is bytes and len(console) <= 16 * 1024**2, 'console extent')
    pieces = console.split(b'\n')
    need(not pieces[-1].startswith((b'DCENT_ECC_', b'DCENT_ARM_GUEST_EXIT=')),
         'unterminated protocol marker or footer')
    lines = [line[:-1] if line.endswith(b'\r') else line for line in pieces[:-1]]
    protocol = [(i, line) for i, line in enumerate(lines)
                if line.startswith((b'DCENT_ECC_', b'DCENT_ARM_GUEST_EXIT='))]
    need(len(protocol) == 6, 'exact six protocol lines')
    need(protocol[0][1] == b'DCENT_ECC_REGRESSION_BEGIN page=' + page.encode('ascii'), 'BEGIN/page')
    need(protocol[-1][1] == FOOTER, 'one successful guest exit')
    records, outputs = [], []
    labels = ('seeder', 'baseline', 'current')
    argvs = (['/i01/ecc-seeder', page],
             ['/i01/baseline-am2-nand-window', 'read', 'dual10', 'fpga1', '/run/ecc/baseline.capture'],
             ['/i01/current-am2-nand-window', 'read', 'dual10', 'fpga1', '/run/ecc/current.capture'])
    keys = {'label', 'argv', 'returncode', 'timed_out', 'stdout_bytes', 'stderr_bytes',
            'stdout_sha256', 'stderr_sha256', 'stdout_b64', 'stderr_b64'}
    for (_, line), label, argv, rc in zip(protocol[1:4], labels, argvs, (0, 0, 1)):
        need(line.startswith(b'DCENT_ECC_PROCESS '), 'ordered PROCESS frame')
        record = object_json(line[len(b'DCENT_ECC_PROCESS '):])
        need(set(record) == keys and same(record['label'], label) and same(record['argv'], argv)
             and same(record['returncode'], rc) and record['timed_out'] is False, 'PROCESS identity/exit')
        records.append(record)
        outputs.append((blob(record, 'stdout'), blob(record, 'stderr')))
    raw_seed, seed_error = outputs[0]
    need(not seed_error and raw_seed.endswith(b'\n') and raw_seed.count(b'\n') == 1,
         'one bounded seeder JSON line')
    seed = object_json(raw_seed)
    target = 0 if page == 'first' else WINDOW - PAGE
    seed_fields(seed, page, target)
    need(outputs[1] == (BASELINE_STDOUT, b''), 'genuine baseline capture stdout/stderr')
    need(outputs[2] == (b'', CURRENT_STDERR), 'exact current ECC refusal stdout/stderr')
    need(protocol[4][1].startswith(b'DCENT_ECC_REGRESSION_PASS '), 'ordered PASS frame')
    observed = object_json(protocol[4][1][len(b'DCENT_ECC_REGRESSION_PASS '):])
    expected = bytearray(b'\xaa' * WINDOW)
    expected[target] = 0xa0
    expected_hash = hashlib.sha256(expected).hexdigest()
    original_mtd = b'dev:    size   erasesize  name\n' + b''.join(
        ('mtd%d: %08x %08x "NAND simulator partition %d"\n' % (i, size, ERASE, i)).encode()
        for i, (_, size) in enumerate(PARTS))
    ram_cmdline = ('console=ttyAMA0 root=/dev/ram0 rootfstype=squashfs '
                   'dcent_i01_guest=ecc-negative dcent_ecc_page=' + page + '\n').encode()
    ram_mtd = b'dev:    size   erasesize  name\n' + b''.join(
        ('mtd%d: %08x %08x "%s"\n' % (i, size, ERASE, name)).encode()
        for i, (name, size) in enumerate(PARTS))
    fixed = dict(schema='AM2-QEMU-deterministic-ECC-capture-regression/v1', accepted=True,
                 page=page, page_offset=target, seed_proof=seed,
                 seeder_after_failed=seed['after_failed'], baseline_returncode=0,
                 baseline_capture_bytes=WINDOW, expected_capture_sha256=expected_hash,
                 baseline_capture_sha256=expected_hash, baseline_full_corrupted_window_verified=True,
                 current_returncode=1, current_capture_bytes=0, current_captured_state=False,
                 current_capture_valid=False, common_RAM_identity=True,
                 original_proc_mtd_sha256=hashlib.sha256(original_mtd).hexdigest(),
                 RAM_cmdline_sha256=hashlib.sha256(ram_cmdline).hexdigest(),
                 RAM_proc_mtd_sha256=hashlib.sha256(ram_mtd).hexdigest(),
                 production_or_physical_qualification=False)
    counters = {'baseline_failed_before', 'baseline_failed_after', 'current_failed_before', 'current_failed_after'}
    need(set(observed) == set(fixed) | counters, 'PASS exact keys')
    for key, value in fixed.items():
        need(same(observed[key], value), 'PASS fixed field: ' + key)
    for key in counters:
        need(type(observed[key]) is int and 0 <= observed[key] <= 0xffffffff, 'PASS counter: ' + key)
    need(observed['baseline_failed_before'] == seed['after_failed']
         and observed['baseline_failed_after'] > observed['baseline_failed_before']
         and observed['current_failed_before'] == observed['baseline_failed_after']
         and observed['current_failed_after'] > observed['current_failed_before'], 'per-helper ECC failed rise')
    return dict(accepted=True, page=page, page_offset=target, seeder=seed, processes=records,
                observation=observed, protocol_line_positions=[i for i, _ in protocol],
                capture_evidence_scope='Guest collector verifies complete baseline bytes and regular0600 single-link captures with metadata epochs. Host receives hashes rather than capture bodies, independently derives expected whole SHA, and verifies exact process output, refusal and counter chain.')


def correctable_seed_fields(seed, page, target):
    fixed = dict(schema='AM2-QEMU-nandsim-correctable-ECC-premise/v1', accepted=True,
                 device='/dev/mtd2', page=page, page_offset=target,
                 fresh_erased_data_bytes=WINDOW, fresh_erased_OOB_bytes=65_536,
                 normal_seed_written_bytes=WINDOW, normal_seed_verified_bytes=WINDOW,
                 raw_rewrite_bytes=PAGE, cleared_bit_positions_in_byte0=[1],
                 raw_bit_errors=1, original_byte0=170, corrupted_byte0=168,
                 raw_data_exact=True, OOB_equal=True, normal_read_returned=PAGE,
                 before_failed=0, after_failed=0, failed_delta=0, before_corrected=0,
                 normal_data_restored=True, hardware_or_production_qualification=False)
    need(set(seed) == set(fixed) | {'OOB_hex', 'after_corrected', 'corrected_delta'},
         'correctable seeder exact keys')
    for key, value in fixed.items():
        need(same(seed[key], value), 'correctable seeder fixed field: ' + key)
    need(type(seed['OOB_hex']) is str and len(seed['OOB_hex']) == 128
         and set(seed['OOB_hex']) <= set('0123456789abcdef'), 'correctable OOB extent')
    for key in ('after_corrected', 'corrected_delta'):
        need(type(seed[key]) is int and 0 < seed[key] <= 0xffffffff, 'correctable seeder counter: ' + key)
    need(seed['corrected_delta'] == seed['after_corrected'], 'genuine corrected-counter premise')


def verify_correctable(console, page):
    need(type(page) is str and page in ('first', 'last'), 'correctable page selector')
    need(type(console) is bytes and len(console) <= 16 * 1024**2, 'correctable console extent')
    pieces = console.split(b'\n')
    need(not pieces[-1].startswith((b'DCENT_ECC_', b'DCENT_ARM_GUEST_EXIT=')),
         'unterminated ECC protocol or footer')
    lines = [line[:-1] if line.endswith(b'\r') else line for line in pieces[:-1]]
    # Inspect the complete namespace: old-profile frames cannot be ignored.
    protocol = [(i, line) for i, line in enumerate(lines)
                if line.startswith((b'DCENT_ECC_', b'DCENT_ARM_GUEST_EXIT='))]
    need(len(protocol) == 6, 'exact six correctable protocol lines')
    need(protocol[0][1] == b'DCENT_ECC_CORRECTABLE_BEGIN page=' + page.encode('ascii'),
         'correctable BEGIN/page')
    need(protocol[-1][1] == FOOTER, 'one successful guest exit')
    records, outputs = [], []
    argvs = (['/i01/ecc-correctable-seeder', page],
             ['/i01/baseline-am2-nand-window', 'read', 'dual10', 'fpga1', '/run/ecc/baseline.capture'],
             ['/i01/current-am2-nand-window', 'read', 'dual10', 'fpga1', '/run/ecc/current.capture'])
    keys = {'label', 'argv', 'returncode', 'timed_out', 'stdout_bytes', 'stderr_bytes',
            'stdout_sha256', 'stderr_sha256', 'stdout_b64', 'stderr_b64'}
    for (_, line), label, argv in zip(protocol[1:4], ('seeder', 'baseline', 'current'), argvs):
        need(line.startswith(b'DCENT_ECC_CORRECTABLE_PROCESS '), 'ordered correctable PROCESS')
        record = object_json(line[len(b'DCENT_ECC_CORRECTABLE_PROCESS '):])
        need(set(record) == keys and same(record['label'], label) and same(record['argv'], argv)
             and same(record['returncode'], 0) and record['timed_out'] is False,
             'correctable PROCESS identity/exit')
        records.append(record)
        outputs.append((blob(record, 'stdout'), blob(record, 'stderr')))
    raw_seed, seed_error = outputs[0]
    need(not seed_error and raw_seed.endswith(b'\n') and raw_seed.count(b'\n') == 1,
         'one bounded correctable seeder JSON line')
    seed = object_json(raw_seed)
    target = 0 if page == 'first' else WINDOW - PAGE
    correctable_seed_fields(seed, page, target)
    need(outputs[1] == outputs[2] == (BASELINE_STDOUT, b''),
         'both helpers must genuinely capture corrected data without errors')
    need(protocol[4][1].startswith(b'DCENT_ECC_CORRECTABLE_PASS '), 'ordered correctable PASS')
    observed = object_json(protocol[4][1][len(b'DCENT_ECC_CORRECTABLE_PASS '):])
    expected_hash = hashlib.sha256(b'\xaa' * WINDOW).hexdigest()
    original_mtd = b'dev:    size   erasesize  name\n' + b''.join(
        ('mtd%d: %08x %08x "NAND simulator partition %d"\n' % (i, size, ERASE, i)).encode()
        for i, (_, size) in enumerate(PARTS))
    ram_cmdline = ('console=ttyAMA0 root=/dev/ram0 rootfstype=squashfs '
                   'dcent_i01_guest=ecc-correctable dcent_ecc_page=' + page + '\n').encode()
    ram_mtd = b'dev:    size   erasesize  name\n' + b''.join(
        ('mtd%d: %08x %08x "%s"\n' % (i, size, ERASE, name)).encode()
        for i, (name, size) in enumerate(PARTS))
    fixed = dict(schema='AM2-QEMU-correctable-ECC-capture-regression/v1', accepted=True,
                 page=page, page_offset=target, seed_proof=seed,
                 seeder_after_corrected=seed['after_corrected'], seeder_after_failed=0,
                 baseline_returncode=0, baseline_capture_bytes=WINDOW,
                 expected_capture_sha256=expected_hash, baseline_capture_sha256=expected_hash,
                 baseline_full_corrected_window_verified=True,
                 baseline_failed_before=0, baseline_failed_after=0,
                 current_returncode=0, current_capture_bytes=WINDOW,
                 current_capture_sha256=expected_hash, current_full_corrected_window_verified=True,
                 current_failed_before=0, current_failed_after=0, common_RAM_identity=True,
                 original_proc_mtd_sha256=hashlib.sha256(original_mtd).hexdigest(),
                 RAM_cmdline_sha256=hashlib.sha256(ram_cmdline).hexdigest(),
                 RAM_proc_mtd_sha256=hashlib.sha256(ram_mtd).hexdigest(),
                 production_or_physical_qualification=False)
    corrected = {'baseline_corrected_before', 'baseline_corrected_after',
                 'current_corrected_before', 'current_corrected_after'}
    need(set(observed) == set(fixed) | corrected, 'correctable PASS exact keys')
    for key, value in fixed.items():
        need(same(observed[key], value), 'correctable PASS fixed field: ' + key)
    for key in corrected:
        need(type(observed[key]) is int and 0 < observed[key] <= 0xffffffff,
             'correctable PASS counter: ' + key)
    need(observed['baseline_corrected_before'] == seed['after_corrected']
         and observed['baseline_corrected_after'] > observed['baseline_corrected_before']
         and observed['current_corrected_before'] == observed['baseline_corrected_after']
         and observed['current_corrected_after'] > observed['current_corrected_before'],
         'per-helper corrected-counter rise and chain')
    return dict(accepted=True, ecc_mode='correctable', page=page, page_offset=target,
                seeder=seed, processes=records, observation=observed,
                protocol_line_positions=[i for i, _ in protocol],
                capture_evidence_scope='Guest collector verifies complete restored all-AA capture bytes and file metadata; host receives whole hashes and independently derives the expected 2 MiB SHA. No separate host capture-body reread.')


if __name__ == "__main__":
    raise SystemExit(main())
