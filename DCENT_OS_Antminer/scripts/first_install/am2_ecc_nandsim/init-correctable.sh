#!/bin/sh
# Disposable QEMU fixture only. Root compiles/stages the three fixed ARM ELFs.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
set -eu
finish()
{
    rc=$?
    trap - EXIT
    printf 'DCENT_ARM_GUEST_EXIT=%s\n' "$rc"
    sync
    poweroff -f
    while :; do sleep 1; done
}
trap finish EXIT
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
mount -t tmpfs -o size=16m,mode=0755,nosuid,nodev tmpfs /run
mount -t tmpfs -o size=16m,mode=1777,nosuid,nodev tmpfs /tmp
mkdir -m 700 /run/ecc

python3 - <<'PY'
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

WINDOW, PAGE, ERASE, OOB = 2097152, 2048, 131072, 64
RUN = Path('/run/ecc')
ROOT = Path('/i01')
PARTS = [('boot', 8 << 20), ('boot-failover', 12 << 20),
         ('fpga1', 2 << 20), ('fpga2', 2 << 20), ('uboot_env', 1 << 19),
         ('miner_cfg', 1 << 19), ('recovery', 87 << 20),
         ('firmware1', 57 << 20), ('firmware2', 57 << 20), ('factory', 30 << 20)]


def need(value, message):
    if not value:
        raise RuntimeError(message)


def emit(prefix, value):
    print(prefix + json.dumps(value, sort_keys=True, separators=(',', ':'),
                              allow_nan=False), flush=True)


def bounded(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        need(stat.S_ISREG(os.fstat(fd).st_mode), 'bounded input is not regular')
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        need(len(data) <= limit, 'bounded input exceeds limit')
        return bytes(data)
    finally:
        os.close(fd)


def counters():
    result = {}
    for key, leaf in (('corrected', 'corrected_bits'), ('failed', 'ecc_failures')):
        raw = bounded('/sys/class/mtd/mtd2/' + leaf, 32)
        need(re.fullmatch(rb'(0|[1-9][0-9]*)\n', raw) is not None, 'bad ECC counter')
        value = int(raw)
        need(0 <= value <= 0xffffffff, 'ECC counter extent')
        result[key] = value
    return result


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        need(key not in value, 'duplicate JSON key')
        value[key] = item
    return value


def reject_constant(value):
    raise RuntimeError('nonfinite JSON constant: ' + value)


def run(label, argv, timeout):
    stdout_path, stderr_path = RUN / (label + '.stdout'), RUN / (label + '.stderr')
    timed_out, rc = False, None
    with stdout_path.open('xb') as out, stderr_path.open('xb') as err:
        try:
            rc = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                timeout=timeout, check=False).returncode
        except subprocess.TimeoutExpired:
            timed_out = True
    out, err = bounded(stdout_path, 4096), bounded(stderr_path, 4096)
    emit('DCENT_ECC_CORRECTABLE_PROCESS ', {
        'label': label, 'argv': argv, 'returncode': rc, 'timed_out': timed_out,
        'stdout_bytes': len(out), 'stderr_bytes': len(err),
        'stdout_sha256': hashlib.sha256(out).hexdigest(),
        'stderr_sha256': hashlib.sha256(err).hexdigest(),
        'stdout_b64': base64.b64encode(out).decode('ascii'),
        'stderr_b64': base64.b64encode(err).decode('ascii')})
    need(not timed_out, label + ' timed out')
    return rc, out, err


def make(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC |
                 os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            need(n > 0, 'fixture write made no progress')
            view = view[n:]
    finally:
        os.close(fd)


def bind(source, target):
    proc = subprocess.run(['mount', '--bind', str(source), target],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=10, check=False)
    need(proc.returncode == 0 and not proc.stdout and not proc.stderr,
         'identity bind failed: ' + target)


def capture(path, size):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
         and before.st_uid == 0 and before.st_gid == 0 and before.st_nlink == 1
         and before.st_size == size, 'capture type/mode/owner/extent')
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
              'st_size', 'st_mtime_ns', 'st_ctime_ns')
    identity = tuple(getattr(before, k) for k in fields)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(fd)
        need(tuple(getattr(opened, k) for k in fields) == identity,
             'opened capture identity differs')
        data = bytearray()
        while len(data) <= size:
            chunk = os.read(fd, min(65536, size + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        final_fd, final_path = os.fstat(fd), path.lstat()
        need(len(data) == size and
             tuple(getattr(final_fd, k) for k in fields) == identity and
             tuple(getattr(final_path, k) for k in fields) == identity,
             'capture changed or wrong extent')
        return bytes(data)
    finally:
        os.close(fd)


try:
    os.umask(0o077)
    need(os.getpid() != 1 and os.getuid() == 0 and os.geteuid() == 0,
         'guest Python must be the root child of PID1 init')
    need(os.getppid() == 1 and os.uname().release == '6.1.0-52-armmp'
         and os.uname().machine == 'armv7l', 'exact ARM guest kernel required')
    need(bounded('/proc/device-tree/compatible', 256) == b'linux,dummy-virt\0',
         'dummy-virt DT required')
    cmdline = bounded('/proc/cmdline', 4096)
    need(b'\0' not in cmdline, 'interior NUL in real cmdline')
    tokens = cmdline.split()
    markers = [t for t in tokens if t.startswith(b'dcent_i01_guest=')]
    choices = [t for t in tokens if t.startswith(b'dcent_ecc_page=')]
    need(markers == [b'dcent_i01_guest=ecc-correctable']
         and len(choices) == 1 and choices[0] in
         (b'dcent_ecc_page=first', b'dcent_ecc_page=last'), 'exact fixture tokens')
    need(not any(t.startswith(b'ubi.mtd=') for t in tokens), 'RAM boot required')
    page = choices[0].split(b'=', 1)[1].decode('ascii')
    target = 0 if page == 'first' else WINDOW - PAGE
    print('DCENT_ECC_CORRECTABLE_BEGIN page=' + page, flush=True)

    module = '/lib/modules/6.1.0-52-armmp/kernel/drivers/mtd/nand/raw/nandsim.ko'
    need(not Path('/sys/module/nandsim').exists(), 'nandsim already loaded')
    subprocess.run(['insmod', module, 'id_bytes=0x20,0xaa,0x00,0x15',
                    'overridesize=11', 'parts=64,96,16,16,4,4,696,456,456',
                    'bch=0', 'bitflips=0', 'bbt=0'], check=True, timeout=30)
    original_mtd = bounded('/proc/mtd', 4096)
    lines = original_mtd.splitlines()
    need(len(lines) == 11 and lines[0] == b'dev:    size   erasesize  name',
         'original simulator partition roster')
    for i, (_, size) in enumerate(PARTS):
        expected = ('mtd%d: %08x %08x "NAND simulator partition %d"' %
                    (i, size, ERASE, i)).encode()
        need(lines[i + 1] == expected, 'original simulator map differs')
        need(bounded('/sys/class/mtd/mtd%d/name' % i, 128) ==
             ('NAND simulator partition %d\n' % i).encode(), 'original name differs')

    rc, raw_seed, err = run('seeder', [str(ROOT / 'ecc-correctable-seeder'), page], 90)
    need(rc == 0 and not err and raw_seed.endswith(b'\n') and raw_seed.count(b'\n') == 1,
         'seeder failed or malformed output')
    seed = json.loads(raw_seed, object_pairs_hook=unique_object,
                      parse_constant=reject_constant)
    fixed = {'schema': 'AM2-QEMU-nandsim-correctable-ECC-premise/v1',
             'accepted': True, 'device': '/dev/mtd2', 'page': page,
             'page_offset': target, 'fresh_erased_data_bytes': WINDOW,
             'fresh_erased_OOB_bytes': (WINDOW // PAGE) * OOB,
             'normal_seed_written_bytes': WINDOW, 'normal_seed_verified_bytes': WINDOW,
             'raw_rewrite_bytes': PAGE, 'cleared_bit_positions_in_byte0': [1],
             'raw_bit_errors': 1, 'original_byte0': 170, 'corrupted_byte0': 168,
             'raw_data_exact': True, 'OOB_equal': True, 'normal_read_returned': PAGE,
             'before_failed': 0, 'after_failed': 0, 'failed_delta': 0,
             'before_corrected': 0, 'normal_data_restored': True,
             'hardware_or_production_qualification': False}
    need(type(seed) is dict and set(seed) == set(fixed) |
         {'OOB_hex', 'after_corrected', 'corrected_delta'}, 'seeder keys')
    for key, value in fixed.items():
        need(type(seed[key]) is type(value) and seed[key] == value, 'seeder field: ' + key)
    need(all(type(n) is int for n in seed['cleared_bit_positions_in_byte0']),
         'seeder bit positions must be integers')
    need(type(seed['OOB_hex']) is str and
         re.fullmatch('[0-9a-f]{128}', seed['OOB_hex']) is not None, 'seeder OOB extent')
    need(all(type(seed[k]) is int and 0 < seed[k] <= 0xffffffff
             for k in ('after_corrected', 'corrected_delta')), 'seeder corrected counter types')
    need(seed['corrected_delta'] == seed['after_corrected'], 'seeder corrected-counter premise')
    seeder_after = counters()
    need(seeder_after == {'corrected': seed['after_corrected'], 'failed': 0},
         'seeder live counters differ')

    # Only now mask names/proc for the unchanged helpers' shared RAM admission.
    fixture = RUN / 'identity'
    fixture.mkdir(mode=0o700)
    ram_cmdline = ('console=ttyAMA0 root=/dev/ram0 rootfstype=squashfs '
                   'dcent_i01_guest=ecc-correctable dcent_ecc_page=' + page + '\n').encode()
    proc_mtd = b'dev:    size   erasesize  name\n' + b''.join(
        ('mtd%d: %08x %08x "%s"\n' % (i, size, ERASE, name)).encode()
        for i, (name, size) in enumerate(PARTS))
    make(fixture / 'cmdline', ram_cmdline)
    make(fixture / 'proc-mtd', proc_mtd)
    for i, (name, _) in enumerate(PARTS):
        make(fixture / ('name%d' % i), (name + '\n').encode())
    bind(fixture / 'cmdline', '/proc/cmdline')
    bind(fixture / 'proc-mtd', '/proc/mtd')
    for i in range(len(PARTS)):
        bind(fixture / ('name%d' % i), '/sys/class/mtd/mtd%d/name' % i)

    expected = b'\xaa' * WINDOW
    expected_hash = hashlib.sha256(expected).hexdigest()
    baseline_path, current_path = RUN / 'baseline.capture', RUN / 'current.capture'
    baseline_before = counters()
    rc_old, out_old, err_old = run('baseline', [str(ROOT / 'baseline-am2-nand-window'),
                                  'read', 'dual10', 'fpga1', str(baseline_path)], 60)
    baseline_after = counters()
    need(rc_old == 0 and not err_old and out_old ==
         b'state=captured\nwindow=fpga1\nbytes=2097152\nreboot_performed=false\n',
         'baseline did not genuinely capture corrected data')
    old_data = capture(baseline_path, WINDOW)
    need(old_data == expected and hashlib.sha256(old_data).hexdigest() == expected_hash,
         'baseline full restored window differs')
    need(baseline_before == seeder_after and baseline_after['failed'] == 0
         and baseline_after['corrected'] > baseline_before['corrected'],
         'baseline correctable-only ECC observation missing')

    current_before = counters()
    rc_new, out_new, err_new = run('current', [str(ROOT / 'current-am2-nand-window'),
                                  'read', 'dual10', 'fpga1', str(current_path)], 60)
    current_after = counters()
    need(rc_new == 0 and not err_new and out_new ==
         b'state=captured\nwindow=fpga1\nbytes=2097152\nreboot_performed=false\n',
         'current helper did not accept corrected data')
    new_data = capture(current_path, WINDOW)
    need(new_data == expected and hashlib.sha256(new_data).hexdigest() == expected_hash,
         'current full restored window differs')
    need(current_before == baseline_after and current_after['failed'] == 0
         and current_after['corrected'] > current_before['corrected'],
         'current correctable-only ECC observation missing')
    emit('DCENT_ECC_CORRECTABLE_PASS ', {
        'schema': 'AM2-QEMU-correctable-ECC-capture-regression/v1', 'accepted': True,
        'page': page, 'page_offset': target, 'seed_proof': seed,
        'seeder_after_corrected': seeder_after['corrected'],
        'seeder_after_failed': seeder_after['failed'],
        'baseline_returncode': rc_old, 'baseline_capture_bytes': len(old_data),
        'expected_capture_sha256': expected_hash,
        'baseline_capture_sha256': hashlib.sha256(old_data).hexdigest(),
        'baseline_full_corrected_window_verified': True,
        'baseline_corrected_before': baseline_before['corrected'],
        'baseline_corrected_after': baseline_after['corrected'],
        'baseline_failed_before': baseline_before['failed'],
        'baseline_failed_after': baseline_after['failed'],
        'current_returncode': rc_new, 'current_capture_bytes': len(new_data),
        'current_capture_sha256': hashlib.sha256(new_data).hexdigest(),
        'current_full_corrected_window_verified': True,
        'current_corrected_before': current_before['corrected'],
        'current_corrected_after': current_after['corrected'],
        'current_failed_before': current_before['failed'],
        'current_failed_after': current_after['failed'],
        'common_RAM_identity': True, 'original_proc_mtd_sha256': hashlib.sha256(original_mtd).hexdigest(),
        'RAM_cmdline_sha256': hashlib.sha256(ram_cmdline).hexdigest(),
        'RAM_proc_mtd_sha256': hashlib.sha256(proc_mtd).hexdigest(),
        'production_or_physical_qualification': False})

except Exception as exc:
    emit('DCENT_ECC_CORRECTABLE_REFUSAL ', {'accepted': False, 'error_type': type(exc).__name__,
                                        'error': str(exc)[:2048]})
    sys.exit(1)
PY
