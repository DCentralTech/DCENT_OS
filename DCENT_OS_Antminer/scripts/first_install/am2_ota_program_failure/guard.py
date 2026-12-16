#!/usr/bin/env python3
"""Distinct ARM NAND program-error fixture; never a generic replay admission.

Root stages this only in a disposable guest. The production updater and writer
are unchanged. The offline override records their real calls, including FD9.
"""
import base64
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import binascii

RUN = Path('/run/am2-program-failure')
INPUTS = Path('/i01/program-failure-inputs.json')
MARKER = b'dcent_i01_guest=native-ota-program-failure'
MODULE = Path('/lib/modules/6.1.0-52-armmp/kernel/drivers/mtd/nand/raw/nandsim.ko')
MODULE_SHA = 'bd0948aff33b9471ae8c22fc49f4d7405b133795e700191ab51db5b5437003e5'
FPGA_SHA = '4e2f7a0bb5d65b8f7ad43bea1290c8646c5f7b49321c768418bdfdc9e04afe22'
PAGE, ERASE = 2048, 131072
PARTS = [('boot', 8 << 20), ('boot-failover', 12 << 20), ('fpga1', 2 << 20),
         ('fpga2', 2 << 20), ('uboot_env', 1 << 19), ('miner_cfg', 1 << 19),
         ('recovery', 87 << 20), ('firmware1', 57 << 20), ('firmware2', 57 << 20), ('factory', 30 << 20)]
PROTECTED = (0, 1, 2, 4, 5, 6, 9)
RAM = b'console=ttyAMA0 root=/dev/ram0 rootfstype=squashfs ' + MARKER + b'\n'
NATIVE1 = ('console=ttyAMA0 ubi.mtd=7 dcent.fpga_load_completed=1 dcent.fpga_sha256='
           + FPGA_SHA + ' ' + MARKER.decode() + '\n').encode()
WRITE_ERROR = b'am2-nand-window: bounded write failed (errno=5)\n'
KERNEL_ERROR = '[nandsim] warning: simulating write failure in page 11264'
BASE_PATH = '/i01/bin:/usr/sbin:/usr/bin:/sbin:/bin'
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
          'st_size', 'st_mtime_ns', 'st_ctime_ns')


def need(value, message):
    if not value:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def regular(path, limit, one_link=True):
    path = Path(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and (not one_link or before.st_nlink == 1) and 0 <= before.st_size <= limit,
         'bounded nonlinked regular file required: ' + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        need(all(getattr(os.fstat(fd), k) == getattr(before, k) for k in FIELDS), 'opened file changed')
        data = bytearray()
        while len(data) < before.st_size:
            chunk = os.read(fd, min(65536, before.st_size - len(data)))
            need(bool(chunk), 'short regular read')
            data.extend(chunk)
        need(not os.read(fd, 1), 'regular file grew')
        need(all(getattr(os.fstat(fd), k) == getattr(before, k) == getattr(path.lstat(), k)
                 for k in FIELDS), 'regular epoch changed')
        return bytes(data)
    finally:
        os.close(fd)


def kernel_bytes(path, limit):
    """Proc/sysfs sizes are not their generated content length."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        need(stat.S_ISREG(os.fstat(fd).st_mode), 'regular kernel attribute required')
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        need(len(data) <= limit, 'kernel attribute exceeds bound')
        return bytes(data)
    finally:
        os.close(fd)


def fresh(path, data, mode=0o600):
    if type(data) is not bytes:
        data = (json.dumps(data, sort_keys=True, allow_nan=False) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            need(n > 0, 'short file write')
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)


def object_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate JSON key')
            result[key] = value
        return result
    def nonfinite(value):
        raise RuntimeError('nonfinite JSON number: ' + value)
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)
    need(type(value) is dict, 'JSON object required')
    return value


def inputs():
    value = object_json(regular(INPUTS, 16384))
    need(set(value) == {'schema', 'files'} and value['schema'] == 'AM2-OTA-program-failure-inputs/v1',
         'explicit program-failure input binding required')
    fixed = {'helper': '/usr/libexec/dcentos/am2-nand-window', 'updater': '/i01/sysupgrade',
             'participant': '/usr/libexec/dcentos/am2-native-ota.sh',
             'ota_tool': '/usr/libexec/dcentos/am2_ota_boot.py',
             'package': '/i01/native-ota.tar', 'fit': '/i01/am2-fabric.itb'}
    need(set(value['files']) == set(fixed) | {'fw_setenv', 'fw_printenv'}, 'exact input roles')
    for role, item in value['files'].items():
        need(set(item) == {'path', 'sha256'}, 'input role fields')
        path = Path(item['path'])
        need(path.is_absolute() and '..' not in path.parts, 'absolute input path')
        if role in fixed:
            need(str(path) == fixed[role], 'fixed input path: ' + role)
        else:
            need(str(path).startswith('/usr/') and path.name == role, 'real fw_env alias path')
        # Resolve for byte verification only. Execution retains the original
        # fw_setenv/fw_printenv alias and therefore its multi-call argv[0].
        body = regular(path.resolve(strict=True), 128 << 20, one_link=False)
        need(type(item['sha256']) is str and re.fullmatch('[0-9a-f]{64}', item['sha256'])
             and digest(body) == item['sha256'], 'input bytes differ: ' + role)
    need(digest(regular(MODULE, 4 << 20)) == MODULE_SHA, 'known nandsim module required')
    return value['files']


def text(path, limit=256):
    return kernel_bytes(Path(path), limit).decode('ascii')


def profile(masked):
    need(os.geteuid() == os.getuid() == 0 and os.uname().release == '6.1.0-52-armmp'
         and os.uname().machine == 'armv7l', 'exact root ARM6.1 guest required')
    need(kernel_bytes(Path('/proc/device-tree/compatible'), 256) == b'linux,dummy-virt\0', 'dummy-virt required')
    cmdline = kernel_bytes(Path('/proc/cmdline'), 4096)
    need([v for v in cmdline.split() if v.startswith(b'dcent_i01_guest=')] == [MARKER], 'distinct guest marker')
    if masked:
        need(cmdline == NATIVE1, 'exact source native-slot1 profile required')
    else:
        need(not any(v.startswith(b'ubi.mtd=') for v in cmdline.split()), 'fresh RAM fixture required')
    parameters = Path('/sys/module/nandsim/parameters')
    need(text(parameters / 'weakpages').strip() == '11264:0', 'only first FPGA2 program fault admitted')
    for name in ('cache_file', 'weakblocks', 'gravepages', 'badblocks'):
        need(text(parameters / name).strip() in ('', '(null)'), 'additional simulator state: ' + name)
    for name in ('bitflips', 'bch', 'bbt'):
        need(text(parameters / name).strip() == '0', 'unexpected simulator ECC/fault mode: ' + name)
    expected = b'dev:    size   erasesize  name\n'
    for i, (name, size) in enumerate(PARTS):
        wanted = name if masked else 'NAND simulator partition %d' % i
        expected += ('mtd%d: %08x %08x "%s"\n' % (i, size, ERASE, wanted)).encode()
        root = Path('/sys/class/mtd/mtd%d' % i)
        need(text(root / 'name') == wanted + '\n', 'exact MTD name')
        for field, number in (('size', size), ('erasesize', ERASE), ('writesize', PAGE), ('oobsize', 64)):
            need(text(root / field).strip() == str(number), 'exact MTD geometry')
        node = Path('/dev/mtd%d' % i).lstat()
        major, minor = map(int, text(root / 'dev').strip().split(':'))
        need(stat.S_ISCHR(node.st_mode) and node.st_rdev == os.makedev(major, minor), 'real simulated MTD node')
    need(kernel_bytes(Path('/proc/mtd'), 4096) == expected, 'exclusive exact MTD roster')
    need(sum(size for _, size in PARTS[:3]) // PAGE == 11264, 'global fault-page mapping')


def device_bytes(path, size, expected_dev):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        need(stat.S_ISCHR(st.st_mode) and st.st_rdev == expected_dev, 'read device identity')
        data = bytearray()
        while len(data) < size:
            chunk = os.read(fd, min(65536, size - len(data)))
            need(bool(chunk), 'short device read')
            data.extend(chunk)
        need(os.fstat(fd).st_rdev == st.st_rdev == Path(path).lstat().st_rdev, 'device changed')
        return bytes(data)
    finally:
        os.close(fd)


def mtd(index):
    major, minor = map(int, text('/sys/class/mtd/mtd%d/dev' % index).strip().split(':'))
    return device_bytes('/dev/mtd%d' % index, PARTS[index][1], os.makedev(major, minor))


def device_sha(path, size, expected_dev):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISCHR(before.st_mode) and before.st_rdev == expected_dev, 'streamed device identity')
        remaining, result = size, hashlib.sha256()
        while remaining:
            data = os.read(fd, min(65536, remaining))
            need(bool(data), 'short streamed device read')
            result.update(data); remaining -= len(data)
        need(os.fstat(fd).st_rdev == before.st_rdev == Path(path).lstat().st_rdev, 'streamed device changed')
        return result.hexdigest()
    finally:
        os.close(fd)


def mtd_sha(index):
    major, minor = map(int, text('/sys/class/mtd/mtd%d/dev' % index).strip().split(':'))
    return device_sha('/dev/mtd%d' % index, PARTS[index][1], os.makedev(major, minor))


def inherited_fds():
    try:
        os.fstat(9)
    except OSError as error:
        need(error.errno == errno.EBADF, 'cannot inspect inherited FD9')
        return ()
    return (9,)


def run_process(label, argv, env=None, timeout=540):
    out, err = RUN / (label + '.stdout'), RUN / (label + '.stderr')
    with out.open('xb') as stdout, err.open('xb') as stderr:
        process = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                 env=env, timeout=timeout, check=False, pass_fds=FORWARD_FDS)
    stdout, stderr = regular(out, 1 << 20), regular(err, 1 << 20)
    record = dict(label=label, argv=argv, returncode=process.returncode,
                  inherited_FD9=bool(FORWARD_FDS), forwarded_FDs=list(FORWARD_FDS))
    for name, data in (('stdout', stdout), ('stderr', stderr)):
        record[name + '_bytes'] = len(data)
        record[name + '_sha256'] = digest(data)
        record[name + '_b64'] = base64.b64encode(data).decode('ascii')
    return record, stdout, stderr


def event(record):
    data = (json.dumps(record, sort_keys=True, allow_nan=False) + '\n').encode()
    need(len(data) <= 65536, 'proxy event bound')
    fd = os.open(RUN / 'events.jsonl', os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        need(os.write(fd, data) == len(data), 'short event append')
        os.fsync(fd)
    finally:
        os.close(fd)


def failure_diagnostics():
    """Bounded failure evidence only; never an additional success stage."""
    evidence = dict(schema='AM2-OTA-program-failure-diagnostics/v1', accepted=False, files={})
    selected = ('kind', 'helper_argv', 'fw_argv', 'config_kind', 'returncode',
                'inherited_FD9', 'forwarded_FDs', 'stdout_bytes', 'stdout_sha256',
                'stderr_bytes', 'stderr_sha256')
    for name in ('events.jsonl', 'updater.stdout', 'updater.stderr'):
        try:
            raw = regular(RUN / name, 1 << 20)
            sample = raw[-32768:]
            item = dict(bytes=len(raw), sha256=digest(raw), sample_offset=len(raw) - len(sample),
                        sample_b64=base64.b64encode(sample).decode('ascii'))
            evidence['files'][name] = item
            if name == 'events.jsonl':
                lines = raw.splitlines()
                item['event_line_count'] = len(lines)
                parsed = []
                for line in lines[:8]:
                    try:
                        value = object_json(line)
                        summary = {key: value[key] for key in selected if key in value}
                        encoded = json.dumps(summary, sort_keys=True, allow_nan=False).encode()
                        if len(encoded) > 8192:
                            summary = dict(oversize_summary=True, bytes=len(encoded), sha256=digest(encoded))
                    except Exception as error:
                        summary = dict(error_type=type(error).__name__, error=str(error)[:1024])
                    parsed.append(summary)
                item['parsed_events'] = parsed
                item['parsed_events_truncated'] = len(lines) > len(parsed)
        except Exception as error:
            evidence['files'][name] = dict(error_type=type(error).__name__, error=str(error)[:1024])
    print('AM2_OTA_PROGRAM_FAILURE_DIAGNOSTICS ' + json.dumps(evidence, sort_keys=True, allow_nan=False), flush=True)


def proxy(kind, argv):
    profile(True)
    files = inputs()
    number = len(regular(RUN / 'events.jsonl', 1 << 20).splitlines()) if (RUN / 'events.jsonl').exists() else 0
    if kind == 'helper':
        need(argv == ['check', 'dual10', 'fpga2'] or
             (len(argv) == 4 and argv[:3] in (['read', 'dual10', 'fpga1'], ['write', 'dual10', 'fpga2'])),
             'unexpected helper call in negative fixture')
        payload = None
        if argv[0] == 'write':
            payload = regular(Path(argv[3]), 2 << 20)
            need(digest(payload) == files['fit']['sha256'], 'planned FIT differs')
        record, out, err = run_process('helper-%d' % number, [files['helper']['path'], *argv], timeout=120)
        record.update(kind='helper', helper_argv=argv)
        if payload is not None:
            record['payload_sha256'] = digest(payload)
            record['payload_first_page_b64'] = base64.b64encode(payload[:PAGE]).decode('ascii')
    else:
        need(kind == 'fw_setenv', 'proxy role')
        category = 'real-or-unknown-environment'
        if len(argv) == 4 and argv[0] == '-c' and argv[2] == '--script':
            config = Path(argv[1])
            lines = regular(config, 4096).decode('ascii').splitlines()
            fields = [line.split() for line in lines]
            if len(fields) == 2 and all(len(row) == 4 for row in fields):
                target = Path(fields[0][0])
                if (target == config.parent / 'env' and Path(argv[3]) == config.parent / 'change'
                        and fields == [[str(target), '0x0', '0x1000', '0x1000'],
                                       [str(target), '0x1000', '0x1000', '0x1000']]
                        and len(regular(target, 8192)) == 8192):
                    category = 'ordinary-file-ABI-probe'
        record, out, err = run_process('fw-setenv-%d' % number, [files['fw_setenv']['path'], *argv], timeout=30)
        record.update(kind='fw_setenv', fw_argv=argv, config_kind=category)
    event(record)
    sys.stdout.buffer.write(out); sys.stdout.buffer.flush()
    sys.stderr.buffer.write(err); sys.stderr.buffer.flush()
    return record['returncode'] if 0 <= record['returncode'] <= 255 else 1


def snapshot(label, files):
    profile(True)
    raw_env = mtd(4)
    copies = []
    for offset in (0, ERASE):
        record = raw_env[offset:offset + ERASE]
        stored = struct.unpack_from('<I', record)[0]
        need(binascii.crc32(record[5:]) & 0xffffffff == stored, 'redundant environment CRC')
        end = record.find(b'\0\0', 5)
        need(end > 5, 'complete redundant environment termination')
        keys = {}
        for entry in record[5:end].split(b'\0'):
            need(b'=' in entry, 'complete environment key/value entry')
            key, value = entry.split(b'=', 1)
            name = key.decode('ascii', 'strict')
            need(bool(name) and name not in keys, 'unique nonempty environment key')
            # Latin-1 is a reversible byte mapping, including any non-ASCII
            # values. Copies may contain different historical payloads.
            keys[name] = value.decode('latin-1')
        need(keys.get('firmware') == '1', 'each redundant copy must retain old slot1')
        copies.append(dict(crc32=stored, flag=record[4], keys=keys))
    process, out, err = run_process(label + '-environment', [files['fw_printenv']['path'], '-c', '/etc/fw_env.config'], timeout=30)
    need(process['returncode'] == 0 and not err, 'complete warning-free environment read')
    need(out.splitlines().count(b'firmware=1') == 1, 'old slot selection required')
    expected = RUN / (label + '.environment')
    fresh(expected, out)
    proof, checked, errors = run_process(label + '-CRC', [files['helper']['path'], 'verify-env', 'dual10'], timeout=60)
    expected_proof = ('state=redundant_environment_verified\ncopy0_flag=%d\ncopy1_flag=%d\n'
                      % (copies[0]['flag'], copies[1]['flag'])).encode()
    need(proof['returncode'] == 0 and checked == expected_proof and not errors,
         'real helper must verify both CRC-valid copies and their recorded flags')
    protected = {'mtd%d' % i: mtd_sha(i) for i in PROTECTED}
    need(protected['mtd4'] == digest(raw_env), 'raw environment snapshot must be coherent')
    active = {}
    for i in (0, 1):
        root = Path('/sys/class/ubi/ubi0_%d' % i)
        size = int(text(root / 'data_bytes').strip())
        need(0 < size <= 64 << 20, 'active logical volume extent')
        major, minor = map(int, text(root / 'dev').strip().split(':'))
        active['ubi0_%d' % i] = dict(bytes=size, sha256=device_sha('/dev/ubi0_%d' % i, size, os.makedev(major, minor)))
    return dict(protected_raw_sha256=protected, active_payload_volumes=active,
                environment_sha256=digest(raw_env), environment_bytes=len(raw_env),
                environment_copies=copies, environment_text_sha256=digest(out),
                environment_text_bytes=len(out), environment_verifier=proof,
                inactive_fpga_sha256=digest(mtd(3)))


def kernel_since(fd):
    records, total = [], 0
    while True:
        try:
            data = os.read(fd, 8192)
        except BlockingIOError:
            break
        need(bool(data), 'unexpected kmsg EOF')
        total += len(data); need(total <= 262144, 'kernel witness bound/overrun')
        header, message = data.split(b';', 1)
        fields = header.split(b',')
        need(len(fields) >= 3 and fields[1].isdigit(), 'kernel record header')
        records.append(dict(sequence=int(fields[1]), message=message.decode('utf-8', 'strict').rstrip('\n')))
    return records


def run_case():
    profile(True)
    files = inputs()
    admission, _, _ = run_process('package-admission', ['sh', files['updater']['path'], '-T', '--stop-miner', files['package']['path']])
    need(admission['returncode'] == 0, 'genuine signed package admission must pass')
    before = snapshot('before', files)
    need(not Path('/data/dcent/ota-native').exists(), 'fresh fixture must have no prior OTA success custody')
    erased = mtd(3)
    need(erased == b'\xff' * (2 << 20), 'inactive FPGA2 must have no setup program')
    need(digest(erased) == before['inactive_fpga_sha256'], 'inactive before snapshot must agree')
    binaries = RUN / 'bin'; binaries.mkdir(mode=0o700)
    guard = '/i01/am2_ota_program_failure_guard.py'
    fresh(binaries / 'helper', ('#!/bin/sh\nexec python3 ' + guard + ' proxy-helper "$@"\n').encode(), 0o700)
    fresh(binaries / 'fw_setenv', ('#!/bin/sh\nexec python3 ' + guard + ' proxy-env "$@"\n').encode(), 0o700)
    env = dict(os.environ)
    env['PATH'] = str(binaries) + ':' + BASE_PATH
    env['DCENT_SYSUPGRADE_AM2_OTA_WRITER'] = str(binaries / 'helper')
    need(env.get('DCENT_SYSUPGRADE_OFFLINE_HARNESS') == '1', 'explicit offline fixture required')
    kmsg = os.open('/dev/kmsg', os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        os.lseek(kmsg, 0, os.SEEK_END)
        updater, out, err = run_process('updater', ['sh', files['updater']['path'], '-f', files['package']['path']], env)
        messages = kernel_since(kmsg)
    finally:
        os.close(kmsg)
    need(updater['returncode'] == 1, 'actual updater must fail with exit1')
    events = [object_json(line) for line in regular(RUN / 'events.jsonl', 1 << 20).splitlines()]
    need(len(events) == 4, 'exactly four actual proxy events required')
    need(all(type(item.get('inherited_FD9')) is bool and type(item.get('forwarded_FDs')) is list
             and all(type(fd) is int for fd in item['forwarded_FDs'])
             and item['forwarded_FDs'] == ([9] if item['inherited_FD9'] else []) for item in events),
         'proxy FD9 presence must be recorded truthfully and forwarded whenever present')
    helpers = [item for item in events if item['kind'] == 'helper']
    need(len(helpers) == 3 and [item['helper_argv'][:3] for item in helpers] ==
         [['check', 'dual10', 'fpga2'], ['read', 'dual10', 'fpga1'], ['write', 'dual10', 'fpga2']], 'actual helper sequence')
    need([item['returncode'] for item in helpers] == [0, 0, 1], 'actual helper exit sequence')
    need(base64.b64decode(helpers[0]['stderr_b64'], validate=True) == b'' and
         base64.b64decode(helpers[1]['stderr_b64'], validate=True) == b'', 'successful preparation helpers must be warning-free')
    need(base64.b64decode(helpers[1]['stdout_b64'], validate=True) ==
         b'state=captured\nwindow=fpga1\nbytes=2097152\nreboot_performed=false\n', 'real active FPGA capture required')
    failed = helpers[-1]
    need(base64.b64decode(failed['stdout_b64'], validate=True) == b'' and
         base64.b64decode(failed['stderr_b64'], validate=True) == WRITE_ERROR, 'genuine program EIO diagnostic')
    probes = [item for item in events if item['kind'] == 'fw_setenv']
    need(len(probes) == 1 and probes[0]['config_kind'] == 'ordinary-file-ABI-probe'
         and probes[0]['returncode'] == 0, 'only the real ordinary-file fw_env capability probe is allowed')
    need(probes[0]['stderr_bytes'] == 0, 'warning-free ordinary-file ABI probe')
    failures = [item for item in messages if 'simulating write failure' in item['message']]
    need(len(failures) == 1 and failures[0]['message'] == KERNEL_ERROR, 'matching global-page program event')
    need(out.splitlines().count(b'Error: inactive FPGA write/readback or complete boot rollback custody failed.') == 1
         and out.splitlines().count(b'  U-Boot env NOT flipped; firmware still points at active firmware=1.') == 1,
         'specific preflip failure path required')
    need(out.splitlines().count(b'  Pre-flip readback verified; U-Boot env still points at firmware=1') == 1,
         'real inactive UBI payload readback must precede FPGA program')
    need(not any(token in out + err for token in (b'state=readback_verified', b'Update complete!',
         b'U-Boot env updated:', b'AM2_NATIVE_ARM_OTA_WRITE_NANDSIM_OK', b'AM2_NATIVE_ARM_UPDATE_BOOT_OBSERVATION_NANDSIM_OK')),
         'successful update/commit marker is forbidden')
    after = snapshot('after', files)
    for key in ('protected_raw_sha256', 'active_payload_volumes', 'environment_sha256',
                'environment_bytes', 'environment_copies', 'environment_text_sha256', 'environment_text_bytes'):
        need(before[key] == after[key], 'protected state changed: ' + key)
    payload = regular(Path(files['fit']['path']), 2 << 20)
    need(len(payload) >= PAGE and payload[:PAGE] != b'\xff' * PAGE, 'real programmed FIT prefix required')
    expected = payload[:PAGE] + b'\xff' * ((2 << 20) - PAGE)
    observed = mtd(3)
    need(observed == expected and digest(observed) != before['inactive_fpga_sha256'],
         'must observe the programmed first page and erased tail despite EIO')
    need(digest(observed) == after['inactive_fpga_sha256'], 'post-failure inactive snapshot must agree')
    need(not Path('/data/dcent/ota-native').exists(), 'failed fabric must not publish successful rollback custody')
    inputs()
    result = dict(schema='AM2-OTA-NAND-program-failure/v1', accepted=True, weakpages='11264:0',
                  global_page=11264, partition='mtd3', partition_offset=0,
                  package_admission=admission, updater=updater, proxy_events=events,
                  kernel_program_failure=failures[0], before=before, after=after,
                  inactive_first_page_equals_payload=True, inactive_modified=True,
                  inactive_image_valid=False, real_environment_commit_attempts=0,
                  power_loss=False, physical_or_vendor_MTD_qualification=False)
    fresh(RUN / 'RESULT.json', result)
    print('AM2_OTA_PROGRAM_FAILURE_PASS ' + json.dumps(result, sort_keys=True, allow_nan=False), flush=True)


def main():
    need(len(sys.argv) >= 2, 'explicit fixture action required')
    action = sys.argv[1]
    if action == 'premise':
        need(len(sys.argv) == 2 and not RUN.exists(), 'fresh fixture state required')
        profile(False); inputs()
        RUN.mkdir(mode=0o700)
        fresh(RUN / 'cmdline-ram', RAM); fresh(RUN / 'cmdline-native1', NATIVE1)
        proof = dict(schema='AM2-OTA-program-failure-premise/v1', accepted=True,
                     weakpages='11264:0', global_page=11264, partition='mtd3', offset=0)
        fresh(RUN / 'premise.json', proof)
        print('AM2_OTA_PROGRAM_FAILURE_PREMISE ' + json.dumps(proof, sort_keys=True), flush=True)
        return 0
    need(RUN.is_dir() and object_json(regular(RUN / 'premise.json', 4096))['accepted'] is True,
         'original unmasked premise must precede the transaction')
    if action == 'run':
        need(len(sys.argv) == 2, 'run arguments'); run_case(); return 0
    if action in ('proxy-helper', 'proxy-env'):
        return proxy('helper' if action == 'proxy-helper' else 'fw_setenv', sys.argv[2:])
    raise RuntimeError('unknown fixture action')


if __name__ == '__main__':
    # Capture only the descriptor inherited at interpreter entry, before any
    # collector-created file could happen to occupy descriptor9.
    FORWARD_FDS = inherited_fds()
    try:
        raise SystemExit(main())
    except Exception as error:
        try:
            failure_diagnostics()
        except Exception:
            pass  # Diagnostic failure must never replace or qualify the refusal.
        print('AM2_OTA_PROGRAM_FAILURE_REFUSAL ' + json.dumps(
            dict(accepted=False, error_type=type(error).__name__, error=str(error)), sort_keys=True), flush=True)
        raise SystemExit(1)
