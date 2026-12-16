# SPDX-License-Identifier: GPL-3.0-only
"""New scoped-completion seams: real independent OFD contenders and record I/O.

Root alone runs these explicitly selected new cases with synthetic runtime,
device identity and isolated helper boundary. No closed suite is replayed;
no device, key, real capture helper, capsule or installer is invoked.
"""
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
from types import SimpleNamespace

import pytest

TOOLBOX = Path(os.environ["DCENT_BB_SCOPE_TOOLBOX_SRC"])
OWNER = Path(os.environ["DCENT_BB_SCOPE_OWNER_SOURCE"])

BAD = [1 if i in (0, 17, 400) else 0 for i in range(768)]
PHYSICAL = [i for i, state in enumerate(BAD) if state == 0][:256]


def expected_body_sha():
    digest = hashlib.sha256()
    for physical in PHYSICAL:
        digest.update(bytes([physical & 255]) * 131072)
    return digest.hexdigest()


def helper_source(mode, coordinator):
    # Literal authored bytes; no board/vendor fixture or cryptographic authority.
    return ("#!" + sys.executable + " -I\n" + r'''
import sys
sys.dont_write_bytecode=True
if not sys.flags.isolated or not sys.flags.no_user_site:raise SystemExit(69)
import fcntl,json,os,time
MODE=MODE_LITERAL
COORDINATOR=COORDINATOR_LITERAL
if len(sys.argv)!=5 or sys.argv[1]!='--source-fd' or sys.argv[3]!='--output-fd':raise SystemExit(64)
source=int(sys.argv[2]);output=int(sys.argv[4])
if source<3 or output<3 or source==output:raise SystemExit(65)
if fcntl.fcntl(source,fcntl.F_GETFL)&os.O_ACCMODE!=os.O_RDONLY:raise SystemExit(66)
leases=[]
for number in range(3,256):
 try:
  if os.readlink('/proc/self/fd/'+str(number))==COORDINATOR:leases.append(number)
 except OSError:pass
if len(leases)!=1 or leases[0] in (source,output):raise SystemExit(67)
if MODE=='timeout':time.sleep(600)
bad=[1 if i in (0,17,400) else 0 for i in range(768)]
selected=[i for i,v in enumerate(bad) if not v][:256]
for logical,physical in enumerate(selected):
 data=bytes([physical&255])*131072;at=logical*131072
 while data:
  wrote=os.pwrite(output,data,at)
  if wrote<=0:raise SystemExit(68)
  data=data[wrote:];at+=wrote
result=dict(schema='dcentos.bbctrl-mapped-capture-helper/v1',capture_returncode=0,complete_candidate=1,core_result=0,captured_pages=16384,corrected_bits_before=0,corrected_bits_after=3,bad_map=bad,final_map=list(bad),physical_blocks=selected,nand_write_authorized=False,durable_backup=False,reboot_performed=False)
if MODE=='map-drift':result['final_map'][700]=1
if MODE=='bool-complete':result['complete_candidate']=True
if MODE=='partial-json':sys.stdout.write('{');raise SystemExit(0)
if MODE=='stderr':print('AUTHORED helper error',file=sys.stderr)
print(json.dumps(result,sort_keys=True),flush=True)
if MODE=='exit-full':raise SystemExit(73)
'''.replace("MODE_LITERAL", repr(mode)).replace("COORDINATOR_LITERAL", repr(str(coordinator))))


@pytest.fixture
def harness(tmp_path, monkeypatch):
    assert os.name == "posix" and os.geteuid() == os.getegid() == 0, "Root-run target-runtime fixture required"
    sys.path.insert(0, str(TOOLBOX))
    copied = tmp_path / "owner.py"
    copied.write_bytes(OWNER.read_bytes())
    copied.chmod(0o444)
    spec = importlib.util.spec_from_file_location("authored_bb_capture_owner", copied)
    owner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(owner)
    assert owner._identity.__module__ == owner._same_unit.__module__ == "dcent_toolbox.core.am3_bb_nand_transaction"
    ram = tmp_path / "run"
    ram.mkdir(mode=0o700)
    coordinator = ram / "bb-nand-transaction.lock"
    source = tmp_path / "authored-nand-endpoint"
    source.write_bytes(b"AUTHORED READONLY ENDPOINT")
    source.chmod(0o400)
    helper = tmp_path / "authored-capture-helper"
    helper.write_text(helper_source("healthy", coordinator))
    helper.chmod(0o500)
    state = SimpleNamespace(owner=owner, root=tmp_path, ram=ram, helper=helper, source=source,
        coordinator=coordinator, device=Path("/dev/AUTHORED-NOT-A-DEVICE"), fds=None,
        process=None, events=[], hash_calls=0, identity_calls=0, drift=None,
        mode="healthy", witnesses=[], raw_outputs=[], use_real_char=False)
    monkeypatch.setattr(owner, "MAPPED_HELPER", helper)
    monkeypatch.setattr(owner, "RAM_PARENT", ram)
    monkeypatch.setattr(owner, "COORDINATOR", coordinator)
    monkeypatch.setattr(owner, "DEVICE", state.device)
    actual_open, actual_fstat, actual_stat = os.open, os.fstat, os.stat
    actual_popen = subprocess.Popen
    state.real_popen = actual_popen
    owner_hash = owner._hash_named

    def receipt():
        return {"files": {str(copied): hashlib.sha256(copied.read_bytes()).hexdigest(),
                          str(helper): hashlib.sha256(helper.read_bytes()).hexdigest()}}
    state.receipt = receipt
    def runtime():
        state.events.append("runtime-validated")
        return receipt(), object()
    monkeypatch.setattr(owner, "validate_runtime", runtime)

    class Adapter:
        def __init__(self, path, digest):
            assert path == helper and digest == receipt()["files"][str(helper)]
            self.helper_sha256 = digest
        def identity(self):
            state.identity_calls += 1
            assert hashlib.sha256(helper.read_bytes()).hexdigest() == self.helper_sha256
            value = {"board_target": "am3-bb-s19jpro", "mac": "02:00:00:00:00:11",
                     "boot_id": "11111111-2222-4333-8444-555555555555", "model": "AUTHORED recovery",
                     "compatible": ["authored,fixture"], "helper_sha256": self.helper_sha256}
            if state.drift and state.identity_calls >= 3:
                value[state.drift[0]] = state.drift[1]
            owner._identity(value)
            return value
    monkeypatch.setattr(owner, "LocalNandWindowAdapter", Adapter)

    def mapped_open(path, flags, *args, **kwargs):
        if Path(path) == state.device and not state.use_real_char:
            assert state.events[0] == "runtime-validated"
            assert flags & os.O_ACCMODE == os.O_RDONLY and flags & os.O_NOFOLLOW
            fd = actual_open(source, flags, *args, **kwargs)
            state.source_fd = fd
            return fd
        return actual_open(path, flags, *args, **kwargs)
    def endpoint_stat(fd):
        value = actual_fstat(fd)
        source_named = actual_stat(source)
        if (not state.use_real_char and fd == getattr(state, "source_fd", None) and
                (value.st_dev, value.st_ino) == (source_named.st_dev, source_named.st_ino)):
            data = {name: getattr(value, name) for name in dir(value) if name.startswith("st_")}
            data.update(st_mode=stat.S_IFCHR | 0o400, st_rdev=os.makedev(90, 22))
            return SimpleNamespace(**data)
        return value
    def named_endpoint_stat(path, *args, **kwargs):
        if isinstance(path, (str, os.PathLike)) and Path(path) == state.device:
            value = actual_stat(source, *args, **kwargs)
            data = {name: getattr(value, name) for name in dir(value) if name.startswith("st_")}
            data.update(st_mode=stat.S_IFCHR | 0o400, st_rdev=os.makedev(90, 22))
            return SimpleNamespace(**data)
        return actual_stat(path, *args, **kwargs)
    monkeypatch.setattr(owner.os, "open", mapped_open)
    monkeypatch.setattr(owner.os, "fstat", endpoint_stat)
    monkeypatch.setattr(owner.os, "stat", named_endpoint_stat)

    class Child:
        def __init__(self, process):
            self.inner = process
            self.args = process.args
        def wait(self, timeout=None):
            state.events.append("wait")
            code = self.inner.wait(timeout=timeout)
            state.events.append("reaped:" + str(code))
            state.raw_outputs.append({"returncode": code,
                "stdout": state.child_stdout.read_bytes(), "stderr": state.child_stderr.read_bytes()})
            # Witness the actual authored32MiB post-state before owner cleanup.
            if code == 73:
                output = state.fds[1]
                digest = hashlib.sha256()
                for at in range(0, 32 * 1024 * 1024, 65536):
                    digest.update(os.pread(output, 65536, at))
                state.witnesses.append({"returncode": code, "bytes": actual_fstat(output).st_size,
                                        "sha256": digest.hexdigest()})
            return code
        def poll(self):
            return self.inner.poll()
        def kill(self):
            state.events.append("kill")
            return self.inner.kill()
    def popen(argv, **kwargs):
        assert argv == [str(helper), "--source-fd", str(kwargs["pass_fds"][0]),
                        "--output-fd", str(kwargs["pass_fds"][1])]
        state.fds = tuple(kwargs["pass_fds"])
        assert len(state.fds) == len(set(state.fds)) == 3 and min(state.fds) >= 3
        for fd in state.fds:
            assert fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
        assert os.readlink("/proc/self/fd/" + str(state.fds[2])) == str(state.coordinator)
        assert kwargs["close_fds"] is True and kwargs["stdin"] is subprocess.DEVNULL
        state.events.append("spawn")
        state.child_stdout = Path(kwargs["stdout"].name)
        state.child_stderr = Path(kwargs["stderr"].name)
        state.process = Child(actual_popen(argv, **kwargs))
        return state.process
    monkeypatch.setattr(owner.subprocess, "Popen", popen)

    def locked_hash(fd, directory_fd):
        state.hash_calls += 1
        assert state.process is not None and state.process.poll() == 0
        assert any(event == "reaped:0" for event in state.events)
        for path, flags in ((source, os.O_RDONLY), (state.coordinator, os.O_RDWR)):
            if state.use_real_char and path == source:
                path = state.device
            check = actual_open(path, flags)
            try:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(check, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(check)
        state.events.append("hash-with-both-leases")
        return owner_hash(fd, directory_fd)
    monkeypatch.setattr(owner, "_hash_named", locked_hash)
    def mode(value):
        state.mode = value
        helper.chmod(0o700)
        helper.write_text(helper_source(value, coordinator))
        helper.chmod(0o500)
    state.set_mode = mode
    return state


# This continuation has only authored transaction/source values. It is not a
# production admission constructor, SD gate, caller route or restore authority.
EXPECTED_PHYSICAL = tuple(range(1, 17)) + tuple(range(18, 258))
assert len(EXPECTED_PHYSICAL) == 256
CONTENDER = r'''
import errno,fcntl,json,os,sys
answer=[]
for path,flags in ((sys.argv[1],os.O_RDONLY),(sys.argv[2],os.O_RDWR)):
 fd=os.open(path,flags|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError as error:
   if error.errno not in (errno.EAGAIN,errno.EWOULDBLOCK):raise
   answer.append(True)
  else:answer.append(False)
 finally:os.close(fd)
print(json.dumps(answer),flush=True)
'''


def contention(h, expected, label):
    # A real independent process opens NEW OFDs. No inherited lease descriptor,
    # dup or mocked flock can manufacture this custody observation.
    child = h.real_popen([sys.executable, '-I', '-B', '-S', '-c', CONTENDER,
                          str(h.source), str(h.coordinator)],
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, close_fds=True)
    out, err = child.communicate(timeout=10)
    assert child.returncode == 0 and err == b''
    blocked = json.loads(out)
    assert blocked == [expected, expected], (label, blocked)
    h.events.append('contender:' + label + ':' + str(blocked))
    return blocked


def binding_for(h, snapshot):
    # Independently count the first256 from literal bad0/17/400. The helper
    # derives its list separately; do not take the Subject's body as an oracle.
    assert snapshot['capture']['physical_blocks'] == list(EXPECTED_PHYSICAL)
    body = hashlib.sha256()
    for physical in EXPECTED_PHYSICAL:
        body.update(bytes([physical & 255]) * 131072)
    assert snapshot['sha256'] == body.hexdigest()
    raw_capture = h.raw_outputs[-1]['stdout']
    assert h.raw_outputs[-1]['returncode'] == 0 and h.raw_outputs[-1]['stderr'] == b''
    assert snapshot['capture_observation_sha256'] == hashlib.sha256(raw_capture).hexdigest()
    return {'identity': dict(snapshot['identity']),
        'transaction_id': '35521e72-918d-5c2d-a503-4f253dd2c3ec',
        'source_contract_sha256': hashlib.sha256(b'AUTHORED scope test; no production source authority').hexdigest(),
        'capture_observation_sha256': hashlib.sha256(raw_capture).hexdigest(),
        'capture_body_sha256': body.hexdigest(),
        'map_sha256': hashlib.sha256(bytes(BAD)).hexdigest()}


def independent_wire(path, binding, reader, ordinary):
    # Literal on-disk vocabulary and framing, no producer._frame/record.encode.
    geometry = {'partition_number': 11, 'partition_name': 'nvdata',
        'chip_offset': 33554432, 'partition_bytes': 100663296,
        'erase_bytes': 131072, 'page_bytes': 2048, 'payload_bytes': 33554432,
        'scope': 'data-only-no-oob-selected-good-blocks'}
    metadata = (json.dumps({'schema': 'dcentos.bb-mapped-backup/v1',
        'binding': binding, 'geometry': geometry, 'map_hex': bytes(BAD).hex(),
        'selected_blocks': list(EXPECTED_PHYSICAL),
        'capture': {'result': 0, 'captured_pages': 16384,
                    'map_observed_before_and_after': True}},
        sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')
    header = struct.pack('>8sIQ32s', b'DCBBMAP1', len(metadata), 33554432,
                         hashlib.sha256(metadata).digest())
    domain = hashlib.sha256(b'dcentos.bb-mapped-backup-integrity/v1\0')
    complete = hashlib.sha256()
    def exact(stream, expected):
        data = stream.read(len(expected))
        assert data == expected
        complete.update(data)
    with path.open('rb') as stream:
        exact(stream, header); exact(stream, metadata)
        domain.update(header); domain.update(metadata)
        for physical in EXPECTED_PHYSICAL:
            chunk = bytes([physical & 255]) * 131072
            exact(stream, chunk); domain.update(chunk)
        exact(stream, domain.digest())
        assert stream.read(1) == b''
    fd = ordinary.direct(path)
    try:
        summary = reader._inspect_fd_summary(fd, binding, bytes(BAD))
        assert summary['record_sha256'] == complete.hexdigest()
        assert summary['record_bytes'] == 52 + len(metadata) + 33554432 + 32
        assert summary['authorizes_restore'] is False
        assert summary['publication_durability_proven_by_file'] is False
    finally:
        os.close(fd)
    return summary


def publication(h, snapshot, destination):
    from dcent_toolbox.core.bb_mapped_backup import producer, reader, ordinary
    binding = binding_for(h, snapshot)
    outcome = producer.publish(Path(snapshot['path']), destination, binding,
        bytes(BAD), bytes(BAD), capture_result=0, captured_pages=16384)
    assert outcome['state'] == 'durable_publication_observed'
    assert outcome['published'] and outcome['directory_fsync_completed']
    assert outcome['final_named_custody_held'] and outcome['input_custody_held']
    assert outcome['error'] is None and outcome['cleanup_errors'] == []
    assert outcome['authorizes_restore'] is False
    summary = independent_wire(destination, binding, reader, ordinary)
    return outcome, summary


def test_public_ram_result_remains_detached_and_old_composition_unlocks(harness):
    h = harness
    result = h.owner.capture_runtime_mapped_nvdata()
    assert result['schema'] == 'dcentos.bbctrl-mapped-ram-capture/v1'
    assert result['state'] == 'ram_capture_candidate' and result['bytes'] == 33554432
    assert result['helper_reaped'] and result['helper_returncode'] == 0
    for name in ('durable_backup', 'persistent_write_authorized',
                 'signed_recovery_plan_authenticated', 'reboot_performed'):
        assert result[name] is False
    assert Path(result['path']).is_file()
    # This negative control shows why a wrapper after the existing RAM API is
    # insufficient. The existing public API never promised later publication.
    contention(h, False, 'old-composition-before-publish')
    outcome, summary = publication(h, result, h.root / 'old-composition.dcbbmap')
    assert outcome['record_sha256'] == summary['record_sha256']
    contention(h, False, 'old-composition-after-publish')


def test_scope_holds_original_leases_through_real_record_and_readback(harness, monkeypatch):
    h = harness
    from dcent_toolbox.core.bb_mapped_backup import producer
    real_check = producer._check_leaf_hash
    with h.owner._capture_completion_scope() as live:
        snapshot = live.snapshot()
        assert 'reaped:0' in h.events
        initial = h.fds
        contention(h, True, 'after-helper-reap')
        def checked(parent, name, fd, size, digest, links):
            live.recheck()
            assert h.fds == initial
            assert fcntl.fcntl(initial[0], fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
            contention(h, True, 'publisher-check-' + str(links) + '-' + name)
            return real_check(parent, name, fd, size, digest, links)
        monkeypatch.setattr(producer, '_check_leaf_hash', checked)
        outcome, summary = publication(h, snapshot, h.root / 'scoped.dcbbmap')
        assert outcome['record_sha256'] == summary['record_sha256']
        contention(h, True, 'after-final-stream-reader')
        live.recheck()
        # Authored completion observation only, no production transaction commit.
        h.events.append('AUTHORED completion observed')
        contention(h, True, 'after-authored-completion')
    assert not Path(snapshot['path']).exists()
    contention(h, False, 'after-scope-retirement')
    assert (h.root / 'scoped.dcbbmap').is_file()


def test_scope_view_is_revoked_before_any_retired_descriptor_use(harness, monkeypatch):
    h = harness
    with h.owner._capture_completion_scope() as live:
        first = live.snapshot()
        first['capture']['bad_map'][1] = 1
        assert live.snapshot()['capture']['bad_map'] == BAD
    def forbidden(*args, **kwargs):
        raise AssertionError('a revoked view touched a stale numeric descriptor')
    monkeypatch.setattr(h.owner, '_hash_named', forbidden)
    with pytest.raises(h.owner.BbTransactionError, match='scope has ended'):
        live.recheck()
    with pytest.raises(h.owner.BbTransactionError, match='scope has ended'):
        live.snapshot()
    contention(h, False, 'revoked-view')


@pytest.mark.parametrize('published', [False, True])
def test_continuation_exception_discards_ram_and_preserves_visible_record(harness, published):
    h = harness
    destination = h.root / 'interrupted.dcbbmap'
    snapshot = None
    with pytest.raises(RuntimeError, match='AUTHORED continuation interruption'):
        with h.owner._capture_completion_scope() as live:
            snapshot = live.snapshot()
            if published:
                outcome, summary = publication(h, snapshot, destination)
                assert outcome['record_sha256'] == summary['record_sha256']
            contention(h, True, 'before-interruption')
            raise RuntimeError('AUTHORED continuation interruption')
    assert snapshot is not None and not Path(snapshot['path']).exists()
    assert destination.exists() is published
    contention(h, False, 'after-interruption-retirement')


@pytest.mark.parametrize('drift', ['inplace', 'rename'])
def test_live_body_drift_refuses_before_record_publication(harness, drift):
    h = harness
    destination = h.root / 'must-not-publish.dcbbmap'
    with pytest.raises((h.owner.BbTransactionError, OSError)):
        with h.owner._capture_completion_scope() as live:
            snapshot = live.snapshot();path = Path(snapshot['path'])
            if drift == 'inplace':
                with path.open('r+b') as stream:
                    stream.write(b'AUTHORED CHANGED BODY')
            else:
                path.rename(path.with_name('renamed-body'))
                path.write_bytes(b'AUTHORED substitution')
            contention(h, True, 'drift-before-refusal')
            live.recheck()
            raise AssertionError('changed capture was accepted')
    assert not destination.exists()
    contention(h, False, 'drift-after-retirement')


def test_named_coordinator_substitution_is_not_a_continuing_lease(harness):
    h = harness
    with pytest.raises(h.owner.BbTransactionError, match='coordinator lease differs'):
        with h.owner._capture_completion_scope() as live:
            live.snapshot()
            old = h.coordinator.with_name('retained-original-lock')
            h.coordinator.rename(old)
            h.coordinator.write_bytes(b'AUTHORED NEW LOCK')
            live.recheck()
    # The original OFD is retired; the substituted name never grants admission.
    assert (h.ram / 'retained-original-lock').exists()


@pytest.mark.parametrize('resource,primary_continuation,coordinator_fault', [
    ('source', False, False), ('output', False, False),
    ('source', True, False), ('output', True, False),
    ('source', False, True), ('source', True, True),
], ids=['source-cleanup', 'output-cleanup', 'primary-source', 'primary-output',
        'source-and-coordinator', 'primary-source-and-coordinator'])
def test_unexpected_close_retires_other_references_and_preserves_publication(
        harness, monkeypatch, resource, primary_continuation, coordinator_fault):
    h = harness
    real_close = os.close
    destination = h.root / 'close-interrupted.dcbbmap'
    unexpected = RuntimeError('AUTHORED real-close then unexpected interruption')
    primary = RuntimeError('AUTHORED primary continuation')
    coordinator_error = RuntimeError('AUTHORED coordinator real-close interruption')
    attempts = {}
    snapshot = outcome = summary = None
    caught = None
    try:
        with h.owner._capture_completion_scope() as live:
            snapshot = live.snapshot()
            outcome, summary = publication(h, snapshot, destination)
            contention(h, True, 'before-unexpected-close')
            tracked = {'source': h.fds[0], 'output': h.fds[1], 'coordinator': h.fds[2]}
            target = tracked[resource]
            def close_boundary(fd):
                role = next((name for name, value in tracked.items() if value == fd), None)
                if role is not None:
                    attempts[role] = attempts.get(role, 0) + 1
                    assert attempts[role] == 1, 'never retry an uncertain numeric FD'
                real_close(fd)
                if fd == target:
                    raise unexpected
                if coordinator_fault and fd == tracked['coordinator']:
                    raise coordinator_error
            monkeypatch.setattr(h.owner.os, 'close', close_boundary)
            if primary_continuation:
                raise primary
    except RuntimeError as error:
        caught = error
    finally:
        monkeypatch.setattr(h.owner.os, 'close', real_close)
    assert caught is (primary if primary_continuation else unexpected)
    assert any('capture cleanup:' in note for note in caught.__notes__)
    assert attempts == {'source': 1, 'output': 1, 'coordinator': 1}
    if coordinator_fault:
        assert caught.__cause__ is coordinator_error
        assert any('coordinator cleanup:' in note for note in caught.__notes__)
    for fd in h.fds:
        with pytest.raises(OSError) as missing:
            fcntl.fcntl(fd, fcntl.F_GETFD)
        assert missing.value.errno == errno.EBADF
    assert snapshot is not None and not Path(snapshot['path']).parent.exists()
    assert outcome['state'] == 'durable_publication_observed'
    assert outcome['directory_fsync_completed'] and outcome['published']
    assert destination.is_file() and summary['authorizes_restore'] is False
    from dcent_toolbox.core.bb_mapped_backup import reader, ordinary
    independent_wire(destination, binding_for(h, snapshot), reader, ordinary)
    contention(h, False, 'after-deferred-close-interruption')
