# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Authored ordinary-file signer-time races with a synthetic signer subprocess.

DCENT_BB_CAPSULE_SCRIPTS optionally selects the canonical scripts directory in a
readonly namespace where only the builder Source is overlaid. No miner/image
input is used; all bytes, signer placeholders and outputs are fresh pytest fixtures.
The 64 authored signature bytes make no cryptographic-validity claim.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from unittest import mock

import pytest

SCRIPTS = Path(os.environ.get('DCENT_BB_CAPSULE_SCRIPTS', Path(__file__).resolve().parent))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
TOOLBOX = SCRIPTS.parents[2] / 'projects/dcent-toolbox/src'
if str(TOOLBOX) not in sys.path:
    sys.path.insert(0, str(TOOLBOX))
SPEC = importlib.util.spec_from_file_location('bb_snapshot_builder', SCRIPTS / 'build_am3_bb_nand_capsule.py')
BUILDER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = BUILDER
SPEC.loader.exec_module(BUILDER)
A = b'authored-BB-nvdata-before-sign-A\n' * 4
B = b'authored-BB-nvdata-after--sign-B\n' * 4
STAGE = b'#!/bin/sh\n# authored transition bytes; never executed\n'
MEMBER = 'payload/dcent-nvdata.img'


def sha(data):
    return hashlib.sha256(data).hexdigest()


SIGNATURE = bytes(range(64))


def synthetic_sign(argv, **kwargs):
    # This is only the requested signer-time seam; no native signer/key runs.
    assert argv[0] == sys.executable
    assert argv[1] == str(SCRIPTS / 'sign_release_artifact.py')
    assert '--key' in argv and '--pubkey' in argv and '--output-sig' in argv
    manifest = json.loads(Path(argv[2]).read_bytes())
    assert manifest['schema'] == BUILDER.CAPSULE_SCHEMA
    Path(argv[argv.index('--output-sig') + 1]).write_bytes(SIGNATURE)
    return subprocess.CompletedProcess(argv, 0, stdout='', stderr='')


@pytest.fixture(autouse=True)
def synthetic_signer():
    with mock.patch.object(BUILDER.subprocess, 'run', side_effect=synthetic_sign) as signer:
        yield signer


@pytest.fixture
def signer_inputs(tmp_path):
    private, public = tmp_path / 'signer-input.placeholder', tmp_path / 'public-input.placeholder'
    private.write_bytes(b'authored placeholder; not a private key\n')
    public.write_bytes(b'authored placeholder; not a public key\n')
    return SIGNATURE, private, public

@pytest.fixture
def inputs(tmp_path):
    stage, payload = tmp_path / 'stage1.sh', tmp_path / 'public-member.bin'
    stage.write_bytes(STAGE)
    payload.write_bytes(A)
    return stage, payload


def args(tmp_path, inputs, signer_inputs, name='capsule.tar.gz'):
    stage, payload = inputs
    _, private, public = signer_inputs
    return ['--board-target', 'am3-bb-s19jpro', '--source-layout', 'stock-bbctrl-12part',
            '--version', 'v0.1.0-snapshot-test', '--post-install-artifact', 'authored-BB-sdcard.tar',
            '--migration-scope', 'none', '--stage1', str(stage), '--member', MEMBER + '=' + str(payload),
            '--key', str(private), '--pubkey', str(public), '--output', str(tmp_path / name), '--json']


def product(path, signature):
    with tarfile.open(path, mode='r:gz') as archive:
        members = archive.getmembers()
        assert len({m.name for m in members}) == len(members)
        assert all(m.isfile() for m in members)
        files = {m.name: archive.extractfile(m).read() for m in members}
    manifest = json.loads(files[BUILDER.MANIFEST_MEMBER])
    assert files[BUILDER.SIGNATURE_MEMBER] == signature
    return manifest, files


def raced_build(kind, tmp_path, inputs, signer_inputs):
    assert len(A) == len(B)
    _, payload = inputs
    original_inode = payload.stat().st_ino
    original_run = synthetic_sign
    events = []

    def sign_then_replace(argv, **kwargs):
        assert argv[1] == str(SCRIPTS / 'sign_release_artifact.py')
        signed_manifest = Path(argv[2]).read_bytes()
        assert json.loads(signed_manifest)['checksums'][MEMBER] == sha(A)
        result = original_run(argv, **kwargs)
        assert result.returncode == 0, 'synthetic signer must capture the actual manifest before race'
        assert Path(argv[2]).read_bytes() == signed_manifest
        if kind == 'rename':
            replacement = payload.with_name('replacement-member.bin')
            replacement.write_bytes(B)
            os.replace(replacement, payload)
            assert payload.stat().st_ino != original_inode
        else:
            with payload.open('r+b') as stream:
                stream.write(B)
                stream.truncate()
                stream.flush()
                os.fsync(stream.fileno())
            assert payload.stat().st_ino == original_inode
        assert payload.read_bytes() == B
        events.append(dict(kind=kind,synthetic_signer_returncode=result.returncode,signed_manifest_sha256=sha(signed_manifest),public_after_sha256=sha(B)))
        return result

    with mock.patch.object(BUILDER.subprocess, 'run', side_effect=sign_then_replace):
        assert BUILDER.main(args(tmp_path, inputs, signer_inputs)) == 0
    assert len(events) == 1
    manifest, files = product(tmp_path / 'capsule.tar.gz', signer_inputs[0])
    trace = dict(kind=kind,signer_returncode=0,manifest_checksum=manifest['checksums'][MEMBER],expected_snapshot_sha256=sha(A),archived_member_sha256=sha(files[MEMBER]),public_after_sha256=sha(payload.read_bytes()),synthetic_signature_shape_preserved=True,cryptographic_validity_claimed=False)
    print('BB_CAPSULE_SNAPSHOT_RACE ' + json.dumps(trace, sort_keys=True))
    assert manifest['checksums'][MEMBER] == sha(A)
    assert files[MEMBER] == A, 'manifest snapshot payload mismatch: tar must retain A after public path becomes B'
    assert manifest['checksums'][MEMBER] == sha(files[MEMBER])
    assert files[BUILDER.STAGE1_MEMBER] == STAGE
    assert payload.read_bytes() == B
    return trace


def test_signer_time_rename_keeps_manifest_member_bytes(tmp_path, inputs, signer_inputs):
    raced_build('rename', tmp_path, inputs, signer_inputs)


def test_signer_time_inplace_keeps_manifest_member_bytes(tmp_path, inputs, signer_inputs):
    raced_build('inplace', tmp_path, inputs, signer_inputs)


def test_unchanged_build_is_deterministic_and_checksum_joined(tmp_path, inputs, signer_inputs):
    assert BUILDER.main(args(tmp_path, inputs, signer_inputs, 'one.tar.gz')) == 0
    assert BUILDER.main(args(tmp_path, inputs, signer_inputs, 'two.tar.gz')) == 0
    assert (tmp_path / 'one.tar.gz').read_bytes() == (tmp_path / 'two.tar.gz').read_bytes()
    manifest, files = product(tmp_path / 'one.tar.gz', signer_inputs[0])
    assert manifest['checksums'] == {MEMBER: sha(A), BUILDER.STAGE1_MEMBER: sha(STAGE)}
    assert all(sha(files[name]) == value for name, value in manifest['checksums'].items())


def test_existing_output_is_preserved_without_signer_rerun(tmp_path, inputs, signer_inputs):
    argv = args(tmp_path, inputs, signer_inputs)
    assert BUILDER.main(argv) == 0
    output = tmp_path / 'capsule.tar.gz'
    before = output.read_bytes()
    with mock.patch.object(BUILDER.subprocess, 'run') as signer:
        assert BUILDER.main(argv) == 2
        signer.assert_not_called()
    assert output.read_bytes() == before


def test_plan_preserves_dialects_and_writes_no_capsule(tmp_path, inputs, signer_inputs):
    with contextlib.redirect_stdout(io.StringIO()) as stdout, mock.patch.object(BUILDER.subprocess, 'run') as signer:
        assert BUILDER.main(args(tmp_path, inputs, signer_inputs) + ['--source-layout', 'luxos-bb-nvdata-rootfs', '--plan']) == 0
        signer.assert_not_called()
    plan = json.loads(stdout.getvalue())
    assert plan['accepted_source_layouts'] == ['luxos-bb-nvdata-rootfs', 'stock-bbctrl-12part']
    assert plan['transition_mechanism'] == 'nvdata_kernel_window'
    assert {m['name']: (m['bytes'],m['sha256']) for m in plan['members']} == {MEMBER:(len(A),sha(A)), BUILDER.STAGE1_MEMBER:(len(STAGE),sha(STAGE))}
    assert not (tmp_path / 'capsule.tar.gz').exists()


def test_member_bounds_and_original_validation_are_preserved(tmp_path, inputs, signer_inputs):
    argv = args(tmp_path, inputs, signer_inputs)
    with mock.patch.object(BUILDER.subprocess, 'run') as signer:
        with mock.patch.object(BUILDER, 'MAX_MEMBER_BYTES', len(A)-1):
            assert BUILDER.main(argv) == 2
        with mock.patch.object(BUILDER, 'MAX_TOTAL_PAYLOAD_BYTES', len(A)+len(STAGE)-1):
            assert BUILDER.main(argv) == 2
        assert BUILDER.main(argv + ['--member', '../escape=' + str(inputs[1])]) == 2
        link = tmp_path / 'symbolic-member.bin'
        link.symlink_to(inputs[1])
        assert BUILDER.main(argv + ['--member', 'payload/link=' + str(link)]) == 2
        signer.assert_not_called()
    assert not (tmp_path / 'capsule.tar.gz').exists()
    # The pre-existing hardlink policy is retained; the bytes are still captured once.
    hard = tmp_path / 'hardlinked-member.bin'
    os.link(inputs[1], hard)
    with contextlib.redirect_stdout(io.StringIO()) as stdout:
        assert BUILDER.main(argv + ['--plan']) == 0
    assert json.loads(stdout.getvalue())['manifest']['checksums'][MEMBER] == sha(A)
