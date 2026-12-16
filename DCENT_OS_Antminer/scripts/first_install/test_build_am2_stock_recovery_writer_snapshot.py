# SPDX-License-Identifier: GPL-3.0-only
"""Ordinary-file custody fixtures, not a held FIT/SquashFS/ARM execution proof.

The actual static-ARM validator and bounded reader are used. Tar input is an
 authored synthetic container. Only unrelated FIT composition and the exact two
external SquashFS tool boundaries are stubbed; no tool or key/signer runs.
"""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile

import pytest

SCRIPTS = Path(os.environ.get('DCENT_AM2_STOCK_RECOVERY_SCRIPTS', Path(__file__).resolve().parent))
SPEC = importlib.util.spec_from_file_location('am2_writer_snapshot_builder', SCRIPTS / 'build_am2_stock_recovery.py')
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)
REAL_VALIDATE = MODULE.validate_static_arm_writer
RAW = b'authored transition container; not a FIT image'
RAMDISK = b'hsqsauthored original SquashFS placeholder'
PREFIX = b'AUTHORED-TRANSITION\n'


def elf_writer():
    raw = bytearray(128)
    raw[:7] = b'\x7fELF\x01\x01\x01'
    struct.pack_into('<HH', raw, 16, 2, 40)
    struct.pack_into('<I', raw, 28, 52)
    struct.pack_into('<HH', raw, 42, 32, 1)
    struct.pack_into('<I', raw, 52, 1)
    raw[84:] = b'authored snapshot-A writer bytes'.ljust(44, b'A')
    return bytes(raw)


A = elf_writer()
B = b'BAD!' + b'authored replacement-B'.ljust(len(A) - 4, b'B')
assert len(A) == len(B)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def prepared(tmp_path, monkeypatch, kind=None, alias=None):
    writer = tmp_path / 'writer-public'
    writer.write_bytes(A)
    if alias:
        selected = tmp_path / ('writer-' + alias)
        if alias == 'symlink':
            selected.symlink_to(writer.name)
        elif alias == 'hardlink':
            os.link(writer, selected)
        else:
            raise AssertionError('authored alias kind')
    else:
        selected = writer
    archive = tmp_path / 'authored.tar.gz'
    with tarfile.open(archive, 'w:gz') as tar:
        member = tarfile.TarInfo('firmware/uImage.itb')
        member.size = len(RAW)
        tar.addfile(member, io.BytesIO(RAW))
    observed = dict(validated=[], calls=[], embedded=None, public=writer, selected=selected)

    def validate(raw):
        REAL_VALIDATE(raw)
        observed['validated'].append(raw)

    def parts(raw):
        assert raw == RAW
        return None, None, b'', b'', RAMDISK

    def repack(raw, rebuilt):
        assert raw == RAW and rebuilt == b'hsqs' + observed['embedded']
        return PREFIX + rebuilt

    def tools(command, **kwargs):
        assert kwargs == {'check': True}
        if command[0] == 'unsquashfs':
            root = Path(command[4])
            original = Path(command[5])
            assert command == ['unsquashfs', '-processors', '2', '-d', str(root), str(original)]
            assert original.read_bytes() == RAMDISK
            assert observed['validated'] == [A], 'real validation must precede public mutation'
            for rel in ('usr/sbin', 'etc/init.d', 'etc/rc.d', 'etc/dropbear', 'lib/preinit'):
                (root / rel).mkdir(parents=True, exist_ok=True)
            (root / 'etc/init.d/dropbear').write_text('keygen()\n{\n}\nstart_service()\n{\n}\n')
            if kind == 'rename':
                replacement = tmp_path / 'replacement-B'
                replacement.write_bytes(B)
                replacement.replace(writer)
            elif kind == 'inplace':
                writer.write_bytes(B)
            else:
                assert kind is None
            observed['calls'].append('unsquashfs')
        elif command[0] == 'mksquashfs':
            root, rebuilt = Path(command[1]), Path(command[2])
            assert command == ['mksquashfs', str(root), str(rebuilt), '-noappend', '-comp', 'xz',
                               '-b', '131072', '-processors', '2', '-all-time', '0', '-mkfs-time', '0']
            observed['embedded'] = (root / 'usr/libexec/dcent-am2-nand-window').read_bytes()
            rebuilt.write_bytes(b'hsqs' + observed['embedded'])
            observed['calls'].append('mksquashfs')
        else:
            raise AssertionError('unexpected external tool: ' + repr(command))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(MODULE, 'validate_static_arm_writer', validate)
    monkeypatch.setattr(MODULE, 'transition_parts', parts)
    monkeypatch.setattr(MODULE, 'repack_fit', repack)
    monkeypatch.setattr(MODULE.subprocess, 'run', tools)
    return writer, selected, archive, observed


def race(kind, tmp_path, monkeypatch):
    REAL_VALIDATE(A)
    with pytest.raises(ValueError, match='static ARM'):
        REAL_VALIDATE(B)
    writer, selected, archive, observed = prepared(tmp_path, monkeypatch, kind)
    output = tmp_path / 'published.itb'
    result = MODULE.build(archive, selected, output, tmp_path)
    assert observed['validated'] == [A] and observed['calls'] == ['unsquashfs', 'mksquashfs']
    assert writer.read_bytes() == B
    published_writer = output.read_bytes()[len(PREFIX) + 4:]
    assert output.read_bytes() == PREFIX + b'hsqs' + observed['embedded']
    trace = dict(kind=kind, validated_sha256=sha(A), public_after_sha256=sha(B),
                 embedded_sha256=sha(observed['embedded']), published_writer_sha256=sha(published_writer),
                 receipt_writer_sha256=result['writer_sha256'], tools=observed['calls'],
                 synthetic_ELF_only=True, ARM_or_external_tool_executed=False)
    print('AM2_STOCK_WRITER_SNAPSHOT_RACE ' + json.dumps(trace, sort_keys=True), flush=True)
    assert (observed['embedded'], published_writer, result['writer_sha256']) == (A, A, sha(A)), \
        'validated writer snapshot must be both packaged and receipted'


def test_writer_rename_after_validation_preserves_snapshot(tmp_path, monkeypatch):
    race('rename', tmp_path, monkeypatch)


def test_writer_inplace_after_validation_preserves_snapshot(tmp_path, monkeypatch):
    race('inplace', tmp_path, monkeypatch)


def test_writer_snapshot_healthy_and_supported_aliases(tmp_path, monkeypatch):
    for alias in (None, 'hardlink', 'symlink'):
        folder = tmp_path / str(alias)
        folder.mkdir()
        writer, selected, archive, observed = prepared(folder, monkeypatch, alias=alias)
        output = folder / 'healthy.itb'
        result = MODULE.build(archive, selected, output, folder)
        assert observed['validated'] == [A] and observed['calls'] == ['unsquashfs', 'mksquashfs']
        assert observed['embedded'] == writer.read_bytes() == A
        assert output.read_bytes() == PREFIX + b'hsqs' + A
        assert result['writer_sha256'] == sha(A) and result['transition_sha256'] == sha(output.read_bytes())


def test_invalid_or_oversized_writer_refused_before_external_tools(tmp_path, monkeypatch):
    dynamic = bytearray(A)
    struct.pack_into('<I', dynamic, 52, 3)
    for number, raw in enumerate((B, bytes(dynamic), b'', b'X' * (4 * 1024**2 + 1))):
        writer = tmp_path / ('invalid-' + str(number))
        writer.write_bytes(raw)
        output = tmp_path / ('must-not-publish-' + str(number))
        calls = []
        monkeypatch.setattr(MODULE.subprocess, 'run', lambda *a, **k: calls.append(a))
        with pytest.raises(ValueError):
            MODULE.build(tmp_path / 'absent-authored-archive', writer, output, tmp_path)
        assert calls == [] and not output.exists()
