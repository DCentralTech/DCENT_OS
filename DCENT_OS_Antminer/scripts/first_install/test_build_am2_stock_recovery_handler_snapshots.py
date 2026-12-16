# SPDX-License-Identifier: GPL-3.0-only
"""Private handler byte-custody fixtures; no real FIT/tool/ARM or canonical writes."""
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
SPEC = importlib.util.spec_from_file_location('am2_handler_snapshot_builder', SCRIPTS / 'build_am2_stock_recovery.py')
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)
from dcent_toolbox.core.am2_xil_first_install import MAX_MEMBER_BYTES as CONSUMER_MEMBER_MAX
REAL_READER = MODULE.regular_bytes
REAL_VALIDATE = MODULE.validate_static_arm_writer
PRODUCTION_HERE = MODULE.HERE
NAMES = ('am2_stock_bootstrap.sh', 'am2_stock_stage2.sh')
FIELDS = ('bootstrap_sha256', 'stage2_sha256')
A = {NAMES[0]: b'#!/bin/sh\n# authored bootstrap A\n', NAMES[1]: b'#!/bin/sh\n# authored stage2 A\n'}
B = {name: data.replace(b' A\n', b' B\n') for name, data in A.items()}
RAW = b'authored transition; not a FIT'
RAMDISK = b'hsqsauthored original'
PREFIX = b'AUTHORED-HANDLER-TRANSITION\n'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def writer_elf():
    raw = bytearray(128)
    raw[:7] = b'\x7fELF\x01\x01\x01'
    struct.pack_into('<HH', raw, 16, 2, 40)
    struct.pack_into('<I', raw, 28, 52)
    struct.pack_into('<HH', raw, 42, 32, 1)
    struct.pack_into('<I', raw, 52, 1)
    return bytes(raw)


WRITER = writer_elf()


def prepared(tmp_path, monkeypatch, selected=None, kind=None, aliases=None, contents=None):
    handlers = dict(A if contents is None else contents)
    here = tmp_path / 'private-handler-sources'
    here.mkdir()
    assert here != PRODUCTION_HERE and not here.is_relative_to(PRODUCTION_HERE)
    paths = {}
    for name in NAMES:
        path = here / name
        alias = (aliases or {}).get(name)
        if alias:
            target = here / (name + '.target')
            target.write_bytes(handlers[name])
            if alias == 'symlink':
                path.symlink_to(target.name)
            elif alias == 'hardlink':
                os.link(target, path)
            else:
                raise AssertionError('authored alias')
        else:
            path.write_bytes(handlers[name])
        paths[name] = path
    writer = tmp_path / 'unchanged-writer'
    writer.write_bytes(WRITER)
    archive = tmp_path / 'authored.tar.gz'
    with tarfile.open(archive, 'w:gz') as tar:
        entry = tarfile.TarInfo('firmware/uImage.itb')
        entry.size = len(RAW)
        tar.addfile(entry, io.BytesIO(RAW))
    observed = dict(calls=[], reads=[], validated=[], embedded={}, here=here, paths=paths, handlers=handlers, production_module=str(MODULE.__file__), production_here=str(PRODUCTION_HERE))

    def reader(path, maximum, *, single_link=True):
        data = REAL_READER(path, maximum, single_link=single_link)
        observed['reads'].append(dict(path=str(path),maximum=maximum,single_link=single_link,sha256=sha(data)))
        return data

    def validate(raw):
        REAL_VALIDATE(raw)
        observed['validated'].append(raw)

    def parts(raw):
        assert raw == RAW
        return None, None, b'', b'', RAMDISK

    def repack(raw, rebuilt):
        assert raw == RAW and rebuilt.startswith(b'hsqs')
        payload = json.loads(rebuilt[4:])
        assert payload == {name: data.hex() for name, data in observed['embedded'].items()}
        return PREFIX + rebuilt

    def tools(command, **kwargs):
        assert kwargs == {'check': True}
        if command[0] == 'unsquashfs':
            root, original = Path(command[4]), Path(command[5])
            assert command == ['unsquashfs','-processors','2','-d',str(root),str(original)]
            assert original.read_bytes() == RAMDISK
            assert observed['validated'] == [WRITER]
            for rel in ('usr/sbin','etc/init.d','etc/rc.d','etc/dropbear','lib/preinit'):
                (root / rel).mkdir(parents=True,exist_ok=True)
            (root/'etc/init.d/dropbear').write_text('keygen()\n{\n}\nstart_service()\n{\n}\n')
            observed['calls'].append('unsquashfs')
        elif command[0] == 'mksquashfs':
            root, rebuilt = Path(command[1]), Path(command[2])
            assert command == ['mksquashfs',str(root),str(rebuilt),'-noappend','-comp','xz','-b','131072','-processors','2','-all-time','0','-mkfs-time','0']
            # Capture the actual root tree before changing ONLY the private source.
            observed['embedded'] = {name:(root/'usr/sbin'/name.replace('am2_','dcent_').replace('_','-').removesuffix('.sh')).read_bytes() for name in NAMES}
            observed['embedded']['writer'] = (root/'usr/libexec/dcent-am2-nand-window').read_bytes()
            assert observed['embedded']['writer'] == WRITER == writer.read_bytes()
            for name in NAMES:
                assert observed['embedded'][name] == handlers[name]
            if selected is not None:
                assert kind in ('rename','inplace') and selected in NAMES
                if kind == 'rename':
                    replacement = here/'private-replacement-B'
                    replacement.write_bytes(B[selected])
                    replacement.replace(paths[selected])
                else:
                    paths[selected].write_bytes(B[selected])
                assert paths[selected].read_bytes() == B[selected]
            else:
                assert kind is None
            rebuilt.write_bytes(b'hsqs'+json.dumps({name:data.hex() for name,data in observed['embedded'].items()},sort_keys=True).encode())
            observed['calls'].append('mksquashfs')
        else:
            raise AssertionError('unexpected external tool: '+repr(command))
        return subprocess.CompletedProcess(command,0)

    # Private HERE supplies only authored handler bytes; real validator/reader stay active.
    monkeypatch.setattr(MODULE,'HERE',here)
    monkeypatch.setattr(MODULE,'regular_bytes',reader)
    monkeypatch.setattr(MODULE,'validate_static_arm_writer',validate)
    monkeypatch.setattr(MODULE,'transition_parts',parts)
    monkeypatch.setattr(MODULE,'repack_fit',repack)
    monkeypatch.setattr(MODULE.subprocess,'run',tools)
    return writer,archive,observed


def product(path):
    raw = path.read_bytes()
    assert raw.startswith(PREFIX+b'hsqs')
    return {name:bytes.fromhex(data) for name,data in json.loads(raw[len(PREFIX)+4:]).items()}


def race(selected,kind,tmp_path,monkeypatch):
    REAL_VALIDATE(WRITER)
    writer,archive,observed = prepared(tmp_path,monkeypatch,selected,kind)
    output = tmp_path/'published.itb'
    result = MODULE.build(archive,writer,output,tmp_path)
    published = product(output)
    field = FIELDS[NAMES.index(selected)]
    assert observed['calls']==['unsquashfs','mksquashfs'] and published==observed['embedded']
    assert published['writer']==WRITER and result['writer_sha256']==sha(WRITER)
    other = NAMES[1-NAMES.index(selected)]
    assert result[FIELDS[NAMES.index(other)]]==sha(A[other]) and published[other]==A[other]
    trace = dict(handler=selected,kind=kind,copied_sha256=sha(observed['embedded'][selected]),published_sha256=sha(published[selected]),public_after_sha256=sha(observed['paths'][selected].read_bytes()),receipt_sha256=result[field],expected_snapshot_sha256=sha(A[selected]),writer_sha256=result['writer_sha256'],production_module=observed['production_module'],production_here=observed['production_here'],private_here=str(observed['here']),canonical_handlers_modified=False,real_FIT_tool_ARM_or_signer_executed=False)
    print('AM2_STOCK_HANDLER_SNAPSHOT_RACE '+json.dumps(trace,sort_keys=True),flush=True)
    assert (published[selected],result[field])==(A[selected],sha(A[selected])), \
        'copied handler and returned receipt must bind one captured snapshot'


def test_bootstrap_rename_after_copy_keeps_receipt_bound(tmp_path,monkeypatch):
    race(NAMES[0],'rename',tmp_path,monkeypatch)


def test_bootstrap_inplace_after_copy_keeps_receipt_bound(tmp_path,monkeypatch):
    race(NAMES[0],'inplace',tmp_path,monkeypatch)


def test_stage2_rename_after_copy_keeps_receipt_bound(tmp_path,monkeypatch):
    race(NAMES[1],'rename',tmp_path,monkeypatch)


def test_stage2_inplace_after_copy_keeps_receipt_bound(tmp_path,monkeypatch):
    race(NAMES[1],'inplace',tmp_path,monkeypatch)


def test_healthy_handlers_and_supported_aliases_capture_once(tmp_path,monkeypatch):
    variants=[{}]+[{name:alias} for name in NAMES for alias in ('hardlink','symlink')]
    for number,aliases in enumerate(variants):
        folder=tmp_path/str(number)
        folder.mkdir()
        writer,archive,observed=prepared(folder,monkeypatch,aliases=aliases)
        output=folder/'healthy.itb'
        result=MODULE.build(archive,writer,output,folder)
        assert product(output)==dict(A,writer=WRITER)
        for name,field in zip(NAMES,FIELDS):
            assert result[field]==sha(A[name])
            reads=[r for r in observed['reads'] if r['path']==str(observed['paths'][name].resolve())]
            assert len(reads)==1 and reads[0]['maximum']==CONSUMER_MEMBER_MAX and reads[0]['single_link'] is False
        assert len([r for r in observed['reads'] if r['path']==str(writer.resolve())])==1


def test_handler_consumer_bound_is_not_the_writer_limit(tmp_path,monkeypatch):
    assert MODULE.MAX_MEMBER_BYTES==CONSUMER_MEMBER_MAX==64*1024**2
    # Above4MiB but below the existing consumer's64MiB handler-member limit.
    contents=dict(A)
    contents[NAMES[0]]=b'#'*(4*1024**2+1)
    writer,archive,observed=prepared(tmp_path,monkeypatch,contents=contents)
    output=tmp_path/'large-healthy.itb'
    result=MODULE.build(archive,writer,output,tmp_path)
    assert product(output)==dict(contents,writer=WRITER)
    assert result['bootstrap_sha256']==sha(contents[NAMES[0]])
