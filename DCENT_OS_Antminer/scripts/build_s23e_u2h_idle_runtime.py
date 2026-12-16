#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare the qualified S23e U2H ext2 idle-model runtime; never launch it.

Inputs are exact retained public kernel/DTB and first-party TEST daemon/PID1.
This prepares ordinary files only. It grants no resident-loader signature,
physical controller, FPGA, cooling, power or mining authority.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import stat
import struct
import subprocess
import tempfile
import zlib
from contextlib import ExitStack
from pathlib import Path

from dcent_toolbox.core.current_sd_copy import _Directory, _File, _require_backend
from dcent_toolbox.core.ext2_image import analyze_ext2_image
from dcent_toolbox.core.s23e_model_layout import BOOTARGS as BOOTARGS, EPOCH as EPOCH, STOCK_ROLE_PINS
from dcent_toolbox.core.s23e_sd_inputs import PUBLIC_BMU
from dcent_toolbox.core.native_sd_image import _open_regular, _regular, _unique

SCHEMA = 'dcentos.s23e-u2h-idle-model-runtime/v1'
PROFILE = 's23e-u2h-stock-240m-cpu-model-v1'
ROOT_BYTES = 32*1024**2
PINS = {
    **STOCK_ROLE_PINS,
    'daemon':(19191836,'a203aea4fe921d7487730760c36659ca3c6747835e04bdc83a6bd7c53cede8ec'),
    'pid1':(28120,'6fb0743395cc9eb8ca38902a133d2c109689630d26e05406b7728266c19456c6'),
}
GUARDED_DAEMON_COHORT = 's23e-guard-armv7-20261118'
GUARDED_DAEMON_PIN = (19187356, 'b16f636a640004a14d5efcfcd15a0f2669cb83851c955fa8e42b4259a8cebe3e')
THERMAL_DAEMON_COHORT = 's23e-thermal-armv7-test-20261120'
THERMAL_DAEMON_PIN = (19010516, 'e377ededd0fca8be8ddb90c499a3b11ccdf189ff0e69d6dff3c5a87706557527')
THERMAL_PID1_PIN = (84132, 'db056c1619c80b6e2a5159f4c8f48e34b3b2cf4d43a448cab2ccfb5955b094eb')
THERMAL_CLEANUP_PID1_PIN = (464048, 'cc351a873924922bf706cb5c53939540a3d177e07fc8eb8804309e241e58490c')
THERMAL_LIFECYCLE_PID1_PIN = (464048, '9803fbe65f58d2304c6dc54ef90d9f6ecd00845e2336f085c12018b2e55a4529')
PUBLIC_BMU_SHA256 = PUBLIC_BMU[1]
CONFIG = b'''[general]
hostname = "s23e-u2h-model"
log_level = "info"

[mining]
enabled = false

[pool]
url = ""

[api]
http_bind = "127.0.0.1"
http_port = 8080
cgminer_bind_lan = false

[donation]
enabled = false
'''
TEXT_FILES = {
    'etc/dcentos/board_target':b'am2-s23e-u2h\n',
    'etc/dcentos/platform':b'zynq\n',
    'etc/dcentos-version':b'0.10.0\n',
    'etc/dcentrald-model.toml':CONFIG,
}
DIRECTORIES = ('bin','usr','usr/bin','etc','etc/dcentos','proc','sys','run','tmp','data','mnt','dev')
MEMORY_UUID = '823e2400-0000-5000-8000-000000000001'
OUTPUT_NAMES = {'stock-kernel.zImage','devicetree.dtb','runtime.ext2.gz','BOOTARGS.txt','MANIFEST.json'}


def profile_facts(*, guarded=False, thermal=False):
    facts = {'schema':SCHEMA,'profile_id':PROFILE,'public_stock_BMU_sha256':PUBLIC_BMU_SHA256,
        'bootargs':BOOTARGS,'declared_board_target':'am2-s23e-u2h','declared_platform':'zynq',
        'stock_DT_identity_is_generic_not_physical_attestation':True,
        'required_separate_model_storage':{'kind':'ordinary_snapshot_sd_ext2_partition2',
            'marker_path':'/model-tag','marker_utf8':'s23e-u2h ordinary SD data\n'},
        'mining_enabled':False,'API_bind':'127.0.0.1:8080','model_guest_started':False,
        'stock_updater_or_loader_in_root':False,'stock_loader_signature_admission_verified':False,
        'physical_controller_identity_verified':False,'physical_boot_validated':False,
        'permits_hardware_publication':False,'signing_or_publication':False,'input_custody_unchanged':True}
    if thermal:
        facts['daemon_cohort'] = THERMAL_DAEMON_COHORT
        facts['bootargs'] += ' dcent.model=s23e-thermal-v1'
        facts['required_separate_model_storage']['marker_utf8'] = 's23e-u2h thermal model SD\n'
        facts['required_separate_model_storage']['sensor_fixture_path'] = '/model-sysfs'
    elif guarded:
        facts['daemon_cohort'] = GUARDED_DAEMON_COHORT
    return facts


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def pin(body):
    return {'bytes':len(body),'sha256':sha(body)}


def metadata(info):
    return [info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink,
            info.st_size,info.st_mtime_ns,info.st_ctime_ns]


def static_arm_elf(raw):
    need(len(raw) >= 52 and raw[:7] == b'\x7fELF\x01\x01\x01', 'ELF32 little-endian ARM executable required')
    kind, machine = struct.unpack_from('<HH',raw,16)
    flags = struct.unpack_from('<I',raw,36)[0]
    offset = struct.unpack_from('<I',raw,28)[0]
    size,count = struct.unpack_from('<HH',raw,42)
    need(kind == 2 and machine == 40 and flags & 0xff000000 == 0x05000000
         and flags & 0x400 and size == 32 and 0 < count <= 64 and offset+size*count <= len(raw),
         'static ARM EABI5 hard-float role required')
    loads = 0
    for n in range(count):
        typ,at,virtual,_physical,filesz,memsz,_flags,_align = struct.unpack_from('<8I',raw,offset+n*size)
        need(typ != 3,'dynamic interpreter is outside the stock idle runtime')
        if typ == 1:
            need(filesz <= memsz and at+filesz <= len(raw) and virtual+memsz <= 2**32,
                 'bounded ARM load segment required')
            loads += 1
    need(loads,'ARM executable has no load segment')


def role_pins(*, guarded, thermal=False):
    if thermal:
        return dict(PINS, daemon=THERMAL_DAEMON_PIN, pid1=THERMAL_PID1_PIN)
    return dict(PINS, daemon=GUARDED_DAEMON_PIN) if guarded else PINS


def admitted_role_pins(*, guarded, thermal):
    current = role_pins(guarded=guarded, thermal=thermal)
    return (current, dict(current, pid1=THERMAL_CLEANUP_PID1_PIN),
            dict(current, pid1=THERMAL_LIFECYCLE_PID1_PIN)) if thermal else (current,)


def checked_inputs(paths, stack, *, guarded=False, thermal=False):
    held, bodies = [], {}
    admitted = admitted_role_pins(guarded=guarded, thermal=thermal)
    for name in admitted[0]:
        allowed = {cohort[name] for cohort in admitted}
        size = max(length for length, _ in allowed)
        path = Path(paths[name]).absolute()
        need(path.resolve() == path,'direct ordinary input paths required')
        before = _regular(path,size)
        stream = stack.enter_context(_open_regular(path,before))
        opened = os.fstat(stream.fileno())
        raw = stream.read(size+1)
        need((len(raw),sha(raw)) in allowed, 'input differs from the qualified S23e '+name+' role')
        need(metadata(opened) == metadata(os.fstat(stream.fileno())),'input changed while reading')
        if name in ('daemon','pid1'):
            static_arm_elf(raw)
        bodies[name] = raw
        held.append((path,stream,metadata(opened)))
    return bodies,held


def recheck(held):
    for path,stream,before in held:
        need(metadata(os.fstat(stream.fileno())) == before and os.path.samestat(os.fstat(stream.fileno()),path.lstat())
             and path.lstat().st_size == before[6] and path.lstat().st_mtime_ns == before[7],
             'input changed during runtime preparation')


def run(argv, directory):
    # No shell. All debugfs commands are fixed first-party namespace operations.
    # Pin both names so mke2fs cannot inherit a caller epoch or copy staged inode ctimes.
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(argv,cwd=directory,stdin=subprocess.DEVNULL,stdout=output,
            stderr=subprocess.STDOUT,timeout=120,check=False,
            env=dict(os.environ,LC_ALL='C',E2FSPROGS_FAKE_TIME=str(EPOCH),SOURCE_DATE_EPOCH=str(EPOCH)))
        output.seek(0)
        raw = output.read(65537)
    need(result.returncode == 0 and len(raw) <= 65536,'ordinary filesystem tool failed: '+Path(argv[0]).name)
    return raw.decode('utf-8')


def directory_rows(text):
    rows = {}
    for line in text.splitlines():
        if not line.startswith('/'):
            continue
        parts = line.split('/')
        need(len(parts) == 8 and all(parts[i].isdigit() for i in (1,2,3,4)), 'bounded ext2 directory evidence required')
        inode,mode,uid,gid = int(parts[1]),int(parts[2],8),int(parts[3]),int(parts[4])
        name = parts[5]
        if inode == 0:
            need(mode == uid == gid == 0 and not name and parts[6] == '0', 'unallocated ext2 entry differs')
            continue
        need(name and name not in rows,'duplicate or empty ext2 directory name')
        need(uid == gid == 0,'root-owned ext2 runtime namespace required')
        rows[name] = mode
    return rows


def inventory(image, work, expected):
    raw = image.read_bytes()
    need(len(raw) == ROOT_BYTES,'exact 32MiB ext2 root required')
    geometry = analyze_ext2_image(raw)
    expected_dirs = {''}.union(DIRECTORIES,{'lost+found'})
    for directory in sorted(expected_dirs):
        text = run(['debugfs','-R','ls -p /'+directory,str(image)],work)
        rows = directory_rows(text)
        wanted = {'.','..'}
        for path in expected_dirs.union(expected):
            if path and path.rsplit('/',1)[0] == directory and '/' in path:
                wanted.add(path.rsplit('/',1)[-1])
            elif path and not directory and '/' not in path:
                wanted.add(path)
        need(set(rows) == wanted,'ext2 idle runtime namespace differs at /'+directory)
        for name,mode in rows.items():
            if name in ('.','..'):
                need(stat.S_ISDIR(mode),'ext2 dot type differs')
                continue
            path = (directory+'/' if directory else '')+name
            desired = 0o40700 if path == 'lost+found' else 0o40755 if path in expected_dirs else 0o100755 if path in ('bin/management-init','usr/bin/dcentrald') else 0o100644
            need(mode == desired,'ext2 runtime mode differs at /'+path)
    observed = {}
    for index,(path,body) in enumerate(expected.items()):
        name = 'readback-'+str(index)
        run(['debugfs','-R','dump /'+path+' '+name,str(image)],work)
        observed[path] = pin((work/name).read_bytes())
        need(observed[path] == (pin(body) if isinstance(body,bytes) else body),'ext2 runtime file differs at /'+path)
    return {'root_sha256':sha(raw),'root_bytes':len(raw),'ext2_geometry_verified':True,
            'group_count':geometry.group_count,'closed_namespace_verified':True,'files':observed}


def build(paths, output, *, guarded=False, thermal=False):
    _require_backend()
    facts = profile_facts(guarded=guarded, thermal=thermal)
    bootargs = (facts['bootargs'] + '\n').encode()
    output = Path(output).absolute()
    need(output.resolve() == output and not output.exists(),'new direct ordinary output directory required')
    parent = output.parent.lstat()
    need(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid() and not parent.st_mode & 0o022,
         'owned output parent without group/world write required')
    need(all(shutil.which(tool) for tool in ('mke2fs','e2fsck','debugfs')),
         'Linux e2fsprogs tools are required; no install is performed')
    with ExitStack() as stack:
        parent_directory = _Directory(output.parent)
        stack.callback(parent_directory.close)
        bodies,held = checked_inputs(paths,stack,guarded=guarded,thermal=thermal)
        expected = dict(TEXT_FILES,**{'bin/management-init':bodies['pid1'],'usr/bin/dcentrald':bodies['daemon']})
        recheck(held)
        os.mkdir(output.name,mode=0o700,dir_fd=parent_directory.fd)
        directory = _Directory(output,parent=parent_directory)
        stack.callback(directory.close)
        with tempfile.TemporaryDirectory(prefix='.s23e-root-',dir=output) as temporary:
            work = Path(temporary)
            root = work/'root'
            root.mkdir()
            root.chmod(0o755)
            for name in DIRECTORIES:
                (root/name).mkdir(exist_ok=True)
                (root/name).chmod(0o755)
            for name,body in expected.items():
                path = root/name
                path.write_bytes(body)
                path.chmod(0o755 if name in ('bin/management-init','usr/bin/dcentrald') else 0o644)
            for path in [root,*root.rglob('*')]:
                os.utime(path,(EPOCH,EPOCH))
            image = work/'runtime.ext2'
            run(['mke2fs','-q','-t','ext2','-b','1024','-m','0','-F','-U',MEMORY_UUID,
                 '-E','root_owner=0:0,hash_seed='+MEMORY_UUID+',lazy_itable_init=0',
                 '-d',str(root),str(image),'32768'],work)
            commands = []
            for path in ['/',*['/'+name for name in DIRECTORIES],*['/'+name for name in expected]]:
                commands += ['set_inode_field '+path+' uid 0','set_inode_field '+path+' gid 0']
            (work/'ownership.txt').write_text('\n'.join(commands)+'\n')
            run(['debugfs','-w','-f','ownership.txt',str(image)],work)
            run(['e2fsck','-f','-n',str(image)],work)
            observed = inventory(image,work,expected)
            with image.open('rb') as source,(output/'runtime.ext2.gz').open('xb') as target, gzip.GzipFile(fileobj=target,mode='wb',filename='',mtime=0) as compressed:
                shutil.copyfileobj(source,compressed)
            for name,body in [('stock-kernel.zImage',bodies['kernel']),('devicetree.dtb',bodies['dtb']),('BOOTARGS.txt',bootargs)]:
                with (output/name).open('xb') as stream:
                    stream.write(body)
            compressed = (output/'runtime.ext2.gz').read_bytes()
            decoder = zlib.decompressobj(31)
            decoded = decoder.decompress(compressed,ROOT_BYTES+1)
            need(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
                 and len(decoded) == ROOT_BYTES and sha(decoded) == observed['root_sha256'],
                 'one exact complete gzip(ext2) root required')
            recheck(held)
            directory.check()
            files = {'stock-kernel.zImage':pin(bodies['kernel']),'devicetree.dtb':pin(bodies['dtb']),
                     'runtime.ext2.gz':pin(compressed),'BOOTARGS.txt':pin(bootargs)}
            published = []
            for name,expected_pin in files.items():
                item = _File(directory,name,ROOT_BYTES+1024**2)
                stack.callback(item.close)
                need((item.size,item.sha) == (expected_pin['bytes'],expected_pin['sha256']),
                     'prepared output differs from the verified stage: '+name)
                published.append(item)
            result = dict(facts,state='first_party_idle_runtime_prepared',
                          inputs={n:pin(b) for n,b in bodies.items()},files=files,root_inspection=observed)
            manifest_body = (json.dumps(result,indent=2,sort_keys=True)+'\n').encode()
            with (output/'MANIFEST.json').open('xb') as stream:
                stream.write(manifest_body)
            manifest = _File(directory,'MANIFEST.json',1024**2)
            stack.callback(manifest.close)
            need((manifest.size,manifest.sha) == (len(manifest_body),sha(manifest_body)),
                 'manifest changed during publication')
            published.append(manifest)
            need({p.name for p in output.iterdir() if p.is_file()} == OUTPUT_NAMES,'output inventory differs')
            for name in OUTPUT_NAMES:
                with (output/name).open('rb') as stream:
                    os.fsync(stream.fileno())
            directory_fd = os.open(output,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        directory.check()
        need({p.name for p in output.iterdir()} == OUTPUT_NAMES,'final output inventory differs')
        for item in published:
            item.check()
        recheck(held)
        return result


def verify_development_signature(manifest, signature, trusted_key):
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    with ExitStack() as stack:
        held = []
        sidecars = []
        for path, limit in ((signature, 64), (trusted_key, 16384)):
            path = Path(path).absolute()
            need(path.resolve() == path, 'direct ordinary development signature paths required')
            stream = stack.enter_context(_open_regular(path, _regular(path, limit)))
            held.append((path, stream, metadata(os.fstat(stream.fileno()))))
            sidecars.append(stream.read(limit + 1))
        detached, pem = sidecars
        need(len(detached) == 64 and len(pem) <= 16384, 'bounded detached development signature required')
        try:
            public = serialization.load_pem_public_key(pem)
        except (ValueError, UnsupportedAlgorithm) as error:
            raise ValueError('invalid trusted development public key') from error
        need(isinstance(public, Ed25519PublicKey), 'trusted development key must be Ed25519')
        try:
            public.verify(detached, manifest)
        except InvalidSignature as error:
            raise ValueError('S23e detached development manifest signature failed') from error
        recheck(held)
    return {'runtime_development_signature_verified':True,'trusted_development_key_sha256':sha(pem)}


def inspect_bundle(output, *, development_signature=None, trusted_development_key=None):
    """Independently rejoin the fixed profile, output hashes and ext2 contents."""
    _require_backend()
    output = Path(output).absolute()
    with ExitStack() as stack:
        directory = _Directory(output)
        stack.callback(directory.close)
        need({p.name for p in output.iterdir()} == OUTPUT_NAMES,'closed idle bundle inventory required')
        held,raw = {},{}
        for name in OUTPUT_NAMES:
            item = _File(directory,name,ROOT_BYTES+1024**2)
            stack.callback(item.close)
            held[name],raw[name] = item,b''.join(item.chunks())
        need((development_signature is None) == (trusted_development_key is None),
             'inspection requires both the detached development signature and trusted public key')
        signature_fields = verify_development_signature(raw['MANIFEST.json'],development_signature,
            trusted_development_key) if development_signature is not None else {}
        manifest = json.loads(raw['MANIFEST.json'],object_pairs_hook=_unique)
        need(isinstance(manifest,dict),'exact idle manifest object required')
        guarded = manifest.get('daemon_cohort') == GUARDED_DAEMON_COHORT
        thermal = manifest.get('daemon_cohort') == THERMAL_DAEMON_COHORT
        need(not thermal or signature_fields, 'thermal development inspection requires detached signature and trusted key')
        facts = profile_facts(guarded=guarded, thermal=thermal)
        need(set(manifest) == set(facts)|{'state','inputs','files','root_inspection'},
             'exact idle manifest fields required')
        need(all(type(manifest[k]) is type(v) and manifest[k] == v for k,v in facts.items())
             and manifest['state'] == 'first_party_idle_runtime_prepared', 'idle manifest profile or authority differs')
        admitted = admitted_role_pins(guarded=guarded, thermal=thermal)
        need(manifest['inputs'] in [{n:{'bytes':s,'sha256':h} for n,(s,h) in cohort.items()} for cohort in admitted],
             'manifest input roles differ from the qualified profile')
        files = {n:pin(b) for n,b in raw.items() if n != 'MANIFEST.json'}
        need(files == manifest['files'],'bundle content differs from its manifest')
        need(files['stock-kernel.zImage'] == manifest['inputs']['kernel']
             and files['devicetree.dtb'] == manifest['inputs']['dtb']
             and raw['BOOTARGS.txt'] == (facts['bootargs']+'\n').encode(),'stock boot prerequisites differ')
        decoder = zlib.decompressobj(31)
        try:
            decoded = decoder.decompress(raw['runtime.ext2.gz'],ROOT_BYTES+1)
        except zlib.error as error:
            raise ValueError('invalid bounded root gzip') from error
        need(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail and len(decoded) == ROOT_BYTES,
             'one complete bounded ext2 gzip required')
        expected = {n:pin(b) for n,b in TEXT_FILES.items()}
        expected.update({'bin/management-init':manifest['inputs']['pid1'],'usr/bin/dcentrald':manifest['inputs']['daemon']})
        with tempfile.TemporaryDirectory(prefix='s23e-idle-inspect-') as folder:
            work = Path(folder)
            image = work/'root.ext2'
            image.write_bytes(decoded)
            run(['e2fsck','-f','-n',str(image)],work)
            observed = inventory(image,work,expected)
        need(observed == manifest['root_inspection'],'independent root readback differs from manifest')
        for item in held.values():
            item.check()
        return dict(facts,state='first_party_idle_runtime_inspected',files=files,
                    root_inspection=observed,manifest_sha256=sha(raw['MANIFEST.json']),**signature_fields)


def _authenticated_stock_inputs(stock_bmu, stock_inputs):
    """Use the installed Toolbox reader; never import a repository helper."""
    try:
        from dcent_toolbox.core.s23e_sd_inputs import verify_s23e_sd_inputs
    except ImportError as error:
        raise ValueError('Joined preparation needs DCENT_Toolbox with authenticated S23e stock-input support') from error
    result = verify_s23e_sd_inputs(stock_bmu, stock_inputs)
    need(result['board_target'] == 'am2-s23e-u2h'
         and result['source_bmu']['sha256'] == PUBLIC_BMU_SHA256,
         'authenticated stock export does not match the qualified S23e profile')
    for role, name in (('kernel', 'stock-kernel.zImage'), ('dtb', 'devicetree.dtb')):
        size, digest = PINS[role]
        need(result['files'][name] == {'bytes': size, 'sha256': digest},
             'authenticated stock export differs from the qualified '+role)
    return result


def build_from_stock(stock_bmu, stock_inputs, roles, output, *, plan_only=False, thermal=False):
    """Join authenticated public boot inputs to the fixed first-party idle role.

    The original five-file development format and all role/authority constants
    stay owned by build()/inspect_bundle(). This adds no signing, launch or
    physical installation path, and accepts no caller kernel/DTB override.
    """
    need(set(roles) == {'daemon','pid1'},'joined preparation accepts only daemon and pid1 roles')
    stock = Path(stock_inputs).absolute()
    output = Path(output).absolute()
    need(stock.resolve() == stock and output.resolve() == output,
         'direct ordinary stock/output paths required')
    need(output != stock and stock not in output.parents,
         'runtime output must be outside the authenticated stock-input export')
    need(not output.exists(),'new direct ordinary output directory required')
    parent = output.parent.lstat()
    need(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid()
         and not parent.st_mode & 0o022,'owned output parent without group/world write required')
    source = _authenticated_stock_inputs(stock_bmu,stock)
    paths = dict(roles,kernel=stock/'stock-kernel.zImage',dtb=stock/'devicetree.dtb')
    cohort = {'guarded':True, **({'thermal':True} if thermal else {})}
    if plan_only:
        with ExitStack() as stack:
            bodies,held = checked_inputs(paths,stack,**cohort)
            recheck(held)
            runtime = dict(profile_facts(**cohort),state='first_party_idle_runtime_inputs_verified',
                           inputs={name:pin(body) for name,body in bodies.items()})
    else:
        runtime = build(paths,output,**cohort)
    need(_authenticated_stock_inputs(stock_bmu,stock) == source,
         'authenticated stock inputs changed during runtime preparation')
    return {'schema':'dcentos.s23e-u2h-stock-to-development-runtime/v1',
        'state':'first_party_runtime_inputs_verified' if plan_only else 'first_party_runtime_prepared_from_authenticated_stock_inputs',
        'stock_inputs':{'source_bmu':source['source_bmu'],'stock_subtype':source['stock_subtype'],
                        'authentication':source['authentication'],'files':source['files']},
        'runtime':runtime,'output_directory':str(output),'output_created':not plan_only,
        'plan_only':plan_only,'runtime_release_signature_verified':False,
        'stock_loader_signature_admission_verified':False,'permits_hardware_publication':False,
        'physical_boot_validated':False,'model_guest_started':False,
        'device_contact':'none','network_contact':'none','signing_or_publication':False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',nargs='?',choices=('from-stock',),help='Join an authenticated stock export to the fixed unsigned idle runtime')
    parser.add_argument('--stock-bmu',type=Path,help='Original exact public S23e BMU for fresh whole-chain authentication')
    parser.add_argument('--stock-inputs',type=Path,help='Authenticated ordinary S23e input export from DCENT_Toolbox')
    parser.add_argument('--plan-only',action='store_true',help='Check joined stock/role inputs without creating runtime output')
    parser.add_argument('--thermal-development',action='store_true',help='Select the exact isolated thermal test cohort')
    parser.add_argument('--inspect',type=Path,help='Inspect an existing ordinary bundle without original input paths')
    parser.add_argument('--development-signature',type=Path,help='Detached Ed25519 signature on the model manifest')
    parser.add_argument('--trusted-development-key',type=Path,help='Independently trusted development PEM public key')
    for name in PINS:
        parser.add_argument('--'+name,type=Path,help='Exact qualified '+name+' ordinary input')
    parser.add_argument('--output',type=Path,help='New private ordinary bundle directory')
    args = parser.parse_args(argv)
    try:
        if args.command is None:
            need(args.stock_bmu is None and args.stock_inputs is None and not args.plan_only and not args.thermal_development,
                 'stock selectors and plan-only require from-stock')
        need(args.inspect is not None or (args.development_signature is None and args.trusted_development_key is None),
             'detached development signature selectors require --inspect')
        if args.command == 'from-stock':
            need(args.inspect is None and args.kernel is None and args.dtb is None,
                 'from-stock refuses --inspect and kernel/DTB overrides')
            need(args.stock_bmu is not None and args.stock_inputs is not None and args.daemon is not None
                 and args.pid1 is not None and args.output is not None,
                 'from-stock requires stock-bmu, stock-inputs, daemon, pid1 and a new output')
            result = build_from_stock(args.stock_bmu,args.stock_inputs,
                {'daemon':args.daemon,'pid1':args.pid1},args.output,plan_only=args.plan_only,
                **({'thermal':True} if args.thermal_development else {}))
        elif args.inspect:
            need(args.output is None and all(getattr(args,n) is None for n in PINS),'inspect and build selections are separate')
            if args.development_signature is None and args.trusted_development_key is None:
                result = inspect_bundle(args.inspect)
            else:
                result = inspect_bundle(args.inspect,development_signature=args.development_signature,
                                        trusted_development_key=args.trusted_development_key)
        else:
            need(args.output is not None and all(getattr(args,n) is not None for n in PINS),
                 'kernel, dtb, daemon, pid1 and a new output are required')
            result = build({name:getattr(args,name) for name in PINS},args.output)
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        print(json.dumps({'state':'preparation_failed','error':str(error),'model_guest_started':False,
                          'permits_hardware_publication':False}))
        return 2
    print(json.dumps(result,indent=2,sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
