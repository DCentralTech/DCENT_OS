# SPDX-License-Identifier: GPL-3.0-only
"""Whole-flow private bootstrap fixtures. No real key, device, NAND or network."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile

import pytest

SCRIPT=Path(os.environ.get('DCENT_AM2_STOCK_BOOTSTRAP_SOURCE',Path(__file__).with_name('am2_stock_bootstrap.sh')))
MEMBERS=('am2-fabric.itb','dcentrald.toml','env.boot','kernel','network-static','request','rootfs','ssh-authorized_keys','ssh-host-ed25519','ssh-host-rsa')
MAC='02:00:00:00:00:01'
HWID='AUTHORED-HWID-NOT-A-UNIT'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def executable(path,text):
    path.write_text('#!/bin/sh\nset -eu\n'+text)
    path.chmod(0o755)


def run_case(tmp_path,mode):
    assert os.geteuid()==0, 'run only in the declared isolated Root0 fixture profile'
    assert mode in ('healthy','verbose-error','nonregular','names-error')
    case=tmp_path/'private-case'
    case.mkdir()
    assert re.fullmatch(r'[A-Za-z0-9_./-]+',str(case)), 'controlled fixture path must be shell-literal safe'
    bin=case/'bin';bin.mkdir()
    inputs=case/'authored-inputs';inputs.mkdir()
    data={name:('AUTHORED '+name+'; NOT A KEY OR FIRMWARE\n').encode() for name in MEMBERS if name!='request'}
    data['dcentrald.toml']=b'[mining]\nenabled=false\n'
    request={'schema':'dcentos.am2-stock8-request.v1','source':'stock-8part-single-slot','mac':MAC,'hwid':HWID,'board_target':'am2-s19jpro-zynq'}
    request.update({name.replace('.','_').replace('-','_')+'_sha256':sha(value) for name,value in data.items()})
    data['request']=''.join(key+'='+value+'\n' for key,value in request.items()).encode()
    anchor=sha(data['request'])
    for name,value in data.items():(inputs/name).write_bytes(value)
    payload=io.BytesIO()
    with tarfile.open(fileobj=payload,mode='w') as tar:
        for name in MEMBERS:
            entry=tarfile.TarInfo(name);entry.size=len(data[name]);tar.addfile(entry,io.BytesIO(data[name]))
    body=payload.getvalue()
    header=('schema=dcentos.am2-stock8-migration.v1\nmac='+MAC+'\nrequest_sha256='+anchor+'\npayload_size='+str(len(body))+'\npayload_sha256='+sha(body)+'\n').encode()
    assert len(header)<512
    window=case/'authored-migration-window';window.write_bytes(header+bytes(1048576-len(header))+body)
    envfile=case/'authored-env';envfile.write_text('dcent_stock_request_sha256='+anchor+'\nminer_hwid='+HWID+'\n')
    macfile=case/'authored-mac';macfile.write_text(MAC+'\n')
    names=case/'names';names.write_text(''.join(name+'\n' for name in MEMBERS))
    verbose=case/'verbose';lines=['-rw------- authored/fixture '+str(len(data[name]))+' 2026-10-26 00:00 '+name for name in MEMBERS]
    if mode=='nonregular':lines[0]='d'+lines[0][1:]
    verbose.write_text('\n'.join(lines)+'\n')
    trace=case/'trace';work=case/'work';config=case/'private-fw-env.config';dropbear=case/'private-dropbear';lock=case/'private-lock'
    helper=bin/'private-nand-window'
    executable(helper,'''[ "$#" = 4 ] && [ "$1" = read ] && [ "$2" = dual10 ] && [ "$3" = migration ] || exit 91
printf '%s\n' 'helper read dual10 migration' >> "$FIX_TRACE"
cp "$FIX_WINDOW" "$4"
''')
    executable(bin/'fw_printenv','''[ "$#" = 2 ] && [ "$1" = -c ] && [ "$2" = "$FIX_CONFIG" ] || exit 92
printf '%s\n' 'fw_printenv -c' >> "$FIX_TRACE"
cat "$FIX_ENV"
''')
    executable(bin/'tar','''case "$1" in
-tf)
    [ "$#" = 2 ] && [ -f "$2" ] || exit 93
    printf '%s\n' 'tar -tf' >> "$FIX_TRACE"
    cat "$FIX_NAMES"
    [ "$FIX_MODE" != names-error ] || exit 73
    ;;
-tvf)
    [ "$#" = 2 ] && [ -f "$2" ] || exit 94
    printf '%s\n' 'tar -tvf' >> "$FIX_TRACE"
    cat "$FIX_VERBOSE"
    if [ "$FIX_MODE" = verbose-error ]; then
        printf '%s\n' 'tar -tvf complete rc=73' >> "$FIX_TRACE"
        exit 73
    fi
    printf '%s\n' 'tar -tvf complete rc=0' >> "$FIX_TRACE"
    ;;
-xf)
    [ "$#" = 4 ] && [ "$3" = -C ] && [ "$4" = "$FIX_WORK/inputs" ] || exit 95
    printf '%s\n' 'tar -xf' >> "$FIX_TRACE"
    cp -R "$FIX_INPUTS/." "$4/"
    ;;
*) exit 96 ;;
esac
''')
    executable(bin/'uci','''case "$*" in
'set dropbear.@dropbear[0].PasswordAuth=0'|'set dropbear.@dropbear[0].RootPasswordAuth=0'|'commit dropbear') ;;
*) exit 97 ;;
esac
printf 'uci %s\n' "$*" >> "$FIX_TRACE"
''')
    original=SCRIPT.read_text()
    replacements=[('WORK=/tmp/dcent-stock-recovery','WORK='+str(work),1),('HELPER=/usr/libexec/dcent-am2-nand-window','HELPER='+str(helper),1),('/etc/fw_env.config',str(config),2),('/var/lock',str(lock),1),('/sys/class/net/eth0/address',str(macfile),1),('/etc/dropbear',str(dropbear),6)]
    adapted=original
    for before,after,count in replacements:
        assert adapted.count(before)==count, (before,'declared path adaptation')
        adapted=adapted.replace(before,after)
    restored=adapted
    for before,after,count in reversed(replacements):restored=restored.replace(after,before)
    assert restored==original, 'only the six declared absolute path adaptations'
    private_script=case/'bootstrap-private.sh';private_script.write_text(adapted);private_script.chmod(0o755)
    env={'PATH':str(bin)+':/usr/bin:/bin','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1','FIX_MODE':mode,'FIX_TRACE':str(trace),'FIX_WINDOW':str(window),'FIX_CONFIG':str(config),'FIX_ENV':str(envfile),'FIX_NAMES':str(names),'FIX_VERBOSE':str(verbose),'FIX_INPUTS':str(inputs),'FIX_WORK':str(work)}
    result=subprocess.run(['/bin/sh',str(private_script)],cwd=case,env=env,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=20)
    events=trace.read_text().splitlines() if trace.exists() else []
    ready=work/'ssh.ready';extracted='tar -xf' in events
    record=dict(mode=mode,script_returncode=result.returncode,events=events,extracted=extracted,ready=ready.exists(),stdout=result.stdout,stderr=result.stderr,anchor=anchor,work=str(work),private_case=str(case),source_sha256=sha(original.encode()),declared_path_adaptations=[dict(before=a,after=b,count=n) for a,b,n in replacements],authored_key_markers_only=True,real_device_NAND_network_or_keys_used=False)
    if ready.exists():assert ready.read_text()==anchor+'\n'
    return record,work,dropbear,data


def test_complete_regular_verbose_listing_error_stops_before_extract_or_ready(tmp_path):
    record,work,dropbear,data=run_case(tmp_path,'verbose-error')
    assert record['events'][:4]==['fw_printenv -c','helper read dual10 migration','tar -tf','tar -tvf']
    assert 'tar -tvf complete rc=73' in record['events']
    if record['script_returncode']==0:
        assert record['extracted'] and record['ready'] and record['stdout']=='state=stock_recovery_inputs_ready\n'
    else:
        assert record['script_returncode']==1 and 'archive_invalid' in record['stderr']
    print('AM2_BOOTSTRAP_TAR_STATUS '+json.dumps(record,sort_keys=True),flush=True)
    assert record['script_returncode']==1 and not record['extracted'] and not record['ready'], \
        'complete regular verbose listing plus tar73 must stop before extraction and ssh.ready'


def test_healthy_regular_listing_preserves_full_bootstrap_handoff(tmp_path):
    record,work,dropbear,data=run_case(tmp_path,'healthy')
    assert record['script_returncode']==0 and record['extracted'] and record['ready']
    assert record['stdout']=='state=stock_recovery_inputs_ready\n' and record['stderr']==''
    assert [x for x in record['events'] if x.startswith('tar ')]==['tar -tf','tar -tvf','tar -tvf complete rc=0','tar -xf']
    assert (dropbear/'authorized_keys').read_bytes()==data['ssh-authorized_keys']
    assert (dropbear/'dropbear_rsa_host_key').read_bytes()==data['ssh-host-rsa']
    assert (dropbear/'dropbear_ed25519_host_key').read_bytes()==data['ssh-host-ed25519']
    assert not (work/'payload.tar').exists()


def test_nonregular_verbose_member_still_refuses_before_extract(tmp_path):
    record,work,dropbear,data=run_case(tmp_path,'nonregular')
    assert record['script_returncode']==1 and 'archive_nonregular_member' in record['stderr']
    assert not record['extracted'] and not record['ready']


def test_checked_name_listing_error_remains_a_refusal(tmp_path):
    record,work,dropbear,data=run_case(tmp_path,'names-error')
    assert record['script_returncode']==1 and 'archive_invalid' in record['stderr']
    assert [x for x in record['events'] if x.startswith('tar ')]==['tar -tf']
    assert not record['extracted'] and not record['ready']
