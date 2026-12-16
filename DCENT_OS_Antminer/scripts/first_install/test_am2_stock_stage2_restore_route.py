# SPDX-License-Identifier: GPL-3.0-only
"""Whole private stage2 flows; synthetic backup bytes and exact external stand-ins."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

import pytest

SCRIPT=Path(os.environ.get('DCENT_AM2_STOCK_STAGE2_SOURCE',Path(__file__).with_name('am2_stock_stage2.sh')))
MAC='02:00:00:00:00:01'
HWID='AUTHORED-HWID-NOT-A-UNIT'
ROOTFS_FAULTS=('missing-rootfs','corrupt-rootfs')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def executable(path,text):
    path.write_text('#!/bin/sh\nset -eu\n'+text)
    path.chmod(0o755)


def run_case(tmp_path,mode='restore-stock-kernel',fault='none'):
    assert os.geteuid()==0,'use the declared isolated Root0 fixture owner'
    assert mode in ('restore-stock-kernel','install','auto-install')
    assert fault in ('none',*ROOTFS_FAULTS,'backup','request','mac','map')
    case=tmp_path/'private-case';case.mkdir()
    assert re.fullmatch(r'[A-Za-z0-9_./-]+',str(case)),'controlled shell-literal-safe paths'
    work=case/'work';work.mkdir(mode=0o700);inputs=work/'inputs';inputs.mkdir()
    bin=case/'bin';bin.mkdir();trace=case/'trace';written=case/'captured-stock-write'
    original=b'AUTHORED STOCK KERNEL; NOT EXECUTABLE OR FIRMWARE\n'.ljust(8388608,b'\0')
    expected_sha=sha(original)
    container=b'AUTHORED BACKUP CONTAINER; NOT FIRMWARE\n'.ljust(1048576,b'\0')+gzip.compress(original,mtime=0)
    assert 1048576<len(container)<=13631488
    window=case/'authored-backup-window';window_bytes=container+bytes(13631488-len(container))
    if fault=='backup':window_bytes=window_bytes[:1048580]+bytes([window_bytes[1048580]^1])+window_bytes[1048581:]
    window.write_bytes(window_bytes)
    native={name:('AUTHORED '+name+'; NOT A KEY OR FIRMWARE\n').encode() for name in ('kernel','rootfs','am2-fabric.itb','dcentrald.toml','env.boot','ssh-authorized_keys','ssh-host-rsa','ssh-host-ed25519','network-static')}
    native['dcentrald.toml']=b'[mining]\nenabled=false\n';native['env.boot']=b'bootargs authored-not-booted\n'
    fields={'schema':'dcentos.am2-stock8-request.v1','source':'stock-8part-single-slot','mac':MAC,'hwid':HWID,'board_target':'am2-s19jpro-zynq','kernel_backup_size':str(len(container)),'kernel_backup_sha256':sha(container),'original_kernel_sha256':expected_sha}
    fields.update({name.replace('.','_').replace('-','_')+'_sha256':sha(data) for name,data in native.items()})
    request=''.join(k+'='+v+'\n' for k,v in fields.items()).encode();anchor=sha(request)
    for name,data in native.items():(inputs/name).write_bytes(data)
    (inputs/'request').write_bytes(request+(b'changed=after-anchor\n' if fault=='request' else b''));(work/'ssh.ready').write_text(anchor+'\n')
    if fault=='missing-rootfs':(inputs/'rootfs').unlink()
    if fault=='corrupt-rootfs':(inputs/'rootfs').write_bytes(b'AUTHORED CHANGED ROOTFS B\n')
    envfile=case/'authored-env';envfile.write_text('dcent_stock_request_sha256='+anchor+'\nminer_hwid='+HWID+'\ndcent_stock_stage=recovery_prepared\n')
    macfile=case/'authored-mac';macfile.write_text(('02:00:00:00:00:02' if fault=='mac' else MAC)+'\n')
    config=case/'private-fw-env.config';config.write_text('AUTHORED CONFIG; NO DEVICE\n');helper=bin/'private-nand-window';probe=case/'probe-written'
    executable(helper,'''printf 'helper %s\n' "$*" >> "$FIX_TRACE"
case "$1" in
lock) [ "$#" = 1 ] || exit 91 ;;
check) [ "$#" = 3 ] && [ "$2" = dual10 ] && [ "$3" = transition-kernel ] || exit 92
       [ "$FIX_FAULT" != map ] || exit 73 ;;
read) [ "$#" = 4 ] && [ "$2" = dual10 ] && [ "$3" = kernel-backup ] && [ "$4" = "$FIX_WORK/kernel-backup.window" ] || exit 93
      cp "$FIX_WINDOW" "$4" ;;
write) [ "$#" = 4 ] && [ "$2" = dual10 ] && [ "$3" = transition-kernel ] && [ "$4" = "$FIX_WORK/original-kernel" ] || exit 94
       cp "$4" "$FIX_WRITTEN" ;;
*) exit 95 ;;
esac
''')
    executable(bin/'fw_printenv','''[ "$#" = 2 ] && [ "$1" = -c ] || exit 91
if [ "$2" = "$FIX_CONFIG" ]; then
    printf '%s\n' 'fw_printenv unit' >> "$FIX_TRACE"; cat "$FIX_ENV"
elif [ "$2" = "$FIX_WORK/env-probe/config" ]; then
    [ -f "$FIX_PROBE" ] || exit 92
    printf '%s\n' 'fw_printenv probe' >> "$FIX_TRACE"; printf '%s\n' 'dcent_probe=after'
else exit 93; fi
''')
    executable(bin/'fw_setenv','''[ "$#" = 4 ] && [ "$1" = -c ] && [ "$2" = "$FIX_WORK/env-probe/config" ] && [ "$3" = --script ] && [ "$4" = "$FIX_WORK/env-probe/change" ] || exit 91
expected=$(printf '%s\n' 'dcent_probe=after' 'dcent_remove=')
[ "$(cat "$4")" = "$expected" ] || exit 92
printf '%s\n' 'fw_setenv ordinary-probe-only' >> "$FIX_TRACE"
: > "$FIX_PROBE"
''')
    executable(bin/'sync','''[ "$#" = 0 ] || exit 91
printf '%s\n' 'sync private-state stand-in' >> "$FIX_TRACE"
''')
    for name in ('ubiformat','ubiattach','ubidetach','ubimkvol','ubiupdatevol','mount','umount','reboot'):
        executable(bin/name,"printf '%s\\n' 'FORBIDDEN "+name+"' >> \"$FIX_TRACE\"\nexit 99\n")
    original_script=SCRIPT.read_text()
    replacements=[('WORK=/tmp/dcent-stock-recovery','WORK='+str(work),1),('HELPER=/usr/libexec/dcent-am2-nand-window','HELPER='+str(helper),1),('LOCK=/tmp/dcent-am2-stock8.lock','LOCK='+str(case/'private-lock'),1),('/sys/class/net/eth0/address',str(macfile),1),('/var/lock',str(case/'private-var-lock'),1),('/etc/fw_env.config',str(config),4),('/sys/class/ubi/',str(case/'private-sys-ubi')+'/',6),('/dev/mtd7',str(case/'private-mtd7'),1),('/dev/ubi',str(case/'private-dev-ubi'),3)]
    adapted=original_script
    for before,after,count in replacements:
        assert adapted.count(before)==count,(before,'declared private path adaptation count')
        adapted=adapted.replace(before,after)
    restored=adapted
    for before,after,count in reversed(replacements):restored=restored.replace(after,before)
    assert restored==original_script,'only the declared private absolute paths change'
    script=case/'stage2-private.sh';script.write_text(adapted);script.chmod(0o755)
    env={'PATH':str(bin)+':/usr/bin:/bin','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1','FIX_WORK':str(work),'FIX_TRACE':str(trace),'FIX_WINDOW':str(window),'FIX_WRITTEN':str(written),'FIX_ENV':str(envfile),'FIX_CONFIG':str(config),'FIX_PROBE':str(probe),'FIX_FAULT':fault}
    result=subprocess.run(['/bin/sh',str(script),mode],cwd=case,env=env,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=25)
    events=trace.read_text().splitlines() if trace.exists() else []
    actual=written.read_bytes() if written.exists() else None
    record=dict(mode=mode,fault=fault,script_returncode=result.returncode,stdout=result.stdout,stderr=result.stderr,events=events,stock_write_performed=actual is not None,written_bytes=len(actual) if actual is not None else 0,written_sha256=sha(actual) if actual is not None else None,expected_stock_sha256=expected_sha,anchor=anchor,request_hash_matches_anchor=sha((inputs/'request').read_bytes())==anchor,native_rootfs_exists=(inputs/'rootfs').exists(),native_rootfs_matches_request=(inputs/'rootfs').is_file() and sha((inputs/'rootfs').read_bytes())==fields['rootfs_sha256'],state=(work/'state').read_text().strip() if (work/'state').exists() else None,work=str(work),private_case=str(case),source_sha256=sha(original_script.encode()),declared_path_adaptations=[dict(before=a,after=b,count=n) for a,b,n in replacements],real_device_NAND_environment_keys_or_firmware_used=False)
    assert not any(x.startswith('FORBIDDEN ') for x in events),'no real installation or device operation may be reached'
    print('AM2_STAGE2_RESTORE_ROUTE '+json.dumps(record,sort_keys=True),flush=True)
    return record,actual,original


def assert_restore(record,actual,original):
    assert record['script_returncode']==0,'verified stock-kernel restore must not depend on unrelated native rootfs bytes'
    assert actual==original and record['written_bytes']==8388608
    assert record['state']=='stock_boot_window_restored'
    assert record['stderr']=='' and 'state=stock_boot_window_restored\n' in record['stdout']
    assert [x for x in record['events'] if x.startswith('helper write ')]==['helper write dual10 transition-kernel '+record['work']+'/original-kernel']
    assert 'fw_setenv ordinary-probe-only' in record['events'] and 'fw_printenv probe' in record['events']


def test_restore_missing_native_rootfs_uses_verified_backup(tmp_path):
    record,actual,original=run_case(tmp_path,fault='missing-rootfs')
    assert record['request_hash_matches_anchor'] and not record['native_rootfs_exists']
    if record['script_returncode']!=0:assert record['script_returncode']==1 and 'input_not_regular' in record['stderr'] and not record['stock_write_performed']
    assert_restore(record,actual,original)


def test_restore_corrupt_native_rootfs_uses_verified_backup(tmp_path):
    record,actual,original=run_case(tmp_path,fault='corrupt-rootfs')
    assert record['request_hash_matches_anchor'] and record['native_rootfs_exists'] and not record['native_rootfs_matches_request']
    if record['script_returncode']!=0:assert record['script_returncode']==1 and 'input_changed' in record['stderr'] and not record['stock_write_performed']
    assert_restore(record,actual,original)


def test_healthy_restore_writes_only_verified_original_kernel(tmp_path):
    record,actual,original=run_case(tmp_path);assert_restore(record,actual,original)


def test_corrupt_backup_refuses_stock_write(tmp_path):
    record,actual,original=run_case(tmp_path,fault='backup')
    assert record['script_returncode']==1 and 'backup_readback' in record['stderr'] and actual is None
    assert any(x.startswith('helper read dual10 kernel-backup ') for x in record['events'])


def test_changed_request_refuses_before_helper_or_stock_write(tmp_path):
    record,actual,original=run_case(tmp_path,fault='request')
    assert record['script_returncode']==1 and 'request_changed' in record['stderr'] and actual is None
    assert not any(x.startswith('helper ') for x in record['events'])


def test_changed_mac_refuses_stock_write(tmp_path):
    record,actual,original=run_case(tmp_path,fault='mac')
    assert record['script_returncode']==1 and 'unit_changed' in record['stderr'] and actual is None
    assert not any(x.startswith('helper read ') for x in record['events'])


def test_wrong_map_refuses_stock_write(tmp_path):
    record,actual,original=run_case(tmp_path,fault='map')
    assert record['script_returncode']==1 and 'exact_recovery_map' in record['stderr'] and actual is None
    assert not any(x.startswith('helper read ') for x in record['events'])


def test_install_modes_still_refuse_missing_or_corrupt_native_rootfs(tmp_path):
    for mode in ('install','auto-install'):
        for fault in ROOTFS_FAULTS:
            child=tmp_path/(mode+'-'+fault);child.mkdir()
            record,actual,original=run_case(child,mode=mode,fault=fault)
            assert record['script_returncode']==1 and ('input_not_regular' if fault=='missing-rootfs' else 'input_changed') in record['stderr'] and actual is None
            assert not any(x.startswith('helper read ') or x=='fw_setenv ordinary-probe-only' for x in record['events'])
