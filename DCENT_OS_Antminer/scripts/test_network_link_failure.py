#!/usr/bin/env python3
"""Exercise real network-start shell branches with fake commands; no host networking."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

PROJECT=Path(__file__).resolve().parents[1]
SOURCE=(PROJECT/'br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S40network').read_text()
SCRATCH=PROJECT/'output/test-network-link-failure'


def executable(path,body):
    path.write_text('#!/bin/sh\n'+body);path.chmod(0o755)


class NetworkStartTests(unittest.TestCase):
    def run_start(self,*,link_status=0,mac=True,address=True,static=None):
        SCRATCH.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='case-',dir=SCRATCH) as tmp:
            job=Path(tmp);bindir=job/'bin';bindir.mkdir();log=job/'calls'
            # Only the three fixed fixture paths differ. Production has no
            # environment override or test-specific route.
            source=SOURCE.replace('STATIC_CONF="/etc/network/static"','STATIC_CONF='+shlex.quote(str(job/'baked'))).replace('PERSISTED_STATIC_CONF="/data/network/static"','PERSISTED_STATIC_CONF='+shlex.quote(str(job/'persisted'))).replace('write_dns_config /etc/resolv.conf','write_dns_config '+shlex.quote(str(job/'resolv.conf')))
            script=job/'S40network';script.write_text(source)
            if static is not None:(job/'persisted').write_text(static)
            executable(bindir/'ip','''line=ip
for arg do line="$line|$arg"; done
printf '%s\\n' "$line" >> "$FIXTURE_LOG"
case "$1:$2" in
    link:set) exit "$FIXTURE_LINK_STATUS" ;;
    addr:show) [ "$FIXTURE_ADDRESS" = yes ] && printf 'inet 192.0.2.10/24 scope global eth0\\n'; exit 0 ;;
esac
exit 0
''')
            executable(bindir/'cat','''[ "$1" = /sys/class/net/eth0/address ] || exit 97
[ "$FIXTURE_MAC" = yes ] || exit 1
printf '52:54:00:12:34:56\\n'
''')
            executable(bindir/'udhcpc','''line=udhcpc
for arg do line="$line|$arg"; done
printf '%s\\n' "$line" >> "$FIXTURE_LOG"
exit 0
''')
            executable(bindir/'sleep','''printf 'sleep|%s\\n' "$*" >> "$FIXTURE_LOG"
exit 0
''')
            # PATH contains no real ip/udhcpc: all possible network commands
            # resolve only to the authored stubs. Parser tools operate on the
            # private fixture files; DNS output is also private.
            for command in ('awk','grep','tr'):(bindir/command).symlink_to('/usr/bin/'+command)
            env={'PATH':str(bindir),'LC_ALL':'C','FIXTURE_LOG':str(log),
                 'FIXTURE_LINK_STATUS':str(link_status),'FIXTURE_MAC':'yes' if mac else 'no',
                 'FIXTURE_ADDRESS':'yes' if address else 'no'}
            result=subprocess.run(['/bin/sh',str(script),'start'],env=env,cwd=job,capture_output=True,text=True,timeout=3)
            calls=log.read_text().splitlines() if log.exists() else []
            dns=(job/'resolv.conf').read_text() if (job/'resolv.conf').exists() else None
            return result,calls,dns

    def test_failed_link_returns_failure_before_dhcp_and_sleep(self):
        result,calls,dns=self.run_start(link_status=19)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(calls,['ip|link|set|eth0|up'])
        self.assertIn('[FAIL]',result.stderr)
        self.assertIn('retry:',result.stderr)
        self.assertIsNone(dns)

    def test_success_preserves_MAC_option_61_and_address_reporting(self):
        result,calls,dns=self.run_start()
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('udhcpc|-i|eth0|-b|-q|-x|0x3d:01525400123456',calls)
        self.assertIn('[OK] Network: 192.0.2.10/24',result.stdout)
        self.assertFalse(any(x.startswith('sleep|') for x in calls),calls)
        self.assertIsNone(dns)

    def test_up_without_address_keeps_background_dhcp_no_carrier_refusal(self):
        result,calls,_=self.run_start(address=False)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('udhcpc|-i|eth0|-b|-q|-x|0x3d:01525400123456',calls)
        self.assertIn('[WAIT] DHCP still acquiring',result.stdout)
        self.assertFalse(any(x.startswith('sleep|') for x in calls),calls)

    def test_missing_MAC_retains_plain_dhcp_fallback(self):
        result,calls,_=self.run_start(mac=False)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('udhcpc|-i|eth0|-b|-q',calls)
        self.assertIn('without a stable client-id',result.stdout)

    def test_success_retains_persisted_static_parser_route_and_dns(self):
        result,calls,dns=self.run_start(static='IP=192.0.2.5\nMASK=255.255.255.0\nGW=192.0.2.1\nDNS=1.1.1.1 8.8.8.8\n')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('ip|addr|add|192.0.2.5/24|dev|eth0',calls)
        self.assertIn('ip|route|add|default|via|192.0.2.1',calls)
        self.assertFalse(any(x.startswith('udhcpc|') for x in calls))
        self.assertEqual(dns,'nameserver 1.1.1.1\nnameserver 8.8.8.8\n')


if __name__=='__main__':unittest.main()
