#!/usr/bin/env python3
"""Actual bounded-file and loopback HTTPS recovery observations; run with fakeroot."""
from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

import test_dashboard_tls as tls_harness

BOOT = '12345678-1234-1234-1234-123456789abc'
OTHER = '87654321-4321-4321-4321-cba987654321'
PIN = 'a' * 64
ROUTE = '/api/dashboard/boot-observations'


class BootObservationTests(unittest.TestCase):
    def setUp(self):
        self.harness = tls_harness.DashboardTlsTests()
        self.harness.setUp()
        self.addCleanup(self.harness.tearDown)
        self.module = self.harness.overlay('zynq')
        self.root = self.harness.root / 'observed-root'
        self.root.mkdir(mode=0o755)
        self.assertEqual(self.root.stat().st_uid, 0, 'run this test under fakeroot for actual uid/gid fixtures')
        self.module.BOOT_OBSERVATION_ROOT = str(self.root)
        self.fixture('am1-s9se')

    def write(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        for directory in path.parents:
            if directory == self.root:
                break
            directory.chmod(0o755)
        path.write_bytes(value if isinstance(value, bytes) else value.encode())
        path.chmod(0o644)
        return path

    def fixture(self, target):
        family = 'bm1391' if target in ('am1-s15', 'am1-t15') else 'c43'
        self.family = family
        self.write('etc/dcentos/board_target', target + '\n')
        self.write('proc/sys/kernel/random/boot_id', BOOT + '\n')
        self.write(f'etc/dcentos/{family}-data-uuid', OTHER + '\n')
        self.write(f'etc/dcentos/{family}-bitstream.sha256', PIN + '\n')
        self.write(f'run/dcentos/{family}-sd-data-ready', OTHER + '\n')
        self.write(f'run/dcentos/{family}-boot-cut-ready', BOOT + '\n')
        fabric = {'schema': 1, 'boot_id': BOOT, 'bitstream_sha256': PIN,
                  'load_completed': True, 'prog_done': True}
        if family == 'bm1391':
            fabric['board_target'] = target
        cutoff = {'schema': 1, 'boot_id': BOOT, 'board_target': target, 'mining_admission': False,
                  'kind': 'source_gpio_high_observation' if family == 'bm1391'
                  else 'c43_present_reset_pic_off_and_quiet_observation'}
        self.write(f'run/dcentos/{family}-fabric.json', json.dumps(fabric))
        self.write(f'run/dcentos/{family}-boot-cut.json', json.dumps(cutoff))

    def observation(self, name):
        result = self.module.get_boot_observations()
        self.assertEqual(result['hardware_admission'], 'not_evaluated')
        return result['observations'][name]

    def test_all_four_exact_declared_targets_never_grant_admission_or_leak_ids(self):
        for target in ('am1-s9se', 'am1-s9k', 'am1-s15', 'am1-t15'):
            with self.subTest(target=target):
                self.fixture(target)
                result = self.module.get_boot_observations()
                self.assertEqual(result['declared_target'], target)
                self.assertEqual(result['identity_source'], 'image_declaration')
                self.assertEqual(result['applicability'], 'applicable')
                self.assertEqual(result['hardware_admission'], 'not_evaluated')
                self.assertEqual(result['observations']['fabric_record'], 'current_boot_record')
                self.assertEqual(result['observations']['cutoff_record'], 'current_boot_record')
                self.assertEqual(result['observations']['data_identity'], 'matches')
                self.assertNotIn(BOOT, json.dumps(result))
                self.assertNotIn(OTHER, json.dumps(result))
                self.assertNotIn(PIN, json.dumps(result))
                self.assertNotIn('ready', result)
                self.assertNotIn('alive', result)

    def test_missing_stale_mismatched_and_invalid_current_boot_remain_distinct(self):
        path = self.root / 'run/dcentos/c43-boot-cut-ready'
        path.unlink()
        self.assertEqual(self.observation('cutoff_marker'), 'missing')
        self.write('run/dcentos/c43-boot-cut-ready', OTHER)
        self.assertEqual(self.observation('cutoff_marker'), 'mismatch')
        self.write('run/dcentos/c43-sd-data-ready', BOOT)
        self.assertEqual(self.observation('data_identity'), 'mismatch')
        path = self.root / 'run/dcentos/c43-fabric.json'
        value = json.loads(path.read_text()); value['boot_id'] = OTHER
        path.write_text(json.dumps(value))
        self.assertEqual(self.observation('fabric_record'), 'stale_boot')
        self.write('proc/sys/kernel/random/boot_id', 'not-a-boot-id')
        self.assertEqual(self.observation('current_boot'), 'malformed')
        self.assertEqual(self.observation('fabric_record'), 'unavailable')
        self.assertEqual(self.observation('cutoff_record'), 'unavailable')

    def test_foreign_and_unreadable_declarations_do_not_inspect_family_files(self):
        self.write('etc/dcentos/board_target', '<script>private-unknown-target</script>')
        with patch.object(self.module.os, 'read', wraps=os.read) as reader:
            result = self.module.get_boot_observations()
        self.assertEqual(result['applicability'], 'not_applicable')
        self.assertIsNone(result['declared_target'])
        self.assertNotIn('private-unknown-target', json.dumps(result))
        self.assertLessEqual(reader.call_count, 2)
        (self.root / 'etc/dcentos/board_target').unlink()
        self.assertEqual(self.module.get_boot_observations()['observations'], {'image_target': 'missing'})

    def test_unsafe_file_and_parent_metadata_are_unavailable(self):
        path = self.root / 'run/dcentos/c43-fabric.json'
        for target, field in [(path, 'st_uid'), (path, 'st_gid'), (path.parent, 'st_uid')]:
            with self.subTest(target=target, field=field):
                os.chown(target, 123 if field == 'st_uid' else 0, 123 if field == 'st_gid' else 0)
                self.assertEqual(self.observation('fabric_record'), 'unavailable')
                os.chown(target, 0, 0)
        for target in (path, path.parent, self.root):
            old = stat.S_IMODE(target.stat().st_mode)
            target.chmod(old | 0o020)
            self.assertIn(self.module.get_boot_observations()['applicability'], ('applicable', 'unavailable'))
            if target != self.root:
                self.assertEqual(self.observation('fabric_record'), 'unavailable')
            else:
                self.assertEqual(self.module.get_boot_observations()['observations'], {'image_target': 'unavailable'})
            target.chmod(old)

    def test_symlink_files_and_each_parent_are_never_followed(self):
        path = self.root / 'run/dcentos/c43-fabric.json'
        outside = self.harness.root / 'private'; outside.write_text('secret')
        before = outside.stat()
        path.unlink(); path.symlink_to(outside)
        self.assertEqual(self.observation('fabric_record'), 'unavailable')
        path.unlink(); path.symlink_to('does-not-exist')
        self.assertEqual(self.observation('fabric_record'), 'unavailable')
        path.unlink(); self.fixture('am1-s9se')
        for relative in ('run/dcentos', 'run', 'etc/dcentos', 'etc', 'proc/sys/kernel/random',
                         'proc/sys/kernel', 'proc/sys', 'proc'):
            with self.subTest(parent=relative):
                parent = self.root / relative; moved = parent.with_name(parent.name + '-held')
                parent.rename(moved); parent.symlink_to(moved, target_is_directory=True)
                result = self.module.get_boot_observations()
                self.assertNotIn('current_boot_record', result['observations'].values())
                parent.unlink(); moved.rename(parent)
        self.assertEqual(outside.read_text(), 'secret')
        self.assertEqual(outside.stat().st_mtime_ns, before.st_mtime_ns)

    def test_nonregular_oversized_and_non_utf8_inputs_are_not_read(self):
        path = self.root / 'run/dcentos/c43-fabric.json'
        for kind in ('fifo', 'directory', 'oversized'):
            path.unlink()
            if kind == 'fifo':
                os.mkfifo(path, 0o600)
            elif kind == 'directory':
                path.mkdir()
            else:
                path.write_bytes(b'x' * 1025)
            with self.subTest(kind=kind), patch.object(self.module.os, 'read', wraps=os.read) as read:
                self.assertEqual(self.module._boot_observation_read('run/dcentos/c43-fabric.json'), ('unavailable', None))
                read.assert_not_called()
            if kind == 'directory':
                path.rmdir(); path.touch()
        self.write('run/dcentos/c43-fabric.json', b'\xff')
        self.assertEqual(self.observation('fabric_record'), 'unavailable')
        with self.assertRaises(KeyError):
            self.module._boot_observation_read('../../data/dcent/auth.json')

    def test_json_duplicates_nonfinite_wrong_types_foreign_targets_and_pins(self):
        path = self.root / 'run/dcentos/c43-fabric.json'
        original = json.loads(path.read_text())
        bad = [json.dumps(original).replace('"schema": 1', '"schema": 1, "schema": 1'),
               '{', '[]', json.dumps({**original, 'schema': True}),
               json.dumps({**original, 'prog_done': 1}),
               json.dumps({**original, 'boot_id': BOOT, 'unexpected': float('nan')}),
               '[' * 510 + '0' + ']' * 510]
        for text in bad:
            with self.subTest(text=text[:50]):
                path.write_text(text)
                self.assertEqual(self.observation('fabric_record'), 'malformed')
        path.write_text(json.dumps({**original, 'bitstream_sha256': 'b' * 64}))
        self.assertEqual(self.observation('fabric_record'), 'pin_mismatch')
        self.fixture('am1-s15')
        path = self.root / 'run/dcentos/bm1391-fabric.json'
        value = json.loads(path.read_text()); value['board_target'] = 'am1-t15'; path.write_text(json.dumps(value))
        self.assertEqual(self.observation('fabric_record'), 'malformed')
        path = self.root / 'run/dcentos/bm1391-boot-cut.json'
        value = json.loads(path.read_text()); value['mining_admission'] = True; path.write_text(json.dumps(value))
        self.assertEqual(self.observation('cutoff_record'), 'malformed')

    def test_bounded_read_handles_proc_size_zero_and_observes_changes(self):
        path = self.root / 'proc/sys/kernel/random/boot_id'
        original = os.fstat
        def zero_size(fd):
            info = original(fd)
            if info.st_ino == path.stat().st_ino:
                fields = list(info); fields[6] = 0
                return os.stat_result(fields)
            return info
        with patch.object(self.module.os, 'fstat', side_effect=zero_size):
            self.assertEqual(self.observation('current_boot'), 'observed')
        calls = 0
        def changed(fd):
            nonlocal calls
            info = original(fd)
            if info.st_ino == path.stat().st_ino:
                calls += 1
                if calls == 2:
                    fields = list(info); fields[6] = info.st_size + 1
                    return os.stat_result(fields)
            return info
        with patch.object(self.module.os, 'fstat', side_effect=changed):
            self.assertEqual(self.observation('current_boot'), 'unavailable')

    def test_observer_has_no_execution_write_or_nonallowlisted_read_effects(self):
        original = self.module.os.open
        opens = []
        def reading(path, flags, *args, **kwargs):
            self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
            self.assertFalse(flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            opens.append(str(path))
            return original(path, flags, *args, **kwargs)
        with patch.object(self.module.os, 'open', side_effect=reading), \
             patch.object(self.module.os, 'write', side_effect=AssertionError('write')), \
             patch.object(self.module.subprocess, 'run', side_effect=AssertionError('process')), \
             patch.object(self.module.subprocess, 'Popen', side_effect=AssertionError('process')), \
             patch.object(self.module, 'run_cmd', side_effect=AssertionError('command')), \
             patch.object(self.module.socket, 'socket', side_effect=AssertionError('network')):
            self.assertEqual(self.observation('fabric_record'), 'current_boot_record')
        self.assertTrue(opens)
        self.assertFalse(any('sysfs' in name or name == 'dev' or name == 'data' for name in opens))

    def test_https_exact_route_stays_local_with_backend_404_and_preserves_health(self):
        def not_found(handler):
            handler.server.calls.append((handler.command, handler.path, dict(handler.headers)))
            handler.send_error(404)
        with patch.object(tls_harness.Backend, 'handle_api', not_found):
            module, backend, port, _, _ = self.harness.servers_for('zynq')
            module.BOOT_OBSERVATION_ROOT = str(self.root)
            status, headers, body = self.harness.request(port, 'GET', ROUTE)
            self.assertEqual(status, 200)
            self.assertEqual(headers['Cache-Control'], 'no-store')
            self.assertEqual(json.loads(body)['hardware_admission'], 'not_evaluated')
            self.assertEqual(backend.calls, [])
            for route in (ROUTE + '?details=1', '/api/config', '/api/status'):
                self.assertEqual(self.harness.request(port, 'GET', route)[0], 404)
                self.assertEqual(backend.calls[-1][1], route)
            before = len(backend.calls)
            health = {'pid': None, 'alive': False, 'api_bound': False, 'dcentrald_status': 'dead'}
            with patch.object(module, 'get_dashboard_health', return_value=health):
                self.assertEqual(json.loads(self.harness.request(port, 'GET', '/api/dashboard/health')[2]), health)
            self.assertEqual(len(backend.calls), before)
            Path(module.RELEASE_IMAGE_MARKER).write_text('fixture')
            with patch.object(module.subprocess, 'run', side_effect=AssertionError('unauthorized restart')):
                self.assertEqual(self.harness.request(port, 'POST', '/api/dashboard/restart-dcentrald', body=b'{}')[0], 401)

    def test_https_unavailable_backend_and_cross_origin_keep_existing_boundaries(self):
        module, backend, port, _, _ = self.harness.servers_for('zynq')
        module.BOOT_OBSERVATION_ROOT = str(self.root)
        with socket.socket() as unavailable:
            unavailable.bind(('127.0.0.1', 0))
            module.DCENTRALD_PORT = unavailable.getsockname()[1]
            with patch.object(module.DCENTosHandler, '_proxy_to_dcentrald', side_effect=AssertionError('proxy')):
                self.assertEqual(self.harness.request(port, 'GET', ROUTE)[0], 200)
                self.assertEqual(self.harness.request(port, 'GET', ROUTE, headers={'Origin': 'https://foreign.invalid'})[0], 403)
                self.assertEqual(self.harness.request(port, 'GET', ROUTE, headers={'Host': 'bad.invalid'})[0], 403)
        self.assertEqual(backend.calls, [])

    def test_recovery_page_uses_text_nodes_and_local_read_only_observations(self):
        page = (tls_harness.PROJECT / 'br2_external_dcentos/board/zynq/rootfs-overlay/root/web/static/recovery.html').read_text()
        self.assertIn('aria-labelledby="boot-heading"', page)
        self.assertIn('role="status"', page)
        self.assertIn('fetch("' + ROUTE + '", { cache: "no-store" })', page)
        section = page[page.index('  function fillBootObservations()'):page.index('  window.restartDaemon')]
        self.assertIn('textContent', section)
        self.assertNotIn('innerHTML', section)
        self.assertNotIn('method:', section)
        self.assertIn('Restarting alone cannot replace these records.', page)
        self.assertIn('Configuration becomes available when the mining service is running.', page)

    def test_actual_recovery_javascript_renders_untrusted_text_and_clears_stale_rows(self):
        page = tls_harness.PROJECT / 'br2_external_dcentos/board/zynq/rootfs-overlay/root/web/static/recovery.html'
        script = r'''
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const html = fs.readFileSync(process.argv[1], 'utf8');
function element() {
  const node = {textContent:'', hidden:false, children:[], appendChild(child) { this.children.push(child); }};
  Object.defineProperty(node, 'innerHTML', {set() { throw Error('unsafe HTML'); }});
  return node;
}
const elements = new Map();
const intervals = [];
const target = '<img src=x onerror=alert(1)>';
let record = {schema:'dcentos.dashboard.boot-observations/v1', applicability:'applicable',
  hardware_admission:'not_evaluated', declared_target:target,
  observations:{current_boot:'observed', data_identity:'matches', cutoff_marker:'missing',
    fabric_record:'<script>unsafe</script>', cutoff_record:'stale_boot'}};
const calls = [];
const context = {document:{getElementById(id) {if (!elements.has(id)) elements.set(id,element()); return elements.get(id);},
  createElement:element}, window:{}, setTimeout() {}, setInterval(fn) {intervals.push(fn);},
  fetch(path, options) {calls.push([path,options]); return Promise.resolve({ok:true,
    json() {return Promise.resolve(path.endsWith('boot-observations') ? record : null);}});}};
vm.runInNewContext(html.slice(html.lastIndexOf('<script>') + 8).split('</script>')[0], context);
async function flush() {for (let i=0;i<8;i++) await Promise.resolve();}
(async () => {
 await flush();
 assert.equal(elements.get('boot-target').textContent, 'Miner model: Unavailable');
 assert.equal(elements.get('boot-observations').hidden,false);
 const values=elements.get('boot-observation-rows').children.map(row=>row.children[1].textContent);
 assert(values.includes('Missing')); assert(values.includes('Unavailable')); assert(values.includes('From another boot'));
 assert.equal(elements.get('boot-summary').textContent,'Dashboard available. The observations below can help explain why mining has not started. Mining setup must still pass its normal checks.');
 for (const [key,label] of Object.entries({'am1-s9se':'S9 SE','am1-s9k':'S9k','am1-s15':'S15','am1-t15':'T15'})) {
   record={...record,declared_target:key}; intervals[1](); await flush();
   assert.equal(elements.get('boot-target').textContent,'Miner model: '+label);
 }
 const call=calls.find(item=>item[0].endsWith('boot-observations'));
 assert.equal(call[1].cache,'no-store'); assert.equal(call[1].method,undefined);
 record={...record, applicability:'not_applicable'};
 intervals[1](); await flush();
 assert.equal(elements.get('boot-observations').hidden,true);
 assert.equal(elements.get('boot-summary').textContent,'Additional boot observations are not available for this miner model.');
 assert.equal(elements.get('boot-observation-rows').textContent,'');
 record={...record, applicability:'applicable', hardware_admission:'granted'};
 intervals[1](); await flush();
 assert.equal(elements.get('boot-observations').hidden,true);
 assert.equal(elements.get('boot-summary').textContent,'Local boot observations are unavailable.');
 console.log('recovery DOM oracle passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script, str(page)], check=False, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'recovery DOM oracle passed')


if __name__ == '__main__':
    unittest.main()
