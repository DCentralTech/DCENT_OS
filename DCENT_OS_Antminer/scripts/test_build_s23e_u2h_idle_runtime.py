# SPDX-License-Identifier: GPL-3.0-only
"""Bounded role/idle-profile/custody tests; never run target code or a guest."""
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).with_name('build_s23e_u2h_idle_runtime.py')
SPEC = importlib.util.spec_from_file_location('s23e_idle_builder',SOURCE)
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


def elf():
    raw = bytearray(128)
    raw[:7] = b'\x7fELF\x01\x01\x01'
    struct.pack_into('<HH',raw,16,2,40)
    struct.pack_into('<I',raw,28,52)
    struct.pack_into('<I',raw,36,0x05000400)
    struct.pack_into('<HH',raw,42,32,1)
    struct.pack_into('<8I',raw,52,1,0,0x10000,0x10000,128,256,5,4096)
    return bytes(raw)


class RoleTests(unittest.TestCase):
    def test_actual_lostfound_free_entries_are_not_live_names(self):
        text = '/11/040700/0/0/.//\n/2/040755/0/0/..//\n'+'/0/000000/0/0//0/\n'*12
        self.assertEqual(builder.directory_rows(text),{'.':0o40700,'..':0o40755})

    def test_duplicate_live_or_forged_unused_entries_refuse(self):
        for text in ['/2/040755/0/0/.//\n'*2,'/0/000000/0/0/hidden/0/\n',
                     '/0/0100644/0/0//0/\n','/2/040755/1/0/.//\n']:
            with self.subTest(text=text),self.assertRaises(ValueError):builder.directory_rows(text)

    def test_static_ARM_role_and_nonuniform_load_bounds(self):
        builder.static_arm_elf(elf())

    def test_wrong_architecture_interpreter_flags_or_extents_refuse(self):
        mutations = [(4,b'\x02'),(5,b'\x02'),(18,struct.pack('<H',183)),
            (16,struct.pack('<H',3)),(36,struct.pack('<I',0x05000000)),
            (42,struct.pack('<H',16)),(44,struct.pack('<H',65)),
            (52,struct.pack('<I',3)),(52,struct.pack('<I',0)),
            (52+16,struct.pack('<I',129)),(52+20,struct.pack('<I',1)),
            (52+8,struct.pack('<I',0xffffff80))]
        for offset,body in mutations:
            raw = bytearray(elf());raw[offset:offset+len(body)] = body
            with self.subTest(offset=offset,body=body),self.assertRaises(ValueError):
                builder.static_arm_elf(raw)

    def test_profile_matches_stock_240_and_safe_idle_contract(self):
        self.assertEqual(builder.BOOTARGS,
            'mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 ramdisk_size=32768 ro init=/bin/management-init')
        self.assertIn(b'[mining]\nenabled = false',builder.CONFIG)
        self.assertIn(b'http_bind = "127.0.0.1"',builder.CONFIG)
        self.assertIn(b'cgminer_bind_lan = false',builder.CONFIG)
        self.assertEqual(builder.TEXT_FILES['etc/dcentos/board_target'],b'am2-s23e-u2h\n')
        self.assertEqual(builder.TEXT_FILES['etc/dcentos/platform'],b'zynq\n')
        self.assertEqual(builder.ROOT_BYTES,32*1024**2)
        self.assertEqual(builder.OUTPUT_NAMES,{'stock-kernel.zImage','devicetree.dtb','runtime.ext2.gz','BOOTARGS.txt','MANIFEST.json'})


class InputTests(unittest.TestCase):
    def inputs(self,root):
        contents = {'kernel':b'fixture zImage','dtb':b'fixture dtb','daemon':elf(),'pid1':elf()}
        paths,pins = {},{}
        for name,body in contents.items():
            path = root/name;path.write_bytes(body);paths[name] = path
            pins[name] = (len(body),hashlib.sha256(body).hexdigest())
        return contents,paths,pins

    def test_exact_inputs_and_fd_custody(self):
        with tempfile.TemporaryDirectory() as folder:
            contents,paths,pins = self.inputs(Path(folder))
            with patch.object(builder,'PINS',pins),ExitStack() as stack:
                actual,held = builder.checked_inputs(paths,stack)
                self.assertEqual(actual,contents)
                builder.recheck(held)
                self.assertTrue(all(not stream.closed for _,stream,_ in held))
            self.assertTrue(all(stream.closed for _,stream,_ in held))

    def test_modified_source_after_snapshot_is_not_reused(self):
        with tempfile.TemporaryDirectory() as folder:
            _,paths,pins = self.inputs(Path(folder))
            with patch.object(builder,'PINS',pins),ExitStack() as stack:
                _,held = builder.checked_inputs(paths,stack)
                paths['daemon'].write_bytes(b'x'*len(elf()))
                with self.assertRaisesRegex(ValueError,'changed during'):
                    builder.recheck(held)

    def test_wrong_pin_or_alias_fails_before_output_creation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            _,paths,pins = self.inputs(root)
            paths['kernel'].write_bytes(b'changed input')
            output = root/'output'
            with patch.object(builder,'PINS',pins),self.assertRaises(ValueError):
                builder.build(paths,output)
            self.assertFalse(output.exists())
            alias = root/'alias';alias.symlink_to(paths['dtb'])
            paths['kernel'].write_bytes(b'fixture zImage');paths['dtb'] = alias
            with patch.object(builder,'PINS',pins),ExitStack() as stack,self.assertRaisesRegex(ValueError,'direct'):
                builder.checked_inputs(paths,stack)

    def test_existing_output_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder);output = root/'existing';output.mkdir()
            (output/'keep').write_bytes(b'operator data')
            with self.assertRaisesRegex(ValueError,'new direct'):
                builder.build({},output)
            self.assertEqual((output/'keep').read_bytes(),b'operator data')

    def test_tool_failure_never_emits_success_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            _,paths,pins = self.inputs(root)
            with patch.object(builder,'PINS',pins),patch.object(builder,'run',side_effect=ValueError('injected tool failure')),self.assertRaisesRegex(ValueError,'injected'):
                builder.build(paths,root/'failed')
            self.assertFalse((root/'failed'/'MANIFEST.json').exists())

    @unittest.skipUnless(all(shutil.which(n) for n in ('mke2fs','e2fsck','debugfs')),
                         'ordinary e2fsprogs required')
    def test_filesystem_build_pins_the_formatter_epoch(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            _, paths, pins = self.inputs(root)
            outputs = []
            for epoch, name in [('1410000000', 'first'), ('1510000000', 'second')]:
                output = root / name
                with patch.dict(os.environ, {'SOURCE_DATE_EPOCH': epoch}), patch.object(
                    builder, 'PINS', pins
                ):
                    builder.build(paths, output)
                outputs.append({path.name: path.read_bytes() for path in output.iterdir()})
            self.assertEqual(
                {name: hashlib.sha256(data).hexdigest() for name, data in outputs[0].items()},
                {name: hashlib.sha256(data).hexdigest() for name, data in outputs[1].items()},
            )

    @unittest.skipUnless(all(shutil.which(n) for n in ('mke2fs','e2fsck','debugfs')),'ordinary e2fsprogs required')
    def test_real_filesystem_build_and_inspect_reject_authority_or_payload_forgery(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            _,paths,pins = self.inputs(root)
            with patch.object(builder,'PINS',pins):
                result = builder.build(paths,root/'bundle')
                inspected = builder.inspect_bundle(root/'bundle')
                self.assertEqual(inspected['root_inspection'],result['root_inspection'])
                self.assertFalse(inspected['physical_boot_validated'])
                self.assertFalse(inspected['permits_hardware_publication'])
                manifest = root/'bundle'/'MANIFEST.json'
                original = manifest.read_bytes()
                forged = json.loads(original)
                forged['permits_hardware_publication'] = True
                manifest.write_text(json.dumps(forged))
                with self.assertRaisesRegex(ValueError,'authority differs'):
                    builder.inspect_bundle(root/'bundle')
                manifest.write_bytes(original)
                (root/'bundle'/'stock-kernel.zImage').write_bytes(b'wrong kernel')
                with self.assertRaisesRegex(ValueError,'differs'):
                    builder.inspect_bundle(root/'bundle')

    @unittest.skipUnless(all(shutil.which(n) for n in ('mke2fs','e2fsck','debugfs')),'ordinary e2fsprogs required')
    def test_payload_change_after_manifest_creation_cannot_return_success(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            _,paths,pins = self.inputs(root)
            original = builder._File
            def changed(directory,name,maximum):
                result = original(directory,name,maximum)
                if name == 'MANIFEST.json':
                    (directory.path/'stock-kernel.zImage').write_bytes(b'fixture ZImage')
                return result
            with patch.object(builder,'PINS',pins),patch.object(builder,'_File',side_effect=changed),self.assertRaises(ValueError):
                builder.build(paths,root/'bundle')
            with patch.object(builder,'PINS',pins),self.assertRaisesRegex(ValueError,'differs'):
                builder.inspect_bundle(root/'bundle')


if __name__ == '__main__':
    unittest.main()
