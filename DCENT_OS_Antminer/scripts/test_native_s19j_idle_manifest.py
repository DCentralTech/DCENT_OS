#!/usr/bin/env python3
"""Real ELF/Ed25519 admission of the explicit native S19j profile binding."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
from unittest import mock
import test_runtime_image_manifest as fixture_module
import tempfile
import unittest

import runtime_image_manifest as runtime
import release_runtime_exports as exports
import release_native_sd as native
from cryptography.hazmat.primitives import serialization
from dcent_toolbox.core import current_native_release as native_reader
from native_zynq_sd.current_release import profile
from test_runtime_image_manifest import fixture


class NativeS19jIdleManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory(prefix='native-s19j-idle-manifest-')
        cls.base = Path(cls.scratch.name)
        cls.key, cls.public, cls.daemon = fixture(cls.base/'fixture')
        # Compile the previous production identity layout as an actual ARM ELF,
        # using the exact same version and public key. It has no new capability.
        old_source = fixture_module.IDENTITY.read_text()
        start = old_source.index('// Separate compiled packaging-compatibility declaration.')
        end = old_source.index('/// Called by main so LTO', start)
        old_source = old_source[:start] + old_source[end:]
        old_source = old_source.replace('    std::hint::black_box(&NATIVE_S19J_SD_IDLE_CONTRACT);\n', '')
        cls.old_identity = cls.base/'old_build_identity.rs'
        cls.old_identity.write_text(old_source)
        old = cls.base/'old-fixture'; old.mkdir()
        shutil.copyfile(cls.key, old/'test-key.pem')
        shutil.copyfile(cls.public, old/'test-pub.pem')
        with mock.patch.object(fixture_module, 'IDENTITY', cls.old_identity):
            _, _, cls.old_daemon = fixture(old)


    @classmethod
    def tearDownClass(cls):
        cls.scratch.cleanup()

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(dir=self.base)
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root/'etc/dcentos').mkdir(parents=True)
        (self.root/'usr/local/bin').mkdir(parents=True)
        shutil.copyfile(self.daemon, self.root/runtime.DAEMON)
        selected = profile('am2-s19j')
        self.profile = {'schema': 'dcentos.native_zynq_sd_storage.v1', **{
            name:selected[name] for name in ('board_target','board_family','platform','root_source',
                'root_fstype','data_device','data_uuid','data_bytes','data_label')},
            'data_start_sector': selected['partitions'][-1][0]}
        self.path = self.root/runtime.signed_runtime.NATIVE_SD_PROFILE
        self.path.write_text(json.dumps(self.profile,sort_keys=True)+'\n')

    def prepare(self, **overrides):
        args=dict(rootfs=self.root,board='am2-s19j',channel='beta',version='1.2.3',
                  key=self.key,pubkey=self.public,native_sd_profile=True)
        args.update(overrides)
        return runtime.prepare(**args)

    def verify(self):
        return runtime.verify(self.root,'am2-s19j','beta','1.2.3',self.public)

    def test_explicit_media_producer_binds_actual_profile_bytes(self):
        result=self.prepare()
        self.assertEqual(result['native_sd_profile_sha256'],hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual(result,self.verify())
        files=runtime.signed_runtime.required_files((self.root/runtime.MANIFEST).read_bytes())
        self.assertEqual(files[runtime.signed_runtime.NATIVE_SD_PROFILE],16384)

    def test_packaged_runtime_verifier_uses_exact_signed_bounded_inventory(self):
        document = self.prepare()
        limits = runtime.signed_runtime.required_files((self.root/runtime.MANIFEST).read_bytes())
        files = {name: (self.root/name).read_bytes() for name in limits}
        self.assertEqual(exports.verify_files(files,'am2-s19j','beta','1.2.3',self.public,'board-default'),document)
        profile_name = runtime.signed_runtime.NATIVE_SD_PROFILE
        for changed in [
            {name:value for name,value in files.items() if name != profile_name},
            {**files,profile_name:files[profile_name]+b' '},
            {**files,profile_name:b'x' * 16385},
            {**files,'etc/unrequested':b'foreign'},
        ]:
            with self.assertRaises(ValueError):
                exports.verify_files(changed,'am2-s19j','beta','1.2.3',self.public,'board-default')
        self.prepare(native_sd_profile=False)
        plain = {name:(self.root/name).read_bytes() for name in exports.LIMITS}
        with self.assertRaises(ValueError):
            exports.verify_files({**plain,profile_name:self.path.read_bytes()},'am2-s19j','beta','1.2.3',self.public,'board-default')

    def test_merely_present_profile_does_not_change_default_nand_contract(self):
        result=self.prepare(native_sd_profile=False)
        self.assertNotIn('native_sd_profile_sha256',result)
        self.path.write_bytes(b'foreign profile')
        self.assertEqual(result,self.verify())

    def test_explicit_native_boundaries_reject_missing_binding_with_old_or_capable_elf(self):
        (self.root/'etc/dcentos-version').write_text('1.2.3\n')
        boot = self.root/'boot-inputs'
        boot.mkdir()
        output = self.root/'must-not-be-created'
        public = serialization.load_pem_public_key(self.public.read_bytes())
        environment = {'DCENT_RELEASE_SIGNING_KEY':str(self.key),
                       'DCENT_RELEASE_PUBKEY_FILE':str(self.public),
                       'DCENT_RELEASE_CHANNEL':'beta',
                       'DCENT_RELEASE_HARDWARE_RECIPE':'board-default'}
        for daemon in [self.old_daemon,self.daemon]:
            with self.subTest(daemon=daemon.parent.name):
                shutil.copyfile(daemon,self.root/runtime.DAEMON)
                nand = self.prepare(native_sd_profile=False)
                self.assertEqual(nand,self.verify())
                with self.assertRaisesRegex(ValueError,'requires signed native SD profile binding'):
                    native_reader.runtime_identity(daemon.read_bytes(),
                        (self.root/runtime.MANIFEST).read_bytes(),
                        (self.root/runtime.SIGNATURE).read_bytes(),
                        'am2-s19j','1.2.3','beta',public,'board-default')
                with mock.patch.dict(os.environ,environment), self.assertRaisesRegex(
                        ValueError,'requires signed native SD profile binding'):
                    native.assemble(self.root,output,'am2-s19j',boot)
                self.assertFalse(output.exists())

    def test_changed_missing_symlink_and_hardlink_profiles_refuse(self):
        self.prepare()
        original=self.path.read_bytes()
        self.path.write_bytes(original+b' ')
        with self.assertRaises(ValueError):self.verify()
        self.path.unlink()
        with self.assertRaises(OSError):self.verify()
        other=self.root/'other';other.write_bytes(original)
        self.path.symlink_to(other)
        with self.assertRaises(ValueError):self.verify()
        self.path.unlink();self.path.hardlink_to(other)
        with self.assertRaises(ValueError):self.verify()

    def test_foreign_target_recipe_and_profile_semantics_cannot_gain_binding(self):
        for change in [{'board':'am1-s9'},{'hardware_recipe':'am2-s19j-xil-loki'}]:
            with self.subTest(change=change),self.assertRaises(ValueError):self.prepare(**change)
        for key,value in [('data_uuid','00000000-0000-0000-0000-000000000000'),
                          ('data_start_sector',True),('board_target','am2-s19pro')]:
            altered={**self.profile,key:value};self.path.write_text(json.dumps(altered))
            with self.subTest(key=key),self.assertRaises(ValueError):self.prepare()
        self.path.write_text('{"schema":"x","schema":"y"}')
        with self.assertRaises(ValueError):self.prepare()

    def test_old_same_version_key_real_elf_refuses_only_new_signed_contract(self):
        new = self.daemon.read_bytes(); old = self.old_daemon.read_bytes()
        self.assertEqual(runtime.build_identity(new), runtime.build_identity(old))
        runtime.signed_runtime.require_native_sd_idle_capability(new)
        with self.assertRaisesRegex(ValueError, 'exactly one retained ELF contract'):
            runtime.signed_runtime.require_native_sd_idle_capability(old)
        shutil.copyfile(self.old_daemon, self.root/runtime.DAEMON)
        # The existing NAND producer and verifier continue admitting this ELF.
        self.prepare(native_sd_profile=False)
        self.verify()
        before = (self.root/runtime.MANIFEST).read_bytes()
        with self.assertRaises(ValueError): self.prepare()
        self.assertEqual((self.root/runtime.MANIFEST).read_bytes(), before)
        # A trusted TEST signature cannot substitute for compiled compatibility.
        document = json.loads(before)
        document['native_sd_profile_sha256'] = hashlib.sha256(self.path.read_bytes()).hexdigest()
        raw = (json.dumps(document,sort_keys=True,separators=(',',':'))+'\n').encode()
        (self.root/runtime.MANIFEST).write_bytes(raw)
        runtime.openssl('pkeyutl','-sign','-inkey',self.key,'-rawin','-in',self.root/runtime.MANIFEST,
                        '-out',self.root/runtime.SIGNATURE)
        with self.assertRaisesRegex(ValueError, 'exactly one retained ELF contract'): self.verify()

    def test_capability_must_be_unique_immutable_mapped_and_supported(self):
        original = self.daemon.read_bytes()
        self.assertEqual(original[4],1)  # Actual 32-bit ARM compiler fixture.
        shoff = struct.unpack_from('<I',original,32)[0]
        shsize, shnum, shstr = struct.unpack_from('<HHH',original,46)
        sections = [struct.unpack_from('<IIIIIIIIII',original,shoff+i*shsize) for i in range(shnum)]
        strings = sections[shstr]
        names = original[strings[4]:strings[4]+strings[5]]
        index = next(i for i,row in enumerate(sections) if names[row[0]:].split(b'\0',1)[0] == b'.dcent.sd_idle')
        row = sections[index]; position = shoff+index*shsize
        other = next(i for i,value in enumerate(sections) if i != index and value[0] and value[1] == 1)
        for case in ['missing','duplicate','writable','unmapped','extent','unsupported']:
            raw = bytearray(original)
            if case == 'missing': struct.pack_into('<I',raw,position,0)
            elif case == 'duplicate': struct.pack_into('<I',raw,shoff+other*shsize,row[0])
            elif case == 'writable': struct.pack_into('<I',raw,position+8,row[2]|1)
            elif case == 'unmapped': struct.pack_into('<I',raw,position+12,row[3]^0x10000000)
            elif case == 'extent': struct.pack_into('<I',raw,position+20,row[5]+1)
            else: raw[row[4]] ^= 1
            with self.subTest(case=case), self.assertRaises(ValueError):
                runtime.signed_runtime.require_native_sd_idle_capability(bytes(raw))

    def test_manifest_parser_rejects_null_malformed_and_foreign_binding(self):
        result=self.prepare()
        for value in [None,True,'','g'*64,'A'*64,'0'*63]:
            document={**result,'native_sd_profile_sha256':value}
            with self.subTest(value=value),self.assertRaises(ValueError):
                runtime.signed_runtime.manifest_document(json.dumps(document).encode())
        for board,recipe in [('am1-s9','board-default'),('am2-s19j','am2-s19j-xil-loki')]:
            document={**result,'board_target':board,'hardware_recipe':recipe}
            with self.subTest(board=board,recipe=recipe),self.assertRaises(ValueError):
                runtime.signed_runtime.manifest_document(json.dumps(document).encode())


if __name__=='__main__':unittest.main()
