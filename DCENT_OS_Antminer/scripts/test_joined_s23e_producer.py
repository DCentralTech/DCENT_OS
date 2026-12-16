"""Producer join/caller regressions; no target executable or model runs."""
from contextlib import redirect_stdout
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('joined_s23e',Path(__file__).with_name('build_s23e_u2h_idle_runtime.py'))
b = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(b)


def stock_document():
    return {'board_target':'am2-s23e-u2h','source_bmu':{'bytes':19625854,'sha256':b.PUBLIC_BMU_SHA256},
            'stock_subtype':'zynq7007_U2HB83XXX','authentication':{'master_signature_verified':True},
            'files':{name:{'bytes':b.PINS[role][0],'sha256':b.PINS[role][1]}
                     for role,name in [('kernel','stock-kernel.zImage'),('dtb','devicetree.dtb')]}}


class JoinedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.stock = self.root/'stock'
        self.stock.mkdir()
        self.output = self.root/'new-runtime'
        self.roles = {'daemon':self.root/'daemon','pid1':self.root/'pid1'}

    def args(self):
        return ['from-stock','--stock-bmu',str(self.root/'source.bmu'),'--stock-inputs',str(self.stock),
                '--daemon',str(self.roles['daemon']),'--pid1',str(self.roles['pid1']),
                '--output',str(self.output)]

    def run_main(self,args):
        output=io.StringIO()
        with redirect_stdout(output):
            code=b.main(args)
        return code,json.loads(output.getvalue())

    def test_output_inside_stock_refuses_before_authentication(self):
        with patch.object(b,'_authenticated_stock_inputs') as authenticate:
            with self.assertRaisesRegex(ValueError,'outside'):
                b.build_from_stock('source',self.stock,self.roles,self.stock/'bad')
            authenticate.assert_not_called()
        self.assertEqual(list(self.stock.iterdir()),[])

    def test_manual_extra_role_does_not_override_kernel(self):
        with self.assertRaisesRegex(ValueError,'only daemon and pid1'):
            b.build_from_stock('source',self.stock,dict(self.roles,kernel='override'),self.output)
        self.assertFalse(self.output.exists())

    def test_plan_checks_all_fixed_roles_without_calling_build(self):
        bodies={name:name.encode() for name in b.PINS}
        with patch.object(b,'_authenticated_stock_inputs',return_value=stock_document()) as auth, \
             patch.object(b,'checked_inputs',return_value=(bodies,[])) as checked, \
             patch.object(b,'recheck') as recheck,patch.object(b,'build') as build:
            result=b.build_from_stock('source',self.stock,self.roles,self.output,plan_only=True)
            self.assertEqual(auth.call_count,2)
            self.assertEqual(checked.call_args.args[0],dict(self.roles,kernel=self.stock/'stock-kernel.zImage',dtb=self.stock/'devicetree.dtb'))
            self.assertEqual(checked.call_args.kwargs, {'guarded': True})
            recheck.assert_called_once()
            build.assert_not_called()
        self.assertFalse(result['output_created'])
        self.assertFalse(self.output.exists())
        self.assertEqual(result['runtime']['daemon_cohort'], b.GUARDED_DAEMON_COHORT)
        self.assertFalse(result['permits_hardware_publication'])
        self.assertFalse(result['runtime_release_signature_verified'])

    def test_thermal_plan_selects_bound_roles_and_model_storage(self):
        pins = b.role_pins(guarded=True, thermal=True)
        self.assertEqual(pins['daemon'], b.THERMAL_DAEMON_PIN)
        self.assertEqual(pins['pid1'], b.THERMAL_PID1_PIN)
        bodies = {name: name.encode() for name in pins}
        with patch.object(b, '_authenticated_stock_inputs', return_value=stock_document()), \
             patch.object(b, 'checked_inputs', return_value=(bodies, [])) as checked:
            result = b.build_from_stock('source', self.stock, self.roles, self.output,
                                        plan_only=True, thermal=True)
        self.assertEqual(checked.call_args.kwargs, {'guarded': True, 'thermal': True})
        self.assertEqual(result['runtime']['daemon_cohort'], b.THERMAL_DAEMON_COHORT)
        self.assertEqual(result['runtime']['required_separate_model_storage']['sensor_fixture_path'], '/model-sysfs')
        self.assertIn('dcent.model=s23e-thermal-v1', result['runtime']['bootargs'])
        self.assertFalse(result['runtime']['permits_hardware_publication'])
        self.assertFalse(self.output.exists())

    def test_cold_lifecycle_pid1_stays_inside_the_signed_thermal_profile(self):
        thermal = b.admitted_role_pins(guarded=True, thermal=True)
        self.assertEqual({row['pid1'] for row in thermal},
                         {b.THERMAL_PID1_PIN, b.THERMAL_CLEANUP_PID1_PIN, b.THERMAL_LIFECYCLE_PID1_PIN})
        self.assertTrue(all(row['daemon'] == b.THERMAL_DAEMON_PIN for row in thermal))
        for guarded in (False, True):
            self.assertNotIn(b.THERMAL_LIFECYCLE_PID1_PIN,
                             {row['pid1'] for row in b.admitted_role_pins(guarded=guarded, thermal=False)})

    def test_development_signature_binds_exact_bytes_and_independent_key(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        signer = Ed25519PrivateKey.generate()
        signature = self.root / 'manifest.sig'
        public = self.root / 'developer.pub'
        manifest = b'{"model":"s23e"}\n'
        signature.write_bytes(signer.sign(manifest))
        encoding = serialization.Encoding.PEM
        format = serialization.PublicFormat.SubjectPublicKeyInfo
        public.write_bytes(signer.public_key().public_bytes(encoding, format))
        self.assertTrue(b.verify_development_signature(manifest, signature, public)
                        ['runtime_development_signature_verified'])
        with self.assertRaisesRegex(ValueError, 'signature failed'):
            b.verify_development_signature(manifest.rstrip(), signature, public)
        public.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(encoding, format))
        with self.assertRaisesRegex(ValueError, 'signature failed'):
            b.verify_development_signature(manifest, signature, public)

    def test_build_reuses_the_original_producer(self):
        original={'state':'first_party_idle_runtime_prepared','profile_id':b.PROFILE}
        with patch.object(b,'_authenticated_stock_inputs',return_value=stock_document()) as auth, \
             patch.object(b,'build',return_value=original) as build:
            result=b.build_from_stock('source',self.stock,self.roles,self.output)
            self.assertIs(result['runtime'],original)
            self.assertEqual(auth.call_count,2)
            self.assertEqual(build.call_args.args[0],dict(self.roles,kernel=self.stock/'stock-kernel.zImage',dtb=self.stock/'devicetree.dtb'))
            self.assertEqual(build.call_args.kwargs, {'guarded': True})
        self.assertFalse(result['stock_loader_signature_admission_verified'])
        self.assertFalse(result['signing_or_publication'])

    def test_source_change_after_build_is_never_success(self):
        old=stock_document();changed=copy.deepcopy(old);changed['stock_subtype']='different'
        def build(paths,output,*,guarded):
            self.assertTrue(guarded)
            output.mkdir()
            return {'prepared':True}
        with patch.object(b,'_authenticated_stock_inputs',side_effect=[old,changed]),patch.object(b,'build',side_effect=build):
            with self.assertRaisesRegex(ValueError,'changed during'):
                b.build_from_stock('source',self.stock,self.roles,self.output)
        self.assertTrue(self.output.is_dir())

    def test_explicit_kernel_or_DTB_override_refuses_at_main(self):
        for flag in ('--kernel','--dtb'):
            with self.subTest(flag=flag),patch.object(b,'_authenticated_stock_inputs') as auth:
                code,row=self.run_main(self.args()+[flag,'override'])
                self.assertEqual(code,2)
                self.assertIn('overrides',row['error'])
                auth.assert_not_called()

    def test_missing_joined_role_is_actionable(self):
        code,row=self.run_main(['from-stock'])
        self.assertEqual(code,2)
        self.assertIn('requires stock-bmu',row['error'])

    def test_legacy_manual_entry_is_preserved(self):
        args=[]
        for role in b.PINS:args+=['--'+role,role]
        args+=['--output',str(self.output)]
        with patch.object(b,'build',return_value={'legacy':True}) as build:
            code,row=self.run_main(args)
            self.assertEqual(code,0)
            self.assertEqual(row,{'legacy':True})
            self.assertEqual(set(build.call_args.args[0]),set(b.PINS))

    def test_legacy_inspection_entry_is_preserved(self):
        with patch.object(b,'inspect_bundle',return_value={'inspected':True}) as inspect:
            code,row=self.run_main(['--inspect','bundle'])
            self.assertEqual((code,row),(0,{'inspected':True}))
            inspect.assert_called_once_with(Path('bundle'))

    def test_stock_flags_without_mode_cannot_be_silently_ignored(self):
        for args in [['--inspect','bundle','--stock-inputs','stock'],['--plan-only'],['--stock-bmu','source']]:
            with self.subTest(args=args):
                code,row=self.run_main(args)
                self.assertEqual(code,2)
                self.assertIn('require from-stock',row['error'])

    def test_stock_reader_result_must_match_the_fixed_kernel(self):
        altered=stock_document();altered['files']['stock-kernel.zImage']['sha256']='00'*32
        with patch('dcent_toolbox.core.s23e_sd_inputs.verify_s23e_sd_inputs',return_value=altered):
            with self.assertRaisesRegex(ValueError,'qualified kernel'):
                b._authenticated_stock_inputs('source',self.stock)

    def test_parent_output_reuse_is_refused(self):
        self.output.mkdir()
        (self.output/'keep').write_bytes(b'preserve')
        with patch.object(b,'_authenticated_stock_inputs') as auth:
            with self.assertRaisesRegex(ValueError,'new direct ordinary output'):
                b.build_from_stock('source',self.stock,self.roles,self.output)
            auth.assert_not_called()
        self.assertEqual((self.output/'keep').read_bytes(),b'preserve')


if __name__=='__main__':
    unittest.main()
