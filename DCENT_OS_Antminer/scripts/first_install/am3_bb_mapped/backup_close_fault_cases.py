"""Opt-in close-fault regressions only; authored ordinary files, no device/old suite.

Root's future isolated runner supplies DCENT_BB_BACKUP_SRC, the exact selected
DCENT_BB_BACKUP_EXPECTED_PRODUCER_SHA256, and a fresh DCENT_BB_BACKUP_CLOSE_WORK.
The work files intentionally survive test completion for independent review.
"""
import contextlib
import copy
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import unittest
from unittest.mock import patch

SRC=Path(os.environ['DCENT_BB_BACKUP_SRC'])
WORK=Path(os.environ['DCENT_BB_BACKUP_CLOSE_WORK'])
EXPECTED_PRODUCER_SHA=os.environ['DCENT_BB_BACKUP_EXPECTED_PRODUCER_SHA256']
sys.path.insert(0,str(SRC))
from dcent_toolbox.core.bb_mapped_backup import contract as c, ordinary, producer, reader, record

ROLES=('staged_record_fd','output_parent','capture_source')
BAD=bytes(int(i in (0,64)) for i in range(768))
FIELDS=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')

class CloseFaultPublicationCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert SRC.is_absolute() and WORK.is_absolute() and SRC.resolve()==SRC and WORK.resolve()==WORK
        cls.producer_path=Path(producer.__file__).resolve()
        assert cls.producer_path==SRC/'dcent_toolbox/core/bb_mapped_backup/producer.py'
        assert hashlib.sha256(cls.producer_path.read_bytes()).hexdigest()==EXPECTED_PRODUCER_SHA
        cls.root=WORK/'close-fault-cases';cls.root.mkdir(mode=0o700)
        cls.body_bytes=bytes(range(256))*(33554432//256)
        cls.body=cls.root/'AUTHORED-body';cls.body.write_bytes(cls.body_bytes);cls.body.chmod(0o400)
        cls.body_before=tuple(getattr(cls.body.stat(),k) for k in FIELDS)
        cls.binding={'identity':{'board_target':'am3-bb-s19jpro','mac':'02:00:00:00:00:31',
            'boot_id':'a340b673-243a-5d94-b118-8acf0f4cfaba','model':'AUTHORED CLOSE FAULT - NO DEVICE',
            'compatible':['dcent,AUTHORED-ordinary-close-fixture'],'helper_sha256':hashlib.sha256(b'AUTHORED helper').hexdigest()},
            'transaction_id':'35521e72-918d-5c2d-a503-4f253dd2c3ec','source_contract_sha256':hashlib.sha256(b'AUTHORED source').hexdigest(),
            'capture_observation_sha256':hashlib.sha256(b'AUTHORED complete capture').hexdigest(),
            'capture_body_sha256':hashlib.sha256(cls.body_bytes).hexdigest(),'map_sha256':hashlib.sha256(BAD).hexdigest()}
        cls.golden=record.encode(cls.body_bytes,BAD,BAD,cls.binding,capture_result=0,captured_pages=16384)

    def _case(self,phase='success',failures=(),existing=False,non_oserror=False,pending_interrupt=False):
        case=self.id().rsplit('.',1)[-1];root=self.root/case;root.mkdir(mode=0o700);destination=root/'AUTHORED.dcbbmap'
        sentinel=b'AUTHORED existing-name sentinel'
        if existing:destination.write_bytes(sentinel)
        real_open,real_close,real_fstat,real_sync,real_link,real_unlink=os.open,os.close,os.fstat,os.fsync,os.link,os.unlink
        real_held,real_parent,real_inspect,real_check=producer.HeldChunks,producer.Parent,producer._inspect_fd_summary,producer._check_leaf_hash
        roles={};attempts={key:[] for key in ROLES};observed={'directory_sync':False,'links':0};leaked=[];fixture_closed=[]
        outcome=None;escaped=None;escaped_object=None
        interrupted=RuntimeError('AUTHORED pending cleanup interruption' if pending_interrupt else 'AUTHORED non-OSError close') if non_oserror or pending_interrupt else None
        def register(role,fd):
            self.assertNotIn(role,roles);info=real_fstat(fd);roles[role]=(fd,info.st_dev,info.st_ino)
        def held(*args,**kwargs):
            value=real_held(*args,**kwargs);register('capture_source',value.fd);return value
        def parent(*args,**kwargs):
            value=real_parent(*args,**kwargs);register('output_parent',value.fd);return value
        def opened(path,flags,*args,**kwargs):
            fd=real_open(path,flags,*args,**kwargs)
            if isinstance(path,str) and path.startswith('.pending-') and flags&os.O_CREAT and flags&os.O_EXCL and kwargs.get('dir_fd')==roles.get('output_parent',(None,))[0]:
                register('staged_record_fd',fd)
            return fd
        def closed(fd):
            selected=[role for role,value in roles.items() if value[0]==fd]
            if not selected:return real_close(fd)
            self.assertEqual(len(selected),1);role=selected[0]
            info=real_fstat(fd);self.assertEqual((info.st_dev,info.st_ino),roles[role][1:])
            attempts[role].append(fd)
            # Never simulate an FD leak: Linux may retire the FD even when
            # close reports failure. The injected number must never be retried.
            real_close(fd)
            if role in failures:
                if interrupted is not None:raise interrupted
                raise OSError(errno.EIO,'AUTHORED close '+role)
        def synced(fd):
            value=real_sync(fd)
            if fd==roles.get('output_parent',(None,))[0]:observed['directory_sync']=True
            return value
        def linked(*args,**kwargs):
            observed['links']+=1
            return real_link(*args,**kwargs)
        def unlinked(path,*args,**kwargs):
            value=real_unlink(path,*args,**kwargs)
            if pending_interrupt and isinstance(path,str) and path.startswith('.pending-') and kwargs.get('dir_fd')==roles.get('output_parent',(None,))[0]:
                raise interrupted
            return value
        def inspected(*args,**kwargs):
            value=real_inspect(*args,**kwargs)
            if phase=='before_link':raise OSError(errno.EIO,'AUTHORED publication before_link')
            return value
        def checked(parent_fd,name,fd,size,sha,links):
            value=real_check(parent_fd,name,fd,size,sha,links)
            if phase=='after_link' and name.startswith('.pending-') and links==2:
                raise OSError(errno.EIO,'AUTHORED publication after_link')
            if phase=='after_sync' and name==destination.name and links==1 and observed['directory_sync']:
                raise OSError(errno.EIO,'AUTHORED publication after_sync')
            return value
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(producer,'HeldChunks',side_effect=held));stack.enter_context(patch.object(producer,'Parent',side_effect=parent))
            stack.enter_context(patch.object(producer.os,'open',side_effect=opened));stack.enter_context(patch.object(producer.os,'close',side_effect=closed))
            stack.enter_context(patch.object(producer.os,'fsync',side_effect=synced));stack.enter_context(patch.object(producer.os,'link',side_effect=linked))
            stack.enter_context(patch.object(producer.os,'unlink',side_effect=unlinked))
            stack.enter_context(patch.object(producer,'_inspect_fd_summary',side_effect=inspected));stack.enter_context(patch.object(producer,'_check_leaf_hash',side_effect=checked))
            try:outcome=producer.publish(self.body,destination,copy.deepcopy(self.binding),BAD,BAD,capture_result=0,captured_pages=16384)
            except (OSError,RuntimeError) as error:
                escaped={'type':type(error).__name__,'message':str(error)};escaped_object=error
            finally:
                # Preserve the baseline counterexample without leaking its
                # unattempted references into subsequent cases. Never retry a
                # close that was attempted and reported an uncertain failure.
                for role,(fd,dev,ino) in roles.items():
                    try:info=real_fstat(fd)
                    except OSError as error:
                        self.assertEqual(error.errno,errno.EBADF);continue
                    self.assertEqual((info.st_dev,info.st_ino),(dev,ino));leaked.append(role)
                    self.assertFalse(attempts[role],'attempted uncertain FD must not be retried')
                    real_close(fd);fixture_closed.append(role)
        retired={}
        for role,(fd,_,_) in roles.items():
            try:real_fstat(fd);retired[role]=False
            except OSError as error:self.assertEqual(error.errno,errno.EBADF);retired[role]=True
        final=None
        if destination.exists() and not existing:
            # Existing independent reader/encoder stay byte-exact. These are
            # real ordinary-record reads, not mocks or Subject tests replayed.
            value=reader.read(destination,self.binding,BAD)
            wire=destination.read_bytes()
            self.assertEqual(value['body'],self.body_bytes);self.assertEqual(wire,self.golden)
            self.assertFalse(value['authorizes_restore'] or value['publication_durability_proven_by_file'])
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode),0o600);self.assertEqual(destination.stat().st_nlink,1)
            final={'path':str(destination),'sha256':hashlib.sha256(wire).hexdigest(),'bytes':len(wire),
                'body_sha256':hashlib.sha256(value['body']).hexdigest(),'independent_readback':True,'all_wire_bytes_match':True,
                'publication_durability_proven_by_file':False,'authorizes_restore':False}
        observation={'case':case,'phase':phase,'failing_resources':list(failures),'attempts':{role:len(x) for role,x in attempts.items()},
            'leaked_before_fixture_cleanup':sorted(leaked),'fixture_retired_unattempted':sorted(fixture_closed),'all_FDs_retired':retired,
            'escaped':escaped,'outcome':outcome,'link_attempts':observed['links'],'record':final,'existing_name':existing,'non_oserror':non_oserror,'pending_interrupt':pending_interrupt,
            'producer':{'path':str(self.producer_path),'sha256':EXPECTED_PRODUCER_SHA},'source_body_sha256':self.binding['capture_body_sha256']}
        print('BB_MAPPED_BACKUP_CLOSE_FAULT_OBSERVATION '+json.dumps(observation,sort_keys=True),flush=True)
        self.assertEqual(set(roles),set(ROLES));self.assertEqual({role:len(x) for role,x in attempts.items()},{role:1 for role in ROLES})
        self.assertEqual(leaked,[],'publisher must retire every other owned resource after a close error')
        self.assertTrue(all(retired.values()))
        self.assertEqual(tuple(getattr(self.body.stat(),k) for k in FIELDS),self.body_before)
        self.assertEqual(hashlib.sha256(self.body.read_bytes()).hexdigest(),self.binding['capture_body_sha256'])
        self.assertFalse(list(root.glob('.pending-*')))
        if non_oserror or pending_interrupt:
            self.assertIs(escaped_object,interrupted);self.assertEqual(escaped,{'type':'RuntimeError','message':str(interrupted)})
            self.assertIsNone(outcome)
            if pending_interrupt:self.assertIsNone(final);self.assertFalse(destination.exists());self.assertEqual(observed['links'],0)
            else:self.assertIsNotNone(final);self.assertEqual(observed['links'],1)
            return observation
        self.assertIsNone(escaped,'ordinary close faults must return publication/cleanup facts')
        self.assertFalse(outcome['authorizes_restore'])
        self.assertEqual([x['resource'] for x in outcome['cleanup_errors']],list(failures))
        for error,role in zip(outcome['cleanup_errors'],failures):
            self.assertEqual(error,{'resource':role,'type':'OSError','message':str(OSError(errno.EIO,'AUTHORED close '+role))})
        if existing:
            self.assertEqual(destination.read_bytes(),sentinel);self.assertEqual(observed['links'],1)
            self.assertEqual(outcome['state'],'not_published');self.assertFalse(outcome['published']);self.assertIsNotNone(outcome['error'])
        elif phase=='before_link':
            self.assertFalse(destination.exists());self.assertFalse(outcome['published'] or outcome['directory_fsync_completed'])
            self.assertEqual(outcome['state'],'not_published')
        else:
            self.assertIsNotNone(final);self.assertTrue(outcome['published']);self.assertEqual(observed['links'],1)
            self.assertEqual(outcome['directory_fsync_completed'],phase!='after_link')
            expected='published_durability_unconfirmed' if phase=='after_link' else 'published_sync_observed_postcheck_failed' if failures or phase=='after_sync' else 'durable_publication_observed'
            self.assertEqual(outcome['state'],expected)
        if phase!='success':
            self.assertEqual(outcome['error'],{'type':'OSError','message':str(OSError(errno.EIO,'AUTHORED publication '+phase))})
        elif not existing:
            self.assertIsNone(outcome['error']);self.assertTrue(outcome['final_named_custody_held'] and outcome['input_custody_held'])
        return observation

    def test_staged_record_close_error_downgrades_synced_success(self):self._case(failures=(ROLES[0],))
    def test_parent_close_error_downgrades_synced_success(self):self._case(failures=(ROLES[1],))
    def test_source_close_error_downgrades_synced_success(self):self._case(failures=(ROLES[2],))
    def test_all_close_errors_preserve_before_link_primary_failure(self):self._case('before_link',ROLES)
    def test_all_close_errors_preserve_after_link_uncertainty(self):self._case('after_link',ROLES)
    def test_all_close_errors_preserve_after_sync_primary_failure(self):self._case('after_sync',ROLES)
    def test_all_close_errors_downgrade_success_and_keep_postcheck_facts(self):self._case(failures=ROLES)
    def test_healthy_publication_and_independent_readback_remain_unchanged(self):self._case()
    def test_existing_destination_is_never_replaced_or_retried(self):self._case(existing=True)
    def test_non_oserror_close_propagates_only_after_other_closes(self):self._case(failures=(ROLES[0],),non_oserror=True)
    def test_pending_cleanup_interruption_propagates_after_all_closes(self):self._case('before_link',pending_interrupt=True)

if __name__=='__main__':unittest.main()
