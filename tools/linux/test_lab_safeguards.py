"""Fixed-gate and unattended-network negative controls, without elevation or service mutations."""
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import time
import types
import unittest

ROOT=Path(__file__).resolve().parent


class Safeguards(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        for name in ('lab_controller.py','lab_reference.py'):shutil.copyfile(ROOT/name,self.root/name)
        conf={'identifier':'a'*32,'user':'owned-lab','uid':1234,'public':str(self.root/'public'),'deadline':time.time()+60}
        (self.root/'public').mkdir();(self.root/'lab.json').write_text(json.dumps(conf))
        spec=importlib.util.spec_from_file_location('test_controller',self.root/'lab_controller.py')
        self.module=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.module)
        self.module.save=lambda *args:None;self.module.phase=lambda *args:None
        self.module.UID=__import__('os').getuid()

    def tearDown(self):self.temp.cleanup()

    def test_gate_cannot_be_a_symbolic_link(self):
        p=self.root/'public/reboot.gate';target=self.root/'foreign';target.write_text('a'*32);p.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError,'Invalid fixed gate'):self.module.gate('reboot')
        self.assertTrue(target.exists())

    def test_gate_must_match_exact_owned_identifier(self):
        p=self.root/'public/reboot.gate';p.write_text('reboot; $(touch foreign)')
        with self.assertRaisesRegex(RuntimeError,'Invalid fixed gate'):self.module.gate('reboot')
        self.assertTrue(p.exists())

    def test_valid_gate_consumed_without_executing_any_command(self):
        p=self.root/'public/first-verified.gate';p.write_text('a'*32)
        self.module.run=lambda *a: self.fail('A gate must not execute commands')
        self.module.gate('first-verified');self.assertFalse(p.exists())

    def test_deadline_is_not_permission_to_continue(self):
        self.module.DEADLINE=time.time()-1
        with self.assertRaises(TimeoutError):self.module.gate('reboot')

    def network(self,permissions='',autoconnect='yes',online=True,enabled='enabled'):
        def run(args,*a,**k):
            if args[1]=='is-active':out='active'
            elif args[1]=='is-enabled':out=enabled
            elif args[0]=='tailscale':out=json.dumps({'BackendState':'Running','Self':{'Online':online}})
            elif args[1]=='-t':out='owned-uuid:802-3-ethernet:activated'
            else:out=autoconnect+'\n'+permissions+'\n'
            return types.SimpleNamespace(returncode=0,stdout=out)
        self.module.run=run
        return self.module.connectivity()

    def test_user_scoped_network_blocks_reboot(self):
        with self.assertRaisesRegex(RuntimeError,'requires user login'):self.network(permissions='user:owned-lab')

    def test_network_without_autoconnect_blocks_reboot(self):
        with self.assertRaisesRegex(RuntimeError,'requires user login'):self.network(autoconnect='no')

    def test_disabled_tailscale_blocks_reboot(self):
        with self.assertRaisesRegex(RuntimeError,'not ready'):self.network(enabled='disabled')

    def test_offline_tailscale_blocks_reboot(self):
        with self.assertRaisesRegex(RuntimeError,'not online'):self.network(online=False)

    def test_system_network_and_services_are_recorded(self):
        result=self.network();self.assertEqual([{'type':'802-3-ethernet','autoconnect':True,'systemWide':True}],result['network'])

    def test_active_budget_begins_after_the_start_gate(self):
        self.module.SETTINGS.update(standbySeconds=86400,activeSeconds=7200)
        ticks=[1000.0];self.module.time=types.SimpleNamespace(time=lambda:ticks[0])
        def gate(name):
            self.assertEqual('start',name)
            self.assertEqual(87400.0,__import__('json').loads(self.module.RUNTIME.read_text())['standbyDeadline'])
            ticks[0]+=3600
        self.module.gate=gate;self.module.install=lambda:None
        self.assertEqual(0,self.module.main())
        self.assertEqual(11800.0,__import__('json').loads(self.module.RUNTIME.read_text())['activeDeadline'])

    def test_expired_gate_cannot_be_accepted_even_when_file_already_exists(self):
        self.module.DEADLINE=time.time()-1
        (self.root/'public/reboot.gate').write_text('a'*32)
        with self.assertRaises(TimeoutError):self.module.gate('reboot')

    def test_revocation_does_not_accept_state_before_secrets_are_deleted(self):
        self.module.DATA=self.root
        for name in ('device-key.pkcs8','enrollment-aes.key','enrollment.key'):
            p=self.root/name;p.write_bytes(b'synthetic')
            self.assertFalse(self.module.revocation_finished({'state':'Revoked'}));p.unlink()

    def test_crypto_erased_ciphertext_is_not_a_remaining_key(self):
        self.module.DATA=self.root
        (self.root/'enrollment.key.linux').write_bytes(b'synthetic ciphertext')
        self.assertTrue(self.module.revocation_finished({'state':'Revoked'}))
        self.assertFalse(self.module.revocation_finished({'state':'Active'}))
        self.assertFalse(self.module.revocation_finished({'state':'Revoked','deviceId':'not-cleared'}))

    def test_linked_secret_is_not_accepted_as_removed(self):
        self.module.DATA=self.root
        (self.root/'enrollment-aes.key').symlink_to(self.root/'missing')
        self.assertFalse(self.module.revocation_finished({'state':'Revoked'}))


if __name__=='__main__':unittest.main()
