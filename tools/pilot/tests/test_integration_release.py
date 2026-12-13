"""No Docker/network calls: pure release gates and bounded local client tests."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import integration_release_guards as g
from integration_release_capture import capture
from integration_release_io import IO, write_new, protected_file, protected_sha

PINS = (Path(__file__).resolve().parents[1] / 'integration_release_pins.json').read_bytes()
OLD = 'sha256:' + 'a' * 64
NEW = 'sha256:' + 'b' * 64


class Gates(unittest.TestCase):
    def setUp(self):
        self.pins = g.inventory(PINS)
        self.approved = {'schemaVersion': 'sikkerheit-integration-server-approval-v1', 'approved': True,
            'rootOperatorOnly': True, 'allowedActions': ['deploy'], 'nonce': 'a' * 32,
            'expiresAtUtc': '2099-01-01T00:00:00Z', 'environmentDelta': g.ENV_DELTA,
            'targetRoot': '/srv/sikkerheit-test', 'project': 'sikkerheit-test',
            'identitySha256': '1'*64, 'baselineSha256': '2'*64, 'composeSha256': '4'*64, 'sourceDeltaReviewSha256': '3'*64,
            'previousImageId': OLD, 'candidateImageId': NEW,
            'dbContainerId':'d'*64,
            'allowOldImageRollback': False, 'allowLiveDatabaseRestore': False}
        env = {'Jobs__Enabled': 'true', 'Jobs__SchedulerEnabled': 'true', 'Database__MigrateOnStart': 'false', 'Existing__Value': 'kept'}
        self.config = {'services': {'app': {'image': 'existing:tag', 'environment': env,
            'volumes': ['secret:/run/secret:ro']}, 'migrate': {'image': 'existing:tag', 'environment': dict(env)}}}
        self.resolved = {n: {'reference': 'existing:tag', 'id': OLD} for n in ('app', 'migrate')}

    def test_explicit_unexpired_action_scoped_approval(self):
        g.approval(self.approved, 'deploy')
        for key, value in [('approved', False), ('rootOperatorOnly', False), ('allowOldImageRollback', True),
                           ('allowLiveDatabaseRestore', True), ('targetRoot', '/production'), ('environmentDelta', {})]:
            with self.subTest(key=key):
                v=deepcopy(self.approved);v[key]=value
                with self.assertRaises(g.GateError):g.approval(v,'deploy')
        with self.assertRaises(g.GateError):g.approval(self.approved,'emergency')
        with self.assertRaises(g.GateError):g.approval(self.approved,'deploy',datetime(2100,1,1,tzinfo=timezone.utc))

    def test_only_pinned_prefix_up_to_the_full_inventory(self):
        g.migrations(self.pins[:15],self.pins,prefix=True);g.migrations(self.pins,self.pins)
        # Accept the previous inventories only as a prefix. Completion requires the full pinned sequence.
        g.migrations(self.pins[:30],self.pins,prefix=True)
        g.migrations(self.pins[:31],self.pins,prefix=True)
        self.assertEqual(['0031_install_invitation_short_code.sql','0032_scan_agent_version.sql'],
                         [r['name'] for r in self.pins[30:]])
        with self.assertRaises(g.GateError):g.migrations(self.pins[:30],self.pins)
        with self.assertRaises(g.GateError):g.migrations(self.pins[:31],self.pins)
        for rows in [self.pins[:12],self.pins[:14]+[{'name':'x','sha256':'0'*64}],list(reversed(self.pins))]:
            with self.assertRaises(g.GateError):g.migrations(rows,self.pins,prefix=True)
        with self.assertRaises(g.GateError):g.inventory(PINS+b' ')

    def test_compose_only_two_images_and_two_named_flags(self):
        changed=g.proposed_config(self.config,NEW)
        g.compose_transition(self.config,changed,self.approved,self.resolved)
        for mutate in [lambda x:x['services']['app']['environment'].update(Jobs__Enabled='false'),
                       lambda x:x['services']['app'].update(volumes=[]),
                       lambda x:x['services']['migrate']['environment'].update(Password='secret')]:
            v=deepcopy(changed);mutate(v)
            with self.assertRaises(g.GateError):g.compose_transition(self.config,v,self.approved,self.resolved)
        bad=deepcopy(self.resolved);bad['migrate']['id']=NEW
        with self.assertRaises(g.GateError):g.compose_transition(self.config,changed,self.approved,bad)

    def test_source_delta_requires_preserved_concurrent_features(self):
        v={'schemaVersion':'sikkerheit-reviewed-source-delta-v1','approved':True,'previousImageId':OLD,
           'candidateImageId':NEW,'concurrentChangesPreserved':True,'dependenciesUnchanged':True,
           'previousSourceManifestSha256':'1'*64,'candidateSourceManifestSha256':'2'*64,'changedPaths':['src/a.cs']}
        g.source_delta(v,self.approved)
        for change in [{'concurrentChangesPreserved':False},{'approved':False},{'changedPaths':['../../config']},{'candidateImageId':OLD}]:
            with self.assertRaises(g.GateError):g.source_delta({**v,**change},self.approved)
        base={'path':'infra/vps/Dockerfile','change':'aspnet runtime base 10.0.13-noble -> 10.0.14-noble'}
        g.source_delta({**v,'dependenciesUnchanged':False,'reviewedDependencyChanges':[base]},self.approved)
        for change in [{'dependenciesUnchanged':False},{'reviewedDependencyChanges':[base]},
                       {'dependenciesUnchanged':False,'reviewedDependencyChanges':[{'path':'infra/vps/Dockerfile'}]}]:
            with self.assertRaises(g.GateError):g.source_delta({**v,**change},self.approved)

    def test_emergency_requires_full_schema_and_no_unknown_mutator(self):
        self.assertEqual(NEW,g.emergency_allowed({'image':NEW,'migrations':self.pins},self.pins,NEW))
        for state in [{'image':OLD,'migrations':self.pins},{'image':NEW,'migrations':self.pins[:20]},
                      {'image':NEW,'migrations':self.pins,'migrationOperationUnknown':True}]:
            with self.assertRaises(g.GateError):g.emergency_allowed(state,self.pins,NEW)


    def test_other_projects_and_client_policies_do_not_stop_a_release_but_our_containers_do(self):
        ours = {'/sikkerheit-test-db-1': {'id': 'a', 'start': 't'}}
        base = {'mounts': [], 'networks': [], 'protectedHashes': {}, 'operator': {}, 'env': sorted(k + '=' + v for k, v in g.ENV_DELTA.items())}
        before = {**base, 'neighbors': {**ours, '/other-app-1': {'id': 'x', 'start': 't1'}}, 'companyPolicy': {'allPolicyDigest': '1'}}
        after = {**base, 'neighbors': {**ours, '/other-app-1': {'id': 'x', 'start': 't2'}}, 'companyPolicy': {'allPolicyDigest': '2'}}
        g.preservation(before, after)
        with self.assertRaisesRegex(g.GateError, 'protected_state_drift_neighbors'):
            g.preservation(before, {**after, 'neighbors': {'/sikkerheit-test-db-1': {'id': 'b', 'start': 't'}}})

    def test_preservation_accepts_only_the_candidate_base_runtime_versions(self):
        state = {'mounts': [], 'neighbors': {}, 'networks': [], 'protectedHashes': {}, 'companyPolicy': {}, 'operator': {}}
        before = {**state, 'env': ['DOTNET_VERSION=10.0.13', 'ASPNET_VERSION=10.0.13', 'Kept=1']}
        delta = sorted(k + '=' + v for k, v in {**g.ENV_DELTA, 'Kept': '1'}.items())
        new_base = {'DOTNET_VERSION': '10.0.14', 'ASPNET_VERSION': '10.0.14', 'PATH': '/usr/bin'}
        after = {**state, 'env': sorted(delta + ['DOTNET_VERSION=10.0.14', 'ASPNET_VERSION=10.0.14'])}
        g.preservation(before, after, image_env=new_base)
        with self.assertRaisesRegex(g.GateError, 'runtime_environment_drift'):
            g.preservation(before, after)
        with self.assertRaisesRegex(g.GateError, 'runtime_environment_drift'):
            g.preservation(before, after, image_env={**new_base, 'ASPNET_VERSION': '10.0.15'})
        with self.assertRaisesRegex(g.GateError, 'runtime_environment_drift'):
            g.preservation(before, {**after, 'env': sorted(after['env'] + ['Other=1'])}, image_env=new_base)


class Networks(unittest.TestCase):
    def test_short_lived_containers_of_other_projects_do_not_stop_a_release(self):
        ours = {'Name': 'sikkerheit-test_outbound', 'Id': '1', 'Containers': {'c': {'Name': 'atlas-edge-caddy-1'}}}
        theirs = {'Name': 'atlas_internal', 'Id': '2', 'Containers': {'a': {'Name': 'atlas-api-1'}}}
        busy = {**theirs, 'Containers': {**theirs['Containers'], 'r': {'Name': 'atlas-api-run-2ef0'}}}
        self.assertEqual(g.own_networks([ours, theirs]), g.own_networks([ours, busy]))
        # Our own network still counts every container, and another network's settings still count.
        self.assertNotEqual(g.own_networks([ours]), g.own_networks([{**ours, 'Containers': {}}]))
        self.assertNotEqual(g.own_networks([theirs]), g.own_networks([{**theirs, 'Id': '3'}]))
        self.assertNotEqual(g.own_networks([theirs]), g.own_networks([{**theirs, 'Containers': {'s': {'Name': 'sikkerheit-test-app-1'}}}]))


class LocalIO(unittest.TestCase):
    def test_protected_capture_files_reject_oversize_symlink_and_group_write(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p=root/'config';p.write_bytes(b'a'*20);p.chmod(0o600)
            self.assertEqual(hashlib.sha256(b'a'*20).hexdigest(),protected_sha(p))
            with self.assertRaises(g.GateError):protected_file(p,maximum=10)
            p.chmod(0o666)
            with self.assertRaises(g.GateError):protected_file(p)
            p.chmod(0o600);link=root/'link';link.symlink_to(p)
            with self.assertRaises(OSError):protected_file(link)

    def test_policy_fingerprint_accepts_composite_pk_schema_without_id(self):
        # policy_revision has (organization_id,version), never an id column.
        with tempfile.TemporaryDirectory() as d:
            io=IO(Path(d));queries=[]
            io.r.snapshot=lambda:{'networks':[]}
            io.operator=lambda:{}
            def query(sql,database='sikkerheit'):
                queries.append(sql)
                if 'policy_revision' in sql:
                    self.assertNotIn('organization_id,id,',sql)
                    self.assertIn('row_to_json(p)::text j from policy_revision p',sql)
                    return {'allPolicyDigest':'a'*64}
                return {'n':0}
            io.query=query;state=io.snapshot()
            self.assertEqual('a'*64,state['companyPolicy']['allPolicyDigest'])
            self.assertEqual(1,sum('policy_revision' in q for q in queries))

    def test_row_comparison_leaves_out_only_the_reviewed_migration_changes(self):
        with tempfile.TemporaryDirectory() as d:
            io=IO(Path(d));sql=[]
            io.query=lambda q,database='sikkerheit':sql.append(q) or {'n':0}
            io.run=lambda args,**kw:sql.append(args[-1]) or types.SimpleNamespace(stdout=b'')
            io.fingerprint(cols={'device':['id'],'job':['id','type'],'policy_template':['id'],'policy_template_revision':['template_id']})
            device=[q for q in sql if '"device"' in q]
            self.assertEqual(2,len(device));self.assertFalse(any(' where ' in q for q in device))
            self.assertEqual({'job','policy_template','policy_template_revision'},set(g.REVIEWED_ROW_CHANGES))
            for table,scope in g.REVIEWED_ROW_CHANGES.items():
                rows=[q for q in sql if '"'+table+'"' in q]
                self.assertEqual(2,len(rows));self.assertTrue(all(' where '+scope in q for q in rows),table)

    def test_streaming_capture_hashes_without_retaining_rows(self):
        with tempfile.TemporaryDirectory() as d:
            io=IO(Path(d));sink=hashlib.sha256()
            result=io.run([sys.executable,'-c',"print('synthetic-row')"],stdout_sink=sink.update)
            self.assertEqual(b'',result.stdout);self.assertEqual(hashlib.sha256(b'synthetic-row\n').hexdigest(),sink.hexdigest())

    def test_owned_client_timeout_and_output_cap(self):
        with tempfile.TemporaryDirectory() as d:
            io=IO(Path(d))
            with self.assertRaises(g.GateError):io.run([sys.executable,'-c','import time;time.sleep(2)'],timeout=.05)
            with self.assertRaises(g.GateError):io.run([sys.executable,'-c',"print('a'*5000)"],maximum=200)

    def test_capture_private_baseline_does_not_print_environment(self):
        with tempfile.TemporaryDirectory() as d:
            work=Path(d).resolve();operator=work/'operator';operator.mkdir();(operator/'control.py').write_text('synthetic')
            (operator/'context.json').write_text('{}')
            scope={'schemaVersion':'sikkerheit-integration-capture-v1','approved':True,'targetRoot':'/srv/sikkerheit-test',
                   'project':'sikkerheit-test','appContainerId':'app1','dbContainerId':'db1','previousImageId':OLD}
            data=json.dumps(scope).encode();write_new(work/'capture-scope.json',data)
            calls=[];config={'services':{n:{'image':'existing:tag'}for n in ('app','migrate')}}
            fake=types.SimpleNamespace(r=types.SimpleNamespace(OPERATOR=operator,command=lambda labels:['docker','compose']))
            fake.snapshot=lambda:{'appId':'app1','image':OLD,'migrations':g.inventory(PINS)[:15], 'labels':{},'env':['SyntheticSecret=PRIVATE']}
            def run(args):
                calls.append(args)
                value=config if args[:2]==['docker','compose'] else [{'Id':OLD}]
                return types.SimpleNamespace(stdout=json.dumps(value).encode())
            fake.run=run;fake.save=lambda name,value:write_new(work/(name+'.json'),json.dumps(value).encode())
            out=capture(work,hashlib.sha256(data).hexdigest(),fake)
            self.assertNotIn('PRIVATE',json.dumps(out));self.assertEqual(15,out['migrationCount'])
            self.assertTrue(all('config' in c or c[:3]==['docker','image','inspect'] for c in calls))


if __name__ == '__main__':unittest.main()
