"""Failure gates and Docker-save graph checks; all native mutations are fake."""
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import integration_release_guards as g
from integration_release_artifacts import image_graph, private_backup_archive
from integration_release_io import write_new, IO
from integration_release_remote import Release
from integration_release_runtime import Runtime

OLD='sha256:'+'a'*64
NEW='sha256:'+'b'*64
PINS=g.inventory((Path(__file__).resolve().parents[1]/'integration_release_pins.json').read_bytes())


def graph_fixture(path, *, foreign_tag=False, extra_member=False, corrupt_layer=False, symlink=False):
    layer=b'synthetic-layer';layer_id=hashlib.sha256(layer).hexdigest()
    config=json.dumps({'architecture':'amd64','os':'linux','config':{'User':'1654:1654'},
                       'rootfs':{'type':'layers','diff_ids':['sha256:'+'c'*64]}}).encode()
    config_id=hashlib.sha256(config).hexdigest()
    manifest=json.dumps({'schemaVersion':2,'config':{'digest':'sha256:'+config_id},
        'layers':[{'digest':'sha256:'+layer_id,'size':len(layer)}]}).encode()
    manifest_id=hashlib.sha256(manifest).hexdigest()
    layer_path='blobs/sha256/'+layer_id;config_path='blobs/sha256/'+config_id
    files={'index.json':json.dumps({'schemaVersion':2,'manifests':[{'digest':'sha256:'+manifest_id}]}).encode(),
        'manifest.json':json.dumps([{'Config':config_path,'Layers':[layer_path],
                                    'RepoTags':['foreign:latest']if foreign_tag else None}]).encode(),
        'oci-layout':b'{"imageLayoutVersion":"1.0.0"}',
        'blobs/sha256/'+manifest_id:manifest,config_path:config,layer_path:b'corrupt-layerxx'if corrupt_layer else layer}
    if extra_member:files['foreign.json']=b'{}'
    with tarfile.open(path,'w') as out:
        for name in ('blobs','blobs/sha256'):
            item=tarfile.TarInfo(name);item.type=tarfile.DIRTYPE;out.addfile(item)
        for name,raw in files.items():
            item=tarfile.TarInfo(name);item.size=len(raw);out.addfile(item,io.BytesIO(raw))
        if symlink:
            item=tarfile.TarInfo('link');item.type=tarfile.SYMTYPE;item.linkname='/etc/shadow';out.addfile(item)
    return {'imageArchiveSha256':hashlib.sha256(path.read_bytes()).hexdigest(),
            'candidateManifestId':'sha256:'+manifest_id,'candidateConfigId':'sha256:'+config_id}


class ImageGraph(unittest.TestCase):
    def test_manifest_and_config_are_distinct_and_bound(self):
        with tempfile.TemporaryDirectory()as d:
            path=Path(d)/'image.tar';identity=graph_fixture(path);out=image_graph(path,identity)
            self.assertNotEqual(out['manifestId'],out['configId']);self.assertEqual(1,out['layersVerified'])

    def test_foreign_tags_extra_members_corruption_and_symlink_refused(self):
        for variant in ('foreign_tag','extra_member','corrupt_layer','symlink'):
            with self.subTest(variant=variant),tempfile.TemporaryDirectory()as d:
                path=Path(d)/'image.tar';identity=graph_fixture(path,**{variant:True})
                with self.assertRaises(g.GateError):image_graph(path,identity)

    def test_private_backup_preserves_file_and_directory_metadata_and_verifies_bytes(self):
        with tempfile.TemporaryDirectory()as d:
            base=Path(d).resolve();root=base/'server';root.mkdir(mode=0o700)
            for name in ('config','certificates','runtime-secrets','db-secrets','maintenance-secrets','dataprotection','files'):
                folder=root/name;folder.mkdir(mode=0o750);folder.chmod(0o750);(folder/'synthetic').write_bytes(b'private-fixture')
            (root/'atera-inventory').mkdir();(root/'atera-inventory/api-key').write_bytes(b'synthetic-not-real-key')
            operator=base/'operator';operator.mkdir(mode=0o700)
            for n in ('control.py','context.json'):(operator/n).write_bytes(b'synthetic')
            compose=base/'compose.json';compose.write_bytes(b'{}');env=base/'env';env.write_bytes(b'')
            labels={'com.docker.compose.project.config_files':str(compose),'com.docker.compose.project.environment_file':str(env)}
            out=private_backup_archive(root,operator,labels,base/'backup.tar.gz')
            self.assertTrue(out['readbackVerified']);self.assertFalse(out['automaticLiveRestoreAllowed'])
            self.assertEqual(0o750,out['directories'][str(root/'config')]['mode'])
            with tarfile.open(base/'backup.tar.gz')as a:
                member=a.getmember(str(root/'dataprotection/synthetic').lstrip('/'))
                self.assertEqual(b'private-fixture',a.extractfile(member).read())


class FakeIO:
    def __init__(self,work):
        self.work=work;self.calls=[];self.rows={'device':{'count':1,'hash':'d'*64}};self.history_rows=PINS[:15]
        self.before={'appId':'old-cid','image':OLD,'migrations':PINS[:15],'runningJobs':0}
        self.running=True
        self.r=types.SimpleNamespace(ROOT=work,inspect=lambda:{'Id':'old-cid','Image':OLD,'State':{'Running':self.running}},
            ready=lambda **kw:200,columns=lambda:{'device':['id']})
    def save(self,name,value):write_new(self.work/(name+'.json'),json.dumps(value).encode())
    def snapshot(self):return deepcopy(self.before)
    def fingerprint(self,*args,**kwargs):return deepcopy(self.rows)
    def schema(self,*args):return {'schema':'qualified'}
    def history(self,*args):return deepcopy(self.history_rows)
    def run(self,args,**kwargs):
        self.calls.append(args)
        if args[:2]==['docker','stop']:self.running=False
        if 'migrate' in args:
            self.history_rows=PINS
        return types.SimpleNamespace(stdout=b'',returncode=0)


def release_fixture(work):
    obj=object.__new__(Release);obj.work=work;obj.io=FakeIO(work);obj.r=obj.io.r
    obj.expected=PINS;obj.baseline=deepcopy(obj.io.before);obj.approved={'nonce':'a'*32}
    obj.identity={'candidateManifestId':NEW};obj.binding=lambda:{'runtimeImageId':NEW}
    obj.preflight=lambda:True;obj.create_overlay=lambda:['docker','compose']
    obj.operator_plan=lambda:{}
    obj.update_operator=lambda:{'operator':'qualified'};obj.final=lambda *args:{'passed':True}
    return obj


class RolloutFailure(unittest.TestCase):
    def test_database_owner_mismatch_fails_preflight_before_stop(self):
        with tempfile.TemporaryDirectory()as d:
            obj=release_fixture(Path(d).resolve())
            obj.baseline.update(env=[],mounts=[],labels={},neighbors={},networks=[],protectedHashes={},operator={},companyPolicy={})
            obj.io.before=deepcopy(obj.baseline);obj.identity['databaseOwner']='sikkerheit_owner'
            obj.before_config={'services':{}};obj.base=[];obj.native_config=lambda commands:obj.before_config
            obj.io.query=lambda sql:{'owner':'postgres'}
            with self.assertRaisesRegex(g.GateError,'live_database_owner_differs'):
                Release.preflight(obj)
            self.assertTrue(obj.io.running);self.assertEqual([],obj.io.calls)

    def test_invalid_future_operator_plan_stops_before_app_or_live_ddl(self):
        with tempfile.TemporaryDirectory()as d:
            obj=release_fixture(Path(d).resolve())
            def invalid():raise g.GateError('unexpected_company_operator')
            obj.operator_plan=invalid
            with self.assertRaises(g.GateError):obj.deploy()
            self.assertTrue(obj.io.running);self.assertEqual([],obj.io.calls)
            self.assertFalse((obj.work/'deploy-requested.json').exists())

    def test_sequential_rehearse_and_deploy_keep_distinct_real_runtime_receipts(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d).resolve();release=release_fixture(root);runtime=object.__new__(Runtime)
            runtime.work=root;runtime.r=types.SimpleNamespace(DB='synthetic-db');databases={};next_oid=iter(range(10,20))
            runtime.save=types.MethodType(IO.save,runtime)
            def query(sql):
                name=sql.split("datname='")[1].split("'")[0]
                return {'n':int(name in databases)}if 'count(*)'in sql else databases.get(name)
            runtime.query=query
            def run(args):
                name=args[-1]
                if 'createdb'in args:databases[name]={'oid':next(next_oid),'owner':args[args.index('--owner')+1]}
                elif 'dropdb'in args:del databases[name]
                return types.SimpleNamespace(returncode=0,stdout=b'')
            runtime.run=run;dump=root/'dump';dump.write_bytes(b'synthetic')
            a=release.copy_database_name('rehearsal-01');b=release.copy_database_name('deploy-01')
            self.assertNotEqual(a,b)
            with patch('integration_release_runtime.subprocess.run',return_value=types.SimpleNamespace(returncode=0)):
                for name in (a,b):runtime.restore_copy(dump,name,'sikkerheit_owner');self.assertTrue(runtime.drop_copy(name))
            self.assertEqual({},databases)
            self.assertTrue(all((root/(n+'-owned.json')).is_file()and(root/(n+'-cleanup.json')).is_file()for n in(a,b)))
            self.assertTrue(all(json.loads((root/(n+'-owned.json')).read_text())['owner']=='sikkerheit_owner' for n in(a,b)))

    def test_rehearsal_failure_never_migrates_or_restarts_old_after_stop(self):
        with tempfile.TemporaryDirectory()as d:
            obj=release_fixture(Path(d).resolve())
            obj.io.snapshot=lambda:obj.io.before
            obj.baseline.update(env=[],mounts=[],labels={},neighbors={},networks=[],protectedHashes={},operator={},companyPolicy={})
            obj.io.before=deepcopy(obj.baseline)
            def failed(*args):raise g.GateError('rehearsal_failed')
            obj.backup_rehearse=failed
            with self.assertRaises(g.GateError):obj.deploy()
            self.assertFalse(obj.io.running)
            self.assertFalse(any('migrate'in call or 'start'in call or 'up'in call for call in obj.io.calls))

    def test_unknown_native_migration_never_creates_preservation_receipt_or_backward_recovery(self):
        with tempfile.TemporaryDirectory()as d:
            obj=release_fixture(Path(d).resolve())
            obj.baseline.update(env=[],mounts=[],labels={},neighbors={},networks=[],protectedHashes={},operator={},companyPolicy={})
            obj.io.before=deepcopy(obj.baseline)
            obj.backup_rehearse=lambda *args:{'oldBusinessRows':obj.io.rows,'oldColumns':{'device':['id']},'expectedTargetSchema':{'schema':'qualified'}}
            original=obj.io.run
            def run(args,**kwargs):
                if 'migrate'in args:
                    obj.io.calls.append(args);raise g.GateError('unknown_outcome')
                return original(args,**kwargs)
            obj.io.run=run
            with self.assertRaises(g.GateError):obj.deploy()
            self.assertTrue((obj.work/'live-migration-requested.json').exists())
            self.assertFalse((obj.work/'migration-preservation.json').exists())
            self.assertFalse(any('up'in call or 'start'in call for call in obj.io.calls))

    def test_partial_schema_emergency_refused_before_operator_or_app_start(self):
        with tempfile.TemporaryDirectory()as d:
            obj=release_fixture(Path(d).resolve());obj.io.running=False;obj.io.history_rows=PINS[:20]
            obj.io.save('migration-preservation',{'completed':True,'unknown':False,'oldRowsPreserved':True,'targetSchemaVerified':True})
            with self.assertRaises(g.GateError):obj.emergency()
            self.assertEqual([],obj.io.calls)

    def test_cleanup_refuses_reused_database_oid(self):
        with tempfile.TemporaryDirectory()as d:
            work=Path(d).resolve();runtime=object.__new__(Runtime);runtime.work=work;calls=[]
            runtime.query=lambda sql:{'oid':99,'owner':'postgres'}
            runtime.run=lambda *args,**kw:calls.append(args)
            name='integration_rehearsal_test';write_new(work/(name+'-owned.json'),json.dumps({'oid':5,'owner':'postgres','database':name,'createdByThisRun':True}).encode())
            with self.assertRaises(g.GateError):runtime.drop_copy(name)
            self.assertEqual([],calls)


if __name__=='__main__':unittest.main()
