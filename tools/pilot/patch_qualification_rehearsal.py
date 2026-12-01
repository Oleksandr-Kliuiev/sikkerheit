"""Read-only snapshot of the current test DB, restore to a uniquely named disposable DB on the same server,
apply migration 0014 only to that copy, compare every original table, and destroy the copy. Never deploys.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
OLD = ROOT / '.dev/atera-link-deploy-20261028/source/src/Sikkerheit.Host/Data/Migrations'
MIGRATION = ROOT / 'src/Sikkerheit.Host/Data/Migrations/0014_patch_qualification.sql'
# Correct exact identity is read from the prior accepted deployment, not an inferred tag.
IDENTITY = json.loads((ROOT / '.dev/atera-link-deploy-20261028/identity.json').read_text())['imageId']
expected = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(OLD.glob('*.sql'))}
assert len(expected) == 13 and len(IDENTITY) == 71
payload = {'image': IDENTITY, 'migrations': expected, 'sql': MIGRATION.read_text(),
           'sha': hashlib.sha256(MIGRATION.read_bytes()).hexdigest()}
remote = r'''
import base64,hashlib,json,re,subprocess,sys,uuid
D=json.loads(base64.b64decode(PAYLOAD))
DB='sikkerheit-test-db-1'; APP='sikkerheit-test-app-1'; name='patch_rehearsal_'+uuid.uuid4().hex[:16]
def run(args, data=None):
 p=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
 if p.returncode: raise RuntimeError('command failed: '+args[0]+' '+p.stderr.decode(errors='replace')[-1000:])
 return p.stdout
def query(db, sql):
 return json.loads(run(['docker','exec',DB,'psql','-X','-qAt','-U','postgres','-d',db,'-v','ON_ERROR_STOP=1','-c',"begin read only;set local statement_timeout='60s';"+sql+';rollback;']))
def image():return json.loads(run(['docker','inspect',APP]))[0]['Image']
def columns(db):
 return query(db,"select json_object_agg(t.tablename,(select json_agg(a.attname::text order by a.attnum) from pg_attribute a where a.attrelid=format('public.%I',t.tablename)::regclass and a.attnum>0 and not a.attisdropped)) from pg_tables t where t.schemaname='public' and t.tablename<>'schema_migrations'")
def rows(db, cols):
 selects=[]
 for name, fields in sorted(cols.items()):
  assert re.fullmatch('[a-z_]+',name) and all(re.fullmatch('[a-z0-9_]+',c) for c in fields)
  selects.append("select '"+name+"' name,count(*) n,md5(coalesce(string_agg(row_to_json(t)::text,'' order by row_to_json(t)::text),'')) hash from (select "+','.join('"'+c+'"' for c in fields)+' from public.'+name+') t')
 return query(db,"select json_object_agg(name,json_build_object('count',n,'hash',hash)) from ("+' union all '.join(selects)+') t')
assert image()==D['image'], 'candidate16 identity mismatch'
before_live=query('sikkerheit',"select coalesce(json_object_agg(name,sha256),'{}') from schema_migrations")
assert before_live==D['migrations'], 'migration baseline mismatch'
dump=run(['docker','exec',DB,'pg_dump','-U','postgres','-d','sikkerheit','-Fc'])
assert 0<len(dump)<300*1024*1024, 'unexpected dump size'
created=False
try:
 run(['docker','exec',DB,'createdb','-U','postgres',name]);created=True
 run(['docker','exec','-i',DB,'pg_restore','-U','postgres','--exit-on-error','-d',name],dump)
 assert query(name,"select coalesce(json_object_agg(name,sha256),'{}') from schema_migrations")==D['migrations']
 oldcols=columns(name); assert len(oldcols)==37
 oldrows=rows(name,oldcols)
 sql=D['sql'].replace('{{app_role}}','sikkerheit_app')
 sql="begin;"+sql+"insert into schema_migrations(name,sha256) values ('0014_patch_qualification.sql','"+D['sha']+"');commit;"
 run(['docker','exec',DB,'psql','-X','-qAt','-U','postgres','-d',name,'-v','ON_ERROR_STOP=1','-c',sql])
 newcols=columns(name); assert all(newcols[k]==v for k,v in oldcols.items())
 assert set(newcols)-set(oldcols)=={'patch_branch_month','patch_esu_evidence'}
 assert rows(name,oldcols)==oldrows, 'original data changed in migrated copy'
 rls=query(name,"select json_build_object('enabled',relrowsecurity,'forced',relforcerowsecurity) from pg_class where oid='patch_esu_evidence'::regclass")
 assert rls=={'enabled':True,'forced':True}
 print(json.dumps({'cloneRestored':True,'originalTablesPreserved':len(oldcols),'newTables':2,'rowHashesMatch':True,
 'rlsForced':True,'dumpSha256':hashlib.sha256(dump).hexdigest(),'dumpBytes':len(dump),'migrationSha256':D['sha'],
 'imageUnchanged':image()==D['image'],'liveMigrationsUnchanged':query('sikkerheit',"select coalesce(json_object_agg(name,sha256),'{}') from schema_migrations")==before_live}))
finally:
 if created:run(['docker','exec',DB,'dropdb','-U','postgres',name])
'''
remote = 'PAYLOAD=' + repr(base64.b64encode(json.dumps(payload).encode()).decode()) + '\n' + remote
os.umask(0o077)
result = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps', 'python3', '-'],
                        input=remote.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=360)
if result.returncode:
    raise RuntimeError('Rehearsal failed: ' + result.stderr.decode(errors='replace')[-2000:])
proof = json.loads(result.stdout)
assert proof['imageUnchanged'] and proof['liveMigrationsUnchanged']
path = ROOT / '.dev/patch-qualification-rehearsal-20261028.json'
if path.exists(): raise RuntimeError('Evidence already exists; preserve it and choose a new path')
path.write_text(json.dumps(proof, indent=2) + '\n')
print(json.dumps(proof))
