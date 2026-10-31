from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import optiplex_acceptance_readonly as a
from optiplex_policy_request import prepare
from integration_release_guards import GateError,digest
from integration_release_io import write_new

SCAN='11111111-1111-4111-8111-111111111111'


def fixture():
    return {'organizationId':a.ORG,'deviceId':a.DEVICE,'deviceRows':1,'crossOrganizationSameDeviceIdRows':0,
        'device':{'status':'active','identityState':'ok','clockStatus':'ok','agentVersion':'0.3.13','keyProtection':'software',
                  'keyThumbprintSha256':'a'*64,'publicJwkJsonbSha256':'b'*64,'installationIdSha256':'c'*64,'machineFingerprintHash':'d'*64,
                  'lastAcceptedSequence':4,'capabilitiesArrayValid':True,'win025Supported':True},
        'matchingBatchRows':1,'matchingSequenceRows':1,'batch':{'scanId':SCAN,'sequence':4,'policyVersion':2,
            'completedAt':'2026-10-30T22:00:01Z','receivedAt':'2026-10-30T22:00:02Z','payloadSha256':'e'*64,
            'payloadHashLengthValid':True,'isFull':True,'clockInconsistent':False,'replacedProjection':True},
        'policy':{'version':2,'win025Active':True,'win025Mode':'informational'},'deviceProjectionMatchesSelectedBatch':True,
        'win025ObservationRows':1,'win025Observations':[{'id':'observation1','collection_status':'collected','scope':'machine','evidence_jsonb_sha256':'f'*64}],
        'win025AssessmentRows':1,'win025Assessments':[{'id':'assessment1','observation_id':'observation1','assessment_scope':'current',
            'assessment_mode':'informational','result':None,'severity':None,'source_policy_version':2,'evaluated_policy_version':2}]}


class Acceptance(unittest.TestCase):
    def test_exact_single_scan_proves_sql_storage_but_not_client_or_duplicate_ack(self):
        v=fixture();baseline=deepcopy(v);baseline['device']['lastAcceptedSequence']=3
        result=a.review(v,scan_id=SCAN,sequence=4,since='2026-10-30T22:00:00Z',baseline=baseline,payload_sha='e'*64)
        self.assertTrue(result['checks']['freshWin025Projection']);self.assertFalse(result['clientAckReceiptVerifiedByThisSql'])
        self.assertFalse(result['duplicateAckResponseVerifiedByThisSql']);self.assertFalse(result['fullPilotQualified'])

    def test_target_duplicate_freshness_policy_and_identity_fail_closed(self):
        for mutate in [lambda v:v.update(organizationId='other'),lambda v:v.update(matchingBatchRows=2),
                       lambda v:v['policy'].update(win025Mode='assessed'),lambda v:v['device'].update(identityState='identity_conflict'),
                       lambda v:v['batch'].update(receivedAt='2026-10-29T22:00:00Z'),
                       lambda v:v['win025Assessments'][0].update(result='pass')]:
            v=fixture();mutate(v)
            with self.assertRaises(GateError):a.review(v,scan_id=SCAN,sequence=4,since='2026-10-30T22:00:00Z')
        before=fixture();before['device']['keyThumbprintSha256']='0'*64
        with self.assertRaises(GateError):a.review(fixture(),baseline=before)

    def test_no_unknown_raw_material_survives_minimization(self):
        v=fixture();v.update(rawBody='SYNTHETIC-SECRET');v['device']['privateKey']='SYNTHETIC-SECRET'
        v['win025Observations'][0]['rawEvidence']='SYNTHETIC-SECRET'
        self.assertNotIn('SYNTHETIC-SECRET',json.dumps(a.review(v)))
        v['device']['status']={'raw':'SYNTHETIC-SECRET'}
        with self.assertRaises(GateError):a.review(v)

    def test_sql_is_fixed_scope_read_only_and_column_references_exist_in_real_migrations(self):
        sql=a.acceptance_sql(SCAN,4)
        self.assertIn(a.ORG,sql);self.assertIn(a.DEVICE,sql)
        self.assertNotRegex(sql,r'(?i)\b(insert|update|delete|alter|drop|truncate)\b')
        migration_root=Path(__file__).resolve().parents[3]/'src/Sikkerheit.Host/Data/Migrations'
        columns={}
        for p in migration_root.glob('*.sql'):
            text=p.read_text()
            for match in re.finditer(r'create table\s+(\w+)\s*\((.*?)\n\);',text,re.I|re.S):
                columns.setdefault(match[1],set()).update(re.findall(r'^\s+(\w+)\s+',match[2],re.M))
            for table,column in re.findall(r'alter table\s+(\w+)\s+add column\s+(\w+)',text,re.I):columns.setdefault(table,set()).add(column)
        tables={'d':'device','b':'scan_batch','o':'observation','a':'assessment','s':'subject','p':'policy_revision','r':'report'}
        for alias,table in tables.items():
            referenced=set(re.findall(r'\b'+alias+r'\.(\w+)',sql))
            self.assertTrue(referenced<=columns[table],(table,referenced-columns[table]))
        self.assertNotIn('id',columns['policy_revision']);self.assertNotIn('p.id',sql)
        with self.assertRaises(ValueError):a.acceptance_sql("';delete from device;--",4)


class PolicyRequest(unittest.TestCase):
    def files(self,root):
        before={'agent':{'scanIntervalHours':1},'m365':{'enabled':True},'activeCheckIds':['WIN-011'],'checks':{'WIN-011':{'assessmentMode':'informational'}}}
        check={'assessmentMode':'informational','freshnessWindowHours':72,'parameters':{},'notApplicableEditionIds':[]}
        proposed=deepcopy(before);proposed['activeCheckIds'].append('WIN-025');proposed['checks']['WIN-025']=check
        encode=lambda v:(json.dumps(v,sort_keys=True)+'\n').encode();sha=lambda b:hashlib.sha256(b).hexdigest()
        old,new=encode(before),encode(proposed)
        preview={'organizationId':a.ORG,'expectedPreviousVersion':1,'proposedNextVersion':2,'expectedPreviousConfigurationSha256':digest(before),
            'beforeFileSha256':sha(old),'proposedFileSha256':sha(new),'newCheck':check}
        raw=encode(preview);human={'organizationId':a.ORG,'approved':True,'applyOnlyAfterCompatibleServerAcceptance':True,
            'allOtherFieldsMustRemainExact':True,'previewSha256':sha(raw),'proposedFileSha256':sha(new),
            'expectedPreviousVersion':1,'expectedPreviousConfigurationSha256':digest(before)}
        for name,data in [('before',old),('proposed',new),('preview',raw),('human',encode(human))]:write_new(root/name,data)
        return [root/n for n in ('before','proposed','preview','human')]

    def test_exact_body_wrapper_version_guard_and_no_apply(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d).resolve();files=self.files(root);out=prepare(*files,root/'request.json')
            self.assertEqual('"1"',out['ifMatch']);self.assertEqual(201,out['expectedResponseStatus']);self.assertEqual('"2"',out['expectedResponseEtag'])
            self.assertFalse(out['appliedByThisTool']);self.assertEqual(['configuration'],list(json.loads((root/'request.json').read_text())))

    def test_even_rehashed_unapproved_extra_field_change_is_refused(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d).resolve();files=self.files(root);v=json.loads(files[1].read_text());v['agent']['scanIntervalHours']=12
            raw=json.dumps(v).encode();files[1].write_bytes(raw);digest_new=hashlib.sha256(raw).hexdigest()
            preview=json.loads(files[2].read_text());preview['proposedFileSha256']=digest_new;pr=json.dumps(preview).encode();files[2].write_bytes(pr)
            human=json.loads(files[3].read_text());human.update(proposedFileSha256=digest_new,previewSha256=hashlib.sha256(pr).hexdigest());files[3].write_text(json.dumps(human))
            with self.assertRaisesRegex(GateError,'unapproved_policy_field_changed'):prepare(*files,root/'request.json')


if __name__=='__main__':unittest.main()
