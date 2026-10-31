import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from test_soak import fixture, chain

spec = importlib.util.spec_from_file_location('gate', Path(__file__).parents[2]/'release/verify_agent_acceptance.py')
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class QualificationGate(unittest.TestCase):
    def populate(self, root):
        plan, samples = fixture()
        plan['unsignedLabOnly'] = False
        lifecycle = dict(passed=True, cleanup=True, baseMsiSha256=plan['msiSha256'],
                         stages=[dict(action=a) for a in ('install', 'upgrade', 'downgrade', 'failed-upgrade-rollback', 'uninstall', 'unsigned-rmm-refusal')])
        receipts = [dict(scanId=b['scanId'], sequence=b['sequence'], payloadSha256=b['sha256'], receivedAt=b['completedAt'])
                    for b in samples[-1]['snapshot']['batches']]
        after = dict(snapshot=dict(samples[-1]['snapshot'], batches=[], state=dict(state='Active')))
        for name, value in [('plan', plan), ('release', dict(sha256=plan['msiSha256'], architecture='arm64', sourceCommit='test-only')),
                            ('lifecycle', lifecycle), ('server-receipts', receipts), ('after-replay', after)]:
            (root/(name+'.json')).write_text(json.dumps(value))
        (root/'samples.jsonl').write_text('\n'.join(chain(samples)))
        (root/'native-tests.xml').write_text('<assemblies><assembly environment="64-bit (ARM) .NET 10" total="159" passed="159" failed="0" skipped="0" errors="0"/></assemblies>')

    def test_legacy_signed_policy_and_wrong_artifact_or_incomplete_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.populate(root)
            self.assertTrue(gate.qualify(root)['passed'])
            for file, field, value in [('plan', 'unsignedLabOnly', True), ('lifecycle', 'baseMsiSha256', 'f'*64),
                                        ('lifecycle', 'stages', []), ('release', 'sha256', 'f'*64), ('release', 'architecture', 'x64')]:
                with self.subTest(field=field):
                    self.populate(root)
                    data = json.loads((root/(file+'.json')).read_text())
                    data[field] = value
                    (root/(file+'.json')).write_text(json.dumps(data))
                    with self.assertRaises(ValueError):
                        gate.qualify(root)
            self.populate(root)
            (root/'server-receipts.json').write_text('[]')
            with self.assertRaises(ValueError):
                gate.qualify(root)
            self.populate(root)
            (root/'native-tests.xml').write_text('<assemblies><assembly total="159" passed="158" skipped="1"/></assemblies>')
            with self.assertRaises(ValueError):
                gate.qualify(root)

    def test_internal_unsigned_requires_scope_exact_hash_and_tamper_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.populate(root)
            release = json.loads((root/'release.json').read_text())
            release.update(signaturePolicy='sha256', distributionScope='internal')
            (root/'release.json').write_text(json.dumps(release))
            plan = json.loads((root/'plan.json').read_text())
            plan['unsignedLabOnly'] = True  # Historical observation field, no longer an internal deployment ban.
            (root/'plan.json').write_text(json.dumps(plan))
            lifecycle = json.loads((root/'lifecycle.json').read_text())
            lifecycle['stages'][-1] = dict(action='tampered-rmm-refusal')
            (root/'lifecycle.json').write_text(json.dumps(lifecycle))
            self.assertTrue(gate.qualify(root)['passed'])
            for fields in (dict(distributionScope='public'), dict(signaturePolicy='unknown'), dict(sha256='f'*64)):
                with self.subTest(fields=fields):
                    (root/'release.json').write_text(json.dumps(dict(release, **fields)))
                    with self.assertRaises(ValueError):
                        gate.qualify(root)
            (root/'release.json').write_text(json.dumps(release))
            lifecycle['stages'][-1] = dict(action='unsigned-rmm-refusal')
            (root/'lifecycle.json').write_text(json.dumps(lifecycle))
            with self.assertRaises(ValueError):
                gate.qualify(root)


if __name__ == '__main__':
    unittest.main()
