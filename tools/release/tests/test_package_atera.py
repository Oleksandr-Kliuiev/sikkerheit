"""The handoff rejects mismatched artifacts and incomplete native evidence; never asserts fleet readiness."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import package_atera
from package_atera import FIXTURE_ORIGIN, SCRIPTS, prepare


class AteraBundleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.msi = self.root / 'agent.msi'
        self.msi.write_bytes(bytes.fromhex('d0cf11e0a1b11ae1') + b'synthetic-msi-fixture')
        digest = hashlib.sha256(self.msi.read_bytes()).hexdigest()
        self.build = {'version': '0.3.4', 'architecture': 'x64', 'builder': 'sikkerheit-native-msi-v1',
            'serverUrl': 'https://agent.sikkerheit.vardahei.tech', 'msiSha256': digest,
            'files': [{'path': 'Sikkerheit.Agent.exe', 'sha256': 'b' * 64}]}
        installed = {'version': '0.3.4', 'binaryVersion': '0.3.4.0', 'payloadHashesMatch': True,
            'dataAclSystemOnly': True, 'recoveryVerified': True, 'continuityPreserved': True, 'msiExitCode': 0}
        self.life = {'passed': True, 'cleanup': True, 'syntheticCngKeyRemoved': True, 'account': 'LocalSystem',
            'nativeArchitecture': 'AMD64', 'baseMsiSha256': digest,
            'stages': [dict(installed, action=name, msiExitCode=1603 if name == 'failed-upgrade-rollback' else 0)
                for name in ('install', 'upgrade', 'downgrade', 'failed-upgrade-rollback')] +
                [{'action': 'uninstall', 'serviceRemoved': True, 'filesRemoved': True, 'dataRemoved': True, 'registryRemoved': True},
                 {'action': 'tampered-rmm-refusal', 'exitCode': 31, 'noAgentInstalled': True}]}
        files = [{'path': 'src/Agent/synthetic.cs', 'sha256': 'a' * 64}]
        self.source = {'files': files, 'sourceTreeSha256': hashlib.sha256(json.dumps(files, sort_keys=True, separators=(',', ':')).encode()).hexdigest()}
        scripts = self.root / 'tools/rmm'; scripts.mkdir(parents=True)
        for name in SCRIPTS: (scripts / name).write_text('# synthetic approved script\n')
        (scripts / 'enrollment.key').write_text('SYNTHETIC-SECRET-NOT-FOR-BUNDLE')

    def bundle(self, label='bundle.zip', rmm=None):
        paths = []
        for name, value in [('build', self.build), ('lifecycle', self.life), ('source', self.source)]:
            path = self.root / (name + '.json'); path.write_text(json.dumps(value)); paths.append(path)
        return prepare(self.msi, *paths, self.root / label, self.root, rmm_file=rmm)

    def test_reproducible_private_data_free_bundle_is_explicitly_preparation_only(self):
        first, second = self.bundle(), self.bundle('second.zip')
        self.assertEqual(first['sha256'], second['sha256'])
        with zipfile.ZipFile(first['archive']) as archive:
            self.assertFalse(any('enrollment' in name for name in archive.namelist()))
            manifest = json.loads(archive.read('atera-manifest.json'))
            self.assertFalse(manifest['readyForFleetDeployment'])
            self.assertFalse(manifest['gates']['enrollmentSecretChannel'])
            for row in manifest['files']:
                self.assertEqual(row['sha256'], hashlib.sha256(archive.read(row['path'])).hexdigest())
            self.assertIn(self.build['msiSha256'], archive.read('README.md').decode())
        with self.assertRaises(FileExistsError): self.bundle()

    def test_changed_msi_or_wrong_architecture_origin_version_cannot_reuse_evidence(self):
        baseline = copy.deepcopy(self.build)
        for field, value in [('msiSha256', 'f' * 64), ('architecture', 'arm64'), ('version', '0.3.5'),
                ('serverUrl', 'https://127.0.0.1:9'), ('builder', 'other')]:
            with self.subTest(field=field):
                self.build = {**baseline, field: value}
                with self.assertRaises(ValueError): self.bundle()
        self.build = baseline
        self.msi.write_bytes(b'not-msi')
        with self.assertRaises(ValueError): self.bundle()

    def test_missing_failed_or_wrong_context_native_proof_cannot_pass(self):
        baseline = copy.deepcopy(self.life)
        for field, value in [('passed', False), ('cleanup', False), ('account', 'User'), ('nativeArchitecture', 'ARM64'),
                ('baseMsiSha256', 'c' * 64), ('syntheticCngKeyRemoved', False), ('stages', baseline['stages'][:-1])]:
            with self.subTest(field=field):
                self.life = {**baseline, field: value}
                with self.assertRaises(ValueError): self.bundle()

    def test_continuity_acl_tamper_and_cleanup_are_required_independently(self):
        baseline = copy.deepcopy(self.life)
        for index, field, value in [(0, 'dataAclSystemOnly', False), (0, 'payloadHashesMatch', False),
                (1, 'continuityPreserved', False), (3, 'msiExitCode', 0), (4, 'dataRemoved', False), (5, 'exitCode', 0)]:
            with self.subTest(field=field):
                self.life = copy.deepcopy(baseline); self.life['stages'][index][field] = value
                with self.assertRaises(ValueError): self.bundle()

    def test_native_rmm_gate_requires_exact_artifact_and_wrapper_proof(self):
        proof = {'passed': True, 'cleanup': True, 'msiSha256': self.build['msiSha256'], 'uninstallCode': 0,
            'onlineSearches': 0, 'unapprovedOnlineRefused': True, 'wrongAgentPinRefused': True,
            'enrollmentKeyProvided': False, 'ateraExecution': False, 'installProof': {'version': '0.3.4'},
            'diagnosticsWrapperSha256': hashlib.sha256((self.root / 'tools/rmm/Invoke-AgentDiagnostics.ps1').read_bytes()).hexdigest()}
        path = self.root / 'native-rmm.json'; path.write_text(json.dumps(proof))
        result = self.bundle(rmm=path)
        with zipfile.ZipFile(result['archive']) as archive:
            manifest = json.loads(archive.read('atera-manifest.json'))
            self.assertTrue(manifest['gates']['nativeRmmInstallUninstall'])
            self.assertFalse(manifest['readyForFleetDeployment'])
        for field, value in [('msiSha256', 'e' * 64), ('diagnosticsWrapperSha256', 'e' * 64),
                ('cleanup', False), ('onlineSearches', 1), ('enrollmentKeyProvided', True)]:
            path.write_text(json.dumps({**proof, field: value}))
            with self.subTest(field=field), self.assertRaises(ValueError): self.bundle('rejected.zip', path)

    def test_source_snapshot_and_script_inputs_cannot_be_silently_replaced(self):
        self.source['files'][0]['sha256'] = 'd' * 64
        with self.assertRaises(ValueError): self.bundle()
        self.source['sourceTreeSha256'] = hashlib.sha256(json.dumps(self.source['files'], sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        script = self.root / 'tools/rmm' / SCRIPTS[0]
        script.unlink(); script.symlink_to(self.msi)
        with self.assertRaises(ValueError): self.bundle()

    def add_offline_fixture_provenance(self):
        self.life.update(explicitFixtureOrigin=FIXTURE_ORIGIN, actualAgentEnrollmentQualified=False,
            offlineSyntheticQueueOnly=True, actualInstalledQueueAckQualified=False, guestOwnedDeviceKeyRemoved=True,
            deviceKeyFixture={'origin': FIXTURE_ORIGIN, 'keyName': 'Sikkerheit.Agent.DeviceKey',
                'provider': 'Microsoft Software Key Storage Provider', 'algorithm': 'ECDSA_P256',
                'publicKeySha256': 'c' * 64, 'actualAgentEnrollmentQualified': False,
                **{name: True for name in package_atera.FIXTURE_TRUE}})

    def test_explicit_offline_fixture_and_derived_inventory_survive_without_rebinding_binary_source(self):
        self.add_offline_fixture_provenance()
        self.build.update(provenanceOrigin='readonly-native-msi-inventory-and-pinned-publish',
                          originalBuildManifestRecovered=False)
        result = self.bundle()
        with zipfile.ZipFile(result['archive']) as archive:
            life = json.loads(archive.read('native-lifecycle.json'))
            self.assertEqual(life['explicitFixtureOrigin'], FIXTURE_ORIGIN)
            self.assertEqual(life['deviceKeyFixture'], self.life['deviceKeyFixture'])
            self.assertIs(life['actualAgentEnrollmentQualified'], False)
            self.assertIs(life['actualInstalledQueueAckQualified'], False)
            self.assertIs(life['offlineSyntheticQueueOnly'], True)
            self.assertIs(life['guestOwnedDeviceKeyRemoved'], True)
            self.assertIs(json.loads(archive.read('msi-build.json'))['originalBuildManifestRecovered'], False)
            manifest = json.loads(archive.read('atera-manifest.json'))
            self.assertEqual(manifest['sourceTreeSha256'], self.source['sourceTreeSha256'])
            generator = hashlib.sha256(Path(package_atera.__file__).read_bytes()).hexdigest()
            self.assertEqual(manifest['preparationGeneratorSha256'], generator)
            self.assertEqual(result['preparationGeneratorSha256'], generator)
            self.assertFalse(manifest['readyForFleetDeployment'])
            self.assertFalse(manifest['gates']['installedAgentFourHourAcceptance'])
            readme = archive.read('README.md').decode()
            for label in (FIXTURE_ORIGIN, 'actualAgentEnrollmentQualified=false',
                          'actualInstalledQueueAckQualified=false', 'offlineSyntheticQueueOnly=true', generator):
                self.assertIn(label, readme)

    def test_offline_provenance_drops_unknown_fields_keys_and_database_contents(self):
        self.add_offline_fixture_provenance()
        secret = 'SYNTHETIC-NOT-A-REAL-KEY-OR-DB-BODY'
        self.life.update(privateKey=secret, databaseBytes=secret)
        self.life['deviceKeyFixture'].update(privateKey=secret, databaseBody=secret, unknownProperty=secret)
        self.life['stages'][0].update(rawScanBody=secret, unknownProperty=secret)
        result = self.bundle()
        with zipfile.ZipFile(result['archive']) as archive:
            for name in archive.namelist(): self.assertNotIn(secret.encode(), archive.read(name))
            life = json.loads(archive.read('native-lifecycle.json'))
            self.assertNotIn('privateKey', life['deviceKeyFixture'])
            self.assertNotIn('databaseBody', life['deviceKeyFixture'])
            self.assertNotIn('unknownProperty', life['stages'][0])
            self.assertEqual(len(life['stages']), 6)

    def test_incomplete_or_contradictory_fixture_labels_cannot_be_published(self):
        self.add_offline_fixture_provenance(); baseline = copy.deepcopy(self.life)
        mutations = [lambda x: x.pop('explicitFixtureOrigin'), lambda x: x.pop('deviceKeyFixture'),
            lambda x: x.update(actualAgentEnrollmentQualified=True),
            lambda x: x.update(actualInstalledQueueAckQualified=True),
            lambda x: x.update(offlineSyntheticQueueOnly=False),
            lambda x: x['deviceKeyFixture'].update(nonExportable=False),
            lambda x: x['deviceKeyFixture'].update(systemOnlyDacl=False),
            lambda x: x['deviceKeyFixture'].update(actualAgentEnrollmentQualified=True),
            lambda x: x['deviceKeyFixture'].update(publicKeySha256='not-a-hash'),
            lambda x: x['deviceKeyFixture'].update(keyName='some-other-key'),
            lambda x: x['stages'][1].update(proxy={'privateKey': 'SYNTHETIC-PRIVATE-DATA'})]
        for mutate in mutations:
            with self.subTest(transform=mutate):
                self.life = copy.deepcopy(baseline); mutate(self.life)
                with self.assertRaises(ValueError): self.bundle()

    def test_legacy_lifecycle_does_not_invent_fixture_or_enrollment_evidence(self):
        result = self.bundle()
        with zipfile.ZipFile(result['archive']) as archive:
            life = json.loads(archive.read('native-lifecycle.json'))
            self.assertNotIn('explicitFixtureOrigin', life)
            self.assertNotIn('deviceKeyFixture', life)
            self.assertNotIn('actualAgentEnrollmentQualified', life)
            self.assertIn('не содержит explicit fixture origin', archive.read('README.md').decode())
            self.assertFalse(json.loads(archive.read('atera-manifest.json'))['readyForFleetDeployment'])

    def test_every_core_field_refuses_nested_or_wrong_scalar_types(self):
        self.add_offline_fixture_provenance()
        for field, expected in package_atera.CORE_TYPES.items():
            invalid = ({'privateKey': 'SYNTHETIC-NESTED-CORE'}, ['SYNTHETIC-NESTED-CORE'],
                       None, 1 if expected is bool else False)
            for value in invalid:
                with self.subTest(field=field, value=value):
                    life = copy.deepcopy(self.life); life[field] = value
                    with self.assertRaises(ValueError): package_atera.public_lifecycle(life)

    def test_both_msi_hash_fields_require_64_hex_and_valid_legacy_and_04_remain_accepted(self):
        for field in ('baseMsiSha256', 'upgradeMsiSha256'):
            for value in ('', 'a' * 63, 'a' * 65, 'x' * 64, 'SYNTHETIC-RAW-KEY'):
                with self.subTest(field=field, value=value):
                    life = copy.deepcopy(self.life); life[field] = value
                    with self.assertRaises(ValueError): package_atera.public_lifecycle(life)
        legacy = package_atera.public_lifecycle(self.life)
        self.assertEqual(legacy['baseMsiSha256'], self.build['msiSha256'])
        self.assertNotIn('upgradeMsiSha256', legacy)  # Historical producer omitted this optional field.
        self.add_offline_fixture_provenance(); self.life['upgradeMsiSha256'] = 'A' * 64
        explicit = package_atera.public_lifecycle(self.life)
        self.assertEqual(explicit['upgradeMsiSha256'], 'A' * 64)
        self.assertEqual(explicit['explicitFixtureOrigin'], FIXTURE_ORIGIN)
        self.assertIs(explicit['actualAgentEnrollmentQualified'], False)


if __name__ == '__main__': unittest.main()
