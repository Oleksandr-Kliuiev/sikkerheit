import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sbom import encode, inventory
from package_service import REQUIRED, package


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.nuget = {'version': 2, 'dependencies': {'net10.0': {'Example.Library': {
            'type': 'Direct', 'resolved': '1.2.3', 'contentHash': base64.b64encode(b'\0' * 64).decode()}}}}
        self.npm = {'lockfileVersion': 3, 'packages': {'': {'name': 'portal'},
            'node_modules/@example/ui': {'version': '2.0.0', 'integrity': 'sha512-' + base64.b64encode(b'\1' * 64).decode()},
            'node_modules/test-helper': {'version': '1.0.0', 'dev': True, 'integrity': 'sha256-' + base64.b64encode(b'\2' * 32).decode()}}}
        for path in ['src/Sikkerheit.Host', 'src/Sikkerheit.Contracts', 'src/Agent/Sikkerheit.Agent', 'src/Agent/Sikkerheit.Agent.Collectors']:
            self.write(path + '/packages.lock.json', self.nuget)
        self.write('src/Portal/package-lock.json', self.npm)
        self.publish = self.root / 'publish'
        for name in REQUIRED:
            p = self.publish / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('published fixture')
        (self.publish / 'wwwroot/assets').mkdir()
        (self.publish / 'wwwroot/assets/app.js').write_text('console.log("fixture")')

    def write(self, path, content):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(content))

    def test_runtime_inventory_deduplicates_and_excludes_development_dependencies(self):
        bom = inventory(self.root, 'service')
        self.assertEqual(2, len(bom['components']))
        package = next(c for c in bom['components'] if c['name'] == 'example.library')
        self.assertEqual(2, len(package['properties']))
        self.assertEqual('00' * 64, package['hashes'][0]['content'])
        self.assertIn('pkg:npm/%40example/ui@2.0.0', [c['purl'] for c in bom['components']])
        self.assertEqual(3, len(inventory(self.root, 'service', True)['components']))

    def test_agent_inventory_has_no_portal_and_generation_is_byte_reproducible(self):
        self.assertEqual(1, len(inventory(self.root, 'agent')['components']))
        self.assertEqual(encode(inventory(self.root)), encode(inventory(self.root)))

    def test_lock_change_is_recorded_in_provenance(self):
        before = encode(inventory(self.root))
        self.nuget['dependencies']['net10.0']['Example.Library']['resolved'] = '1.2.4'
        self.write('src/Sikkerheit.Host/packages.lock.json', self.nuget)
        self.assertNotEqual(before, encode(inventory(self.root)))

    def test_missing_or_corrupt_integrity_cannot_claim_complete_inventory(self):
        for value in ['', 'sha1-deprecated', 'sha512-not-base64', 'sha512-eA==']:
            with self.subTest(value=value):
                self.npm['packages']['node_modules/@example/ui']['integrity'] = value
                self.write('src/Portal/package-lock.json', self.npm)
                with self.assertRaises(ValueError): inventory(self.root)

    def test_linked_npm_dependency_is_refused(self):
        self.npm['packages']['node_modules/@example/ui']['link'] = True
        self.write('src/Portal/package-lock.json', self.npm)
        with self.assertRaises(ValueError): inventory(self.root)

    def test_conflicting_hashes_for_the_same_package_version_are_refused(self):
        self.nuget['dependencies']['net10.0']['Example.Library']['contentHash'] = base64.b64encode(b'\3' * 64).decode()
        self.write('src/Sikkerheit.Host/packages.lock.json', self.nuget)
        with self.assertRaisesRegex(ValueError, 'Conflicting integrity'): inventory(self.root)

    def test_candidate_zip_is_reproducible_and_every_payload_hash_is_verified(self):
        first = package(self.publish, self.root / 'first.zip', self.root)
        second = package(self.publish, self.root / 'second.zip', self.root)
        self.assertEqual(first['sha256'], second['sha256'])
        with zipfile.ZipFile(first['archive']) as archive:
            manifest = json.loads(archive.read('artifact-manifest.json'))
            self.assertEqual(set(archive.namelist()), {item['path'] for item in manifest['files']} | {'artifact-manifest.json'})
            for entry in manifest['files']:
                content = archive.read(entry['path'])
                self.assertEqual(entry['bytes'], len(content))
                self.assertEqual(entry['sha256'], hashlib.sha256(content).hexdigest())
            self.assertEqual('CycloneDX', json.loads(archive.read('sbom.cdx.json'))['bomFormat'])
        with self.assertRaises(FileExistsError): package(self.publish, self.root / 'first.zip', self.root)

    def test_missing_portal_or_service_files_are_refused(self):
        for name in [*REQUIRED, 'wwwroot/assets/app.js']:
            with self.subTest(name=name):
                p = self.publish / name; previous = p.read_bytes(); p.unlink()
                with self.assertRaises(ValueError): package(self.publish, self.root / 'missing.zip', self.root)
                p.write_bytes(previous)

    def test_private_files_and_environment_overrides_are_refused(self):
        for name in ['.env', 'secret.pfx', 'sub/key.pem', 'appsettings.Production.json', 'appsettings.Development.json']:
            with self.subTest(name=name):
                p = self.publish / name; p.parent.mkdir(exist_ok=True); p.write_text('synthetic')
                with self.assertRaises(ValueError): package(self.publish, self.root / 'private.zip', self.root)
                p.unlink()

    def test_links_and_output_inside_input_are_refused(self):
        with self.assertRaises(ValueError): package(self.publish, self.publish / 'candidate.zip', self.root)
        link = self.publish / 'linked'; link.symlink_to(self.root / 'src/Portal/package-lock.json')
        with self.assertRaises(ValueError): package(self.publish, self.root / 'linked.zip', self.root)


if __name__ == '__main__':
    unittest.main()
