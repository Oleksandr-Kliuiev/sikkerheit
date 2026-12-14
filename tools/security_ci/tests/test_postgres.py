import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import diagnostics
import postgres_image
import postgres_watch
from prepare import InvalidTool

IMAGE, OTHER, SAVED = ('sha256:' + letter * 64 for letter in 'abc')
DATE = '2026-12-12T13:08:19.956909531Z'


def index(version, amd64=IMAGE, **changes):
    row = {'digest': amd64, 'platform': {'architecture': 'amd64', 'os': 'linux'},
           'annotations': {'org.opencontainers.image.version': version}} | changes
    arm = {'digest': OTHER, 'platform': {'architecture': 'arm64', 'os': 'linux', 'variant': 'v8'}, 'annotations': {}}
    return json.dumps({'manifests': [arm, row]}).encode()


def digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


class PostgresImageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.used = index('17.5-alpine3.24')
        self.registry = {'postgres@' + digest(self.used): self.used, 'postgres:17.5-alpine3.24': self.used, 'postgres:17-alpine': self.used}
        self.pulled = []

    def compose(self, *images):
        path = self.folder / 'compose.yml'
        path.write_text(''.join(f'  service{n}:\n    image: {image}\n' for n, image in enumerate(images)) + '  app:\n    image: ${SIKKERHEIT_IMAGE}\n')
        return path

    def docker(self, command, **_):
        if command[1] == 'pull':
            self.pulled.append(command[-1])
            return {'code': 0, 'stdout': b'', 'stderr': b''}
        raw = self.registry.get(command[-1].removeprefix('docker.io/library/'))
        return {'code': 1 if raw is None else 0, 'stdout': raw or b'', 'stderr': b''}

    def acquire(self, name='postgres:17.5-alpine3.24', used=None):
        reference = f'{name}@{used or digest(self.used)}'
        output = self.folder / 'record'
        with patch('postgres_image.bounded', side_effect=self.docker), patch('postgres_image.docker_json', return_value=[{'Id': SAVED}]):
            value = postgres_image.acquire(self.compose(reference, reference), output)
        self.assertEqual(value, json.loads((output / 'candidate.json').read_text()))
        return value

    def test_the_exact_amd64_image_of_compose_is_loaded(self):
        value = self.acquire()
        self.assertEqual((value['candidateImage'], value['version'], value['newestVersion'], value['rebuilt']), (SAVED, '17.5', '17.5', False))
        self.assertEqual(self.pulled, ['postgres@' + IMAGE])

    def test_a_newer_release_and_a_rebuilt_image_are_noticed(self):
        self.registry['postgres:17-alpine'] = index('17.10-alpine3.25')
        self.registry['postgres:17.5-alpine3.24'] = index('17.5-alpine3.24', OTHER)
        value = self.acquire()
        self.assertEqual((value['newestVersion'], value['rebuilt']), ('17.10', True))
        self.assertEqual(self.pulled, ['postgres@' + IMAGE])

    def test_both_services_must_name_one_exact_image(self):
        exact = 'postgres:17.5-alpine3.24@' + IMAGE
        self.assertEqual(postgres_image.pinned(self.compose(exact, exact)), ('postgres:17.5-alpine3.24', 17, 5, IMAGE))
        for images in ((exact, 'postgres:17.4-alpine3.24@' + OTHER), ('postgres:17.5-alpine3.24',) * 2, ('postgres:17-alpine@' + IMAGE,), ()):
            with self.assertRaises(InvalidTool): postgres_image.pinned(self.compose(*images))

    def test_the_compose_file_of_the_service_is_accepted(self):
        compose = Path(postgres_image.__file__).resolve().parents[2] / 'infra/vps/compose.yml'
        self.assertEqual(postgres_image.pinned(compose)[1], 17)

    def test_a_tag_that_names_another_image_is_refused(self):
        with self.assertRaisesRegex(InvalidTool, 'differs_from_its_name'): self.acquire('postgres:17.6-alpine3.24')
        self.assertEqual(self.pulled, [])

    def test_an_unknown_registry_answer_is_refused(self):
        for raw in (None, b'{"manifests": []}', index('latest'), index('17.5-alpine3.24', 'latest'),
                    index('17.5-alpine3.24', platform={'architecture': 'arm64', 'os': 'linux'})):
            self.registry['postgres:17-alpine'] = raw
            with self.assertRaises(InvalidTool): self.acquire()
        self.assertEqual(self.pulled, [])

    def test_scanner_messages_about_this_image_are_known(self):
        start = b'2026-12-14T10:36:57Z\t'
        raw = b''.join(start + line + b'\n' for line in (
            b'INFO\tDetected OS\tfamily="alpine" version="3.24.4"',
            b'INFO\t[alpine] Detecting vulnerabilities...\tos_version="3.24" repository="3.24" pkg_num=45',
            b'INFO\t[gobinary] Detecting vulnerabilities...',
            b'WARN\tUsing severities from other vendors for some vulnerabilities. Read '
            b'https://trivy.dev/docs/v0.76/guide/scanner/vulnerability#severity-selection for details.'))
        self.assertEqual(diagnostics.inspect(raw, 'image'), {'complete': True, 'codes': ['severity_of_another_vendor']})
        self.assertFalse(diagnostics.inspect(raw, 'sbom')['complete'])
        self.assertFalse(diagnostics.inspect(raw + start + b'WARN\tUnable to parse a package\n', 'image')['complete'])


class PostgresSummaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.record()
        self.scan([self.finding()])

    @staticmethod
    def finding(package='libssl3', advisory='CVE-2026-12345', severity='high', kind='apk/alpine', fixed='3.5.8-r0'):
        return {'kind': 'reported_vulnerability', 'package': package, 'id': advisory, 'installedVersion': '3.5.7-r0', 'fixedVersion': fixed,
                'severity': severity, 'packageBound': True, 'purl': f'pkg:{kind}/{package}@3.5.7-r0'}

    def write(self, name, value):
        (self.folder / name).write_text(json.dumps(value))

    def record(self, **changes):
        self.write('candidate.json', {'schemaVersion': postgres_image.SCHEMA, 'candidateImage': IMAGE, 'version': '17.9', 'newestVersion': '17.9',
                                      'rebuilt': False} | changes)

    def scan(self, rows, complete=True):
        self.write('image.json', {'schemaVersion': 'sikkerheit-security-ci-facts-v1', 'scanner': 'trivy', 'mode': 'image', 'coverageComplete': complete,
                                  'findings': rows})
        self.write('summary.json', {'coverageComplete': complete, 'gate': 'blocked', 'findings': len(rows)})
        self.write('provenance.json', {'schemaVersion': 'sikkerheit-ci-image-scan-v1', 'candidateImage': IMAGE, 'candidateRuntimeId': IMAGE,
                                       'database': {'metadata': {'UpdatedAt': DATE}}})

    def cli(self, *args):
        return subprocess.run([sys.executable, '-I', postgres_watch.__file__, '--facts', self.folder, '--image', self.folder / 'candidate.json', *args],
                              capture_output=True, text=True, timeout=15)

    def test_critical_findings_alone_do_not_fail_the_check(self):
        self.scan([self.finding(severity='critical'), self.finding('libcrypto3'), self.finding('zlib', 'CVE-2026-12346', 'low', fixed=None),
                   self.finding('stdlib', 'CVE-2026-12347', 'critical', 'golang'), self.finding('stdlib', 'CVE-2026-12348', 'unknown', 'golang')])
        result = self.cli('--github-summary', self.folder / 'github.md')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))
        markdown = (self.folder / 'github.md').read_text()
        self.assertIn('более нового образа нет', markdown)
        self.assertIn('| Пакеты Alpine | 1 | 1 |', markdown)
        self.assertIn('| Программа gosu | 1 | 1 |', markdown)
        self.assertIn('| `zlib` | `3.5.7-r0` | `нет` | `низкая` | `CVE-2026-12346` |', markdown)
        self.assertNotIn('stdlib', markdown)
        self.assertLess(markdown.index('libssl3'), markdown.index('libcrypto3'))

    def test_a_newer_release_fails_the_check_after_the_summary_is_written(self):
        self.record(newestVersion='17.10', rebuilt=True)
        result = self.cli('--github-summary', self.folder / 'github.md')
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout.count('::'), 2)
        self.assertIn('::error title=Sikkerheit::Вышел PostgreSQL 17.10, в compose.yml закреплён 17.9.', result.stdout)
        self.assertIn('Вышел PostgreSQL 17.10, порядок обновления — docs/dev/vps-database-update.md', (self.folder / 'github.md').read_text())

    def test_a_rebuilt_image_warns_only_when_packages_have_serious_findings(self):
        self.record(rebuilt=True)
        result = self.cli('--github-summary', self.folder / 'github.md')
        self.assertEqual(result.returncode, 0)
        self.assertIn('::warning title=Sikkerheit::Образ базы пересобран. В закреплённом критических и высоких уязвимостей в пакетах — 1.', result.stdout)
        self.scan([self.finding(severity='medium'), self.finding('stdlib', 'CVE-2026-12347', 'critical', 'golang')])
        self.assertEqual(self.cli('--github-summary', self.folder / 'github.md').stdout, '')

    def test_an_incomplete_or_foreign_scan_gives_no_summary(self):
        self.scan([], complete=False)
        incomplete = self.cli()
        self.scan([self.finding()])
        self.record(candidateImage=OTHER)
        foreign = self.cli()
        self.record(newestVersion='latest')
        for result in (incomplete, foreign, self.cli()):
            self.assertEqual((result.returncode, result.stdout), (1, ''))
            self.assertIn('Сводка по образу базы недоступна', result.stderr)

    def test_labels_of_the_scanner_cannot_inject_markdown_or_commands(self):
        for value in ('a|b', 'pkg\n::error::injected', '[a](example)'):
            self.scan([self.finding(value)])
            self.assertEqual(self.cli().returncode, 1)


if __name__ == '__main__':
    unittest.main()
