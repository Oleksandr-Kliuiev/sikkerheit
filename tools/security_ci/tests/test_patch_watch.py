import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare import InvalidTool, sha
import patch_watch as watch
import vulnerability_review

IMAGE = 'sha256:' + 'a' * 64
DATE = '2026-12-12T13:08:19.956909531Z'
CVE = 'CVE-2026-12345'


def finding(**changes):
    return dict(kind='reported_vulnerability', package='libexample++6', id=CVE, installedVersion='1:1.2~test',
                fixedVersion=None, severity='medium', packageBound=True) | changes


def tar(files):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for name, content in files.items():
            info = tarfile.TarInfo(name); info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return data.getvalue()


class PatchWatchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.ref = self.folder / 'example.json'
        self.summary = self.folder / 'github.md'
        self.reviewed = self.folder / 'reviewed.json'
        self.image = self.folder / 'image.tar'
        self.decisions()
        self.save({'app/Service.dll': b'service'})
        self.files([finding()])
        self.base = watch.snapshot(*watch.collect(self.folder))

    def decisions(self, *entries):
        self.reviewed.write_text(json.dumps({'schemaVersion': vulnerability_review.SCHEMA, 'entries': entries}))

    def decide(self, **changes):
        self.decisions(dict(id=CVE, packages=['libexample++6'], reviewedOn='2026-12-14', reason='The service never parses it.',
                            unusedNames=['example_parse']) | changes)

    def save(self, *layers):
        names = [f'blobs/sha256/{n}' for n in range(len(layers))]
        self.image.write_bytes(tar({'manifest.json': json.dumps([{'Layers': names}]).encode()}
                                   | {name: tar(files) for name, files in zip(names, layers)}))

    def write(self, name, value):
        (self.folder / name).write_text(json.dumps(value))

    def files(self, rows, gate='passed', **changes):
        self.write('image.json', dict(schemaVersion='sikkerheit-security-ci-facts-v1', scanner='trivy', mode='image',
                                     coverageComplete=True, findings=rows) | changes)
        self.write('summary.json', dict(coverageComplete=True, gate=gate, findings=len(rows)))
        self.write('provenance.json', dict(schemaVersion='sikkerheit-ci-image-scan-v1', candidateImage=IMAGE,
                   candidateRuntimeId=IMAGE, archiveSha256=sha(self.image), database={'metadata': {'UpdatedAt': DATE}}))

    def cli(self, *args):
        return subprocess.run([sys.executable, '-I', watch.__file__, '--facts', self.folder, '--reviewed', self.reviewed,
                               '--image-archive', self.image, *args], capture_output=True, text=True, timeout=15)

    def report(self):
        reasons = vulnerability_review.confirmed(vulnerability_review.load(self.reviewed), self.image)
        markdown, counts = watch.summarize(*watch.collect(self.folder), self.base, reasons)
        self.unreviewed = counts['unreviewed']
        return markdown, counts['available'], counts['added'], counts['missing']

    def test_first_fix_is_reported_for_existing_advisory_even_after_package_version_changes(self):
        fix = finding(installedVersion='1:1.3', fixedVersion='1:1.4')
        self.files([fix, fix])
        markdown, available, added, missing = self.report()
        self.assertEqual((available, added, missing), (1, 0, 0))
        self.assertIn('Из них ранее без исправления | 1 |', markdown)
        self.assertIn('1:1.4', markdown)
        self.assertIn('1:1.3', markdown)
        self.base = watch.snapshot(*watch.collect(self.folder))
        self.assertIn('Из них ранее без исправления | 0 |', self.report()[0])

    def test_same_cve_in_two_packages_keeps_both_but_counts_once(self):
        self.files([finding(), finding(package='libother')])
        markdown, available, added, missing = self.report()
        self.assertEqual((available, added, missing), (0, 1, 0))
        self.assertIn('Уникальные уязвимости | 1 |', markdown)
        self.assertIn('Замечания по пакетам | 2 |', markdown)
        self.assertIn('libother', markdown)

    def test_clean_scan_shows_absence_separately_from_a_published_fix(self):
        self.files([])
        markdown, available, added, missing = self.report()
        self.assertEqual((available, added, missing), (0, 0, 1))
        self.assertIn(CVE, markdown)
        self.assertNotIn('Доступные обновления', markdown)

    def test_unfixed_packages_sort_by_severity_and_group_advisories(self):
        self.files([finding(package='alpha'), finding(package='alpha', id='CVE-2026-12346'),
                    finding(package='zulu', severity='high'), finding(package='beta', fixedVersion='2.0')], gate='blocked')
        markdown = self.report()[0]
        fixes, pending = markdown.split('### Требуют разбора: исправленной версии пока нет')
        self.assertIn('Пока без исправленной версии | 3 |', fixes)
        self.assertIn('beta', fixes)
        self.assertNotIn('beta', pending)
        self.assertLess(pending.index('zulu'), pending.index('alpha'))
        self.assertEqual(pending.count('alpha'), 1)
        self.assertIn('CVE-2026-12345, CVE-2026-12346', pending)

    def test_reference_never_suppresses_an_unfixed_issue(self):
        self.files([finding()])
        markdown, available, added, missing = self.report()
        self.assertEqual((available, added, missing), (0, 0, 0))
        self.assertIn(CVE, markdown)
        self.assertIn('1:1.2~test', markdown)

    def test_incomplete_unscoped_or_mismatched_reports_never_suggest_reductions(self):
        for changes in ({'coverageComplete': False}, {'mode': 'sbom'}, {'scanner': 'other'}):
            self.files([], **changes)
            with self.assertRaises(InvalidTool): self.report()
        self.files([finding(packageBound=False)])
        with self.assertRaises(InvalidTool): self.report()
        self.files([])
        self.write('summary.json', dict(coverageComplete=True, gate='passed', findings=1))
        with self.assertRaises(InvalidTool): self.report()

    def test_rejects_workflow_commands_and_markdown_in_untrusted_labels(self):
        for value in ['pkg\n::warning::injected', '[a](example)', '<b>', 'a|b', 'a'+chr(96)]:
            self.files([finding(package=value)])
            with self.assertRaises(InvalidTool): self.report()
        self.files([finding(fixedVersion='2.0\n::notice::test')])
        with self.assertRaises(InvalidTool): self.report()

    def test_cli_summarizes_blocked_image_but_never_baselines_it_or_prints_raw_input(self):
        self.files([finding(severity='high', fixedVersion='1.3', description='private-canary')], gate='blocked')
        self.assertNotEqual(self.cli('--record', self.ref).returncode, 0)
        self.assertFalse(self.ref.exists())
        self.ref.write_text(json.dumps(self.base))
        result = self.cli('--reference', self.ref, '--github-summary', self.summary)
        self.assertEqual(result.returncode, 0)
        self.assertIn('::warning', result.stdout)
        self.assertIn('высокая', self.summary.read_text())
        self.assertNotIn('private-canary', result.stdout + result.stderr + self.summary.read_text())

    def test_record_is_explicit_and_never_overwrites_a_reference(self):
        self.assertEqual(self.cli('--record', self.ref).returncode, 0)
        self.assertEqual(json.loads(self.ref.read_text()), self.base)
        self.files([])
        self.assertNotEqual(self.cli('--record', self.ref).returncode, 0)
        self.assertEqual(json.loads(self.ref.read_text()), self.base)
        self.assertEqual(self.cli('--reference', self.ref, '--github-summary', self.summary).returncode, 0)
        self.assertIn(CVE, self.summary.read_text())

    def test_reviewed_issue_stays_visible_with_its_reason_and_needs_no_warning(self):
        self.ref.write_text(json.dumps(self.base))
        self.assertIn('::warning', self.cli('--reference', self.ref, '--github-summary', self.summary).stdout)
        self.decide()
        markdown = self.report()[0]
        self.assertEqual(self.unreviewed, 0)
        self.assertIn('Пока без исправленной версии | 1 |', markdown)
        self.assertIn(f'- `{CVE}` (libexample++6), важность средняя. The service never parses it.', markdown)
        self.assertNotIn('### Требуют разбора', markdown)
        result = self.cli('--reference', self.ref, '--github-summary', self.summary)
        self.assertEqual((result.returncode, result.stdout), (0, ''))

    def test_decision_lapses_once_service_or_dotnet_files_use_the_function(self):
        self.decide()
        for files in ({'app/Service.dll': b'..example_parse..'}, {'./usr/share/dotnet/shared/lib.so': b'example_parse'},
                      {'app/Service.dll': 'example_parse'.encode('utf-16-le')}):
            self.save({'app/Other.dll': b'clean'}, files)
            self.files([finding()])
            markdown = self.report()[0]
            self.assertEqual(self.unreviewed, 1)
            self.assertIn('### Требуют разбора', markdown)
            self.assertNotIn('### Разобраны', markdown)
        # The vulnerable library itself always contains the function.
        self.save({'app/Service.dll': b'clean', 'usr/lib/libexample.so': b'example_parse'})
        self.report()
        self.assertEqual(self.unreviewed, 0)

    def test_decision_covers_only_its_own_package_and_never_hides_a_fix(self):
        self.decide()
        self.files([finding(), finding(package='libother'), finding(id='CVE-2026-12346')])
        self.report()
        self.assertEqual(self.unreviewed, 2)
        self.files([finding(fixedVersion='1:1.3')])
        markdown, available, *_ = self.report()
        self.assertEqual(available, 1)
        self.assertIn('### Доступные обновления', markdown)
        self.assertNotIn('### Разобраны', markdown)

    def test_summary_requires_the_archive_of_the_same_scan(self):
        self.ref.write_text(json.dumps(self.base))
        self.save({'app/Service.dll': b'another build'})
        self.assertNotEqual(self.cli('--reference', self.ref, '--github-summary', self.summary).returncode, 0)
        self.save({'usr/lib/libexample.so': b'no service inside'})
        self.files([finding()])
        self.assertNotEqual(self.cli('--reference', self.ref, '--github-summary', self.summary).returncode, 0)
        self.assertFalse(self.summary.exists())

    def test_malformed_decisions_are_refused(self):
        for changes in ({'reason': ''}, {'reason': 'a | b'}, {'reason': '<img>'}, {'unusedNames': []}, {'unusedNames': ['ab']},
                        {'packages': []}, {'id': 'other'}, {'reviewedOn': 'today'}, {'extra': 1}):
            self.decide(**changes)
            with self.subTest(changes), self.assertRaises(ValueError): vulnerability_review.load(self.reviewed)
        self.decide()
        entry = json.loads(self.reviewed.read_text())['entries'][0]
        self.decisions(entry, entry)
        with self.assertRaises(InvalidTool): vulnerability_review.load(self.reviewed)

    def test_every_issue_of_the_reference_image_has_a_decision(self):
        pairs = watch.reference_pairs(watch.read(watch.REFERENCE))
        decided = {(package, row['id']) for row in vulnerability_review.load() for package in row['packages']}
        self.assertEqual({pair for pair, fixed in pairs.items() if not fixed}, decided)

    def test_invalid_summary_input_fails_without_leaking_contents(self):
        self.write('image.json', {'other': 'private-canary'})
        run = self.cli('--github-summary', self.summary)
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse(self.summary.exists())
        self.assertNotIn('private-canary', run.stdout + run.stderr)


if __name__ == '__main__':
    unittest.main()
