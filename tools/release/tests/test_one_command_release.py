import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release


class OneCommandReleaseTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        (self.work / 'ci-scan/source').mkdir(parents=True)
        (self.work / 'ci-scan/source/input.json').write_text('{}')
        self.previous = {'commit': 'a' * 40, 'manifest': 'sha256:' + '1' * 64, 'sourceManifestSha256': '2' * 64}

    def review(self, changed, added=(), notes=()):
        def git(*args):
            if args[0] == 'rev-parse':
                return 'b' * 40
            if '--diff-filter=A' in args:
                return '\n'.join(added)
            return '\n'.join(changed)
        with mock.patch.object(release, 'git', side_effect=git):
            return release.source_review(self.work, self.previous, 'sha256:' + '3' * 64, list(notes))

    def test_the_review_comes_from_git_and_matches_the_controller(self):
        value = self.review(['src/Portal/src/App.tsx', 'docs/x.md'])
        sys.path.insert(0, str(release.REPO / 'tools/pilot'))
        import integration_release_guards as g
        g.source_delta(value, {'previousImageId': self.previous['manifest'], 'candidateImageId': 'sha256:' + '3' * 64})
        self.assertTrue(value['dependenciesUnchanged'])
        self.assertEqual(json.loads((self.work / 'source-delta-review.json').read_text())['changedPaths'], ['src/Portal/src/App.tsx', 'docs/x.md'])

    def test_a_changed_dependency_stops_until_it_is_named(self):
        with self.assertRaisesRegex(SystemExit, 'src/Portal/package.json'):
            self.review(['src/Portal/package.json'])
        value = self.review(['src/Portal/package.json'], notes=['src/Portal/package.json: react-router 8.5.1 -> 8.5.2'])
        self.assertEqual(value['reviewedDependencyChanges'], [{'path': 'src/Portal/package.json', 'change': 'react-router 8.5.1 -> 8.5.2'}])
        self.assertFalse(value['dependenciesUnchanged'])

    def test_a_new_migration_stops_until_the_pins_name_it_with_its_hash(self):
        migration = 'src/Sikkerheit.Host/Data/Migrations/0099_new.sql'
        with mock.patch.object(release, 'git_bytes', return_value=b'create table x ();'):
            with self.assertRaisesRegex(SystemExit, 'integration_release_pins'):
                self.review([migration], added=[migration])
        # A pinned migration whose committed bytes match its pin passes and is named in the review.
        pins = json.loads((release.REPO / 'tools/pilot/integration_release_pins.json').read_text())['migrationInventory']
        pinned = 'src/Sikkerheit.Host/Data/Migrations/' + pins[-1]['name']
        committed = (release.REPO / pinned).read_bytes()
        with mock.patch.object(release, 'git_bytes', return_value=committed):
            self.assertEqual(self.review([pinned], added=[pinned])['migrationsAdded'], [pins[-1]['name']])
        with mock.patch.object(release, 'git_bytes', return_value=committed + b'\n'):
            with self.assertRaisesRegex(SystemExit, 'integration_release_pins'):
                self.review([pinned], added=[pinned])

    def test_a_stale_database_is_fetched_into_a_new_cache_and_replaces_the_old_one(self):
        cache = self.work / 'security-ci-db'
        (cache / 'db').mkdir(parents=True)
        (cache / 'snapshot.json').write_text('old')
        seen = []

        def download(step, *args, log):
            target = Path(args[args.index('--cache') + 1])
            seen.append(target.exists())  # the download step refuses an existing cache
            target.mkdir()
            (target / 'snapshot.json').write_text('new')
        stale = mock.Mock(returncode=1)
        with mock.patch.object(release, 'VULN_DB', cache), mock.patch.object(release, 'run', return_value=stale), \
                mock.patch.object(release, 'security_ci', side_effect=download):
            release.fresh_vulnerability_database(self.work)
        self.assertEqual(seen, [False])
        self.assertEqual((cache / 'snapshot.json').read_text(), 'new')
        self.assertFalse(cache.with_name('security-ci-db.old').exists())

    def test_a_failed_database_fetch_keeps_the_old_cache(self):
        cache = self.work / 'security-ci-db'
        cache.mkdir()
        (cache / 'snapshot.json').write_text('old')
        with mock.patch.object(release, 'VULN_DB', cache), mock.patch.object(release, 'run', return_value=mock.Mock(returncode=1)), \
                mock.patch.object(release, 'security_ci', side_effect=SystemExit('database refused')), self.assertRaises(SystemExit):
            release.fresh_vulnerability_database(self.work)
        self.assertEqual((cache / 'snapshot.json').read_text(), 'old')

    def test_server_steps_need_the_owners_words_and_a_valid_name(self):
        for argv, reason in ((['release.py', 'deploy', '20261202'], 'authority'), (['release.py', 'build', 'next'], 'date')):
            with mock.patch.object(sys, 'argv', argv), self.assertRaisesRegex(SystemExit, reason):
                release.main()


if __name__ == '__main__':
    unittest.main()
