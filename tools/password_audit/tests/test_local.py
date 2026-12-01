import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from password_audit.local import load_batch_exports
from password_audit.readers import AuditInputError

SCOPE = {'schemaVersion': 'password-audit-scope-v2', 'organizationId': '00000000-0000-4000-8000-000000000001',
    'scopeId': '00000000-0000-4000-8000-000000000042', 'accounts': ['worker@example.test'],
    'services': ['app.example.test'], 'sources': [{'sourceId': 'source-1', 'application': 'chrome'},
        {'sourceId': 'source-2', 'application': 'firefox'}, {'sourceId': 'source-3', 'application': 'other_browser'}]}


class LocalRunTests(unittest.TestCase):
    def test_invalid_selection_or_policy_does_not_open_any_input(self):
        for paths, minimum in [({'source-9': '/private/NOT-READ'}, 15), ({'source-3': '/private/NOT-READ'}, 15),
            ({'source-1': '/private/NOT-READ'}, 7), ({'source-1': '/private/NOT-READ'}, True)]:
            with self.subTest(minimum=minimum), patch('password_audit.local.private_text') as read:
                with self.assertRaises(AuditInputError):
                    load_batch_exports(SCOPE, paths, minimum, '/private/BLOCKLIST-NOT-READ', '/private/CORPUS-NOT-READ')
                read.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'POSIX file identity check')
    def test_same_physical_export_under_different_parent_aliases_cannot_cover_two_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            folder = root / 'actual'
            folder.mkdir()
            alias = root / 'alias'
            alias.symlink_to(folder, target_is_directory=True)
            path = folder / 'export.csv'
            path.write_text('url,username,password\nhttps://app.example.test,worker@example.test,SYNTHETIC-PASSWORD\n')
            path.chmod(0o600)
            with self.assertRaisesRegex(AuditInputError, '^duplicate_export_file$'):
                load_batch_exports(SCOPE, {'source-1': path, 'source-2': alias / path.name})
            self.assertTrue(path.exists())

    def test_no_files_keeps_missing_and_unsupported_sources_without_false_success(self):
        result = load_batch_exports(SCOPE, {})
        self.assertEqual('no_scoped_entries', result['assessmentStatus'])
        self.assertEqual(['not_provided', 'not_provided', 'unsupported'], [source['status'] for source in result['sources']])
        self.assertIsNone(result['summary']['exposedEntries'])


if __name__ == '__main__':
    unittest.main()
