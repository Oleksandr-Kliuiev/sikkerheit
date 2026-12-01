"""Static portal release refusal gates; no Docker, SSH or production credentials."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[1] / 'portal_ux_release_remote.py'
SPEC = importlib.util.spec_from_file_location('portal_ux_release_remote', PATH)
REMOTE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REMOTE)
STATE = REMOTE.state


class PortalUxReleaseTests(unittest.TestCase):
    def test_only_the_app_image_can_change(self):
        old = {'services': {'app': {'image': 'old', 'environment': {'Jobs': True}}, 'db': {'image': 'postgres'}}}
        new = copy.deepcopy(old)
        new['services']['app']['image'] = REMOTE.TAG
        REMOTE.image_only(old, new, REMOTE.TAG)
        new['services']['app']['environment']['Jobs'] = False
        with self.assertRaisesRegex(RuntimeError, 'exceed'):
            REMOTE.image_only(old, new, REMOTE.TAG)

    def test_neighbor_image_changes_are_rejected(self):
        old = {'services': {'app': {'image': 'old'}, 'db': {'image': 'postgres'}}}
        new = copy.deepcopy(old)
        new['services']['app']['image'] = REMOTE.TAG
        new['services']['db']['image'] = 'other'
        with self.assertRaisesRegex(RuntimeError, 'exceed'):
            REMOTE.image_only(old, new, REMOTE.TAG)

    def test_operator_pin_preserves_scope_cutoff_and_command_prefixes(self):
        context = {'stopAt': STATE.CUTOFF, 'organizationId': STATE.COMPANY,
                   'closedCommand': ['docker', 'compose', '-f', 'closed'],
                   'scheduledCommand': ['docker', 'compose', '-f', 'scheduled']}
        source = "IMAGE='" + STATE.OLD + "'\nsql=scope_company_sql(sql,ORG)\n"
        overlay = Path('/owned/compose.image.json')
        def config(args):
            return json.dumps({'services': {'app': {'image': REMOTE.TAG if str(overlay) in args else 'old',
                                                    'environment': {'Jobs': False}}, 'db': {'image': 'postgres'}}}).encode()
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / 'control.py').write_text(source)
            (folder / 'context.json').write_text(json.dumps(context))
            with patch.object(STATE, 'OPERATOR', folder), patch.object(STATE, 'run', side_effect=config):
                proposed = REMOTE.operator_proposal('new-image-id', overlay)
            revised = json.loads(proposed['context.json'])
            self.assertEqual(revised['organizationId'], STATE.COMPANY)
            self.assertEqual(revised['stopAt'], STATE.CUTOFF)
            for key in ['closedCommand', 'scheduledCommand']:
                self.assertEqual(revised[key], context[key] + ['--file', str(overlay)])
            self.assertEqual(proposed['control.py'].replace('new-image-id', STATE.OLD), source)
            self.assertEqual((folder / 'control.py').read_text(), source)
            context['stopAt'] = '2026-11-06T08:30:00+00:00'
            (folder / 'context.json').write_text(json.dumps(context))
            with patch.object(STATE, 'OPERATOR', folder), self.assertRaisesRegex(RuntimeError, 'cutoff'):
                REMOTE.operator_proposal('new-image-id', overlay)

    def test_unscoped_operator_is_refused_before_compose(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / 'control.py').write_text("IMAGE='" + STATE.OLD + "'\n")
            (folder / 'context.json').write_text(json.dumps({'stopAt': STATE.CUTOFF}))
            with patch.object(STATE, 'OPERATOR', folder), patch.object(STATE, 'run') as run:
                with self.assertRaises(RuntimeError):
                    REMOTE.operator_proposal('new', Path('/owned/overlay'))
                run.assert_not_called()

    def test_linux_history_and_pilot_configuration_drift_are_rejected(self):
        before = {key: {} for key in ['environmentHash', 'jobs', 'scheduler', 'migrate', 'mounts', 'neighbors', 'networks',
                                     'protectedFiles', 'migrations', 'scopedRows', 'cutoff', 'timer']}
        STATE.preserve(before, copy.deepcopy(before))
        for key in ['scopedRows', 'protectedFiles', 'neighbors', 'cutoff', 'timer', 'environmentHash', 'migrations']:
            after = copy.deepcopy(before)
            after[key] = 'drift'
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, key):
                STATE.preserve(before, after)

    def test_running_job_blocks_the_update(self):
        value = {'image': STATE.OLD, 'jobs': 'true', 'scheduler': 'true', 'migrate': 'false',
                 'migrations': [{}] * 9 + [{'name': '0010_portal_overview.sql'}],
                 'cutoff': STATE.CUTOFF, 'timer': 'ActiveState=active', 'runningJobs': 1,
                 'backup': {'state': 'verified', 'snapshotId': 'known'}}
        with self.assertRaisesRegex(RuntimeError, 'Running jobs'):
            STATE.validate_baseline(value)
        value['runningJobs'] = 0
        STATE.validate_baseline(value)
        value['backup']['state'] = 'failed'
        with self.assertRaisesRegex(RuntimeError, 'snapshot'):
            STATE.validate_baseline(value)

    def test_atomic_operator_write_preserves_mode_and_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'control.py'
            path.write_bytes(b'old')
            path.chmod(0o600)
            STATE.write_existing(path, b'new')
            self.assertEqual(path.read_bytes(), b'new')
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            alias = Path(directory) / 'link'
            alias.symlink_to(path)
            with self.assertRaises(RuntimeError):
                STATE.write_existing(alias, b'bad')
            self.assertEqual(path.read_bytes(), b'new')


if __name__ == '__main__':
    unittest.main()
