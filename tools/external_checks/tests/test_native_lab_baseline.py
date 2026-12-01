"""Per-run neighbor snapshots must preserve historical evidence and detect in-run changes."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import native_lab_bootstrap as lab


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name); self.state = root / 'state'; self.state.mkdir()
        self.home = root / 'home'; unit = self.home / '.config/systemd/user'; unit.mkdir(parents=True)
        (unit / 'sikkerheit-lab-docker.service').write_text('Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_DETACH_NETNS=false\n')
        self.historical = [{'id': 'a', 'startedAt': 'old'}]
        (self.state / 'neighbors-before.json').write_text(json.dumps(self.historical))
        self.saved = (self.state / 'neighbors-before.json').read_bytes()
        self.stack = []
        for key, value in [('STATE', self.state), ('HOME_DIRECTORY', self.home)]:
            p = patch.object(lab, key, value); p.start(); self.addCleanup(p.stop)
        p = patch.object(lab, 'owned', return_value={'uid': 60050}); p.start(); self.addCleanup(p.stop)
        p = patch.object(lab, 'run', side_effect=lambda *a, **kw: 'no' if a[0] == 'loginctl' else '')
        p.start(); self.addCleanup(p.stop)
        def as_user(uid, *args, **kwargs):
            if args[:2] == ('docker', 'info'):
                return json.dumps({'OSType': 'linux', 'SecurityOptions': ['name=rootless'],
                    'CgroupVersion': '2', 'CgroupDriver': 'systemd', 'ServerVersion': 'pinned', 'Architecture': 'amd64'})
            return 'sikkerheit-lab-docker.service disabled'
        p = patch.object(lab, 'as_user', side_effect=as_user); p.start(); self.addCleanup(p.stop)

    def test_default_guard_still_uses_original_historical_baseline(self):
        with patch.object(lab, 'neighbors', return_value=[{'id': 'a', 'startedAt': 'new'}]):
            with self.assertRaisesRegex(ValueError, 'neighbor_baseline_changed'): lab.activate()
        self.assertEqual(self.saved, (self.state / 'neighbors-before.json').read_bytes())

    def test_explicit_current_snapshot_never_overwrites_historical_file(self):
        observed = [{'id': 'a', 'startedAt': 'new'}]
        with patch.object(lab, 'neighbors', return_value=observed):
            result = lab.activate(expected_neighbors=observed)
        self.assertEqual(1, result['neighborContainersPreserved'])
        self.assertEqual(self.saved, (self.state / 'neighbors-before.json').read_bytes())

    def test_change_after_explicit_snapshot_is_still_rejected(self):
        with patch.object(lab, 'neighbors', return_value=[{'id': 'a', 'startedAt': 'later'}]):
            with self.assertRaisesRegex(ValueError, 'neighbor_baseline_changed'):
                lab.activate(expected_neighbors=[{'id': 'a', 'startedAt': 'new'}])
        self.assertFalse((self.state / 'prepared.json').exists())
