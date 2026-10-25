import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from watch_soak import Coordinator
from test_soak import fixture, chain


class PendingSoakTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.coordinator = Coordinator.__new__(Coordinator)
        self.coordinator.results = self.directory
        self.coordinator.windows = r'C:\ProgramData\SikkerheitLabAccess\soak-test'
        self.coordinator.ssh = MagicMock(return_value='False')
        self.coordinator.pull = MagicMock()
        self.coordinator.state = MagicMock()
        self.coordinator.start_backend = MagicMock()
        self.coordinator.scenario = MagicMock()
        self.plan, self.samples = fixture()

    def write(self, samples):
        (self.directory / 'plan.json').write_text(json.dumps(self.plan))
        (self.directory / 'samples.jsonl').write_text('\n'.join(chain(samples)))

    def test_irrecoverable_gap_stops_before_day_seven_without_replay_or_cleanup(self):
        self.write([self.samples[0], self.samples[1], self.samples[20]])
        with self.assertRaisesRegex(ValueError, 'permanently invalid'): self.coordinator.tick()
        report = json.loads((self.directory / 'verification.json').read_text())
        self.assertFalse(report['passed'])
        self.assertIn('Observation gap or clock reversal', report['errors'])
        self.coordinator.start_backend.assert_not_called()
        self.coordinator.scenario.assert_not_called()

    def test_healthy_short_run_remains_pending(self):
        self.write(self.samples[:3])
        self.assertFalse(self.coordinator.tick())
        self.coordinator.state.assert_called_once_with('waiting_for_seven_real_days')
        self.assertFalse((self.directory / 'verification.json').exists())
        self.coordinator.start_backend.assert_not_called()

    def test_concurrent_partial_last_line_is_not_classified_as_permanent_corruption(self):
        self.write(self.samples[:2])
        with (self.directory / 'samples.jsonl').open('a') as output: output.write('\n{"previous":')
        self.assertFalse(self.coordinator.tick())
        self.coordinator.state.assert_called_once_with('waiting_for_stable_observation_copy')
        self.assertFalse((self.directory / 'verification.json').exists())

    def test_sftp_uses_windows_drive_with_forward_slashes_and_rejects_traversal(self):
        self.coordinator.config = self.directory / 'ssh_config'
        self.coordinator.command = MagicMock()
        Coordinator.pull(self.coordinator, r'run-01\samples.jsonl', self.directory / 'samples.jsonl')
        args = self.coordinator.command.call_args.args[0]
        self.assertEqual(args[3], 'sikkerheit-lab:C:/ProgramData/SikkerheitLabAccess/soak-test/run-01/samples.jsonl')
        with self.assertRaises(ValueError): Coordinator.pull(self.coordinator, r'..\other', self.directory / 'other')


if __name__ == '__main__': unittest.main()
