import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('readiness', Path(__file__).with_name('readiness.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class LinuxReadinessTests(unittest.TestCase):
    def test_missing_tool_is_not_healthy(self):
        with patch.object(module.shutil, 'which', return_value=None):
            self.assertEqual(module.collect('firewall', ['ufw', 'status']),
                             {'status': 'unavailable', 'reason': 'tool_unavailable'})

    def test_failed_command_never_leaks_stderr(self):
        result = module.classify(1, '', 'permission denied: private detail')
        self.assertEqual(result['status'], 'unavailable')
        self.assertEqual(result['reason'], 'permission_denied')
        self.assertNotIn('private', str(result))

    def test_unknown_failure_is_not_disabled(self):
        self.assertEqual(module.classify(2, '', 'broken command')['reason'], 'command_failed')


if __name__ == '__main__':
    unittest.main()
