import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from containers import bounded, ExecutionFailure


class BoundedCancellationTests(unittest.TestCase):
    def test_already_cancelled_or_invalid_callback_never_spawns_a_child(self):
        with patch('containers.subprocess.Popen') as child:
            with self.assertRaisesRegex(ExecutionFailure, '^cancelled$'):
                bounded(['must-not-run'], cancelled=lambda: True)
            with self.assertRaisesRegex(ExecutionFailure, '^invalid_cancellation$'):
                bounded(['must-not-run'], cancelled=True)
            child.assert_not_called()

    def test_active_cancellation_stops_only_the_spawned_process_with_a_bounded_delay(self):
        with tempfile.TemporaryDirectory() as directory:
            ready = Path(directory) / 'child.pid'
            code = 'import os,pathlib,sys,time;pathlib.Path(sys.argv[1]).write_text(str(os.getpid()));time.sleep(30)'
            began = time.monotonic()
            with self.assertRaisesRegex(ExecutionFailure, '^cancelled$'):
                bounded([sys.executable, '-I', '-c', code, str(ready)], timeout=5, cancelled=ready.exists)
            self.assertLess(time.monotonic() - began, 2)
            with self.assertRaises(ProcessLookupError): os.kill(int(ready.read_text()), 0)

    def test_callback_failure_still_closes_its_spawned_process(self):
        with tempfile.TemporaryDirectory() as directory:
            ready = Path(directory) / 'child.pid'
            code = 'import os,pathlib,sys,time;pathlib.Path(sys.argv[1]).write_text(str(os.getpid()));time.sleep(30)'
            def check():
                if ready.exists(): raise RuntimeError('synthetic_callback_failure')
                return False
            with self.assertRaisesRegex(RuntimeError, '^synthetic_callback_failure$'):
                bounded([sys.executable, '-I', '-c', code, str(ready)], timeout=5, cancelled=check)
            with self.assertRaises(ProcessLookupError): os.kill(int(ready.read_text()), 0)


if __name__ == '__main__': unittest.main()
