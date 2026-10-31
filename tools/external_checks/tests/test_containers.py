"""Real subprocess backpressure, output limits and deadline handling without a Docker daemon."""
from pathlib import Path
import hashlib
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from containers import bounded, security_options, ExecutionFailure


class BoundedProcesses(unittest.TestCase):
    def test_large_stdin_is_delivered_without_blocking_the_deadline(self):
        data = b'x' * 500000
        result = bounded([sys.executable, '-I', '-c', 'import sys,hashlib; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'], data=data)
        self.assertEqual(0, result['code']); self.assertEqual(hashlib.sha256(data).hexdigest(), result['stdout'].decode().strip())

    def test_a_child_that_never_reads_stdin_cannot_block_the_parent(self):
        started = time.monotonic()
        with self.assertRaisesRegex(ExecutionFailure, 'timeout'):
            bounded([sys.executable, '-I', '-c', 'import time; time.sleep(10)'], data=b'x' * 500000, timeout=0.2)
        self.assertLess(time.monotonic() - started, 2)

    def test_stdout_and_stderr_share_one_bounded_output_budget(self):
        with self.assertRaisesRegex(ExecutionFailure, 'output_limit'):
            bounded([sys.executable, '-I', '-c', 'import sys; sys.stdout.write("x"*800); sys.stderr.write("y"*800)'], maximum=1024)

    def test_nonzero_exit_and_both_streams_are_preserved_for_the_trusted_caller(self):
        result = bounded([sys.executable, '-I', '-c', 'import sys; print("out"); print("err",file=sys.stderr); sys.exit(17)'])
        self.assertEqual(17, result['code']); self.assertEqual(b'out\n', result['stdout']); self.assertEqual(b'err\n', result['stderr'])

    def test_rootful_daemon_never_disables_apparmor(self):
        self.assertEqual(['no-new-privileges'], security_options({'SecurityOptions': ['name=apparmor', 'name=seccomp']}))

    def test_rootless_uses_supported_security_layers_with_required_cgroups(self):
        daemon = {'OSType': 'linux', 'SecurityOptions': ['name=rootless', 'name=seccomp'],
                  'CgroupVersion': '2', 'CgroupDriver': 'systemd'}
        self.assertEqual(['no-new-privileges', 'apparmor=unconfined'], security_options(daemon))
        for field, value in [('CgroupDriver', 'none'), ('CgroupVersion', '1'), ('OSType', 'windows')]:
            with self.subTest(field=field), self.assertRaisesRegex(ExecutionFailure, 'rootless_cgroups_required'):
                security_options({**daemon, field: value})


if __name__ == '__main__':
    unittest.main()
