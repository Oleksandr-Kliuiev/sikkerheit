"""Exercise the packaged login job refresh with inert shell substitutes only."""
import hashlib
import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('build_pkg', Path(__file__).with_name('build_pkg.py'))
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


@unittest.skipUnless(shutil.which('sh'), 'POSIX shell required')
class DesktopRefreshTests(unittest.TestCase):
    def simulate(self, *, uid='501', job='installed', changed=False, signature=True, logoff=False, volume='/',
                 drain=0, bootout_ok=True, bootstrap_fails=0, output=False):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            startup = root / 'startup.plist'
            startup.write_bytes(b'local test fixture')
            script = build.desktop_postinstall(startup).decode()
            self.assertNotIn('@PLIST_SHA256@', script)
            self.assertIn(hashlib.sha256(startup.read_bytes()).hexdigest(), script)
            if changed:
                startup.write_bytes(b'different job')
            stubs = """
                fake_id(){ echo 0; }
                fake_stat(){
                    if [ "$LOGOFF" = yes ] && [ -f queried ]; then echo 502; else echo "$CONSOLE"; fi
                }
                fake_codesign(){ [ "$SIGNATURE" = yes ]; }
                fake_sleep(){ echo "sleep $1" >> calls; }
                fake_launchctl(){
                    echo "$@" >> calls
                    case "$1" in
                        print)
                            : > queried
                            if [ -f reloaded ]; then echo "path = startup.plist"; return 0; fi
                            if [ -f stopped ]; then
                                seen=$(cat drained 2>/dev/null || echo 0)
                                [ "$seen" -lt "$DRAIN" ] || return 1
                                echo $((seen + 1)) > drained
                                echo "path = startup.plist"
                                return 0
                            fi
                            case "$CURRENT" in
                                missing) return 1 ;;
                                other) echo "path = other.plist" ;;
                                installed) echo "path = startup.plist" ;;
                            esac
                            ;;
                        bootout) : > stopped; [ "$BOOTOUT" = yes ] ;;
                        bootstrap)
                            failed=$(cat failed 2>/dev/null || echo 0)
                            if [ "$failed" -lt "$FAILS" ]; then echo $((failed + 1)) > failed; return 5; fi
                            : > reloaded
                            ;;
                    esac
                }
            """
            for name in ('id', 'stat', 'codesign', 'launchctl', 'sleep'):
                script = script.replace('/usr/bin/' + name, 'fake_' + name).replace('/bin/' + name, 'fake_' + name)
            script = script.replace('/Library/LaunchAgents/$label.plist', 'startup.plist').replace('/Applications/Sikkerheit.app', 'local.app')
            script = script.replace('/usr/bin/shasum -a 256 "$plist"', "printf '%s' " + hashlib.sha256(startup.read_bytes()).hexdigest())
            self.assertNotIn('/bin/launchctl', script)
            self.assertNotIn('/bin/sleep', script)
            result = subprocess.run(['sh', '-c', stubs + script, 'test', 'pkg', 'target', volume], cwd=root,
                                    env={'PATH': '/usr/bin:/bin', 'CONSOLE': uid, 'CURRENT': job,
                                         'SIGNATURE': 'yes' if signature else 'no', 'LOGOFF': 'yes' if logoff else 'no',
                                         'DRAIN': str(drain), 'BOOTOUT': 'yes' if bootout_ok else 'no',
                                         'FAILS': str(bootstrap_fails)},
                                    capture_output=True, text=True, timeout=5)
            calls = root / 'calls'
            lines = calls.read_text().splitlines() if calls.exists() else []
            return (result.returncode, lines, result.stdout) if output else (result.returncode, lines)

    JOB = 'gui/501/no.vardahei.sikkerheit.desktop'

    def test_reload_the_installed_job_once_in_the_current_session(self):
        self.assertEqual(self.simulate(), (0, ['print ' + self.JOB, 'bootout ' + self.JOB, 'print ' + self.JOB,
                                             'bootstrap gui/501 startup.plist', 'print ' + self.JOB]))

    def test_waits_until_launchd_has_removed_the_job_before_bootstrap(self):
        status, calls = self.simulate(drain=2)
        self.assertEqual(status, 0)
        self.assertEqual(calls, ['print ' + self.JOB, 'bootout ' + self.JOB,
                                 'print ' + self.JOB, 'sleep 1', 'print ' + self.JOB, 'sleep 1', 'print ' + self.JOB,
                                 'bootstrap gui/501 startup.plist', 'print ' + self.JOB])

    def test_a_job_that_never_leaves_does_not_fail_the_package(self):
        status, calls, out = self.simulate(drain=1000, output=True)
        self.assertEqual(status, 0)
        self.assertEqual(calls.count('sleep 1'), 30)
        self.assertFalse(any(call.startswith('bootstrap') for call in calls))
        self.assertIn('next login', out)

    def test_bootstrap_is_retried_and_a_lasting_failure_does_not_fail_the_package(self):
        status, calls = self.simulate(bootstrap_fails=2)
        self.assertEqual(status, 0)
        self.assertEqual(calls.count('bootstrap gui/501 startup.plist'), 3)
        self.assertEqual(calls[-1], 'print ' + self.JOB)
        status, calls, out = self.simulate(bootstrap_fails=1000, output=True)
        self.assertEqual(status, 0)
        self.assertEqual(calls.count('bootstrap gui/501 startup.plist'), 4)
        self.assertIn('next login', out)

    def test_a_bootout_error_for_a_job_that_already_left_is_ignored(self):
        self.assertEqual(self.simulate(bootout_ok=False)[0], 0)

    def test_unloaded_job_another_owner_or_no_session_is_left_alone(self):
        for args in ({'uid': '0'}, {'uid': ''}, {'job': 'missing'}, {'job': 'other'}, {'logoff': True}):
            with self.subTest(args=args):
                status, calls = self.simulate(**args)
                self.assertEqual(status, 0)
                self.assertFalse(any('boot' in call for call in calls))

    def test_refuses_wrong_input_before_stopping_the_job(self):
        for args in ({'signature': False}, {'changed': True}, {'volume': '/Volumes/other'}):
            with self.subTest(args=args):
                status, calls = self.simulate(**args)
                self.assertNotEqual(status, 0)
                self.assertFalse(any('boot' in call for call in calls))


if __name__ == '__main__':
    unittest.main()
