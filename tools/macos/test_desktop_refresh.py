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
    def simulate(self, *, uid='501', job='installed', changed=False, signature=True, logoff=False, volume='/'):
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
                fake_launchctl(){
                    echo "$@" >> calls
                    if [ "$1" = print ]; then
                        : > queried
                        case "$CURRENT" in
                            missing) return 1 ;;
                            other) echo "path = other.plist" ;;
                            installed) echo "path = startup.plist" ;;
                        esac
                    fi
                }
            """
            for name in ('id', 'stat', 'codesign', 'launchctl'):
                script = script.replace('/usr/bin/' + name, 'fake_' + name).replace('/bin/' + name, 'fake_' + name)
            script = script.replace('/Library/LaunchAgents/$label.plist', 'startup.plist').replace('/Applications/Sikkerheit.app', 'local.app')
            script = script.replace('/usr/bin/shasum -a 256 "$plist"', "printf '%s' " + hashlib.sha256(startup.read_bytes()).hexdigest())
            self.assertNotIn('/bin/launchctl', script)
            result = subprocess.run(['sh', '-c', stubs + script, 'test', 'pkg', 'target', volume], cwd=root,
                                    env={'PATH': '/usr/bin:/bin', 'CONSOLE': uid, 'CURRENT': job,
                                         'SIGNATURE': 'yes' if signature else 'no', 'LOGOFF': 'yes' if logoff else 'no'},
                                    capture_output=True, text=True, timeout=5)
            calls = root / 'calls'
            return result.returncode, calls.read_text().splitlines() if calls.exists() else []

    def test_reload_the_installed_job_once_in_the_current_session(self):
        self.assertEqual(self.simulate(), (0, ['print gui/501/no.vardahei.sikkerheit.desktop',
                                             'bootout gui/501/no.vardahei.sikkerheit.desktop',
                                             'bootstrap gui/501 startup.plist',
                                             'print gui/501/no.vardahei.sikkerheit.desktop']))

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
