"""Unit checks of rollback and payload gates. All files are temporary; launchctl is mocked."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('installer', Path(__file__).with_name('install_verification_patch.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


class RootFolder:
    def __init__(self, path): self.path = path
    def stat(self): return SimpleNamespace(st_uid=0, st_mode=0o40700)
    def __truediv__(self, name): return self.path / name


class VerificationPatchTests(unittest.TestCase):
    def fixture(self, directory):
        root = Path(directory); base = root / 'agent'; base.mkdir(); binary = base / 'bin'; binary.mkdir()
        source = root / 'staging'; source.mkdir()
        for name in ['Sikkerheit.Agent.dll', 'Sikkerheit.Agent.deps.json']:
            (binary / name).write_bytes(('old-' + name).encode()); (source / name).write_bytes(('new-' + name).encode())
        for name in ['Sikkerheit.Contracts.dll', 'Sikkerheit.Agent.Collectors.dll', 'Sikkerheit.Agent.Status.dll']:
            (binary / name).write_text('pinned existing library')
        (binary / 'appsettings.json').write_text('public configuration unchanged')
        plist = root / 'agent.plist'; plist.write_text('original launchd configuration')
        status = root / 'status.json'; status.write_text('{}')
        (source / 'verify-now.sh').write_text('#!/bin/sh\nexit 0\n')
        old = dict(agentVersion='0.3.9', state='active', scanning=False, processId=123,
                   lastCheckInAt='2026-10-27T22:22:47Z', lastScanAt='2026-10-27T22:23:03Z', checkInIntervalHours=1)
        new = {**old, 'agentVersion': '0.3.10', 'processId': 124, 'serviceRunning': True}
        profile = {'host': 'Vardaheis-Mac-mini', 'version': '0.3.10',
                   'oldFiles': {p.name: digest(p) for p in binary.iterdir() if p.name in ['Sikkerheit.Agent.dll', 'Sikkerheit.Agent.deps.json']},
                   'newFiles': {p.name: digest(p) for p in source.iterdir()},
                   'referenceSha256': {p.name: digest(p) for p in binary.glob('*.dll') if p.name != 'Sikkerheit.Agent.dll'}}
        (source / 'profile.json').write_text(json.dumps(profile))
        return root, base, binary, source, plist, status, old, new

    def run_case(self, directory, *, fail_start=False, corrupt_payload=False, changed_interval=False):
        root, base, binary, source, plist, status, old, new = self.fixture(directory)
        if corrupt_payload: (source / 'Sikkerheit.Agent.dll').write_text('tampered')
        if changed_interval: new['checkInIntervalHours'] = 4
        def command(args, check=True):
            output = b'Vardaheis-Mac-mini\n' if args[0] == '/bin/hostname' else b'1\n'
            return subprocess.CompletedProcess(args, 0, output, b'')
        with contextlib.ExitStack() as stack:
            for name, value in dict(BASE=base, BIN=binary, PLIST=plist, STATUS=status, HELPER=base / 'verify-now.sh').items():
                stack.enter_context(patch.object(m, name, value))
            stack.enter_context(patch.object(m.os, 'geteuid', return_value=0))
            stack.enter_context(patch.object(m, 'guarded'))
            stack.enter_context(patch.object(m, 'status', return_value=old))
            stack.enter_context(patch.object(m, 'run', side_effect=command))
            stop = stack.enter_context(patch.object(m, 'stop'))
            start = stack.enter_context(patch.object(m, 'start', side_effect=[RuntimeError('start_failed'), old] if fail_start else [new, old] if changed_interval else [new]))
            with contextlib.redirect_stdout(io.StringIO()):
                if corrupt_payload:
                    with self.assertRaisesRegex(AssertionError, 'unexpected_payload'): m.install(RootFolder(source), digest(source / 'profile.json'))
                    stop.assert_not_called(); start.assert_not_called()
                elif fail_start or changed_interval:
                    with self.assertRaisesRegex(RuntimeError if fail_start else AssertionError, 'start_failed' if fail_start else 'check_in_interval_changed'): m.install(RootFolder(source), digest(source / 'profile.json'))
                    self.assertEqual(stop.call_count, 2)
                    self.assertEqual(start.call_args.args[0], '0.3.9')
                else:
                    m.install(RootFolder(source), digest(source / 'profile.json'))
                    self.assertEqual(stop.call_count, 1)
        for name in ['Sikkerheit.Agent.dll', 'Sikkerheit.Agent.deps.json']:
            expected = ('old-' if fail_start or corrupt_payload or changed_interval else 'new-') + name
            self.assertEqual((binary / name).read_bytes(), expected.encode())
        self.assertEqual((binary / 'appsettings.json').read_text(), 'public configuration unchanged')
        self.assertEqual(plist.read_text(), 'original launchd configuration')
        self.assertEqual((base / 'verify-now.sh').exists(), not fail_start and not corrupt_payload and not changed_interval)

    def test_success_replaces_only_two_runtime_files_and_installs_the_helper(self):
        with tempfile.TemporaryDirectory() as folder: self.run_case(folder)

    def test_failed_start_restores_original_bytes_and_keeps_configuration(self):
        with tempfile.TemporaryDirectory() as folder: self.run_case(folder, fail_start=True)

    def test_changed_check_in_interval_rolls_back_instead_of_changing_the_baseline(self):
        with tempfile.TemporaryDirectory() as folder: self.run_case(folder, changed_interval=True)

    def test_tampered_payload_is_rejected_before_service_stop(self):
        with tempfile.TemporaryDirectory() as folder: self.run_case(folder, corrupt_payload=True)

    def test_atomic_copy_cannot_follow_a_preexisting_temporary_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); src = root / 'source'; src.write_text('new')
            dst = root / 'target'; dst.write_text('old')
            dst.with_name(dst.name + '.quick-verification-new').symlink_to(dst)
            with self.assertRaises(AssertionError): m.atomic_copy(src, dst)
            self.assertEqual(dst.read_text(), 'old')


if __name__ == '__main__': unittest.main()
