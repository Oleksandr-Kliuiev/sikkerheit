"""Exercise guard against real docker compose config; no Docker daemon or network."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

path = Path(__file__).resolve().parents[1] / 'candidate22_guard.py'
spec = importlib.util.spec_from_file_location('candidate22_guard_compose', path)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


@unittest.skipUnless(shutil.which('docker'), 'Docker Compose CLI is not installed')
class Candidate22ComposeTests(unittest.TestCase):
    def test_real_compose_normalization_and_unrelated_drift(self):
        with tempfile.TemporaryDirectory(prefix='sikkerheit-compose-') as directory:
            root = Path(directory)
            base = root / 'base.json'
            overlay = root / 'overlay.json'
            base.write_text(json.dumps({'services': {
                'app': {'image': guard.OLD, 'environment': {'Jobs__Enabled': 'true', 'OTHER': 'preserve'}},
                'migrate': {'image': guard.OLD, 'profiles': ['maintenance']},
                'db': {'image': 'postgres:17', 'environment': {'POSTGRES_DB': 'fixture'}}}}))
            overlay.write_text(json.dumps({'services': {
                'app': {'image': guard.NEW, 'environment': {guard.FLAG: 'false'}},
                'migrate': {'image': guard.NEW}}}))

            def config(*files):
                command = ['docker', 'compose', '--project-name', 'sikkerheit-guard-fixture']
                for file in files: command += ['--file', str(file)]
                command += ['--profile', 'maintenance', 'config', '--format', 'json']
                return json.loads(subprocess.run(command, check=True, capture_output=True, text=True, timeout=30).stdout)

            before, after = config(base), config(base, overlay)
            sql = {f'{n:04}_test.sql': f'sql-{n}'.encode() for n in range(1, 13)}
            sql['0013_finding_atera_link.sql'] = b'last migration'
            migrations = [{'name': name, 'sha256': hashlib.sha256(data).hexdigest()} for name, data in sql.items()]
            manifest = json.dumps({'files': [{'path': guard.MIGRATION_PREFIX + row['name'], 'sha256': row['sha256']} for row in migrations]}).encode()
            with patch.object(guard, 'BASE_MANIFEST_SHA256', hashlib.sha256(manifest).hexdigest()):
                guard.verify_transition(before, after, guard.OLD, guard.NEW, manifest, migrations, migrations, sql,
                                        {name: {'reference': before['services'][name]['image'], 'id': guard.OLD}
                                         for name in ('app', 'migrate')})
            overlay.write_text(json.dumps({'services': {
                'app': {'image': guard.NEW, 'environment': {guard.FLAG: 'false', 'Jobs__Enabled': 'false'}},
                'migrate': {'image': guard.NEW}}}))
            with patch.object(guard, 'BASE_MANIFEST_SHA256', hashlib.sha256(manifest).hexdigest()), self.assertRaises(ValueError):
                guard.verify_transition(before, config(base, overlay), guard.OLD, guard.NEW, manifest, migrations, migrations, sql,
                                        {name: {'reference': before['services'][name]['image'], 'id': guard.OLD}
                                         for name in ('app', 'migrate')})


if __name__ == '__main__': unittest.main()
