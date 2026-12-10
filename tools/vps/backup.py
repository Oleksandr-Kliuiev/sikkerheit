#!/usr/bin/env python3
"""Consistent PostgreSQL + files + keys snapshots. Restic is an explicitly approved production dependency."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from archive import copy_payload, extract, manifest, private_directory

COMPOSE = Path(__file__).resolve().parents[2] / 'infra/vps/compose.yml'


def run(command, *, env=None, stdout=subprocess.PIPE, cwd=None, timeout=None):
    return subprocess.run(command, env=env, stdout=stdout, stderr=subprocess.PIPE, cwd=cwd, check=True, timeout=timeout)


class Operations:
    def __init__(self, root, project, restic='restic', require_backup_credentials=True,
                 load_repository_credentials=True):
        self.root = Path(root).resolve(strict=True)
        if not re.fullmatch(r'sikkerheit-[a-z0-9-]{1,48}', project):
            raise ValueError('Use an explicit isolated sikkerheit-* Compose project name')
        self.project = project
        self.environment = {**os.environ, 'SIKKERHEIT_ROOT': str(self.root), 'SIKKERHEIT_PROJECT': project}
        self.restic_command = restic
        config = self.root / 'backup-credentials/config.json'
        settings = json.loads(config.read_text()) if config.exists() else {}
        self.repository = settings['repository'] if settings else str(self.root / 'backups/repository')
        self.pilot_guard_enabled = settings.get('pilotGuard') is True
        if re.search(r'://[^/@:]+:[^/@]+@', self.repository):
            raise ValueError('Do not put a password in a repository URL')
        password = self.root / 'backup-credentials/password'
        if require_backup_credentials and (password.is_symlink() or password.stat().st_mode & 0o077):
            raise ValueError('Restic password file must be private (0600), never a symlink')
        self.restic_environment = {**self.environment, 'RESTIC_PASSWORD_FILE': str(password),
                                   'RESTIC_REPOSITORY': self.repository, 'RESTIC_CACHE_DIR': str(self.root / 'backups/cache')}
        if self.pilot_guard_enabled and load_repository_credentials:
            from pilot_common import B2_BUCKET, PREFIX, credential_usable, private_json
            key = private_json(self.root / 'backup-credentials/b2-writer.json')
            expected = 's3:https://s3.eu-central-003.backblazeb2.com/' + B2_BUCKET + '/' + PREFIX.rstrip('/')
            if (self.repository != expected or key.get('bucket') != B2_BUCKET or key.get('prefix') != PREFIX
                    or key.get('endpoint') != 'https://s3.eu-central-003.backblazeb2.com'
                    or not credential_usable(key, datetime.now(timezone.utc))):
                raise ValueError('Pilot backup target or credential expiry mismatch')
            self.restic_environment = {k: v for k, v in self.restic_environment.items() if not k.startswith('AWS_')}
            self.restic_environment.update(AWS_ACCESS_KEY_ID=key['keyId'], AWS_SECRET_ACCESS_KEY=key['applicationKey'],
                                           AWS_DEFAULT_REGION='eu-central-003', AWS_EC2_METADATA_DISABLED='true')

    def pilot_guard(self):
        if self.pilot_guard_enabled:
            from pilot_guard import check
            report = check(self.root)
            path = self.root / 'backups/pilot-guard.json'
            temporary = path.with_suffix('.partial')
            temporary.write_text(json.dumps(report, indent=2) + '\n')
            os.chmod(temporary, 0o600)
            temporary.replace(path)

    def permanent_operation(self):
        if not self.pilot_guard_enabled:
            return False
        from pilot_common import is_permanent, private_json
        return is_permanent(private_json(self.root / 'backup-credentials/pilot-plan.json'))

    def check_pilot_payload(self, stage):
        if not self.pilot_guard_enabled:
            return
        from pilot_common import private_json
        paths = list(stage.rglob('*'))
        if len(paths) > 8192 or any(len(str(p.relative_to(stage)).encode()) > 1024 for p in paths):
            raise ValueError('Pilot payload metadata exceeds the reviewed bounds')
        # Upper bound including tar/PAX headers; no payload bytes enter logs or memory buffers.
        upper = 10240 + sum(4096 + ((p.stat().st_size + 511) // 512 * 512 if p.is_file() else 0) for p in paths)
        if upper > private_json(self.root / 'backup-credentials/pilot-plan.json')['maxPayloadBytes']:
            raise ValueError('Pilot archive exceeds the reviewed upload reserve')

    def compose(self, *args, stdout=subprocess.PIPE, timeout=None):
        files = ['--file', str(COMPOSE)]
        if self.environment.get('SIKKERHEIT_COMPOSE_OVERRIDE'):
            files += ['--file', str(Path(self.environment['SIKKERHEIT_COMPOSE_OVERRIDE']).resolve(strict=True))]
        return run(['docker', 'compose', '--project-name', self.project, *files, *args],
                   env=self.environment, stdout=stdout, timeout=timeout)

    def restic(self, *args, stdout=subprocess.PIPE):
        return run([self.restic_command, *args], env=self.restic_environment, stdout=stdout)

    @contextmanager
    def lock(self):
        with (self.root / '.maintenance.lock').open('a') as lock:
            os.chmod(lock.name, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield

    def status(self, **values):
        path = self.root / 'backups/status.json'
        temporary = path.with_suffix('.partial')
        temporary.write_text(json.dumps({'at': datetime.now(timezone.utc).isoformat(), **values}, indent=2) + '\n')
        os.chmod(temporary, 0o600)
        temporary.replace(path)

    def backup(self):
        with self.lock():
            running = False
            running_container = None
            stage = None
            phase = 'repository_validation'
            succeeded = False
            permanent = False
            try:
                phase = 'pilot_guard'
                self.pilot_guard()
                permanent = self.permanent_operation()
                phase = 'repository_validation'
                self.status(state='snapshotting', phase=phase)
                self.restic('cat', 'config')  # Check authentication before causing downtime.
                container = self.compose('ps', '--status', 'running', '--quiet', 'app').stdout.decode().strip()
                if container and not re.fullmatch('[a-f0-9]{64}', container):
                    raise ValueError('Exactly one full application container ID is required')
                running_container = container or None
                running = running_container is not None
                stage = Path(tempfile.mkdtemp(prefix='.backup-staging-', dir=self.root))
                phase = 'stop_service'
                if running:
                    self.compose('stop', 'app')
                since = datetime.now(timezone.utc).isoformat()
                phase = 'copy_files_and_keys'
                self.status(state='snapshotting', phase=phase, restoreSince=since)
                copy_payload(self.root, stage)
                phase = 'database_dump'
                with (stage / 'database.dump').open('xb') as output:
                    os.chmod(output.name, 0o600)
                    # FORCE RLS restricts the schema owner too. Only the trusted backup operator uses this
                    # administrator socket; these privileges are never mounted into the web service.
                    self.compose('exec', '-T', 'db', 'pg_dump', '-U', 'postgres', '-d', 'sikkerheit',
                                 '--format=custom', '--no-owner', stdout=output)
                if (stage / 'database.dump').stat().st_size < 5:
                    raise ValueError('Database dump is empty')
                manifest(stage, {'restoreSince': since, 'project': self.project, 'databaseMajor': 17,
                                 'replayRequired': True})
                self.check_pilot_payload(stage)
                if permanent and running:
                    # The consistent copy is complete; the upload and the integrity read need no downtime. If this start
                    # fails, the attempt in finally repeats it and the outcome is recorded there.
                    phase = 'resume_service'
                    run(['docker', 'start', running_container])
                    running = False
                phase = 'encrypted_snapshot'
                result = self.restic('backup', '--stdin-from-command', '--stdin-filename', 'sikkerheit.tar',
                                     '--tag', 'sikkerheit-vps', '--host', self.project, '--json', '--',
                                     'tar', '-C', str(stage), '-cf', '-', '.')
                summaries = [json.loads(line) for line in result.stdout.splitlines()]
                snapshot = next(s['snapshot_id'] for s in summaries if s.get('message_type') == 'summary')
                phase = 'repository_integrity_check'
                self.restic('check', *integrity_arguments(permanent, datetime.now(timezone.utc)))
                self.status(state='verified', snapshotId=snapshot, restoreSince=since, replayRequired=True)
                succeeded = True
                return snapshot
            except Exception:
                self.status(state='failed', phase=phase)
                raise
            finally:
                try:
                    if stage is not None:
                        shutil.rmtree(stage)
                finally:
                    if running:
                        try:
                            # Compose start also starts dependencies (including one-shot db-material).
                            # Resume exactly the original app; no dependency may be restarted here.
                            run(['docker', 'start', running_container])
                        except subprocess.CalledProcessError:
                            self.status(state='service_restart_failed', backupVerified=succeeded)
                            raise

    def restore(self, snapshot, target):
        if not re.fullmatch(r'[0-9a-f]{64}', snapshot):
            raise ValueError('Specify a complete 64-character snapshot ID; implicit latest is refused')
        target = Path(target).absolute()
        if target.exists():
            raise ValueError('Restore target already exists')
        with self.lock(), tempfile.TemporaryDirectory(prefix='sikkerheit-restore-', dir=self.root) as directory:
            archive = Path(directory) / 'snapshot.tar'
            with archive.open('xb') as output:
                os.chmod(archive, 0o600)
                self.restic('dump', snapshot, 'sikkerheit.tar', stdout=output)
            metadata = extract(archive, target)
            configuration = target / 'config/appsettings.vps.json'
            value = json.loads(configuration.read_text())
            value.setdefault('Jobs', {})['Enabled'] = False
            value.setdefault('Database', {})['MigrateOnStart'] = False
            value['Restore'] = {'Required': True, 'GateFile': '/etc/sikkerheit/restore-gate.json'}
            configuration.write_text(json.dumps(value, indent=2) + '\n')
            (target / 'config/restore-gate.json').write_text(json.dumps({'state': 'closed', 'snapshotId': snapshot}) + '\n')
            (target / 'restore-status.json').write_text(json.dumps({'snapshotId': snapshot, 'payloadVerified': True,
                'restoreSince': metadata['restoreSince'], 'replayRequired': True, 'serviceStartAllowed': False,
                'restoredConfigurationSha256': __import__('archive').sha256(configuration)}, indent=2) + '\n')
            return metadata


def integrity_arguments(permanent, now):
    """Permanent plans read one seventh of the packs per day, every pack weekly: a daily full read of a repository
    above 1 GB would exhaust the B2 free download cap. Window plans keep the daily full read."""
    if not permanent:
        return ('--read-data',)
    return ('--read-data-subset=' + str(now.date().toordinal() % 7 + 1) + '/7',)


def terminated(signum, frame):
    # systemd's TimeoutStartSec sends SIGTERM; raising lets finally restart the app instead of leaving it stopped.
    raise ValueError('backup_terminated_by_signal_' + str(signum))


def report_heartbeat(root, ok, reason=None):
    """Tell healthchecks.io how the backup went; optional, and the pilot tools may be absent on another install."""
    try:
        from pilot_common import heartbeat
    except ImportError:
        return
    heartbeat(root, 'backup', ok, reason)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--project', required=True)
    parser.add_argument('--restic', default='restic', help='Path to an installed restic or a trusted wrapper')
    sub = parser.add_subparsers(dest='operation', required=True)
    sub.add_parser('init-repository')
    sub.add_parser('backup')
    sub.add_parser('check')
    restore = sub.add_parser('restore')
    restore.add_argument('--snapshot', required=True)
    restore.add_argument('--target', type=Path, required=True)
    sub.add_parser('retention-preview')
    prune = sub.add_parser('expire')
    prune.add_argument('--confirm-expire-owned-backups', action='store_true', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    operations = Operations(args.root, args.project, args.restic)
    if args.operation == 'backup':
        signal.signal(signal.SIGTERM, terminated)
        try:
            snapshot = operations.backup()
        except Exception as error:
            report_heartbeat(args.root, False, str(error) if isinstance(error, ValueError) else type(error).__name__)
            raise
        report_heartbeat(args.root, True)
        print(json.dumps({'snapshotId': snapshot, 'verified': True}))
    elif args.operation == 'restore':
        operations.restore(args.snapshot, args.target)
        print(json.dumps({'payloadVerified': True, 'replayRequired': True, 'serviceStartAllowed': False}))
    else:
        with operations.lock():
            if args.operation == 'init-repository':
                operations.pilot_guard()
                operations.restic('init', '--repository-version', '2')
            elif args.operation == 'check': operations.restic('check', '--read-data')
            else:
                if operations.pilot_guard_enabled:
                    raise ValueError('Automatic retention/prune is disabled for the company pilot')
                flags = ['--dry-run'] if args.operation == 'retention-preview' else ['--prune']
                operations.restic('forget', '--tag', 'sikkerheit-vps', '--host', args.project,
                                  '--keep-within', '14d', *flags)
        print(json.dumps({'operation': args.operation, 'success': True}))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError, StopIteration, KeyError) as error:
        # Never print backend responses, environment values or command output that might contain secrets.
        print('VPS backup operation failed: ' + type(error).__name__ + '; inspect private service logs.', file=sys.stderr)
        sys.exit(1)
