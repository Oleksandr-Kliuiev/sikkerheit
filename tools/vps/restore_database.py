#!/usr/bin/env python3
"""Restore a verified payload only into an empty, stopped, isolated installation. Replay remains mandatory."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parent))
from archive import verify
from backup import Operations


def restore_database(operations):
    root = operations.root
    # The extraction step intentionally changed only Jobs.Enabled/Database.MigrateOnStart after manifest verification.
    status = json.loads((root / 'restore-status.json').read_text())
    if not status.get('payloadVerified') or not status.get('replayRequired'):
        raise ValueError('Restore must start from a verified extracted snapshot')
    if status.get('databaseImported'):
        raise ValueError('This snapshot has already been imported; the database will not be overwritten')
    metadata = json.loads((root / 'manifest.json').read_text())
    from archive import sha256
    if sha256(root / 'config/appsettings.vps.json') != status['restoredConfigurationSha256']:
        raise ValueError('Restored configuration changed before import')
    age = datetime.now(timezone.utc) - datetime.fromisoformat(metadata['restoreSince'])
    if age.total_seconds() < 0 or age.total_seconds() > 14 * 86400:
        raise ValueError('Restore point must lie within the 14-day recovery window')
    for relative, digest in metadata['files'].items():
        if Path(relative).is_absolute() or '..' in Path(relative).parts:
            raise ValueError('Unsafe manifest path')
        if relative != 'config/appsettings.vps.json' and sha256(root / relative) != digest:
            raise ValueError('Restored payload changed before database import')
    with operations.lock():
        running = operations.compose('ps', '--status', 'running', '--services').stdout.decode().split()
        if running != ['db']:
            raise ValueError('Only db may be running during database restore')
        count = operations.compose('exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', 'sikkerheit', '-Atc',
                                   "select count(*) from pg_class c join pg_namespace n on c.relnamespace=n.oid where n.nspname in ('public','app') and c.relkind in ('r','p')").stdout.strip()
        if count != b'0':
            raise ValueError('Database is not empty; it will not be cleaned or overwritten')
        with (root / 'database.dump').open('rb') as source:
            result = subprocess.run(['docker', 'compose', '--project-name', operations.project, '--file',
                str(__import__('backup').COMPOSE), 'exec', '-T', 'db', 'sh', '-eu', '-c',
                'export PGPASSWORD="$(cat /run/sikkerheit-db/owner-password)" PGSSLMODE=verify-full PGSSLROOTCERT=/run/sikkerheit-db/ca.crt; '
                'exec pg_restore -h db -U sikkerheit_owner -d sikkerheit --no-owner --exit-on-error --single-transaction'],
                env=operations.environment, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        # Dumps retain grants: app still owns nothing, owner still cannot sign in as a superuser.
        status['databaseImported'] = True
        status['databaseImportedAt'] = datetime.now(timezone.utc).isoformat()
        (root / 'restore-status.json').write_text(json.dumps(status, indent=2) + '\n')
        return result.returncode


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--project', required=True)
    parser.add_argument('--confirm-empty-database', action='store_true', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        restore_database(Operations(args.root, args.project, require_backup_credentials=False))
        print(json.dumps({'databaseImported': True, 'replayRequired': True, 'serviceStartAllowed': False}))
    except (OSError, ValueError, subprocess.CalledProcessError, KeyError) as error:
        print('Database restore refused or failed: ' + type(error).__name__, file=sys.stderr)
        sys.exit(1)
