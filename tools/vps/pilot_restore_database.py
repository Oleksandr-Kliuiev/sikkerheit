"""Import the independently restored pilot dump into a disposable offline PostgreSQL 17 on Mac."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from archive import verify
from pilot_common import WORK, private_json, private_write

IMAGE = 'sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24'
SCRIPT = r'''
initdb -D /pgdata --auth-local=trust --auth-host=reject --no-locale -E UTF8 >/tmp/init.log 2>&1
pg_ctl -D /pgdata -o "-c listen_addresses='' -c unix_socket_directories=/run/postgresql" -w start >/tmp/start.log 2>&1
trap 'pg_ctl -D /pgdata -m immediate -w stop >/tmp/stop.log 2>&1' EXIT
export PGHOST=/run/postgresql PGUSER=postgres
psql -X -v ON_ERROR_STOP=1 -d postgres >/tmp/setup.log 2>&1 <<'SQL'
CREATE ROLE sikkerheit_owner;
CREATE ROLE sikkerheit_app;
CREATE DATABASE sikkerheit OWNER sikkerheit_owner;
SQL
pg_restore --role=sikkerheit_owner --no-owner --exit-on-error --single-transaction -d sikkerheit /payload/database.dump >/tmp/restore.log 2>&1
count=$(psql -XAt -d sikkerheit -c "select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in ('public','app') and c.relkind in ('r','p')")
test "$count" = EXPECTED_TABLE_COUNT
metadata='{}'
if test "$count" = 37; then
    metadata=$(psql -XAt -d sikkerheit -c "select json_build_object('organizationCount',(select count(*) from organization),'collectionRunCount',(select count(*) from collection_run),'completedRunCount',(select count(*) from collection_run where state='completed'),'graphObservationCount',(select count(*) from observation where source='graph'),'userSubjectCount',(select count(*) from subject where type='user'))")
fi
printf '{"databaseImportPassed":true,"applicationTables":%s,"databaseMajor":17,"networkDisabled":true,"databaseMetadata":%s}\n' "$count" "$metadata"
'''


def run(recovery, expected_tables):
    status = private_json(recovery / 'offline-result.json')
    if not status['independentRestorePassed']:
        raise ValueError('verified_restore_required')
    root = recovery / 'offline-work/restored'
    metadata = verify(root)
    command = ['/usr/local/bin/docker', 'run', '--rm', '--pull=never', '--network=none', '--read-only',
               '--cap-drop=ALL', '--security-opt=no-new-privileges', '--memory=512m', '--cpus=1',
               '--user=70:70', '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m,mode=1777',
               '--tmpfs', '/pgdata:rw,nosuid,size=128m,uid=70,gid=70,mode=700',
               '--tmpfs', '/run/postgresql:rw,nosuid,size=4m,uid=70,gid=70,mode=700',
               '--mount', 'type=bind,src=' + str(root) + ',dst=/payload,readonly',
               '--entrypoint=/bin/sh', IMAGE, '-euc', SCRIPT.replace('EXPECTED_TABLE_COUNT', str(expected_tables))]
    result = subprocess.run(command, capture_output=True, timeout=120, check=False)
    if result.returncode:
        raise ValueError('offline_database_import_failed_exit_' + str(result.returncode))
    report = json.loads(result.stdout)
    report['m365DataPresent'] = report['databaseMetadata'].get('graphObservationCount', 0) > 0 if report['applicationTables'] == 37 else None
    report.update(snapshotId=status['snapshotId'], restoreSince=metadata['restoreSince'],
                  fullDatabaseReplayQualified=False, persistentDatabaseCreated=False)
    private_write(recovery / 'database-import-result.json', report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, default=WORK / 'recovery')
    parser.add_argument('--expected-tables', type=int, default=0)
    args = parser.parse_args()
    if not 0 <= args.expected_tables <= 256:
        parser.error('Expected table count must be between 0 and 256')
    os.umask(0o077)
    try:
        print(json.dumps(run(args.target.absolute(), args.expected_tables)))
    except Exception as error:
        print(json.dumps({'stopped': True, 'errorType': type(error).__name__,
                          'reason': str(error) if isinstance(error, ValueError) else 'operation_failed'}))
        raise SystemExit(1)
