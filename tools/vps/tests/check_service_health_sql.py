"""Exercise the watch's PostgreSQL query locally. No network, mounted paths, remote services or customer data."""
import json
import subprocess
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import service_health

COMPOSE = Path(__file__).resolve().parents[3] / 'infra/vps/compose.yml'
SETUP = """
begin;
create temp table organization (id int, timezone text, created_at timestamptz, status text);
create temp table report (organization_id int, kind text, period_start timestamptz, language text,
    state text, created_at timestamptz);
create temp table job (type text, state text, completed_at timestamptz, next_attempt_at timestamptz, lease_until timestamptz);
create temp table tenant_connection (organization_id int, status text, connected_at timestamptz,
    last_collected_at timestamptz, last_collection_state text);
create temp table collection_run (organization_id int, queued_at timestamptz, completed_at timestamptz, state text);
create temp table device (organization_id int, status text, enrolled_at timestamptz, last_seen_at timestamptz,
    last_full_scan_at timestamptz);
insert into organization values (1, 'Europe/Oslo', now() - interval '90 days', 'active');
insert into tenant_connection values (1, 'active', now() - interval '20 days', now()-interval '3 hours', 'failed');
insert into collection_run values
    (1, now()-interval '4 hours',now()-interval '3 hours','completed'),
    (1, now()-interval '1 hour', now(), 'failed');
insert into device values (1,'active', now()-interval '20 days',now(), now()-interval '4 hours');
"""
CASES = [
    ('recent full then error', '', (1, 0, 0)),
    ('recent partial then error', "update collection_run set state='partial' where state='completed'", (1, 1, 0)),
    ('last good result expired', """update tenant_connection set last_collected_at=now()-interval '31 hours';
        update collection_run set queued_at=now()-interval '32 hours',completed_at=now()-interval '31 hours'
        where state='partial'""", (0, 1, 0)),
    ('previous connection', """update tenant_connection set connected_at=now()-interval '2 hours',
        last_collected_at=now()-interval '1 hour',last_collection_state='completed';
        insert into collection_run values (1, now()-interval '4 hours',now()-interval '1 hour','completed')""", (0, 0, 0)),
    ('recent contact without a full scan', 'update device set last_full_scan_at=null', (0, 0, 1)),
    ('recovery', """insert into collection_run values (1,now()-interval '5 minutes',now(),'completed');
        update device set last_full_scan_at=now()""", (1, 0, 0)),
    ('archived organization', "update organization set status='archived'", (0, 0, 0)),
]


def main():
    image = next(line.split('image: ')[1] for line in COMPOSE.read_text().splitlines() if 'image: postgres:' in line)
    sql = SETUP + ''.join(change + ';\n' + service_health.SQL + ';\n' for _, change, _ in CASES) + 'rollback;'
    process = subprocess.run(['docker', 'run', '-i', '--rm', '--pull=never', '--network=none', '--user=postgres',
        '--entrypoint=sh', image, '-ec', """
            initdb --locale=C -A trust -D /tmp/sample >/dev/null
            pg_ctl -D /tmp/sample -o "-k /tmp -h ''" -l /tmp/postgres.log -w start >/dev/null
            psql -X -h /tmp -qAt -v ON_ERROR_STOP=1 -d postgres
        """], text=True, input=sql, stdout=subprocess.PIPE, check=True, timeout=60)
    failed = []
    for (case, _, expected), output in zip(CASES, process.stdout.splitlines(), strict=True):
        result = json.loads(output)
        counts = tuple(result[key] for key in ('tenants_fresh', 'tenants_overdue', 'devices_no_scan'))
        if counts != expected:
            failed.append(case)
            print('FAIL', case, 'expected', expected, 'got', counts)
        else:
            print('PASS', case)
    if failed:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
