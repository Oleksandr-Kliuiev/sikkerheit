"""Failures of the service itself that nobody would otherwise notice: a report that failed or never came, a job that gave
up, a queue that stopped moving, no fresh Microsoft 365 collection anywhere, every agent silent.

The watch reads this every 15 minutes through the administrator socket of the database container, so it works even when
the web service is down. Only counts are read and only problem codes leave the server (healthchecks.io), never names or
customer data. Each rule looks at a bounded window, so an old incident clears by itself and does not hide a new one.
"""
import json
import subprocess
import time

# Thresholds in one place; the documentation (docs/dev/vps-permanent-operation.md, «Сбои сервиса») names the same values.
SQL = r"""
with active as (select id, timezone, created_at from organization where status = 'active'),
local_now as (select id, created_at, timezone, (now() at time zone timezone) as now_local from active)
select json_build_object(
  -- A report that failed and has no later ready version of the same period (05: no fallback, the report raises an alert).
  'report_failed', (select count(*) from report r join active a on a.id = r.organization_id
      where r.state = 'failed' and r.created_at > now() - interval '14 days'
        and not exists (select 1 from report n where n.organization_id = r.organization_id and n.kind = r.kind
                          and n.period_start = r.period_start and n.language = r.language and n.state = 'ready'
                          and n.created_at > r.created_at)),
  -- A report waits in the queue far longer than its generation takes.
  'report_stuck', (select count(*) from report r join active a on a.id = r.organization_id
      where r.state = 'queued' and r.created_at < now() - interval '2 hours'),
  -- A background job used up its attempts (JobRunner.MaxAttempts). Collection has its own rule; external scanners are off.
  'job_failed', (select count(*) from job where state = 'failed' and completed_at > now() - interval '24 hours'
      and type <> 'm365_collect' and type not like 'external%'),
  -- Jobs that are due but nobody takes: the job workers stopped.
  'job_backlog', (select count(*) from job where type not like 'external%'
      and ((state = 'queued' and next_attempt_at < now() - interval '1 hour')
        or (state = 'running' and lease_until < now() - interval '1 hour'))),
  'tenants_active', (select count(*) from tenant_connection t join active a on a.id = t.organization_id
      where t.status = 'active'),
  -- A failed retry does not erase a recent result. Only runs from this connection count.
  'tenants_fresh', (select count(*) from tenant_connection t join active a on a.id = t.organization_id
      where t.status = 'active' and exists (select 1 from collection_run r where r.organization_id = t.organization_id
          and r.state in ('completed', 'partial') and r.completed_at > now() - interval '30 hours'
          and r.queued_at >= coalesce(t.connected_at, a.created_at))),
  'tenants_overdue', (select count(*) from tenant_connection t join active a on a.id = t.organization_id
      where t.status = 'active' and coalesce(t.connected_at, a.created_at) < now() - interval '48 hours'
        and not exists (select 1 from collection_run r where r.organization_id = t.organization_id
          and r.state = 'completed' and r.completed_at >= now() - interval '48 hours'
          and r.queued_at >= coalesce(t.connected_at, a.created_at))),
  -- A recent check-in without a full scan differs from an offline or sleeping device.
  'devices_no_scan', (select count(*) from device d join active a on a.id = d.organization_id
      where d.status = 'active' and d.last_seen_at > now() - interval '8 hours'
        and coalesce(d.last_full_scan_at, d.enrolled_at) < now() - interval '72 hours'),
  -- PCs are off at night, at weekends and on holidays: only a silence longer than a long weekend counts.
  'devices_recent', (select count(*) from device d join active a on a.id = d.organization_id
      where d.status = 'active' and d.last_seen_at > now() - interval '30 days'),
  'devices_live', (select count(*) from device d join active a on a.id = d.organization_id
      where d.status = 'active' and d.last_seen_at > now() - interval '80 hours'),
  -- The weekly report of the previous week exists from Monday 10:00 local time (the scheduler queues it from 06:00).
  'weekly_missing', (select count(*) from local_now o
      where o.created_at < (date_trunc('week', o.now_local) at time zone o.timezone)
        and o.now_local >= date_trunc('week', o.now_local) + interval '10 hours'
        and not exists (select 1 from report r where r.organization_id = o.id and r.kind = 'weekly'
                          and r.period_start = ((date_trunc('week', o.now_local) - interval '7 days') at time zone o.timezone))),
  -- The monthly report of the previous month exists from the 1st at 10:00 local time.
  'monthly_missing', (select count(*) from local_now o
      where o.created_at < (date_trunc('month', o.now_local) at time zone o.timezone)
        and o.now_local >= date_trunc('month', o.now_local) + interval '10 hours'
        and not exists (select 1 from report r where r.organization_id = o.id and r.kind = 'monthly'
                          and r.period_start = ((date_trunc('month', o.now_local) - interval '1 month') at time zone o.timezone)))
)
"""

COUNTS = ('report_failed', 'report_stuck', 'job_failed', 'job_backlog', 'tenants_active', 'tenants_fresh',
          'devices_recent', 'devices_live', 'weekly_missing', 'monthly_missing', 'tenants_overdue', 'devices_no_scan')


def read(operations, attempts=2, pause=5):
    """Counts from the database; one repeat so a single slow answer does not send an alert."""
    for attempt in range(attempts):
        try:
            output = operations.compose('exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', 'sikkerheit', '-Atq',
                                        '-v', 'ON_ERROR_STOP=1', '-c', SQL, timeout=60).stdout
            counts = json.loads(output.decode().strip())
            if not isinstance(counts, dict) or any(type(counts.get(k)) is not int or counts[k] < 0 for k in COUNTS):
                raise ValueError('service_health_unreadable')
            return {k: counts[k] for k in COUNTS}
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            # A missing docker is not a slow answer: no repeat.
            if attempt == attempts - 1 or isinstance(error, OSError):
                raise ValueError('service_health_unreadable') from None
            time.sleep(pause)


def problems(counts):
    """Problem codes in the order of how much they matter to a customer."""
    found = []
    if counts['report_failed']:
        found.append('service_report_failed')
    if counts['weekly_missing'] or counts['monthly_missing']:
        found.append('service_report_missing')
    if counts['report_stuck']:
        found.append('service_report_stuck')
    if counts['job_backlog']:
        found.append('service_job_backlog')
    if counts['job_failed']:
        found.append('service_job_failed')
    if counts['tenants_active'] and not counts['tenants_fresh']:
        found.append('service_collection_stale')
    elif counts.get('tenants_overdue'):
        found.append('service_tenant_overdue')
    if counts.get('devices_no_scan'):
        found.append('service_agent_scans_stale')
    if counts['devices_recent'] and not counts['devices_live']:
        found.append('service_agents_silent')
    return found


if __name__ == '__main__':
    # Read-only look at what the watch would report now, without sending anything: run on the VPS as root.
    import argparse
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from backup import Operations
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    args = parser.parse_args()
    counts = read(Operations(args.root, 'sikkerheit-test', require_backup_credentials=False,
                             load_repository_credentials=False))
    print(json.dumps({'counts': counts, 'problems': problems(counts)}, indent=2))
