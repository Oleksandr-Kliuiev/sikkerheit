"""Read-only Hostinger test snapshot. No migration, credential read, deployment or cloud login."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import socket
import subprocess

ROOT = Path('/srv/sikkerheit-test')
TENANT = '0d1a85ad-8071-4d43-bd29-602cebf92fe4'
PORTAL_CLIENT = '25113d33-4ca1-474f-978f-58d49440fcee'
GRAPH_CLIENT = 'ac9d372d-12db-45bc-af5b-c843e578c87d'
HOST = 'sikkerheit.vardahei.tech'


def digest(path):
    try:
        if path.is_symlink() or path.stat().st_size > 2 * 1024 * 1024:
            return None
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def run(arguments):
    try:
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=15, check=False)
        if result.returncode or len(result.stdout) > 2 * 1024 * 1024:
            return None
        return result.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None


def read_json(path):
    if path.is_symlink() or path.stat().st_size > 1024 * 1024:
        raise ValueError('unsafe_metadata')
    return json.loads(path.read_text())


def main():
    result = {'schemaVersion': 'company-m365-state-v1', 'capturedAt': datetime.now(timezone.utc).isoformat(),
              'readOnly': True, 'architecture': platform.machine(), 'rootExists': ROOT.is_dir()}
    try:
        config = read_json(ROOT / 'config/appsettings.vps.json')
        get = lambda section, field: config.get(section, {}).get(field)
        auth = config.get('Auth', {}).get('Entra', {})
        result['configuration'] = {
            'sha256': digest(ROOT / 'config/appsettings.vps.json'),
            'profile': get('Hosting', 'Profile'), 'softwareKeysAccepted': get('Hosting', 'AllowSoftwareKeys'),
            'companyTenantMatches': get('M365', 'CompanyTenantId') == TENANT and auth.get('TenantId') == TENANT,
            'portalClientMatches': auth.get('ClientId') == PORTAL_CLIENT,
            'graphClientMatches': get('M365', 'ClientId') == GRAPH_CLIENT,
            'portalHosts': get('Hosting', 'PortalHosts'), 'agentHosts': get('Hosting', 'AgentHosts'),
            'jobsEnabled': get('Jobs', 'Enabled'), 'schedulerEnabled': get('Jobs', 'SchedulerEnabled'),
            'developmentLogin': get('Auth', 'DevelopmentLogin'), 'migrateOnStart': get('Database', 'MigrateOnStart'),
            'extensions': {name: get('M365', name) for name in ('IntuneEnabled', 'DefenderEndpointEnabled',
                           'SecureScoreEnabled', 'ApplicationGovernanceEnabled')},
            'assuranceEnabled': get('Assurance', 'Enabled'), 'ateraTicketsEnabled': get('AteraTickets', 'Enabled'),
            'teamsWebhookConfigured': bool(get('Teams', 'WebhookUrl')),
            'journalEndpointConfigured': bool(config.get('SecurityLog', {}).get('S3', {}).get('Endpoint'))}
    except (OSError, ValueError, TypeError, AttributeError):
        result['configuration'] = {'readable': False}
    # Only metadata of named runtime files, never their contents or environment variables.
    result['journalCredentialFilesPresent'] = all(
        (ROOT / 'runtime-secrets' / name).is_file() and not (ROOT / 'runtime-secrets' / name).is_symlink()
        and (ROOT / 'runtime-secrets' / name).stat().st_size > 0
        for name in ('SecurityLog__S3__AccessKey', 'SecurityLog__S3__SecretKey'))
    try:
        status = read_json(ROOT / 'backups/status.json')
        at = datetime.fromisoformat(status['at'].replace('Z', '+00:00'))
        age = (datetime.now(timezone.utc) - at).total_seconds() / 3600
        result['localBackup'] = {'state': status.get('state'), 'ageHours': round(age, 2),
                                 'healthy26h': status.get('state') == 'verified' and bool(status.get('snapshotId')) and 0 <= age <= 26}
    except (OSError, ValueError, KeyError, TypeError):
        result['localBackup'] = {'healthy26h': False, 'state': 'unverified'}
    output = run(['docker', 'ps', '-a', '--filter', 'label=com.docker.compose.project=sikkerheit-test',
                  '--format', '{{json .}}'])
    if output is not None:
        rows = [json.loads(line) for line in output.splitlines() if line]
        result['containers'] = [{k: row.get(k) for k in ('Names', 'Image', 'State', 'Status', 'Ports')} for row in rows]
    else:
        result['containers'] = None
    # Explicit read-only transaction; schema metadata only, no customer data or secrets.
    metadata = run(['docker', 'exec', 'sikkerheit-test-db-1', 'psql', '-X', '-qAt', '-U', 'postgres', '-d', 'sikkerheit',
        '-c', "BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; SELECT json_build_object('migrationsTable', "
        "to_regclass('public.schema_migrations') IS NOT NULL, 'organizationTable', "
        "to_regclass('public.organization') IS NOT NULL); ROLLBACK;"])
    try:
        result['databaseMetadata'] = json.loads(metadata) if metadata is not None else None
    except ValueError:
        result['databaseMetadata'] = None
    result['proxyBaseline'] = {str(p): digest(p) for p in
        (Path('/etc/atlas-edge/Caddyfile'), Path('/opt/atlas/deploy/edge.compose.yaml'))}
    try:
        addresses = sorted({item[4][0] for item in socket.getaddrinfo(HOST, 443, type=socket.SOCK_STREAM)})
        result['portalDns'] = {'host': HOST, 'addresses': addresses, 'source': 'VPS system resolver'}
    except OSError:
        result['portalDns'] = {'host': HOST, 'addresses': [], 'source': 'VPS system resolver', 'resolved': False}
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(json.dumps({'readOnly': True, 'snapshotFailed': True, 'errorType': type(error).__name__}))
        raise SystemExit(1)
