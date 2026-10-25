"""Generate a new offline launch bundle for the company M365 pilot. No network, secrets or deployment."""
import argparse
from copy import deepcopy
from datetime import date, datetime, time, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import uuid
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'development-package/scripts'))
from contract_catalog import GRAPH_PERMISSIONS, DEFERRED_IDS
from schema_check import validate

TENANT = '0d1a85ad-8071-4d43-bd29-602cebf92fe4'
PORTAL_CLIENT = '25113d33-4ca1-474f-978f-58d49440fcee'
GRAPH_CLIENT = 'ac9d372d-12db-45bc-af5b-c843e578c87d'
HOST = 'sikkerheit.vardahei.tech'
BASE_IDS = [f'M365-{n:03}' for n in range(1, 7)]


def encode(value):
    return (json.dumps(value, indent=2, ensure_ascii=True, sort_keys=True) + '\n').encode()


def bodies(api, language, as_of):
    schema = api['components']['schemas']['PolicyConfiguration']
    # Use the same recursive source of defaults as the generator; don't copy generated UI defaults.
    def defaults(item):
        if 'default' in item:
            return deepcopy(item['default'])
        return {key: defaults(value) for key, value in item.get('properties', {}).items()
                if key in item.get('required', []) or 'default' in value}
    assessed = defaults(schema)
    # Existing policy invariant requires WIN-011 even without enrolled devices. It collects nothing by itself.
    assessed['activeCheckIds'] = BASE_IDS + ['WIN-011']
    initial = deepcopy(assessed)
    for cid in BASE_IDS:
        initial['checks'][cid]['assessmentMode'] = 'informational'
    for value in (initial, assessed):
        if set(value['activeCheckIds']) != set(BASE_IDS + ['WIN-011']) \
                or any(cid in value['activeCheckIds'] for cid in DEFERRED_IDS):
            raise ValueError('Unexpected pilot policy scope')
    monday = as_of - timedelta(days=as_of.weekday())
    zone = ZoneInfo('Europe/Oslo')
    boundary = lambda day: datetime.combine(day, time.min, zone).astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
    values = {
        'organization-create.body.json': ('OrganizationCreate', {'name': 'Vardahei IT - company M365 pilot',
            'timezone': 'Europe/Oslo', 'reportLanguage': language}),
        'policy-initial.body.json': ('PolicyRevisionCreate', {'configuration': initial}),
        'policy-after-qualification.body.json': ('PolicyRevisionCreate', {'configuration': assessed}),
        'consent-start.body.json': ('TenantConsentStart', {'tenantHint': TENANT, 'allowCompanyTenant': True}),
        'collection-create.body.json': ('CollectionRunCreate', {'idempotencyKey': str(uuid.uuid4())}),
        'report-completed-week-example.body.json': ('ReportCreate', {'periodStart': boundary(monday - timedelta(days=7)),
            'periodEnd': boundary(monday), 'format': 'html'})}
    schema_file = ROOT / 'development-package/specs/openapi.json'
    for name, (component, body) in values.items():
        validate(body, api['components']['schemas'][component], schema_file, schema_file.parent)
    return {name: encode(body) for name, (_, body) in values.items()}


def environment(jobs, scheduler):
    return {'services': {'app': {'environment': {
        'Jobs__Enabled': str(jobs).lower(), 'Jobs__SchedulerEnabled': str(scheduler).lower(),
        'Jobs__CollectionConcurrency': '1', 'Jobs__MaintenanceConcurrency': '1',
        'Database__MigrateOnStart': 'false', 'Auth__DevelopmentLogin': 'false',
        'Auth__Entra__TenantId': TENANT, 'Auth__Entra__ClientId': PORTAL_CLIENT,
        'M365__ClientId': GRAPH_CLIENT, 'M365__CompanyTenantId': TENANT,
        'M365__PerUserMfa': 'true', 'M365__IntuneEnabled': 'false', 'M365__DefenderEndpointEnabled': 'false',
        'M365__SecureScoreEnabled': 'false', 'M365__ApplicationGovernanceEnabled': 'false',
        'Assurance__Enabled': 'false', 'AteraTickets__Enabled': 'false', 'AteraTickets__LiveWritesApproved': 'false',
        'AteraTickets__ApiContractApproved': 'false', 'Hosting__AgentHosts__0': 'disabled.invalid',
        'Teams__WebhookUrl': '', 'Teams__PortalUrl': 'https://' + HOST}}}}


def bundle(output, as_of, language):
    api_path = ROOT / 'development-package/specs/openapi.json'
    api = json.loads(api_path.read_text())
    payload = bodies(api, language, as_of)
    for stage, jobs, scheduler in [('closed', False, False), ('manual', True, False), ('scheduled', True, True)]:
        payload[f'compose.company-m365.{stage}.json'] = encode(environment(jobs, scheduler))
    caddy_path = ROOT / 'infra/vps/Caddyfile.hostinger-test.example'
    caddy = caddy_path.read_text().split('# Future P2 virtual host')[0].rstrip() + '\n'
    if 'agent.sikkerheit.vardahei.tech {' in caddy or HOST + ' {' not in caddy:
        raise ValueError('Unexpected proxy template')
    payload['Caddyfile.company-m365.fragment'] = caddy.encode()
    payload['scope.json'] = encode({'schemaVersion': 'company-m365-pilot-v1', 'preparedForDate': as_of.isoformat(),
        'companyTenantId': TENANT, 'portalClientId': PORTAL_CLIENT, 'graphClientId': GRAPH_CLIENT,
        'portalOrigin': 'https://' + HOST, 'graphApplicationPermissions': GRAPH_PERMISSIONS,
        'm365CheckIds': BASE_IDS, 'compatibilitySentinel': 'WIN-011', 'deferredInactiveCheckIds': DEFERRED_IDS,
        'organizationId': None, 'languageProposal': language, 'timezone': 'Europe/Oslo',
        'initialAssessment': 'informational', 'pilotAdmitted': False, 'externalChangesApplied': False,
        'sourceOfPublicIds': 'docs/reports/2026-10-18-vps-entra.md',
        'excluded': ['Acronis', 'Windows/macOS enrollment', 'Intune/MDE/SecureScore', 'application governance',
                     'Exchange/DNS assurance', 'client backup checks', 'Atera PSA writes'],
        'serverBackupAndJournalStillRequired': True})
    payload['dns-proposal.json'] = encode({'zone': 'vardahei.tech', 'host': HOST, 'type': 'A',
        'expectedVpsIpFromApprovedPlan': '179.198.210.22', 'apply': False,
        'mustRecheck': ['current VPS IP', 'authoritative A/AAAA/CNAME/CAA conflicts', 'TLS issuance'],
        'agentRecordRequired': False})
    items = [
        ('access', 'SSH to existing test VPS with verified host key', 'owner', 'Restore SSH access; no key/SSH policy change prepared'),
        ('release', 'Current candidate identity, build, dependencies and approved rollback', 'local', 'Prepared artifacts are candidates only'),
        ('journal', 'Runtime/recovery access, rotation and independent administration', 'owner', 'Temporary AWS probe roles were removed'),
        ('offsite', 'Database/certificates/keyring backup and independent restore/replay', 'owner', 'Select storage/password escrow before data'),
        ('proxy', 'Review exact shared Caddy diff and portal DNS/TLS', 'owner', 'Portal only; preserve neighboring sites'),
        ('bootstrap', 'Migrations, FORCE RLS, production configuration and readiness', 'operator', 'Apply only after infrastructure approval'),
        ('portal', 'Real owner login/MFA, session termination, CSRF and role boundaries', 'owner', 'No credential/MFA bypass'),
        ('connection', 'Exactly one Sikkerheit organization mapped to company tenant', 'operator', 'UI/API flow, allowCompanyTenant=true; no SQL seed'),
        ('graph', 'Manual baseline collection and comparison with real Entra facts', 'owner', 'Use existing six grants; no extra grants'),
        ('report', 'Completed ISO-week report, truthful unknown/coverage and operator review', 'owner', 'Example period is not proof of observed data'),
        ('operations', 'Alert recipient, delivery/rotation/backup checks and runbook owner', 'owner', 'Teams outbound remains disabled until approved'),
        ('schedule', 'Pilot decision and scheduled collection', 'owner', 'Explicit manual -> scheduled transition after acceptance')]
    payload['acceptance.json'] = encode({'pilotAdmitted': False, 'criteria': [
        {'id': key, 'criterion': title, 'requires': owner, 'status': 'not_verified', 'note': note, 'evidence': None}
        for key, title, owner, note in items]})
    migrations = sorted((ROOT / 'src/Sikkerheit.Host/Data/Migrations').glob('*.sql'))
    payload['migration-manifest.json'] = encode({'applied': False, 'migrations': [
        {'name': p.name, 'sha256': hashlib.sha256(p.read_bytes()).hexdigest()} for p in migrations]})
    payload['README.md'] = ("# Пакет запуска M365 на tenant компании\n\n"
        "Только локальные черновики. Инструкция: docs/dev/company-m365-pilot.md в исходниках.\n"
        "Выбрать ровно один Compose stage после его согласования; не применять все стадии вместе.\n"
        "Credentials, tokens, webhook URLs и private certificates сюда не помещать.\n"
        "Organization ID берётся из ответа API; UUID Entra tenant не является organization ID.\n"
        "При выключенных jobs создать организацию, сразу применить начальную policy, затем подключить tenant.\n"
        "WIN-011 обязателен по текущему контракту; агент не регистрируется и не публикуется.\n"
        "M365-007 неактивна/deferred. Пример периода отчёта может не иметь наблюдений.\n"
        "Повторять collection idempotencyKey только при retry того же задуманного запуска.\n"
        "Локальная сборка и проверка схем не являются приёмкой пилота.\n").encode()
    inputs = [api_path, caddy_path, Path(__file__).resolve(), ROOT / 'src/Sikkerheit.Host/Organizations/PolicyRules.cs']
    payload['source-inputs.json'] = encode({'inputs': [{'path': p.relative_to(ROOT).as_posix(),
        'sha256': hashlib.sha256(p.read_bytes()).hexdigest()} for p in inputs]})
    payload['bundle-manifest.json'] = encode({'schemaVersion': 1, 'kind': 'offline-company-m365-pilot',
        'files': [{'path': name, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
                  for name, data in sorted(payload.items())]})
    output = output.absolute()
    if output.exists() or output.is_symlink() or any(p.is_symlink() for p in output.parents):
        raise ValueError('Output must be a new directory without symlinks')
    output.parent.mkdir(parents=True, exist_ok=True)
    output.mkdir(mode=0o700)
    for name, content in payload.items():
        descriptor = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(content)
    return {'output': str(output), 'files': len(payload), 'validatedApiBodies': 6, 'networkUsed': False,
            'pilotAdmitted': False, 'manifestSha256': hashlib.sha256(payload['bundle-manifest.json']).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--as-of-date', required=True, type=date.fromisoformat)
    parser.add_argument('--report-language', choices=['nb', 'nn', 'en'], default='nb')
    args = parser.parse_args()
    try:
        print(json.dumps(bundle(args.output, args.as_of_date, args.report_language), indent=2))
    except (ValueError, KeyError, OSError) as error:
        raise SystemExit('company_pilot_prepare_failed: ' + type(error).__name__)


if __name__ == '__main__':
    main()
