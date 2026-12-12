"""Generate deterministic, entirely synthetic Windows facts for local tests; never reads a device or external API."""
import argparse
import copy
import json
from pathlib import Path
import uuid

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = Path(__file__).with_name('synthetic') / 'windows-scenarios.json'
AT = '2026-10-14T08:00:00Z'


def generate():
    template = json.loads((ROOT / 'development-package/examples/scan-batch.json').read_text())
    expected_ids = [f'WIN-{n:03}' for n in range(1, 37)]
    if sorted(o['checkId'] for o in template['observations']) != expected_ids:
        raise ValueError('review_new_windows_catalog_before_generating')
    scenarios = {}
    healthy = copy.deepcopy(template)
    rows = {o['checkId']: o for o in healthy['observations']}

    def evidence(check):
        return rows[check]['evidence']

    evidence('WIN-001')['freeBytes'] = 90_000_000_000
    evidence('WIN-002')['protectionStatus'] = 'on'
    evidence('WIN-008')['members'] = [evidence('WIN-008')['members'][0]]
    evidence('WIN-015')['products'] = [{'name': 'Synthetic Lab Browser', 'publisher': 'Synthetic Lab Vendor',
                                      'version': '2.0.0', 'architecture': 'x64', 'scope': 'machine'}]
    evidence('WIN-020')['accounts'] = [{'sid': 'S-1-5-21-9000-8000-7000-1001', 'disabled': False,
                                      'passwordRequired': True, 'passwordExpires': True}]
    for check, field in [('WIN-028', 'lastScanAt'), ('WIN-029', 'lastAttemptAt'), ('WIN-033', 'lastSuccessAt')]:
        evidence(check)[field] = '2026-10-13T08:00:00Z'
    evidence('WIN-032').update(checked=1, earliestExpiry='2027-10-14T08:00:00Z')
    healthy['scanRequestId'] = None
    for row in rows.values():
        row['observedAt'] = AT
    healthy['startedAt'] = '2026-10-14T07:59:00Z'
    healthy['completedAt'] = '2026-10-14T08:00:30Z'
    healthy['machineFingerprint'] = 'c' * 64
    scenarios['healthy'] = healthy
    risky = copy.deepcopy(healthy)
    rows = {o['checkId']: o for o in risky['observations']}
    evidence('WIN-001')['freeBytes'] = 1_000_000_000
    evidence('WIN-002')['protectionStatus'] = 'off'
    evidence('WIN-003')['defender']['realTimeProtectionEnabled'] = False
    evidence('WIN-003')['products'][0]['productState'] = 'off'
    evidence('WIN-004')['signatureLastUpdatedAt'] = '2026-09-01T08:00:00Z'
    evidence('WIN-005')['publicEnabled'] = False
    evidence('WIN-006')['lastSearchSuccessAt'] = '2026-09-01T08:00:00Z'
    evidence('WIN-007')['rebootRequired'] = True
    evidence('WIN-009')['enabled'] = False
    evidence('WIN-012').update(present=False, enabled=None, activated=None, specVersion=None)
    evidence('WIN-013')['nlaRequired'] = False
    evidence('WIN-014')['smb1ServerEnabled'] = True
    evidence('WIN-015')['products'][0]['version'] = '1.0.0'
    evidence('WIN-017')['cloudProtection'] = False
    evidence('WIN-018')['inactivitySeconds'] = 0
    evidence('WIN-019')['subcategories'][0]['success'] = False
    evidence('WIN-020')['accounts'] = [{'sid': 'S-1-5-21-9000-8000-7000-501', 'disabled': False,
                                      'passwordRequired': False, 'passwordExpires': False}]
    evidence('WIN-021')['backupDirectory'] = 0
    evidence('WIN-022')['vbsRunning'] = False
    evidence('WIN-023')['smb1ClientEnabled'] = True
    evidence('WIN-023')['services'][0].update(installed=True, running=True, startMode='auto')
    evidence('WIN-024')['broadManagementAllowCount'] = 1
    evidence('WIN-025').update(lsaProtectionMode='uefi_lock', lsaProtectionRunning=False, wdigestUseLogonCredential=True)
    evidence('WIN-026')['status'] = 'failed'
    evidence('WIN-027')['capacityPercent'] = 52
    evidence('WIN-028')['lastScanAt'] = '2026-09-01T08:00:00Z'
    evidence('WIN-029')['consecutiveFailures'] = 3
    evidence('WIN-030')['count'] = 4
    evidence('WIN-031')['stopped'] = ['Winmgmt']
    evidence('WIN-032')['earliestExpiry'] = '2026-10-16T08:00:00Z'
    evidence('WIN-033')['lastFailureAt'] = '2026-10-13T09:00:00Z'
    evidence('WIN-034')['offsetSeconds'] = 180
    evidence('WIN-035').update(count=12, topApplication='Synthetic.exe', topCount=9)
    scenarios['risky'] = risky
    unknown = copy.deepcopy(healthy)
    rows = {o['checkId']: o for o in unknown['observations']}
    evidence('WIN-012').update(enabled=None, activated=None, specVersion='unknown')
    evidence('WIN-013')['nlaRequired'] = None
    rows['WIN-014'].pop('evidence')
    rows['WIN-014'].update(collectionStatus='unavailable', reasonCode='permission_denied')
    evidence('WIN-015').update(products=[], complete=False)
    for field in ['tamperProtected', 'cloudProtection', 'blockAtFirstSeen', 'puaProtection', 'exclusionCount']:
        evidence('WIN-017')[field] = None
    for field in ['inactivitySeconds', 'uacEnabled', 'minimumPasswordLength', 'lockoutThreshold']:
        evidence('WIN-018')[field] = None
    evidence('WIN-019').update(subcategories=[], complete=False)
    evidence('WIN-020').update(accounts=[], complete=False)
    evidence('WIN-021').update(backupDirectory=None, passwordAgeDays=None, lastBackupAt=None, backupEventId=None)
    evidence('WIN-022').update(vbsRunning=None, hvciRunning=None, credentialGuardRunning=None)
    evidence('WIN-023').update(smb1ClientEnabled=None, services=[])
    evidence('WIN-024').update(complete=False, unresolvedRuleCount=1)
    evidence('WIN-025').update(lsaProtectionMode='uefi_lock', lsaProtectionRunning=None, wdigestUseLogonCredential=None)
    evidence('WIN-026')['status'] = 'unknown'
    evidence('WIN-027')['capacityPercent'] = None
    evidence('WIN-028')['lastScanAt'] = None
    evidence('WIN-029')['lastAttemptAt'] = None
    for check in ['WIN-030', 'WIN-031', 'WIN-032', 'WIN-033', 'WIN-034', 'WIN-035']:
        rows[check].pop('evidence')
        rows[check].update(collectionStatus='unavailable', reasonCode='temporary_error')
    scenarios['unknown'] = unknown
    errors = copy.deepcopy(healthy)
    reasons = ['permission_denied', 'unsupported', 'collector_timeout', 'temporary_error']
    for index, row in enumerate(errors['observations']):
        if row['checkId'] == 'WIN-011':
            continue
        row.pop('evidence')
        row.update(collectionStatus='unavailable', reasonCode=reasons[index % len(reasons)])
    scenarios['collector_errors'] = errors
    scenarios['recovered'] = copy.deepcopy(healthy)
    for index, (name, batch) in enumerate(scenarios.items(), 1):
        batch['scanId'] = str(uuid.uuid5(uuid.NAMESPACE_DNS, 'sikkerheit.synthetic.invalid/' + name))
        batch['sequence'] = index
    expected = {}
    for name in scenarios:
        expected[name] = {f'WIN-{n:03}': 'pass' for n in range(1, 37)}
        if name == 'risky':
            for n in [1, 2, 3, 4, 5, 6, 9, 12, 13, 14, *range(16, 36)]:
                expected[name][f'WIN-{n:03}'] = 'fail'
        if name in ['unknown', 'collector_errors']:
            for n in range(12 if name == 'unknown' else 1, 36):
                expected[name][f'WIN-{n:03}'] = 'unknown'
        # Inventory checks WIN-011/WIN-015/WIN-036 are informational by contract, even in an assessed lab policy.
        expected[name]['WIN-011'] = None
        expected[name]['WIN-015'] = None
        expected[name]['WIN-036'] = None
    catalog = {'revision': 'SYNTHETIC-NOT-A-VULNERABILITY-FEED', 'publishedAt': '2026-10-14T07:00:00Z',
               'products': [{'name': 'Synthetic Lab Browser', 'publisher': 'Synthetic Lab Vendor', 'architecture': 'any',
                   'latestVersion': '2.0.0', 'cpe': 'cpe:2.3:a:synthetic_lab:browser:*:*:*:*:*:*:*:*',
                   'advisoriesComplete': True, 'advisories': [{'id': 'CVE-2099-00001', 'exactVersion': None,
                       'startIncluding': '1.0.0', 'startExcluding': None, 'endIncluding': None, 'endExcluding': '2.0.0'}]}]}
    return {'format': 'sikkerheit-synthetic-windows-v1', 'synthetic': True, 'containsCustomerData': False,
            'source': 'Generated fixtures; no Windows, VPS, M365 or external source was read',
            'checks': expected_ids, 'softwareCatalog': catalog, 'expectedResults': expected,
            'timeline': ['risky', 'unknown', 'recovered'], 'scenarios': scenarios}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    dataset = generate()
    data = (json.dumps(dataset, ensure_ascii=False, separators=(',', ':')) + '\n').encode()
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_bytes() != data:
            raise SystemExit('Synthetic fixture is stale; regenerate it explicitly')
    else:
        OUTPUT.parent.mkdir(exist_ok=True)
        OUTPUT.write_bytes(data)
    print(json.dumps({'synthetic': True, 'scenarios': len(dataset['scenarios']), 'checksPerScenario': len(dataset['checks']),
                      'observations': sum(len(s['observations']) for s in dataset['scenarios'].values()),
                      'reproducible': True, 'path': str(OUTPUT)}))


if __name__ == '__main__':
    main()
