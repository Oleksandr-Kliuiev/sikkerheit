"""Immutable CISA KEV snapshots and exact-CVE enrichment of reviewed software catalogs.

Only explicit fetch contacts the fixed public endpoint. No inventory, names, versions or client data leave this tool.
No automatic policy publication, CPE matching, severity override or federal remediation deadlines.
"""
import argparse
from datetime import date, datetime, timedelta, timezone
import hashlib
import http.client
import json
from pathlib import Path
import re
import ssl
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
LIMIT = 8 * 1024 * 1024
CVE = re.compile(r'^CVE-[0-9]{4}-[0-9]{4,19}$')


class KevFailure(ValueError):
    pass


def require(value, code):
    if not value: raise KevFailure(code)


def instant(value):
    require(isinstance(value, str) and len(value) <= 40, 'invalid_kev_time')
    try: result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError: raise KevFailure('invalid_kev_time') from None
    require(result.tzinfo is not None and result.utcoffset() == timedelta(0), 'utc_kev_time_required')
    return result


def day(value):
    require(isinstance(value, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}', value), 'invalid_kev_date')
    try: return date.fromisoformat(value)
    except ValueError: raise KevFailure('invalid_kev_date') from None


def decode(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= LIMIT, 'kev_input_size')
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, 'duplicate_json_property'); result[key] = value
        return result
    def invalid(_): raise KevFailure('nonfinite_json_number')
    try: return json.loads(raw.decode('utf-8-sig'), object_pairs_hook=pairs, parse_constant=invalid)
    except (UnicodeError, json.JSONDecodeError, RecursionError): raise KevFailure('invalid_kev_json') from None


def normalize(raw, retrieved_at):
    body = decode(raw); retrieved = instant(retrieved_at)
    require(isinstance(body, dict) and {'catalogVersion', 'dateReleased', 'count', 'vulnerabilities'} <= body.keys()
        and body.keys() <= {'title', 'catalogVersion', 'dateReleased', 'count', 'vulnerabilities'}, 'invalid_kev_envelope')
    version = body['catalogVersion']
    require(isinstance(version, str) and re.fullmatch(r'\d{4}\.\d{2}\.\d{2}', version), 'invalid_kev_version')
    day(version.replace('.', '-'))
    release = instant(body['dateReleased'])
    require(release <= retrieved + timedelta(minutes=5), 'future_kev_release')
    rows = body['vulnerabilities']
    require(isinstance(rows, list) and 1 <= len(rows) <= 20000 and type(body['count']) is int
        and body['count'] == len(rows), 'invalid_kev_count')
    required = {'cveID', 'vendorProject', 'product', 'vulnerabilityName', 'dateAdded', 'shortDescription', 'requiredAction', 'dueDate'}
    allowed = required | {'knownRansomwareCampaignUse', 'forensicTriage', 'notes', 'cwes'}
    entries, seen = [], set()
    for row in rows:
        require(isinstance(row, dict) and required <= row.keys() and row.keys() <= allowed, 'invalid_kev_entry')
        identifier = row['cveID']
        require(isinstance(identifier, str) and CVE.fullmatch(identifier) and identifier not in seen, 'invalid_or_duplicate_kev_cve')
        seen.add(identifier)
        for key in required | ({'notes'} & row.keys()):
            require(isinstance(row[key], str) and len(row[key]) <= 16384, 'invalid_kev_text')
        require(day(row['dateAdded']) <= release.date(), 'future_kev_entry'); day(row['dueDate'])
        ransomware = row.get('knownRansomwareCampaignUse', 'Unknown')
        triage = row.get('forensicTriage', 'Unknown')
        require(ransomware in ('Known', 'Unknown') and triage in ('Yes', 'No', 'Unknown'), 'unknown_kev_enum')
        if 'cwes' in row:
            require(isinstance(row['cwes'], list) and len(row['cwes']) <= 100
                and all(isinstance(c, str) and re.fullmatch(r'CWE-[0-9]{1,10}', c) for c in row['cwes']), 'invalid_kev_cwe')
        entries.append({'id': identifier, 'dateAdded': row['dateAdded'],
            'ransomwareCampaignUse': ransomware.lower(), 'forensicTriage': triage.lower()})
    return {'schemaVersion': 'sikkerheit-cisa-kev-snapshot-v1', 'sourceUrl': URL, 'catalogVersion': version,
        'dateReleased': body['dateReleased'], 'retrievedAt': retrieved_at,
        'sha256': hashlib.sha256(raw).hexdigest(), 'entries': sorted(entries, key=lambda e: e['id'])}


def write_new(path, document):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(document, stream, indent=2, ensure_ascii=False); stream.write('\n')


def fetch(directory, now=None):
    require(not directory.exists(), 'new_kev_snapshot_directory_required')
    context = ssl.create_default_context(); context.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = http.client.HTTPSConnection('www.cisa.gov', timeout=30, context=context)
    deadline = time.monotonic() + 60
    try:
        connection.request('GET', '/sites/default/files/feeds/known_exploited_vulnerabilities.json',
            headers={'Accept': 'application/json', 'User-Agent': 'Sikkerheit-KEV/0.3.3'})
        response = connection.getresponse(); require(response.status == 200, 'kev_http_' + str(response.status))
        chunks, length = [], 0
        while True:
            remaining = deadline - time.monotonic(); require(remaining > 0, 'kev_download_deadline')
            if connection.sock is not None: connection.sock.settimeout(min(10, remaining))
            chunk = response.read1(min(65536, LIMIT + 1 - length))
            if not chunk: break
            chunks.append(chunk); length += len(chunk); require(length <= LIMIT, 'kev_input_size')
        raw = b''.join(chunks)
    finally: connection.close()
    retrieved = (now or datetime.now(timezone.utc)).isoformat(timespec='seconds').replace('+00:00', 'Z')
    snapshot = normalize(raw, retrieved)
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    with (directory / 'raw.json').open('xb') as stream: stream.write(raw)
    write_new(directory / 'snapshot.json', snapshot)
    return snapshot


def load(directory, now=None):
    raw = bounded(directory / 'raw.json'); saved = decode(bounded(directory / 'snapshot.json'))
    require(isinstance(saved, dict), 'invalid_kev_snapshot')
    actual = normalize(raw, saved.get('retrievedAt'))
    require(saved == actual, 'kev_snapshot_integrity_mismatch')
    require(instant(actual['retrievedAt']) <= (now or datetime.now(timezone.utc)) + timedelta(minutes=5), 'future_kev_retrieval')
    return actual


def bounded(path):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= LIMIT, 'invalid_kev_file')
    with path.open('rb') as stream: return stream.read(LIMIT + 1)


def validate_enrichment(value):
    require(isinstance(value, dict) and set(value) == {'sourceUrl', 'catalogVersion', 'dateReleased', 'retrievedAt', 'sha256', 'entries'}, 'invalid_kev_enrichment')
    require(value['sourceUrl'] == URL and isinstance(value['catalogVersion'], str)
        and re.fullmatch(r'\d{4}\.\d{2}\.\d{2}', value['catalogVersion']), 'invalid_kev_source')
    day(value['catalogVersion'].replace('.', '-'))
    require(isinstance(value['sha256'], str) and re.fullmatch(r'[a-f0-9]{64}', value['sha256']), 'invalid_kev_digest')
    released, retrieved = instant(value['dateReleased']), instant(value['retrievedAt'])
    require(released <= retrieved + timedelta(minutes=5), 'future_kev_release')
    require(isinstance(value['entries'], list) and len(value['entries']) <= 500, 'kev_enrichment_bound')
    seen = set()
    for entry in value['entries']:
        require(isinstance(entry, dict) and set(entry) == {'id', 'dateAdded', 'ransomwareCampaignUse', 'forensicTriage'}, 'invalid_kev_enrichment_entry')
        identifier = entry['id']
        require(isinstance(identifier, str) and CVE.fullmatch(identifier) and identifier not in seen, 'invalid_or_duplicate_kev_cve')
        seen.add(identifier); require(day(entry['dateAdded']) <= released.date(), 'future_kev_entry')
        require(entry['ransomwareCampaignUse'] in ('known', 'unknown') and entry['forensicTriage'] in ('yes', 'no', 'unknown'), 'unknown_kev_enum')
    return value


def enrich(catalog, snapshot):
    from software_inputs import read_catalog
    read_catalog(catalog)
    ids = {a['id'] for p in catalog['products'] for a in p['advisories']}
    result = json.loads(json.dumps(catalog))
    value = {k: v for k, v in snapshot.items() if k != 'schemaVersion'}
    value['entries'] = [entry for entry in snapshot['entries'] if entry['id'] in ids]
    validate_enrichment(value); result['kev'] = value
    # Snapshot replacement/rollback gets a new revision; product applicability and NVD date remain unchanged.
    result['revision'] = hashlib.sha256(json.dumps({k: v for k, v in result.items() if k != 'revision'},
        sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return result


def compare(previous, current, now=None, max_age_days=14):
    """Report-only difference between two verified snapshots; neither input nor any policy is modified."""
    require(isinstance(max_age_days, int) and not isinstance(max_age_days, bool) and 1 <= max_age_days <= 365, 'invalid_kev_max_age')
    old = {entry['id']: entry for entry in previous['entries']}
    new = {entry['id']: entry for entry in current['entries']}
    released = instant(current['dateReleased'])
    age = ((now or datetime.now(timezone.utc)) - released).total_seconds() / 86400
    return {'previousCatalogVersion': previous['catalogVersion'], 'catalogVersion': current['catalogVersion'],
        'changed': previous['sha256'] != current['sha256'], 'addedCves': sorted(new.keys() - old.keys()),
        'removedCves': sorted(old.keys() - new.keys()),
        'changedCves': sorted(i for i in new.keys() & old.keys() if new[i] != old[i]),
        'catalogAgeDays': round(max(age, 0), 2), 'stale': age > max_age_days,
        'olderThanPrevious': released < instant(previous['dateReleased'])}


def main():
    parser = argparse.ArgumentParser(description=__doc__); commands = parser.add_subparsers(dest='action', required=True)
    monitor = commands.add_parser('check', help='fetch a new immutable snapshot and report differences; publishes nothing')
    monitor.add_argument('--directory', type=Path, required=True); monitor.add_argument('--previous', type=Path, required=True)
    monitor.add_argument('--max-age-days', type=int, default=14)
    download = commands.add_parser('fetch'); download.add_argument('--directory', type=Path, required=True)
    builder = commands.add_parser('enrich')
    for name in ('snapshot', 'catalog', 'output'): builder.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    if args.action == 'check':
        previous = load(args.previous)
        report = compare(previous, fetch(args.directory), max_age_days=args.max_age_days)
        # Review stays explicit: the new directory is only a candidate, never a "latest" link or policy input.
        print(json.dumps({'snapshotSaved': True, 'policyPublished': False, **report}))
    elif args.action == 'fetch':
        value = fetch(args.directory)
        print(json.dumps({'snapshotSaved': True, 'catalogVersion': value['catalogVersion'], 'entries': len(value['entries']), 'sha256': value['sha256']}))
    else:
        value = enrich(decode(bounded(args.catalog)), load(args.snapshot)); write_new(args.output, value)
        print(json.dumps({'draftSaved': True, 'revision': value['revision'], 'kevEntries': len(value['kev']['entries']), 'policyPublished': False}))


if __name__ == '__main__':
    try: main()
    except Exception as error:
        code = str(error) if isinstance(error, KevFailure) else 'kev_operation_failed'
        print(json.dumps({'failed': True, 'errorCode': code}), file=sys.stderr); raise SystemExit(1)
