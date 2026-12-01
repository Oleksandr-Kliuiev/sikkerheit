"""Minimized offline import of a local Maester JSON result.

Reads one operator-produced results file and writes a small closed document: test ID, sanitized title, severity,
result and the reviewed comparison to our M365 checks. Nothing is fetched. ResultDetail, errors, script blocks,
tenant name, account, module lists and local paths are never copied. The import is a comparison aid only: it does
not change any assessment, severity or policy, and skipped/error/not-run tests are never counted as passed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
LIMIT = 8 * 1024 * 1024
MAPPING = Path(__file__).with_name('mapping.json')
RESULTS = {'Passed': 'passed', 'Failed': 'failed', 'Skipped': 'skipped', 'Error': 'error', 'NotRun': 'not_run'}
SEVERITY = {'High', 'Medium', 'Low', 'Info', 'Critical', 'None', ''}
TEST_ID = re.compile(r'^(MT|EIDSCA|CIS|CISA|ORCA|XSPM)\.[A-Za-z0-9]{1,48}(\.[A-Za-z0-9]{1,48})?$')
CHECK_ID = re.compile(r'^M365-0(0[1-9]|1[0-2])$')
UUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
TAG = re.compile(r'^[A-Za-z0-9._-]{1,40}$')
PSEUDONYM = re.compile(r'\s*\((?:object|user|group|device)-[0-9a-f]{8,32}\)')
IDENTITY_LIKE = re.compile(r'@|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|object-[0-9a-f]{8}', re.I)
RELATIONS = {'comparable', 'context'}


class ImportFailure(ValueError):
    pass


def require(value, code):
    if not value: raise ImportFailure(code)


def decode(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= LIMIT, 'maester_input_size')
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, 'duplicate_json_property'); result[key] = value
        return result
    def invalid(_): raise ImportFailure('nonfinite_json_number')
    try: return json.loads(raw.decode('utf-8-sig'), object_pairs_hook=pairs, parse_constant=invalid)
    except (UnicodeError, json.JSONDecodeError, RecursionError): raise ImportFailure('invalid_maester_json') from None


def load_mapping(path=MAPPING):
    raw = Path(path).read_bytes(); document = decode(raw)
    require(isinstance(document, dict) and set(document) == {'schemaVersion', 'reviewedAt', 'entries'}
        and document['schemaVersion'] == 'sikkerheit-maester-mapping-v1', 'invalid_mapping')
    exact, prefixes, seen = {}, [], set()
    for entry in document['entries']:
        require(isinstance(entry, dict) and set(entry) == {'test', 'checkId', 'relation', 'basis'}, 'invalid_mapping_entry')
        test, check = entry['test'], entry['checkId']
        require(isinstance(test, str) and (TEST_ID.fullmatch(test) or TEST_ID.fullmatch(test[:-1] + '0')
            and test.endswith('.*') and test.count('.') == 2), 'invalid_mapping_test')
        require(CHECK_ID.fullmatch(check) and entry['relation'] in RELATIONS, 'invalid_mapping_target')
        require(isinstance(entry['basis'], str) and 10 <= len(entry['basis']) <= 300, 'mapping_basis_required')
        require((test, check) not in seen, 'duplicate_mapping_entry'); seen.add((test, check))
        target = {'checkId': check, 'relation': entry['relation']}
        if test.endswith('.*'): prefixes.append((test[:-1], target))
        else: exact.setdefault(test, []).append(target)
    return exact, prefixes, hashlib.sha256(raw).hexdigest()


def sanitize_title(test_id, title):
    require(isinstance(title, str), 'invalid_test_title')
    cleaned = PSEUDONYM.sub('', title).strip()[:200]
    return test_id if not cleaned or IDENTITY_LIKE.search(cleaned) else cleaned


def minimize(raw, expected_tenant, mapping=None):
    require(isinstance(expected_tenant, str) and UUID.fullmatch(expected_tenant), 'expected_tenant_required')
    exact, prefixes, mapping_sha = mapping or load_mapping()
    body = decode(raw)
    require(isinstance(body, dict) and isinstance(body.get('Tests'), list) and 1 <= len(body['Tests']) <= 5000, 'invalid_maester_envelope')
    require(body.get('TenantId') == expected_tenant, 'tenant_mismatch')
    version = body.get('CurrentVersion')
    require(isinstance(version, dict) and all(type(version.get(k)) is int for k in ('Major', 'Minor', 'Build')), 'invalid_maester_version')
    scopes = ((body.get('MgContext') or {}).get('Scopes')) if isinstance(body.get('MgContext'), dict) else None
    require(isinstance(scopes, list) and all(isinstance(s, str) and TAG.fullmatch(s) for s in scopes) and len(scopes) <= 100, 'invalid_maester_scopes')
    tests, seen = [], set()
    for row in body['Tests']:
        require(isinstance(row, dict), 'invalid_test_row')
        identifier = row.get('Id')
        require(isinstance(identifier, str) and TEST_ID.fullmatch(identifier) and identifier not in seen, 'invalid_or_duplicate_test_id')
        seen.add(identifier)
        require(row.get('Result') in RESULTS and row.get('Severity', '') in SEVERITY, 'unknown_maester_enum')
        tags = [t for t in (row.get('Tag') or []) if isinstance(t, str) and TAG.fullmatch(t)][:12]
        targets = list(exact.get(identifier, []))
        for prefix, target in prefixes:
            if identifier.startswith(prefix): targets.append(target)
        tests.append({'id': identifier, 'title': sanitize_title(identifier, row.get('Title')), 'severity': row.get('Severity') or 'None',
            'result': RESULTS[row['Result']], 'tags': tags, 'comparedWith': sorted(targets, key=lambda t: (t['checkId'], t['relation']))})
    counts = {name: sum(1 for t in tests if t['result'] == name) for name in RESULTS.values()}
    declared = {'passed': body.get('PassedCount'), 'failed': body.get('FailedCount'), 'skipped': body.get('SkippedCount'),
        'error': body.get('ErrorCount'), 'not_run': body.get('NotRunCount')}
    require(all(declared[k] == counts[k] for k in counts) and body.get('TotalCount') == len(tests), 'summary_counts_mismatch')
    return {'schemaVersion': 'sikkerheit-maester-import-v1', 'source': {'tool': 'Maester',
        'version': '%d.%d.%d' % (version['Major'], version['Minor'], version['Build']), 'tenantId': expected_tenant,
        'executedAt': body.get('ExecutedAt') if isinstance(body.get('ExecutedAt'), str) and len(body['ExecutedAt']) <= 40 else None,
        'resultsSha256': hashlib.sha256(raw).hexdigest(), 'mappingSha256': mapping_sha, 'grantedScopes': sorted(scopes)},
        'summary': {'total': len(tests), **counts, 'compared': sum(1 for t in tests if t['comparedWith']),
            'notCompared': sum(1 for t in tests if not t['comparedWith'])},
        'limits': ['Comparison aid only: no assessment, severity or policy is changed.',
            'Failed means the setting was not found by this test, not a confirmed vulnerability.',
            'skipped, error and not_run are never passed.', 'One tenant, one moment, delegated read-only scopes.'],
        'tests': sorted(tests, key=lambda t: t['id'])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True); parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--expected-tenant-id', required=True); parser.add_argument('--mapping', type=Path, default=MAPPING)
    args = parser.parse_args()
    require(args.input.is_file() and not args.input.is_symlink(), 'invalid_input_file')
    document = minimize(args.input.read_bytes() if args.input.stat().st_size <= LIMIT else b'', args.expected_tenant_id, load_mapping(args.mapping))
    with args.output.open('x', encoding='utf-8') as stream:
        json.dump(document, stream, indent=2, ensure_ascii=False); stream.write('\n')
    print(json.dumps({'saved': True, **document['summary'], 'policyChanged': False}))


if __name__ == '__main__':
    try: main()
    except Exception as error:
        code = str(error) if isinstance(error, ImportFailure) else 'maester_import_failed'
        print(json.dumps({'failed': True, 'errorCode': code}), file=sys.stderr); raise SystemExit(1)
