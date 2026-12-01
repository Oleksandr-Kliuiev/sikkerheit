"""An explicit list of expected sources; no installed-browser discovery or secret transport."""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import re
from uuid import UUID

from password_audit.engine import screen
from password_audit.readers import AuditInputError, read_export, scope_document

CATALOG = json.loads(Path(__file__).with_name('catalog.json').read_text(encoding='utf-8'))
UUID_PATTERN = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}')


def validate_scope_binding(scope):
    if set(scope) != {'schemaVersion', 'organizationId', 'scopeId', 'accounts', 'services', 'sources'}:
        raise AuditInputError('invalid_scope')
    for key in ('organizationId', 'scopeId'):
        value = scope[key]
        if not isinstance(value, str) or not UUID_PATTERN.fullmatch(value) or str(UUID(value)) != value:
            raise AuditInputError('invalid_scope_binding')
    sources = scope['sources']
    if not isinstance(sources, list) or not 1 <= len(sources) <= 32:
        raise AuditInputError('invalid_scope_sources')
    ids = set()
    for source in sources:
        if not isinstance(source, dict) or set(source) != {'sourceId', 'application'}:
            raise AuditInputError('invalid_scope_sources')
        source_id, app = source['sourceId'], source['application']
        if not isinstance(source_id, str) or not re.fullmatch(r'source-([1-9]|[12][0-9]|3[0-2])', source_id) \
                or source_id in ids or not isinstance(app, str) or app not in CATALOG:
            raise AuditInputError('invalid_scope_sources')
        ids.add(source_id)


def batch_screen(scope, exports, minimum_length=15, blocklist=None, corpus=None):
    """exports maps declared source IDs to bounded CSV text, with no paths in the result."""
    if scope.get('schemaVersion') != 'password-audit-scope-v2':
        raise AuditInputError('bound_scope_v2_required')
    scope = scope_document(json.dumps(scope))
    expected = {source['sourceId'] for source in scope['sources']}
    if not set(exports) <= expected:
        raise AuditInputError('undeclared_source')
    if sum(len(text.encode('utf-8')) for text in exports.values()) > 20 * 1024 * 1024:
        raise AuditInputError('batch_size_limit')
    logins, sources = [], []
    totals = {'sourceRows': 0, 'excludedRows': 0, 'unmappedRows': 0}
    for source in scope['sources']:
        source_id = source['sourceId']
        format_name = CATALOG[source['application']]['format']
        status = 'not_provided' if format_name else 'unsupported'
        coverage = dict.fromkeys((*totals, 'selectedEntries', 'checkedEntries', 'passwordUnavailableEntries'), 0)
        if source_id in exports:
            if not format_name:
                raise AuditInputError('unsupported_source')
            items, counts = read_export(exports[source_id], format_name, scope)
            checked = sum(bool(item.password) for item in items)
            coverage = {**counts, 'selectedEntries': len(items), 'checkedEntries': checked,
                'passwordUnavailableEntries': len(items) - checked}
            status = 'no_scoped_entries' if not items else 'partial' if counts['unmappedRows'] or checked < len(items) else 'screened'
            logins.extend(replace(item, source_id=source_id) for item in items)
            for key in totals:
                totals[key] += counts[key]
            if totals['sourceRows'] > 5000:
                raise AuditInputError('batch_entry_count_limit')
        sources.append({**source, 'format': format_name, 'status': status, 'coverage': coverage})
    result = screen(logins, totals, 'multiple', minimum_length, blocklist, corpus)
    del result['source']
    result.update(schemaVersion='password-audit-local-v2', organizationId=scope['organizationId'], scopeId=scope['scopeId'], sources=sources)
    if any(row['status'] in ('not_provided', 'unsupported') for row in sources) and logins:
        result['assessmentStatus'] = 'partial'
    result['limitations'].append('declared_sources_only_not_a_complete_browser_inventory')
    return result


def batch_demo(organization_id):
    scope = {'schemaVersion': 'password-audit-scope-v2', 'organizationId': organization_id,
        'scopeId': '00000000-0000-4000-8000-000000000042', 'accounts': ['worker@example.test'],
        'services': ['app.example.test', 'mail.example.test'], 'sources': [
            {'sourceId': 'source-1', 'application': 'chrome'}, {'sourceId': 'source-2', 'application': 'firefox'},
            {'sourceId': 'source-3', 'application': 'safari'}, {'sourceId': 'source-4', 'application': 'edge'},
            {'sourceId': 'source-5', 'application': 'other_browser'}]}
    password = 'Synthetic-Cross-Browser-Password-Only'
    exports = {
        'source-1': f'url,username,password\nhttps://app.example.test,worker@example.test,{password}\n',
        'source-2': f'url,username,password\nhttps://mail.example.test,worker@example.test,{password}\n',
        'source-3': 'Title,URL,Username,Password,Notes,OTPAuth\nSynthetic,https://app.example.test,worker@example.test,short-demo,,\n'
            'Passkey,https://mail.example.test,worker@example.test,,,\n',
    }
    corpus = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest() + ':1'
    result = batch_screen(scope, exports, corpus=corpus)
    result['mode'] = 'synthetic_demo'
    return result
