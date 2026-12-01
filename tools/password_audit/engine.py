"""Bounded offline screening, not an entropy estimate, vault connector or MFA assessment."""
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import hmac
import re
import secrets
from password_audit.readers import AuditInputError


def corpus_matches(text, candidates):
    if not text:
        raise AuditInputError('empty_password_corpus')
    found = set()
    for line in text.splitlines():
        if not re.fullmatch(r'[A-Fa-f0-9]{40}:[1-9][0-9]{0,15}', line):
            raise AuditInputError('invalid_password_corpus')
        digest = line.split(':', 1)[0].upper()
        if digest in candidates:
            found.add(digest)
    return found


def screen(logins, coverage, source, minimum_length=15, blocklist=None, corpus=None):
    if type(minimum_length) is not int or not 8 <= minimum_length <= 128:
        raise AuditInputError('invalid_minimum_length')
    if blocklist is not None and (not 1 <= len(blocklist) <= 100000 or any(not word or len(word) > 4096 for word in blocklist)):
        raise AuditInputError('invalid_blocklist')
    nonce = secrets.token_bytes(32)
    reused = defaultdict(set)
    for item in logins:
        if item.password:
            digest = hmac.digest(nonce, item.password.encode('utf-8'), 'sha256')
            reused[digest].add((item.service, item.account_ref))
    # SHA-1 here is solely the HIBP corpus lookup format. No hashes are returned or transmitted.
    lookup = {hashlib.sha1(item.password.encode('utf-8'), usedforsecurity=False).hexdigest().upper()
              for item in logins if item.password} if corpus is not None else set()
    exposed = corpus_matches(corpus, lookup) if corpus is not None else set()
    entries = []
    for item in logins:
        reasons = []
        if item.password and len(item.password) < minimum_length:
            reasons.append('below_policy_minimum_length')
        if item.password and blocklist is not None and item.password in blocklist:
            reasons.append('in_supplied_blocklist')
        reuse = len(reused[hmac.digest(nonce, item.password.encode('utf-8'), 'sha256')]) if item.password else 0
        breach = 'not_checked'
        if item.password and corpus is not None:
            digest = hashlib.sha1(item.password.encode('utf-8'), usedforsecurity=False).hexdigest().upper()
            breach = 'found_in_supplied_corpus' if digest in exposed else 'not_found_in_supplied_corpus'
        entries.append({'entry': item.entry, 'accountRef': item.account_ref, 'service': item.service,
            'passwordAvailable': bool(item.password), 'policyFlags': reasons,
            'otherAccountsSharingPassword': max(0, reuse - 1), 'breachStatus': breach, 'mfaStatus': 'not_checked'})
        if item.source_id:
            entries[-1]['sourceId'] = item.source_id
    checked = sum(row['passwordAvailable'] for row in entries)
    return {'schemaVersion': 'password-audit-local-v1', 'mode': 'offline_local_export',
        'observedAt': datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z'),
        'source': source, 'sourceFreshness': 'not_verified', 'assessmentStatus': 'no_scoped_entries' if not entries else
            'partial' if coverage['unmappedRows'] or checked < len(entries) else 'screened',
        'scope': {**coverage, 'selectedEntries': len(entries), 'checkedEntries': checked,
            'passwordUnavailableEntries': len(entries) - checked},
        'policy': {'minimumLength': minimum_length, 'blocklistProvided': blocklist is not None,
            'breachCorpusProvided': corpus is not None, 'strengthModel': 'length_and_optional_exact_blocklist'},
        'summary': {'policyFlaggedEntries': sum(bool(row['policyFlags']) for row in entries),
            'reusedEntries': sum(row['otherAccountsSharingPassword'] > 0 for row in entries),
            'exposedEntries': sum(row['breachStatus'] == 'found_in_supplied_corpus' for row in entries) if corpus is not None else None},
        'entries': entries,
        'limitations': ['only_selected_accounts_and_services_in_supplied_export', 'no_live_vault_or_browser_access',
            'no_password_strength_or_account_safety_guarantee', 'reuse_only_within_selected_entries',
            'no_match_does_not_prove_password_is_not_leaked', 'export_may_not_reflect_current_account_state', 'mfa_not_assessed']}
