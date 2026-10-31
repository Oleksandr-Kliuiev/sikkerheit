"""Explicit local exports only; no browser-profile discovery, vault decryption or network access."""
import csv
from dataclasses import dataclass, field
import io
import json
import os
import re
import stat
from urllib.parse import urlsplit
from password_audit.privacy import no_extended_acl


class AuditInputError(ValueError):
    """Only static error codes may leave the password-processing boundary."""


@dataclass(repr=False)
class Login:
    entry: int
    account_ref: str
    service: str
    password: str = field(repr=False)
    source_id: str = ''


def private_text(path, limit, *, seen=None):
    """Reject shared/link/special inputs using the platform's native permission model."""
    try:
        if os.name == 'nt':
            from password_audit.windows_files import read_private_text
            return read_private_text(path, limit, seen=seen)
        if os.name != 'posix':
            raise AuditInputError('platform_file_privacy_not_qualified')
        before = os.lstat(path)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise AuditInputError('unsafe_input_file')
        descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
        with os.fdopen(descriptor, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise AuditInputError('input_changed')
            if os.name == 'posix' and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077):
                raise AuditInputError('private_owner_only_file_required')
            no_extended_acl(stream.fileno())
            if seen is not None:
                identity = (info.st_dev, info.st_ino)
                if identity in seen:
                    raise AuditInputError('duplicate_export_file')
                seen.add(identity)
            raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise AuditInputError('input_size_limit')
        return raw.decode('utf-8-sig')
    except AuditInputError:
        raise
    except (OSError, UnicodeError):
        raise AuditInputError('input_unreadable') from None


def hostname(value, bare=False):
    if not isinstance(value, str) or not value or len(value) > 4096 or any(ord(c) < 33 for c in value):
        raise AuditInputError('invalid_service')
    try:
        parsed = urlsplit('https://' + value if bare and '://' not in value else value)
        name = parsed.hostname
        if parsed.scheme not in ('https', 'http') or parsed.username is not None or parsed.password is not None or not name:
            raise AuditInputError('invalid_service')
        name = name.encode('idna').decode('ascii').lower().rstrip('.')
        if len(name) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in name.split('.')):
            raise AuditInputError('invalid_service')
        return name
    except (ValueError, UnicodeError):
        raise AuditInputError('invalid_service') from None


def scope_document(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise AuditInputError('invalid_scope')
            result[key] = value
        return result
    try:
        scope = json.loads(text, object_pairs_hook=unique)
        if not isinstance(scope, dict) or scope.get('schemaVersion') not in ('password-audit-scope-v1', 'password-audit-scope-v2'):
            raise AuditInputError('invalid_scope')
        if scope['schemaVersion'] == 'password-audit-scope-v1':
            if set(scope) != {'schemaVersion', 'accounts', 'services'}:
                raise AuditInputError('invalid_scope')
        else:
            from password_audit.batch import validate_scope_binding
            validate_scope_binding(scope)
        for name, maximum in [('accounts', 320), ('services', 253)]:
            values = scope[name]
            if not isinstance(values, list) or not 1 <= len(values) <= 1000 \
                    or any(not isinstance(v, str) or not 1 <= len(v) <= maximum or any(ord(c) < 32 for c in v) for v in values) \
                    or len(set(values)) != len(values):
                raise AuditInputError('invalid_scope')
        services = [hostname(v, bare=True) for v in scope['services']]
        if services != scope['services']:
            raise AuditInputError('scope_requires_canonical_hostnames')
        return scope
    except (ValueError, KeyError, TypeError):
        raise AuditInputError('invalid_scope') from None


FORMATS = {
    'chromium': ('url', 'username', 'password', {'name', 'url', 'username', 'password', 'note', 'notes'}),
    'firefox': ('url', 'username', 'password', {'url', 'username', 'password', 'httpRealm', 'formActionOrigin',
        'guid', 'timeCreated', 'timeLastUsed', 'timePasswordChanged'}),
    'bitwarden': ('login_uri', 'login_username', 'login_password', {'folder', 'favorite', 'collections', 'type',
        'name', 'notes', 'fields', 'reprompt', 'login_uri', 'login_username', 'login_password', 'login_totp'}),
    'apple': ('URL', 'Username', 'Password', {'Title', 'URL', 'Username', 'Password', 'Notes', 'OTPAuth'}),
}


def read_export(text, source, scope):
    if source not in FORMATS:
        raise AuditInputError('unsupported_export')
    uri, account, password, allowed = FORMATS[source]
    accounts = {value: 'scope-account-' + str(i + 1) for i, value in enumerate(scope['accounts'])}
    services = set(scope['services'])
    rows = excluded = unmapped = 0
    logins = []
    try:
        reader = csv.DictReader(io.StringIO(text, newline=''), strict=True)
        headers = reader.fieldnames or []
        if source == 'apple' and 'Url' in headers and 'URL' not in headers:
            uri = 'Url'
            allowed = allowed - {'URL'} | {'Url'}
        if len(set(headers)) != len(headers) or not {uri, account, password} <= set(headers) or not set(headers) <= allowed:
            raise AuditInputError('unsupported_export_columns')
        if source == 'bitwarden' and 'type' not in headers:
            raise AuditInputError('unsupported_export_columns')
        for index, row in enumerate(reader, 1):
            rows += 1
            if rows > 5000:
                raise AuditInputError('entry_count_limit')
            if None in row or any(value is None for value in row.values()):
                raise AuditInputError('malformed_export')
            if source == 'bitwarden' and row['type'] != 'login' or row[account] not in accounts:
                excluded += 1
                continue
            try:
                service = hostname(row[uri], bare=source == 'bitwarden')
            except AuditInputError:
                unmapped += 1
                continue
            if service not in services:
                excluded += 1
                continue
            if len(row[password]) > 4096:
                raise AuditInputError('password_size_limit')
            logins.append(Login(index, accounts[row[account]], service, row[password]))
    except (csv.Error, UnicodeError):
        raise AuditInputError('malformed_export') from None
    return logins, {'sourceRows': rows, 'excludedRows': excluded, 'unmappedRows': unmapped}
