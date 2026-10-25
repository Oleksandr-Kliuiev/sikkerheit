"""Closed local configuration and private files for the Acronis read-only exporter."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit
import uuid

MAX_BYTES = 8 * 1024 * 1024
REFERENCE = re.compile(r'^[A-Za-z0-9_.:-]{1,120}$')
SCOPES = ('urn:acronis.com::task_manager::viewer', 'urn:acronis.com::resource_management::read')
M365_BACKUP_TYPES = {'usermailboxbackup', 'spbackup', 'odbackup', 'gsbackupgmail', 'gsbackupgdrive'}
M365_RESTORE_TYPES = {'usermailboxrestore', 'sprestore', 'odrestore', 'gsrestoregmail', 'gsrestoregdrive'}


class ReadFailure(Exception):
    """Only fixed, non-sensitive error codes may be passed to this exception."""


def closed(value, fields):
    if not isinstance(value, dict) or set(value) != set(fields.split()):
        raise ReadFailure('invalid_object_fields')


def guid(value):
    try:
        parsed = uuid.UUID(value) if isinstance(value, str) else None
        if parsed is None or parsed.int == 0 or str(parsed) != value.lower():
            raise ValueError()
        return str(parsed)
    except (ValueError, AttributeError):
        raise ReadFailure('invalid_uuid') from None


def reference(value):
    if not isinstance(value, str) or not REFERENCE.fullmatch(value):
        raise ReadFailure('invalid_reference')
    return value


def timestamp(value):
    # Task Manager emits RFC3339 with up to nanosecond precision. Floor to microseconds.
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z', value):
        raise ReadFailure('invalid_utc_time')
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise ReadFailure('invalid_utc_time') from None


def utc(value):
    return value.astimezone(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReadFailure('duplicate_json_key')
        result[key] = value
    return result


def parse_json(data):
    def invalid(_):
        raise ReadFailure('invalid_json_constant')
    try:
        return json.loads(data, object_pairs_hook=unique_pairs, parse_constant=invalid)
    except (ValueError, UnicodeError):
        raise ReadFailure('invalid_json') from None


def no_links(path):
    if os.name != 'posix':
        raise ReadFailure('posix_private_files_required')
    for part in (path, *path.parents):
        if part.is_symlink():
            raise ReadFailure('symlink_path')


def private_parent(path):
    path = Path(path).absolute()
    no_links(path)
    parent = path.parent.stat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise ReadFailure('output_parent_not_private')
    if path.exists():
        raise ReadFailure('output_exists')
    return path


def private_json(path):
    path = Path(path).absolute()
    no_links(path)
    parent = path.parent.stat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise ReadFailure('input_parent_not_private')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > MAX_BYTES:
            raise ReadFailure('unsafe_private_file')
        body = stream.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise ReadFailure('input_limit')
    return parse_json(body)


def save_new(path, value):
    path = private_parent(path)
    content = (json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False) + '\n').encode()
    if len(content) > MAX_BYTES:
        raise ReadFailure('output_limit')
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def validate_config(value):
    closed(value, 'schemaVersion enabled readOnlyAccessConfirmed mappingConfirmed dataCenterUrl organizationId ateraCustomerId '
           'acronisTenantId acronisLegacyTenantId workloads')
    if value['schemaVersion'] != 'acronis-readonly-config-v1' or type(value['enabled']) is not bool \
            or type(value['readOnlyAccessConfirmed']) is not bool or type(value['mappingConfirmed']) is not bool:
        raise ReadFailure('invalid_config_version_or_flags')
    value = dict(value)
    value['organizationId'] = guid(value['organizationId'])
    value['acronisTenantId'] = guid(value['acronisTenantId'])
    for key in ('ateraCustomerId', 'acronisLegacyTenantId'):
        if key == 'acronisLegacyTenantId' and value[key] is None:
            continue
        if not isinstance(value[key], str) or not re.fullmatch(r'[1-9][0-9]{0,19}', value[key]):
            raise ReadFailure('invalid_customer_mapping')
    url = urlsplit(value['dataCenterUrl'])
    if url.scheme != 'https' or not url.netloc or url.netloc != url.hostname or url.path not in ('', '/') \
            or url.query or url.fragment or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:acronis\.com|acronis\.cloud)', url.netloc):
        raise ReadFailure('untrusted_datacenter_url')
    value['dataCenterUrl'] = 'https://' + url.netloc
    workloads = value['workloads']
    if not isinstance(workloads, list) or not 1 <= len(workloads) <= 2000:
        raise ReadFailure('invalid_workload_count')
    seen_ids, seen_resources, seen_tests = set(), set(), set()
    for row in workloads:
        closed(row, 'id resourceId backupTaskTypes restoreTests')
        for key, seen in (('id', seen_ids), ('resourceId', seen_resources)):
            identity = reference(row[key]).casefold()
            if identity in seen:
                raise ReadFailure('duplicate_workload_mapping')
            seen.add(identity)
        types = row['backupTaskTypes']
        if not isinstance(types, list) or not 1 <= len(types) <= 20 or len({reference(t).casefold() for t in types}) != len(types):
            raise ReadFailure('invalid_backup_task_types')
        if any(t.casefold() in M365_RESTORE_TYPES for t in types):
            raise ReadFailure('restore_type_in_backup_mapping')
        if not isinstance(row['restoreTests'], list) or len(row['restoreTests']) > 20:
            raise ReadFailure('restore_test_limit')
        for proof in row['restoreTests']:
            closed(proof, 'taskId taskType verifiedAt verificationResult')
            if not isinstance(proof['taskId'], str) or not re.fullmatch(r'[1-9][0-9]{0,19}', proof['taskId']) \
                    or proof['taskId'] in seen_tests or reference(proof['taskType']).casefold() in {t.casefold() for t in types} \
                    or proof['verificationResult'] not in ('success', 'failed'):
                raise ReadFailure('invalid_restore_proof')
            timestamp(proof['verifiedAt'])
            seen_tests.add(proof['taskId'])
    backup_types = M365_BACKUP_TYPES | {t.casefold() for row in workloads for t in row['backupTaskTypes']}
    if any(proof['taskType'].casefold() in backup_types for row in workloads for proof in row['restoreTests']):
        raise ReadFailure('backup_type_in_restore_proof')
    return value
