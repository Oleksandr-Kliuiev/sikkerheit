"""Private files and fixed targets of the company storage: the time-boxed pilot plans and permanent operation."""
from datetime import datetime, timezone, timedelta
import json
import os
from pathlib import Path
import re
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/company-storage-pilot-20261022'
ACCOUNT = '926804199556'
AWS_BUCKET = 'sikkerheit-company-pilot-journal-20261022-926804199556'
B2_BUCKET = 'sikkerheit-test-backup-20261018'
B2_ID = 'd2130a7ba86b520ba8130118'
PREFIX = 'company-m365-pilot-20261022/'
EXTENSION = WORK / 'extension/pilot-plan.json'
PERMANENT = WORK / 'permanent/pilot-plan.json'
PERMANENT_FORMAT = 'sikkerheit-company-storage-permanent-v1'
MAX_ACCOUNT_BYTES = 8_000_000_000
MIN_UPLOAD_RESERVE_BYTES = 256_000_000
# Owner decision 2026-11-08. 6 GB leaves 1.74 GB of the usable 7.744 GB for other data and for pruning, and is about
# 5.5 years at the observed 3 MB/day including releases. Reasoning: docs/dev/vps-permanent-operation.md.
PERMANENT_MAX_REPOSITORY_BYTES = 6_000_000_000
# A single backup must fit the 256 MB upload reserve with room left for restic metadata.
PERMANENT_MAX_PAYLOAD_BYTES = 192_000_000


HEARTBEAT_FILE = 'backup-credentials/heartbeat.json'
HEARTBEAT_URL = re.compile(r'https://hc-ping\.com/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')


def heartbeat(root, check, ok=True, reason=None):
    """Tell healthchecks.io that a job ran (checks: backup, watch, notice). Optional and best effort: a missing file or a
    failed ping never affects the job. Only a code leaves the server, never customer data."""
    try:
        path = Path(root) / HEARTBEAT_FILE
        info = path.stat()
        if info.st_mode & 0o077 or info.st_size > 4096:
            return False
        url = json.loads(path.read_text()).get(check)
        if not isinstance(url, str) or not HEARTBEAT_URL.fullmatch(url):
            return False
        body = re.sub(r'[^a-z0-9_.-]', '_', (reason or '').lower())[:200].encode() or None
        request = urllib.request.Request(url + ('' if ok else '/fail'), data=body, method='POST',
                                         headers={'User-Agent': 'sikkerheit-heartbeat/1'})
        with urllib.request.urlopen(request, timeout=10) as response:
            return 200 <= response.status < 300
    except Exception:
        return False


def private_write(path, value):
    path = Path(path)
    if path.is_symlink() or any(p.is_symlink() for p in path.parents):
        raise ValueError('symlink_refused')
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as out:
        json.dump(value, out, indent=2)
        out.write('\n')
        out.flush()
        os.fsync(out.fileno())


def private_json(path):
    path = Path(path)
    info = path.stat()
    if path.is_symlink() or info.st_mode & 0o077 or info.st_uid != os.getuid() or info.st_size > 1024 * 1024:
        raise ValueError('private_file_required')
    return json.loads(path.read_text())


def timestamp(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def plan():
    path = WORK / 'pilot-plan.json'
    if not path.exists():
        now = datetime.now(timezone.utc).replace(microsecond=0)
        private_write(path, {'format': 'sikkerheit-company-storage-v1', 'startsAt': now.isoformat(),
                            'endsAt': (now + timedelta(days=14)).isoformat(),
                            'recoveryUntil': (now + timedelta(days=70)).isoformat(),
                            'accountId': ACCOUNT, 'journalBucket': AWS_BUCKET, 'region': 'eu-north-1',
                            'backupBucket': B2_BUCKET, 'backupPrefix': PREFIX,
                            'maxAccountBytes': 8_000_000_000, 'uploadReserveBytes': 256_000_000,
                            'maxPayloadBytes': 64_000_000, 'maxActiveRepositoryBytes': 128_000_000})
    value = private_json(path)
    if (value['accountId'] != ACCOUNT or value['journalBucket'] != AWS_BUCKET
            or value['backupBucket'] != B2_BUCKET or value['backupPrefix'] != PREFIX
            or timestamp(value['endsAt']) - timestamp(value['startsAt']) != timedelta(days=14)):
        raise ValueError('pilot_plan_mismatch')
    if EXTENSION.exists():
        value = extended_plan(value, private_json(EXTENSION))
    if PERMANENT.exists():
        value = permanent_plan(value, private_json(PERMANENT))
    return value


def extended_plan(original, extended):
    """Owner-approved 2026-11-01 extension: same plan, 70-day write window, longer recovery tail."""
    unchanged = ('endsAt', 'recoveryUntil', 'extension')
    if ({k: v for k, v in extended.items() if k not in unchanged} != {k: v for k, v in original.items() if k not in unchanged}
            or timestamp(extended['endsAt']) - timestamp(original['startsAt']) != timedelta(days=70)
            or timestamp(extended['recoveryUntil']) <= timestamp(extended['endsAt'])
            or extended.get('extension', {}).get('approvedBy') != 'owner'):
        raise ValueError('pilot_extension_mismatch')
    return extended


def is_permanent(settings):
    return settings.get('permanent') is True


def permanent_settings_valid(value):
    """Exact identity and bounded limits of a permanent plan; there is no date of any kind in it."""
    approval = value.get('approval') if isinstance(value.get('approval'), dict) else {}
    reserve, payload, repository = (value.get('uploadReserveBytes'), value.get('maxPayloadBytes'),
                                    value.get('maxActiveRepositoryBytes'))
    return (value.get('format') == PERMANENT_FORMAT and is_permanent(value)
            and not {'endsAt', 'recoveryUntil', 'extension'} & set(value)
            and value.get('accountId') == ACCOUNT and value.get('journalBucket') == AWS_BUCKET
            and value.get('region') == 'eu-north-1' and value.get('backupBucket') == B2_BUCKET
            and value.get('backupPrefix') == PREFIX and value.get('maxAccountBytes') == MAX_ACCOUNT_BYTES
            and type(reserve) is int and reserve >= MIN_UPLOAD_RESERVE_BYTES
            and type(payload) is int and 0 < payload <= min(reserve, PERMANENT_MAX_PAYLOAD_BYTES)
            and type(repository) is int and 0 < repository <= PERMANENT_MAX_REPOSITORY_BYTES
            and approval.get('approvedBy') == 'owner')


def permanent_plan(previous, value):
    """Owner decision 2026-11-08: same targets and account limits as the plan it replaces, no end date."""
    fixed = ('startsAt', 'accountId', 'journalBucket', 'region', 'backupBucket', 'backupPrefix',
             'maxAccountBytes', 'uploadReserveBytes')
    if not permanent_settings_valid(value) or any(value.get(k) != previous.get(k) for k in fixed):
        raise ValueError('permanent_plan_mismatch')
    return value


def credential_usable(key, now):
    """A dated key must still be valid; only a key recorded as permanent may have no expiry."""
    expires = key.get('expiresAt')
    if key.get('permanent') is True:
        return expires is None
    return bool(expires) and timestamp(expires) > now
