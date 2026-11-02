"""Private files and fixed targets for the explicitly approved 14-day company pilot."""
from datetime import datetime, timezone, timedelta
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/company-storage-pilot-20261022'
ACCOUNT = '926804199556'
AWS_BUCKET = 'sikkerheit-company-pilot-journal-20261022-926804199556'
B2_BUCKET = 'sikkerheit-test-backup-20261018'
B2_ID = 'd2130a7ba86b520ba8130118'
PREFIX = 'company-m365-pilot-20261022/'
EXTENSION = WORK / 'extension/pilot-plan.json'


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
        return extended_plan(value, private_json(EXTENSION))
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
