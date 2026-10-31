"""Byte integrity and freshness for an immutable Trivy v2 cache; no claim of a signed database publisher."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re

from prepare import require, sha
from reports import decode

PROVIDER = 'ghcr.io/aquasecurity/trivy-db:2'
FILES = {'db/trivy.db', 'db/metadata.json'}


def moment(value):
    require(isinstance(value, str) and len(value) <= 40, 'invalid_database_time')
    try: parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError: require(False, 'invalid_database_time')
    require(parsed.tzinfo is not None and parsed.utcoffset() == timedelta(0), 'utc_database_time_required')
    return parsed


def metadata(cache, now=None, max_age_hours=36):
    now = now or datetime.now(timezone.utc)
    require(type(max_age_hours) is int and 1 <= max_age_hours <= 36, 'database_age_policy')
    path = cache/'db/metadata.json'
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 4096, 'database_metadata_bounds')
    value = decode(path.read_bytes())
    require(isinstance(value, dict) and set(value) == {'Version', 'UpdatedAt', 'NextUpdate', 'DownloadedAt'}
        and type(value['Version']) is int and value['Version'] == 2, 'unsupported_database_metadata')
    updated, next_update, downloaded = (moment(value[key]) for key in ('UpdatedAt', 'NextUpdate', 'DownloadedAt'))
    require(updated <= downloaded + timedelta(minutes=5) and downloaded <= now + timedelta(minutes=5)
        and updated <= now + timedelta(minutes=5) and next_update > updated, 'inconsistent_database_clock')
    require(now - updated <= timedelta(hours=max_age_hours) and now - downloaded <= timedelta(hours=max_age_hours)
        and now <= next_update, 'stale_database')
    return value


def regular_cache(cache, *, ready):
    require(cache.is_dir() and not cache.is_symlink(), 'regular_cache_required')
    children = list(cache.rglob('*')); require(not any(path.is_symlink() for path in children), 'cache_symlink_refused')
    require(all(path.is_file() or path.is_dir() for path in children)
        and {path.relative_to(cache).as_posix() for path in children if path.is_dir()} == {'db'}, 'unexpected_cache_objects')
    names = {path.relative_to(cache).as_posix() for path in children if path.is_file()}
    require(names == FILES | ({'snapshot.json'} if ready else set()), 'unexpected_cache_files')
    binary = cache/'db/trivy.db'
    require(1024*1024 <= binary.stat().st_size <= 4*1024**3, 'database_file_bounds')


def freeze(cache, image, source_lock_sha256, *, now=None):
    regular_cache(cache, ready=False)
    require(re.fullmatch('sha256:[a-f0-9]{64}', image) and re.fullmatch('[a-f0-9]{64}', source_lock_sha256), 'database_source_binding')
    meta = metadata(cache, now)
    value = {'schemaVersion': 'sikkerheit-ci-database-snapshot-v1', 'provider': PROVIDER, 'image': image,
        'sourceLockSha256': source_lock_sha256, 'metadata': meta, 'files': {name: sha(cache/name) for name in sorted(FILES)},
        'assurance': 'public_oci_download_and_local_byte_integrity', 'publisherAttested': False}
    with (cache/'snapshot.json').open('x') as stream: json.dump(value, stream, indent=2); stream.write('\n')
    (cache/'snapshot.json').chmod(0o600)
    return value


def read(cache, image, source_lock_sha256, *, now=None):
    regular_cache(cache, ready=True)
    path = cache/'snapshot.json'; require(0 < path.stat().st_size <= 16384, 'database_snapshot_bounds')
    value = decode(path.read_bytes())
    require(isinstance(value, dict) and set(value) == {'schemaVersion', 'provider', 'image', 'sourceLockSha256',
        'metadata', 'files', 'assurance', 'publisherAttested'} and value['schemaVersion'] == 'sikkerheit-ci-database-snapshot-v1'
        and value['provider'] == PROVIDER and value['image'] == image and value['sourceLockSha256'] == source_lock_sha256
        and value['publisherAttested'] is False and value['assurance'] == 'public_oci_download_and_local_byte_integrity', 'database_snapshot_binding')
    require(value['metadata'] == metadata(cache, now), 'database_metadata_changed')
    require(isinstance(value['files'], dict) and set(value['files']) == FILES, 'database_file_binding')
    for name in FILES: require(value['files'][name] == sha(cache/name), 'database_bytes_changed')
    return value
