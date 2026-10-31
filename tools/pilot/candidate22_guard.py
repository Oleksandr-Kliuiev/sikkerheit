"""Pure validation for a proposed test deployment; performs no I/O or deployment."""
from copy import deepcopy
import hashlib
import json
import re

OLD = 'sha256:f157f9ee0294d05ce39add176679a5735e9570d8ba7bb447b53d5da2a1a243df'
NEW = 'sha256:2bfa4f61a0b973f62ed5015da55b45fd9a497386d049735e4380434a4d6420af'
FLAG = 'BrowserVersion__Enabled'
BASE_MANIFEST_SHA256 = '42824f63d0cd27389c032c94c6d374b5256537bc644b767d797ea4d16f6f221b'
MIGRATION_PREFIX = 'src/Sikkerheit.Host/Data/Migrations/'


def trusted_migrations(manifest_bytes):
    """Derive the fixed migration inventory from the pinned candidate16 source manifest."""
    if not isinstance(manifest_bytes, bytes) or hashlib.sha256(manifest_bytes).hexdigest() != BASE_MANIFEST_SHA256:
        raise ValueError('Untrusted source manifest')
    try:
        manifest = json.loads(manifest_bytes)
        rows = sorted((row for row in manifest['files'] if row['path'].startswith(MIGRATION_PREFIX)
                       and row['path'].endswith('.sql')), key=lambda row: row['path'])
        return [{'name': row['path'][len(MIGRATION_PREFIX):], 'sha256': row['sha256']} for row in rows]
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError('Invalid source manifest') from error


def verify_migration_files(expected_migrations, sql_files):
    """Compare ordered DB migration identities to caller-supplied candidate SQL bytes."""
    if not isinstance(expected_migrations, list) or len(expected_migrations) != 13 or not isinstance(sql_files, dict):
        raise ValueError('Invalid migration inventory')
    names = []
    for number, item in enumerate(expected_migrations, start=1):
        if not isinstance(item, dict) or set(item) != {'name', 'sha256'}:
            raise ValueError('Invalid migration entry')
        name, digest = item['name'], item['sha256']
        if (not isinstance(name, str) or not re.fullmatch(rf'{number:04}_[a-z0-9_]+\.sql', name)
                or not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)):
            raise ValueError('Invalid migration identity')
        content = sql_files.get(name)
        if not isinstance(content, bytes) or hashlib.sha256(content).hexdigest() != digest:
            raise ValueError('Migration SQL hash mismatch')
        names.append(name)
    if names[-1] != '0013_finding_atera_link.sql' or set(names) != set(sql_files):
        raise ValueError('Unexpected candidate SQL inventory')


def proposed_config(before, image):
    """Allow only app/migrate image changes and an explicit app vendor-refresh opt-out."""
    if image != NEW or not isinstance(before, dict):
        raise ValueError('Unexpected candidate image or configuration')
    result = deepcopy(before)
    try:
        services = result['services']
        app, migrate = services['app'], services['migrate']
        environment = app['environment']
        if not isinstance(environment, dict):
            raise ValueError('Expected normalized Compose environment')
        app['image'] = image
        migrate['image'] = image
        environment[FLAG] = 'false'
    except (KeyError, TypeError) as error:
        raise ValueError('Incomplete normalized Compose configuration') from error
    return result


def verify_transition(before, after, old_image, new_image, manifest_bytes, migrations_before, migrations_after, sql_files,
                      compose_image_ids):
    """Reject drift; both state snapshots must come from independent authoritative reads."""
    if old_image != OLD or new_image != NEW:
        raise ValueError('Image identity mismatch')
    # Compose may use tags, so the caller must independently resolve each exact pre-change
    # reference to an image ID; the running app ID alone cannot identify the migrate image.
    try:
        services = before['services']
        references = {name: services[name]['image'] for name in ('app', 'migrate')}
        if (not isinstance(compose_image_ids, dict) or set(compose_image_ids) != set(references)
                or any(not isinstance(ref, str) or not ref for ref in references.values())
                or any(compose_image_ids[name] != {'reference': ref, 'id': OLD}
                       for name, ref in references.items())):
            raise ValueError('Compose image identities do not match the reviewed source')
    except (KeyError, TypeError) as error:
        raise ValueError('Missing Compose image identities') from error
    expected_migrations = trusted_migrations(manifest_bytes)
    verify_migration_files(expected_migrations, sql_files)
    if (not isinstance(expected_migrations, list) or len(expected_migrations) != 13
            or not all(isinstance(entry, dict) for entry in expected_migrations)
            or expected_migrations[-1].get('name') != '0013_finding_atera_link.sql'
            or expected_migrations != migrations_before or expected_migrations != migrations_after):
        raise ValueError('Migration history changed or does not match expected count')
    if proposed_config(before, new_image) != after:
        raise ValueError('Compose changes exceed reviewed image and vendor opt-out')
