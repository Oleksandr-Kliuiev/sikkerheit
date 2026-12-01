"""Recover only real encrypted cache specimens from a pinned older snapshot; never authenticate with them."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import shutil


def prepare(material, runtime):
    work, root = material.WORK, material.ROOT
    old = root / '.dev/company-candidate04-fresh-restore-20261022/recovery'
    manifest = json.loads((old / 'repository-manifest.json').read_text())
    snapshot = '0ac078f6302d547150d63502ec4f5bdac949feebcda0a051edde042c2f2dbe10'
    assert manifest['snapshotId'] == snapshot
    for item in manifest['files']:
        path = old / 'repository' / item['relative']
        assert not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest() == item['sha256']
    target = work / 'historical-cache-material'
    target.mkdir(mode=0o700)
    def restic(*args, phase, output=None):
        command = [material.DOCKER, 'run', '--rm', '--pull=never', '--label', 'sikkerheit.restore=' + material.PROJECT,
            '--platform=linux/amd64', '--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
            '--memory=512m', '--cpus=1', '--user', str(os.getuid()) + ':' + str(os.getgid()),
            '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m', '--mount',
            'type=bind,src=' + str(material.RECOVERY / 'material') + ',dst=/material,readonly', '--mount',
            'type=bind,src=' + str(old / 'repository') + ',dst=/repo,readonly',
            '-e', 'RESTIC_PASSWORD_FILE=/material/password', '-e', 'RESTIC_REPOSITORY=/repo',
            '-e', 'RESTIC_CACHE_DIR=/tmp/cache', '-e', 'GOMAXPROCS=1',
            '--entrypoint=/material/restic-linux-amd64', material.IMAGE, '--no-lock', *args]
        if output is None:
            return material.command(command, phase, timeout=180)
        with output.open('xb') as out:
            result = subprocess.run(command, stdout=out, stderr=subprocess.PIPE, timeout=180)
        if result.returncode: raise ValueError('historical_authenticated_dump_failed')
    restic('check', '--read-data', phase='historical-restic-check')
    archive = target / 'snapshot.tar'
    restic('dump', snapshot, 'sikkerheit.tar', phase='historical-restic-dump', output=archive)
    from archive import extract
    metadata = extract(archive, target / 'payload')
    dump = target / 'payload/database.dump'
    result = runtime.docker('run', '--rm', '--pull=never', '--network=none', '--read-only',
        '--user', str(os.getuid()) + ':' + str(os.getgid()), '--cap-drop=ALL', '--security-opt=no-new-privileges',
        '--mount', 'type=bind,src=' + str(dump) + ',dst=/database.dump,readonly',
        '--entrypoint=pg_restore', material.PG_IMAGE, '--data-only', '--table=staff_session', '--file=-', '/database.dump',
        phase='historical-encrypted-cache-read')
    text = result.stdout.decode()
    columns, caches = None, []
    for line in text.splitlines():
        if line.startswith('COPY public.staff_session ('):
            columns = line.split('(', 1)[1].split(')', 1)[0].split(', ')
            continue
        if columns is None: continue
        if line == r'\.':
            columns = None
            continue
        cells = line.split('\t')
        assert len(cells) == len(columns)
        encoded = cells[columns.index('token_cache')]
        if encoded == r'\N': continue
        assert re.fullmatch(r'\\+x[0-9a-f]+', encoded)
        blob = bytes.fromhex(encoded.lstrip('\\')[1:])
        caches.append(base64.b64encode(blob).decode())
    if not caches: raise ValueError('historical_snapshot_has_no_real_cache')
    fixture = work / 'historical-token-cache.json'
    with fixture.open('x') as out:
        json.dump({'sourceSnapshotId': snapshot, 'encryptedCaches': caches}, out)
    # Ciphertext only; parent directory stays 0700, read-only bind is for the unprivileged lab probe.
    fixture.chmod(0o444)
    document = json.loads(runtime.COMPOSE.read_text())
    probe = document['services']['probe']
    probe['environment']['SIKKERHEIT_LAB_CACHE_FIXTURE'] = '/app/historical-token-cache.json'
    probe['volumes'].append(runtime.bind(fixture, '/app/historical-token-cache.json'))
    runtime.COMPOSE.write_text(json.dumps(document, indent=2))
    material.save('historical-cache-provenance', {'sourceSnapshotId': snapshot,
        'sourceRestoreSince': metadata['restoreSince'], 'pinnedRepositoryVerifiedOffline': True,
        'authenticatedManifestVerified': True, 'encryptedSpecimens': len(caches),
        'freshSnapshotContainsNoCache': True, 'tokensUsedForAuthentication': False,
        'freshKeysUsedForHistoricalCiphertext': True, 'cloudWrites': False})
    # COPY output contains session identifiers. Retain provenance and ciphertext only.
    (work / 'historical-encrypted-cache-read.stdout.private').unlink()
    shutil.rmtree(target)
    print(json.dumps({'historicalEncryptedCacheSpecimens': len(caches), 'freshSnapshotCacheCount': 0,
                      'authenticatedHistoricalSource': snapshot, 'microsoftRequests': False}))
