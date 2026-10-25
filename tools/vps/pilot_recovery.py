"""Independent, bounded download of the company pilot repository and offline authenticated restore."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from archive import extract
from b2_lab_s3 import Client, xml, value
from pilot_b2 import authorize, check_child
from pilot_common import WORK, ROOT, PREFIX, B2_BUCKET, AWS_BUCKET, private_json, private_write

RESTIC_SHA256 = '20d4142678d0d95ec11a4759def1b73fd9190abc9ca19e4b62d067c0b387e639'
IMAGE = 'sha256:d278be1d65b94496ab221d20292369de8f615b17244763c7565f5a5dc099a1ac'
LAYOUT = r'config|(?:keys|index|snapshots)/[a-f0-9]{64}|data/[a-f0-9]{2}/[a-f0-9]{64}'
RECOVERY = WORK / 'recovery'
LAB_LABEL = 'sikkerheit.recovery=company-pilot'


def write(path, data):
    if path.is_symlink() or any(p.is_symlink() for p in path.parents):
        raise ValueError('symlink_refused')
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def material():
    # The dedicated installation password is deliberately outside its own backup.
    # Escrow it on the owner's Mac; never copy the unrelated lab password.
    target = RECOVERY / 'material'
    if target.exists():
        raise ValueError('material_already_exists')
    target.mkdir(mode=0o700, parents=True)
    command = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'vardahei-vps',
               'cat /srv/sikkerheit-test/backup-credentials/password']
    result = subprocess.run(command, capture_output=True, check=True, timeout=30)
    if not 16 <= len(result.stdout) <= 1024:
        raise ValueError('password_length_refused')
    write(target / 'password', result.stdout)
    binary = ROOT / '.dev/b2-20261018/independent-material/restic-linux-amd64'
    data = binary.read_bytes()
    if hashlib.sha256(data).hexdigest() != RESTIC_SHA256:
        raise ValueError('restic_binary_mismatch')
    write(target / 'restic-linux-amd64', data)
    os.chmod(target / 'restic-linux-amd64', 0o700)
    return {'independentPasswordEscrowed': True, 'resticBinaryPinned': True, 'secretsPrinted': False}


def download(snapshot):
    if not re.fullmatch('[a-f0-9]{64}', snapshot):
        raise ValueError('exact_snapshot_required')
    key = private_json(WORK / 'b2/recovery.json')
    check_child(authorize(key), 'recovery')
    if key['bucket'] != B2_BUCKET or key['prefix'] != PREFIX:
        raise ValueError('wrong_scope')
    client = Client(key['keyId'], key['applicationKey'])
    status, _, data = client.request('GET', query={'versions': '', 'prefix': PREFIX, 'max-keys': '1000'}, maximum=256 * 1024)
    if status != 200:
        raise ValueError('version_inventory_failed')
    document = xml(data)
    if value(document, 'IsTruncated') != 'false':
        raise ValueError('inventory_exceeds_reviewed_bounds')
    files = []
    for item in document:
        if item.tag.rsplit('}', 1)[-1] != 'Version' or value(item, 'IsLatest') != 'true':
            continue
        name, version = value(item, 'Key'), value(item, 'VersionId')
        relative = name[len(PREFIX):]
        size = int(value(item, 'Size'))
        if (not name.startswith(PREFIX) or not re.fullmatch(LAYOUT, relative)
                or not re.fullmatch('[A-Za-z0-9_-]{1,512}', version) or not 0 <= size <= 16 * 1024 * 1024):
            raise ValueError('unexpected_repository_file_or_active_lock')
        files.append({'relative': relative, 'version': version, 'size': size})
    names = [f['relative'] for f in files]
    snapshots = {n.split('/')[1] for n in names if n.startswith('snapshots/')}
    if (not 1 <= len(files) <= 128 or len(set(names)) != len(names) or 'config' not in names
            or snapshot not in snapshots
            or sum(f['size'] for f in files) > 128 * 1024 * 1024):
        raise ValueError('incomplete_or_oversized_repository')
    repository = RECOVERY / 'repository'
    repository.mkdir(mode=0o700)  # Never overwrite an earlier download.
    for item in files:
        status, _, content = client.request('GET', PREFIX + item['relative'], {'versionId': item['version']},
                                            maximum=16 * 1024 * 1024)
        if status != 200 or len(content) != item['size']:
            raise ValueError('pinned_version_unavailable')
        item['sha256'] = hashlib.sha256(content).hexdigest()
        write(repository / item['relative'], content)
    manifest = {'format': 'sikkerheit-company-pilot-recovery-v1', 'bucket': B2_BUCKET, 'prefix': PREFIX,
                'snapshotId': snapshot, 'snapshotIds': sorted(snapshots), 'files': files,
                'recoveryReadOnlyScopeVerified': True, 'cloudWrites': False}
    private_write(RECOVERY / 'repository-manifest.json', manifest)
    return {'versionPinnedFiles': len(files), 'downloadedBytes': sum(f['size'] for f in files), 'cloudWrites': False}


def offline():
    manifest = private_json(RECOVERY / 'repository-manifest.json')
    material = RECOVERY / 'material'
    for name in ('password', 'restic-linux-amd64'):
        path = material / name
        if path.is_symlink() or path.stat().st_mode & 0o077 or path.stat().st_uid != os.getuid():
            raise ValueError('unsafe_material')
    if hashlib.sha256((material / 'restic-linux-amd64').read_bytes()).hexdigest() != RESTIC_SHA256:
        raise ValueError('restic_binary_mismatch')
    for item in manifest['files']:
        path = RECOVERY / 'repository' / item['relative']
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != item['sha256']:
            raise ValueError('repository_changed')
    work = RECOVERY / 'offline-work'
    work.mkdir(mode=0o700)
    command = ['/usr/local/bin/docker', 'run', '--rm', '--label', LAB_LABEL, '--pull=never', '--platform=linux/amd64', '--network=none',
               '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--memory=512m', '--cpus=1',
               '--user', str(os.getuid()) + ':' + str(os.getgid()), '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m',
               '--mount', 'type=bind,src=' + str(material) + ',dst=/material,readonly',
               '--mount', 'type=bind,src=' + str(RECOVERY / 'repository') + ',dst=/repo',
               '--mount', 'type=bind,src=' + str(work) + ',dst=/work',
               '-e', 'RESTIC_PASSWORD_FILE=/material/password', '-e', 'RESTIC_REPOSITORY=/repo',
               '-e', 'RESTIC_CACHE_DIR=/work/cache', '-e', 'GOMAXPROCS=1',
               '--entrypoint=/material/restic-linux-amd64', IMAGE]
    phases = []
    def run(phase, args, output=subprocess.PIPE):
        result = subprocess.run([*command, *args], stdout=output, stderr=subprocess.PIPE, timeout=180, check=False)
        phases.append({'phase': phase, 'exitCode': result.returncode})
        if result.returncode:
            raise ValueError('offline_restic_failed_' + phase)
        return result.stdout
    report = {'independentRestorePassed': False, 'snapshotId': manifest['snapshotId'], 'networkDisabled': True,
              'vpsUsedDuringDownloadOrRestore': False, 'recoveryReadOnlyScopeVerified': True, 'steps': phases,
              'm365DataPresent': None, 'databaseContentsInspected': False, 'fullDatabaseReplayQualified': False}
    try:
        if not run('version', ['version']).startswith(b'restic 0.19.1 '):
            raise ValueError('restic_version_mismatch')
        run('full_repository_integrity', ['check', '--read-data'])
        snapshots = json.loads(run('exact_snapshot', ['snapshots', '--json']))
        if {s['id'] for s in snapshots} != set(manifest.get('snapshotIds', [manifest['snapshotId']])):
            raise ValueError('snapshot_mismatch')
        archive = work / 'snapshot.tar'
        with archive.open('xb') as output:
            os.chmod(archive, 0o600)
            run('dump_authenticated_archive', ['dump', manifest['snapshotId'], 'sikkerheit.tar'], output)
        if archive.stat().st_size > 64_000_000:
            raise ValueError('archive_size_refused')
        metadata = extract(archive, work / 'restored')
        config = private_json(work / 'restored/config/appsettings.vps.json')
        if config['SecurityLog']['S3']['Bucket'] != AWS_BUCKET or config['Jobs']['Enabled'] is not False:
            raise ValueError('restored_config_mismatch')
        run('no_remaining_locks', ['list', 'locks'])
        if list((RECOVERY / 'repository/locks').glob('*')):
            raise ValueError('locks_remain')
        report.update(independentRestorePassed=True, payloadManifestVerified=True,
                      restoredFiles=len(metadata['files']), restoreSince=metadata['restoreSince'])
    finally:
        private_write(RECOVERY / 'offline-result.json', report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['material', 'download', 'offline'])
    parser.add_argument('--snapshot')
    parser.add_argument('--target', type=Path, default=RECOVERY,
                        help='New private recovery root; existing evidence is never overwritten')
    args = parser.parse_args()
    RECOVERY = args.target.absolute()
    os.umask(0o077)
    try:
        result = material() if args.mode == 'material' else download(args.snapshot) if args.mode == 'download' else offline()
        print(json.dumps(result))
    except Exception as error:
        print(json.dumps({'stopped': True, 'errorType': type(error).__name__,
                          'reason': str(error) if isinstance(error, ValueError) else 'operation_failed'}))
        raise SystemExit(1)
