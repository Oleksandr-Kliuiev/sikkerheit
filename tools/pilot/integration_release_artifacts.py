"""Pinned archive graph and private backup handling, without Docker or networking."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import tarfile

from integration_release_guards import need
from integration_release_io import private_file, write_new


def file_sha(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def image_graph(path, identity):
    need(file_sha(path) == identity['imageArchiveSha256'], 'image_archive_pin_mismatch')
    with tarfile.open(path) as archive:
        items = archive.getmembers(); names = [x.name.rstrip('/') for x in items]
        need(len(names) <= 128 and len(names) == len(set(names)), 'bounded_unique_oci_inventory_required')
        for item in items:
            p = PurePosixPath(item.name)
            need(not p.is_absolute() and '..' not in p.parts and '\\' not in item.name
                 and (item.isfile() or item.isdir()), 'unsafe_image_archive_member')
        def read(name, maximum=1024 * 1024):
            member = archive.getmember(name)
            need(member.isfile() and member.size <= maximum, 'bounded_oci_json_required')
            return archive.extractfile(member).read()
        index = json.loads(read('index.json'))
        need(index['schemaVersion'] == 2 and len(index['manifests']) == 1, 'single_oci_image_required')
        descriptor = index['manifests'][0]
        need(descriptor['digest'] == identity['candidateManifestId'], 'oci_manifest_identity_mismatch')
        manifest_path = 'blobs/sha256/' + descriptor['digest'].split(':')[1]
        raw = read(manifest_path)
        need('sha256:' + hashlib.sha256(raw).hexdigest() == descriptor['digest'], 'oci_manifest_blob_hash_mismatch')
        manifest = json.loads(raw); config_id = manifest['config']['digest']
        need(config_id == identity['candidateConfigId'], 'oci_config_identity_mismatch')
        config_path = 'blobs/sha256/' + config_id.split(':')[1]; raw = read(config_path)
        need('sha256:' + hashlib.sha256(raw).hexdigest() == config_id, 'oci_config_blob_hash_mismatch')
        config = json.loads(raw)
        need(config['architecture'] == 'amd64' and config['os'] == 'linux', 'linux_amd64_image_required')
        need(config['config'].get('Volumes') in (None, {}), 'implicit_image_volumes_refused')
        allowed = {'index.json', 'manifest.json', 'oci-layout', manifest_path, config_path, 'blobs', 'blobs/sha256'}
        layer_paths = []
        for layer in manifest['layers']:
            name = 'blobs/sha256/' + layer['digest'].split(':')[1]; member = archive.getmember(name)
            need(member.isfile() and member.size == layer['size'] and member.size <= 512 * 1024 * 1024, 'bounded_layer_required')
            hashed = hashlib.sha256()
            with archive.extractfile(member) as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b''): hashed.update(block)
            need('sha256:' + hashed.hexdigest() == layer['digest'], 'oci_layer_hash_mismatch')
            allowed.add(name); layer_paths.append(name)
        need(set(names) == allowed, 'unexpected_oci_members_refused')
        legacy = json.loads(read('manifest.json'))
        need(len(legacy) == 1 and legacy[0]['Config'] == config_path and legacy[0]['Layers'] == layer_paths
             and legacy[0].get('RepoTags') in (None, []), 'tagged_or_extra_docker_save_image_refused')
        need(json.loads(read('oci-layout')) == {'imageLayoutVersion': '1.0.0'}, 'oci_layout_version')
        return {'manifestId': descriptor['digest'], 'configId': config_id, 'rootFs': config['rootfs'],
                'user': config['config'].get('User', ''), 'layersVerified': len(layer_paths)}


def migrations_archive(path, target, pinned, expected_sha):
    need(file_sha(path) == expected_sha and not target.exists(), 'fresh_pinned_migration_archive_required')
    target.mkdir(mode=0o700)
    with tarfile.open(path) as archive:
        members = archive.getmembers()
        need(len(members) == len(pinned) and {m.name for m in members} == {r['name'] for r in pinned}, 'exact_flat_migration_inventory_required')
        for row in pinned:
            member = archive.getmember(row['name'])
            need(member.isfile() and member.size <= 1024 * 1024, 'regular_migration_member_required')
            raw = archive.extractfile(member).read()
            need(hashlib.sha256(raw).hexdigest() == row['sha256'], 'migration_archive_member_pin_mismatch')
            write_new(target / row['name'], raw)


def private_backup_archive(root, operator, labels, target):
    root = Path(root); selected = {}; directories = {}
    paths = [root / name for name in ('config', 'certificates', 'runtime-secrets', 'db-secrets', 'maintenance-secrets',
                                    'restore-credentials', 'keyring', 'dataprotection', 'files')]
    paths += [root / 'atera-inventory/api-key', operator / 'control.py', operator / 'context.json']
    paths += [Path(p) for p in labels['com.docker.compose.project.config_files'].split(',')]
    paths.append(Path(labels['com.docker.compose.project.environment_file']))
    total = 0
    for path in paths:
        if not path.exists() and path in (root / 'restore-credentials', root / 'keyring'):
            continue
        need(path.exists() and not path.is_symlink(), 'backup_path_missing_or_linked')
        files = [path] if path.is_file() else [path, *sorted(path.rglob('*'))]
        for file in files:
            need(not file.is_symlink(), 'backup_symlink_refused')
            if file.is_dir():
                directories[str(file)] = {'mode': file.stat().st_mode & 0o777, 'uid': file.stat().st_uid, 'gid': file.stat().st_gid}
                continue
            need(file.is_file() and file.stat().st_size <= 128 * 1024 * 1024, 'regular_bounded_backup_file_required')
            if str(file) in selected: continue
            total += file.stat().st_size
            need(total <= 512 * 1024 * 1024 and len(selected) < 10000, 'private_backup_total_bounds')
            selected[str(file)] = {'sha256': file_sha(file), 'bytes': file.stat().st_size,
                                   'mode': file.stat().st_mode & 0o777, 'uid': file.stat().st_uid, 'gid': file.stat().st_gid}
    with tarfile.open(target, 'x:gz') as output:
        for name in sorted(directories): output.add(name, arcname=name.lstrip('/'), recursive=False)
        for name in sorted(selected): output.add(name, arcname=name.lstrip('/'), recursive=False)
    target.chmod(0o600)
    with tarfile.open(target) as archive:
        need(len(archive.getmembers()) == len(selected) + len(directories), 'backup_readback_count')
        for item in archive.getmembers():
            if item.isdir():
                row = directories['/' + item.name]
                need(item.mode == row['mode'] and item.uid == row['uid'] and item.gid == row['gid'], 'backup_directory_metadata_readback')
                continue
            row = selected['/' + item.name]
            need(item.isfile() and item.size == row['bytes'] and item.mode == row['mode']
                 and item.uid == row['uid'] and item.gid == row['gid'], 'backup_metadata_readback')
            hashed = hashlib.sha256()
            with archive.extractfile(item) as stream:
                for block in iter(lambda: stream.read(65536), b''): hashed.update(block)
            need(hashed.hexdigest() == row['sha256'], 'backup_bytes_readback')
    return {'archiveSha256': file_sha(target), 'files': selected, 'directories': directories, 'readbackVerified': True,
            'offsiteTransfer': False, 'automaticLiveRestoreAllowed': False}
