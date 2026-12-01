"""Prepare a local immutable test-server handoff; never contacts or changes a server."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tarfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from integration_release_artifacts import file_sha, image_graph
from integration_release_guards import ENV_DELTA, IDENTIFIER, inventory, need, source_delta

# Pinned per release (INTEGRATION_RELEASE.md). 2026-12-01c: portal cleanup (exceptions-only policy, no templates or rare tabs).
# The earlier images db46fe89, 902bd067, 2971ec1d, b7b5d469, 1e58e90b and 2064a992 are in docs/reports/2026-11-30-report-checklist-release.md.
MANIFEST = 'sha256:f32a525e3dac728e42715f8356728b96fe48788c1476009aff7e93cd4b647215'
CONFIG = 'sha256:f947e9949fb36e3d0b4e9081acd75f5871170f3e6845c49a05c6a3e73f67814c'
IMAGE_ARCHIVE_SHA = '13ed9d55609b175b2db2eb362e2f17959746329da9eb27de2b50299a31603c94'
MODULES = ('integration_release_capture.py', 'integration_release_io.py', 'integration_release_guards.py',
           'integration_release_pins.json', 'integration_release_artifacts.py', 'integration_release_runtime.py',
           'integration_release_remote.py', 'report_delivery_release_remote.py')


def prepare(args):
    need(not args.output.exists(), 'fresh_local_output_required')
    need(IDENTIFIER.fullmatch(args.app_role) and IDENTIFIER.fullmatch(args.owner_role)
         and IDENTIFIER.fullmatch(args.database_owner), 'plain_role_names_required')
    review = json.loads(args.source_delta.read_bytes())
    source_delta(review, {'previousImageId': review['previousImageId'], 'candidateImageId': MANIFEST})
    image_graph(args.image, {'imageArchiveSha256': IMAGE_ARCHIVE_SHA,
                            'candidateManifestId': MANIFEST, 'candidateConfigId': CONFIG})
    pinned = inventory(Path(__file__).with_name('integration_release_pins.json').read_bytes())
    for row in pinned:
        path = args.source / 'src/Sikkerheit.Host/Data/Migrations' / row['name']
        need(not path.is_symlink() and file_sha(path) == row['sha256'], 'frozen_migration_source_mismatch')
    publish = json.loads(args.publish.read_bytes())
    need(publish['image'] == MANIFEST and len(publish['files']) == 137, 'exact_qualified_publish_map_required')
    args.output.mkdir(mode=0o700, parents=True)
    for name in MODULES:
        shutil.copyfile(Path(__file__).with_name(name), args.output / name)
    shutil.copyfile(args.image, args.output / 'image.tar')
    shutil.copyfile(args.publish, args.output / 'publish-manifest.json')
    shutil.copyfile(args.source_delta, args.output / 'source-delta-review.json')
    with tarfile.open(args.output / 'migrations.tar.gz', 'x:gz') as archive:
        for row in pinned:
            path = args.source / 'src/Sikkerheit.Host/Data/Migrations' / row['name']
            archive.add(path, arcname=row['name'], recursive=False)
    identity = {'schemaVersion': 'sikkerheit-integration-release-v1', 'previousImageId': review['previousImageId'],
                'candidateManifestId': MANIFEST, 'candidateConfigId': CONFIG, 'imageArchiveSha256': IMAGE_ARCHIVE_SHA,
                'migrationArchiveSha256': file_sha(args.output / 'migrations.tar.gz'),
                'publishManifestSha256': file_sha(args.output / 'publish-manifest.json'),
                'appRole': args.app_role, 'ownerRole': args.owner_role, 'databaseOwner': args.database_owner}
    (args.output / 'identity.json').write_text(json.dumps(identity, indent=2) + '\n')
    approval = {'schemaVersion': 'sikkerheit-integration-server-approval-v1', 'approved': False,
        'rootOperatorOnly': True, 'allowedActions': ['preflight', 'stage', 'rehearse', 'deploy', 'emergency', 'final'],
        'nonce': uuid.uuid4().hex, 'expiresAtUtc': args.expires_at_utc, 'hostname': args.hostname,
        'work': args.remote_work, 'targetRoot': '/srv/sikkerheit-test', 'project': 'sikkerheit-test',
        'dbContainerId': args.db_container_id, 'previousImageId': review['previousImageId'], 'candidateImageId': MANIFEST,
        'identitySha256': file_sha(args.output / 'identity.json'), 'baselineSha256': args.baseline_sha256,
        'composeSha256': args.compose_sha256, 'sourceDeltaReviewSha256': file_sha(args.output / 'source-delta-review.json'),
        'environmentDelta': ENV_DELTA, 'allowOldImageRollback': False, 'allowLiveDatabaseRestore': False}
    (args.output / 'approval.pending.json').write_text(json.dumps(approval, indent=2) + '\n')
    for path in args.output.iterdir(): path.chmod(0o600)
    files = {p.name: {'bytes': p.stat().st_size, 'sha256': file_sha(p)} for p in sorted(args.output.iterdir())}
    (args.output / 'handoff-manifest.json').write_text(json.dumps({'schemaVersion': 1, 'localPreparationOnly': True,
        'remoteActionsPerformed': False, 'approvedForExecution': False, 'files': files}, indent=2) + '\n')
    (args.output / 'handoff-manifest.json').chmod(0o600)
    return {'output': str(args.output.resolve()), 'files': len(files), 'approvedForExecution': False,
            'manifestSha256': file_sha(args.output / 'handoff-manifest.json')}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'image', 'publish', 'source-delta', 'output'): p.add_argument('--' + name, required=True, type=Path)
    for name in ('app-role', 'owner-role', 'database-owner', 'hostname', 'remote-work', 'db-container-id', 'baseline-sha256', 'compose-sha256', 'expires-at-utc'):
        p.add_argument('--' + name, required=True)
    print(json.dumps(prepare(p.parse_args())))
