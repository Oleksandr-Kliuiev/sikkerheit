"""Repeat full isolated DR against the deployed candidate03 and its new offsite recovery point."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / '.dev/company-restore-fix-deploy-20261022'
OLD_DR = ROOT / '.dev/company-full-restore-20261022'
WORK = ROOT / '.dev/company-restored-candidate03-20261022'
PROJECT = 'sikkerheit-candidate03-restore-20261022'
IMAGE = 'sha256:9555a75e8370d81e20b90a8a69d2a2ea7856aff2b868f0e5f9a1ef7b91d3e4ed'


def read(path): return json.loads(path.read_text())


def context():
    import full_restore_material as material
    config = read(WORK / 'profile.json')
    material.WORK, material.RECOVERY, material.INSTALL = WORK, WORK / 'recovery', WORK / 'installation'
    material.PROJECT, material.IMAGE, material.SNAPSHOT = PROJECT, IMAGE, config['snapshotId']
    import full_restore_runtime as runtime
    import full_restore_verify as verify
    import full_restore_http as http
    return material, runtime, verify, http


def initialize():
    backup = read(DEPLOY / 'post-backup.json')
    if backup['imageId'] != IMAGE or not backup['ready'] or backup['schedulerEnabled']:
        raise ValueError('verified_deployment_required')
    if backup['verifiedBackup']['state'] != 'verified': raise ValueError('verified_backup_required')
    WORK.mkdir(mode=0o700)
    profile = {'snapshotId': backup['verifiedBackup']['snapshotId'], 'imageId': IMAGE,
               'restoreSince': backup['verifiedBackup']['restoreSince'], 'project': PROJECT}
    with (WORK / 'profile.json').open('x') as output: json.dump(profile, output, indent=2)
    recovery = WORK / 'recovery'; recovery.mkdir(mode=0o700)
    shutil.copytree(ROOT / '.dev/company-storage-pilot-20261022/recovery/material', recovery / 'material')
    # Diagnostic sources are unchanged from the fully exercised original run.
    build = read(OLD_DR / 'probe-buildbridge.json')
    if any(hashlib.sha256((ROOT / 'tools/vps' / p).read_bytes()).hexdigest() != digest
           for p, digest in build['probeSources'].items()): raise ValueError('probe_source_drift')
    for name in ['RestoreLabProbe.dll', 'RestoreLabProxy.dll']:
        shutil.copyfile(OLD_DR / name, WORK / name); (WORK / name).chmod(0o444)
    shutil.copyfile(DEPLOY / 'deletion-regression.ctrf.json', WORK / 'deletion-regression.ctrf.json')
    print(json.dumps(profile))


def download():
    import pilot_recovery
    pilot_recovery.RECOVERY = WORK / 'recovery'
    print(json.dumps(pilot_recovery.download(read(WORK / 'profile.json')['snapshotId'])))


def offline():
    import pilot_recovery
    pilot_recovery.RECOVERY, pilot_recovery.IMAGE = WORK / 'recovery', IMAGE
    print(json.dumps(pilot_recovery.offline()))


def restore():
    material, _, _, _ = context()
    material.materialize()
    identity_path = material.INSTALL / 'offline-material/company-m365-candidate03/identity.json'
    identity = read(identity_path)
    if identity['imageId'] != IMAGE or identity['hostAssemblySha256'] != read(DEPLOY / 'identity.json')['hostAssemblySha256']:
        raise ValueError('backup_deployment_provenance_mismatch')
    material.save('backup-provenance', {'deployedImageIdentityRecovered': True,
        'sourceArchiveRecovered': (identity_path.parent / 'source-candidate.tar.gz').exists(), 'imageId': IMAGE})


def finish(cleanup_only=False):
    material, runtime, _, _ = context()
    for name in ['first', 'second']:
        report = read(WORK / ('replay-' + name + '.json'))
        if report['drill'] or not report['verification']['passed'] or len(report['steps']) != 8:
            raise ValueError('real_replay_not_verified')
    for name, key in [('verification-keys', 'dataProtectionRoundtrip'),
                      ('verification-data', 'foreignOrganizationScopeEmpty'),
                      ('verification-scenario', 'idempotencePassed')]:
        if not read(WORK / (name + '.json'))[key]: raise ValueError('verification_missing_' + name)
    http = read(WORK / 'verification-http.json')
    if len(http['checks']) != 20 or not http['informationalOnly'] or http['graphAssessmentCount'] != 63:
        raise ValueError('http_not_verified')
    first, second = [read(WORK / ('replay-' + n + '.json')) for n in ['first', 'second']]
    if not all(x['alreadyAdvanced'] for x in second['policyEpochs']): raise ValueError('replay_not_idempotent')
    if cleanup_only:
        app = json.loads((WORK / 'final-app-inspect.stdout.private').read_bytes())[0]
    else:
        app_id = runtime.compose('ps', '-q', 'app', phase='final-app-id').stdout.decode().strip()
        app = json.loads(runtime.docker('inspect', app_id, phase='final-app-inspect').stdout)[0]
    if app['Image'] != IMAGE or list(app['NetworkSettings']['Networks']) != [PROJECT + '_isolated']:
        raise ValueError('wrong_restored_app')
    network = json.loads((WORK / 'final-isolation.stdout.private').read_bytes())[0] if cleanup_only else json.loads(
        runtime.docker('network', 'inspect', PROJECT + '_isolated', phase='final-isolation').stdout)[0]
    if not network['Internal']: raise ValueError('network_not_internal')
    if not cleanup_only:
        runtime.compose('logs', '--no-log-prefix', '--no-color', 'egress', phase='final-proxy-log')
        runtime.compose('down', '--remove-orphans', phase='cleanup-project')
        for volume in [runtime.MATERIAL, runtime.DATABASE]:
            value = json.loads(runtime.docker('volume', 'inspect', volume, phase='inspect-' + volume).stdout)[0]
            if value['Labels'].get('sikkerheit.restore') != PROJECT: raise ValueError('foreign_volume_refused')
            runtime.docker('volume', 'rm', volume, phase='remove-' + volume)
    local_before = read(WORK / 'local-containers-before.json')
    local_after = runtime.baseline()
    changes = {k: {'before': local_before.get(k), 'after': local_after.get(k)} for k in set(local_before) | set(local_after)
               if local_before.get(k) != local_after.get(k)}
    if changes:
        # This resumes only after reading the exact independent CRM lifecycle discrepancy. Never reset the baseline,
        # restart that project, or describe every local container as unchanged.
        review = read(WORK / 'cleanup-baseline-review.json') if cleanup_only else None
        if not review or changes != review['changes']: raise ValueError('other_local_containers_changed')
    for path in [material.INSTALL, WORK / 'recovery/offline-work', WORK / 'recovery/material']:
        if path.is_symlink() or WORK not in path.parents: raise ValueError('unsafe_cleanup')
        shutil.rmtree(path)
    (WORK / 'probe-local-session.stdout.private').unlink()
    for kind, command in [('containers', ['ps', '-aq']), ('networks', ['network', 'ls', '-q']),
                           ('volumes', ['volume', 'ls', '-q'])]:
        label = 'sikkerheit.restore=' + PROJECT if kind == 'volumes' else 'com.docker.compose.project=' + PROJECT
        if runtime.docker(*command, '--filter', 'label=' + label, phase='cleanup-readback-' + kind).stdout.strip():
            raise ValueError('cleanup_incomplete')
    result = {'finishedAt': datetime.now(timezone.utc).isoformat(), 'imageId': IMAGE,
        **read(WORK / 'profile.json'), 'sameImageAsDeployed': True, 'freshOffsiteSnapshotVerified': True,
        'backupProvenanceVerified': True, 'realKeyDecryptPassed': True, 'applicationHttpChecksPassed': 20,
        'realJournalReplayPassed': True, 'recordsInRealReplayWindow': first['recordsRead'],
        'historicalJournalRecordsVerified': read(WORK / 'verification-journal.json')['productionJournalRecordsVerified'],
        'restrictiveFixtureActionsPassed': 5, 'repeatReplayPassed': True, 'restoreGatePassed': True,
        'm365RequestsMade': False, 'productionDatabaseReplayed': False, 'cleanupPassed': True,
        'otherLocalContainersPreserved': sum(local_after.get(k) == v for k, v in local_before.items()),
        'allOtherLocalContainersUnchanged': not changes, 'localContainerStateChanges': changes,
        'technicalM365RestoreQualificationPassed': True,
        'freshSsoMfaTested': False, 'clientPilotGatesClosed': False}
    material.save('qualification-result', result)
    print(json.dumps(result))


if __name__ == '__main__':
    os.umask(0o077)
    action = sys.argv[1]
    if action in ['init', 'download', 'offline', 'restore', 'finish', 'finish-cleanup']:
        {'init': initialize, 'download': download, 'offline': offline, 'restore': restore, 'finish': finish,
         'finish-cleanup': lambda: finish(cleanup_only=True)}[action]()
    else:
        m, r, v, h = context()
        actions = {'configure': r.configure, 'copy': lambda: r.copy_material('copy-initial-material'),
            'db': r.start_database, 'import': r.import_database, 'safe-config': m.replace_local_configuration,
            'sync': lambda: r.copy_material('copy-local-safe-config', ['config', 'runtime-secrets', 'restore-credentials']),
            'prepare': v.prepare, 'replay-first': lambda: v.replay('first'), 'replay-second': lambda: v.replay('second'),
            'scenario-db': v.scenario_database, 'activate': v.activate_local, 'http-bridge': v.http_bridge, 'http': h.verify}
        if action in actions: actions[action]()
        else: v.probe(action)
