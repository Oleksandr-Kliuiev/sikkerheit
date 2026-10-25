"""Verify evidence and remove only the disposable local restore runtime and copied secrets."""
from datetime import datetime, timezone
import json
import os
import shutil

from full_restore_material import WORK, RECOVERY, INSTALL, PROJECT, IMAGE, save
from full_restore_runtime import compose, docker, baseline, MATERIAL, DATABASE


def receipt(name):
    return json.loads((WORK / (name + '.json')).read_text())


def finish():
    for name in ['verification-keys', 'verification-keysfixed']:
        if receipt(name)['realTokenCachesDecrypted'] != 1: raise ValueError('real_cache_decrypt_required')
    for name in ['verification-http', 'verification-http-fixed']:
        value = receipt(name)
        if len(value['checks']) != 20 or value['graphAssessmentCount'] != 63 or not value['informationalOnly']:
            raise ValueError('http_verification_required')
    if not receipt('verification-scenariofixedfinal')['idempotencePassed']:
        raise ValueError('positive_fixture_replay_required')
    for name in ['replay-first', 'replay-second', 'replay-fixed']:
        report = receipt(name)
        if report['drill'] or not report['verification']['passed'] or len(report['steps']) != 8:
            raise ValueError('real_replay_required')
    tests = receipt('deletion-regression.ctrf')['results']['summary']
    if tests['tests'] != 21 or tests['passed'] != 21 or tests['skipped'] != 0:
        raise ValueError('regression_verification_required')
    ids = compose('ps', '-q', 'app', phase='final-app-id').stdout.decode().strip()
    app = json.loads(docker('inspect', ids, phase='final-app-inspect').stdout)[0]
    network = PROJECT + '_isolated'
    if list(app['NetworkSettings']['Networks']) != [network]: raise ValueError('app_network_changed')
    properties = json.loads(docker('network', 'inspect', network, phase='final-isolated-network').stdout)[0]
    if not properties['Internal']: raise ValueError('app_not_isolated')
    proxy_id = compose('ps', '-q', 'egress', phase='final-proxy-id').stdout.decode().strip()
    proxy = json.loads(docker('inspect', proxy_id, phase='final-proxy-inspect').stdout)[0]
    ports = proxy['HostConfig']['PortBindings']['8081/tcp']
    if len(ports) != 1 or ports[0]['HostIp'] != '127.0.0.1': raise ValueError('nonlocal_http_binding')
    logs = compose('logs', '--no-log-prefix', '--no-color', 'egress', phase='final-proxy-log').stdout.decode()
    destinations = set()
    for line in logs.splitlines():
        if not line.startswith('{'): continue
        value = json.loads(line)
        if value.get('allowed') and value.get('destination') != 's3.eu-north-1.amazonaws.com:443':
            raise ValueError('unexpected_external_destination')
        if value.get('allowed'): destinations.add(value['destination'])
    if not destinations: raise ValueError('journal_read_not_observed')
    save('verification-final-isolation', {'appInternalOnly': True, 'loopbackHttpOnly': True,
         'observedAllowedDestinations': sorted(destinations), 'microsoftBlocked': True})
    # Remove this unique project and check every named volume's own creation label before deletion.
    compose('down', '--remove-orphans', phase='cleanup-disposable-project')
    for volume in [MATERIAL, DATABASE]:
        props = json.loads(docker('volume', 'inspect', volume, phase='cleanup-inspect-' + volume).stdout)[0]
        if props.get('Labels', {}).get('sikkerheit.restore') != PROJECT:
            raise ValueError('foreign_volume_refused')
        docker('volume', 'rm', volume, phase='cleanup-remove-' + volume)
    unchanged = baseline() == receipt('local-containers-before')
    if not unchanged: raise ValueError('other_local_container_changed_review_required')
    for directory in [INSTALL, RECOVERY / 'offline-work', RECOVERY / 'material']:
        if directory.is_symlink() or WORK not in directory.parents:
            raise ValueError('unsafe_cleanup_path')
        shutil.rmtree(directory)
    for suffix in ['', '-fixed']:
        (WORK / ('probe-local-session' + suffix + '.stdout.private')).unlink()
    (WORK / 'deletion-regression.ctrf.json').chmod(0o600)
    save('cleanup', {'disposableProjectRemoved': True, 'disposableVolumesRemoved': True,
         'plaintextRestoreAndCopiedKeyMaterialRemoved': True, 'syntheticSessionReceiptsRemoved': True,
         'originalEscrowPreserved': True, 'otherLocalContainersUnchanged': unchanged,
         'otherLocalContainerCount': len(baseline()), 'encryptedRepositoryAndEvidenceRetained': True})
    save('qualification-result', {'finishedAt': datetime.now(timezone.utc).isoformat(),
         'snapshotId': receipt('materialization')['snapshotId'], 'restoreSince': receipt('materialization')['restoreSince'],
         'originalImageId': IMAGE, 'fixedLocalImageId': receipt('fixed-image-final')['imageId'],
         'externalRestorePassed': True, 'applicationChecksOriginal': 20, 'applicationChecksFixed': 20,
         'keysAndRealDataProtectionDecryptPassed': True, 'realJournalReplayPassed': True,
         'productionReplayRecordsInWindow': 0, 'historicalJournalRecordsVerified': 1,
         'syntheticReplayActionsVerified': 5, 'regressionTestsPassed': 21,
         'productionImageHasDeletionPrecisionDefect': True, 'fixValidatedLocally': True,
         'productionFixDeployed': False, 'productionDrGateFullyClosed': False,
         'vpsContacted': False, 'm365RequestsMade': False, 'cloudWritesMade': False,
         'realFreshSsoMfaTested': False, 'cleanupPassed': True})
    print(json.dumps(receipt('qualification-result')))


if __name__ == '__main__':
    os.umask(0o077)
    finish()
