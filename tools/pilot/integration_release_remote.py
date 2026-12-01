"""Root-operated, approved test-server rollout with no backward image or live-DB restore.

All raw environment/Compose/backup data remains in the root-only VPS artifact
directory. A timeout is an unknown outcome; requests cannot be replayed blindly.
Read-only capture is a separate CLI in integration_release_capture.py.
"""
import argparse
from copy import deepcopy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import integration_release_guards as g
from integration_release_artifacts import file_sha, image_graph, migrations_archive, private_backup_archive
from integration_release_io import private_file, write_new, protected_file
from integration_release_runtime import Runtime


class Release:
    def __init__(self, work, approval_sha, action, io=None):
        self.work = Path(work)
        raw = private_file(self.work / 'approval.json', 65536)
        g.need(hashlib.sha256(raw).hexdigest() == approval_sha, 'approval_pin_mismatch')
        self.approved = json.loads(raw); g.approval(self.approved, action)
        if io is None:
            g.need(os.getuid() == 0 and sys.platform == 'linux' and socket.gethostname() == self.approved['hostname'], 'approved_root_linux_host_required')
            g.need(self.work.resolve().parent == Path('/srv/sikkerheit-test-artifacts')
                   and str(self.work.resolve()) == self.approved['work'], 'exact_owned_artifact_target_required')
            io = Runtime(self.work, db=self.approved['dbContainerId'])
        self.io = io; self.r = io.r; self.action = action
        self.expected = g.inventory(Path(__file__).with_name('integration_release_pins.json').read_bytes())
        self.baseline = self.pinned_json('captured-baseline.private.json', 'baselineSha256')
        self.before_config = self.pinned_json('captured-compose.private.json', 'composeSha256')
        self.identity = self.pinned_json('identity.json', 'identitySha256')
        review = self.pinned_json('source-delta-review.json', 'sourceDeltaReviewSha256')
        g.source_delta(review, self.approved)
        g.need(self.baseline['image'] == self.approved['previousImageId']
               and self.identity['previousImageId'] == self.approved['previousImageId']
               and self.identity['candidateManifestId'] == self.approved['candidateImageId'], 'artifact_and_baseline_image_mismatch')
        g.need(self.identity.get('schemaVersion') == 'sikkerheit-integration-release-v1'
               and g.IMAGE.fullmatch(self.identity.get('candidateConfigId', ''))
               and self.baseline['neighbors']['/sikkerheit-test-db-1']['id'] == self.approved['dbContainerId'],
               'identity_and_captured_database_binding_required')
        g.migrations(self.baseline['migrations'], self.expected, prefix=True)
        for name in ('appRole', 'ownerRole', 'databaseOwner'):
            g.need(g.IDENTIFIER.fullmatch(self.identity[name]) is not None, 'plain_database_role_required')
        self.base = self.r.command(self.baseline['labels'])
        self.overlay = self.work / 'compose.integration.json'

    def pinned_json(self, filename, key):
        data = private_file(self.work / filename)
        g.need(hashlib.sha256(data).hexdigest() == self.approved[key], 'input_pin_mismatch_' + key)
        return json.loads(data)

    def request(self, action):
        self.io.save(action + '-requested', {'action': action, 'nonce': self.approved['nonce'],
                     'atUtc': time.time(), 'attemptedOnce': True, 'unknownOutcomeDoesNotAuthorizeRetry': True})

    def binding(self):
        value = json.loads(private_file(self.work / 'stage-result.json'))
        g.need(value['manifestId'] == self.identity['candidateManifestId']
               and value['configId'] == self.identity['candidateConfigId']
               and value['runtimeImageId'] in (value['manifestId'], value['configId']), 'verified_native_image_binding_required')
        return value

    def native_config(self, commands):
        return json.loads(self.io.run([*commands, '--profile', 'maintenance', 'config', '--format', 'json']).stdout)

    def preflight(self):
        actual = self.io.snapshot()
        g.state_binding(actual, self.baseline, self.expected)
        g.need(self.native_config(self.base) == self.before_config, 'normalized_compose_drift')
        owner = self.io.query("select json_build_object('owner',pg_get_userbyid(datdba))from pg_database where datname=current_database()")
        g.need(owner['owner'] == self.identity['databaseOwner'], 'live_database_owner_differs_from_pinned_identity')
        g.need(self.r.ready(wait=False) == 200 and shutil.disk_usage(self.work).free >= 4 * 1024**3, 'readiness_or_private_disk_budget')
        self.io.save('preflight-' + uuid.uuid4().hex[:8], {'passed': True, 'image': actual['image'],
                     'migrationCount': len(actual['migrations']), 'rawStateRemainsPrivate': True})
        return {'passed': True, 'image': actual['image'], 'migrationCount': len(actual['migrations'])}

    def stage(self):
        self.preflight(); self.request('stage')
        graph = image_graph(self.work / 'image.tar', self.identity)
        migrations_archive(self.work / 'migrations.tar.gz', self.work / 'migrations', self.expected, self.identity['migrationArchiveSha256'])
        publish = private_file(self.work / 'publish-manifest.json')
        g.need(hashlib.sha256(publish).hexdigest() == self.identity['publishManifestSha256'], 'publish_manifest_pin_mismatch')
        publish = json.loads(publish); files = publish['files']
        g.need(publish['image'] == graph['manifestId'] and 1 <= len(files) <= 2000, 'qualified_publish_inventory_required')
        self.io.run(['docker', 'load', '--input', str(self.work / 'image.tar')], timeout=300, maximum=1024*1024)
        native = None
        for image in (graph['manifestId'], graph['configId']):
            result = self.io.run(['docker', 'image', 'inspect', image], check=False)
            if result.returncode == 0:
                native = json.loads(result.stdout)[0]; break
        g.need(native is not None and native['Id'] in (graph['manifestId'], graph['configId'])
               and native['Architecture'] == 'amd64' and native['Os'] == 'linux'
               and native['RootFS']['Layers'] == graph['rootFs']['diff_ids']
               and native['Config'].get('User', '') == graph['user'], 'native_loaded_image_graph_binding_failed')
        name = 'sikkerheit-integration-inspect-' + self.approved['nonce']
        result = self.io.run(['docker', 'create', '--pull', 'never', '--network', 'none', '--name', name,
                    '--label', 'sikkerheit.integration.owner=' + self.approved['nonce'], '--entrypoint', '/bin/true', native['Id']])
        cid = result.stdout.decode().strip(); g.need(g.SHA.fullmatch(cid) is not None, 'exact_owned_inspection_container_required')
        self.io.save('inspection-container', {'id': cid, 'name': name, 'image': native['Id']})
        target = self.work / 'inspection-app'; target.mkdir(mode=0o700)
        try:
            self.io.run(['docker', 'cp', cid + ':/app/.', str(target)], timeout=120)
            actual = {}
            for path in target.rglob('*'):
                g.need(not path.is_symlink(), 'publish_symlink_refused')
                if path.is_file(): actual[path.relative_to(target).as_posix()] = file_sha(path)
            g.need(actual == files, 'all_published_image_bytes_must_match')
        finally:
            container = json.loads(self.io.run(['docker', 'inspect', cid]).stdout)[0]
            g.need(container['Name'] == '/' + name and container['Config']['Labels']['sikkerheit.integration.owner'] == self.approved['nonce']
                   and not container['State']['Running'], 'owned_stopped_inspection_container_required_for_cleanup')
            self.io.run(['docker', 'rm', cid])
        value = {**graph, 'runtimeImageId': native['Id'], 'publishFilesVerified': len(files), 'inspectionContainerRemoved': True}
        self.io.save('stage-result', value)
        return {'staged': True, 'manifestId': graph['manifestId'], 'runtimeImageId': native['Id'], 'publishFilesVerified': len(files)}

    def create_overlay(self):
        runtime = self.binding()['runtimeImageId']
        value = {'services': {name: {'image': runtime, 'environment': g.ENV_DELTA} for name in ('app', 'migrate')}}
        if self.overlay.exists():
            g.need(json.loads(private_file(self.overlay)) == value, 'existing_overlay_changed')
        else:
            write_new(self.overlay, (json.dumps(value, indent=2) + '\n').encode())
        commands = [*self.base, '--file', str(self.overlay)]
        approved = {**self.approved, 'candidateImageId': runtime}
        g.compose_transition(self.before_config, self.native_config(commands), approved, self.baseline['resolvedImages'])
        return commands

    def copy_database_name(self, label):
        g.need(label in ('rehearsal-01', 'deploy-01'), 'closed_rehearsal_phase_required')
        name = 'integration_rehearsal_' + self.approved['nonce'][:20] + '_' + label.replace('-', '_')
        g.need(g.IDENTIFIER.fullmatch(name) is not None, 'bounded_phase_database_name_required')
        return name

    def backup_rehearse(self, label, before):
        target = self.work / label; target.mkdir(mode=0o700)
        columns = self.r.columns(); expected_rows = self.io.fingerprint(cols=columns)
        live_schema = self.io.schema(); dump = target / 'database.dump'
        self.io.dump(dump)
        archive = private_backup_archive(self.r.ROOT, self.r.OPERATOR, before['labels'], target / 'private-state.tar.gz')
        database = self.copy_database_name(label)
        try:
            self.io.restore_copy(dump, database, self.identity['databaseOwner'])
            g.preserved_rows(expected_rows, self.io.fingerprint(database, columns))
            g.need(self.io.schema(database) == live_schema and self.io.history(database) == before['migrations'], 'restored_schema_or_history_changed')
            self.io.apply_copy(database, self.expected[len(before['migrations']):], self.work / 'migrations',
                               self.identity['appRole'], self.identity['ownerRole'])
            g.migrations(self.io.history(database), self.expected)
            g.preserved_rows(expected_rows, self.io.fingerprint(database, columns))
            schema = self.io.schema(database)
            result = {'backupDumpSha256': file_sha(dump), 'privateArchiveSha256': archive['archiveSha256'],
                      'archiveReadbackVerified': True, 'restoredCopyVerified': True, 'oldBusinessRows': expected_rows,
                      'oldColumns': columns, 'expectedTargetSchema': schema, 'migrationHistory': self.expected,
                      'liveDatabaseRestored': False, 'offsiteTransfer': False}
            self.io.save(label + '-proof', result)
            return result
        finally:
            self.io.drop_copy(database)

    def stop_owned_app(self, before):
        current = self.r.inspect()
        g.need(current['Id'] == before['appId'] and current['Image'] == before['image'], 'app_identity_changed_before_stop')
        self.io.run(['docker', 'stop', '--time', '60', before['appId']], timeout=90)
        g.need(not self.r.inspect()['State']['Running'], 'app_did_not_stop')

    def rehearse(self):
        self.binding(); self.preflight(); self.create_overlay(); self.operator_plan(); self.request('rehearse')
        with (self.r.ROOT / '.maintenance.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            before = self.io.snapshot(); g.state_binding(before, self.baseline, self.expected)
            self.stop_owned_app(before)
            try:
                self.backup_rehearse('rehearsal-01', before)
                g.need(self.io.history() == before['migrations'], 'rehearsal_touched_live_schema')
            finally:
                # Rehearsal does not migrate live. Restart only the unchanged exact old container.
                g.need(self.io.history() == before['migrations'] and self.r.inspect()['Id'] == before['appId'], 'live_drift_blocks_base_restart')
                self.io.run(['docker', 'start', before['appId']]); self.r.ready()
        self.io.save('rehearsal-result', {'passed': True, 'restoredCopyOnly': True, 'baseRestartedUnchanged': True})
        return {'passed': True, 'restoredCopyOnly': True, 'baseRestartedUnchanged': True}

    def operator_plan(self):
        original = json.loads(private_file(self.work / 'captured-operator.private.json'))
        for name, key in (('control.py', 'controlSha256'), ('context.json', 'contextSha256')):
            g.need(hashlib.sha256(original[name].encode()).hexdigest() == self.baseline['operator'][key], 'operator_backup_pin_mismatch')
        source = original['control.py']; old_literal = "IMAGE='" + self.approved['previousImageId'] + "'"
        g.need(source.count(old_literal) == 1 and 'sql=scope_company_sql(sql,ORG)' in source, 'known_scoped_company_operator_required')
        context = json.loads(original['context.json']); revised = deepcopy(context)
        for key in ('closedCommand', 'scheduledCommand'):
            revised[key].append('--file'); revised[key].append(str(self.overlay))
            old = json.loads(self.io.run([*context[key], 'config', '--format', 'json']).stdout)
            new = json.loads(self.io.run([*revised[key], 'config', '--format', 'json']).stdout)
            expected = deepcopy(old)
            for name in ('app', 'migrate'):
                if name in expected['services']:
                    expected['services'][name]['image'] = self.binding()['runtimeImageId']
                    expected['services'][name]['environment'].update(g.ENV_DELTA)
            g.need(new == expected, 'future_operator_command_changes_exceed_scope')
        revised_source = source.replace(old_literal, "IMAGE='" + self.binding()['runtimeImageId'] + "'")
        compile(revised_source, 'scoped-company-operator', 'exec')
        wanted = {'control.py': revised_source, 'context.json': json.dumps(revised, indent=2) + '\n'}
        for name, data in wanted.items():
            actual = protected_file(self.r.OPERATOR / name).decode('utf-8')
            g.need(actual in (original[name], data), 'company_operator_changed_externally')
        g.need(self.io.operator()['timerSha256'] == self.baseline['operator']['timerSha256'], 'company_timer_changed_before_write')
        return wanted

    def update_operator(self):
        wanted = self.operator_plan()
        for name, data in wanted.items():
            self.r.write_in_place(self.r.OPERATOR / name, data.encode())
        result = self.io.operator()
        g.need(result['stopAt'] == self.baseline['operator']['stopAt']
               and result['timerSha256'] == self.baseline['operator']['timerSha256'], 'company_cutoff_or_timer_changed')
        return result

    def deploy(self):
        self.binding(); self.preflight(); commands = self.create_overlay(); self.operator_plan(); self.request('deploy')
        with (self.r.ROOT / '.maintenance.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            before = self.io.snapshot(); g.state_binding(before, self.baseline, self.expected)
            self.io.save('before-deploy.private', before); self.stop_owned_app(before)
            proof = self.backup_rehearse('deploy-01', before)
            self.io.save('live-migration-requested', {'unknownUntilCompletionReceipt': True})
            self.io.run([*commands, '--profile', 'maintenance', 'run', '--rm', '--no-deps', '--pull', 'never', 'migrate'], timeout=300)
            g.migrations(self.io.history(), self.expected)
            g.preserved_rows(proof['oldBusinessRows'], self.io.fingerprint(cols=proof['oldColumns']))
            g.need(self.io.schema() == proof['expectedTargetSchema'], 'live_schema_differs_from_rehearsal')
            self.io.save('migration-preservation', {'completed': True, 'unknown': False, 'oldRowsPreserved': True, 'targetSchemaVerified': True})
            operator = self.update_operator(); self.io.save('operator-after', operator)
            self.io.run([*commands, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'], timeout=180)
            self.r.ready(); self.final()
        self.io.save('deployment-result', {'deployed': True, 'logicalManifestId': self.identity['candidateManifestId'],
                     'runtimeImageId': self.binding()['runtimeImageId'], 'migrationCount': len(self.expected), 'oldRowsPreservedBeforeStartup': True})
        return {'deployed': True, 'runtimeImageId': self.binding()['runtimeImageId'], 'migrationCount': len(self.expected), 'managedEnabled': False}

    def emergency(self):
        with (self.r.ROOT / '.maintenance.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            proof = json.loads(private_file(self.work / 'migration-preservation.json'))
            g.need(proof == {'completed': True, 'unknown': False, 'oldRowsPreserved': True, 'targetSchemaVerified': True}, 'known_complete_preserved_migration_required')
            current = self.r.inspect(); runtime = self.binding()['runtimeImageId']
            g.emergency_allowed({'image': current['Image'] if current['State']['Running'] else None, 'migrations': self.io.history()}, self.expected, runtime)
            self.request('emergency'); commands = self.create_overlay(); operator = self.update_operator()
            self.io.run([*commands, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'], timeout=180)
            self.r.ready(); self.final(operator)
        self.io.save('emergency-result', {'forwardEmergency': True, 'image': runtime, 'oldImageStarted': False, 'liveDatabaseRestore': False})
        return {'forwardEmergency': True, 'image': runtime, 'managedEnabled': False}

    def final(self, operator=None):
        before = json.loads(private_file(self.work / 'before-deploy.private.json'))
        after = self.io.snapshot(); g.migrations(after['migrations'], self.expected)
        g.need(after['image'] == self.binding()['runtimeImageId'] and self.r.ready(wait=False) == 200, 'candidate_not_ready')
        operator = operator or json.loads(private_file(self.work / 'operator-after.json'))
        image = json.loads(self.io.run(['docker', 'image', 'inspect', after['image']]).stdout)[0]
        g.preservation(before, after, operator=operator, image_env=dict(row.split('=', 1) for row in image['Config']['Env']))
        g.need(self.native_config([*self.base, '--file', str(self.overlay)]) == g.proposed_config(self.before_config, after['image']), 'final_compose_drift')
        publish = json.loads(private_file(self.work / 'publish-manifest.json'))['files']
        portal = {p.removeprefix('wwwroot/'): h for p, h in publish.items() if p.startswith('wwwroot/')}
        g.need(self.r.portal_files() == portal, 'runtime_portal_bytes_differ')
        for name in ('Sikkerheit.Host.dll', 'Sikkerheit.Contracts.dll'):
            g.need(self.io.run(['docker', 'exec', self.r.APP, 'sha256sum', '/app/' + name]).stdout.decode().split()[0] == publish[name], 'runtime_assembly_hash_differs')
        self.io.save('final-' + uuid.uuid4().hex[:8], {'passed': True, 'image': after['image'], 'migrationCount': len(self.expected),
                     'protectedStatePreserved': True, 'policyUnchanged': True, 'managedEnabled': False, 'browserRefreshEnabled': False})
        return {'passed': True, 'image': after['image'], 'migrationCount': len(self.expected), 'protectedStatePreserved': True}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('preflight', 'stage', 'rehearse', 'deploy', 'emergency', 'final'))
    parser.add_argument('--work', required=True, type=Path); parser.add_argument('--approval-sha256', required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(getattr(Release(args.work, args.approval_sha256, args.action), args.action)()))
    except BaseException as error:
        print(json.dumps({'passed': False, 'reason': str(error) if isinstance(error, g.GateError) else type(error).__name__,
                          'retryAuthorized': False, 'automaticOldImageOrLiveRestore': False}))
        raise SystemExit(1)
