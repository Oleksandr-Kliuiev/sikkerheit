"""Scoped candidate03 deployment on the approved Sikkerheit VPS; never imports replay into its live database."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path('/srv/sikkerheit-test')
ARTIFACT = Path('/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate03')
RELEASE = Path('/opt/sikkerheit/releases/company-m365-20261022-candidate03')
APP = 'sikkerheit-test-app-1'
OLD_IMAGE = 'sha256:89cbd67f0849b981fd560d4ec3193750bf459b9e58477740031e1dbb84c960a3'
NEW_IMAGE = 'sha256:9555a75e8370d81e20b90a8a69d2a2ea7856aff2b868f0e5f9a1ef7b91d3e4ed'


def run(args, timeout=120, data=None):
    result = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        if ARTIFACT.exists():
            import time
            (ARTIFACT / ('error-' + str(time.time_ns()) + '.private')).write_bytes(result.stdout + result.stderr)
        raise ValueError('command_failed_' + args[0])
    return result.stdout


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def request(path):
    connection = http.client.HTTPConnection('127.0.0.1', 18080, timeout=20)
    try:
        connection.request('GET', path, headers={'Host': 'sikkerheit.vardahei.tech'})
        response = connection.getresponse()
        body = response.read(4 * 1024 * 1024)
        return {'status': response.status, 'sha256': hashlib.sha256(body).hexdigest(), 'bytes': len(body)}
    finally:
        connection.close()


def wait_ready():
    import time
    for attempt in range(45):
        try:
            if request('/ready')['status'] == 200: return
        except (OSError, http.client.HTTPException): pass
        time.sleep(1)
    raise ValueError('app_not_ready_after_restart')


def snapshot():
    ids = run(['docker', 'ps', '--all', '--quiet']).decode().split()
    containers = json.loads(run(['docker', 'inspect', *ids]))
    app = next(c for c in containers if c['Name'] == '/' + APP)
    env = dict(v.split('=', 1) for v in app['Config']['Env'] if '=' in v)
    labels = app['Config']['Labels']
    paths = [Path('/etc/atlas-edge/Caddyfile'), Path('/opt/atlas/deploy/edge.compose.yaml'),
             ROOT / 'config/appsettings.vps.json']
    paths += [p for d in ['certificates', 'runtime-secrets', 'db-secrets', 'restore-credentials']
              for p in (ROOT / d).rglob('*') if p.is_file()]
    paths += list(Path('/etc/systemd/system').glob('sikkerheit-company-pilot-*'))
    hashes = {str(p): digest(p) for p in paths}
    query = """
      begin read only;
      select json_build_object(
        'organizations',(select count(*) from organization),
        'users',(select count(*) from subject where type='user'),
        'observations',(select count(*) from observation where source='graph'),
        'runs',(select count(*) from collection_run),
        'completedRuns',(select count(*) from collection_run where state='completed'),
        'policyVersion',(select max(version) from policy_revision),
        'activeConnections',(select count(*) from tenant_connection where status='active'),
        'organizationHash',(select md5(string_agg(row_to_json(t)::text,'' order by id)) from organization t),
        'policyHash',(select md5(string_agg(row_to_json(t)::text,'' order by organization_id,version)) from policy_revision t),
        'connectionHash',(select md5(string_agg(row_to_json(t)::text,'' order by organization_id)) from tenant_connection t),
        'observationHash',(select md5(string_agg(row_to_json(t)::text,'' order by organization_id,id)) from observation t),
        'assessmentHash',(select md5(string_agg(row_to_json(t)::text,'' order by organization_id,id)) from assessment t),
        'runHash',(select md5(string_agg(row_to_json(t)::text,'' order by organization_id,id)) from collection_run t),
        'runningJobs',(select count(*) from job where state='running'));
      rollback;
      """
    database = json.loads(run(['docker', 'exec', 'sikkerheit-test-db-1', 'psql', '-X', '-qAt', '-U',
                               'postgres', '-d', 'sikkerheit', '-v', 'ON_ERROR_STOP=1', '-c', query]))
    networks = json.loads(run(['docker', 'network', 'inspect', *run(['docker', 'network', 'ls', '-q']).decode().split()]))
    return {'containers': {c['Name']: {'id': c['Id'], 'startedAt': c['State']['StartedAt'],
             'status': c['State']['Status'], 'imageId': c['Image']} for c in containers},
        'app': {'imageId': app['Image'], 'composeFiles': labels['com.docker.compose.project.config_files'],
                'envFile': labels.get('com.docker.compose.project.environment_file'),
                'workingDirectory': labels.get('com.docker.compose.project.working_dir'),
                'jobsEnabled': env.get('Jobs__Enabled'), 'schedulerEnabled': env.get('Jobs__SchedulerEnabled'),
                'migrateOnStart': env.get('Database__MigrateOnStart')},
        'protectedFileHashes': hashes, 'database': database,
        'networks': {n['Name']: {'id': n['Id'], 'internal': n['Internal'], 'ipam': n['IPAM']} for n in networks},
        'health': request('/health'), 'ready': request('/ready'), 'portal': request('/'),
        'backup': json.loads((ROOT / 'backups/status.json').read_text()),
        'sourcePath': str(Path('/opt/sikkerheit').resolve()),
        'diskFreeBytes': __import__('shutil').disk_usage(ROOT).free}


def preflight():
    value = snapshot()
    if value['app']['imageId'] != OLD_IMAGE: raise ValueError('unexpected_live_image')
    if value['app']['jobsEnabled'] != 'false' or value['app']['schedulerEnabled'] != 'false':
        raise ValueError('jobs_not_closed')
    if value['app']['migrateOnStart'] != 'false': raise ValueError('migration_on_start')
    expected = {'organizations': 1, 'users': 52, 'observations': 63, 'runs': 1,
                'completedRuns': 1, 'policyVersion': 2, 'activeConnections': 1, 'runningJobs': 0}
    if any(value['database'][k] != v for k, v in expected.items()): raise ValueError('unexpected_live_data')
    if value['ready']['status'] != 200: raise ValueError('live_not_ready')
    if value['diskFreeBytes'] < 1024 ** 3: raise ValueError('insufficient_disk_reserve')
    if ARTIFACT.exists() or RELEASE.exists(): raise ValueError('new_release_paths_required')
    return value


def write(name, value):
    with (ARTIFACT / name).open('x') as output: json.dump(value, output, indent=2)


def create_artifact():
    # Metadata only; no running services or configuration are changed.
    ARTIFACT.mkdir(mode=0o700)
    return {'artifactDirectoryCreated': True}


def extract(path, target):
    import tarfile
    with tarfile.open(path, 'r:*') as archive:
        for item in archive.getmembers():
            name = Path(item.name)
            if name.is_absolute() or '..' in name.parts or not (item.isdir() or item.isfile()):
                raise ValueError('unsafe_archive')
        archive.extractall(target, filter='data')


def preserve(before, after):
    # A baseline caught an unrelated Atlas one-off already in Docker's terminal 'removing' state. Its natural
    # disappearance is not a restarted neighbor; every persistent container still requires identical ID/start time.
    terminal = {k for k, v in before['containers'].items() if v['status'] == 'removing' and k not in after['containers']}
    expected = {k: v for k, v in before['containers'].items() if k != '/' + APP and k not in terminal}
    actual = {k: v for k, v in after['containers'].items() if k != '/' + APP}
    for key in ['protectedFileHashes', 'database', 'networks']:
        if before[key] != after[key]: raise ValueError('protected_state_changed_' + key)
    if expected != actual: raise ValueError('neighbor_container_changed')
    return len(expected)


def deploy(resume=False):
    import fcntl
    import shutil
    import time
    if (ARTIFACT / 'deployment-result.json').exists(): raise ValueError('deployment_already_complete')
    if not resume: extract(ARTIFACT / 'deployment.tar', ARTIFACT)
    identity = json.loads((ARTIFACT / 'identity.json').read_text())
    if identity['imageId'] != NEW_IMAGE or identity['previousImageId'] != OLD_IMAGE:
        raise ValueError('unqualified_image')
    for name, expected in identity['artifacts'].items():
        if digest(ARTIFACT / name) != expected: raise ValueError('artifact_hash_mismatch')
    if not resume:
        RELEASE.mkdir(mode=0o755)
        extract(ARTIFACT / 'source-candidate.tar.gz', RELEASE)
    manifest = RELEASE / 'source-manifest.json'
    if digest(manifest) != identity['sourceManifestSha256']: raise ValueError('source_manifest_changed')
    for item in json.loads(manifest.read_text())['files']:
        if digest(RELEASE / item['path']) != item['sha256']: raise ValueError('source_file_changed')
    run(['docker', 'load', '--input', str(ARTIFACT / 'image-candidate.tar.gz')], 240)
    image = json.loads(run(['docker', 'image', 'inspect', identity['image']]))[0]
    if image['Id'] != NEW_IMAGE or image['Architecture'] != 'amd64': raise ValueError('loaded_image_changed')
    wait_ready()
    before = json.loads((ARTIFACT / 'before.json').read_text()) if resume else snapshot()
    if before['app']['imageId'] != OLD_IMAGE: raise ValueError('live_image_drift')
    if snapshot()['app']['imageId'] != OLD_IMAGE: raise ValueError('resume_live_image_drift')
    if not resume: write('before.json', before)
    old_files = before['app']['composeFiles'].split(',')
    old_env = Path(before['app']['envFile'])
    previous = Path('/opt/sikkerheit/releases/company-m365-20261022-candidate02')
    if old_files[:2] != [str(previous / 'infra/vps/compose.yml'), str(previous / 'infra/vps/compose.hostinger-test.yml')]:
        raise ValueError('unexpected_compose_files')
    old_tag = 'sikkerheit-vps:company-m365-pilot-20261022-candidate02'
    old_text = old_env.read_text()
    if old_text.count(old_tag) != 1: raise ValueError('unexpected_previous_env')
    new_env = ARTIFACT / 'deployment.env'
    proposed_env = old_text.replace(old_tag, identity['image'])
    if resume and new_env.read_text() != proposed_env: raise ValueError('resume_env_drift')
    if not resume: new_env.write_text(proposed_env)
    old_compose = ['docker', 'compose', '--env-file', str(old_env), '--project-name', 'sikkerheit-test']
    new_compose = ['docker', 'compose', '--env-file', str(new_env), '--project-name', 'sikkerheit-test']
    for path in old_files:
        old_compose += ['--file', path]
        new_compose += ['--file', path.replace(str(previous), str(RELEASE))]
    old_config = json.loads(run([*old_compose, '--profile', 'maintenance', 'config', '--format', 'json']))
    new_config = json.loads(run([*new_compose, '--profile', 'maintenance', 'config', '--format', 'json']))
    normalized = json.loads(json.dumps(new_config).replace(str(RELEASE), str(previous)).replace(identity['image'], old_tag))
    if normalized != old_config: raise ValueError('compose_scope_wider_than_image')
    if not resume:
        write('rollback.json', {'command': [*old_compose, 'up', '--detach', '--no-deps', '--no-build', 'app'],
                                'previousImageId': OLD_IMAGE, 'databaseRollbackNeeded': False})
        run(['systemctl', 'start', 'sikkerheit-company-pilot-backup.service'], 240)
    wait_ready()
    old_container = json.loads(run(['docker', 'inspect', APP]))[0]
    with (ROOT / '.maintenance.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        preserve(before, snapshot())
        validation = ARTIFACT / 'compose.validation.yml'
        validation.write_text('services:\n  app:\n    networks:\n      outbound:\n        ipv4_address: !reset null\n')
        run([*new_compose, '--file', str(validation), 'run', '--rm', '--no-deps', '--pull', 'never',
             'app', 'check-configuration'])
        try:
            run([*new_compose, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'])
            wait_ready()
            current = json.loads(run(['docker', 'inspect', APP]))[0]
            if current['Image'] != NEW_IMAGE: raise ValueError('wrong_running_image')
            if sorted(current['Config']['Env']) != sorted(old_container['Config']['Env']):
                raise ValueError('runtime_environment_changed')
            mounts = lambda value: sorted((m['Source'], m['Destination'], m['RW']) for m in value['Mounts'])
            if mounts(current) != mounts(old_container): raise ValueError('runtime_mounts_changed')
            assemblies = {}
            for name in ['Sikkerheit.Host.dll', 'Sikkerheit.Contracts.dll']:
                assemblies[name] = run(['docker', 'exec', APP, 'sha256sum', '/app/' + name]).decode().split()[0]
            if assemblies['Sikkerheit.Host.dll'] != identity['hostAssemblySha256'] or assemblies['Sikkerheit.Contracts.dll'] != identity['contractsAssemblySha256']:
                raise ValueError('running_assembly_changed')
            after = snapshot()
            count = preserve(before, after)
            if after['app']['jobsEnabled'] != 'false' or after['app']['schedulerEnabled'] != 'false':
                raise ValueError('jobs_not_closed_after_update')
        except Exception:
            run([*old_compose, 'up', '--detach', '--no-deps', '--no-build', '--pull', 'never', 'app'])
            wait_ready()
            write('rollback-executed.json', {'oldImageRestarted': True, 'ready': request('/ready')})
            raise
        escrow = ROOT / 'offline-material/company-m365-candidate03'
        escrow.mkdir(mode=0o700)
        for name in ['identity.json', 'source-candidate.tar.gz', 'source-manifest.json']:
            source = RELEASE / name if name == 'source-manifest.json' else ARTIFACT / name
            shutil.copyfile(source, escrow / name)
        write('after.json', after)
        result = {'deployed': True, 'imageId': NEW_IMAGE, 'assemblies': assemblies,
            'previousImageId': OLD_IMAGE, 'neighborContainersPreserved': count,
            'protectedConfigAndCredentialHashesUnchanged': True, 'm365DatabaseUnchanged': True,
            'caddyAndNetworksUnchanged': True, 'jobsEnabled': False, 'schedulerEnabled': False,
            'migrationsRun': False, 'runtimeEnvironmentUnchanged': True, 'runtimeMountsUnchanged': True}
        result['preexistingRemovingContainersCompleted'] = [k for k, v in before['containers'].items()
            if v['status'] == 'removing' and k not in after['containers']]
        write('deployment-result.json', result)
    return result


def post_backup():
    if (ARTIFACT / 'post-backup.json').exists(): raise ValueError('post_backup_already_complete')
    before = json.loads((ARTIFACT / 'before.json').read_text())
    run(['systemctl', 'start', 'sikkerheit-company-pilot-backup.service'], 240)
    wait_ready()
    after = snapshot()
    count = preserve(before, after)
    if after['app']['imageId'] != NEW_IMAGE or after['ready']['status'] != 200:
        raise ValueError('post_backup_app_not_ready')
    if after['app']['jobsEnabled'] != 'false' or after['app']['schedulerEnabled'] != 'false':
        raise ValueError('post_backup_jobs_enabled')
    write('post-backup.json', after)
    return {'verifiedBackup': after['backup'], 'imageId': NEW_IMAGE, 'ready': True,
            'neighborContainersPreserved': count, 'm365Unchanged': True, 'jobsEnabled': False, 'schedulerEnabled': False}


def preservation_diff():
    before = json.loads((ARTIFACT / 'before.json').read_text())
    after = snapshot()
    changes = {name: {'before': before['containers'].get(name), 'after': after['containers'].get(name)}
        for name in set(before['containers']) | set(after['containers'])
        if name != '/' + APP and before['containers'].get(name) != after['containers'].get(name)}
    return {'containerChanges': changes, 'configUnchanged': before['protectedFileHashes'] == after['protectedFileHashes'],
        'dataUnchanged': before['database'] == after['database'], 'networksUnchanged': before['networks'] == after['networks'],
        'app': after['app']}


if __name__ == '__main__':
    os.umask(0o077)
    print(json.dumps({'preflight': preflight, 'snapshot': snapshot, 'create-artifact': create_artifact,
                      'deploy': deploy, 'resume-deploy': lambda: deploy(resume=True), 'post-backup': post_backup,
                      'preservation-diff': preservation_diff}[sys.argv[1]]()))
