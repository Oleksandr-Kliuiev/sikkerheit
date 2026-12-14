"""Actual local image entrypoint + synthetic pg_dump/pg_restore/restart qualification. No deployment."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tarfile
import time

from api import Api
from resources import Resources, bounded, require
from relay import Relay
from agent_rows import verify as verify_agent_rows


def service_postgres():
    """The database image the service runs on; it has to be loaded already, like every image here."""
    compose = (Path(__file__).resolve().parents[3] / 'infra/vps/compose.yml').read_text()
    return re.search(r'(?m)^ +image: (postgres:\S+)$', compose).group(1)


def certificate(work):
    cert, key, pfx = (work / name for name in ('lab.crt', 'lab.key', 'lab.pfx'))
    for args in (
        ['req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
         '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost', '-keyout', str(key), '-out', str(cert)],
        ['pkcs12', '-export', '-inkey', str(key), '-in', str(cert), '-out', str(pfx), '-passout', 'pass:synthetic-runtime-only'],
    ):
        result = bounded(['openssl', *args], timeout=20, maximum=65536)
        require(result['code'] == 0, 'disposable_tls_certificate_failed')
    key.chmod(0o600); pfx.chmod(0o600)
    return cert, key, pfx


def seed_volume(lab, volume, pfx, role):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for name in ('home', 'files', 'security'):
            info = tarfile.TarInfo(name); info.type = tarfile.DIRTYPE; info.mode = 0o700; info.uid = info.gid = 1654
            archive.addfile(info)
        raw = pfx.read_bytes(); info = tarfile.TarInfo('lab.pfx'); info.size = len(raw); info.mode = 0o600; info.uid = info.gid = 1654
        archive.addfile(info, io.BytesIO(raw))
    cid = lab.create(role + '-seed', lab.pg_image,
        ['--network', 'none', '--read-only', '--interactive', '--user', '0:0', '--cap-drop', 'ALL',
         '--cap-add', 'CHOWN', '--cap-add', 'DAC_OVERRIDE', '--mount', 'type=volume,src=' + volume + ',dst=/data',
         '--entrypoint', '/bin/sh'], ['-c', 'tar -xf - -C /data'])
    lab.call(['start', '--attach', '--interactive', cid], data=data.getvalue(), timeout=20)
    require(lab.inspect(cid)['State']['ExitCode'] == 0, 'owned_data_volume_seed_failed'); lab.remove(cid)


def postgres(lab, network, role, admin, owner, app):
    volume = lab.volume(role + '-pg')
    cid = lab.create(role, lab.pg_image,
        ['--network', network, '--network-alias', role, '--memory', '512m', '--cpus', '1', '--pids-limit', '96',
         '--mount', 'type=volume,src=' + volume + ',dst=/var/lib/postgresql/data',
         '--env', 'POSTGRES_PASSWORD=' + admin, '--env', 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=trust'])
    lab.start(cid); until = time.monotonic() + 40
    while True:
        result = lab.call(['exec', cid, 'pg_isready', '-q', '-h', '127.0.0.1'], checked=False)
        if result['code'] == 0: break
        require(time.monotonic() < until, 'owned_postgres_not_ready'); time.sleep(.2)
    lab.psql(cid, "create role sikkerheit_owner login password '" + owner + "';\n"
        "create role sikkerheit_app login password '" + app + "' nobypassrls;\n"
        'create database sikkerheit owner sikkerheit_owner;\n', database='postgres')
    return cid


def connection(host, user, password):
    return 'Host=' + host + ';Database=sikkerheit;Username=' + user + ';Password=' + password + ';SSL Mode=Disable;GSS Encryption Mode=Disable;Timeout=5;Command Timeout=15;Maximum Pool Size=20'


def host(lab, network, pg, app, owner, volume, role, *, mode=None, invalid_managed=False):
    config = {
        'ASPNETCORE_ENVIRONMENT': 'Testing', 'ASPNETCORE_URLS': 'https://+:8443',
        'ASPNETCORE_Kestrel__Certificates__Default__Path': '/data/lab.pfx',
        'ASPNETCORE_Kestrel__Certificates__Default__Password': 'synthetic-runtime-only',
        'HOME': '/data/home', 'Auth__DevelopmentLogin': 'true',
        'ConnectionStrings__Sikkerheit': connection(pg, 'sikkerheit_app', app),
        'Database__MigrateOnStart': 'false', 'Jobs__Enabled': 'true' if mode is None else 'false',
        'Jobs__SchedulerEnabled': 'false', 'Jobs__CollectionConcurrency': '1', 'Jobs__MaintenanceConcurrency': '1',
        'Jobs__ExternalConcurrency': '1', 'AteraInventory__Enabled': 'false', 'AteraTickets__Enabled': 'false',
        'BrowserVersion__Enabled': 'false', 'Assurance__Enabled': 'false',
        'Storage__LocalDirectory': '/data/files', 'SecurityLog__Directory': '/data/security',
        'ExternalChecks__Managed__Enabled': 'true' if invalid_managed else 'false',
        'Cursors__Key': base64.b64encode(b'C' * 32).decode(), 'Agents__NonceKey': base64.b64encode(b'N' * 32).decode(),
        'Logging__LogLevel__Default': 'Warning',
    }
    if mode == 'migrate': config['ConnectionStrings__SikkerheitOwner'] = connection(pg, 'sikkerheit_owner', owner)
    args = ['--network', network, '--memory', '512m', '--cpus', '1', '--pids-limit', '128', '--read-only',
            '--ulimit', 'core=0:0',
            '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--tmpfs', '/tmp:rw,nosuid,nodev,size=67108864,uid=1654,gid=1654,mode=0700',
            '--mount', 'type=volume,src=' + volume + ',dst=/data']
    for key, value in config.items(): args += ['--env', key + '=' + value]
    cid = lab.create(role, lab.host_image, args, [] if mode is None else [mode])
    metadata = lab.inspect(cid)
    require(metadata['Config']['Entrypoint'] == ['dotnet', 'Sikkerheit.Host.dll'] and metadata['Config']['User'] == '1654:1654',
            'actual_image_entrypoint_and_user_required')
    if mode is not None:
        result = lab.call(['start', '--attach', cid], timeout=60, maximum=1024*1024, checked=False)
        lab.logs(cid, role + '.log')
        require(result['code'] == 0 and lab.inspect(cid)['State']['ExitCode'] == 0, 'actual_entrypoint_maintenance_failed')
        lab.remove(cid); return None
    lab.start(cid)
    return cid


def fingerprint(lab, cid):
    # Stable synthetic business state only; authenticated reads intentionally add audit/session rows.
    sql = """select json_build_object(
      'migrations',(select json_agg(x) from (select name,sha256 from schema_migrations order by name)x),
      'organizations',(select json_agg(x) from (select id,name,status,next_policy_version from organization order by id)x),
      'policies',(select json_agg(x) from (select organization_id,version,configuration from policy_revision order by organization_id,version)x),
      'devices',(select json_agg(x) from (select * from device order by organization_id,id)x),
      'observations',(select json_agg(x) from (select * from observation order by organization_id,id)x),
      'assessments',(select json_agg(x) from (select * from assessment order by organization_id,id)x),
      'findings',(select json_agg(x) from (select * from finding order by organization_id,id)x),
      'findingEvents',(select json_agg(x) from (select * from finding_event order by organization_id,id)x),
      'scanBatches',(select json_agg(x) from (select * from scan_batch order by organization_id,device_id,id)x),
      'reports',(select json_agg(x) from (select organization_id,id,state,snapshot,summary from report order by organization_id,id)x));"""
    value = json.loads(lab.psql(cid, sql)); raw = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    return value, hashlib.sha256(raw).hexdigest()


def isolation(lab, cid, orgs, app):
    proof = []
    for org in orgs:
        raw = lab.psql(cid, "begin;select app.set_scope('" + org + "');select json_build_object('organizations',"
            "(select count(*) from organization),'foreignPolicies',(select count(*) from policy_revision where organization_id<>'" + org + "'),"
            "'foreignDevices',(select count(*) from device where organization_id<>'" + org + "'),"
            "'foreignObservations',(select count(*) from observation where organization_id<>'" + org + "'));rollback;",
            role='sikkerheit_app', password=app)
        value = json.loads(next(line for line in raw.splitlines() if line.startswith('{')))
        require(value == {'organizations': 1, 'foreignPolicies': 0, 'foreignDevices': 0, 'foreignObservations': 0}, 'force_rls_isolation_failed'); proof.append(value)
    role = lab.psql(cid, "select (not rolsuper and not rolbypassrls)::text from pg_roles where rolname='sikkerheit_app';")
    forced = lab.psql(cid, "select bool_and(relrowsecurity and relforcerowsecurity)::text from pg_class where relnamespace='public'::regnamespace and relname in ('organization','policy_revision','device','observation','assessment','finding','report','scan_batch');")
    require(role == 'true' and forced == 'true', 'restricted_app_role_and_force_rls_required'); return proof


def run(args):
    image = args.image
    require(re.fullmatch('sha256:[a-f0-9]{64}', image) is not None, 'exact_host_image_required')
    require(not args.final or args.candidate_record is not None, 'final_candidate_record_required')
    candidate = None
    if args.candidate_record:
        require(args.candidate_record.is_file() and not args.candidate_record.is_symlink()
                and args.candidate_record.stat().st_size <= 65536, 'regular_candidate_record_required')
        candidate = json.loads(args.candidate_record.read_text())
        require(candidate['candidateImage'] == image and candidate['deployed'] is False, 'candidate_image_binding_failed')
    sources = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in Path(__file__).parent.glob('*.py')}
    pg = json.loads(bounded(['docker', '--context', 'desktop-linux', 'image', 'inspect', service_postgres()], timeout=20)['stdout'])[0]['Id']
    lab = Resources(args.work, image, pg); cert = key = pfx = None; relays = []; result = {'passed': False, 'finalQualification': args.final}
    try:
        image_info = lab.json(['image', 'inspect', image])[0]
        result.update({'image': image, 'imageArchitecture': image_info['Architecture'], 'postgresImage': pg,
                       'environment': 'Testing', 'productionVpsReadinessClaimed': False, 'deployed': False,
                       'harnessFiles': sources, 'dockerContext': 'desktop-linux'})
        frozen = lab.work / 'harness-source'; frozen.mkdir(mode=0o700)
        for name in sources: (frozen / name).write_bytes((Path(__file__).parent / name).read_bytes())
        if candidate is not None:
            result['candidateRecordSha256'] = hashlib.sha256(args.candidate_record.read_bytes()).hexdigest()
            result['worktreeInputSha256'] = candidate['worktreeInputSha256']
        cert, key, pfx = certificate(lab.work)
        network = lab.create_network(); live_data = lab.volume('live-data'); restored_data = lab.volume('restored-data')
        for volume, role in ((live_data, 'live'), (restored_data, 'restored')): seed_volume(lab, volume, pfx, role)
        admin, owner, app = (secrets.token_hex(24) for _ in range(3))
        live_pg = postgres(lab, network, 'pg-live', admin, owner, app)
        for n in range(2): host(lab, network, 'pg-live', app, owner, live_data, 'migrate-' + str(n), mode='migrate')
        rejected = host(lab, network, 'pg-live', app, owner, live_data, 'invalid-managed', invalid_managed=True)
        until = time.monotonic() + 20
        while lab.inspect(rejected)['State']['Running']:
            require(time.monotonic() < until, 'incomplete_managed_config_was_not_rejected'); time.sleep(.1)
        require(lab.inspect(rejected)['State']['ExitCode'] != 0, 'incomplete_managed_config_started')
        lab.logs(rejected, 'invalid-managed.log'); lab.remove(rejected)
        live_host = host(lab, network, 'pg-live', app, owner, live_data, 'live')
        live_relay = Relay(lab, live_pg, live_host); relays.append(live_relay)
        api = Api(live_relay.url, cert, lab.deadline); api.ready(); live_relay.set_phase('business'); api.login(); orgs = api.seed()
        agent = {'performed': False, 'reason': 'helper_not_configured'}
        if args.agent_helper:
            enrollment = api.request('POST', '/api/v1/organizations/' + orgs[0] + '/enrollment-keys', {'label': 'synthetic-runtime'}, status=201)
            config = {'baseUrl': api.url, 'organizationId': orgs[0], 'enrollmentKey': enrollment['enrollmentKey'], 'caCertificate': str(cert.resolve())}
            execution = bounded([args.dotnet, str(args.agent_helper.resolve())], data=json.dumps(config).encode(),
                timeout=min(90, lab.deadline-time.monotonic()), maximum=65536)
            if execution['code'] != 0:
                diagnostic = execution['stderr'].decode('utf-8', errors='replace').strip()
                require(False, diagnostic if re.fullmatch('host_runtime_agent_failed(?::[a-z0-9_]+)?', diagnostic)
                        else 'synthetic_windows_intake_helper_failed')
            agent = json.loads(execution['stdout'])
            require(not any(any(word in name.lower() for word in ('token', 'secret', 'enrollmentkey')) for name in agent),
                    'unexpected_auth_material_in_helper_proof')
            result['agentHelperSha256'] = hashlib.sha256(args.agent_helper.read_bytes()).hexdigest()
            agent['independentDatabase'] = verify_agent_rows(lab, live_pg, orgs[0], agent)
        report_id, report_sha = api.report(orgs[0])
        api.request('GET', '/api/v1/organizations/' + orgs[1] + '/reports/' + report_id + '/download', status=404)
        live_relay.set_phase('shutdown'); lab.stop(live_host)
        before, state_sha = fingerprint(lab, live_pg); before_rls = isolation(lab, live_pg, orgs, app)
        credentials = [row for row in before['findings'] or [] if row['organization_id'] == orgs[0]
            and row['check_id'] == 'WIN-025' and row['assessment_result'] == 'fail' and row['severity'] == 'critical']
        history = [row for row in before['findingEvents'] or [] if row['finding_id'] in {value['id'] for value in credentials}]
        require(credentials and history, 'nonempty_credential_finding_and_history_required')
        dump = lab.call(['exec', live_pg, 'pg_dump', '-Fc', '-U', 'postgres', '-d', 'sikkerheit'], timeout=40, maximum=16*1024*1024)
        require(len(dump) > 1000 and dump.startswith(b'PGDMP'), 'actual_custom_pg_dump_required')
        restored_pg = postgres(lab, network, 'pg-restored', admin, owner, app)
        lab.call(['exec', '--interactive', restored_pg, 'pg_restore', '--exit-on-error', '-U', 'postgres', '-d', 'sikkerheit'], data=dump, timeout=50, maximum=16*1024*1024)
        # ACL/ownership restore with precreated restricted roles; migrate verifies immutable embedded hashes again.
        host(lab, network, 'pg-restored', app, owner, restored_data, 'restore-migrate', mode='migrate')
        restored, restored_sha = fingerprint(lab, restored_pg)
        require(before == restored and state_sha == restored_sha, 'restored_business_rows_differ')
        after_rls = isolation(lab, restored_pg, orgs, app)
        if agent['performed']:
            require(verify_agent_rows(lab, restored_pg, orgs[0], agent) == agent['independentDatabase'], 'restored_windows_rows_differ')
        restored_host = host(lab, network, 'pg-restored', app, owner, restored_data, 'restored')
        restored_relay = Relay(lab, restored_pg, restored_host); relays.append(restored_relay)
        restored_api = Api(restored_relay.url, cert, lab.deadline); restored_api.ready(); restored_relay.set_phase('business'); restored_api.login()
        path = '/api/v1/organizations/' + orgs[0] + '/reports/' + report_id + '/download'
        restored_html = restored_api.request('GET', path, raw=True)
        require(hashlib.sha256(restored_html).hexdigest() == report_sha, 'restored_report_bytes_differ')
        restored_api.request('GET', '/api/v1/organizations/' + orgs[1] + '/reports/' + report_id + '/download', status=404)
        restored_relay.set_phase('readiness'); lab.stop(restored_host)
        lab.call(['restart', '--time', '10', restored_pg], timeout=25)
        until = time.monotonic() + 30
        while lab.call(['exec', restored_pg, 'pg_isready', '-q', '-h', '127.0.0.1'], checked=False)['code'] != 0:
            require(time.monotonic() < until, 'restored_postgres_restart_not_ready'); time.sleep(.2)
        require(fingerprint(lab, restored_pg)[1] == state_sha, 'postgres_restart_changed_business_rows')
        lab.call(['restart', '--time', '10', restored_host], timeout=25); restored_api.ready(); restored_relay.set_phase('business')
        require(restored_api.request('GET', '/api/v1/organizations/' + orgs[0])['id'] == orgs[0], 'restart_session_or_database_failed')
        require(hashlib.sha256(restored_api.request('GET', path, raw=True)).hexdigest() == report_sha, 'restart_report_bytes_differ')
        result.update({'passed': True, 'actualEntrypoint': True, 'migrationRepeats': 2, 'windowsIntake': agent,
            'organizationCount': len(orgs), 'policyVersions': 2, 'rowCounts': {name: len(values or []) for name, values in before.items()},
            'nonemptyCredentialFindingAndHistoryRestored': True,
            'credentialFindingCount': len(credentials), 'credentialHistoryEventCount': len(history),
            'credentialHistoryEventTypes': sorted({row['event_type'] for row in history}),
            'reportId': report_id, 'reportSha256': report_sha, 'crossOrganizationReportDenied': True,
            'dumpSha256': hashlib.sha256(dump).hexdigest(), 'dumpBytes': len(dump), 'businessRowsSha256': state_sha,
            'restoredBusinessRowsSha256': restored_sha, 'forceRlsBefore': before_rls, 'forceRlsRestored': after_rls,
            'sameReportAfterDbOnlyRestore': True, 'restartAuthenticatedApiAndReport': True, 'managedDisabled': True,
            'postgresRestartPreservedBusinessRows': True,
            'incompleteManagedConfigurationRejected': True, 'testingHealthAndAuthenticatedDbAvailability': True,
            'notClaimed': ['production_entra', 'production_s3_worm', 'offsite_backup', 'disaster_restore_replay', 'physical_windows_execution']})
        require(sources == {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in Path(__file__).parent.glob('*.py')},
                'runtime_harness_changed_during_execution')
    except Exception as error:
        result['passed'] = False
        result['failure'] = str(error)[:300]
        for cid, record in tuple(lab.containers.items()):
            try: lab.logs(cid, record['name'] + '.log')
            except Exception: pass
        raise
    finally:
        result['relays'] = []; relay_errors = []
        for relay in relays:
            try: result['relays'].append(relay.close())
            except Exception as error: relay_errors.append(type(error).__name__)
        for path in (key, pfx):
            if path is not None: path.unlink(missing_ok=True)
        try: result['cleanup'] = lab.cleanup()
        except Exception as error:
            result['passed'] = False; result['cleanupFailure'] = type(error).__name__; lab.save('result.json', result); raise
        if relay_errors: result['passed'] = False; result['relayCleanupErrors'] = relay_errors
        lab.save('result.json', result)
        require(not relay_errors, 'owned_relay_cleanup_failed')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True); parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--candidate-record', type=Path)
    parser.add_argument('--final', action='store_true'); parser.add_argument('--agent-helper', type=Path)
    parser.add_argument('--dotnet', default='dotnet')
    try: print(json.dumps(run(parser.parse_args())))
    except Exception as error: print('host_runtime_qualification_failed:' + type(error).__name__); raise SystemExit(1)
