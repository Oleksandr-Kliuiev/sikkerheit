"""Candidate04 entry point; prefixed by the existing scoped snapshot/archive/preservation helpers."""
import fcntl
import shutil

ARTIFACT = Path('/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04')
RELEASE = Path('/opt/sikkerheit/releases/company-m365-20261022-candidate04')
PREVIOUS = Path('/opt/sikkerheit/releases/company-m365-20261022-candidate03')
OLD_IMAGE = 'sha256:9555a75e8370d81e20b90a8a69d2a2ea7856aff2b868f0e5f9a1ef7b91d3e4ed'
NEW_IMAGE = 'sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3'
OLD_TAG = 'sikkerheit-vps:company-m365-pilot-20261022-candidate03'


def extra_state():
    sql = """
      begin read only;
      select json_build_object(
        'reports',(select count(*) from report),
        'reportJobs',(select count(*) from job where type='report_generate'),
        'queuedJobs',(select count(*) from job where state='queued'),
        'assessedM365Rows',(select count(*) from assessment where check_id like 'M365-%' and assessment_mode<>'informational'),
        'nonNullM365Results',(select count(*) from assessment where check_id like 'M365-%' and result is not null),
        'policy',(select configuration from policy_revision order by version desc limit 1));
      rollback;
      """
    value = json.loads(run(['docker','exec','sikkerheit-test-db-1','psql','-X','-qAt','-U','postgres',
                           '-d','sikkerheit','-v','ON_ERROR_STOP=1','-c',sql]))
    policy = value.pop('policy')
    ids = [key for key in policy['activeCheckIds'] if key.startswith('M365-')]
    value['m365Modes'] = {key:policy['checks'][key]['assessmentMode'] for key in sorted(ids)}
    if set(ids) != {'M365-00'+str(i) for i in range(1,7)} or any(mode!='informational' for mode in value['m365Modes'].values()):
        raise ValueError('unexpected_policy_modes')
    if any(value[key] != 0 for key in ['reports','reportJobs','queuedJobs','assessedM365Rows','nonNullM365Results']):
        raise ValueError('unexpected_report_or_assessment_state')
    return value


def composition(before):
    files = before['app']['composeFiles'].split(',')
    if files[:2] != [str(PREVIOUS/'infra/vps/compose.yml'),str(PREVIOUS/'infra/vps/compose.hostinger-test.yml')]:
        raise ValueError('unexpected_compose_files')
    old_env = Path(before['app']['envFile'])
    text = old_env.read_text()
    if text.count(OLD_TAG)!=1: raise ValueError('unexpected_old_environment')
    identity = json.loads((ARTIFACT/'identity.json').read_text())
    (ARTIFACT/'deployment.env').write_text(text.replace(OLD_TAG,identity['image']))
    old = ['docker','compose','--env-file',str(old_env),'--project-name','sikkerheit-test']
    new = ['docker','compose','--env-file',str(ARTIFACT/'deployment.env'),'--project-name','sikkerheit-test']
    for path in files:
        old += ['--file',path]
        new += ['--file',path.replace(str(PREVIOUS),str(RELEASE))]
    before_config = json.loads(run([*old,'--profile','maintenance','config','--format','json']))
    after_config = json.loads(run([*new,'--profile','maintenance','config','--format','json']))
    normalized = json.loads(json.dumps(after_config).replace(str(RELEASE),str(PREVIOUS)).replace(identity['image'],OLD_TAG))
    if normalized!=before_config: raise ValueError('change_wider_than_image')
    return old,new


def deploy_candidate():
    if (ARTIFACT/'deployment-result.json').exists(): raise ValueError('deployment_already_complete')
    extract(ARTIFACT/'deployment.tar',ARTIFACT)
    identity = json.loads((ARTIFACT/'identity.json').read_text())
    if identity['imageId']!=NEW_IMAGE or identity['previousImageId']!=OLD_IMAGE: raise ValueError('unqualified_candidate')
    for name,expected in identity['artifacts'].items():
        if digest(ARTIFACT/name)!=expected: raise ValueError('artifact_hash_changed')
    RELEASE.mkdir(mode=0o755)
    extract(ARTIFACT/'source-candidate.tar.gz',RELEASE)
    manifest=RELEASE/'source-manifest.json'
    if digest(manifest)!=identity['sourceManifestSha256']: raise ValueError('manifest_changed')
    for row in json.loads(manifest.read_text())['files']:
        if digest(RELEASE/row['path'])!=row['sha256']: raise ValueError('source_changed')
    run(['docker','load','--input',str(ARTIFACT/'image-candidate.tar.gz')],240)
    image=json.loads(run(['docker','image','inspect',identity['image']]))[0]
    if image['Id']!=NEW_IMAGE or image['Architecture']!='amd64': raise ValueError('loaded_image_changed')
    before=snapshot();extra=extra_state()
    if before['app']['imageId']!=OLD_IMAGE: raise ValueError('live_image_drift')
    write('before.json',before);write('before-extra.json',extra)
    old,new=composition(before)
    write('rollback.json',{'command':[*old,'up','--detach','--no-deps','--no-build','--pull','never','app'],
                           'previousImageId':OLD_IMAGE,'databaseRollbackNeeded':False})
    run(['systemctl','start','sikkerheit-company-pilot-backup.service'],240)
    wait_ready()
    with (ROOT/'.maintenance.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        preserve(before,snapshot())
        if extra_state()!=extra: raise ValueError('data_drift_before_update')
        original=json.loads(run(['docker','inspect',APP]))[0]
        validation=ARTIFACT/'compose.validation.yml'
        validation.write_text('services:\n  app:\n    networks:\n      outbound:\n        ipv4_address: !reset null\n')
        run([*new,'--file',str(validation),'run','--rm','--no-deps','--pull','never','app','check-configuration'])
        try:
            run([*new,'up','--detach','--no-deps','--no-build','--pull','never','app'])
            wait_ready()
            current=json.loads(run(['docker','inspect',APP]))[0]
            if current['Image']!=NEW_IMAGE: raise ValueError('wrong_running_image')
            if sorted(current['Config']['Env'])!=sorted(original['Config']['Env']): raise ValueError('environment_changed')
            mounts=lambda c:sorted((x['Source'],x['Destination'],x['RW']) for x in c['Mounts'])
            if mounts(current)!=mounts(original): raise ValueError('mounts_changed')
            assemblies={name:run(['docker','exec',APP,'sha256sum','/app/'+name]).decode().split()[0]
                        for name in ['Sikkerheit.Host.dll','Sikkerheit.Contracts.dll']}
            if assemblies['Sikkerheit.Host.dll']!=identity['hostAssemblySha256'] or assemblies['Sikkerheit.Contracts.dll']!=identity['contractsAssemblySha256']:
                raise ValueError('assembly_changed')
            after=snapshot();neighbors=preserve(before,after)
            if extra_state()!=extra: raise ValueError('assessment_or_report_state_changed')
            if after['app']['jobsEnabled']!='false' or after['app']['schedulerEnabled']!='false': raise ValueError('jobs_enabled')
        except Exception:
            run([*old,'up','--detach','--no-deps','--no-build','--pull','never','app'])
            wait_ready();write('rollback-executed.json',{'ready':request('/ready'),'imageId':snapshot()['app']['imageId']})
            raise
        escrow=ROOT/'offline-material/company-m365-candidate04';escrow.mkdir(mode=0o700)
        for name in ['identity.json','source-candidate.tar.gz','source-manifest.json']:
            shutil.copyfile(RELEASE/name if name=='source-manifest.json' else ARTIFACT/name,escrow/name)
        write('after.json',after)
        result={'deployed':True,'imageId':NEW_IMAGE,'previousImageId':OLD_IMAGE,'assemblies':assemblies,
            'neighborContainersPreserved':neighbors,'m365DatabaseUnchanged':True,'protectedFilesUnchanged':True,
            'caddyAndNetworksUnchanged':True,'environmentAndMountsUnchanged':True,'migrationsRun':False,
            'assessmentEnabled':False,'jobsEnabled':False,'schedulerEnabled':False,'productionReportsCreated':False}
        write('deployment-result.json',result)
    return result


def post_backup_candidate():
    before=json.loads((ARTIFACT/'before.json').read_text())
    run(['systemctl','start','sikkerheit-company-pilot-backup.service'],240)
    wait_ready();after=snapshot();neighbors=preserve(before,after)
    if after['app']['imageId']!=NEW_IMAGE or after['app']['jobsEnabled']!='false' or after['app']['schedulerEnabled']!='false':
        raise ValueError('post_backup_state_changed')
    extra=extra_state()
    if extra!=json.loads((ARTIFACT/'before-extra.json').read_text()): raise ValueError('post_backup_data_changed')
    write('post-backup.json',after)
    return {'imageId':NEW_IMAGE,'backup':after['backup'],'neighborsPreserved':neighbors,'extra':extra,'ready':True}


def final_readback():
    before=json.loads((ARTIFACT/'before.json').read_text());after=snapshot()
    neighbors=preserve(before,after);extra=extra_state()
    if extra!=json.loads((ARTIFACT/'before-extra.json').read_text()): raise ValueError('final_data_changed')
    if after['app']['imageId']!=NEW_IMAGE or after['app']['jobsEnabled']!='false' or after['app']['schedulerEnabled']!='false':
        raise ValueError('final_app_state_changed')
    if (ARTIFACT/'PortalReadonlyReportProbe.dll').exists(): raise ValueError('diagnostic_cleanup_incomplete')
    return {'imageId':NEW_IMAGE,'neighborContainersPreserved':neighbors,'m365HashesUnchanged':True,
        'protectedConfigAndCredentialsUnchanged':True,'caddyAndNetworksUnchanged':True,
        'extra':extra,'health':after['health']['status'],'ready':after['ready']['status'],
        'diagnosticFileRemoved':True,'backup':after['backup'],'sourcePath':after['sourcePath'],
        'jobsEnabled':False,'schedulerEnabled':False}


if __name__=='__main__':
    os.umask(0o077)
    actions={'preflight':lambda:{'snapshot':preflight(),'extra':extra_state()},'snapshot':snapshot,
             'create-artifact':create_artifact,'deploy':deploy_candidate,'post-backup':post_backup_candidate,
             'extra':extra_state,'final':final_readback}
    print(json.dumps(actions[sys.argv[1]]()))
