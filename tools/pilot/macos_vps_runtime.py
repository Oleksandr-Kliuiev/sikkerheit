"""Approved, bounded VPN ingress for the existing VPS app; run only from its private frozen artifact directory."""
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path('/srv/sikkerheit-test')
HERE = Path('/srv/sikkerheit-test-artifacts/macos-agent-vps-20261024')
APP = 'sikkerheit-test-app-1'
VPN = 'sikkerheit-macos-vps-lab'
CADDY = 'atlas-edge-caddy-1'
DOMAIN = 'sikkerheit-vps-mac-lab-20261024.tail12766b.ts.net'
CONTROL = Path('/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04/observation/control.py')
CADDYFILE = Path('/etc/atlas-edge/Caddyfile')
os.umask(0o077)


def run(args, check=True, timeout=120):
    r = subprocess.run(args, capture_output=True, timeout=timeout)
    if check and r.returncode:
        (HERE / ('command-error-' + str(time.time_ns()) + '.private')).write_bytes(r.stdout + r.stderr)
        raise RuntimeError('Command failed: ' + args[0])
    return r


def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()


def save(name, value): (HERE / (name + '.json')).write_text(json.dumps(value, indent=2) + '\n')


def inspect(name): return json.loads(run(['docker', 'inspect', name]).stdout)[0]


def request():
    c = http.client.HTTPConnection('127.0.0.1', 18080, timeout=10)
    try:
        c.request('GET', '/ready', headers={'Host': 'sikkerheit.vardahei.tech'})
        r = c.getresponse(); r.read(); return r.status
    finally: c.close()


def ready():
    for _ in range(45):
        try:
            if request() == 200: return
        except (OSError, http.client.HTTPException): pass
        time.sleep(1)
    raise RuntimeError('Application readiness timeout')


def state():
    a = inspect(APP); env = dict(s.split('=', 1) for s in a['Config']['Env'] if '=' in s)
    containers = json.loads(run(['docker', 'inspect', *run(['docker', 'ps', '-aq']).stdout.decode().split()]).stdout)
    sql = """begin read only;set local statement_timeout='10s';select json_build_object(
    'runningJobs',(select count(*) from job where state='running'),
    'organizationHash',(select md5(string_agg(row_to_json(t)::text,'' order by id)) from organization t where id='01a16311-1796-750c-907d-f878392c5bb2'),
    'policyHash',(select md5(string_agg(row_to_json(t)::text,'' order by version)) from policy_revision t where organization_id='01a16311-1796-750c-907d-f878392c5bb2'),
    'graphHash',(select md5(string_agg(row_to_json(t)::text,'' order by id)) from observation t where organization_id='01a16311-1796-750c-907d-f878392c5bb2' and source='graph'),
    'runHash',(select md5(string_agg(row_to_json(t)::text,'' order by id)) from collection_run t where organization_id='01a16311-1796-750c-907d-f878392c5bb2'));rollback;"""
    db = json.loads(run(['docker','exec','sikkerheit-test-db-1','psql','-X','-qAt','-U','postgres','-d','sikkerheit','-v','ON_ERROR_STOP=1','-c',sql]).stdout)
    paths = [ROOT/'config/appsettings.vps.json']
    paths += [p for d in ['certificates','runtime-secrets','db-secrets','restore-credentials'] for p in (ROOT/d).rglob('*') if p.is_file()]
    return {'image':a['Image'],'appId':a['Id'],'jobs':env.get('Jobs__Enabled'),'scheduler':env.get('Jobs__SchedulerEnabled'),
        'agentHost':env.get('Hosting__AgentHosts__0'),'migrate':env.get('Database__MigrateOnStart'),
        'labels':a['Config']['Labels'],'ready':request(),'company':db,'protectedHashes':{str(p):sha(p) for p in paths},
        'neighbors':{c['Name']:{'id':c['Id'],'startedAt':c['State']['StartedAt'],'status':c['State']['Status']}
            for c in containers if c['Name'] not in ['/'+APP,'/'+VPN]}}


def command(labels):
    cmd = ['docker','compose','--env-file',labels['com.docker.compose.project.environment_file'],'--project-name','sikkerheit-test']
    for file in labels['com.docker.compose.project.config_files'].split(','): cmd += ['--file',file]
    return cmd


def write_in_place(path, data):
    before = path.stat()
    if path.is_symlink(): raise RuntimeError('Symlink target refused')
    with path.open('r+b') as f: f.seek(0); f.write(data); f.truncate(); f.flush(); os.fsync(f.fileno())
    after = path.stat()
    if (before.st_ino,before.st_uid,before.st_gid,before.st_mode)!=(after.st_ino,after.st_uid,after.st_gid,after.st_mode):
        raise RuntimeError('Bind mount file identity changed')


def caddy_validate(path):
    target = '/tmp/sikkerheit-macos-vps-20261024.Caddyfile'
    run(['docker','cp',str(path),CADDY+':'+target])
    run(['docker','exec',CADDY,'caddy','validate','--config',target,'--adapter','caddyfile'])


def reload(): run(['docker','exec',CADDY,'caddy','reload','--config','/etc/caddy/Caddyfile','--adapter','caddyfile'])


def apply():
    plan = json.loads((HERE/'plan.json').read_text())
    for name, digest in plan['files'].items():
        if sha(HERE/name)!=digest: raise RuntimeError('Frozen proposal mismatch')
    if (HERE/'before.json').exists(): raise RuntimeError('Already attempted; inspect state before retry')
    before = state(); save('before', before)
    if before['image']!=plan['backendImageUnchanged'] or before['ready']!=200 or before['migrate']!='false': raise RuntimeError('Deployment baseline changed')
    if before['jobs']!='true' or before['scheduler']!='true' or before['agentHost']!='disabled.invalid': raise RuntimeError('Runtime baseline changed')
    if before['company']['runningJobs']: raise RuntimeError('Running job; retry later without changing it')
    if CADDYFILE.read_bytes()!=(HERE/'Caddyfile.baseline').read_bytes() or CONTROL.read_bytes()!=(HERE/'control.baseline.py').read_bytes():
        raise RuntimeError('Proxy/operator baseline changed')
    base = command(before['labels']); save('base-command',base)
    proposed = [*base,'--file',str(HERE/'compose.agent-host.json')]
    a = json.loads(run([*base,'config','--format','json']).stdout)
    b = json.loads(run([*proposed,'config','--format','json']).stdout)
    b['services']['app']['environment']['Hosting__AgentHosts__0']='disabled.invalid'
    if a!=b: raise RuntimeError('Overlay exceeds one agent hostname')
    caddy_validate(HERE/'Caddyfile.proposed')
    # Arm rollback before making service changes. Cleanup preserves later unrelated proxy edits.
    run(['systemd-run','--unit=sikkerheit-macos-vps-expire','--on-active=45m','--timer-property=AccuracySec=1s',
         '/usr/bin/python3','-I',str(HERE/'runtime.py'),'close'])
    try:
        write_in_place(CONTROL,(HERE/'control.proposed.py').read_bytes())
        write_in_place(CADDYFILE,(HERE/'Caddyfile.proposed').read_bytes()); reload()
        with (ROOT/'.maintenance.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            run([*proposed,'up','--detach','--no-deps','--no-build','--pull','never','app'],timeout=180)
        ready(); after = state(); save('after-apply',after)
        for key in ['image','jobs','scheduler','migrate','neighbors','protectedHashes']:
            if before[key]!=after[key]: raise RuntimeError('Preservation failure: '+key)
        for key in ['organizationHash','policyHash','graphHash','runHash']:
            if before['company'][key]!=after['company'][key]: raise RuntimeError('Company data changed: '+key)
        if after['agentHost']!=DOMAIN: raise RuntimeError('Agent hostname not applied')
        run(['docker','compose','--project-name','sikkerheit-macos-vps-lab','--file',str(HERE/'compose.vpn.json'),'up','--detach'],timeout=240)
        print(json.dumps({'applied':True,'sameImage':True,'companyPreserved':True,'neighborsPreserved':len(before['neighbors']),
            'jobs':after['jobs'],'scheduler':after['scheduler'],'vpnStarted':True}))
    except BaseException:
        close(); raise


def vpn_status():
    r = run(['docker','exec',VPN,'tailscale','status','--json'],check=False)
    if r.returncode: return {'running':False}
    s = json.loads(r.stdout)
    return {'running':True,'backendState':s.get('BackendState'),'authUrl':s.get('AuthURL'),
        'dnsName':s.get('Self',{}).get('DNSName'),'ips':s.get('Self',{}).get('TailscaleIPs')}


def close():
    preservation_drift=[]
    # The VPN closes even if another operator changed the app/proxy in the meantime.
    if run(['docker','inspect',VPN],check=False).returncode==0:
        v = inspect(VPN)
        if v['Config'].get('Labels',{}).get('sikkerheit.lab')!='macos-vps-20261024': raise RuntimeError('Foreign VPN container')
        run(['docker','exec',VPN,'tailscale','serve','reset'],check=False,timeout=20)
        run(['docker','exec',VPN,'tailscale','logout'],check=False,timeout=20)
        run(['docker','stop','--time','15',VPN],check=False,timeout=30);run(['docker','rm',VPN])
    fragment = (HERE/'Caddyfile.fragment').read_text(); current = CADDYFILE.read_text()
    if fragment in current:
        if current.count(fragment)!=1: raise RuntimeError('Ambiguous own proxy fragment')
        path = HERE/'Caddyfile.cleanup'; path.write_text(current.replace(fragment,''));caddy_validate(path)
        write_in_place(CADDYFILE,path.read_bytes());reload()
    if (HERE/'base-command.json').exists():
        before=json.loads((HERE/'before.json').read_text());now=state()
        if now['agentHost']==DOMAIN:
            if now['image']!=before['image']: raise RuntimeError('New app image; own ingress closed, manual overlay review required')
            base=json.loads((HERE/'base-command.json').read_text())
            with (ROOT/'.maintenance.lock').open('a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                run([*base,'up','--detach','--no-deps','--no-build','--pull','never','app'],timeout=180)
            ready()
        after=state();save('after-close',after)
        if after['agentHost']!='disabled.invalid' or after['image']!=before['image']: raise RuntimeError('Runtime rollback incomplete')
        for key in ['jobs','scheduler','neighbors','protectedHashes']:
            if after[key]!=before[key]:preservation_drift.append(key)
        for key in ['organizationHash','policyHash','graphHash','runHash']:
            if after['company'][key]!=before['company'][key]:preservation_drift.append('company.'+key)
    run(['systemctl','stop','sikkerheit-macos-vps-expire.timer'],check=False)
    save('cleanup',{'closed':True,'vpnRemoved':True,'agentHost':'disabled.invalid','companyMonitorScopeRetained':True,'preservationDrift':preservation_drift})
    if preservation_drift:raise RuntimeError('Ingress closed; preservation drift requires review: '+','.join(preservation_drift))
    print(json.dumps({'closed':True,'vpnRemoved':True,'agentHost':'disabled.invalid'}))


if __name__=='__main__':
    mode=sys.argv[1]
    if mode=='apply': apply()
    elif mode=='status': print(json.dumps(vpn_status()))
    elif mode=='auth':
        run(['docker','exec',VPN,'tailscale','up','--hostname=sikkerheit-vps-mac-lab-20261024',
             '--accept-dns=false','--accept-routes=false','--ssh=false','--timeout=2s'],check=False,timeout=15)
        print(json.dumps(vpn_status()))
    elif mode=='serve':
        status=vpn_status()
        if status.get('backendState')!='Running' or (status.get('dnsName') or '').rstrip('.')!=DOMAIN:
            raise RuntimeError('Expected authenticated exact VPN hostname')
        run(['docker','exec',VPN,'tailscale','serve','--bg','--https=443','http://127.0.0.1:18081'])
        print(json.dumps({'serveEnabled':True,'origin':'https://'+DOMAIN+'/'}))
    elif mode=='close': close()
    else: raise ValueError('Unknown mode')
