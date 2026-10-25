"""Produce reviewable VPS-only VPN ingress and company-monitor proposals. Does not contact or mutate VPS."""
import ast
import hashlib
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/macos-vps-20261023'
NODE = 'sikkerheit-vps-mac-lab-20261024'
DOMAIN = NODE + '.tail12766b.ts.net'
TARGET = '/srv/sikkerheit-test-artifacts/macos-agent-vps-20261024'
TAILSCALE = 'tailscale/tailscale@sha256:99691662a2e82fbfd2bf55db0fd52bacd2f4664ce6fd1deca3746a024144a2b7'


def prepare():
    os.umask(0o077)
    base = json.loads((WORK / 'preflight.json').read_text())
    auxiliary = json.loads((WORK / 'observation-proxy-baseline.json').read_text())
    if base['app']['imageId'] != 'sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3':
        raise ValueError('Expected exact candidate04 before planning')
    out = WORK / 'proposal'; out.mkdir(mode=0o700, exist_ok=False)
    fragment = '\n# BEGIN SIKKERHEIT MACOS VPS LAB 20261024\n' + f'''http://{DOMAIN}:18081 {{
    bind 127.0.0.1
    @agent path /api/v1/agent/*
    handle @agent {{
        reverse_proxy 172.30.42.3:8080 {{
            header_up Host {DOMAIN}
            header_up X-Forwarded-Proto https
        }}
    }}
    handle {{
        respond 404
    }}
}}
# END SIKKERHEIT MACOS VPS LAB 20261024
'''
    (out / 'Caddyfile.baseline').write_text(base['caddyfile'])
    (out / 'Caddyfile.fragment').write_text(fragment)
    (out / 'Caddyfile.proposed').write_text(base['caddyfile'].rstrip() + '\n' + fragment)
    (out / 'compose.agent-host.json').write_text(json.dumps({'services':{'app':{'environment':{'Hosting__AgentHosts__0': DOMAIN}}}},indent=2)+'\n')
    sidecar = {'services':{'vpn':{'image':TAILSCALE,'container_name':'sikkerheit-macos-vps-lab',
        'network_mode':'container:atlas-edge-caddy-1','restart':'no','read_only':True,'cap_drop':['ALL'],
        'security_opt':['no-new-privileges:true'],'mem_limit':'256m','cpus':0.5,
        'tmpfs':['/tmp:size=64m,mode=1777','/var/run/tailscale:size=4m,mode=0700','/var/lib/tailscale:size=16m,mode=0700'],
        'entrypoint':['tailscaled'],'command':['--tun=userspace-networking','--socket=/var/run/tailscale/tailscaled.sock',
            '--state=mem:','--statedir=/var/lib/tailscale','--port=0'],
        'labels':{'sikkerheit.lab':'macos-vps-20261024'}}}}
    (out / 'compose.vpn.json').write_text(json.dumps(sidecar,indent=2)+'\n')
    # Preserve the existing deployed operator script byte-for-byte except this helper and its SQL call.
    old = auxiliary['controlSource']; marker='def metadata():'
    if old.count(marker)!=1: raise ValueError('Unexpected deployed control structure')
    scope = (ROOT/'tools/pilot/company_observation_scope.py').read_text()
    proposed = old.replace(marker,scope+'\n\n'+marker)
    parsed = ast.parse(old); function = next(n for n in parsed.body if isinstance(n,ast.FunctionDef) and n.name=='metadata')
    value = next(n for n in function.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='value' for t in n.targets))
    lines=proposed.splitlines(keepends=True)
    offset = len(scope.splitlines()) + 2
    lines.insert(value.lineno-1+offset,'    sql=scope_company_sql(sql,ORG)\n')
    proposed=''.join(lines); ast.parse(proposed)
    (out/'control.baseline.py').write_text(old);(out/'control.proposed.py').write_text(proposed)
    # Extract the actual statement for a read-only PostgreSQL comparison; do not execute control's main entry point.
    sql = next(n.value.value for n in function.body if isinstance(n,ast.Assign) and isinstance(n.value,ast.Constant)
               and any(isinstance(t,ast.Name) and t.id=='sql' for t in n.targets))
    namespace={};exec(compile(scope,'company_observation_scope.py','exec'),namespace)
    (out/'monitor.baseline.sql').write_text(sql)
    (out/'monitor.proposed.sql').write_text(namespace['scope_company_sql'](sql,'01a16311-1796-750c-907d-f878392c5bb2'))
    plan={'kind':'macos-installed-to-existing-vps','applied':False,'target':TARGET,'nodeName':NODE,'origin':'https://'+DOMAIN+'/',
        'backendImageUnchanged':base['app']['imageId'],'databaseMigrations':False,'checkIds':['MAC-%03d'%i for i in range(1,9)],
        'configurationVersion':1,'organizationScope':'new isolated informational macOS lab; no tenant connection',
        'companyPolicyAndScheduleUnchanged':True,'temporaryRuntimeChange':{'Hosting__AgentHosts__0':DOMAIN},
        'vpn':{'image':TAILSCALE,'userspace':True,'ephemeralMemoryOnlyState':True,'systemServiceInstalled':False,'kernelTun':False,'publicDns':False,
            'funnel':False,'auth':'interactive owner node authorization; no reusable auth key'},
        'path':['Mac mini system launchd','Tailscale HTTPS Serve on VPS','Caddy loopback 127.0.0.1:18081 in shared container network namespace','existing app','existing PostgreSQL'],
        'persistentOperatorFix':'Scope company monitoring to its organization, including after disabled lab org remains retained',
        'rollback':['Stop Serve and logout/remove only the new VPN node/container/state',
            'Remove only the exact marked Caddy fragment; validate and reload without replacing other current routes',
            'Remove only own agent-host overlay; preserve jobs/scheduler and recheck current image before app-only restart'],
        'cleanup':['Revoke only lab device/enrollment key via authenticated production API',
            'Disable lab organization; retain audited history under ordinary retention, no SQL hard delete',
            'Remove only own fresh mini installation/default keys/root/stages/launcher'],
        'maximumIngressMinutes':45,'requiresApproval':['temporary VPS deployment/app restart/shared Caddy reload',
            'new VPN node authorization','lab organization/enrollment key and restrictive API journal records','scoped monitor fix'],
        'files':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir() if p.is_file()}}
    (out/'plan.json').write_text(json.dumps(plan,indent=2)+'\n')
    print(json.dumps({'prepared':True,'applied':False,'nodeName':NODE,'imageUpgrade':False,'migrations':False,'nativeChecks':8}))


if __name__ == '__main__': prepare()
