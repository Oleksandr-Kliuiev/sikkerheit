"""Apply the approved additive proxy diff without recreating the shared Caddy container."""
import argparse
import os

from company_deployment import PRELUDE, remote


PROXY = PRELUDE + '''
proxy=artifact/'proxy'
caddy=pathlib.Path('/etc/atlas-edge/Caddyfile')
edge=pathlib.Path('/opt/atlas/deploy/edge.compose.yaml')
proposal=json.loads((artifact/'proposals/baseline-and-proposal.json').read_text())
def verify_baseline():
    for entry in proposal['files']:
        if digest(pathlib.Path(entry['target']))!=entry['baselineSha256']: raise ValueError('proxy_baseline_changed')
def copy_in_place(path,data):
    before=path.stat()
    with path.open('r+b') as stream:
        stream.seek(0);stream.write(data);stream.truncate();stream.flush();os.fsync(stream.fileno())
    after=path.stat()
    if (before.st_ino,before.st_uid,before.st_gid,before.st_mode)!=(after.st_ino,after.st_uid,after.st_gid,after.st_mode): raise ValueError('proxy_file_identity_changed')
def default_route():
    lines=run(['docker','exec','atlas-edge-caddy-1','cat','/proc/net/route']).decode().splitlines()[1:]
    return [line.split()[:8] for line in lines if line.split()[1]=='00000000']
'''


def prepare():
    return remote(PROXY + '''
verify_baseline()
if request('/ready')!=200: raise ValueError('backend_not_ready')
proxy.mkdir(mode=0o700,exist_ok=True)
if (proxy/'validation.json').exists(): raise ValueError('proxy_already_prepared')
(proxy/'Caddyfile.before').write_bytes(caddy.read_bytes())
(proxy/'edge.compose.before.yaml').write_bytes(edge.read_bytes())
(proxy/'runtime.before.private.json').write_bytes(run(['docker','exec','atlas-edge-caddy-1','wget','-qO-','http://127.0.0.1:2019/config/']))
for entry in proposal['files']:
    original=pathlib.Path(entry['target'])
    target=proxy/('Caddyfile.proposed' if original==caddy else 'edge.compose.proposed.yaml')
    result=subprocess.run(['patch','--silent','--output',str(target),str(original)],
        input=(artifact/'proposals'/entry['patch']).read_bytes(),capture_output=True)
    if result.returncode or digest(target)!=entry['proposedSha256']: raise ValueError('exact_proxy_patch_mismatch')
run(['docker','compose','--project-name','atlas-edge','--file',str(proxy/'edge.compose.proposed.yaml'),'config','--quiet'])
temporary='/tmp/sikkerheit-company-m365-20261022.Caddyfile'
run(['docker','cp',str(proxy/'Caddyfile.proposed'),'atlas-edge-caddy-1:'+temporary])
run(['docker','exec','atlas-edge-caddy-1','caddy','validate','--config',temporary,'--adapter','caddyfile'])
for name,path in [('before','/etc/caddy/Caddyfile'),('proposed',temporary)]:
    (proxy/('adapted.'+name+'.private.json')).write_bytes(run(['docker','exec','atlas-edge-caddy-1','caddy','adapt','--config',path,'--adapter','caddyfile','--pretty']))
def routes(document):
    result={}
    def visit(value):
        if isinstance(value,dict):
            match=value.get('match',[])
            if isinstance(match,list):
                for matcher in match:
                    if isinstance(matcher,dict):
                        for host in matcher.get('host',[]): result[host]=value
            for item in value.values(): visit(item)
        elif isinstance(value,list):
            for item in value: visit(item)
    visit(document)
    return result
old=routes(json.loads((proxy/'adapted.before.private.json').read_text()))
new=routes(json.loads((proxy/'adapted.proposed.private.json').read_text()))
def normalize_groups(route):
    # Caddy renumbers generated group IDs when an earlier site adds a group.
    # Preserve every value and the group equivalence relation within each route.
    import re
    groups={}
    def visit(value):
        if isinstance(value,dict):
            result={}
            for key,item in value.items():
                if key=='group' and isinstance(item,str) and re.fullmatch('group[0-9]+',item):
                    result[key]=groups.setdefault(item,'generated-'+str(len(groups)))
                else: result[key]=visit(item)
            return result
        if isinstance(value,list): return [visit(v) for v in value]
        return value
    return visit(route)
if set(new)-set(old)!={'sikkerheit.vardahei.tech'} or any(normalize_groups(old[h])!=normalize_groups(new.get(h)) for h in old): raise ValueError('neighbor_routes_changed')
state={'validated':True,'oldVirtualHosts':sorted(old),'addedVirtualHost':'sikkerheit.vardahei.tech',
    'neighborRoutesPreserved':True,'generatedGroupNamesNormalized':True}
(proxy/'validation.json').write_text(json.dumps(state,indent=2))
print(json.dumps(state))
''', 'proxy-prepare')


def apply():
    return remote(PROXY + '''
verify_baseline()
if not json.loads((proxy/'validation.json').read_text())['validated'] or request('/ready')!=200: raise ValueError('ready_and_validated_required')
before=json.loads(run(['docker','inspect','atlas-edge-caddy-1']))[0]
if before['Id']!=proposal['caddy']['id'] or 'sikkerheit-test_outbound' in before['NetworkSettings']['Networks']: raise ValueError('unexpected_proxy_identity_or_network')
gateway=default_route()
run(['docker','network','connect','--ip','172.30.42.2','--gw-priority','-1','sikkerheit-test_outbound','atlas-edge-caddy-1'])
try:
    if default_route()!=gateway: raise ValueError('proxy_default_route_changed')
    run(['docker','exec','atlas-edge-caddy-1','wget','-qO-','--header=Host: sikkerheit.vardahei.tech','http://172.30.42.3:8080/ready'])
    copy_in_place(edge,(proxy/'edge.compose.proposed.yaml').read_bytes())
    copy_in_place(caddy,(proxy/'Caddyfile.proposed').read_bytes())
    mounted=run(['docker','exec','atlas-edge-caddy-1','cat','/etc/caddy/Caddyfile'])
    if hashlib.sha256(mounted).hexdigest()!=digest(caddy): raise ValueError('bind_mount_file_differs')
    run(['docker','exec','atlas-edge-caddy-1','caddy','reload','--config','/etc/caddy/Caddyfile','--adapter','caddyfile'])
except Exception:
    copy_in_place(caddy,(proxy/'Caddyfile.before').read_bytes())
    copy_in_place(edge,(proxy/'edge.compose.before.yaml').read_bytes())
    run(['docker','exec','atlas-edge-caddy-1','caddy','reload','--config','/etc/caddy/Caddyfile','--adapter','caddyfile'])
    run(['docker','network','disconnect','sikkerheit-test_outbound','atlas-edge-caddy-1'])
    raise
after=json.loads(run(['docker','inspect','atlas-edge-caddy-1']))[0]
if (before['Id'],before['State']['StartedAt'])!=(after['Id'],after['State']['StartedAt']): raise ValueError('proxy_recreated')
if after['NetworkSettings']['Networks']['atlas_edge']['IPAddress']!=before['NetworkSettings']['Networks']['atlas_edge']['IPAddress']: raise ValueError('original_proxy_ip_changed')
if 'sikkerheit-test_database' in after['NetworkSettings']['Networks']: raise ValueError('proxy_in_database_network')
(proxy/'runtime.after.private.json').write_bytes(run(['docker','exec','atlas-edge-caddy-1','wget','-qO-','http://127.0.0.1:2019/config/']))
state={'proxyApplied':True,'caddyContainerPreserved':True,'defaultRoutePreserved':default_route()==gateway,
    'caddySha256':digest(caddy),'edgeComposeSha256':digest(edge),'onlyAddedHost':'sikkerheit.vardahei.tech'}
(proxy/'apply-result.json').write_text(json.dumps(state,indent=2))
print(json.dumps(state))
''', 'proxy-apply')


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase',choices=['prepare','apply'])
    args=parser.parse_args()
    os.umask(0o077)
    prepare() if args.phase=='prepare' else apply()
