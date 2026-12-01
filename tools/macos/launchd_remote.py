"""Stage/fetch/clean only the approved Mac mini launchd lab. Owner runs sudo locally."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import uuid
import zipfile

HOST = 'vardahei-mac-mini'
OPTIONS = ['-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=10']


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def command(args):
    r = subprocess.run(args, capture_output=True, timeout=240, check=False)
    if r.returncode: raise RuntimeError(r.stderr.decode(errors='replace')[-700:])
    return r.stdout.decode().strip()


def remote(code, data):
    prefix = 'import base64,json;data=json.loads(base64.b64decode(' + repr(base64.b64encode(json.dumps(data).encode()).decode()) + '));'
    return command(['ssh', *OPTIONS, HOST, '/usr/bin/python3 -c ' + shlex.quote(prefix + code)])


def stage(frozen, work, scenario="launchd"):
    if scenario not in ("launchd", "enrollment", "vps"): raise ValueError("Unknown scenario")
    archive = frozen / 'launchd-bundle.zip'
    if digest(archive) != (frozen / 'archive.sha256').read_text().strip(): raise ValueError('Archive mismatch')
    work.mkdir(mode=0o700, parents=True, exist_ok=False)
    info = json.loads(remote("import os,platform;from pathlib import Path;print(json.dumps({'uid':os.getuid(),'home':str(Path.home()),'arch':platform.machine()}))", {}))
    if info['uid'] < 500 or info['arch'] != 'arm64': raise ValueError('Expected selected ARM64 Mac owner')
    ident = uuid.uuid4().hex; folder = info['home'] + '/SikkerheitLaunchdLab-' + ident
    launcher = info['home'] + '/sikkerheit-' + scenario + '-' + ident[:8] + '.sh'
    entry = {'launchd':'launchd_lab.py','enrollment':'enrollment_lab.py','vps':'vps_enrollment_lab.py'}[scenario]
    script = '#!/bin/sh\nset -eu\nexec /usr/bin/python3 -I ' + shlex.quote(folder + '/' + entry) + ' --work ' + shlex.quote(folder) + '\n'
    profile = {'identifier': ident, 'ownerUid': info['uid'], 'remote': folder, 'launcher': launcher,
               'launcherSha256': hashlib.sha256(script.encode()).hexdigest(), 'archiveSha256': digest(archive),
               'manifestSha256': digest(frozen / 'bundle/bundle-manifest.json')}
    (work / 'stage.json').write_text(json.dumps(profile, indent=2) + '\n')
    remote("from pathlib import Path;p=Path(data['remote']);p.mkdir(mode=0o700);(p/'profile.json').write_text(json.dumps(data))", profile)
    command(['scp', *OPTIONS, str(archive), HOST + ':' + folder + '/bundle.zip'])
    remote("""
import hashlib,zipfile,os
from pathlib import Path
p=Path(data['remote'])
assert hashlib.sha256((p/'bundle.zip').read_bytes()).hexdigest()==data['archiveSha256']
with zipfile.ZipFile(p/'bundle.zip') as z:
    assert sum(i.file_size for i in z.infolist())<256*1024*1024
    for item in z.infolist():
        rel=Path(item.filename)
        assert not rel.is_absolute() and '..' not in rel.parts and not item.is_dir()
        dest=p/rel;dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        assert not dest.exists()
        dest.write_bytes(z.read(item));dest.chmod(0o600)
assert hashlib.sha256((p/'bundle-manifest.json').read_bytes()).hexdigest()==data['manifestSha256']
for name,sha in json.loads((p/'bundle-manifest.json').read_text()).items():
    assert hashlib.sha256((p/name).read_bytes()).hexdigest()==sha
print(json.dumps({'staged':True,'filesVerified':len(json.loads((p/'bundle-manifest.json').read_text()))}))
""", profile)
    remote("from pathlib import Path;p=Path(data['launcher']);f=p.open('x');f.write(data['script']);f.close();p.chmod(0o700)", {**profile, 'script': script})
    print('sudo /bin/sh ' + shlex.quote(launcher))


def fetch(work):
    profile = json.loads((work / 'stage.json').read_text())
    info = json.loads(remote("""
import hashlib,zipfile
from pathlib import Path
p=Path(data['remote']);assert json.loads((p/'profile.json').read_text())['identifier']==data['identifier']
r=json.loads((p/'evidence/result.json').read_text());assert r['rootUid']==0
archive=p/'return.zip'
if not archive.exists():
    with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
        for f in (p/'evidence').glob('*.json'):z.write(f,f.name)
print(json.dumps({'sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'result':r}))
""", profile))
    archive = work / 'return.zip'; command(['scp', *OPTIONS, HOST + ':' + profile['remote'] + '/return.zip', str(archive)])
    if digest(archive) != info['sha256']: raise ValueError('Return SHA mismatch')
    out = work / 'evidence'; out.mkdir(mode=0o700, exist_ok=True)
    with zipfile.ZipFile(archive) as z:
        if sum(i.file_size for i in z.infolist()) > 16*1024*1024: raise ValueError('Evidence exceeds limit')
        for item in z.infolist():
            if Path(item.filename).name != item.filename: raise ValueError('Unsafe evidence path')
            (out / item.filename).write_bytes(z.read(item))
    (work / 'verified.json').write_text(json.dumps(info, indent=2) + '\n')
    print(json.dumps(info['result']))


def attach_secrets(work, secrets):
    """Keep dynamic credentials outside the frozen distributable; validate TLS before asking for sudo."""
    profile = json.loads((work / 'stage.json').read_text())
    if '/sikkerheit-enrollment-' not in profile['launcher']: raise ValueError('Enrollment scenario required')
    profile['secretsSha256'] = digest(secrets)
    command(['scp', *OPTIONS, str(secrets), HOST + ':' + profile['remote'] + '/secrets.json'])
    proof = remote("""
import hashlib,ssl,urllib.request
from pathlib import Path
p=Path(data['remote']);assert p.name=='SikkerheitLaunchdLab-'+data['identifier']
assert json.loads((p/'profile.json').read_text())['identifier']==data['identifier']
f=p/'secrets.json';assert not f.is_symlink();f.chmod(0o600)
assert hashlib.sha256(f.read_bytes()).hexdigest()==data['secretsSha256']
(p/'profile.json').write_text(json.dumps(data));(p/'profile.json').chmod(0o600)
s=json.loads(f.read_text())
assert s['origin']=='https://macbook-pro-oleksandr.tail12766b.ts.net:55465/'
r=urllib.request.Request(s['origin']+'lab/state',headers={'X-Lab-Control':s['controlToken']})
with urllib.request.urlopen(r,context=ssl.create_default_context(),timeout=20) as response:state=json.load(response)
assert state['devices']==0 and state['uniqueBatches']==0
print(json.dumps({'ordinaryTlsFromMini':True,'freshBackend':True,'secretsShaVerified':True}))
""", profile)
    (work / 'stage.json').write_text(json.dumps(profile, indent=2) + '\n')
    (work / 'tls-preflight.json').write_text(proof + '\n'); print(proof)


def cleanup(work):
    profile = json.loads((work / 'stage.json').read_text()); result = json.loads((work / 'verified.json').read_text())['result']
    if not result['rootDirectoryRemoved'] or not result['ownInstallationRemoved'] or result['cleanupError']:
        raise ValueError('Do not delete staging while root cleanup is incomplete')
    value = remote("import hashlib,shutil;from pathlib import Path;p=Path(data['remote']);assert p.name=='SikkerheitLaunchdLab-'+data['identifier'];assert json.loads((p/'profile.json').read_text())['identifier']==data['identifier'];s=Path(data['launcher']);assert hashlib.sha256(s.read_bytes()).hexdigest()==data['launcherSha256'];s.unlink();shutil.rmtree(p);print(json.dumps({'stageRemoved':not p.exists(),'launcherRemoved':not s.exists()}))", profile)
    (work / 'cleanup.json').write_text(value + '\n'); print(value)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('mode', choices=['stage', 'attach', 'fetch', 'cleanup'])
    p.add_argument('--work', type=Path, required=True); p.add_argument('--frozen', type=Path); p.add_argument('--scenario', choices=['launchd','enrollment','vps'], default='launchd')
    p.add_argument('--secrets', type=Path)
    args = p.parse_args()
    if args.mode == 'stage':
        if args.frozen is None: p.error('--frozen required')
        stage(args.frozen.resolve(strict=True), args.work.resolve(), args.scenario)
    elif args.mode == 'attach':
        if args.secrets is None: p.error('--secrets required')
        attach_secrets(args.work.resolve(strict=True), args.secrets.resolve(strict=True))
    elif args.mode == 'fetch': fetch(args.work.resolve(strict=True))
    else: cleanup(args.work.resolve(strict=True))
