"""Stage/fetch an explicitly owner-operated root CLI laboratory on the existing Mac mini. No sudo password handling."""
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

ROOT = Path(__file__).resolve().parents[2]
HOST = 'vardahei-mac-mini'
OPTIONS = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=yes']


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180, check=False)
    if result.returncode: raise ValueError('Mac mini laboratory command failed: ' + result.stderr.decode(errors='replace')[:300])
    return result.stdout.decode().strip()


def remote(code, data=None):
    if data is not None:
        payload = base64.b64encode(json.dumps(data).encode()).decode()
        code = "import base64,json;data=json.loads(base64.b64decode('" + payload + "'));" + code
    return command(['ssh', *OPTIONS, HOST, '/usr/bin/python3 -c ' + shlex.quote(code)])


def stage(payload, work):
    payload = payload.resolve(strict=True); work.mkdir(mode=0o700, parents=True, exist_ok=False)
    archive = payload / 'osx-arm64.zip'
    if digest(archive) != (payload / 'osx-arm64.sha256').read_text().split()[0]: raise ValueError('Frozen archive mismatch')
    ident = uuid.uuid4().hex
    info = json.loads(remote("import os,platform;from pathlib import Path;print(json.dumps({'uid':os.getuid(),'arch':platform.machine(),'home':str(Path.home())}))", {}))
    if info['uid'] < 500 or info['arch'] != 'arm64': raise ValueError('Expected owner ARM64 Mac mini')
    folder = info['home'] + '/SikkerheitAdvancedLab-' + ident
    helper = work / 'mac_root_collect.py'; shutil.copyfile(payload / 'mac_root_collect.py', helper)
    metadata = {'identifier': ident, 'localOwnerUid': info['uid'], 'remote': folder,
                'archiveSha256': digest(archive), 'helperSha256': digest(helper), 'sourceManifestSha256': digest(payload / 'source-manifest.json')}
    (work / 'stage.json').write_text(json.dumps(metadata, indent=2))
    remote("from pathlib import Path;p=Path(data['remote']);p.mkdir(mode=0o700);(p/'profile.json').write_text(json.dumps(data))", metadata)
    for source, name in [(archive, 'payload.zip'), (helper, 'mac_root_collect.py')]:
        command(['scp', *OPTIONS, str(source), HOST + ':' + folder + '/' + name])
    remote("""
import hashlib,os,zipfile
from pathlib import Path
p=Path(data['remote'])
assert hashlib.sha256((p/'payload.zip').read_bytes()).hexdigest()==data['archiveSha256']
assert hashlib.sha256((p/'mac_root_collect.py').read_bytes()).hexdigest()==data['helperSha256']
dest=p/'payload-osx-arm64';dest.mkdir(mode=0o700)
with zipfile.ZipFile(p/'payload.zip') as z:
    assert sum(i.file_size for i in z.infolist())<256*1024*1024
    for item in z.infolist():
        rel=Path(item.filename)
        assert not rel.is_absolute() and '..' not in rel.parts
        if item.is_dir():continue
        target=dest/rel;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(z.read(item));target.chmod(0o600)
for name in ('Sikkerheit.FaultProbe','Sikkerheit.NativeProbe'):(dest/name).chmod(0o700)
(p/'macos-manifest.json').write_bytes((dest/'payload-manifest.json').read_bytes())
print(json.dumps({'staged':True,'files':len(json.loads((p/'macos-manifest.json').read_text())['files'])}))
""", metadata)
    make_launcher(metadata, work)


def make_launcher(metadata, work):
    folder = metadata['remote']
    path = str(Path(folder).parent / ('sikkerheit-advanced-root-' + metadata['identifier'][:8] + '.sh'))
    script = '#!/bin/sh\nset -eu\nexec /usr/bin/python3 -I ' + shlex.quote(folder + '/mac_root_collect.py') + ' --work ' + shlex.quote(folder) + ' --storage-faults\n'
    remote("from pathlib import Path;p=Path(data['path']);f=p.open('x');f.write(data['script']);f.close();p.chmod(0o700)", {'path': path, 'script': script})
    metadata['launcher'] = path
    metadata['launcherSha256'] = hashlib.sha256(script.encode()).hexdigest()
    (work / 'stage.json').write_text(json.dumps(metadata, indent=2))
    print('Staged on Mac mini. Owner command (password only in Terminal):')
    print('sudo /bin/sh ' + shlex.quote(path))


def fetch(work):
    metadata = json.loads((work / 'stage.json').read_text()); folder = metadata['remote']
    returned = json.loads(remote("""
import hashlib,zipfile
from pathlib import Path
p=Path(data['remote']);assert json.loads((p/'profile.json').read_text())['identifier']==data['identifier']
result=json.loads((p/'macos-root-evidence/result.json').read_text())
assert result['ownedDirectoryRemoved'] and result['rootUid']==0
with zipfile.ZipFile(p/'return.zip','x',zipfile.ZIP_DEFLATED) as z:
    for src in (p/'macos-root-evidence').glob('*.json'):z.write(src,src.name)
print(json.dumps({'sha256':hashlib.sha256((p/'return.zip').read_bytes()).hexdigest(),'result':result}))
""", metadata))
    archive = work / 'return.zip'; command(['scp', *OPTIONS, HOST + ':' + folder + '/return.zip', str(archive)])
    if digest(archive) != returned['sha256']: raise ValueError('Return archive mismatch')
    with zipfile.ZipFile(archive) as z:
        if sum(i.file_size for i in z.infolist()) > 8*1024*1024: raise ValueError('Evidence exceeds limit')
        output = work / 'evidence'; output.mkdir(mode=0o700)
        for item in z.infolist():
            if Path(item.filename).name != item.filename: raise ValueError('Unsafe returned file')
            (output / item.filename).write_bytes(z.read(item))
    (work / 'verified.json').write_text(json.dumps(returned, indent=2))
    print(json.dumps(returned['result']))


def cleanup(work):
    metadata = json.loads((work / 'stage.json').read_text()); verified = json.loads((work / 'verified.json').read_text())
    if not verified['result']['ownedDirectoryRemoved']: raise ValueError('Root-owned cleanup not confirmed')
    value = remote("import hashlib,shutil;from pathlib import Path;p=Path(data['remote']);assert p.name=='SikkerheitAdvancedLab-'+data['identifier'];assert json.loads((p/'profile.json').read_text())['identifier']==data['identifier'];launcher=Path(data['launcher']);assert hashlib.sha256(launcher.read_bytes()).hexdigest()==data['launcherSha256'];launcher.unlink();shutil.rmtree(p);print(json.dumps({'stagingRemoved':not p.exists(),'launcherRemoved':not launcher.exists()}))", metadata)
    (work / 'cleanup.json').write_text(value + '\n'); print(value)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('mode', choices=['stage', 'fetch', 'cleanup'])
    parser.add_argument('--work', type=Path, required=True); parser.add_argument('--payload', type=Path)
    args = parser.parse_args()
    if args.mode == 'stage':
        if args.payload is None: parser.error('--payload required for stage')
        stage(args.payload, args.work.resolve())
    elif args.mode == 'fetch': fetch(args.work.resolve(strict=True))
    else: cleanup(args.work.resolve(strict=True))
