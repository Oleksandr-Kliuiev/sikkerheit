"""Prepare a pinned Atera resource-start bundle. Does not contact or modify the target."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import uuid
import zipfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(sampler, inspection, stage, output):
    target = json.loads(stage.read_text())
    if not re.fullmatch(r'[A-Za-z0-9.-]{1,128}', target['hostname']):
        raise ValueError('Explicit hostname required')
    if not re.fullmatch(r'/private/tmp/sikkerheit-acceptance-[a-f0-9]{32}', target['remote']):
        raise ValueError('Owned temporary staging required')
    reviewed = json.loads(inspection.read_text())
    if reviewed.get('passed') is not True or reviewed['runtime'] != 'osx-arm64':
        raise ValueError('Reviewed native ARM64 PKG required')
    if sampler.is_symlink() or not sampler.is_dir() or any(
            p.is_symlink() or not (p.is_file() or p.is_dir()) for p in sampler.rglob('*')):
        raise ValueError('Linked or special sampler payload refused')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    source = output / 'bundle'; source.mkdir(mode=0o700)
    shutil.copytree(sampler, source / 'sampler')
    shutil.copyfile(Path(__file__).with_name('resource_start.py'), source / 'resource_start.py')
    profile = {'runId': str(uuid.uuid4()), 'platform': 'macos', 'profile': 'internal-pilot-4h',
               'sourceCommit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
               'packageSha256': reviewed['packageSha256'],
               'agentSha256': reviewed['payloads']['agent']['Sikkerheit.Agent.dll'],
               'executableSha256': reviewed['payloads']['agent']['Sikkerheit.Agent'],
               'limits': {'workingSetBytes': 512 * 1024**2, 'queueBytes': 100 * 1024**2,
                          'databaseBytes': 256 * 1024**2, 'cpuPercentOfOneCore': 10},
               'limitsApprovedByOwner': True, 'requestedSeconds': 14400,
               'faultMatrixExecuted': False, 'fleetApproved': False}
    (source / 'run.json').write_text(json.dumps(profile, indent=2) + '\n')
    files = {}
    for path in source.rglob('*'):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError('Linked or special sampler payload refused')
        if path.is_file():
            files[path.relative_to(source).as_posix()] = digest(path)
    (source / 'bundle-manifest.json').write_text(json.dumps(files, indent=2) + '\n')
    archive = output / 'resource-bundle.zip'
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED, compresslevel=3) as zipped:
        for path in sorted(source.rglob('*')):
            if path.is_file():
                zipped.write(path, path.relative_to(source))
    outer = f'''#!/bin/sh
set -eu
umask 077
[ "$(/usr/bin/id -u)" = 0 ] || exit 20
[ "$(/bin/hostname)" = {shlex.quote(target['hostname'])} ] || exit 21
[ "$(/usr/sbin/sysctl -n hw.optional.arm64)" = 1 ] || exit 22
root=$(/usr/bin/mktemp -d /private/var/tmp/sikkerheit-resource.XXXXXXXX)
/bin/cp {shlex.quote(target['remote'] + '/resource-bundle.zip')} "$root/input.zip"
[ "$(/usr/bin/shasum -a 256 "$root/input.zip" | /usr/bin/awk '{{print $1}}')" = '{digest(archive)}' ] || exit 23
/usr/bin/python3 -I - "$root" <<'PY'
from pathlib import Path
import hashlib,json,os,stat,sys,zipfile
root=Path(sys.argv[1])
with zipfile.ZipFile(root/'input.zip') as z:
    items=z.infolist()
    assert len(items)<4000 and len({{i.filename for i in items}})==len(items)
    assert sum(i.file_size for i in items)<300*1024**2
    for item in items:
        rel=Path(item.filename)
        assert not rel.is_absolute() and '..' not in rel.parts and not item.is_dir()
        assert stat.S_ISREG(item.external_attr>>16)
        dest=root/rel
        dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with dest.open('xb') as stream:stream.write(z.read(item))
        dest.chmod(0o700 if dest.name=='Sikkerheit.PilotSampler' or dest.suffix=='.dylib' else 0o600)
for name,sha in json.loads((root/'bundle-manifest.json').read_text()).items():
    assert hashlib.sha256((root/name).read_bytes()).hexdigest()==sha
os.execv('/usr/bin/python3',['/usr/bin/python3','-I',str(root/'resource_start.py'),'--mode','start','--root',str(root)])
PY
'''
    script = output / 'Atera-Sikkerheit-MacMini-resource-4h.sh'; script.write_text(outer)
    receipt = {'runId': profile['runId'], 'archiveSha256': digest(archive), 'scriptSha256': digest(script),
               'targetHost': target['hostname'], 'remote': target['remote'], 'started': False,
               'publicProgress': '/private/tmp/sikkerheit-resource-status-' + profile['runId'] + '/status.json'}
    (output / 'prepared.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('sampler', 'inspection', 'stage', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.sampler, args.inspection, args.stage, args.output)))
