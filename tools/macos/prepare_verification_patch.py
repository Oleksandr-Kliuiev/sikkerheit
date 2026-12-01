#!/usr/bin/env python3
"""Render a pinned Mac mini lab patch and an Atera entry command. No deployment or credentials."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import uuid

ROOT = Path(__file__).resolve().parents[2]


def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(candidate, old_agent, old_deps, output, host):
    assert re.fullmatch('[A-Za-z0-9_.-]{1,128}', host)
    assert not output.exists(), 'Output must be new'
    manifest = json.loads((candidate / 'manifest.json').read_text())
    assert set(manifest['files']) == {'Sikkerheit.Agent.dll', 'Sikkerheit.Agent.deps.json'}
    assert manifest['previousDepsSha256'] == sha(old_deps)
    assert manifest['version'] == '0.3.10'
    output.mkdir(mode=0o700, parents=True)
    bundle = output / 'bundle'; bundle.mkdir(mode=0o700)
    for name, digest in manifest['files'].items():
        source = candidate / 'payload' / name
        assert not source.is_symlink() and sha(source) == digest
        shutil.copyfile(source, bundle / name)
    template = (ROOT / 'tools/macos/verify_now.sh').read_text()
    rendered = template.replace('@HOST@', host).replace('@VERSION@', manifest['version']).replace('@DLL_SHA256@', manifest['files']['Sikkerheit.Agent.dll'])
    (bundle / 'verify-now.sh').write_text(rendered)
    shutil.copyfile(ROOT / 'tools/macos/install_verification_patch.py', bundle / 'install.py')
    profile = {'host': host, 'version': manifest['version'],
        'oldFiles': {'Sikkerheit.Agent.dll': sha(old_agent), 'Sikkerheit.Agent.deps.json': sha(old_deps)},
        'newFiles': {name: sha(bundle / name) for name in [*manifest['files'], 'verify-now.sh']},
        'referenceSha256': manifest['referenceSha256']}
    (bundle / 'profile.json').write_text(json.dumps(profile, indent=2) + '\n')
    remote = '/private/tmp/sikkerheit-qv-' + uuid.uuid4().hex[:12]
    starter = f'''#!/bin/sh
set -eu
umask 077
[ "$(/usr/bin/id -u)" = 0 ] || exit 20
[ "$(/bin/hostname -s)" = {shlex.quote(host)} ] || exit 21
here=$(/usr/bin/dirname "$0")
for name in Sikkerheit.Agent.dll Sikkerheit.Agent.deps.json verify-now.sh install.py profile.json; do
    /bin/cp {shlex.quote(remote)}/"$name" "$here/$name"
done
[ "$(/usr/bin/shasum -a 256 "$here/install.py" | /usr/bin/awk '{{print $1}}')" = {shlex.quote(sha(bundle / 'install.py'))} ] || exit 22
exec /usr/bin/python3 -I "$here/install.py" --profile-sha {shlex.quote(sha(bundle / 'profile.json'))}
'''
    (bundle / 'start.sh').write_text(starter)
    command = 'qv_stage=$(/usr/bin/mktemp -d /private/var/tmp/sikkerheit-qv.XXXXXXXX) && /bin/cp ' + shlex.quote(remote + '/start.sh') + ' "$qv_stage/start.sh" && test "$(/usr/bin/shasum -a 256 "$qv_stage/start.sh" | /usr/bin/awk \'{print $1}\')" = ' + shlex.quote(sha(bundle / 'start.sh')) + ' && /bin/sh "$qv_stage/start.sh"'
    result = {'remote': remote, 'host': host, 'version': manifest['version'], 'installCommand': command,
        'verificationCommand': "/bin/sh '/Library/Application Support/Sikkerheit/Agent/verify-now.sh'",
        'files': {p.name: sha(p) for p in bundle.iterdir()}, 'fleetQualified': False}
    (output / 'stage.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'prepared': True, 'host': host, 'version': manifest['version'], 'files': len(result['files'])}))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ['candidate', 'previous-agent', 'previous-deps', 'output']:
        parser.add_argument('--' + arg, type=Path, required=True)
    parser.add_argument('--host', required=True)
    args = parser.parse_args()
    prepare(args.candidate, args.previous_agent, args.previous_deps, args.output, args.host)
