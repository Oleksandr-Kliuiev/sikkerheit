"""Prepare fresh managed transport candidates from the pinned, already reviewed public source archives."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare_tls_build import prepare as tls_prepare

ROOT = Path(__file__).resolve().parent


def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(adapter, output, *, wheel=None, source=None, runtime=None):
    if output.exists(): raise ValueError('fresh_context_required')
    lock = json.loads((ROOT / 'transport-candidates.json').read_text())['tools'][adapter]
    def copy(path, name):
        target = output / name; target.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink(): raise ValueError('symlink_source')
        shutil.copyfile(path, target)
    if adapter == 'testssl':
        original = tls_prepare(source, runtime, output)
        for name in ('tls_probe.py', 'transport_probe.py', 'TlsProbe.Dockerfile'): (output / name).unlink()
        copy(ROOT / 'TlsManaged.Dockerfile', 'Managed.Dockerfile')
    else:
        if sha(wheel) != lock['artifactSha256']: raise ValueError('wheel_digest_mismatch')
        notice = ROOT / lock['licenseNotice']
        if sha(notice) != lock['licenseNoticeSha256']: raise ValueError('license_digest_mismatch')
        output.mkdir(mode=0o700)
        copy(wheel, lock['filename']); copy(notice, lock['licenseNotice'])
        copy(ROOT / 'TransportManaged.Dockerfile', 'Managed.Dockerfile')
        copy(ROOT / 'transport_ssh_cli.py', 'transport_ssh_cli.py')
        original = {'baseImage': 'docker.io/library/python@sha256:281d39ff02e3b389401586134ff9e6572954687822a58055ec07a60ded4e0b7f'}
    for name in ('containers.py', 'transport_worker.py', 'dns_adapter/protocol.py'):
        copy(ROOT / name, name)
    for directory in ('transport_tunnel', 'transport_adapter'):
        for path in (ROOT / directory).glob('*.py'): copy(path, str(path.relative_to(ROOT)))
    files = {str(p.relative_to(output)): sha(p) for p in sorted(output.rglob('*')) if p.is_file() and p.name != 'build-inputs.json'}
    value = {'schemaVersion': 'sikkerheit-managed-transport-build-v1', 'managedExecutionApproved': False,
             'adapter': adapter, 'toolVersion': '3.2.4+sikkerheit.1' if adapter == 'testssl' else lock['version'],
             'sourceArtifactSha256': lock['artifactSha256'], 'baseImage': original['baseImage'],
             'platform': 'linux/amd64', 'files': files}
    (output / 'build-inputs.json').write_text(json.dumps(value, indent=2) + '\n')
    return value


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--adapter', choices=('ssh-audit', 'testssl'), required=True)
    parser.add_argument('--output', type=Path, required=True); parser.add_argument('--wheel', type=Path)
    parser.add_argument('--source', type=Path); parser.add_argument('--runtime', type=Path)
    args = parser.parse_args()
    value = prepare(args.adapter, args.output, wheel=args.wheel, source=args.source, runtime=args.runtime)
    print(json.dumps({'adapter': value['adapter'], 'files': len(value['files']), 'managedExecutionApproved': False}))
