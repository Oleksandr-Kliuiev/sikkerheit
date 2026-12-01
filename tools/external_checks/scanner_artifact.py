"""Export/verify an offline scanner artifact; import requires native rootless Docker and an out-of-band manifest hash."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from containers import docker

SCHEMA = 'sikkerheit-scanner-artifact-v1'
HEX = re.compile(r'[0-9a-f]{64}')
RUNTIME = ('normalizer_service.py', 'normalizer_protocol.py', 'normalizer_state.py', 'containers.py', 'dns_adapter/protocol.py')


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def expected_files(architecture):
    return {'scanner-image.tar', 'candidates.json', 'build-inputs.json', *RUNTIME,
            f'locks/licenses-{architecture}.json', f'locks/requirements-{architecture}.lock'}


def image_identity(image):
    # No Env/history/credential-bearing configuration is requested or recorded.
    template = '{"id":{{json .Id}},"os":{{json .Os}},"architecture":{{json .Architecture}},' \
               '"entrypoint":{{json .Config.Entrypoint}}}'
    return json.loads(docker(['image', 'inspect', '--format', template, image], timeout=10))


def export(architecture, build_inputs, output):
    catalog = json.loads((ROOT / 'candidates.json').read_text())
    candidate = catalog['platforms']['linux/' + architecture]
    if sha(build_inputs) != candidate['buildInputsSha256']:
        raise ValueError('build_inputs_digest_mismatch')
    identity = image_identity(candidate['imageId'])
    if identity['id'] != candidate['imageId'] or identity['os'] != 'linux' or identity['architecture'] != architecture:
        raise ValueError('image_identity_mismatch')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name in expected_files(architecture) - {'scanner-image.tar', 'build-inputs.json'}:
        source = ROOT / name
        if source.is_symlink() or not source.is_file():
            raise ValueError('regular_source_required')
        destination = output / name
        destination.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(source, destination)
    shutil.copyfile(build_inputs, output / 'build-inputs.json')
    # Offline transfer: no registry pull, build, mutable tag or destination Docker context is used.
    docker(['image', 'save', '--output', str((output / 'scanner-image.tar').resolve()), candidate['imageId']], timeout=180)
    manifest = {'schemaVersion': SCHEMA, 'tool': catalog['tool'], 'version': catalog['version'],
                'platform': 'linux/' + architecture, 'imageId': candidate['imageId'],
                'managedExecutionApproved': False,
                'files': {name: sha(output / name) for name in sorted(expected_files(architecture))}}
    target = output / 'artifact.json'
    target.write_text(json.dumps(manifest, indent=2) + '\n')
    return verify(output, sha(target))


def verify(directory, manifest_sha256):
    if not HEX.fullmatch(manifest_sha256) or directory.is_symlink() or not directory.is_dir():
        raise ValueError('artifact_directory_and_expected_digest_required')
    manifest_path = directory / 'artifact.json'
    if manifest_path.is_symlink() or not manifest_path.is_file() or manifest_path.stat().st_size > 65536 \
            or sha(manifest_path) != manifest_sha256:
        raise ValueError('manifest_digest_mismatch')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate_field')
            result[key] = value
        return result
    manifest = json.loads(manifest_path.read_text(), object_pairs_hook=unique)
    if set(manifest) != {'schemaVersion', 'tool', 'version', 'platform', 'imageId', 'managedExecutionApproved', 'files'} \
            or manifest['schemaVersion'] != SCHEMA or manifest['tool'] != 'checkdmarc' \
            or manifest['managedExecutionApproved'] is not False or manifest['platform'] not in ('linux/amd64', 'linux/arm64'):
        raise ValueError('invalid_artifact_manifest')
    architecture = manifest['platform'].split('/')[1]
    names = expected_files(architecture)
    if not isinstance(manifest['files'], dict) or set(manifest['files']) != names:
        raise ValueError('invalid_artifact_files')
    for path in directory.rglob('*'):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError('regular_artifact_files_required')
        if path.is_file() and str(path.relative_to(directory)) not in names | {'artifact.json'}:
            raise ValueError('unexpected_artifact_file')
    for name, digest in manifest['files'].items():
        path = directory / name
        if not isinstance(digest, str) or not HEX.fullmatch(digest) or not path.is_file() or sha(path) != digest:
            raise ValueError('artifact_digest_mismatch')
    catalog = json.loads((directory / 'candidates.json').read_text())
    candidate = catalog['platforms'][manifest['platform']]
    if catalog['managedExecutionApproved'] is not False or manifest['version'] != catalog['version'] \
            or manifest['imageId'] != candidate['imageId'] \
            or not re.fullmatch(r'sha256:[0-9a-f]{64}', manifest['imageId']) \
            or manifest['files']['build-inputs.json'] != candidate['buildInputsSha256'] \
            or manifest['files'][f'locks/licenses-{architecture}.json'] != candidate['licensesSha256'] \
            or manifest['files'][f'locks/requirements-{architecture}.lock'] != candidate['requirementsSha256']:
        raise ValueError('candidate_binding_mismatch')
    return {'manifest': manifest, 'manifestSha256': manifest_sha256,
            'managedExecutionApproved': False, 'verifiedFiles': len(names)}


def load(directory, digest):
    result = verify(directory, digest)
    # Import does not enable Host approvals, create credentials or start any scanner/service.
    from normalizer_service import require_rootless
    require_rootless()
    info = json.loads(docker(['info', '--format', '{{json .}}'], timeout=5))
    architecture = {'x86_64': 'amd64', 'aarch64': 'arm64', 'amd64': 'amd64', 'arm64': 'arm64'}.get(info['Architecture'])
    if result['manifest']['platform'] != 'linux/' + str(architecture) or info.get('CgroupVersion') != '2' \
            or info.get('CgroupDriver') != 'systemd':
        raise ValueError('native_platform_and_cgroups_required')
    docker(['image', 'load', '--input', str((directory / 'scanner-image.tar').resolve())], timeout=180)
    identity = image_identity(result['manifest']['imageId'])
    if identity != {'id': result['manifest']['imageId'], 'os': 'linux', 'architecture': architecture,
                    'entrypoint': ['timeout', '--signal=KILL', '20s', 'python', '-I', '/opt/sikkerheit-dns/runner.py']}:
        raise ValueError('loaded_image_identity_mismatch')
    result['loadedNativeRootless'] = True
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    create = sub.add_parser('export')
    create.add_argument('--architecture', choices=('arm64', 'amd64'), required=True)
    create.add_argument('--build-inputs', type=Path, required=True)
    create.add_argument('--output', type=Path, required=True)
    for action in ('verify', 'load'):
        command = sub.add_parser(action)
        command.add_argument('--directory', type=Path, required=True)
        command.add_argument('--expected-manifest-sha256', required=True)
    args = parser.parse_args()
    result = export(args.architecture, args.build_inputs, args.output) if args.action == 'export' \
        else (verify if args.action == 'verify' else load)(args.directory, args.expected_manifest_sha256)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
