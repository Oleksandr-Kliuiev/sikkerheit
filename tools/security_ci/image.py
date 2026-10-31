"""Build a CI-only scanner image from an exact, previously verified context. No source inputs in this image."""
import json
from pathlib import Path
import re
import uuid

from execute import bounded, docker_json, save_new
from prepare import ROOT, require, sha
from reports import decode


def context(directory):
    require(directory.is_dir() and not directory.is_symlink(), 'regular_build_context_required')
    marker = directory/'prepared.json'
    require(marker.is_file() and not marker.is_symlink() and marker.stat().st_size <= 65536, 'prepared_context_required')
    value = decode(marker.read_bytes()); lock = decode((ROOT/'source-lock.json').read_bytes())
    expected = {'Dockerfile', 'gitleaks', 'trivy', 'trivy-provenance.json',
        'notices/gitleaks-LICENSE.txt', 'notices/trivy-LICENSE.txt'}
    paths = list(directory.rglob('*'))
    require(not any(p.is_symlink() or not (p.is_file() or p.is_dir()) for p in paths)
        and {p.relative_to(directory).as_posix() for p in paths if p.is_file()} == expected | {'prepared.json'}
        and {p.relative_to(directory).as_posix() for p in paths if p.is_dir()} == {'notices'}, 'closed_build_context_required')
    require(value.get('schemaVersion') == 1 and value.get('scope') == 'development_ci_only'
        and value.get('platform') == 'linux-x64' and value.get('sourceLockSha256') == sha(ROOT/'source-lock.json')
        and value.get('baseImage') == lock['baseImage'] and value.get('scannerExecuted') is False
        and value.get('gitleaksPublisherAttested') is False and set(value.get('files', {})) == expected, 'context_binding_failed')
    require(all(value['files'][name] == sha(directory/name) for name in expected), 'context_bytes_changed')
    require((directory/'Dockerfile').read_bytes() == (ROOT/'Scanner.Dockerfile').read_bytes(), 'reviewed_dockerfile_required')
    for tool in ('gitleaks', 'trivy'):
        require(value['files'][tool] == lock['tools'][tool]['artifacts']['linux-x64']['binarySha256'], 'context_binary_mismatch')
    return value


def build(directory, output):
    require(not output.exists(), 'new_build_record_required'); before = context(directory)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    tag = 'sikkerheit-security-ci:build-' + uuid.uuid4().hex
    result = bounded(['docker', 'build', '--platform', 'linux/amd64', '--network', 'none', '--pull=false', '--load',
        '--tag', tag, '--provenance=false', '--iidfile', str((output/'image.id').resolve()), str(directory.resolve())], timeout=180, maximum=1024*1024)
    require(result['code'] == 0, 'scanner_image_build_failed')
    builder_id = (output/'image.id').read_text().strip(); require(re.fullmatch('sha256:[a-f0-9]{64}', builder_id), 'exact_image_required')
    require(before == context(directory), 'context_changed_during_build')
    metadata = docker_json(['image', 'inspect', tag])
    require(len(metadata) == 1 and metadata[0]['Architecture'] == 'amd64' and metadata[0]['Os'] == 'linux', 'native_image_required')
    value = {'schemaVersion': 'sikkerheit-ci-image-v1', 'image': metadata[0]['Id'], 'imageConfig': metadata[0]['Id'],
        'builderImageId': builder_id, 'ownedTag': tag,
        'preparedSha256': sha(directory/'prepared.json'), 'sourceLockSha256': before['sourceLockSha256'],
        'baseImage': before['baseImage'], 'contextFiles': before['files'], 'installedAgentDependency': False}
    save_new(output/'image.json', value)
    return value


def read(record):
    require(record.is_file() and not record.is_symlink() and record.stat().st_size <= 65536, 'regular_image_record_required')
    value = decode(record.read_bytes()); lock = decode((ROOT/'source-lock.json').read_bytes())
    require(value.get('schemaVersion') == 'sikkerheit-ci-image-v1'
        and value.get('sourceLockSha256') == sha(ROOT/'source-lock.json') and value.get('baseImage') == lock['baseImage']
        and value.get('installedAgentDependency') is False
        and all(isinstance(value.get(key), str) and re.fullmatch('sha256:[a-f0-9]{64}', value[key]) for key in ('image', 'imageConfig')),
        'image_record_binding_failed')
    for tool in ('trivy', 'gitleaks'):
        require(value.get('contextFiles', {}).get(tool) == lock['tools'][tool]['artifacts']['linux-x64']['binarySha256'], 'image_binary_binding_failed')
    metadata = docker_json(['image', 'inspect', value['image']])
    require(len(metadata) == 1 and metadata[0]['Id'] == value['imageConfig'] and metadata[0]['Architecture'] == 'amd64'
        and metadata[0]['Os'] == 'linux', 'image_runtime_binding_failed')
    return value
