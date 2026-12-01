"""Prepare a fresh CI-only build context from pinned public releases. Does not execute scanner binaries."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parent
REPOSITORIES = {'trivy': 'aquasecurity/trivy', 'gitleaks': 'gitleaks/gitleaks'}


class InvalidTool(ValueError):
    pass


def require(value, code):
    if not value: raise InvalidTool(code)


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while data := stream.read(1024 * 1024): digest.update(data)
    return digest.hexdigest()


def download(url, path, digest, size):
    deadline = time.monotonic() + 180
    request = urllib.request.Request(url, headers={'User-Agent': 'Sikkerheit-security-ci'})
    with urllib.request.urlopen(request, timeout=30) as response, path.open('xb') as stream:
        count = 0
        while chunk := response.read(65536):
            count += len(chunk); require(count <= size and time.monotonic() < deadline, 'bounded_download_failed')
            stream.write(chunk)
    require(count == size and sha(path) == digest, 'download_digest_mismatch')


def pinned(lock, tool, platform):
    require(lock['schemaVersion'] == 1 and lock['scope'] == 'development_ci_only'
        and lock['installedAgentDependency'] is False, 'ci_only_lock_required')
    value = lock['tools'][tool]; artifact = value['artifacts'][platform]
    require(value['repository'] == REPOSITORIES[tool] and re.fullmatch(r'\d+\.\d+\.\d+', value['version'])
        and re.fullmatch('[a-f0-9]{40}', value['commit']), 'invalid_publisher_binding')
    require(value['version'] not in value.get('deniedVersions', []), 'denied_release')
    require(tool != 'trivy' or value['version'] not in ('0.69.4', '0.69.5', '0.69.6'), 'known_compromised_release')
    require(re.fullmatch(r'[A-Za-z0-9_.-]+\.tar\.gz', artifact['name']), 'invalid_archive_name')
    require(artifact['url'] == 'https://github.com/' + value['repository'] + '/releases/download/v'
        + value['version'] + '/' + artifact['name'], 'invalid_download_origin')
    for field in ('archiveSha256', 'binarySha256', 'licenseSha256'):
        require(isinstance(artifact[field], str) and re.fullmatch('[a-f0-9]{64}', artifact[field]), 'invalid_digest')
    require(type(artifact['archiveBytes']) is int and 1 <= artifact['archiveBytes'] <= 128 * 1024 * 1024
        and type(artifact['binaryBytes']) is int and 1 <= artifact['binaryBytes'] <= 256 * 1024 * 1024, 'artifact_bounds')
    return value, artifact


def verify_trivy(archive, pin, gh, proof_path):
    policy = pin['provenance']; identity = 'https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v' + pin['version']
    require(policy == {'kind': 'github_slsa_v1', 'issuer': 'https://token.actions.githubusercontent.com',
        'signerIdentity': identity, 'requireGithubHostedRunner': True, 'sourceRef': 'refs/tags/v' + pin['version']}, 'invalid_provenance_policy')
    environment = {k: v for k, v in os.environ.items() if k in ('PATH', 'HOME', 'GH_CONFIG_DIR', 'GH_TOKEN', 'GITHUB_TOKEN', 'XDG_CONFIG_HOME')}
    environment['GH_PROMPT_DISABLED'] = '1'
    result = subprocess.run([gh, 'attestation', 'verify', str(archive), '--repo', pin['repository'],
        '--cert-identity', identity, '--cert-oidc-issuer', policy['issuer'], '--signer-digest', pin['commit'],
        '--source-digest', pin['commit'], '--source-ref', policy['sourceRef'], '--deny-self-hosted-runners', '--format', 'json'],
        capture_output=True, timeout=120, env=environment)
    require(result.returncode == 0 and len(result.stdout) <= 2 * 1024 * 1024, 'publisher_attestation_failed')
    verified = json.loads(result.stdout)
    require(isinstance(verified, list) and len(verified) >= 1, 'attestation_missing')
    expected = {'issuer': policy['issuer'], 'subjectAlternativeName': identity,
        'sourceRepositoryURI': 'https://github.com/' + pin['repository'], 'sourceRepositoryDigest': pin['commit'],
        'sourceRepositoryRef': policy['sourceRef'], 'buildSignerURI': identity, 'runnerEnvironment': 'github-hosted'}
    digest = sha(archive)
    for row in verified:
        value = row['verificationResult']; certificate = value['signature']['certificate']; statement = value['statement']
        require(all(certificate.get(key) == wanted for key, wanted in expected.items()), 'verified_publisher_mismatch')
        require(statement['predicateType'] == 'https://slsa.dev/provenance/v1'
            and any(subject.get('digest', {}).get('sha256') == digest for subject in statement['subject']), 'verified_subject_mismatch')
    proof_path.write_bytes(result.stdout); proof_path.chmod(0o600)


def extract(archive_path, target, tool, artifact, platform):
    require(not archive_path.is_symlink() and archive_path.stat().st_size == artifact['archiveBytes']
        and sha(archive_path) == artifact['archiveSha256'], 'archive_digest_mismatch')
    with tarfile.open(archive_path) as archive:
        members = [member for member in archive.getmembers() if member.name == tool]
        require(len(members) == 1 and members[0].isfile() and members[0].size == artifact['binaryBytes'], 'regular_exact_binary_required')
        with archive.extractfile(members[0]) as source, target.open('xb') as output: shutil.copyfileobj(source, output)
    require(sha(target) == artifact['binarySha256'], 'extracted_binary_digest_mismatch')
    with target.open('rb') as stream: header = stream.read(20)
    require(header[:4] == b'\x7fELF' and header[4:6] == b'\x02\x01' and header[18:20] == b'\x3e\x00'
        if platform == 'linux-x64' else header[:8] == b'\xcf\xfa\xed\xfe\x0c\x00\x00\x01', 'native_architecture_mismatch')
    target.chmod(0o700)


def prepare(output, archive_dir=None, platform='linux-x64'):
    require(platform in ('linux-x64', 'darwin-arm64'), 'unsupported_qualification_platform')
    require(not output.exists(), 'new_build_context_required')
    lock = json.loads((ROOT / 'source-lock.json').read_text())
    gh = shutil.which('gh'); require(gh is not None, 'existing_github_verifier_required')
    output.mkdir(mode=0o700, parents=True, exist_ok=False); (output / 'notices').mkdir(mode=0o700)
    for tool in ('trivy', 'gitleaks'):
        pin, artifact = pinned(lock, tool, platform)
        notice = ROOT / 'notices' / (tool + '-LICENSE.txt')
        require(sha(notice) == artifact['licenseSha256'], 'license_notice_digest_mismatch')
        shutil.copyfile(notice, output / 'notices' / notice.name)
        with tempfile.TemporaryDirectory(prefix='sikkerheit-ci-download-') as temporary:
            archive = archive_dir / artifact['name'] if archive_dir is not None else Path(temporary) / artifact['name']
            if archive_dir is None: download(artifact['url'], archive, artifact['archiveSha256'], artifact['archiveBytes'])
            require(not archive.is_symlink() and archive.stat().st_size == artifact['archiveBytes']
                and sha(archive) == artifact['archiveSha256'], 'archive_digest_mismatch')
            if tool == 'trivy': verify_trivy(archive, pin, gh, output / 'trivy-provenance.json')
            extract(archive, output / tool, tool, artifact, platform)
    if platform == 'linux-x64':
        require((ROOT / 'Scanner.Dockerfile').read_text().splitlines()[0] == 'FROM ' + lock['baseImage'], 'base_image_lock_mismatch')
        shutil.copyfile(ROOT / 'Scanner.Dockerfile', output / 'Dockerfile')
    files = {p.relative_to(output).as_posix(): sha(p) for p in sorted(output.rglob('*')) if p.is_file()}
    (output / 'prepared.json').write_text(json.dumps({'schemaVersion': 1, 'scope': lock['scope'], 'platform': platform,
        'sourceLockSha256': sha(ROOT / 'source-lock.json'), 'baseImage': lock['baseImage'], 'files': files,
        'scannerExecuted': False, 'gitleaksPublisherAttested': False}, indent=2) + '\n')
    print(json.dumps({'prepared': True, 'platform': platform, 'files': len(files), 'scannerExecuted': False}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True); parser.add_argument('--archive-dir', type=Path)
    parser.add_argument('--platform', choices=('linux-x64', 'darwin-arm64'), default='linux-x64')
    args = parser.parse_args(); prepare(args.output, args.archive_dir, args.platform)


if __name__ == '__main__':
    try: main()
    except Exception as error:
        print(json.dumps({'failed': True, 'errorCode': str(error) if isinstance(error, InvalidTool) else 'tool_preparation_failed'})); raise SystemExit(1)
