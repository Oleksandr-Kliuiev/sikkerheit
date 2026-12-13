"""Offline scan of the exact saved Linux AMD64 candidate, without a Docker socket in the scanner."""
import re
import uuid

import database
from execute import bounded, docker_json, execute, save_new
import image as scanner_image
from pipeline import checked
from prepare import ROOT, require, sha
import reports


def build_candidate(snapshot, output):
    require(not output.exists(), 'new_candidate_build_required')
    marker = snapshot/'input.json'; require(marker.is_file() and marker.stat().st_size <= reports.MAX_REPORT, 'frozen_candidate_source_required')
    manifest = reports.decode(marker.read_bytes()); files = manifest.get('files')
    require(manifest.get('schemaVersion') == 'sikkerheit-ci-worktree-v1' and isinstance(files, dict) and files, 'frozen_candidate_manifest_required')
    repository = snapshot/'repository'
    def unchanged():
        paths = list(repository.rglob('*'))
        require(not any(p.is_symlink() for p in paths)
            and {p.relative_to(repository).as_posix() for p in paths if p.is_file()} == set(files), 'candidate_source_scope_changed')
        require(all(sha(repository/name) == value for name, value in files.items()), 'candidate_source_bytes_changed')
    unchanged(); output.mkdir(mode=0o700, parents=True)
    tag = 'sikkerheit-security-ci:candidate-' + uuid.uuid4().hex
    # Re-read Ubuntu's signed indexes on each candidate build, retaining the portal and SDK caches.
    result = bounded(['docker', 'build', '--platform', 'linux/amd64', '--load', '--provenance=false',
        '--no-cache-filter', 'runtime', '--tag', tag,
        '--file', str((repository/'infra/vps/Dockerfile').resolve()), str(repository.resolve())], timeout=900, maximum=2*1024*1024)
    if result['code'] != 0:
        log = output/'build.log.private'; log.write_bytes(result['stdout'] + result['stderr']); log.chmod(0o600)
    require(result['code'] == 0, 'candidate_build_failed'); unchanged()
    info = docker_json(['image', 'inspect', tag])
    require(len(info) == 1 and info[0]['Os'] == 'linux' and info[0]['Architecture'] == 'amd64', 'native_candidate_build_required')
    value = {'candidateImage': info[0]['Id'], 'head': manifest['head'], 'worktreeInputSha256': sha(marker),
        'ownedTag': tag, 'deployed': False}
    save_new(output/'candidate.json', value)
    return value


def run(candidate, image_record, cache, work, output):
    require(isinstance(candidate, str) and re.fullmatch('sha256:[a-f0-9]{64}', candidate), 'immutable_candidate_image_required')
    require(not work.exists() and not output.exists(), 'new_image_scan_paths_required')
    scanner = scanner_image.read(image_record); lock = reports.decode((ROOT/'source-lock.json').read_bytes())
    before = docker_json(['image', 'inspect', candidate])
    require(len(before) == 1 and before[0]['Os'] == 'linux' and before[0]['Architecture'] == 'amd64', 'native_candidate_image_required')
    work.mkdir(mode=0o700, parents=True); (work/'input').mkdir(mode=0o700); output.mkdir(mode=0o700, parents=True)
    archive = work/'input/image.tar'
    result = bounded(['docker', 'image', 'save', '--output', str(archive.resolve()), candidate], timeout=180, maximum=65536)
    require(result['code'] == 0 and archive.is_file() and not archive.is_symlink()
        and 0 < archive.stat().st_size <= 4*1024**3, 'candidate_archive_bounds')
    archive.chmod(0o600); digest = sha(archive)
    require(docker_json(['image', 'inspect', candidate])[0]['Id'] == before[0]['Id'], 'candidate_image_changed')
    db = database.read(cache, scanner['image'], scanner['sourceLockSha256'])
    result = execute(scanner['image'], 'image', {'/input': work/'input', '/cache': cache}, work/'execution')
    facts = checked(result, reports.vulnerabilities, lock['tools']['trivy']['version'], 'image', mode='image')
    require(digest == sha(archive) and db == database.read(cache, scanner['image'], scanner['sourceLockSha256']), 'image_scan_input_changed')
    blocked = not facts['coverageComplete'] or any(row['severity'] in ('high', 'critical') for row in facts['findings'])
    save_new(output/'image.json', facts)
    save_new(output/'provenance.json', {'schemaVersion': 'sikkerheit-ci-image-scan-v1', 'candidateImage': candidate,
        'candidateRuntimeId': before[0]['Id'], 'archiveSha256': digest, 'archiveBytes': archive.stat().st_size,
        'scannerImage': scanner, 'database': db, 'scannerNetworkEnabled': False, 'dockerSocketMounted': False,
        'archiveMountedReadOnly': True, 'rawScannerReportPublished': False})
    summary = {'gate': 'blocked' if blocked else 'passed', 'coverageComplete': facts['coverageComplete'],
        'findings': len(facts['findings']), 'limitations': facts['limitations']}
    save_new(output/'summary.json', summary)
    return summary
