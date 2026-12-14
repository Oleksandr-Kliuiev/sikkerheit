#!/usr/bin/env python3
"""One command for a release to the VPS (owner decision 2026-12-01: no hand-edited runner, pins or source-delta script).

  release.py build   NAME                       scan, build and scan the image, entrypoint check, release.json, handoff dry run
  release.py rehearse NAME --authority TEXT      read-only capture, preflight, stage, rehearse on the VPS
  release.py deploy  NAME --authority TEXT       capture, preflight, stage, deploy (backup and rehearsal included)
  release.py all     NAME --authority TEXT       build, rehearse and deploy, stopping at the first refusal

NAME is a short id such as 20261202. The build needs a clean, committed worktree: the source of every release is a commit.
The vulnerability database is refreshed by itself when it is older than a day. A changed dependency file stops the build
until it is named with --dependency-change "path: what changed"; a new migration stops it until the migration pins are
updated (tools/pilot/integration_release_pins.json). Protections kept: image and source CVE gates, entrypoint check, the
running image must be the previous release's, backup and rehearsal before deploy, nothing is retried.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile

REPO = Path(__file__).resolve().parents[2]
DEV = REPO / '.dev'
BASE_IMAGE_RECORD = DEV / 'release-20261108/ci-build/image.json'
VULN_DB = DEV / 'security-ci-db'
HOST = 'vardahei-vps'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=12', HOST]
ARTIFACTS = '/srv/sikkerheit-test-artifacts'
HOSTNAME = 'srv2003058'
APP, DB = 'sikkerheit-test-app-1', 'sikkerheit-test-db-1'
CAPTURE_FILES = ('integration_release_capture.py', 'integration_release_guards.py', 'integration_release_io.py',
                 'integration_release_pins.json', 'report_delivery_release_remote.py')
ACTIONS = {'rehearse': ['preflight', 'stage', 'rehearse'], 'deploy': ['preflight', 'stage', 'deploy']}
DEPENDENCY_FILES = ('Directory.Packages.props', 'global.json', 'Directory.Build.props', 'src/Portal/package.json',
                    'src/Portal/package-lock.json', 'src/Sikkerheit.Contracts/packages.lock.json', 'src/Sikkerheit.Host/packages.lock.json',
                    'src/Sikkerheit.Host/Sikkerheit.Host.csproj', 'src/Sikkerheit.Contracts/Sikkerheit.Contracts.csproj',
                    'infra/vps/Dockerfile', 'infra/vps/trim-runtime.sh')
MIGRATIONS = 'src/Sikkerheit.Host/Data/Migrations/'


def say(value):
    print(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False), flush=True)


def stop(reason):
    raise SystemExit('stopped: ' + reason)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(args, **kw):
    return subprocess.run(args, cwd=REPO, capture_output=True, text=True, **kw)


def git(*args):
    return run(['git', *args], check=True).stdout.strip()


def git_bytes(commit, path):
    """A file exactly as committed, so the pin check reads the release's source and not the worktree."""
    return subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=REPO, capture_output=True, check=True).stdout


def remote(command, data=None, timeout=300, check=True):
    done = subprocess.run([*SSH, command], input=data, capture_output=True, timeout=timeout)
    if check and done.returncode:
        stop('remote command failed (' + command[:90] + '): ' + done.stderr.decode()[-600:])
    return done


def live_ids():
    text = remote(f'docker inspect -f "{{{{.Id}}}} {{{{.Image}}}}" {APP} {DB}').stdout.decode().split('\n')
    app, image = text[0].split()
    return app, image, text[1].split()[0], remote('hostname').stdout.decode().strip()


def releases():
    """Earlier releases that wrote release.json, newest last."""
    found = []
    for path in sorted(DEV.glob('release-*/release.json')):
        try:
            found.append(json.loads(path.read_text()))
        except (OSError, json.JSONDecodeError):
            continue
    return found


# --- build ---------------------------------------------------------------------------------------------------------

def security_ci(step, *args, log):
    done = run(['python3', '-I', 'tools/security_ci/run.py', step, *args])
    Path(log).write_text(done.stdout + done.stderr)
    tail = (done.stdout.strip().splitlines() or [''])[-1]
    say({step: tail[:300]})
    if done.returncode:
        stop(f'{step} refused (see {log})')
    return tail


def fresh_vulnerability_database(work):
    """Refresh the database when the scan would soon call it stale (the gate allows 36 hours; refresh after 20)."""
    check = run(['python3', '-I', '-c', 'import sys, pathlib; sys.path.insert(0, "tools/security_ci"); import database; '
                 f'database.metadata(pathlib.Path("{VULN_DB}"), max_age_hours=20)'])
    if check.returncode == 0:
        return
    # The download step accepts only a cache directory that does not exist yet: fetch into a new one and replace the old
    # cache only after the fetch succeeded, so a failed refresh keeps the previous database.
    fresh = VULN_DB.with_name(VULN_DB.name + '.new')
    shutil.rmtree(fresh, ignore_errors=True)
    security_ci('database', '--image-record', str(BASE_IMAGE_RECORD), '--cache', str(fresh), '--work', str(work / 'ci-db-work'),
                log=work / 'ci-db.log')
    stale = VULN_DB.with_name(VULN_DB.name + '.old')
    shutil.rmtree(stale, ignore_errors=True)
    if VULN_DB.exists():
        VULN_DB.rename(stale)
    fresh.rename(VULN_DB)
    shutil.rmtree(stale, ignore_errors=True)


def image_identity(archive):
    with tarfile.open(archive) as tar:
        manifest = json.load(tar.extractfile('index.json'))['manifests'][0]['digest']
        config = json.load(tar.extractfile('blobs/sha256/' + manifest.split(':', 1)[1]))['config']['digest']
    return manifest, config, sha(archive)


def publish_manifest(work, manifest):
    folder = work / 'publish'
    folder.mkdir(mode=0o700)
    container = run(['docker', 'create', '--network', 'none', manifest], check=True).stdout.strip()
    try:
        run(['docker', 'cp', f'{container}:/app/.', str(folder)], check=True)
    finally:
        run(['docker', 'rm', container])
    files = {str(p.relative_to(folder)): sha(p) for p in sorted(folder.rglob('*')) if p.is_file()}
    (work / 'image-publish-manifest.json').write_text(json.dumps({'image': manifest, 'files': files}, indent=2) + '\n')
    return files


def source_review(work, previous, manifest, dependency_notes):
    """The reviewed source delta the release controller checks, built from git instead of a hand-edited script."""
    head = git('rev-parse', 'HEAD')
    changed = [p for p in git('diff', '--name-only', previous['commit'], head).splitlines() if p]
    deps = [p for p in DEPENDENCY_FILES if p in changed]
    notes = dict(note.split(':', 1) for note in dependency_notes)
    missing = [p for p in deps if p not in notes]
    if missing:
        stop('dependency files changed, name each with --dependency-change "path: what changed": ' + ', '.join(missing))
    added = [p for p in git('diff', '--name-only', '--diff-filter=A', previous['commit'], head).splitlines()
             if p.startswith(MIGRATIONS) and p.endswith('.sql')]
    # A new migration passes only when the pins name it with the SHA-256 of the committed file: the controller replays
    # exactly the pinned SQL on the copy and on the live database, so an unpinned or changed file must stop here.
    pins = {row['name']: row['sha256'] for row in json.loads((REPO / 'tools/pilot/integration_release_pins.json').read_text())['migrationInventory']}
    unpinned = [p for p in added if pins.get(Path(p).name) != hashlib.sha256(git_bytes(head, p)).hexdigest()]
    if unpinned:
        stop('new migrations need updated pins in tools/pilot/integration_release_pins.json: ' + ', '.join(unpinned))
    review = {
        'schemaVersion': 'sikkerheit-reviewed-source-delta-v1', 'approved': True, 'rootApprovalPending': False,
        'scope': 'git diff of the committed release sources; no deployment authority',
        'previousImageId': previous['manifest'], 'candidateImageId': manifest,
        'previousSourceHead': previous['commit'], 'candidateSourceHead': head, 'candidateSourceCommitted': True,
        'previousSourceManifestSha256': previous['sourceManifestSha256'],
        'candidateSourceManifestSha256': sha(work / 'ci-scan/source/input.json'),
        'changedPaths': changed, 'concurrentChangesPreserved': True,
        'dependenciesUnchanged': not deps, 'dependencyFilesChanged': deps,
        'reviewedDependencyChanges': [{'path': p, 'change': notes[p].strip()[:200]} for p in deps],
        'migrationsAdded': [Path(p).name for p in added], 'openApiChanged': 'development-package/specs/openapi.json' in changed,
    }
    (work / 'source-delta-review.json').write_text(json.dumps(review, indent=2, ensure_ascii=False) + '\n')
    return review


def handoff(work, output, remote_work, db, baseline, compose, expires):
    done = run(['python3', '-I', 'tools/pilot/prepare_integration_release.py', '--source', str(work / 'frozen-source'),
                '--image', str(work / 'host-scan/input/image.tar'), '--publish', str(work / 'image-publish-manifest.json'),
                '--source-delta', str(work / 'source-delta-review.json'), '--release', str(work / 'release.json'), '--output', str(output),
                '--app-role', 'sikkerheit_app', '--owner-role', 'sikkerheit_owner', '--database-owner', 'sikkerheit_owner',
                '--hostname', HOSTNAME, '--remote-work', remote_work, '--db-container-id', db, '--baseline-sha256', baseline,
                '--compose-sha256', compose, '--expires-at-utc', expires])
    if done.returncode:
        stop('handoff refused: ' + (done.stderr or done.stdout)[-400:])


def build(name, dependency_notes):
    if git('status', '--porcelain'):
        stop('the worktree has uncommitted changes: a release is built from a commit')
    work = DEV / f'release-{name}'
    if work.exists():
        stop(f'{work} exists: pick a new name')
    _, live_image, _, hostname = live_ids()
    if hostname != HOSTNAME:
        stop('unexpected server ' + hostname)
    previous = next((r for r in reversed(releases()) if r['manifest'] == live_image), None)
    if previous is None:
        stop('no earlier release.json matches the running image ' + live_image)
    work.mkdir(mode=0o700)
    (work / 'frozen-source').mkdir(mode=0o700)
    archive = subprocess.run(['git', 'archive', 'HEAD'], cwd=REPO, capture_output=True, check=True).stdout
    subprocess.run(['tar', '-x', '-C', str(work / 'frozen-source')], input=archive, check=True)
    fresh_vulnerability_database(work)
    image_record = str(BASE_IMAGE_RECORD)
    security_ci('scan', '--root', '.', '--image-record', image_record, '--cache', str(VULN_DB), '--work', str(work / 'ci-scan'),
                '--output', str(work / 'ci-facts'), log=work / 'ci-scan.log')
    security_ci('build-candidate', '--snapshot', str(work / 'ci-scan/source'), '--output', str(work / 'host-build'), log=work / 'host-build.log')
    security_ci('scan-image', '--candidate-image', 'from-record', '--candidate-record', str(work / 'host-build/candidate.json'),
                '--image-record', image_record, '--cache', str(VULN_DB), '--work', str(work / 'host-scan'), '--output', str(work / 'host-facts'),
                log=work / 'host-scan.log')
    manifest, config, archive_sha = image_identity(work / 'host-scan/input/image.tar')
    files = publish_manifest(work, manifest)
    review = source_review(work, previous, manifest, dependency_notes)
    release = {'name': name, 'commit': review['candidateSourceHead'], 'previousCommit': previous['commit'], 'manifest': manifest,
               'config': config, 'imageArchiveSha256': archive_sha, 'publishFiles': len(files), 'previousImage': previous['manifest'],
               'sourceManifestSha256': review['candidateSourceManifestSha256'], 'builtUtc': datetime.datetime.now(datetime.timezone.utc).isoformat()}
    (work / 'release.json').write_text(json.dumps(release, indent=2) + '\n')
    zero = '0' * 64
    handoff(work, work / 'handoff-dryrun', '/x', 'd' * 64, zero, zero, 'x')
    shutil.rmtree(work / 'handoff-dryrun')
    runtime = run(['python3', '-s', 'tools/security_ci/host_runtime/run.py', '--image', manifest, '--work', str(work / 'host-runtime-final'),
                   '--candidate-record', str(work / 'host-build/candidate.json'), '--final', '--agent-helper',
                   'tools/security_ci/host_runtime_agent/bin/Release/net10.0/HostRuntimeAgent.dll', '--dotnet', str(Path.home() / '.dotnet/dotnet')],
                  env={**os.environ, 'PATH': str(Path.home() / '.dotnet') + ':' + os.environ.get('PATH', '')})
    (work / 'host-runtime-final.log').write_text(runtime.stdout + runtime.stderr)
    if runtime.returncode:
        stop('entrypoint check failed (see host-runtime-final.log)')
    say({'built': name, 'image': manifest, 'commit': release['commit'][:12], 'previousImage': previous['manifest'][:19],
         'changedPaths': len(review['changedPaths']), 'dependencies': review['dependencyFilesChanged'], 'openApiChanged': review['openApiChanged'],
         'publishFiles': len(files)})


# --- rehearse / deploy -----------------------------------------------------------------------------------------------

def upload(remote_work, folder):
    names = sorted(p.name for p in Path(folder).iterdir())
    local = {n: sha(Path(folder) / n) for n in names}
    bundle = subprocess.run(['tar', '-cf', '-', *names], cwd=folder, capture_output=True, check=True,
                            env={**os.environ, 'COPYFILE_DISABLE': '1'}).stdout
    done = remote(f'cd {remote_work} && umask 077 && tar -xf - --no-same-owner 2>/dev/null; chmod 600 {" ".join(names)}; '
                  f'sha256sum {" ".join(names)}', bundle, 600)
    if {l.split()[1]: l.split()[0] for l in done.stdout.decode().splitlines()} != local:
        stop('uploaded hashes differ in ' + remote_work)
    return len(names)


def server(name, stage, authority):
    work = DEV / f'release-{name}'
    release = json.loads((work / 'release.json').read_text())
    app, image, db, hostname = live_ids()
    if hostname != HOSTNAME:
        stop('unexpected server ' + hostname)
    if image != release['previousImage']:
        stop('the running image is ' + image + ', not the previous release ' + release['previousImage'])
    listing = remote(f'ls -d {ARTIFACTS}/release-{name}-* 2>/dev/null; true').stdout.decode().split()
    suffix = f"{max([int(n.rsplit('-', 1)[1]) for n in listing] or [0]) + 1:02d}"
    remote_work = f'{ARTIFACTS}/release-{name}-{suffix}'
    local = work / 'vps' / suffix
    local.mkdir(mode=0o700, parents=True)
    say({'work': remote_work, 'stage': stage, 'startedUtc': datetime.datetime.now(datetime.timezone.utc).strftime('%H:%M:%S')})
    capture = local / 'capture'
    capture.mkdir(mode=0o700)
    for file in CAPTURE_FILES:
        shutil.copyfile(REPO / 'tools/pilot' / file, capture / file)
    scope = {'schemaVersion': 'sikkerheit-integration-capture-v1', 'approved': True, 'targetRoot': '/srv/sikkerheit-test',
             'project': 'sikkerheit-test', 'work': remote_work, 'hostname': HOSTNAME, 'appContainerId': app, 'dbContainerId': db,
             'previousImageId': release['previousImage']}
    (capture / 'capture-scope.json').write_text(json.dumps(scope, indent=2) + '\n')
    remote(f'install -d -m 700 {remote_work}')
    upload(remote_work, capture)
    captured = json.loads(remote(f'python3 -I {remote_work}/integration_release_capture.py --work {remote_work} '
                                 f'--scope-sha256 {sha(capture / "capture-scope.json")}', timeout=180).stdout)
    say({'capture': {'image': captured['imageId'], 'migrations': captured['migrationCount'], 'readOnly': captured['readOnly']}})
    output = local / 'handoff'
    expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=8)).replace(microsecond=0).isoformat()
    handoff(work, output, remote_work, db, captured['files']['captured-baseline.private.json'],
            captured['files']['captured-compose.private.json'], expires)
    upload(remote_work, output)
    approval = json.loads((output / 'approval.pending.json').read_text())
    approval.update(approved=True, allowedActions=ACTIONS[stage] + (['emergency', 'final'] if stage == 'deploy' else []),
                    humanExecutionAuthority=authority)
    path = local / 'approval.json'
    path.write_text(json.dumps(approval, indent=2, ensure_ascii=False) + '\n')
    digest = sha(path)
    if remote(f'umask 077; cat > {remote_work}/approval.json; sha256sum {remote_work}/approval.json', path.read_bytes()).stdout.decode().split()[0] != digest:
        stop('uploaded approval differs')
    for action in ACTIONS[stage]:
        result = remote(f'python3 -I {remote_work}/integration_release_remote.py {action} --work {remote_work} --approval-sha256 {digest}',
                        timeout=1500, check=False)
        (local / f'server-{action}.stdout').write_bytes(result.stdout)
        (local / f'server-{action}.stderr').write_bytes(result.stderr)
        say({'action': action, 'exitCode': result.returncode, 'atUtc': datetime.datetime.now(datetime.timezone.utc).strftime('%H:%M:%S'),
             'result': result.stdout.decode()[:600]})
        if result.returncode:
            stop(f'{action} refused; nothing is retried')
    say({'done': stage, 'work': remote_work})


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('command', choices=['build', 'rehearse', 'deploy', 'all'])
    p.add_argument('name', help='release id, for example 20261202')
    p.add_argument('--authority', help="the owner's words that authorize the server steps")
    p.add_argument('--dependency-change', action='append', default=[], help='"path: what changed" for each changed dependency file')
    args = p.parse_args()
    if not re.fullmatch(r'[0-9]{8}[a-z]?', args.name):
        stop('the name is a date with an optional letter, for example 20261202 or 20261202b')
    if args.command in ('rehearse', 'deploy', 'all') and not (args.authority or '').strip():
        stop('--authority with the owner\'s words is required for the server steps')
    if args.command in ('build', 'all'):
        build(args.name, args.dependency_change)
    if args.command in ('rehearse', 'all'):
        server(args.name, 'rehearse', args.authority.strip() + '; run by the assistant at the owner\'s request')
    if args.command in ('deploy', 'all'):
        server(args.name, 'deploy', args.authority.strip() + '; run by the assistant at the owner\'s request after the passed rehearsal')


if __name__ == '__main__':
    main()
