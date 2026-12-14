"""The exact Linux AMD64 database image of infra/vps/compose.yml. Only this step talks to the registry, the scan stays offline."""
import hashlib
import re

from execute import bounded, docker_json, save_new
from prepare import require
import reports

SCHEMA = 'sikkerheit-ci-database-image-v1'
PINNED = re.compile(r'(?m)^ +image: (postgres:(\d+)\.(\d+)-alpine\d+\.\d+)@(sha256:[0-9a-f]{64})$')


def pinned(compose):
    """Tag, major, minor and digest. Both database services name the same image."""
    found = set(PINNED.findall(compose.read_text(encoding='utf-8')))
    require(len(found) == 1, 'one_exact_database_image_required')
    tag, major, minor, digest = found.pop()
    return tag, int(major), int(minor), digest


def described(reference):
    """What the registry says about an official image: its digest, the AMD64 image inside and the PostgreSQL version."""
    result = bounded(['docker', 'buildx', 'imagetools', 'inspect', '--raw', 'docker.io/library/' + reference],
                     timeout=60, maximum=1024*1024)
    require(result['code'] == 0, 'database_image_registry_unavailable')
    rows = [row for row in reports.decode(result['stdout'])['manifests']
            if row['platform'] == {'architecture': 'amd64', 'os': 'linux'}]
    require(len(rows) == 1 and re.fullmatch('sha256:[0-9a-f]{64}', rows[0]['digest']), 'one_amd64_database_image_required')
    version = re.fullmatch(r'(\d+)\.(\d+)-alpine[0-9.]+', reports.text(rows[0]['annotations']['org.opencontainers.image.version'], 64))
    require(version, 'database_image_version_required')
    return {'digest': 'sha256:' + hashlib.sha256(result['stdout']).hexdigest(), 'amd64': rows[0]['digest'],
            'version': (int(version[1]), int(version[2]))}


def acquire(compose, output):
    require(not output.exists(), 'new_database_image_record_required')
    tag, major, minor, digest = pinned(compose)
    image = described('postgres@' + digest)
    require(image['digest'] == digest and image['version'] == (major, minor), 'database_image_differs_from_its_name')
    newest, rebuilt = described(f'postgres:{major}-alpine'), described(tag)
    require(newest['version'][0] == major, 'newest_version_of_the_same_major_required')
    exact = 'postgres@' + image['amd64']
    result = bounded(['docker', 'pull', '--quiet', '--platform', 'linux/amd64', exact], timeout=300, maximum=65536)
    require(result['code'] == 0, 'database_image_download_failed')
    value = {'schemaVersion': SCHEMA, 'candidateImage': docker_json(['image', 'inspect', exact])[0]['Id'], 'reference': tag + '@' + digest,
             'version': f'{major}.{minor}', 'newestVersion': '{}.{}'.format(*newest['version']), 'rebuilt': rebuilt['digest'] != digest,
             'deployed': False}
    output.mkdir(mode=0o700, parents=True)
    save_new(output/'candidate.json', value)
    return value
