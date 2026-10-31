"""Bounded scanner containers with durable owner identity and exact cleanup. Never prints captured scanner output."""
import importlib.util
import json
import os
from pathlib import Path
import re
import uuid

from prepare import require
from profiles import container_argv
from reports import MAX_REPORT

_spec = importlib.util.spec_from_file_location('sikkerheit_ci_bounded_process',
    Path(__file__).resolve().parents[1]/'external_checks/containers.py')
_process = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_process)
bounded = _process.bounded


def save_new(path, value):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, indent=2); stream.write('\n')
    path.chmod(0o600)


def docker_json(arguments):
    result = bounded(['docker', *arguments], timeout=30, maximum=1024*1024)
    require(result['code'] == 0, 'docker_metadata_failed')
    return json.loads(result['stdout'])


def owner_record(work):
    value = json.loads((work/'owner.json').read_text())
    require(isinstance(value, dict) and set(value) == {'owner', 'name', 'image', 'imageConfig', 'mode'}
        and isinstance(value['owner'], str) and re.fullmatch('[a-f0-9]{32}', value['owner'])
        and value['name'] == 'sikkerheit-security-ci-' + value['owner']
        and all(re.fullmatch('sha256:[a-f0-9]{64}', value[key]) for key in ('image', 'imageConfig')),
        'invalid_owned_container_record')
    return value


def cleanup(work):
    value = owner_record(work)
    listing = bounded(['docker', 'container', 'ls', '--all', '--no-trunc', '--filter',
        'label=sikkerheit.security-ci.owner=' + value['owner'], '--format', '{{.ID}}'], timeout=30, maximum=4096)
    require(listing['code'] == 0, 'owned_container_lookup_failed')
    ids = listing['stdout'].decode().splitlines()
    require(len(ids) <= 1 and all(re.fullmatch('[a-f0-9]{64}', identifier) for identifier in ids), 'ambiguous_owned_container')
    if ids:
        data = docker_json(['inspect', '--type', 'container', ids[0]])
        require(isinstance(data, list) and len(data) == 1, 'ambiguous_container_metadata')
        actual = data[0]
        require(actual.get('Name') == '/' + value['name'] and actual.get('Image') == value['imageConfig']
            and actual.get('Config', {}).get('Labels', {}).get('sikkerheit.security-ci.owner') == value['owner'],
            'foreign_container_cleanup_refused')
        result = bounded(['docker', 'rm', '--force', ids[0]], timeout=30, maximum=4096)
        require(result['code'] == 0, 'owned_container_cleanup_failed')
    return {'ownedContainerAbsent': True}


def execute(image, mode, mounts, work, *, timeout=350):
    require(not work.exists(), 'new_container_work_required')
    require(re.fullmatch('sha256:[a-f0-9]{64}', image) and type(timeout) is int and 1 <= timeout <= 350, 'bounded_container_required')
    info = docker_json(['image', 'inspect', image])
    require(isinstance(info, list) and len(info) == 1 and info[0].get('Architecture') == 'amd64'
        and info[0].get('Os') == 'linux' and re.fullmatch('sha256:[a-f0-9]{64}', info[0].get('Id', '')), 'native_image_binding')
    owner = uuid.uuid4().hex
    work.mkdir(mode=0o700, parents=True, exist_ok=False)
    save_new(work/'owner.json', {'owner': owner, 'name': 'sikkerheit-security-ci-' + owner, 'image': image,
        'imageConfig': info[0]['Id'], 'mode': mode})
    # Match the caller's private staging directory ownership; never run a scanner as root.
    uid, gid = os.getuid(), os.getgid()
    require(uid > 0 and gid > 0, 'unprivileged_ci_caller_required')
    command = container_argv(image, mode, mounts, owner, uid=uid, gid=gid, cidfile=work/'container.cid')
    try:
        result = bounded(command, timeout=timeout, maximum=MAX_REPORT + 256*1024)
        require(len(result['stdout']) <= MAX_REPORT and len(result['stderr']) <= 256*1024, 'scanner_stream_bounds')
        # Raw data stays in this process. Only a normalizer may decide what can be saved by the caller.
        return result
    finally:
        receipt = cleanup(work)
        save_new(work/'cleanup.json', receipt)
