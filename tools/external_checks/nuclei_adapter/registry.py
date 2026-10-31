"""Closed reviewed HTTP templates; arbitrary YAML, code, URLs and extractors are never loaded."""
import hashlib
import json
from pathlib import Path
import re

VERSION = '3.11.1'
MAXIMUM = 1048576
ID = re.compile(r'^sikkerheit-[a-z0-9-]{1,80}$')
DIGEST = re.compile(r'^[0-9a-f]{64}$')


class InvalidNucleiInput(ValueError):
    def __init__(self, code='invalid_nuclei_input'):
        super().__init__(code)


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise InvalidNucleiInput()
        result[key] = value
    return result


def reject_constant(_):
    raise InvalidNucleiInput()


def decode(raw, maximum=MAXIMUM):
    try:
        if not isinstance(raw, bytes) or not 0 < len(raw) <= maximum: raise InvalidNucleiInput()
        return json.loads(raw.decode('utf-8', errors='strict'), object_pairs_hook=unique,
                          parse_constant=reject_constant)
    except (ValueError, UnicodeError, RecursionError):
        raise InvalidNucleiInput() from None


def closed(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= set(value) \
            or set(value) - set(required) - set(optional): raise InvalidNucleiInput()


def regular(path, maximum=MAXIMUM):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= maximum:
        raise InvalidNucleiInput('invalid_nuclei_file')
    return path.read_bytes()


def validate_template(value, expected_id, expected_path, severity):
    """A small fixed JSON subset, independently guarded even if a manifest pin is edited."""
    closed(value, ('id', 'info', 'http'))
    if value['id'] != expected_id or not ID.fullmatch(expected_id): raise InvalidNucleiInput()
    info = value['info']; closed(info, ('name', 'author', 'severity', 'description', 'tags'))
    if info['author'] != 'Sikkerheit' or info['severity'] != severity \
            or severity not in ('info', 'low', 'medium') or info['tags'] != 'sikkerheit,exposure,reviewed':
        raise InvalidNucleiInput()
    if not all(isinstance(info[k], str) and 0 < len(info[k]) <= 512 for k in info): raise InvalidNucleiInput()
    if not isinstance(value['http'], list) or len(value['http']) != 1: raise InvalidNucleiInput()
    request = value['http'][0]
    closed(request, ('method', 'path', 'redirects', 'matchers-condition', 'matchers'))
    if request['method'] != 'GET' or request['path'] != ['{{BaseURL}}' + expected_path] \
            or request['redirects'] is not False or request['matchers-condition'] != 'and':
        raise InvalidNucleiInput()
    if expected_path not in ('/', '/.git/HEAD', '/v2/_catalog'): raise InvalidNucleiInput()
    if not isinstance(request['matchers'], list) or not 1 <= len(request['matchers']) <= 4:
        raise InvalidNucleiInput()
    for matcher in request['matchers']:
        if not isinstance(matcher, dict): raise InvalidNucleiInput()
        kind = matcher.get('type')
        if kind == 'status':
            closed(matcher, ('type', 'status'))
            if matcher['status'] != [200]: raise InvalidNucleiInput()
        elif kind in ('word', 'regex'):
            key = 'words' if kind == 'word' else 'regex'
            closed(matcher, ('type', 'part', key), ('case-insensitive',))
            if matcher['part'] not in ('body', 'header') or not isinstance(matcher[key], list) \
                    or len(matcher[key]) != 1 or not isinstance(matcher[key][0], str) \
                    or not 1 <= len(matcher[key][0]) <= 128 \
                    or ('case-insensitive' in matcher and type(matcher['case-insensitive']) is not bool):
                raise InvalidNucleiInput()
        else: raise InvalidNucleiInput()


def load(root=None):
    root = Path(root or Path(__file__).parent)
    value = decode(regular(root / 'registry.json', 32768))
    closed(value, ('schemaVersion', 'adapterVersion', 'engine', 'rulesRevision', 'templates'))
    if value['schemaVersion'] != 1 or value['adapterVersion'] != 'sikkerheit-nuclei-v1' \
            or not isinstance(value['rulesRevision'], str) or not DIGEST.fullmatch(value['rulesRevision']):
        raise InvalidNucleiInput()
    engine = value['engine']; closed(engine, ('version', 'sha256'))
    if engine['version'] != VERSION or not isinstance(engine['sha256'], str) \
            or not DIGEST.fullmatch(engine['sha256']): raise InvalidNucleiInput()
    entries = value['templates']
    if not isinstance(entries, list) or not 1 <= len(entries) <= 3: raise InvalidNucleiInput()
    ids, canonical = set(), []
    for entry in entries:
        closed(entry, ('id', 'file', 'sha256', 'path', 'severity', 'evidenceKind', 'upstream'))
        if not isinstance(entry['id'], str) or not ID.fullmatch(entry['id']) or entry['id'] in ids \
                or entry['file'] != entry['id'] + '.json' or entry['evidenceKind'] != 'content' \
                or not isinstance(entry['sha256'], str) or not DIGEST.fullmatch(entry['sha256']):
            raise InvalidNucleiInput()
        raw = regular(root / 'templates' / entry['file'], 8192)
        if hashlib.sha256(raw).hexdigest() != entry['sha256']: raise InvalidNucleiInput('template_hash_mismatch')
        validate_template(decode(raw), entry['id'], entry['path'], entry['severity'])
        ids.add(entry['id']); canonical.append(entry['id'] + ':' + entry['sha256'])
    expected = hashlib.sha256('\n'.join(sorted(canonical)).encode('ascii')).hexdigest()
    if expected != value['rulesRevision']: raise InvalidNucleiInput('registry_revision_mismatch')
    return value
