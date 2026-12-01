"""Generate reviewed, version-bound cipher facts from pinned upstream names/classification; no network."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

SCRIPT_SHA = '9a42b203edaf8cfdd19cdca7c3cf16c78668bdc88cd656cf2cae0ec6e43129e4'
MAPPING_SHA = '7a5efe10907d68de2c4c9ac29e9944817fa647e6c4e5673e16ec9cf20b54d944'


def generate(source):
    if hashlib.sha256((source / 'testssl.sh').read_bytes()).hexdigest() != SCRIPT_SHA \
            or hashlib.sha256((source / 'etc/cipher-mapping.txt').read_bytes()).hexdigest() != MAPPING_SHA:
        raise ValueError('pinned_testssl_sources_required')
    script = (source / 'testssl.sh').read_text()
    # Exact source digest is verified by the caller's source/archive lock, not a moving release tag.
    start = script.index('get_cipher_quality() {\n')
    end = script.index('\n}\n', start) + 3
    classifier = script[start:end]
    mapping = {}
    for line in (source / 'etc/cipher-mapping.txt').read_text().splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[1] != '-': raise ValueError('unexpected_cipher_mapping')
        octets = re.findall(r'0x([0-9a-fA-F]{2})', fields[0])
        if len(octets) not in (2, 3) or fields[3] != '-' and not re.fullmatch(r'(TLS|SSL)_[A-Za-z0-9_]+', fields[3]):
            raise ValueError('unexpected_cipher_name')
        identifier = 'cipher_x' + ''.join(octets[1:] if len(octets) == 2 and octets[0] == '00' else octets).lower()
        row = {'rfc': fields[3]}
        if identifier in mapping and mapping[identifier] != row: raise ValueError('duplicate_cipher_mapping')
        mapping[identifier] = row
    for value in mapping.values():
        if value['rfc'] == '-': value.update({'sourceQuality': None, 'weak': None})
    keys = sorted(key for key, value in mapping.items() if value['rfc'] != '-')
    names = [mapping[key]['rfc'] for key in keys]
    program = 'TLS_NR_CIPHERS=1\n' + classifier + '\nwhile IFS= read -r name; do get_cipher_quality "$name"; printf "%s\\n" "$?"; done\n'
    output = subprocess.run(['bash', '-c', program], input='\n'.join(names) + '\n', text=True,
                            capture_output=True, check=True, timeout=10).stdout.splitlines()
    if len(output) != len(keys): raise ValueError('classifier_output_mismatch')
    for key, value in zip(keys, output):
        quality = int(value)
        if not 1 <= quality <= 7: raise ValueError('unknown_upstream_quality')
        mapping[key]['sourceQuality'] = quality
        mapping[key]['weak'] = quality <= 4 if quality != 5 else None
    return {'schemaVersion': 'sikkerheit-testssl-cipher-map-v1', 'toolVersion': '3.2.4',
            'sourceScriptSha256': hashlib.sha256(script.encode()).hexdigest(),
            'mappingSourceSha256': hashlib.sha256((source / 'etc/cipher-mapping.txt').read_bytes()).hexdigest(),
            'classificationSourceSha256': hashlib.sha256(classifier.encode()).hexdigest(),
            'definition': 'Upstream cipher quality1..4; quality5 remains unknown, quality6/7 not classified weak.',
            'ciphers': mapping}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--expected-script-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if hashlib.sha256((args.source / 'testssl.sh').read_bytes()).hexdigest() != args.expected_script_sha256:
        raise ValueError('pinned_testssl_source_required')
    if args.output.exists(): raise ValueError('fresh_cipher_map_output_required')
    value = generate(args.source)
    header = [json.dumps(key) + ': ' + json.dumps(item, sort_keys=True)
              for key, item in value.items() if key != 'ciphers']
    ciphers = [json.dumps(key) + ': ' + json.dumps(item, sort_keys=True)
               for key, item in sorted(value['ciphers'].items())]
    args.output.write_text('{\n  ' + ',\n  '.join(header) + ',\n  "ciphers": {\n    '
                           + ',\n    '.join(ciphers) + '\n  }\n}\n')
    print(json.dumps({'ciphers': len(value['ciphers']), 'sha256': hashlib.sha256(args.output.read_bytes()).hexdigest()}))


if __name__ == '__main__': main()
