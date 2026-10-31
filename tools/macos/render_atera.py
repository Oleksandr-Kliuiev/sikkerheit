"""Render a pinned, first-install-only Atera job; never uploads or executes it."""
import argparse
import hashlib
from pathlib import Path
import re


def render(host, package, sha256, version):
    if not re.fullmatch(r'[A-Za-z0-9.-]{1,128}', host):
        raise ValueError('Explicit hostname required')
    if not re.fullmatch(r'/private/tmp/[A-Za-z0-9._/-]+\.pkg', package) or '..' in Path(package).parts:
        raise ValueError('Explicit temporary package path required')
    if not re.fullmatch('[0-9a-f]{64}', sha256) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise ValueError('Reviewed SHA-256 and version required')
    text = Path(__file__).with_name('atera_install.sh').read_text()
    for name, value in {'HOST': host, 'PACKAGE': package, 'SHA256': sha256, 'VERSION': version}.items():
        text = text.replace('@' + name + '@', value)
    if '@' in text:
        raise ValueError('Unexpanded template')
    return text


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', required=True)
    parser.add_argument('--package', required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    text = render(args.host, args.package, args.sha256, args.version)
    with args.output.open('x') as stream:
        stream.write(text)
    print(hashlib.sha256(text.encode()).hexdigest())
