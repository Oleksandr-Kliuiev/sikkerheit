"""Prepare a fresh offline TLS qualification context from exact source and Debian runtime locks."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tarfile

ROOT = Path(__file__).resolve().parent
SOURCE_SHA = '98528f8a0ac07f1e226efaa8ead438247df8efcb8fee4e056a937ab82a305490'
NO_DNS_ANCHOR = 'check_resolver_bins() {\n'
NO_DNS_GUARD = '''     # Sikkerheit variant: the only destination is the task-scoped loopback relay.
     # Keep the original resolver requirement for every other invocation.
     if [[ "$NODNS" == none && "$CMDLINE_IP" == 127.0.0.1 ]]; then
          return 0
     fi
'''


def no_dns_variant(source):
    if source.count(NO_DNS_ANCHOR) != 1: raise ValueError('unexpected_upstream_resolver_function')
    return source.replace(NO_DNS_ANCHOR, NO_DNS_ANCHOR + NO_DNS_GUARD, 1)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(source, runtime, output):
    if sha(source) != SOURCE_SHA or output.exists(): raise ValueError('pinned_sources_and_fresh_context_required')
    lock = json.loads((ROOT / 'locks/tls-runtime-amd64.json').read_text())
    for name, digest in lock['packages'].items():
        if sha(runtime / name) != digest: raise ValueError('runtime_package_changed')
    for row in lock['files'].values():
        path = (runtime / 'extracted' / row['packagePath']).resolve()
        if not path.is_relative_to((runtime / 'extracted').resolve()) or sha(path) != row['sha256']:
            raise ValueError('runtime_binary_changed')
    output.mkdir(mode=0o700)
    def copy(source_path, relative):
        target = output / relative; target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_path, target)
    with tarfile.open(source) as archive:
        for entry in archive.getmembers():
            path = Path(entry.name)
            if path.is_absolute() or '..' in path.parts: raise ValueError('unsafe_source_archive')
            selected = len(path.parts) == 2 and path.name in ('testssl.sh', 'LICENSE', 'CREDITS.md') \
                or len(path.parts) == 3 and path.parts[1] == 'etc' and path.suffix in ('.txt', '.cnf') \
                and not path.name.startswith('client-simulation')
            if entry.isfile() and selected:
                target = output / 'testssl' / Path(*path.parts[1:]); target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(entry).read())
    tool = output / 'testssl/testssl.sh'
    original_digest = sha(tool)
    tool.write_text(no_dns_variant(tool.read_text()))
    for name, row in lock['files'].items(): copy(runtime / 'extracted' / row['packagePath'], 'runtime/' + name)
    for package in ('bsdextrautils', 'procps', 'libproc2-0'):
        copy(runtime / 'extracted/usr/share/doc' / package / 'copyright', 'notices/' + package + '-copyright')
    copy(ROOT / 'notices/testssl-3.2.4-GPL-2.0.txt', 'notices/testssl-3.2.4-GPL-2.0.txt')
    files = ['TlsProbe.Dockerfile', 'containers.py', 'transport_probe.py', 'tls_probe.py',
             'dns_adapter/protocol.py', 'locks/testssl-cipher-map.json', 'locks/tls-runtime-amd64.json']
    for directory in ('transport_tunnel', 'transport_adapter'):
        files += [str(p.relative_to(ROOT)) for p in (ROOT / directory).glob('*.py')]
    for name in files: copy(ROOT / name, name)
    inventory = {str(p.relative_to(output)): sha(p) for p in sorted(output.rglob('*')) if p.is_file()}
    metadata = {'schemaVersion': 'sikkerheit-tls-build-v1', 'qualificationOnly': True,
                'managedExecutionApproved': False, 'sourceArchiveSha256': SOURCE_SHA,
                'effectiveToolVersion': '3.2.4+sikkerheit.1',
                'upstreamScriptSha256': original_digest, 'runtimeScriptSha256': sha(tool),
                'baseImage': 'docker.io/library/python@sha256:281d39ff02e3b389401586134ff9e6572954687822a58055ec07a60ded4e0b7f',
                'platform': 'linux/amd64', 'runtimePackages': lock['packages'], 'files': inventory}
    (output / 'build-inputs.json').write_text(json.dumps(metadata, indent=2) + '\n')
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = prepare(args.source, args.runtime, args.output)
    print(json.dumps({'files': len(result['files']), 'qualifiedForProduction': False}))


if __name__ == '__main__': main()
