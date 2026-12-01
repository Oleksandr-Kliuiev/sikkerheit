"""Exercise the actual C# coordinator -> authenticated Python service -> exact network-none image, using synthetic DNS only."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from containers import bounded, docker, ExecutionFailure


def owned_containers(instance):
    return set(docker(['ps', '--all', '--quiet', '--no-trunc', '--filter',
                      'label=sikkerheit.external.controller=' + instance], timeout=5).decode().split())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True); parser.add_argument('--probe', type=Path, required=True)
    parser.add_argument('--dotnet', type=Path); parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--managed', action='store_true', help='Native rootless startup and production-mode receipts; synthetic DNS only')
    args = parser.parse_args(); args.output.mkdir(parents=True, exist_ok=False)
    if args.managed:
        from normalizer_service import require_rootless
        require_rootless()
    root = Path(__file__).resolve().parent
    instance = uuid.uuid4().hex
    mode = 'managed' if args.managed else 'qualification'
    outcome = {'passed': False, 'imageId': args.image, 'network': 'synthetic_only', 'controllerInstance': instance,
               'executionMode': mode, 'nativeRootlessStartupRequired': args.managed}
    try:
        with tempfile.TemporaryDirectory(prefix='sk-dns-', dir='/private/tmp' if sys.platform == 'darwin' else '/tmp') as directory:
            runtime = Path(directory); key = runtime / 'auth.key'; config = runtime / 'config.json'; endpoint = runtime / 'runner.sock'
            key.write_bytes(os.urandom(32)); key.chmod(0o600)
            config.write_text(json.dumps({'schemaVersion': 'sikkerheit-normalizer-config-v1', 'mode': mode, 'images': [args.image]}))
            config.chmod(0o600)
            with (args.output / 'service-stderr.log').open('wb') as errors:
                process = subprocess.Popen([sys.executable, '-I', str(root / 'normalizer_service.py'), *([] if args.managed else ['--qualification']),
                    '--socket', str(endpoint), '--key', str(key), '--config', str(config), '--instance', instance], stdout=subprocess.DEVNULL, stderr=errors)
                try:
                    deadline = time.monotonic() + 10
                    while not endpoint.exists():
                        if process.poll() is not None or time.monotonic() >= deadline:
                            raise ExecutionFailure('service_not_ready')
                        time.sleep(0.05)
                    executable = [str(args.dotnet), str(args.probe.resolve())] if args.dotnet else [str(args.probe.resolve())]
                    result = bounded([*executable, str(endpoint), str(key), args.image,
                                      str((args.output / 'coordinator').resolve()), *(['--managed'] if args.managed else [])], timeout=120)
                    (args.output / 'probe-stdout.log').write_bytes(result['stdout']); (args.output / 'probe-stderr.log').write_bytes(result['stderr'])
                    if result['code'] != 0:
                        raise ExecutionFailure('coordinator_probe_failed')
                    outcome['passed'] = json.loads((args.output / 'coordinator' / 'result.json').read_text())['passed']
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=12)
                        except subprocess.TimeoutExpired:
                            process.kill(); process.wait(timeout=5)
                    outcome['serviceExitCode'] = process.returncode
                    outcome['socketRemoved'] = not endpoint.exists()
                    if process.returncode != 0 or endpoint.exists():
                        outcome['passed'] = False
        outcome['newOwnedContainersRemaining'] = sorted(owned_containers(instance))
        if outcome['newOwnedContainersRemaining']:
            outcome['passed'] = False
    finally:
        (args.output / 'result.json').write_text(json.dumps(outcome, indent=2) + '\n')
    print(json.dumps(outcome))
    return 0 if outcome['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
