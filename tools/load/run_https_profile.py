"""Isolated 40-client / 400-agent TCP/TLS proxy, backlog and populated HTML-report profile. Never accepts a target URL."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='New evidence directory')
    parser.add_argument('--no-build', action='store_true')
    parser.add_argument('--configuration', choices=['Debug', 'Release'], default='Debug')
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = output / 'profile.json'
    dotnet = shutil.which('dotnet') or str(Path.home() / '.dotnet/dotnet')
    project = 'tests/Sikkerheit.IntegrationTests'
    environment = dict(os.environ, SIKKERHEIT_WINDOWS_FLEET_PROFILE='1', SIKKERHEIT_WINDOWS_FLEET_NETWORK='1',
                       SIKKERHEIT_WINDOWS_FLEET_REPORT=str(report))
    commands = [] if args.no_build else [[dotnet, 'build', project, '--no-restore', '-c', args.configuration,
                                        '--disable-build-servers', '-m:1', '-p:UseSharedCompilation=false']]
    commands.append([dotnet, project + '/bin/' + args.configuration + '/net10.0/Sikkerheit.IntegrationTests.dll',
                     '-class', '*WindowsFleetCapacityTests', '-result-xml', str(output / 'tests.xml')])
    with (output / 'run.log').open('w') as log:
        for command in commands:
            try:
                result = subprocess.run(command, cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT,
                                        check=False, timeout=1200)
            except subprocess.TimeoutExpired:
                print('FAIL: laboratory exceeded 20 minutes; inspect its own processes and evidence')
                return 1
            if result.returncode:
                print(f'FAIL: exit {result.returncode}; {output / "run.log"}')
                return result.returncode
    if not report.is_file() or json.loads(report.read_text()).get('status') != 'passed':
        print('FAIL: no completed profile evidence (a skipped test is not success)')
        return 1
    print(f'PASS: {report}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
