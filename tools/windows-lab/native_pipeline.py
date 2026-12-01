"""Owned native Fusion pipeline orchestration; no VPS, cloud accounts, installed agent or global trust changes."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import uuid
import zipfile

import pipeline_qualification as qualification

ROOT, WORK = qualification.ROOT, qualification.WORK
LAB = WORK / 'native-bridge'
SSH = ['ssh', '-F', str(ROOT / '.dev/fusion-lab/access/ssh_config'), '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10']
SCP = ['scp', '-F', str(ROOT / '.dev/fusion-lab/access/ssh_config')]


def private(name, value):
    with (WORK / (name + '.json')).open('x') as output:
        json.dump(value, output, indent=2)


def execute(args, phase, timeout=60):
    with (WORK / (phase + '.stdout.private')).open('xb') as out, (WORK / (phase + '.stderr.private')).open('xb') as err:
        result = subprocess.run(args, stdout=out, stderr=err, timeout=timeout)
    if result.returncode:
        raise ValueError('operation_failed_' + phase)


def powershell(code, phase, timeout=60):
    encoded = base64.b64encode(code.encode('utf-16le')).decode()
    execute([*SSH, 'sikkerheit-lab', 'powershell -NoProfile -NonInteractive -EncodedCommand ' + encoded], phase, timeout)


def prepare():
    LAB.mkdir(mode=0o700)
    from prepare_lab_tls import prepare as tls
    tls(LAB, days=2)
    payload = WORK / 'native-tests'
    for name in ['Sikkerheit.Agent.Tests.exe', 'Sikkerheit.Agent.exe', 'e_sqlite3.dll']:
        data = (payload / name).read_bytes()
        position = int.from_bytes(data[60:64], 'little')
        if data[:2] != b'MZ' or data[position:position+4] != b'PE\0\0' or int.from_bytes(data[position+4:position+6], 'little') != 0xaa64:
            raise ValueError('non_native_arm64_payload_' + name)
    files = {}
    archive = WORK / 'native-tests.zip'
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=3) as zipped:
        for path in sorted(payload.rglob('*')):
            if not path.is_file():
                continue
            if path.is_symlink():
                raise ValueError('symlink_refused')
            name = str(path.relative_to(payload))
            files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
            zipped.write(path, name)
    target = r'C:\ProgramData\SikkerheitLabAccess\pipeline-20261022-' + uuid.uuid4().hex[:8]
    manifest = {'files': files, 'zipSha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
                'windowsRoot': target, 'nativeArchitecture': 'ARM64', 'installedServiceChanged': False}
    private('native-transport', manifest)
    print(json.dumps({'publishedFiles': len(files), 'archiveBytes': archive.stat().st_size,
                      'nativePeVerified': True, 'windowsRoot': target, 'windowsContacted': False}))


def run():
    if (WORK / 'native-run-started.json').exists():
        raise ValueError('existing_native_run_review_required')
    execute([*SSH, 'sikkerheit-lab', 'whoami'], 'native-ssh-preflight')
    target = json.loads((WORK / 'native-transport.json').read_text())['windowsRoot']
    powershell("$ErrorActionPreference='Stop'; $p='" + target + "'; if(Test-Path -LiteralPath $p){throw 'Existing root refused'};"
               "New-Item -ItemType Directory -Path $p|Out-Null; icacls $p /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null;"
               "if($LASTEXITCODE -ne 0){throw 'Protected root required'}", 'native-create-root')
    private('native-run-started', {'windowsRoot': target, 'processOwned': True})
    dll = WORK / 'source/tests/Sikkerheit.IntegrationTests/bin/Debug/net10.0/Sikkerheit.IntegrationTests.dll'
    environment = dict(os.environ, SIKKERHEIT_NATIVE_PIPELINE_ROOT=str(LAB))
    logs = [(WORK / ('native-bridge.' + kind + '.private')).open('xb') for kind in ['stdout', 'stderr']]
    process = subprocess.Popen([qualification.DOTNET, str(dll), '-noColor', '-parallelMode', 'none', '-maxThreads', '1',
        '-class', '*.WindowsNativeBridgeTests', '-result-xml', str(WORK / 'native-bridge.xml')],
        cwd=WORK / 'source', env=environment, stdout=logs[0], stderr=logs[1])
    try:
        deadline = time.monotonic() + 90
        while not (LAB / 'bridge-ready.json').exists():
            if process.poll() is not None or time.monotonic() > deadline:
                raise ValueError('native_bridge_not_ready')
            time.sleep(1)
        mapping = {
            WORK / 'native-tests.zip': 'native-tests.zip', WORK / 'native-transport.json': 'transport.json',
            ROOT / 'tools/windows-lab/Run-PipelineLab.ps1': 'Run-PipelineLab.ps1',
            ROOT / 'tools/windows-lab/LabSsh.Common.ps1': 'LabSsh.Common.ps1',
            LAB / 'tls/lab-ca.cer': 'lab-ca.cer', LAB / 'connection.json': 'connection.json',
            LAB / 'enrollment.key': 'enrollment.key',
        }
        for index, (source, name) in enumerate(mapping.items()):
            execute([*SCP, str(source), 'sikkerheit-lab:' + target.replace('\\', '/') + '/' + name], 'native-upload-' + str(index), 180)
        code = "& '" + target + "\\Run-PipelineLab.ps1' -LabRoot '" + target + "'"
        powershell(code, 'native-task', 780)
        result = process.wait(timeout=120)
        if result:
            raise ValueError('native_bridge_checks_failed')
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=45)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=15)
        for stream in logs:
            stream.close()
        # Evidence is copied even after failed assertions; the root is kept until reviewed cleanup.
        evidence = WORK / 'native-windows-evidence'
        if not evidence.exists():
            evidence.mkdir(mode=0o700)
            execute([*SCP, '-r', 'sikkerheit-lab:' + target.replace('\\', '/') + '/*', str(evidence)], 'native-download-evidence', 180)
    print('Native pipeline completed; inspect native/bridge receipts before cleanup.')


def cleanup():
    target = json.loads((WORK / 'native-run-started.json').read_text())['windowsRoot']
    native = json.loads((WORK / 'native-windows-evidence/result.json').read_text(encoding='utf-8-sig'))
    bridge = json.loads((LAB / 'bridge-result.json').read_text())
    if not native['passed'] or not bridge['passed']:
        raise ValueError('passing_receipts_required_before_success_cleanup')
    powershell("$ErrorActionPreference='Stop'; $p='" + target + "'; if($p -notlike 'C:\\ProgramData\\SikkerheitLabAccess\\pipeline-*'){throw 'Wrong root'};"
               "if(Test-Path -LiteralPath ($p+'\\runtime-data')){throw 'Runtime material not cleaned'};"
               "Remove-Item -LiteralPath $p -Recurse -Force; if(Test-Path -LiteralPath $p){throw 'Cleanup incomplete'}", 'native-cleanup-root')
    # Keep public payload and encrypted-free diagnostic facts; discard local TLS private keys and transport secrets.
    for path in [LAB / 'enrollment.key', *list((LAB / 'tls').glob('*.key'))]:
        path.unlink(missing_ok=True)
    for name in ['enrollment.key', 'runtime-data']:
        path = WORK / 'native-windows-evidence' / name
        if path.exists():
            raise ValueError('unexpected_plaintext_runtime_material_in_evidence')
    private('native-cleanup', {'ownedWindowsRootRemoved': True, 'scopedCngDeletedByTest': True,
                              'localPrivateTlsAndEnrollmentRemoved': True, 'installedServicePreserved': True})


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['prepare', 'run', 'cleanup'])
    args = parser.parse_args()
    {'prepare': prepare, 'run': run, 'cleanup': cleanup}[args.mode]()
