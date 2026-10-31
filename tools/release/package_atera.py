#!/usr/bin/env python3
"""Prepare a pinned, offline Atera handoff from an MSI that passed the native lifecycle.

Does not publish, install, register devices or declare production/pilot acceptance.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile

ROOT = Path(__file__).resolve().parents[2]
VERSION = re.compile(r'^[0-9]+\.[0-9]+\.[0-9]+$')
SCRIPTS = ('Sikkerheit-Rmm.ps1', 'Test-AteraPilotReadiness.ps1', 'Invoke-AgentDiagnostics.ps1')
STAGES = {'install', 'upgrade', 'downgrade', 'failed-upgrade-rollback', 'uninstall', 'tampered-rmm-refusal'}
STAGE_FIELDS = ('action', 'version', 'binaryVersion', 'productCode', 'service', 'account',
    'payloadHashesMatch', 'payloadFilesVerified', 'dataAclSystemOnly', 'recoveryVerified',
    'proxy', 'msiExitCode', 'continuityPreserved', 'serviceRemoved', 'filesRemoved',
    'dataRemoved', 'registryRemoved', 'exitCode', 'noAgentInstalled')
FIXTURE_ORIGIN = 'guest-only-offline-software-cng-fixture'
FIXTURE_TRUE = ('guestOnly', 'machineKey', 'nonExportable', 'systemOnlyDacl',
    'absentBeforeInstallVerified', 'absentBeforeSeedVerified', 'serviceStoppedBeforeSeedVerified', 'signatureVerified')
CORE_TYPES = {'passed': bool, 'account': str, 'nativeArchitecture': str, 'cleanup': bool,
              'baseMsiSha256': str, 'upgradeMsiSha256': str, 'syntheticCngKeyRemoved': bool}


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + '\n').encode()


def read(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('Regular, non-linked input required')
    return path.read_bytes()


def public_lifecycle(life):
    """Keep declared offline provenance without exporting keys, bodies or unknown fields."""
    public = {key: life[key] for key in CORE_TYPES if key in life}
    if any(type(value) is not CORE_TYPES[key] for key, value in public.items()):
        raise ValueError('Typed scalar lifecycle core metadata required')
    if any(not re.fullmatch(r'[a-fA-F0-9]{64}', public[key])
           for key in ('baseMsiSha256', 'upgradeMsiSha256') if key in public):
        raise ValueError('Lifecycle MSI SHA256 must contain 64 hexadecimal characters')
    public['stages'] = [{key: row[key] for key in STAGE_FIELDS if key in row} for row in life['stages']]
    if any(value is not None and type(value) not in (str, int, bool)
           for row in public['stages'] for value in row.values()):
        raise ValueError('Scalar lifecycle stage metadata required')
    flags = {'actualAgentEnrollmentQualified': False, 'offlineSyntheticQueueOnly': True,
             'actualInstalledQueueAckQualified': False}
    for name, expected in flags.items():
        if name in life:
            if life[name] is not expected:
                raise ValueError('Offline lifecycle provenance flags mismatch')
            public[name] = expected
    if 'guestOwnedDeviceKeyRemoved' in life:
        if type(life['guestOwnedDeviceKeyRemoved']) is not bool:
            raise ValueError('Device key cleanup provenance must be boolean')
        public['guestOwnedDeviceKeyRemoved'] = life['guestOwnedDeviceKeyRemoved']
    if 'explicitFixtureOrigin' in life or 'deviceKeyFixture' in life:
        fixture = life.get('deviceKeyFixture')
        if life.get('explicitFixtureOrigin') != FIXTURE_ORIGIN or not isinstance(fixture, dict) \
                or fixture.get('origin') != FIXTURE_ORIGIN or fixture.get('keyName') != 'Sikkerheit.Agent.DeviceKey' \
                or fixture.get('provider') != 'Microsoft Software Key Storage Provider' \
                or fixture.get('algorithm') != 'ECDSA_P256' or fixture.get('actualAgentEnrollmentQualified') is not False \
                or any(fixture.get(key) is not True for key in FIXTURE_TRUE) \
                or not isinstance(fixture.get('publicKeySha256'), str) \
                or not re.fullmatch(r'[a-f0-9]{64}', fixture['publicKeySha256']) \
                or any(life.get(name) is not expected for name, expected in flags.items()):
            raise ValueError('Complete explicit offline software fixture provenance required')
        public['explicitFixtureOrigin'] = FIXTURE_ORIGIN
        fields = ('origin', 'keyName', 'provider', 'algorithm', 'publicKeySha256',
                  'actualAgentEnrollmentQualified', *FIXTURE_TRUE)
        public['deviceKeyFixture'] = {key: fixture[key] for key in fields}
    return public


def prepare(msi, build_file, lifecycle_file, source_file, output, root=ROOT, rmm_file=None):
    msi, output, root = Path(msi), Path(output), Path(root)
    raw = read(msi)
    if raw[:8] != bytes.fromhex('d0cf11e0a1b11ae1'):
        raise ValueError('Windows Installer compound file required')
    digest = hashlib.sha256(raw).hexdigest()
    build, life, source = [json.loads(read(path).decode('utf-8-sig')) for path in (build_file, lifecycle_file, source_file)]
    version = build['version']
    if not VERSION.fullmatch(version) or build['architecture'] != 'x64' or build['builder'] != 'sikkerheit-native-msi-v1' \
            or build['msiSha256'] != digest or build['serverUrl'].rstrip('/') != 'https://agent.sikkerheit.vardahei.tech':
        raise ValueError('MSI provenance/version/architecture/origin mismatch')
    if life['passed'] is not True or life['cleanup'] is not True or life['nativeArchitecture'] != 'AMD64' \
            or life['account'] != 'LocalSystem' or life['baseMsiSha256'] != digest \
            or {row['action'] for row in life['stages']} != STAGES:
        raise ValueError('Complete native lifecycle on this exact MSI required')
    installed = [row for row in life['stages'] if row['action'] in ('install', 'downgrade', 'failed-upgrade-rollback')]
    if not installed or any(row['version'] != version or row['binaryVersion'] != version + '.0'
            or row['payloadHashesMatch'] is not True or row['dataAclSystemOnly'] is not True
            or row['recoveryVerified'] is not True for row in installed):
        raise ValueError('Installed payload, ACL and recovery proof required')
    by_stage = {row['action']: row for row in life['stages']}
    if len(life['stages']) != len(STAGES) or life.get('syntheticCngKeyRemoved') is not True:
        raise ValueError('Unique lifecycle stages and key cleanup required')
    if any(by_stage[name].get('continuityPreserved') is not True
            for name in ('upgrade', 'downgrade', 'failed-upgrade-rollback')):
        raise ValueError('Identity/queue/DPAPI/CNG continuity required')
    if by_stage['failed-upgrade-rollback']['msiExitCode'] != 1603 \
            or by_stage['tampered-rmm-refusal']['exitCode'] != 31 \
            or by_stage['tampered-rmm-refusal']['noAgentInstalled'] is not True \
            or any(by_stage['uninstall'].get(field) is not True
                for field in ('serviceRemoved', 'filesRemoved', 'dataRemoved', 'registryRemoved')):
        raise ValueError('Rollback, tamper refusal and uninstall proof required')
    files = source['files']
    if not files or len({row['path'] for row in files}) != len(files) or any(
            not re.fullmatch(r'[a-f0-9]{64}', row['sha256']) or Path(row['path']).is_absolute()
            or '..' in Path(row['path']).parts for row in files):
        raise ValueError('Invalid source file hashes')
    source_digest = hashlib.sha256(json.dumps(files, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if source_digest != source['sourceTreeSha256']:
        raise ValueError('Source snapshot digest mismatch')
    agent = next(row['sha256'] for row in build['files'] if row['path'] == 'Sikkerheit.Agent.exe')
    filename = f'Sikkerheit.Agent-{version}-x64.msi'
    gates = {'exactMsiNativeLifecycle': True, 'nativeRmmInstallUninstall': False, 'cleanSourceRelease': False, 'ateraDeviceJobExecution': False,
        'enrollmentSecretChannel': False, 'installedAgentFourHourAcceptance': False, 'clientPilotApproved': False}
    public_life = public_lifecycle(life)
    generator_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    if 'explicitFixtureOrigin' in public_life:
        provenance_note = f'''Происхождение device key: `{FIXTURE_ORIGIN}`. Это гостевой software CNG fixture
стандартного имени, с проверенными nonexportable/SYSTEM-only свойствами и сохранностью через MSI.
`actualAgentEnrollmentQualified=false`, `offlineSyntheticQueueOnly=true`,
`actualInstalledQueueAckQualified=false`: enrollment, TPM и настоящий серверный ACK этим не подтверждены.'''
    else:
        provenance_note = 'Исторический lifecycle proof не содержит explicit fixture origin; enrollment и настоящий серверный ACK этим комплектом не подтверждаются.'
    payload = {filename: raw, 'msi-build.json': encode(build), 'native-lifecycle.json': encode(public_life),
        'source-snapshot.json': encode(source)}
    for name in SCRIPTS:
        payload[name] = read(root / 'tools/rmm' / name)
    if rmm_file is not None:
        proof = json.loads(read(rmm_file).decode('utf-8-sig'))
        if proof['passed'] is not True or proof['cleanup'] is not True or proof['msiSha256'] != digest \
                or proof['uninstallCode'] != 0 or proof['onlineSearches'] != 0 \
                or proof['unapprovedOnlineRefused'] is not True or proof['wrongAgentPinRefused'] is not True \
                or proof['enrollmentKeyProvided'] is not False or proof['ateraExecution'] is not False \
                or proof['installProof']['version'] != version \
                or proof['diagnosticsWrapperSha256'] != hashlib.sha256(payload['Invoke-AgentDiagnostics.ps1']).hexdigest():
            raise ValueError('RMM installation/diagnostic proof mismatch')
        gates['nativeRmmInstallUninstall'] = True
        payload['native-rmm.json'] = encode(proof)
    # No environment-specific source files, CSV exports, credentials or portable Python enter the delivery bundle.
    payload['README.md'] = f'''# Sikkerheit Windows x64 — комплект для Atera

Версия **{version}**, SHA-256 MSI **{digest}**.
Origin: `https://agent.sikkerheit.vardahei.tech`. Только Windows x64; внутренний неподписанный MSI.

Распакуйте комплект в защищённую папку. Проверьте SHA MSI по этому согласованному manifest.
Файл `Sikkerheit-Rmm.ps1` самодостаточен: его можно загрузить в библиотеку PowerShell Atera.
Запуск — от **System**. Для MSI передайте защищённый локальный MsiPath либо одобренный HTTPS MsiUrl;
этот комплект ничего не публикует в сети. Сохраняйте Atera customer/device/job ID и результат задания.

```powershell
.\\Test-AteraPilotReadiness.ps1 -Offline -MsiPath .\\{filename} -ApprovedVersion {version} -ApprovedSha256 {digest} -Architecture x64
.\\Sikkerheit-Rmm.ps1 -Action Install -MsiPath .\\{filename} -ApprovedVersion {version} -ApprovedSha256 {digest} -Architecture x64
.\\Invoke-AgentDiagnostics.ps1 -Diagnostic Software -ApprovedVersion {version} -ApprovedAgentSha256 {agent}
.\\Invoke-AgentDiagnostics.ps1 -Diagnostic UpdatesCached -ApprovedVersion {version} -ApprovedAgentSha256 {agent}
```

Offline preflight проверяет файл и контекст; HTTPS/enrollment/Atera остаются непроверенными.
Он корректно возвращает readyForArtifactTest=false без проверки HTTPS. Для согласованной сетевой
проверки уберите Offline. Диагностика cached не доказывает актуальность источника обновлений;
новый online search требует отдельного разрешения и AllowOnlineSearch. Код 2 означает unknown/refused,
а не отсутствие проблем. ПО сравнивайте с проверенным каталогом; отсутствующие профили/portable apps не покрыты.

**Ключ регистрации:** только проверенный process environment SIKKERHEIT_ENROLLMENT_KEY.
Не вставляйте ключ в текст PowerShell, переменные Atera {{[name]}}, параметры или журналы.
До подтверждения такого канала допустим только install без ключа, без регистрации устройства.
Для обновления используйте новый утверждённый MSI со своими pins; текущие pins менять нельзя.
Для удаления: Sikkerheit-Rmm.ps1 -Action Uninstall -Architecture x64. Удаление очищает локальную identity/очередь;
отзыв устройства и ключа в портале выполняется отдельно по согласованному плану.

Нативный цикл этого MSI прошёл install/upgrade/downgrade/1603 rollback/uninstall и отказ подменённому MSI.
Синтетический upgrade MSI в комплект не включён. Четыре реальных часа, Atera execution, безопасный канал
ключа и клиентский пилот остаются открытыми. Это комплект подготовки, не разрешение массового развёртывания.
Исходники закреплены source snapshot; официальный clean-source release gate выполняется отдельно.
{provenance_note}
Source snapshot относится к бинарному кандидату. Ревизия упаковщика закреплена отдельно:
`preparationGeneratorSha256={generator_sha}`; она не изменяет sourceTreeSha256 кандидата.
Мастер аудита паролей — отдельный пользовательский компонент, не запускается службой/RMM System;
portable Python использовался только в лаборатории и в этот MSI не добавлен.
'''.encode()
    manifest = {'schemaVersion': 1, 'kind': 'sikkerheit-atera-preparation', 'version': version, 'architecture': 'x64',
        'msiFile': filename, 'msiSha256': digest, 'agentExeSha256': agent, 'signaturePolicy': 'sha256',
        'sourceTreeSha256': source['sourceTreeSha256'], 'preparationGeneratorSha256': generator_sha,
        'readyForFleetDeployment': False, 'gates': gates,
        'files': [{'path': name, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()} for name, data in sorted(payload.items())]}
    payload['atera-manifest.json'] = encode(manifest)
    payload['SHA256SUMS.txt'] = ''.join(f'{hashlib.sha256(data).hexdigest()}  {name}\n' for name, data in sorted(payload.items())).encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, 'x', zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(payload.items()):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)); info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    with zipfile.ZipFile(output) as archive:
        if archive.testzip() is not None: raise ValueError('Archive integrity check failed')
    return {'archive': str(output.resolve()), 'sha256': hashlib.sha256(output.read_bytes()).hexdigest(),
        'version': version, 'msiSha256': digest, 'preparationGeneratorSha256': generator_sha,
        'readyForFleetDeployment': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('msi', 'build', 'lifecycle', 'source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--rmm-proof', type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(prepare(args.msi, args.build, args.lifecycle, args.source, args.output, rmm_file=args.rmm_proof), indent=2))
    except (OSError, ValueError, KeyError, TypeError, StopIteration) as error:
        parser.exit(1, 'Atera preparation failed: ' + type(error).__name__ + '\n')


if __name__ == '__main__':
    main()
