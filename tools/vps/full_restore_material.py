"""Materialize the exact offsite snapshot and a closed local-only restore installation."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import backup
from archive import sha256

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/company-full-restore-20261022'
RECOVERY = WORK / 'recovery'
INSTALL = WORK / 'installation'
PROJECT = 'sikkerheit-company-restore-20261022'
IMAGE = 'sha256:89cbd67f0849b981fd560d4ec3193750bf459b9e58477740031e1dbb84c960a3'
PG_IMAGE = 'sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24'
SNAPSHOT = '3158621169d2fbe44f9e84c63be56f17942bfdfe8e6ebe7a50b30beb0f70fde2'
DOCKER = '/usr/local/bin/docker'


def save(name, value):
    path = WORK / (name + '.json')
    with path.open('x') as stream:
        json.dump(value, stream, indent=2)
    path.chmod(0o600)


def command(args, phase, *, data=None, timeout=120, expected=0):
    if any((WORK / (phase + '.' + stream + '.private')).exists() for stream in ['stdout', 'stderr']):
        raise ValueError('phase_evidence_exists_' + phase)
    result = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    for name, value in [('stdout', result.stdout), ('stderr', result.stderr)]:
        p = WORK / (phase + '.' + name + '.private')
        with p.open('xb') as stream:
            stream.write(value)
        p.chmod(0o600)
    if result.returncode != expected:
        raise ValueError('phase_failed_' + phase)
    return result


class OfflineRestore(backup.Operations):
    def __init__(self):
        self.root, self.project = WORK, PROJECT

    def restic(self, *args, stdout=subprocess.PIPE):
        material = RECOVERY / 'material'
        command = [DOCKER, 'run', '--rm', '--label', 'sikkerheit.restore=' + PROJECT, '--pull=never', '--platform=linux/amd64', '--network=none',
                   '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--memory=512m',
                   '--user', str(os.getuid()) + ':' + str(os.getgid()), '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m',
                   '--mount', 'type=bind,src=' + str(material) + ',dst=/material,readonly',
                   '--mount', 'type=bind,src=' + str(RECOVERY / 'repository') + ',dst=/repo,readonly',
                   '-e', 'RESTIC_PASSWORD_FILE=/material/password', '-e', 'RESTIC_REPOSITORY=/repo',
                   '-e', 'RESTIC_CACHE_DIR=/tmp/cache', '-e', 'GOMAXPROCS=1',
                   '--entrypoint=/material/restic-linux-amd64', IMAGE, '--no-lock', *args]
        return subprocess.run(command, stdout=stdout, stderr=subprocess.PIPE, check=True, timeout=180)


def materialize():
    receipt = json.loads((RECOVERY / 'offline-result.json').read_text())
    if not receipt['independentRestorePassed'] or receipt['snapshotId'] != SNAPSHOT:
        raise ValueError('independent_restore_required')
    metadata = OfflineRestore().restore(SNAPSHOT, INSTALL)
    save('materialization', {'payloadVerified': True, 'snapshotId': SNAPSHOT, 'restoreSince': metadata['restoreSince'],
                             'files': len(metadata['files']), 'restoreGate': 'closed', 'productionRestoreCodeUsed': True})


def build_probes(label=''):
    project = Path(tempfile.mkdtemp(prefix='sikkerheit-full-restore-build-'))
    libraries = WORK / 'libraries'
    for name, source in [('RestoreLabProbe', 'RestoreLabProbe.cs'), ('RestoreLabProxy', 'RestoreLabProxy.cs')]:
        folder = project / name
        folder.mkdir(mode=0o700)
        references = ''
        if name == 'RestoreLabProbe':
            references = '<FrameworkReference Include="Microsoft.AspNetCore.App" />' + ''.join(
                '<Reference Include="' + lib + '"><HintPath>' + str(libraries / (lib + '.dll')) + '</HintPath></Reference>'
                for lib in ['Sikkerheit.Host', 'Sikkerheit.Contracts', 'Npgsql'])
        extra = ''.join('<Compile Include="' + str(ROOT / 'tools/vps' / p) + '" />'
                        for p in ['RestoreLabScenario.cs', 'RestoreLabHistory.cs']) if name == 'RestoreLabProbe' else ''
        (folder / (name + '.csproj')).write_text('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
            '<OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings>'
            '<Nullable>enable</Nullable></PropertyGroup><ItemGroup><Compile Include="' + str(ROOT / 'tools/vps' / source)
            + '" />' + extra + references + '</ItemGroup></Project>')
        (folder / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
        command(['/Users/oleksandr/.dotnet/dotnet', 'build', str(folder / (name + '.csproj')),
                 '--configfile', str(folder / 'NuGet.Config'), '-o', str(folder / 'out'), '-v:q', '--nologo'], 'build-' + name + label)
        target = WORK / (name + '.dll')
        temporary = target.with_suffix('.partial')
        temporary.write_bytes((folder / 'out' / target.name).read_bytes())
        temporary.chmod(0o444)
        temporary.replace(target)
    save('probe-build' + label, {'noPackageSources': True, 'productionDependenciesAdded': False,
                        'image': IMAGE, 'probeSources': {p: sha256(ROOT / 'tools/vps' / p)
                        for p in ['RestoreLabProbe.cs', 'RestoreLabProxy.cs', 'RestoreLabScenario.cs', 'RestoreLabHistory.cs']}})
    shutil.rmtree(project)


def replace_local_configuration():
    """Only after pg_restore/import has verified the original authenticated payload."""
    status = json.loads((INSTALL / 'restore-status.json').read_text())
    if not status.get('databaseImported'):
        raise ValueError('import_first')
    config_path = INSTALL / 'config/appsettings.vps.json'
    config = json.loads(config_path.read_text())
    config['Jobs']['Enabled'] = config['Jobs']['SchedulerEnabled'] = False
    config.setdefault('Assurance', {})['Enabled'] = False
    config.setdefault('AteraTickets', {})['Enabled'] = False
    for flag in ['IntuneEnabled', 'DefenderEndpointEnabled', 'SecureScoreEnabled', 'ApplicationGovernanceEnabled']:
        config['M365'][flag] = False
    config['Hosting']['AgentHosts'] = ['disabled.invalid']
    config['Hosting']['KnownProxies'] = ['127.0.0.1']
    # No production writer or external notification secret is mounted into the restored app.
    key_path = ROOT / '.dev/company-storage-pilot-20261022/aws/recovery-credential.json'
    key = json.loads(key_path.read_text())
    if set(key) != {'AccessKeyId', 'SecretAccessKey', 'policyExpiresAt'}:
        raise ValueError('recovery_credential_shape')
    from datetime import datetime, timezone
    from pilot_common import is_permanent, plan
    # The file keeps the date the key was created with; on a permanent plan its policy has no date any more.
    if not is_permanent(plan()) and datetime.fromisoformat(key['policyExpiresAt'].replace('Z', '+00:00')) <= datetime.now(timezone.utc):
        raise ValueError('recovery_expired')
    recovery = INSTALL / 'restore-credentials'
    recovery.mkdir(mode=0o700)
    for name, value in [('AccessKey', key['AccessKeyId']), ('SecretKey', key['SecretAccessKey'])]:
        runtime = INSTALL / ('runtime-secrets/SecurityLog__S3__' + name)
        runtime.write_text(value); runtime.chmod(0o600)
        path = recovery / ('Restore__S3__' + name)
        path.write_text(value); path.chmod(0o600)
    config_path.write_text(json.dumps(config, indent=2))
    save('local-configuration', {'onlyLocalRestoredCopyChanged': True, 'jobsEnabled': False,
         'schedulerEnabled': False, 'productionWriterReplacedByReadOnlyRecovery': True,
         'notificationsDisabled': True, 'configurationSha256': sha256(config_path)})


if __name__ == '__main__':
    import sys
    os.umask(0o077)
    {'materialize': materialize, 'build': lambda: build_probes(sys.argv[2] if len(sys.argv) > 2 else ''),
     'configure-local': replace_local_configuration}[sys.argv[1]]()
