"""Local only. Verify immutable prepared03 and copy only read-only sampler/runtime, never fault helpers."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import uuid

FROZEN = 'd6fcccae76c032b95cf5ce398b0ce166ef5a1c5ab251a368ed5510eb3edbdfb2'
COMMON = '8fa1affb3df66ca925096ac833ca2e642db284cadf4259639a564d00cdb8265b'
SAMPLER = '7bd72e1c5e3cfc0b0bfbff669aec7ca2294e8f2d18879a36b1974c8e3dd54583'
HERE = Path(__file__).resolve().parent


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def save(path, data):
    with path.open('x') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write('\n')
    path.chmod(0o600)


def prepare(source, output):
    if source.is_symlink() or output.exists() or digest(source / 'bundle-manifest.json') != FROZEN:
        raise ValueError('fresh output and exact immutable prepared03 required')
    frozen = json.loads((source / 'bundle-manifest.json').read_text())
    for row in frozen['files']:
        name = Path(row['path'])
        if name.is_absolute() or '..' in name.parts:
            raise ValueError('unexpected frozen path')
        file = source / name
        if file.is_symlink() or not file.is_file() or file.stat().st_size != row['bytes'] or digest(file) != row['sha256']:
            raise ValueError('immutable source drift')
    if digest(source / 'wrapper/PilotResource.Common.ps1') != COMMON or digest(source / 'sampler/sampler-manifest.json') != SAMPLER:
        raise ValueError('runtime pins differ')
    output.mkdir(mode=0o700)
    kit = output / 'kit'
    kit.mkdir(mode=0o700)
    (kit / 'runtime').mkdir(mode=0o700)
    shutil.copytree(source / 'sampler', kit / 'runtime/sampler')
    shutil.copyfile(source / 'wrapper/PilotResource.Common.ps1', kit / 'runtime/PilotResource.Common.ps1')
    for name in ('Invoke-RunningObserver.ps1', 'Observer.Gates.ps1', 'Observer.Process.cs'):
        shutil.copyfile(HERE / name, kit / name)
    rows = []
    for file in sorted(kit.rglob('*')):
        if file.is_file():
            file.chmod(0o600)
            rows.append(dict(path=file.relative_to(kit).as_posix(), bytes=file.stat().st_size, sha256=digest(file)))
    save(kit / 'manifest.json', dict(schemaVersion='sikkerheit-running-observer-files-v1', files=rows))
    run = uuid.uuid4()
    plan = json.loads((source / 'resource-plan.pending.json').read_text())
    plan.update(status='prepared_not_executed', targetScope='accepted_single_optiplex_observation_after_verified_upgrade', note='Локальная pending копия. Run требует binding фактического post-upgrade процесса и ссылку на уже принятое human разрешение; fault/service/network/power scope запрещён.', executionScope='exact13_running_rm_then_resource14400',
                nonce=run.hex, runId=str(run), taskMaximumSeconds=15000, maximumGapSeconds=90,
                allowServiceControl=False, allowScanRequest=False, allowFaults=False,
                allowNetworkActions=False, allowPower=False, allowIdentityChanges=False,
                allowStartupCapture=False, qualifyProductNfr=False, fullPilotQualified=False,
                expectedRunningBinding=dict(pid=None, processStartedAt=None, bootedAt=None, configurationFingerprintSha256=None),
                upgradeReceiptSha256=None, expectedCommandSha256='c01daa482053d916eda1a13a86a90cdf3f6fcc6db732c54de81e51c33e76e6c2', expiresAtUtc=None,
                limitsStatus='owner_agreed_functional_observation_limits_not_product_nfr', limitsApprovedByOwner=True)
    # Pending local template is not authorization. Root binds the existing human permission and actual post-upgrade evidence separately.
    save(output / 'operation-plan.pending.json', plan)
    save(output / 'preparation.json', dict(schemaVersion='sikkerheit-running-observer-preparation-v1', nonce=run.hex,
         root='C:\\ProgramData\\SikkerheitLabAccess\\optiplex-observer4h-' + run.hex,
         manifestSha256=digest(kit / 'manifest.json'), manifestFiles=len(rows), copiedRuntimeBytes=sum(r['bytes'] for r in rows),
         sourceBundleSha256=FROZEN, frozenCommonSha256=COMMON, samplerManifestSha256=SAMPLER,
         nativeExecuted=False, actual14400SecondsObserved=False, fullPilotQualified=False, faultsIncluded=False))
    return output


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(prepare(args.source, args.output))
