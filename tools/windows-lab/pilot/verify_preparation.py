"""Offline static preparation check. Does not execute native tools or qualify a pilot."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import struct
import uuid

ROOT = Path(__file__).resolve().parents[3]


def read(path, maximum=2 * 1024**2):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > maximum:
        raise ValueError('Bounded regular input required')
    return path.read_bytes()


def digest(path):
    return hashlib.sha256(read(path, 150 * 1024**2)).hexdigest()


def member(root, name):
    relative = Path(name)
    if not name or relative.is_absolute() or any(p in ('.', '..') for p in relative.parts):
        raise ValueError('Unsafe relative member')
    path = root / relative
    current = path
    while current != root:
        if current.is_symlink():
            raise ValueError('Linked member refused')
        current = current.parent
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError('Escaping member')
    return path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(directory):
    root = Path(directory).resolve(strict=True)
    manifest = json.loads(read(root / 'bundle-manifest.json'))
    require(manifest['schemaVersion'] == 'sikkerheit-local-pilot-preparation-files-v1', 'Preparation profile mismatch')
    rows = manifest['files']
    require(0 < len(rows) <= 1000, 'Bounded inventory required')
    names = [r['path'] for r in rows]
    require(len(names) == len(set(n.casefold() for n in names)), 'Duplicate inventory')
    require(sum(r['bytes'] for r in rows) < 200 * 1024**2, 'Oversized preparation')
    for row in rows:
        path = member(root, row['path'])
        require(path.stat().st_size == row['bytes'] and digest(path) == row['sha256'], 'Prepared member changed')
    actual = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
    require(actual == set(names) | {'bundle-manifest.json'}, 'Unexpected preparation member')
    binding = json.loads(read(root / 'source-bindings.json'))
    source_manifest = member(ROOT, binding['sourceManifest']['path'])
    require(digest(source_manifest) == binding['sourceManifest']['sha256'], 'Frozen source manifest changed')
    source = json.loads(read(source_manifest))
    require(len(source['files']) == binding['sourceFiles'] == 455 and source['sourceTreeSha256'] == binding['sourceTreeSha256'], 'Source455 mismatch')
    frozen = source_manifest.parent / 'source'
    for row in source['files']:
        require(digest(member(frozen, row['path'])) == row['sha256'], 'Frozen source file changed')
    for row in binding['sourceFilesRead']:
        require(digest(member(ROOT, row['path'])) == row['sha256'], 'Preparation source changed; refreeze required')
    msi = member(ROOT, binding['msi']['path'])
    require(msi.stat().st_size == binding['msi']['bytes'] and digest(msi) == binding['msi']['sha256'], 'Exact MSI changed')
    for name, expected in binding['installedPayloadRequired'].items():
        require(digest(member(source_manifest.parent / 'publish', name)) == expected, 'Candidate payload changed')
    sampler = json.loads(read(root / 'sampler/sampler-manifest.json'))
    require(sampler['schemaVersion'] == 'sikkerheit-pilot-sampler-files-v1', 'Sampler manifest mismatch')
    for row in sampler['files']:
        require(digest(member(root / 'sampler', row['path'])) == row['sha256'], 'Runtime file changed')
    for name in ('Sikkerheit.PilotSampler.exe', 'Sikkerheit.PilotDatabaseBinding.exe'):
        data = read(root / 'sampler' / name, 1024**2)
        require(data[:2] == b'MZ', 'Missing apphost')
        pe = struct.unpack_from('<I', data, 60)[0]
        require(data[pe:pe+4] == b'PE\0\0' and struct.unpack_from('<H', data, pe+4)[0] == 0x8664, 'Non-AMD64 apphost')
    plan = json.loads(read(root / 'resource-plan.pending.json'))
    require(uuid.UUID(plan['runId']).int != 0 and plan['futurePid'] is None, 'Future PID must be resolved on target')
    require(plan['durationSeconds'] == 14400 and plan['intervalSeconds'] == 10 and plan['maximumRuntimeSeconds'] == 14520, 'Resource bounds changed')
    require(plan['limitsApprovedByOwner'] is False and plan['resourceSamplingApproval']['approved'] is False
            and plan['databaseBindingInspectionApproval']['approved'] is False and plan['pilotQualified'] is False, 'Preparation must not manufacture approval')
    require(digest(root / 'sampler/sampler-manifest.json') == plan['bindings']['samplerManifestSha256'], 'Plan/runtime binding mismatch')
    require(plan['bindings']['agentSha256'] == binding['installedPayloadRequired']['Sikkerheit.Agent.dll'], 'Plan/agent mismatch')
    require(not (root / 'pilot-run.json').exists() and not (root / 'pilot-samples.jsonl').exists(), 'No pilot evidence may be synthesized')
    validator = ROOT / 'tools/release/verify_pilot_acceptance.py'
    tree = ast.parse(read(validator).decode())
    scenarios = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                     and any(isinstance(t, ast.Name) and t.id == 'SCENARIOS' for t in n.targets))
    matrix = json.loads(read(root / 'fault-matrix.pending.json'))
    require(len(matrix) == len(scenarios) == 11 and {r['scenario'] for r in matrix} == scenarios, 'Fault matrix differs from existing gate')
    require(all(r['status'] == 'not_executed' and r['installedAgentPilotEvidenceCount'] == 0 and r['proofFiles'] == [] for r in matrix), 'Preparation must not invent fault proofs')
    return {'kind': 'local_static_preparation_only', 'staticPassed': True, 'preparedFiles': len(rows),
            'frozenSourceFilesVerified': 455, 'scenarioDefinitions': len(matrix),
            'bundleManifestSha256': digest(root / 'bundle-manifest.json'),
            'windowsRuntimeExecuted': False, 'fourHourResourceExecuted': False, 'faultMatrixExecuted': False,
            'transferred': False, 'pilotQualified': False, 'productionReleaseApproved': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--proof', type=Path)
    options = parser.parse_args()
    result = verify(options.directory)
    if options.proof:
        with options.proof.open('x') as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
    print(json.dumps(result))
