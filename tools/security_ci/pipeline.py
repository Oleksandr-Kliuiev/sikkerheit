"""Offline, scope-bound CI checks. Only minimized facts may leave private staging."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil

import database
import diagnostics
from execute import execute, save_new
import image as scanner_image
import inputs
from prepare import ROOT, InvalidTool, require, sha
import reports
import review

_spec = importlib.util.spec_from_file_location('sikkerheit_ci_lock_inventory', ROOT.parent/'release/sbom.py')
_inventory = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_inventory)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def config_input(snapshot, manifest, output):
    selected = [name for name in manifest['files'] if Path(name).name == 'Dockerfile' or name.endswith('.Dockerfile')]
    require(selected and not output.exists(), 'dockerfile_scope_required')
    output.mkdir(mode=0o700, parents=True)
    for name in selected:
        source = snapshot/'repository'/name; require(sha(source) == manifest['files'][name], 'frozen_source_changed')
        target = output/'repository'/name; target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(source, target); target.chmod(0o600)
    return set(selected)


def gate(stages):
    reasons = [] if {'worktree', 'git-history', 'config', 'sbom'} <= set(stages) else ['required_stages_missing']
    for name, facts in stages.items():
        if not facts.get('coverageComplete'): reasons.append(name + ':incomplete')
        if any(row['severity'] in ('high', 'critical') and row.get('review', {}).get('classification') != 'non_secret'
               for row in facts.get('findings', [])):
            reasons.append(name + ':high_or_critical_findings')
    return {'gate': 'blocked' if reasons else 'passed', 'reasonCodes': sorted(reasons),
        'stages': {name: {'coverageComplete': facts.get('coverageComplete', False), 'status': facts['status'],
            'findingCount': len(facts.get('findings', [])), 'reviewedNonSecretLocations': facts.get('reviewedNonSecretLocations', 0)}
            for name, facts in stages.items()},
        'limitations': ['pattern_checks_do_not_prove_application_security', 'no_client_assessment_or_credential_validation',
            'no_windows_runtime_or_msi_binary_scan', 'dockerfile_configuration_scope_only'],
        'clientAssessmentApplied': False}


def checked(result, normalize, *args, mode, **kwargs):
    facts = normalize(result['stdout'], result['code'], *args, **kwargs)
    health = diagnostics.inspect(result['stderr'], mode)
    facts['diagnostics'] = {'codes': health['codes']}
    if not health['complete']:
        facts['coverageComplete'] = False
        if not facts['findings']: facts['status'] = 'incomplete'
    return facts


def run(root, image_record, cache, work, output, *, include_development=True):
    require(not work.exists() and not output.exists(), 'new_pipeline_paths_required')
    require(work.resolve() != output.resolve() and not output.resolve().is_relative_to(work.resolve()), 'separate_artifact_scope_required')
    work.mkdir(mode=0o700, parents=True); output.mkdir(mode=0o700, parents=True)
    lock = reports.decode((ROOT/'source-lock.json').read_bytes()); image = scanner_image.read(image_record)
    source = inputs.worktree(root, work/'source'); history = inputs.history(root, work/'history')
    require(source['head'] == history['head'] and source['refsSha256'] == history['refsSha256'], 'inconsistent_source_history_scope')
    policy = work/'policy'; policy.mkdir(mode=0o700)
    for name in ('gitleaks.toml', 'empty.gitleaksignore'): shutil.copyfile(ROOT/name, policy/name)
    configuration = work/'configuration'; targets = config_input(work/'source', source, configuration)
    sbom = _inventory.inventory(work/'source/repository', 'all', include_development)
    sbom_input = work/'inventory'; sbom_input.mkdir(mode=0o700)
    (sbom_input/'sbom.json').write_bytes(_inventory.encode(sbom))
    expected = {component['purl'] for component in sbom['components']}
    require(expected, 'nonempty_dependency_inventory_required')
    db = database.read(cache, image['image'], image['sourceLockSha256'])
    stages = {}
    jobs = [
        ('worktree', {'/input': work/'source', '/policy': policy}, reports.gitleaks,
            ('worktree', lock['tools']['gitleaks']['version']), {'files': set(source['files'])}),
        ('git-history', {'/input': work/'history', '/policy': policy}, reports.gitleaks,
            ('git-history', lock['tools']['gitleaks']['version']), {'commits': set(history['commits'])}),
        ('config', {'/input': configuration}, reports.config,
            (lock['tools']['trivy']['version'],), {'expected_targets': targets}),
        ('sbom', {'/input': sbom_input, '/cache': cache}, reports.vulnerabilities,
            (lock['tools']['trivy']['version'], 'sbom'), {'expected_purls': expected})]
    for mode, mounts, normalizer, arguments, keywords in jobs:
        try:
            result = execute(image['image'], mode, mounts, work/('execution-' + mode))
            facts = checked(result, normalizer, *arguments, mode=mode, **keywords)
            if mode in ('worktree', 'git-history'):
                facts = review.apply(facts, mode, work/('source' if mode == 'worktree' else 'history'))
        except Exception as error:
            code = str(error) if isinstance(error, InvalidTool) else 'bounded_scanner_execution_failed'
            facts = {'status': 'incomplete', 'coverageComplete': False, 'findings': [], 'errorCode': code}
        stages[mode] = facts
        save_new(output/(mode + '.json'), facts)
    require(db == database.read(cache, image['image'], image['sourceLockSha256']), 'database_changed_during_pipeline')
    # Re-read every frozen source byte. The scanners never have write access, but outside edits still invalidate a proof.
    require(all(sha(work/'source/repository'/name) == value for name, value in source['files'].items()), 'scanner_input_changed')
    shutil.copyfile(sbom_input/'sbom.json', output/'dependencies.cdx.json')
    save_new(output/'provenance.json', {'schemaVersion': 'sikkerheit-ci-provenance-v1', 'image': image,
        'database': db, 'worktreeManifestSha256': digest(source), 'historyManifestSha256': digest(history),
        'head': source['head'], 'sourceFiles': len(source['files']), 'reachableCommits': len(history['commits']),
        'sourceScope': source['scope'], 'historyScope': history['scope'], 'configurationTargets': sorted(targets),
        'dependencyScope': 'all_with_development' if include_development else 'all_without_development',
        'sbomSha256': sha(output/'dependencies.cdx.json'), 'sourceMountedReadOnly': True,
        'scannerNetworkEnabled': False, 'rawScannerReportsPublished': False})
    summary = gate(stages); save_new(output/'summary.json', summary)
    return summary
