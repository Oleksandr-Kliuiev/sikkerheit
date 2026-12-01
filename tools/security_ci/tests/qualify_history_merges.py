"""Native offline merge regression corpus. Creates only synthetic local Git repositories and owned containers."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import string
import sys
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from execute import execute, save_new
import image
import inputs
from prepare import ROOT, InvalidTool, require
import profiles
import reports


def credential():
    # Deliberately synthetic pattern, never validated or sent to a remote service.
    return 'ghp_' + ''.join(secrets.choice(string.ascii_letters+string.digits) for _ in range(36))


def commit(repository, message):
    inputs.git(repository, 'add', '.')
    inputs.git(repository, '-c', 'user.name=Sikkerheit Synthetic', '-c', 'user.email=synthetic@example.invalid',
        'commit', '-m', message)
    return inputs.git(repository, 'rev-parse', 'HEAD').decode().strip()


def fixture(directory, octopus):
    repository = directory/'live'; repository.mkdir(mode=0o700)
    inputs.git(repository, 'init', '--initial-branch=main')
    (repository/'merge-only.cfg').write_text('synthetic=base\n'); commit(repository, 'Synthetic base')
    expected = set()
    inputs.git(repository, 'checkout', '-b', 'side-a')
    (repository/'side-a.cfg').write_text('synthetic_token=' + credential() + '\n')
    expected.add((commit(repository, 'Synthetic second parent'), 'side-a.cfg'))
    inputs.git(repository, 'checkout', 'main')
    branches = ['side-a']
    if octopus:
        inputs.git(repository, 'checkout', '-b', 'side-b')
        (repository/'side-b.cfg').write_text('synthetic_token=' + credential() + '\n')
        expected.add((commit(repository, 'Synthetic third parent'), 'side-b.cfg'))
        inputs.git(repository, 'checkout', 'main'); branches.append('side-b')
    (repository/'main.cfg').write_text('synthetic=main\n'); commit(repository, 'Synthetic first parent')
    inputs.git(repository, '-c', 'user.name=Sikkerheit Synthetic', '-c', 'user.email=synthetic@example.invalid',
        'merge', '--no-ff', '--no-commit', *branches)
    (repository/'merge-only.cfg').write_text('synthetic_token=' + credential() + '\n')
    merge = commit(repository, 'Synthetic merge-only introduction')
    expected.add((merge, 'merge-only.cfg'))
    parents = inputs.git(repository, 'rev-list', '--parents', '-n', '1', 'HEAD').decode().split()[1:]
    require(len(parents) == (3 if octopus else 2), 'synthetic_merge_parent_count')
    (repository/'merge-only.cfg').write_text('synthetic=clean\n')
    for name in ('side-a.cfg', 'side-b.cfg'):
        (repository/name).unlink(missing_ok=True)
    commit(repository, 'Synthetic removal after merge')
    # Include a detached-only commit to retain the existing HEAD scope guarantee.
    inputs.git(repository, 'checkout', '--detach')
    (repository/'detached.cfg').write_text('synthetic_token=' + credential() + '\n')
    detached = commit(repository, 'Synthetic detached introduction')
    expected.add((detached, 'detached.cfg'))
    (repository/'detached.cfg').unlink(); commit(repository, 'Synthetic detached removal')
    history = inputs.history(repository, directory/'history')
    source = inputs.worktree(repository, directory/'source')
    return {'history': history, 'source': source, 'merge': merge, 'expected': expected,
        'parents': len(parents), 'detached': detached}


def qualify(image_record, work):
    require(not work.exists(), 'new_merge_qualification_work_required')
    scanner = image.read(image_record); lock = reports.decode((ROOT/'source-lock.json').read_bytes())
    work.mkdir(mode=0o700, parents=True)
    policy = work/'policy'; policy.mkdir(mode=0o700)
    for name in ('gitleaks.toml', 'empty.gitleaksignore'): shutil.copyfile(ROOT/name, policy/name)
    original = profiles.scanner_argv
    rows = []
    for scenario in ('two-parent', 'octopus'):
        directory = work/scenario; directory.mkdir(mode=0o700)
        scope = fixture(directory, scenario == 'octopus')
        for variant in ('historical-no-merge-diff', 'first-parent', 'all-parent-diffs'):
            def arguments(mode):
                argv = original(mode)
                replacement = '' if variant == 'historical-no-merge-diff' else \
                    ' --diff-merges=separate' if variant == 'all-parent-diffs' else ' --diff-merges=first-parent'
                return [value.replace(' --diff-merges=first-parent', replacement)
                    if value.startswith('--log-opts=') else value for value in argv]
            with patch.object(profiles, 'scanner_argv', arguments):
                result = execute(scanner['image'], 'git-history', {'/input': directory/'history', '/policy': policy},
                    directory/('execution-' + variant))
            facts = reports.gitleaks(result['stdout'], result['code'], 'git-history', lock['tools']['gitleaks']['version'],
                commits=set(scope['history']['commits']))
            detected = {(finding['commit'], finding['path']) for finding in facts['findings']}
            current = {'scenario': scenario, 'variant': variant, 'parentCount': scope['parents'],
                'coverageComplete': facts['coverageComplete'], 'stderrEmpty': not result['stderr'],
                'findingCount': len(facts['findings']), 'mergeOnlyDetected': (scope['merge'], 'merge-only.cfg') in detected,
                'allExpectedCommitPathsDetected': scope['expected'] <= detected,
                'detachedOnlyCommitDetected': (scope['detached'], 'detached.cfg') in detected,
                'ownedContainerAbsent': reports.decode((directory/('execution-' + variant)/'cleanup.json').read_bytes())['ownedContainerAbsent']}
            require(not result['stderr'] and current['ownedContainerAbsent'], 'native_merge_runtime_failed')
            if variant == 'historical-no-merge-diff':
                require(not current['mergeOnlyDetected'], 'historical_merge_gap_not_reproduced')
            else:
                require(current['allExpectedCommitPathsDetected'] and current['coverageComplete'], 'native_merge_scope_incomplete')
            save_new(directory/(variant + '.json'), current); rows.append(current)
        clean = execute(scanner['image'], 'worktree', {'/input': directory/'source', '/policy': policy}, directory/'execution-clean-worktree')
        facts = reports.gitleaks(clean['stdout'], clean['code'], 'worktree', lock['tools']['gitleaks']['version'],
            files=set(scope['source']['files']))
        require(clean['code'] == 0 and not clean['stderr'] and not facts['findings'] and facts['coverageComplete'],
            'synthetic_removed_worktree_not_clean')
    result = {'schemaVersion': 'sikkerheit-ci-native-merge-qualification-v1', 'syntheticOnly': True,
        'scannerImage': scanner['image'], 'cases': rows, 'cleanWorktrees': 2, 'nativeExecutions': 8,
        'selectedDiffMode': 'first-parent', 'allReachableParentsScanned': True,
        'rawReportsPublished': False, 'credentialValidationPerformed': False, 'passed': True}
    save_new(work/'summary.json', result)
    return result


def main():
    class Parser(argparse.ArgumentParser):
        def error(self, message): raise InvalidTool('invalid_merge_qualification_arguments')
    parser = Parser(description=__doc__)
    parser.add_argument('--image-record', required=True, type=Path)
    parser.add_argument('--work', required=True, type=Path)
    args = parser.parse_args()
    require(os.name == 'posix', 'native_linux_scanner_controller_required')
    result = qualify(args.image_record, args.work)
    print(json.dumps({'passed': result['passed'], 'nativeExecutions': result['nativeExecutions'],
        'selectedDiffMode': result['selectedDiffMode'], 'rawReportsPublished': False}))


if __name__ == '__main__':
    try: main()
    except (KeyboardInterrupt, EOFError):
        print(json.dumps({'failed': True, 'errorCode': 'ci_merge_qualification_cancelled'}))
        raise SystemExit(2) from None
    except Exception as error:
        print(json.dumps({'failed': True, 'errorCode': str(error) if isinstance(error, InvalidTool) else 'ci_merge_qualification_failed'}))
        raise SystemExit(1) from None
