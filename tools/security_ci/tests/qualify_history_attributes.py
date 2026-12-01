"""Native regression: repository attributes cannot hide text secrets in a deleted historical file."""
import argparse
import json
from pathlib import Path
import shutil
import sys
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from execute import execute, save_new
import image
import inputs
from prepare import ROOT, InvalidTool, require
import profiles
import reports
from qualify_history_merges import commit, credential


def qualify(image_record, work):
    require(not work.exists(), 'new_attribute_qualification_required')
    scanner = image.read(image_record); lock = reports.decode((ROOT/'source-lock.json').read_bytes())
    work.mkdir(mode=0o700, parents=True); repository = work/'live'; repository.mkdir(mode=0o700)
    inputs.git(repository, 'init', '--initial-branch=main')
    (repository/'.gitattributes').write_text('hidden.cfg -diff\n')
    (repository/'safe.txt').write_text('synthetic base\n'); commit(repository, 'Synthetic attribute base')
    (repository/'hidden.cfg').write_text('synthetic_token=' + credential() + '\n')
    introduced = commit(repository, 'Synthetic hidden text introduction')
    (repository/'hidden.cfg').unlink(); commit(repository, 'Synthetic hidden text removal')
    history = inputs.history(repository, work/'history')
    source = inputs.worktree(repository, work/'source')
    policy = work/'policy'; policy.mkdir(mode=0o700)
    for name in ('gitleaks.toml', 'empty.gitleaksignore'): shutil.copyfile(ROOT/name, policy/name)
    original = profiles.scanner_argv; cases = []
    for forced in (False, True):
        def arguments(mode):
            return [value.replace(' --text', '') + (' --text' if forced else '') if value.startswith('--log-opts=')
                else value for value in original(mode)]
        with patch.object(profiles, 'scanner_argv', arguments):
            result = execute(scanner['image'], 'git-history', {'/input': work/'history', '/policy': policy},
                work/('forced-text' if forced else 'historical-attributes'))
        facts = reports.gitleaks(result['stdout'], result['code'], 'git-history', lock['tools']['gitleaks']['version'],
            commits=set(history['commits']))
        found = any(row['commit'] == introduced and row['path'] == 'hidden.cfg' for row in facts['findings'])
        require(found == forced and not result['stderr'], 'attribute_override_qualification_failed')
        cases.append({'forcedText': forced, 'introductionDetected': found, 'coverageComplete': facts['coverageComplete'],
            'ownedContainerAbsent': True})
    result = execute(scanner['image'], 'worktree', {'/input': work/'source', '/policy': policy}, work/'clean-worktree')
    facts = reports.gitleaks(result['stdout'], result['code'], 'worktree', lock['tools']['gitleaks']['version'], files=set(source['files']))
    require(result['code'] == 0 and not result['stderr'] and not facts['findings'] and facts['coverageComplete'], 'attribute_worktree_not_clean')
    value = {'schemaVersion': 'sikkerheit-ci-attribute-proof-v1', 'scannerImage': scanner['image'], 'cases': cases,
        'nativeExecutions': 3, 'cleanWorktree': True, 'passed': True, 'syntheticOnly': True, 'rawReportsPublished': False}
    save_new(work/'summary.json', value); return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-record', type=Path, required=True); parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args(); result = qualify(args.image_record, args.work)
    print(json.dumps({'passed': result['passed'], 'nativeExecutions': result['nativeExecutions']}))


if __name__ == '__main__':
    try: main()
    except Exception as error:
        print(json.dumps({'failed': True, 'errorCode': str(error) if isinstance(error, InvalidTool) else 'attribute_qualification_failed'}))
        raise SystemExit(1)
