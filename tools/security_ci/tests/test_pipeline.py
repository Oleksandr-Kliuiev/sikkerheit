import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import diagnostics
import image
import image_scan
import pipeline
from prepare import InvalidTool, sha


class PipelineGateTests(unittest.TestCase):
    def test_candidate_refreshes_ubuntu_only_in_runtime_stage(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            name = 'infra/vps/Dockerfile'
            dockerfile = root/'repository'/name
            dockerfile.parent.mkdir(parents=True)
            dockerfile.write_bytes((Path(__file__).resolve().parents[3]/name).read_bytes())
            (root/'input.json').write_text(json.dumps({'schemaVersion': 'sikkerheit-ci-worktree-v1',
                'head': 'a'*40, 'files': {name: sha(dockerfile)}}))
            info = [{'Os': 'linux', 'Architecture': 'amd64', 'Id': 'sha256:' + 'a'*64}]
            with patch('image_scan.bounded', return_value={'code': 0}) as build, patch('image_scan.docker_json', return_value=info):
                image_scan.build_candidate(root, root/'output')
            command = build.call_args.args[0]
            stage = command[command.index('--no-cache-filter') + 1]
            self.assertNotIn('--no-cache', command)
            self.assertEqual(stage, 'runtime')
            runtime = dockerfile.read_text().split(' AS ' + stage + '\n', 1)[1]
            self.assertIn('apt-get update --error-on=any', runtime)

    def test_gate_requires_every_stage_and_blocks_partial_even_with_no_findings(self):
        clean = {'status': 'no_patterns_detected', 'coverageComplete': True, 'findings': []}
        stages = {name: dict(clean) for name in ('worktree', 'git-history', 'config', 'sbom')}
        self.assertEqual('passed', pipeline.gate(stages)['gate'])
        self.assertEqual('blocked', pipeline.gate({})['gate'])
        stages['sbom']['coverageComplete'] = False
        self.assertIn('sbom:incomplete', pipeline.gate(stages)['reasonCodes'])
        stages['sbom'] = clean | {'findings': [{'severity': 'high'}]}
        self.assertIn('sbom:high_or_critical_findings', pipeline.gate(stages)['reasonCodes'])

    def test_dockerfile_scope_excludes_credentials_and_unsupported_formats(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); repository = root/'snapshot/repository'; repository.mkdir(parents=True)
            files = {'infra/Dockerfile': 'FROM scratch\n', '.env': 'PRIVATE-CANARY', 'main.bicep': 'unsupported'}
            for name, content in files.items():
                path = repository/name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text(content)
            manifest = {'files': {name: sha(repository/name) for name in files}}
            targets = pipeline.config_input(root/'snapshot', manifest, root/'config')
            self.assertEqual({'infra/Dockerfile'}, targets)
            self.assertEqual(['infra/Dockerfile'], [p.relative_to(root/'config/repository').as_posix()
                for p in (root/'config/repository').rglob('*') if p.is_file()])
            (repository/'infra/Dockerfile').write_text('changed')
            with self.assertRaises(InvalidTool): pipeline.config_input(root/'snapshot', manifest, root/'changed')

    def test_known_fallback_is_specific_and_unexpected_errors_never_become_clean(self):
        raw = (b'2026-10-30T09:43:08Z\tERROR\t[misconfig] Falling back to embedded checks\n'
            b'\terr="failed to check cache: cache does not exist at \\"/tmp/trivy-cache/policy/content\\""\n')
        self.assertTrue(diagnostics.inspect(raw, 'config')['complete'])
        self.assertTrue(diagnostics.inspect(raw.replace(b'checks\n\t', b'checks\t'), 'config')['complete'])
        for value, mode in [(b'PRIVATE-SOURCE-CANARY', 'config'), (b'error while reading source', 'worktree'),
                            (b'2026-10-30T09:43:08Z\tWARN\tUnsupported package\n', 'sbom')]:
            result = diagnostics.inspect(value, mode)
            self.assertFalse(result['complete']); self.assertNotIn('PRIVATE-SOURCE-CANARY', json.dumps(result))
        self.assertFalse(diagnostics.inspect(raw, 'sbom')['complete'])

    def test_unexpected_diagnostics_preserve_findings_but_revoke_complete_scope(self):
        def normalize(*args): return {'findings': [{'severity': 'high'}], 'coverageComplete': True, 'status': 'issues_detected'}
        result = pipeline.checked({'stdout': b'ignored', 'stderr': b'CANARY', 'code': 0}, normalize, mode='config')
        self.assertFalse(result['coverageComplete']); self.assertEqual(1, len(result['findings']))
        self.assertNotIn('CANARY', json.dumps(result))

    def test_unbound_or_foreign_image_record_is_rejected_before_docker(self):
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary)/'image.json'; record.write_text('{}')
            with patch('image.docker_json') as docker:
                with self.assertRaises(InvalidTool): image.read(record)
                docker.assert_not_called()


if __name__ == '__main__': unittest.main()
