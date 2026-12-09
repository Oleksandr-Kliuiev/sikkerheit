import copy
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from containers import ExecutionFailure
from nuclei_adapter.arguments import argv, environment, validate_target
from nuclei_adapter.output import normalize
from nuclei_adapter.registry import decode, InvalidNucleiInput, load, validate_template
from nuclei_adapter import runner

ROOT = Path(__file__).resolve().parents[1] / 'nuclei_adapter'
TARGET = {'host': 'service.example.invalid', 'service': 'https', 'port': 443}
CANARY = 'SYNTHETIC_PASSWORD_DO_NOT_EXPORT_19de78'


def positive(registry, index=0):
    entry = registry['templates'][index]
    return {'template-id': entry['id'], 'type': 'http', 'host': '127.0.0.1', 'port': '54321',
            'scheme': 'https', 'matched-at': 'https://127.0.0.1:54321' + entry['path'],
            'matcher-status': True, 'info': {'severity': entry['severity']}}


def answered(registry, index=0):
    # Shape of a real nuclei 3.11.1 -matcher-status line for an answered request without a match.
    entry = registry['templates'][index]
    return {'template-id': entry['id'], 'type': 'http', 'host': '127.0.0.1', 'port': '54321',
            'scheme': 'https', 'url': 'https://127.0.0.1:54321', 'ip': '127.0.0.1',
            'timestamp': '2026-12-08T21:32:56.852572054Z', 'matcher-status': False,
            'info': {'severity': entry['severity']}}


class ReviewedTemplateTests(unittest.TestCase):
    def test_all_reviewed_templates_are_content_only_one_get_with_exact_revision(self):
        value = load()
        self.assertEqual(3, len(value['templates']))
        for entry in value['templates']:
            raw = (ROOT / 'templates' / entry['file']).read_bytes()
            template = decode(raw)
            self.assertEqual('GET', template['http'][0]['method'])
            self.assertEqual(1, len(template['http'][0]['path']))
            self.assertFalse(template['http'][0]['redirects'])
            self.assertEqual('content', entry['evidenceKind'])
            self.assertNotIn('extractors', template['http'][0])

    def test_a_changed_template_or_registry_revision_is_never_loaded(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'adapter'; shutil.copytree(ROOT, root)
            value = load(root); entry = value['templates'][0]
            file = root / 'templates' / entry['file']
            file.write_bytes(file.read_bytes() + b' ')
            with self.assertRaises(InvalidNucleiInput): load(root)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'adapter'; shutil.copytree(ROOT, root)
            value = load(root); value['rulesRevision'] = 'a' * 64
            (root / 'registry.json').write_text(json.dumps(value))
            with self.assertRaises(InvalidNucleiInput): load(root)

    def test_even_a_new_pin_cannot_enable_code_crawl_raw_post_payloads_or_redirects(self):
        registry = load(); entry = registry['templates'][0]
        template = decode((ROOT / 'templates' / entry['file']).read_bytes())
        mutations = [lambda t: t.update(flow='http(1)'), lambda t: t.update(javascript=[]),
                     lambda t: t['http'][0].update(method='POST'),
                     lambda t: t['http'][0].update(redirects=True),
                     lambda t: t['http'][0].update(extractors=[]),
                     lambda t: t['http'][0].update(raw=['GET / HTTP/1.1']),
                     lambda t: t['http'][0].update(payloads={'x': ['a']}),
                     lambda t: t['http'][0].update(path=['https://outside.example/']),
                     lambda t: t['http'][0]['matchers'].append({'type': 'dsl', 'dsl': ['true']})]
        for mutate in mutations:
            with self.subTest(mutation=mutations.index(mutate)):
                altered = copy.deepcopy(template); mutate(altered)
                with self.assertRaises(InvalidNucleiInput):
                    validate_template(altered, entry['id'], entry['path'], entry['severity'])

    def test_symlink_template_does_not_bypass_integrity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'adapter'; shutil.copytree(ROOT, root)
            entry = load(root)['templates'][0]
            file = root / 'templates' / entry['file']; file.unlink()
            file.symlink_to(ROOT / 'templates' / entry['file'])
            with self.assertRaises(InvalidNucleiInput): load(root)


class DestinationBoundaryTests(unittest.TestCase):
    def test_only_fixed_loopback_url_with_original_host_sni_and_single_template_is_executed(self):
        registry = load(); check = registry['templates'][0]['id']
        args = argv(registry, check, TARGET, 54321)
        self.assertEqual('https://127.0.0.1:54321', args[args.index('-target') + 1])
        self.assertEqual('Host: service.example.invalid', args[args.index('-header') + 1])
        self.assertEqual(TARGET['host'], args[args.index('-sni') + 1])
        for required in ('-disable-update-check', '-no-interactsh', '-disable-redirects', '-no-httpx',
                         '-no-stdin', '-disable-clustering', '-omit-raw', '-omit-template', '-matcher-status'):
            self.assertIn(required, args)
        for forbidden in ('-code', '-headless', '-file', '-workflows', '-automatic-scan', '-proxy', '-auth'):
            self.assertNotIn(forbidden, args)
        self.assertEqual('0', args[args.index('-retries') + 1])

    def test_target_and_template_injection_or_private_literal_addresses_are_refused(self):
        registry = load(); check = registry['templates'][0]['id']
        for host in ('service.example.invalid\r\nAuthorization: secret', '-update', 'service.example/',
                     'https://service.example', 'UPPER.example', 'service.example.', 'localhost',
                     '127.0.0.1', '10.0.0.1', '::1', '::ffff:8.8.8.8', 'fe80::1%en0'):
            with self.subTest(host=host), self.assertRaises(InvalidNucleiInput):
                argv(registry, check, {**TARGET, 'host': host}, 54321)
        for target in ({**TARGET, 'port': True}, {**TARGET, 'port': 0}, {**TARGET, 'service': 'ssh'},
                       {**TARGET, 'headers': {'Authorization': CANARY}}):
            with self.assertRaises(InvalidNucleiInput): argv(registry, check, target, 54321)
        for check_id in ('*', 'git-config', 'https://outside.example/template.yaml', '../template'):
            with self.assertRaises(InvalidNucleiInput): argv(registry, check_id, TARGET, 54321)

    def test_public_literal_addresses_and_nondefault_host_ports_preserve_authority(self):
        registry = load(); check = registry['templates'][0]['id']
        for host, expected in [('8.8.8.8', 'Host: 8.8.8.8:8443'),
                               ('2606:4700:4700::1111', 'Host: [2606:4700:4700::1111]:8443')]:
            args = argv(registry, check, {**TARGET, 'host': host, 'port': 8443}, 54321)
            self.assertEqual(expected, args[args.index('-header') + 1])

    def test_scanner_environment_has_no_implicit_secrets_proxies_or_template_providers(self):
        env = environment()
        self.assertFalse({'GITHUB_TOKEN', 'PDCP_API_KEY', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY',
                          'NUCLEI_SIGNATURE_PRIVATE_KEY', 'NUCLEI_TEMPLATES'} & env.keys())
        self.assertTrue(all(v == 'true' for k, v in env.items() if k.startswith('DISABLE_NUCLEI_')))


class MeasuredOutcomeTests(unittest.TestCase):
    def test_measured_matches_drop_every_response_secret_identity_url_and_template_field(self):
        registry = load()
        for index, entry in enumerate(registry['templates']):
            value = positive(registry, index)
            value.update({'request': CANARY, 'response': CANARY, 'extracted-results': [CANARY],
                          'template': CANARY, 'curl-command': CANARY, 'ip': CANARY,
                          'template-url': CANARY, 'timestamp': CANARY})
            value['info'].update({'author': [CANARY], 'description': CANARY, 'reference': [CANARY]})
            result = normalize(json.dumps(value).encode(), 0, registry, entry['id'], TARGET, 54321)
            self.assertEqual({'matched': True, 'evidenceKind': 'content'}, result['facts'])
            self.assertNotIn(CANARY, json.dumps(result))
            self.assertEqual({'checkId', 'status', 'reasonCode', 'facts'}, result.keys())

    def test_empty_output_is_unknown_even_when_process_exit_is_successful(self):
        registry = load(); entry = registry['templates'][0]
        result = normalize(b'', 0, registry, entry['id'], TARGET, 54321)
        self.assertEqual('unsupported', result['status'])
        self.assertEqual('unsupported', result['reasonCode'])
        self.assertIsNone(result['facts'])

    def test_answered_request_without_match_is_a_negative_measurement_without_response_data(self):
        registry = load()
        for index, entry in enumerate(registry['templates']):
            value = answered(registry, index)
            value.update({'request': CANARY, 'response': CANARY, 'curl-command': CANARY, 'template': CANARY})
            result = normalize(json.dumps(value).encode(), 0, registry, entry['id'], TARGET, 54321)
            self.assertEqual({'checkId': entry['id'], 'status': 'observed', 'reasonCode': None,
                              'facts': {'matched': False, 'evidenceKind': 'response'}}, result)
            self.assertNotIn(CANARY, json.dumps(result))

    def test_connection_tls_timeout_or_unaddressed_failures_never_become_negative_evidence(self):
        # Error texts observed from nuclei 3.11.1 -matcher-status against a closed, resetting,
        # silent and non-TLS endpoint. None of them carries a peer address.
        registry = load(); check = registry['templates'][0]['id']
        for error in ('port closed or filtered', 'EOF', 'got err while executing https://127.0.0.1:54321/',
                      'tls: first record does not look like a TLS handshake'):
            with self.subTest(error=error):
                value = answered(registry); del value['ip']; value['error'] = error
                result = normalize(json.dumps(value).encode(), 0, registry, check, TARGET, 54321)
                self.assertEqual(('unsupported', 'unsupported', None),
                                 (result['status'], result['reasonCode'], result['facts']))
        for change in ({'error': 'EOF'}, {'ip': None}, {'ip': '8.8.8.8'}):
            with self.subTest(change=change):
                value = answered(registry); value.update(change)
                result = normalize(json.dumps(value).encode(), 0, registry, check, TARGET, 54321)
                self.assertEqual('unsupported', result['status']); self.assertIsNone(result['facts'])
        value = answered(registry); del value['ip']
        self.assertEqual('unsupported', normalize(json.dumps(value).encode(), 0, registry, check, TARGET, 54321)['status'])

    def test_negative_line_of_a_foreign_scope_or_with_a_match_location_is_refused(self):
        registry = load(); check = registry['templates'][0]['id']
        for key, value in [('template-id', 'foreign-template'), ('host', '8.8.8.8'), ('port', '443'),
                           ('scheme', 'http'), ('type', 'dns'), ('info', {'severity': 'critical'}),
                           ('matched-at', 'https://127.0.0.1:54321' + registry['templates'][0]['path'])]:
            with self.subTest(key=key):
                changed = answered(registry); changed[key] = value
                with self.assertRaises(InvalidNucleiInput):
                    normalize(json.dumps(changed).encode(), 0, registry, check, TARGET, 54321)

    def test_foreign_endpoint_path_template_severity_or_nonpositive_status_is_refused(self):
        registry = load(); check = registry['templates'][0]['id']
        mutations = [('template-id', 'foreign-template'), ('matched-at', 'https://other.example/'),
                     ('host', '8.8.8.8'), ('port', '443'), ('scheme', 'http'), ('type', 'dns'),
                     ('matcher-status', 1), ('matcher-status', None), ('error', 'EOF'),
                     ('info', {'severity': 'critical'})]
        for key, value in mutations:
            with self.subTest(key=key, value=value):
                changed = positive(registry); changed[key] = value
                with self.assertRaises(InvalidNucleiInput):
                    normalize(json.dumps(changed).encode(), 0, registry, check, TARGET, 54321)

    def test_tool_errors_multiple_results_duplicate_keys_nan_and_output_limits_never_become_pass(self):
        registry = load(); check = registry['templates'][0]['id']
        line = json.dumps(positive(registry)).encode()
        for raw, code in ((line, 1), (line, True), (line + b'\n' + line, 0),
                          (b'{"x":1,"x":2}', 0), (b'{"x":NaN}', 0), (b'[' * 2000, 0),
                          (b'a' * 262145, 0), (b'\xff', 0)):
            with self.assertRaises(InvalidNucleiInput): normalize(raw, code, registry, check, TARGET, 54321)


class RunnerBoundaryTests(unittest.TestCase):
    class FakeRelay:
        def __init__(self, path, *, limits):
            if path != '/broker.sock' or limits.connections != 3 or limits.concurrent != 1:
                raise AssertionError('unexpected_capability')
            self.port = 54321
        def __enter__(self): return self
        def __exit__(self, *_): pass

    def registry(self):
        registry = load(); registry['engine']['sha256'] = hashlib.sha256(b'synthetic-binary').hexdigest()
        return registry

    def test_runner_binds_binary_socket_registry_environment_and_reports_answered_negative_coverage(self):
        registry = self.registry(); checks = [entry['id'] for entry in registry['templates']]
        calls = []
        def execute(args, **kwargs):
            calls.append((args, kwargs))
            index = len(calls) - 1
            return {'code': 0, 'stdout': json.dumps(positive(registry, index)).encode(), 'stderr': CANARY.encode()}
        with patch.object(runner, 'load', return_value=registry), \
                patch.object(runner, 'regular', return_value=b'synthetic-binary'), \
                patch.object(runner, 'Relay', self.FakeRelay):
            result = runner.run({'schemaVersion': 'sikkerheit-nuclei-request-v1', 'target': TARGET,
                                 'checks': checks}, execute=execute)
        self.assertEqual('answered_negative', result['coverage'])
        self.assertEqual(3, len(calls)); self.assertNotIn(CANARY, json.dumps(result))
        for args, kwargs in calls:
            self.assertEqual(['env', '-i'], args[:2])
            self.assertEqual({'timeout': 6, 'maximum': 262144}, kwargs)

    def test_unknown_checks_duplicate_checks_bad_binary_and_dead_process_fail_closed(self):
        registry = self.registry(); check = registry['templates'][0]['id']
        with patch.object(runner, 'load', return_value=registry), \
                patch.object(runner, 'regular', return_value=b'synthetic-binary'), \
                patch.object(runner, 'Relay', self.FakeRelay):
            for checks in ([check, check], ['git-config'], [], [check] * 4):
                with self.assertRaises(InvalidNucleiInput):
                    runner.run({'schemaVersion': 'sikkerheit-nuclei-request-v1', 'target': TARGET, 'checks': checks})
            result = runner.run({'schemaVersion': 'sikkerheit-nuclei-request-v1', 'target': TARGET,
                                 'checks': [check]}, execute=lambda *a, **k: (_ for _ in ()).throw(ExecutionFailure(CANARY)))
            self.assertEqual('tool_error', result['checks'][0]['reasonCode'])
            self.assertIsNone(result['checks'][0]['facts'])
            self.assertNotIn(CANARY, json.dumps(result))
        with patch.object(runner, 'load', return_value=registry), patch.object(runner, 'regular', return_value=b'wrong'):
            with self.assertRaises(InvalidNucleiInput):
                runner.run({'schemaVersion': 'sikkerheit-nuclei-request-v1', 'target': TARGET, 'checks': [check]})


if __name__ == '__main__': unittest.main()
