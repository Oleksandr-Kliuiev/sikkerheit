"""Synthetic operator review receipts test release plumbing; they are not real release approvals."""
import contextlib
import copy
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3]/'tools'))
import test_runtime_bundle as bundle_fixtures
from password_audit import release_runtime, runtime_entry, session
from password_audit.runtime_manifest import LOCAL_TRUST, RuntimeInputError, validate_manifest, verify_tree


class RuntimeReleaseHandoffTests(unittest.TestCase):
    def setUp(self):
        fixture = bundle_fixtures.RuntimeBundleTests('runTest'); fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.root = fixture.root
        self.candidate, self.proof = fixture.candidate()
        self.manifest = verify_tree(self.candidate, self.proof['manifestSha256'])
        common = {'candidateManifestSha256': self.proof['manifestSha256'], 'sourceDigest': self.manifest['sourceDigest'],
            'runtimeArchiveSha256': self.manifest['runtime']['archiveSha256']}
        self.native = dict(common, schemaVersion='password-runtime-native-review-v1', runtimeVersion='3.14.10',
            artifactPreflightPassed=True, testsRun=10, failures=0, errors=0, skipped=0,
            wizardCases=dict.fromkeys(('en', 'nb', 'nn', 'cancel', 'ctrlC'), True), cleanupPassed=True,
            evidenceDigests=dict.fromkeys(('preflight', 'nativeTests', 'wizardCases', 'cleanup'), '1'*64))
        self.formats = dict(common, schemaVersion='password-runtime-format-review-v1', applications=[{
            'application': 'chrome', 'format': 'chromium', 'applicationVersion': '1.0-synthetic',
            'qualification': 'real_export_qualified', 'columnsVerified': True, 'scopeCountsVerified': True,
            'outputMinimized': True, 'evidenceSha256': '2'*64}])
        self.decision = dict(common, schemaVersion='password-runtime-owner-decision-v1', productionDependencyApproved=True,
            retentionProcessApproved=True, clientConsentRequiredEachSession=True,
            approvedAt=datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z'),
            approvalEvidenceSha256='3'*64)
        self.write_receipts()

    def write_receipts(self):
        for name in ('native', 'formats', 'decision'):
            (self.root/(name+'.json')).write_text(json.dumps(getattr(self, name)))

    def handoff(self, destination='released', zip_name=None):
        return release_runtime.release(self.candidate, self.proof['manifestSha256'], self.root/'native.json',
            self.root/'formats.json', self.root/'decision.json', self.root/destination,
            None if zip_name is None else self.root/zip_name)

    def test_reviewed_handoff_preserves_exact_payload_and_does_not_invent_csv_or_server_authenticity(self):
        result = self.handoff(zip_name='released.zip')
        released = verify_tree(self.root/'released', result['manifestSha256'])
        self.assertTrue(result['readyForRealExports'])
        self.assertEqual(['chrome'], result['qualifiedApplications'])
        self.assertEqual(LOCAL_TRUST, released['trust'])
        self.assertFalse(result['serverUploadEnabled']); self.assertFalse(result['remoteAttestationPerformed'])
        self.assertFalse(result['runtimeExecuted']); self.assertTrue(result['engagementApprovalRequiredEachSession'])
        self.assertEqual(self.manifest['files'], released['files'])
        self.assertEqual(self.manifest['sourceDigest'], released['sourceDigest'])
        self.assertNotEqual(self.proof['manifestSha256'], result['manifestSha256'])
        self.assertFalse(verify_tree(self.candidate, self.proof['manifestSha256'])['readyForRealExports'])
        for name in self.manifest['files']:
            self.assertEqual((self.candidate/name).read_bytes(), (self.root/'released'/name).read_bytes())
        self.assertEqual({'app', 'runtime', 'notices', 'Run-PasswordAudit.ps1', 'manifest.json'},
            {p.name for p in (self.root/'released').iterdir()})

    def test_a_qualified_local_session_reaches_existing_v2_wizard_with_only_reviewed_supported_applications(self):
        result = self.handoff()
        released = verify_tree(self.root/'released', result['manifestSha256'])
        original = session.APPLICATIONS
        observed = {}

        def local_wizard(args):
            observed['args'] = args
            observed['sources'] = list(session.APPLICATIONS)
            return 0

        with patch.object(session, 'require_user_terminal'), patch.object(session, 'main', local_wizard), \
                contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(0, runtime_entry.run_local_session(released,
                '00000000-0000-4000-8000-000000000001', 'en', True))
        self.assertEqual(original, session.APPLICATIONS)
        self.assertIn('chrome', observed['sources']); self.assertIn('other_browser', observed['sources'])
        self.assertNotIn('firefox', observed['sources']); self.assertNotIn('bitwarden', observed['sources'])
        self.assertIn('unsigned operator-provided', stdout.getvalue())
        self.assertIn('remain unverified', stdout.getvalue())
        self.assertIn('--organization-id', observed['args'])
        with patch.object(runtime_entry, 'verify_tree', return_value=released), \
                patch.object(runtime_entry, 'require_exact_process'), patch.object(session, 'require_user_terminal'), \
                patch.object(session, 'main', return_value=2) as wizard, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(2, runtime_entry.main(['--run', '--manifest-sha256', result['manifestSha256'],
                '--engagement-approved', '--organization-id', '00000000-0000-4000-8000-000000000001', '--language', 'nb']))
        wizard.assert_called_once()

    def test_each_engagement_and_ordinary_console_remain_required_without_new_authenticated_source_claims(self):
        result = self.handoff(); released = verify_tree(self.root/'released', result['manifestSha256'])
        with patch.object(session, 'require_user_terminal') as terminal, patch.object(session, 'main') as wizard:
            with self.assertRaisesRegex(RuntimeInputError, '^runtime_engagement_approval_required$'):
                runtime_entry.run_local_session(released, 'organization-not-read', 'en', False)
        terminal.assert_not_called(); wizard.assert_not_called()
        with patch.object(session, 'require_user_terminal', side_effect=ValueError('SYNTHETIC-CONSOLE-REFUSED')), \
                patch.object(session, 'main') as wizard:
            with self.assertRaises(ValueError): runtime_entry.run_local_session(released, 'organization-not-read', 'en', True)
        wizard.assert_not_called()

    def test_source_runtime_or_candidate_digest_mismatch_never_creates_a_released_artifact(self):
        for name in ('native', 'formats', 'decision'):
            original = copy.deepcopy(getattr(self, name))
            for key in ('sourceDigest', 'runtimeArchiveSha256', 'candidateManifestSha256'):
                getattr(self, name)[key] = 'f'*64; self.write_receipts()
                with self.assertRaisesRegex(RuntimeInputError, '^runtime_release_evidence_binding$'): self.handoff()
                self.assertFalse((self.root/'released').exists())
                setattr(self, name, copy.deepcopy(original))
        self.write_receipts()

    def test_unrun_preflight_skips_failures_wrong_runtime_and_unverified_wizard_are_not_native_qualification(self):
        original = copy.deepcopy(self.native)
        for key, value in (('artifactPreflightPassed', False), ('skipped', 1), ('failures', 1), ('errors', 1),
                ('runtimeVersion', '3.14.5'), ('testsRun', True), ('cleanupPassed', False)):
            self.native = dict(original, **{key: value}); self.write_receipts()
            with self.assertRaisesRegex(RuntimeInputError, '^runtime_native_qualification_missing$'): self.handoff()
            self.assertFalse((self.root/'released').exists())
        self.native = copy.deepcopy(original); self.native['wizardCases']['ctrlC'] = False; self.write_receipts()
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_wizard_qualification_missing$'): self.handoff()

    def test_only_selected_real_qualified_application_formats_can_be_released(self):
        original = copy.deepcopy(self.formats)
        for key, value in (('qualification', 'synthetic_only'), ('application', 'other_browser'),
                ('format', 'firefox'), ('applicationVersion', ''), ('outputMinimized', False)):
            self.formats = copy.deepcopy(original); self.formats['applications'][0][key] = value; self.write_receipts()
            with self.assertRaisesRegex(RuntimeInputError, '^runtime_real_format_qualification_missing$'): self.handoff()
            self.assertFalse((self.root/'released').exists())
        self.formats = copy.deepcopy(original); self.formats['applications'].append(copy.deepcopy(self.formats['applications'][0])); self.write_receipts()
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_real_format_qualification_missing$'): self.handoff()

    def test_missing_owner_approval_retention_process_or_per_session_consent_cannot_be_assumed(self):
        original = copy.deepcopy(self.decision)
        for key, value in (('productionDependencyApproved', False), ('retentionProcessApproved', False),
                ('clientConsentRequiredEachSession', False), ('productionDependencyApproved', 1)):
            self.decision = dict(original, **{key: value}); self.write_receipts()
            with self.assertRaisesRegex(RuntimeInputError, '^runtime_owner_approval_missing$'): self.handoff()
            self.assertFalse((self.root/'released').exists())
        for when in ('2099-01-01T00:00:00Z', '2026-99-99T00:00:00Z'):
            self.decision = dict(original, approvedAt=when); self.write_receipts()
            with self.assertRaisesRegex(RuntimeInputError, '^runtime_approval_time_invalid$'): self.handoff()

    def test_trust_labels_cannot_be_upgraded_to_authenticated_or_boolean_coerced(self):
        for key, value in (('resultSignature', 'signed'), ('csvAuthenticity', 'verified'),
                ('serverUploadEnabled', True), ('serverAssessmentApplied', 0)):
            manifest = copy.deepcopy(self.manifest); manifest['trust'][key] = value
            with self.assertRaisesRegex(RuntimeInputError, '^runtime_local_trust_required$'): validate_manifest(manifest)

    def test_source_selection_is_restored_after_local_wizard_failure_and_existing_outputs_are_preserved(self):
        result = self.handoff(); released = verify_tree(self.root/'released', result['manifestSha256'])
        original = session.APPLICATIONS
        with patch.object(session, 'require_user_terminal'), patch.object(session, 'main', side_effect=OSError('SYNTHETIC')), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(OSError): runtime_entry.run_local_session(released, 'organization-not-read', 'nn', True)
        self.assertEqual(original, session.APPLICATIONS)
        marker = self.root/'released/existing-marker'; marker.write_bytes(b'SYNTHETIC-PRESERVE')
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_fresh_output_required$'): self.handoff()
        self.assertEqual(b'SYNTHETIC-PRESERVE', marker.read_bytes())

    def test_generated_review_templates_are_exact_candidate_bound_and_never_grant_approval_or_qualification(self):
        folder = self.root/'review-templates'
        result = release_runtime.templates(self.candidate, self.proof['manifestSha256'], folder)
        self.assertFalse(result['approvalsGranted']); self.assertFalse(result['nativeExecutionPerformed'])
        self.assertFalse(result['readyForRealExports'])
        for name in result['files']:
            value = json.loads((folder/name).read_text())
            self.assertEqual(self.proof['manifestSha256'], value['candidateManifestSha256'])
            self.assertEqual(self.manifest['sourceDigest'], value['sourceDigest'])
        decision = json.loads((folder/'owner-decision.json').read_text())
        self.assertFalse(decision['productionDependencyApproved']); self.assertFalse(decision['retentionProcessApproved'])
        with self.assertRaisesRegex(RuntimeInputError, '^runtime_native_qualification_missing$'):
            release_runtime.release(self.candidate, self.proof['manifestSha256'], folder/'native-review.json',
                folder/'format-review.json', folder/'owner-decision.json', self.root/'never-released')
        self.assertFalse((self.root/'never-released').exists())

    def test_format_review_uses_the_frozen_candidate_catalog_not_a_later_developer_checkout(self):
        with patch.dict(session.CATALOG, {'chrome': {'name': 'Synthetic later catalogue', 'format': 'firefox'}}):
            result = self.handoff()
        self.assertEqual(['chrome'], result['qualifiedApplications'])
        released = verify_tree(self.root/'released', result['manifestSha256'])
        self.assertEqual(self.manifest['files']['app/password_audit/catalog.json'],
            released['files']['app/password_audit/catalog.json'])


if __name__ == '__main__': unittest.main()
