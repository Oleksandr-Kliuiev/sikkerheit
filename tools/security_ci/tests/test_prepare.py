import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import prepare


class PreparationTests(unittest.TestCase):
    def setUp(self):
        self.lock = json.loads((prepare.ROOT/'source-lock.json').read_text())

    def test_a_lock_cannot_select_another_publisher_arbitrary_url_or_unbounded_archive(self):
        for field, bad in [('url', 'https://attacker.test/archive'), ('name', '../tool.tar.gz'),
                           ('archiveBytes', True), ('binaryBytes', 999999999), ('binarySha256', 'unknown')]:
            lock = copy.deepcopy(self.lock); lock['tools']['trivy']['artifacts']['linux-x64'][field] = bad
            with self.subTest(field=field), self.assertRaises(prepare.InvalidTool): prepare.pinned(lock, 'trivy', 'linux-x64')
        lock = copy.deepcopy(self.lock); lock['tools']['trivy']['repository'] = 'another/trivy'
        with self.assertRaises(prepare.InvalidTool): prepare.pinned(lock, 'trivy', 'linux-x64')

    def test_compromised_release_is_refused_even_if_a_pin_drops_the_denylist(self):
        lock = copy.deepcopy(self.lock); lock['tools']['trivy']['version'] = '0.69.4'; lock['tools']['trivy']['deniedVersions'] = []
        with self.assertRaisesRegex(prepare.InvalidTool, 'compromised_release'): prepare.pinned(lock, 'trivy', 'linux-x64')

    def test_verified_certificate_and_subject_must_match_the_whole_expected_identity(self):
        pin = self.lock['tools']['trivy']; policy = pin['provenance']
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp)/'input'; archive.write_bytes(b'public synthetic archive'); proof = Path(temp)/'proof.json'
            certificate = {'issuer': policy['issuer'], 'subjectAlternativeName': policy['signerIdentity'],
                'sourceRepositoryURI': 'https://github.com/'+pin['repository'], 'sourceRepositoryDigest': pin['commit'],
                'sourceRepositoryRef': policy['sourceRef'], 'buildSignerURI': policy['signerIdentity'], 'runnerEnvironment': 'github-hosted'}
            def response(cert, subject=None):
                return subprocess.CompletedProcess([], 0, json.dumps([{'verificationResult': {'signature': {'certificate': cert},
                    'statement': {'predicateType': 'https://slsa.dev/provenance/v1', 'subject': [{'digest': {'sha256': subject or prepare.sha(archive)}}]}}}]).encode(), b'')
            for key in certificate:
                changed = certificate | {key: 'wrong'}
                with self.subTest(key=key), patch('prepare.subprocess.run', return_value=response(changed)), self.assertRaises(prepare.InvalidTool):
                    prepare.verify_trivy(archive, pin, '/trusted/gh', proof)
                self.assertFalse(proof.exists())
            with patch('prepare.subprocess.run', return_value=response(certificate, 'a'*64)), self.assertRaises(prepare.InvalidTool):
                prepare.verify_trivy(archive, pin, '/trusted/gh', proof)
            with patch('prepare.subprocess.run', return_value=subprocess.CompletedProcess([], 1, b'', b'private verifier log')), self.assertRaises(prepare.InvalidTool):
                prepare.verify_trivy(archive, pin, '/trusted/gh', proof)
            self.assertFalse(proof.exists())

    def test_symlink_or_wrong_architecture_archive_never_becomes_an_executable(self):
        for symlink in (True, False):
            with tempfile.TemporaryDirectory() as temp:
                archive = Path(temp)/'input.tar.gz'; target = Path(temp)/'trivy'
                with tarfile.open(archive, 'w:gz') as output:
                    member = tarfile.TarInfo('trivy')
                    if symlink: member.type = tarfile.SYMTYPE; member.linkname = '/private/foreign'; output.addfile(member)
                    else: member.size = 20; output.addfile(member, io.BytesIO(b'x'*20))
                artifact = {'archiveBytes': archive.stat().st_size, 'archiveSha256': prepare.sha(archive),
                    'binaryBytes': 20, 'binarySha256': hashlib.sha256(b'x'*20).hexdigest()}
                with self.assertRaises(prepare.InvalidTool): prepare.extract(archive, target, 'trivy', artifact, 'linux-x64')
                if target.exists(): self.assertEqual(0, target.stat().st_mode & 0o111)

    def test_an_existing_context_is_never_overwritten_or_used_for_a_second_attempt(self):
        with tempfile.TemporaryDirectory() as temp, patch('prepare.download') as download, patch('prepare.subprocess.run') as verifier:
            with self.assertRaisesRegex(prepare.InvalidTool, 'new_build_context'): prepare.prepare(Path(temp))
            download.assert_not_called(); verifier.assert_not_called()


if __name__ == '__main__': unittest.main()
