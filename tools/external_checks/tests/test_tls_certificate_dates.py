"""Exact expiry extraction must bind real DER bytes and reject unsafe staging paths."""
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from transport_adapter.certificate_dates import collect
from transport_adapter.protocol import InvalidTransportOutput
from generate_tls_cipher_map import generate


class CertificateDateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='sk-cert-', dir='/private/tmp' if Path('/private/tmp').is_dir() else '/tmp')
        self.addCleanup(self.temp.cleanup); self.root = Path(self.temp.name); self.root.chmod(0o700)

    def certificate(self):
        subprocess.run(['/usr/bin/openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                        '-subj', '/CN=disposable-unit-fixture', '-keyout', str(self.root / 'private.key'),
                        '-out', str(self.root / 'public.pem')], check=True, capture_output=True, timeout=10)
        return self.root / 'public.pem'

    def test_real_certificate_expiry_is_exact_and_fingerprint_bound(self):
        pem = self.certificate()
        raw = subprocess.run(['/usr/bin/openssl', 'x509', '-in', str(pem), '-noout', '-enddate'],
                             check=True, capture_output=True, timeout=2).stdout.decode().strip()
        expected = datetime.strptime(raw.partition('=')[2], '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
        digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.read_text())).hexdigest()
        self.assertEqual({digest: expected.strftime('%Y-%m-%dT%H:%M:%SZ')}, collect(self.root))

    def test_symlink_and_private_key_are_never_treated_as_certificate_evidence(self):
        pem = self.certificate()
        (self.root / 'link.pem').symlink_to(pem)
        self.assertEqual(1, len(collect(self.root)))
        pem.unlink()
        self.assertEqual({}, collect(self.root))

    def test_public_directory_or_symlink_root_is_rejected(self):
        self.root.chmod(0o755)
        with self.assertRaises(InvalidTransportOutput): collect(self.root)
        self.root.chmod(0o700); path = self.root / 'alias'; path.symlink_to(self.root)
        with self.assertRaises(InvalidTransportOutput): collect(path)

    def test_modified_upstream_source_is_rejected_before_classifier_execution(self):
        marker = self.root / 'executed'
        (self.root / 'testssl.sh').write_text('get_cipher_quality() { touch ' + str(marker) + '; }\n')
        (self.root / 'etc').mkdir(); (self.root / 'etc/cipher-mapping.txt').write_text('')
        with self.assertRaisesRegex(ValueError, 'pinned_testssl_sources_required'): generate(self.root)
        self.assertFalse(marker.exists())
