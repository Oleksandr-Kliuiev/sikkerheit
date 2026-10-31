"""The no-resolver variant is permitted only for an explicit numeric loopback/no-DNS invocation."""
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare_tls_build import no_dns_variant


class NoDnsVariantTests(unittest.TestCase):
    def test_original_guard_remains_active_outside_the_exact_tunnel_combination(self):
        # Exercise the new conditional as shell behavior; the preserved upstream guard is a fatal sentinel.
        original = 'check_resolver_bins() {\n return 249\n}\n'
        changed = no_dns_variant(original)
        for mode, address, expected in [('none', '127.0.0.1', 0), ('min', '127.0.0.1', 249),
                                        ('none', '1.1.1.1', 249), ('none', '', 249)]:
            script = changed + '\nNODNS="$1"; CMDLINE_IP="$2"; check_resolver_bins\n'
            result = subprocess.run(['bash', '-c', script, 'fixture', mode, address], capture_output=True, timeout=2)
            with self.subTest(mode=mode, address=address): self.assertEqual(expected, result.returncode)

    def test_changed_upstream_anchor_is_refused_instead_of_patching_another_location(self):
        for text in ('different_function() {\n}\n', 'check_resolver_bins() {\n}\n' * 2):
            with self.assertRaisesRegex(ValueError, 'unexpected_upstream_resolver_function'): no_dns_variant(text)
