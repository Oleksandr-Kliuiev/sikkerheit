"""Scoped candidate13 release guards; no network, Docker or live credentials."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]


def module(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/'tools/pilot'/f'{name}.py')
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value)
    return value


class MfaPresentationReleaseTests(unittest.TestCase):
    def test_exact_base_and_two_runtime_sources(self):
        local=module('mfa_presentation_release').release
        remote=module('mfa_presentation_release_remote').release
        self.assertEqual(local.BASE_ID,remote.OLD)
        self.assertEqual('sha256:bb2e4c5284ead43836ac20470a8d2634b04049965f1728ec0e80275a4841f48b',remote.OLD)
        self.assertEqual({'src/Sikkerheit.Host/Assessment/SavedFacts.cs','src/Sikkerheit.Host/Assessment/Texts.cs'},
            {p for p in local.OVERLAY if p.startswith('src/')})
        self.assertFalse(any('/Migrations/' in p or p.endswith('lock.json') for p in local.OVERLAY))

    def test_rollback_uses_this_releases_entrypoint_and_private_escrow(self):
        wrapper=module('mfa_presentation_release_remote');remote=wrapper.release
        self.assertEqual(wrapper.ENTRYPOINT,remote.ENTRYPOINT)
        self.assertEqual('mfa_presentation_release_remote.py',remote.ENTRYPOINT.name)
        self.assertIn('mfa-presentation',str(remote.ESCROW))
        self.assertIn('mfa-presentation',remote.TIMER)
        source=(ROOT/'tools/pilot/report_delivery_release_remote.py').read_text()
        self.assertIn("str(ENTRYPOINT),'rollback'",source)
        self.assertIn('escrow=ESCROW;',source)

    def test_baseline_rejects_different_version_or_full_configuration(self):
        wrapper=module('mfa_presentation_release_remote')
        for version in [3,4,5]:
            with self.subTest(version=version),patch.object(wrapper.release,'query',return_value={'version':version,'configuration':{}}):
                with self.assertRaises(AssertionError):wrapper.baseline()

    def test_cutoff_cannot_be_extended(self):
        wrapper=module('mfa_presentation_release_remote')
        digest=type('Digest',(),{'hexdigest':lambda _: 'b8686515967ee8bfa38b04ab63e52f4178f224066608fa086edde45e428c4d15'})()
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory);(path/'context.json').write_text('{"stopAt":"2026-11-06T08:30:00+00:00"}')
            with patch.object(wrapper.release,'OPERATOR',path),patch.object(wrapper.release,'query',return_value={'version':4,'configuration':{}}),patch.object(wrapper.release.hashlib,'sha256',return_value=digest):
                with self.assertRaises(AssertionError):wrapper.baseline()


if __name__=='__main__':unittest.main()
