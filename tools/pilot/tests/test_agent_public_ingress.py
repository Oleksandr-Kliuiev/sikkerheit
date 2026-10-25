"""Mutation bounds for the public agent ingress controller."""
import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('public_runtime', Path(__file__).resolve().parents[1] / 'agent_public_runtime.py')
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


class PublicIngressTests(unittest.TestCase):
    def test_only_one_environment_value_may_change(self):
        before = {'services': {'app': {'image': 'frozen', 'environment': {'Hosting__AgentHosts__0': 'disabled.invalid', 'Jobs__Enabled': 'true'}}}}
        after = copy.deepcopy(before)
        after['services']['app']['environment']['Hosting__AgentHosts__0'] = runtime.DOMAIN
        self.assertTrue(runtime.overlay_only(before, after))
        for key, value in [('image', 'new'), ('ports', ['80:80'])]:
            changed = copy.deepcopy(after)
            changed['services']['app'][key] = value
            self.assertFalse(runtime.overlay_only(before, changed))
        changed = copy.deepcopy(after)
        changed['services']['app']['environment']['Jobs__Enabled'] = 'false'
        self.assertFalse(runtime.overlay_only(before, changed))

    def test_preservation_rejects_each_protected_scope(self):
        before = dict.fromkeys(('image', 'jobs', 'scheduler', 'migrate', 'neighbors', 'protectedHashes', 'company'), 'unchanged')
        runtime.preserved(before, copy.deepcopy(before))
        for key in before:
            with self.subTest(key=key):
                after = copy.deepcopy(before)
                after[key] = 'changed'
                with self.assertRaises(RuntimeError):
                    runtime.preserved(before, after)


if __name__ == '__main__':
    unittest.main()
