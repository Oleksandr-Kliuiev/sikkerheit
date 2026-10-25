import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('public_operator', Path(__file__).resolve().parents[1] / 'public_agent_operator.py')
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)


class OperatorTests(unittest.TestCase):
    def test_preserves_deadline_scope_and_original_input(self):
        source = "IMAGE='sha256:" + 'a' * 64 + "'\nDEADLINE='fixed'\nsql=scope_company_sql(sql,ORG)\n"
        context = {'closedCommand': ['docker', 'compose', '--file', 'base'],
                   'scheduledCommand': ['docker', 'compose', '--file', 'scheduled'], 'stopAt': 'fixed'}
        revised, updated = module.proposal(source, context)
        self.assertEqual(updated['stopAt'], 'fixed')
        self.assertEqual(revised.replace(module.IMAGE, 'sha256:' + 'a' * 64), source)
        self.assertEqual(context['closedCommand'], ['docker', 'compose', '--file', 'base'])
        self.assertEqual(updated['closedCommand'][-4:], ['--file', module.OVERLAYS[0], '--file', module.OVERLAYS[1]])

    def test_compose_cannot_change_jobs_or_dependencies(self):
        a = {'services': {'app': {'image': 'old', 'environment': {'Jobs__Enabled': 'false', 'Hosting__AgentHosts__0': 'disabled.invalid'}}}}
        b = copy.deepcopy(a); b['services']['app']['image'] = 'new'
        b['services']['app']['environment']['Hosting__AgentHosts__0'] = module.DOMAIN
        self.assertTrue(module.config_only(a, b))
        b['services']['app']['environment']['Jobs__Enabled'] = 'true'
        self.assertFalse(module.config_only(a, b))


if __name__ == '__main__': unittest.main()
