import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('vps_entra', Path(__file__).resolve().parents[1] / 'entra.py')
entra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entra)


class EntraBoundaryTests(unittest.TestCase):
    def test_same_name_unmanaged_or_ambiguous_application_is_never_updated(self):
        for matches in [[{'notes': 'unrelated app'}], [{'notes': entra.MARKER}] * 2]:
            with self.subTest(matches=matches), patch.object(entra, 'collection', return_value=matches), patch.object(entra, 'api') as api:
                with self.assertRaises(ValueError): entra.owned_application('Sikkerheit Portal (VPS test)')
                api.assert_not_called()

    def test_existing_foreign_credentials_permissions_and_roles_are_never_replaced(self):
        cases = [{'notes': 'foreign'}, {'passwordCredentials': [{'keyId': 'secret'}]},
                 {'keyCredentials': [{'keyId': 'foreign'}]}, {'appRoles': [{'value': 'ForeignAdmin'}]},
                 {'requiredResourceAccess': [{'resourceAppId': 'graph', 'resourceAccess': [{'id': 'write', 'type': 'Role'}]}]}]
        for change in cases:
            current = {'notes': entra.MARKER, 'keyCredentials': [], 'passwordCredentials': [], 'appRoles': [], 'requiredResourceAccess': [], **change}
            with self.subTest(change=change), patch.object(entra, 'api', return_value=current) as api:
                with self.assertRaises(ValueError):
                    entra.update_application({'id': 'owned'}, {'requiredResourceAccess': []}, {'keyId': 'expected'})
                self.assertEqual([call.args[0] for call in api.call_args_list], ['GET'])

    def test_pagination_cannot_leave_microsoft_graph(self):
        with patch.object(entra, 'api', return_value={'value': [], '@odata.nextLink': 'https://other.invalid/collect'}) as api:
            with self.assertRaises(ValueError): entra.collection('applications')
            self.assertEqual(api.call_count, 1)

    def test_existing_managed_application_is_reused_without_create(self):
        app = {'id': 'owned', 'notes': entra.MARKER}
        with patch.object(entra, 'collection', return_value=[app]), patch.object(entra, 'api') as api:
            self.assertEqual(entra.ensure_application('Sikkerheit Portal (VPS test)', 'AzureADMyOrg'), app)
            api.assert_not_called()


if __name__ == '__main__': unittest.main()
