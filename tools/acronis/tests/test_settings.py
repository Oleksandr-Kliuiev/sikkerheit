from copy import deepcopy
import os
from pathlib import Path
from unittest.mock import patch

from acronis_support import CREDENTIALS, OTHER, OfflineCase, client, config, settings


class ConfigurationTests(OfflineCase):
    def test_example_is_closed_disabled_and_does_not_contain_credentials(self):
        value = settings.validate_config(config(enabled=False))
        for field in ('enabled', 'mappingConfirmed', 'readOnlyAccessConfirmed'):
            self.assertIs(value[field], False)
        self.assertNotIn('clientSecret', str(value))
        self.assertIsNone(value['acronisLegacyTenantId'])

    def test_flags_require_boolean_and_schema_fields_are_closed(self):
        for field in ('enabled', 'mappingConfirmed', 'readOnlyAccessConfirmed'):
            for bad in (0, 1, 'true', None):
                value = config()
                value[field] = bad
                with self.subTest(field=field, bad=bad):
                    self.assert_failure(settings.validate_config, 'invalid_config_version_or_flags', value)
        for mutation in ('extra', 'missing', 'wrong_version'):
            value = config()
            if mutation == 'extra':
                value['clientSecret'] = 'must-not-enter-config'
            elif mutation == 'missing':
                del value['organizationId']
            else:
                value['schemaVersion'] = 'unknown'
            with self.subTest(mutation=mutation), self.assertRaises(settings.ReadFailure):
                settings.validate_config(value)

    def test_only_exact_https_acronis_datacenter_host_is_allowed(self):
        for url in ('http://eu2-cloud.acronis.com', 'https://other.invalid', 'https://acronis.com.evil.invalid',
            'https://user:pass@eu2-cloud.acronis.com', 'https://eu2-cloud.acronis.com:443',
            'https://eu2-cloud.acronis.com/api', 'https://eu2-cloud.acronis.com/?q=1',
            'https://eu2-cloud.acronis.com/#fragment', 'https://127.0.0.1', 'https://nested.eu2-cloud.acronis.com'):
            value = config()
            value['dataCenterUrl'] = url
            with self.subTest(url=url):
                self.assert_failure(settings.validate_config, 'untrusted_datacenter_url', value)
        value = config()
        value['dataCenterUrl'] = 'https://eu2.acronis.cloud/'
        self.assertEqual('https://eu2.acronis.cloud', settings.validate_config(value)['dataCenterUrl'])

    def test_uuid_and_numeric_mapping_types_are_strict(self):
        for field, bad in [('organizationId', '0' * 32), ('acronisTenantId', 'not-a-uuid'),
                           ('ateraCustomerId', 123), ('ateraCustomerId', '0'), ('acronisLegacyTenantId', True),
                           ('ateraCustomerId', '123\n')]:
            value = config()
            value[field] = bad
            with self.subTest(field=field, bad=bad), self.assertRaises(settings.ReadFailure):
                settings.validate_config(value)

    def test_workload_count_and_case_insensitive_unique_mappings(self):
        for rows in ([], [config()['workloads'][0]] * 2001):
            value = config()
            value['workloads'] = rows
            self.assert_failure(settings.validate_config, 'invalid_workload_count', value)
        for field in ('id', 'resourceId'):
            value = config()
            row = deepcopy(value['workloads'][0])
            row.update({'id': 'second', 'resourceId': OTHER})
            row[field] = value['workloads'][0][field].upper()
            value['workloads'].append(row)
            self.assert_failure(settings.validate_config, 'duplicate_workload_mapping', value)

    def test_workload_fields_and_references_are_closed_and_bounded(self):
        for key, bad in [('id', 'contains@email.invalid'), ('resourceId', '../other'), ('id', 'x' * 121),
                         ('id', None), ('backupTaskTypes', []), ('backupTaskTypes', ['same', 'SAME']),
                         ('backupTaskTypes', ['UserMailboxRestore']), ('restoreTests', [{}] * 21)]:
            value = config()
            value['workloads'][0][key] = bad
            with self.subTest(key=key, bad=str(bad)[:40]), self.assertRaises(settings.ReadFailure):
                settings.validate_config(value)
        value = config()
        value['workloads'][0]['extra'] = 'not-allowed'
        self.assert_failure(settings.validate_config, 'invalid_object_fields', value)

    def test_restore_proof_identity_types_result_and_time_are_strict(self):
        for field, bad in [('taskId', 91), ('taskId', '0'), ('taskType', 'UserMailboxBackup'),
                           ('taskType', 'ODBackup'), ('verificationResult', 'unknown'),
                           ('verifiedAt', '2026-10-20T11:30:00+00:00')]:
            value = config(restore=True)
            value['workloads'][0]['restoreTests'][0][field] = bad
            with self.subTest(field=field, bad=bad), self.assertRaises(settings.ReadFailure):
                settings.validate_config(value)

    def test_restore_task_cannot_repeat_or_use_any_mapped_backup_type(self):
        value = config(restore=True)
        value['workloads'][0]['restoreTests'] *= 2
        self.assert_failure(settings.validate_config, 'invalid_restore_proof', value)
        value = config(restore=True)
        second = {'id': 'second', 'resourceId': OTHER, 'backupTaskTypes': ['native-backup-type'], 'restoreTests': []}
        value['workloads'].append(second)
        value['workloads'][0]['restoreTests'][0]['taskType'] = 'native-backup-type'
        self.assert_failure(settings.validate_config, 'backup_type_in_restore_proof', value)

    def test_credentials_are_closed_and_no_control_characters_are_allowed(self):
        for data in ({**CREDENTIALS, 'extra': 'no'}, {**CREDENTIALS, 'clientId': OTHER + '\n'},
                     {**CREDENTIALS, 'clientSecret': ''}, {**CREDENTIALS, 'clientSecret': 'value\nsecret'},
                     {**CREDENTIALS, 'clientSecret': 'x' * 4097}):
            with self.subTest(data=str(data)[:40]), self.assertRaises(settings.ReadFailure):
                client.Client(config(), data)

    def test_nanosecond_utc_time_is_floored_without_freshening(self):
        at = settings.timestamp('2026-10-20T10:00:00.123456789Z')
        self.assertEqual('2026-10-20T10:00:00.123456Z', settings.utc(at))
        for bad in ('2026-02-30T00:00:00Z', '2026-10-20', None, '2026-10-20T10:00:00+01:00'):
            with self.subTest(bad=bad):
                self.assert_failure(settings.timestamp, 'invalid_utc_time', bad)


class PrivateFilesTests(OfflineCase):
    def test_new_private_file_roundtrip_permissions_and_no_overwrite(self):
        path = self.private('input.json', {'example': True})
        self.assertEqual(0o600, path.stat().st_mode & 0o777)
        self.assertEqual({'example': True}, settings.private_json(path))
        self.assert_failure(settings.save_new, 'output_exists', path, {'changed': True})
        self.assertEqual({'example': True}, settings.private_json(path))

    def test_symlink_file_and_parent_are_rejected(self):
        path = self.private('original.json', {})
        link = self.directory / 'link.json'
        link.symlink_to(path)
        self.assert_failure(settings.private_json, 'symlink_path', link)
        self.assert_failure(settings.save_new, 'symlink_path', link, {})
        parent_link = self.directory / 'parent-link'
        parent_link.symlink_to(self.directory, target_is_directory=True)
        self.assert_failure(settings.private_json, 'symlink_path', parent_link / path.name)
        self.assert_failure(settings.save_new, 'symlink_path', parent_link / 'new.json', {})

    def test_world_readable_file_and_nonprivate_parent_are_rejected(self):
        path = self.private('input.json', {})
        path.chmod(0o644)
        self.assert_failure(settings.private_json, 'unsafe_private_file', path)
        path.chmod(0o600)
        self.directory.chmod(0o755)
        self.assert_failure(settings.private_json, 'input_parent_not_private', path)
        self.assert_failure(settings.save_new, 'output_parent_not_private', self.directory / 'new.json', {})

    def test_foreign_owner_is_rejected_before_read_or_write(self):
        path = self.private('input.json', {})
        owner = os.getuid()
        with patch.object(settings.os, 'getuid', return_value=owner + 1):
            self.assert_failure(settings.private_json, 'input_parent_not_private', path)
            self.assert_failure(settings.save_new, 'output_parent_not_private', self.directory / 'new.json', {})

    def test_hard_links_directories_and_fifo_are_not_json_inputs(self):
        original = self.private('input.json', {})
        linked = self.directory / 'hard-link.json'
        os.link(original, linked)
        self.assert_failure(settings.private_json, 'unsafe_private_file', linked)
        folder = self.directory / 'folder'
        folder.mkdir(mode=0o700)
        with self.assertRaises((settings.ReadFailure, OSError)):
            settings.private_json(folder)
        fifo = self.directory / 'pipe'
        os.mkfifo(fifo, 0o600)
        self.assert_failure(settings.private_json, 'unsafe_private_file', fifo)

    def test_duplicate_keys_invalid_json_and_nonfinite_values_are_rejected(self):
        path = self.private('input.json', {})
        for body in (b'\xff', b'{', b'{"secret":1,"secret":2}', b'{"value":NaN}', b'{"value":-Infinity}'):
            path.write_bytes(body)
            with self.subTest(body=body), self.assertRaises(settings.ReadFailure):
                settings.private_json(path)

    def test_input_and_output_size_limits(self):
        path = self.private('input.json', {})
        with patch.object(settings, 'MAX_BYTES', 1):
            self.assert_failure(settings.private_json, 'unsafe_private_file', path)
            self.assert_failure(settings.save_new, 'output_limit', self.directory / 'new.json', {'too': 'large'})
        self.assertFalse((self.directory / 'new.json').exists())

    def test_interrupted_write_cleans_its_new_file(self):
        path = self.directory / 'new.json'
        with patch.object(settings.os, 'fsync', side_effect=OSError('synthetic-write-failure')):
            with self.assertRaises(OSError):
                settings.save_new(path, {'value': 'draft'})
        self.assertFalse(path.exists())
