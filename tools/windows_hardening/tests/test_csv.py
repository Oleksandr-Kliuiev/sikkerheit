import csv
import io
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from catalog import InvalidReference
from normalize import from_csv, CSV_FIELDS


class CsvProjectionTests(unittest.TestCase):
    def setUp(self):
        self.catalog = {'toolVersion': '0.9.4', 'profileId': 'test', 'builds': [19045], 'entries': [
            {'id': '10208@1', 'sourceId': '10208', 'category': 'Security', 'name': 'Inactivity', 'kind': 'integer',
             'checkId': 'WIN-018', 'field': 'inactivitySeconds', 'argument': None},
            *[{'id': '123@' + str(i), 'sourceId': '123', 'category': 'Rights', 'name': 'Same upstream row',
               'kind': 'none', 'checkId': None, 'field': None, 'argument': None} for i in (1, 2)]]}
        self.rows = [self.row('10208', 'Security', 'Inactivity', '900', 'True'),
                     self.row('123', 'Rights', 'Same upstream row', 'private-user-canary', 'False'),
                     self.row('123', 'Rights', 'Same upstream row', 'private-user-canary', 'False')]

    @staticmethod
    def row(identity, category, name, result, default):
        row = {k: '' for k in CSV_FIELDS}
        row.update(ID=identity, Category=category, Name=name, Result=result, DefaultValue=default, TestResult='Passed')
        return row

    def result(self):
        stream = io.StringIO(); writer = csv.DictWriter(stream, fieldnames=sorted(CSV_FIELDS))
        writer.writeheader(); writer.writerows(self.rows)
        return from_csv(stream.getvalue().encode('utf-8-sig'), self.catalog, 19045)

    def test_real_csv_shape_drops_private_values_and_preserves_exact_duplicate_multiplicity(self):
        result = self.result()
        self.assertEqual(['10208@1', '123@1', '123@2'], [r['id'] for r in result['rows']])
        self.assertEqual(2, result['coverage']['measured']); self.assertEqual(1, result['coverage']['defaulted'])
        self.assertNotIn('private-user-canary', str(result)); self.assertIsNone(result['rows'][0]['fact'])

    def test_missing_duplicate_is_not_silently_counted_as_executed(self):
        self.rows.pop(); self.assertEqual(1, self.result()['coverage']['not_executed'])

    def test_excess_duplicate_and_changed_static_identity_are_rejected(self):
        self.rows.append(self.rows[-1])
        with self.assertRaises(InvalidReference): self.result()
        self.rows.pop(); self.rows[-1]['Name'] = 'different-rule'
        with self.assertRaises(InvalidReference): self.result()

    def test_unknown_header_bad_encoding_and_missing_cell_are_rejected(self):
        for raw in (b'ID,Result\n1,900\n', b'\xff\xff', b',,,,'):
            with self.subTest(raw=raw), self.assertRaises(InvalidReference): from_csv(raw, self.catalog, 19045)

    def test_unknown_default_marker_does_not_become_false(self):
        self.rows[0]['DefaultValue'] = ''
        self.assertEqual('unverified', self.result()['rows'][0]['status'])


if __name__ == '__main__': unittest.main()
