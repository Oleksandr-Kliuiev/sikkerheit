"""Execute the scoping CTEs with a second organization, including an empty selected organization."""
import json
from pathlib import Path
import sqlite3
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from company_observation_scope import scope_company_sql

A = '11111111-1111-4111-8111-111111111111'
B = '22222222-2222-4222-8222-222222222222'
TABLES = ['organization', 'policy_revision', 'tenant_connection', 'subject', 'collection_run',
          'job', 'report', 'assessment', 'observation', 'finding']


class CompanyObservationScopeTests(unittest.TestCase):
    def query(self, selected):
        with sqlite3.connect(':memory:') as db:
            db.execute("attach database ':memory:' as public")
            db.create_function('json_build_object', -1, lambda *args: json.dumps(dict(zip(args[::2], args[1::2]))))
            for table in TABLES:
                column = 'id' if table == 'organization' else 'organization_id'
                db.execute('create table public.' + table + '(' + column + ' text)')
                # Unequal rows detect both accidental aggregation and selection of the other organization.
                db.executemany('insert into public.' + table + ' values(?)', [(A,), (B,), (B,)])
                if table == 'job': db.execute('insert into public.job values(null)')
            expression = ','.join("'" + table + "',(select count(*) from " + table + ')' for table in TABLES)
            return json.loads(db.execute(scope_company_sql('select json_build_object(' + expression + ')', selected)).fetchone()[0])

    def test_second_organization_does_not_change_company_monitoring(self):
        self.assertEqual({table: 2 if table == 'job' else 1 for table in TABLES}, self.query(A))
        self.assertEqual({table: 3 if table == 'job' else 2 for table in TABLES}, self.query(B))

    def test_missing_company_does_not_fall_back_to_another_organization(self):
        self.assertEqual({table: 1 if table == 'job' else 0 for table in TABLES}, self.query('33333333-3333-4333-8333-333333333333'))

    def test_invalid_identifier_and_non_monitor_query_are_refused(self):
        with self.assertRaises(ValueError): scope_company_sql('select json_build_object()', "' or true --")
        with self.assertRaises(ValueError): scope_company_sql('select 1', A)


if __name__ == '__main__': unittest.main()
