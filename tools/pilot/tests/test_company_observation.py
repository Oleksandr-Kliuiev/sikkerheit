"""No network or Docker: check which observation failures should wake the owner."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from company_observation import issues as monitored_issues


def issues(state):
    return monitored_issues(state, expectation=None)


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.state={'capturedAt':'2026-10-22T18:00:00+00:00','ready':200,
          'runtime':{'jobsEnabled':'true','schedulerEnabled':'true'},'m365AssessedRows':0,
          'm365Modes':{'M365-00'+str(i):'informational' for i in range(1,7)},'m365DuplicateObservations':0,
          'backup':{'state':'verified','at':'2026-10-22T17:00:00+00:00'},'storageWatch':{'healthy':True},
          'runs':[{'state':'completed','usersComplete':True,'entraP1':True,'completedAt':'2026-10-22T17:34:29+00:00'}],
          'jobs':[],'reports':[]}

    def test_healthy_is_quiet(self):self.assertEqual([],issues(self.state))

    def test_future_jitter_is_not_a_stuck_job(self):
        self.state['jobs']=[{'state':'queued','type':'m365_collect','nextAttemptAt':'2026-10-22T18:15:00+00:00'}]
        self.assertEqual([],issues(self.state))

    def test_stuck_and_failed_jobs_are_reported(self):
        for state,expected in [('queued','stuck_job_m365_collect'),('running','stuck_job_m365_collect'),('failed','failed_job_m365_collect')]:
            with self.subTest(state=state):
                self.state['jobs']=[{'state':state,'type':'m365_collect','nextAttemptAt':'2026-10-22T17:00:00+00:00'}]
                self.assertIn(expected,issues(self.state))

    def test_partial_or_failed_runs_are_reported(self):
        for state in ['partial','failed']:
            with self.subTest(state=state):
                value=copy.deepcopy(self.state);value['runs'].append({'state':state})
                self.assertIn('last_collection_'+state,issues(value))

    def test_old_backup_and_collection_are_reported(self):
        self.state['capturedAt']='2026-10-24T18:00:00+00:00'
        self.assertIn('backup_unhealthy',issues(self.state));self.assertIn('collection_stale',issues(self.state))

    def test_assessment_and_duplicates_are_reported(self):
        self.state['m365AssessedRows']=1;self.state['m365DuplicateObservations']=1
        self.assertIn('assessment_scope_changed',issues(self.state));self.assertIn('duplicate_observations',issues(self.state))

    def test_unready_stopped_runtime_and_missing_watch_are_reported(self):
        self.state['ready']=None;self.state['runtime']['jobsEnabled']='false';self.state['storageWatch']=None
        self.assertTrue({'portal_unready','observation_not_running','storage_watch_unhealthy'}.issubset(issues(self.state)))

    def test_report_failure_is_reported(self):
        self.state['reports']=[{'state':'failed'}];self.assertIn('report_failed',issues(self.state))

    def test_backup_service_failure_is_reported_even_with_fresh_verified_previous_snapshot(self):
        self.state['backupService']={'ActiveState':'failed','Result':'exit-code'}
        self.assertIn('backup_service_failed',issues(self.state))
        self.assertNotIn('backup_unhealthy',issues(self.state))

    def test_successful_oneshot_backup_is_normally_inactive(self):
        self.state['backupService']={'ActiveState':'inactive','Result':'success'}
        self.assertEqual([],issues(self.state))


if __name__=='__main__':unittest.main()
