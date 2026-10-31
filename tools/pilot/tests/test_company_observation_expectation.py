"""Assessed approval must retain detection of unexpected policy/mode/projection drift."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from company_observation_expectation import ORG, MODES, load_expectation, scope_issues


class AssessmentExpectationTests(unittest.TestCase):
    def setUp(self):
        self.expected={'organizationId':ORG,'modes':MODES.copy(),'policyVersion':4,'minimumAssessedRows':63,
                       'policyHash':'a'*64,'cutoffUtc':'2026-11-05T08:30:00+00:00'}
        self.state={'organization':{'id':ORG},'m365Modes':MODES.copy(),'policyVersion':4,
                    'policyHash':'a'*64,'m365AssessedRows':63}

    def test_approved_assessment_and_growing_history_are_quiet(self):
        for count in [63,126,630]:
            self.state['m365AssessedRows']=count
            self.assertEqual([],scope_issues(self.state,self.expected))

    def test_changed_mode_or_extra_check_or_tenant_is_reported(self):
        for key,value in [('M365-001','informational'),('M365-007','assessed')]:
            state=copy.deepcopy(self.state);state['m365Modes'][key]=value
            self.assertIn('assessment_scope_changed',scope_issues(state,self.expected))
        self.state['organization']['id']='other'
        self.assertIn('assessment_scope_changed',scope_issues(self.state,self.expected))

    def test_revision_and_parameter_drift_are_reported(self):
        self.state['policyVersion']=5;self.state['policyHash']='b'*64
        self.assertEqual(['assessment_policy_changed','assessment_baseline_changed'],scope_issues(self.state,self.expected))

    def test_missing_projection_is_reported(self):
        self.state['m365AssessedRows']=0
        self.assertIn('assessment_projection_missing',scope_issues(self.state,self.expected))

    def test_absent_approval_does_not_accept_assessed(self):
        self.assertEqual(['assessment_scope_changed'],scope_issues(self.state,None))

    def test_approval_loading_preserves_fixed_cutoff(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'approval.json'
            self.assertIsNone(load_expectation(p))
            p.write_text(json.dumps(self.expected));self.assertEqual(self.expected,load_expectation(p))
            self.expected['cutoffUtc']='2026-11-06T08:30:00+00:00';p.write_text(json.dumps(self.expected))
            with self.assertRaises(ValueError):load_expectation(p)


if __name__=='__main__':unittest.main()
