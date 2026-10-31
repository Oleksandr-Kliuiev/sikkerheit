"""Explicit owner-approved assessed baseline; absence retains the historical informational guard."""
import json
from pathlib import Path

ORG = '01a16311-1796-750c-907d-f878392c5bb2'
MODES = {'M365-00'+str(i): 'assessed' for i in range(1, 7)}
DEFAULT = Path(__file__).resolve().parents[2]/'.dev/company-pilot-four-stage-20261022/assessed-baseline.json'


def load_expectation(path=DEFAULT):
    if not path.exists():
        return None
    value = json.loads(path.read_text())
    if (value.get('organizationId') != ORG or value.get('modes') != MODES
            or value.get('policyVersion', 0) < 4 or value.get('minimumAssessedRows', 0) < 1
            or len(value.get('policyHash', '')) != 64
            or value.get('cutoffUtc') != '2026-11-05T08:30:00+00:00'):
        raise ValueError('invalid_owner_approved_assessment_expectation')
    return value


def scope_issues(state, expected):
    if expected is None:
        return ['assessment_scope_changed'] if state['m365AssessedRows'] or state['m365Modes'] != {
            'M365-00'+str(i): 'informational' for i in range(1, 7)} else []
    problems = []
    if state.get('organization', {}).get('id') != expected['organizationId'] or state['m365Modes'] != expected['modes']:
        problems.append('assessment_scope_changed')
    if state.get('policyVersion') != expected['policyVersion']:
        problems.append('assessment_policy_changed')
    if state.get('policyHash') != expected['policyHash']:
        problems.append('assessment_baseline_changed')
    if state['m365AssessedRows'] < expected['minimumAssessedRows']:
        problems.append('assessment_projection_missing')
    return problems
