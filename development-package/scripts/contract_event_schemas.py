"""Closed event/actor and audit-detail branches shared by the API schemas."""
from contract_catalog import EVENT_TABLE, AUDIT_DETAILS


def event_branches():
    branches = []
    for event, (causes, assessment) in EVENT_TABLE.items():
        then = {'properties': {'cause': {'enum': causes}}}
        if assessment == 'required':
            then['properties']['assessmentId'] = {'type': 'string'}
        elif assessment == 'null':
            then['properties']['assessmentId'] = {'type': 'null'}
        branches.append({'if': {'properties': {'eventType': {'const': event}}, 'required': ['eventType']},
                         'then': then})
    branches.append({'if': {'properties': {'cause': {'const': 'manual_action'}}, 'required': ['cause']},
                     'then': {'properties': {'actorId': {'type': 'string'}}},
                     'else': {'properties': {'actorId': {'type': 'null'}}}})
    return branches


def audit_details_branches(ref):
    branch = {'properties': {'details': {'type': 'null'}}}
    for action, schema in reversed(list(AUDIT_DETAILS.items())):
        branch = {'if': {'properties': {'action': {'const': action}}, 'required': ['action']},
                  'then': {'properties': {'details': ref(schema)}}, 'else': branch}
    return [branch]
