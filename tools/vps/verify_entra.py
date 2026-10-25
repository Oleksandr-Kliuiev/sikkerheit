#!/usr/bin/env python3
"""Read back the exact VPS application boundary without modifying tenant policy."""
import argparse
import json
from pathlib import Path
import sys
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from entra import api, collection, GRAPH_APP, PERMISSIONS, ROLES


def verify(state):
    owner = state['ownerId']
    result = {}
    for name in ['portal', 'graph']:
        app = api('GET', 'applications/' + state[name]['id'] + '?' + urlencode({'$select':
            'id,appId,signInAudience,web,api,identifierUris,keyCredentials,passwordCredentials,requiredResourceAccess,appRoles'}))
        if app['passwordCredentials'] or len(app['keyCredentials']) != 1:
            raise ValueError('Expected exactly one certificate and no passwords')
        if collection('applications/' + app['id'] + '/federatedIdentityCredentials'):
            raise ValueError('Unexpected federated credential')
        for kind, object_id in [('applications', app['id']), ('servicePrincipals', state[name + 'PrincipalId'])]:
            if {item['id'] for item in collection(kind + '/' + object_id + '/owners')} != {owner}:
                raise ValueError('Unexpected owners')
        web = app['web']
        implicit = web.get('implicitGrantSettings', {})
        if implicit.get('enableIdTokenIssuance') or implicit.get('enableAccessTokenIssuance'):
            raise ValueError('Implicit grants must be disabled')
        if name == 'portal':
            assert app['signInAudience'] == 'AzureADMyOrg'
            assert web['redirectUris'] == ['https://sikkerheit.vardahei.tech/auth/callback']
            assert app['api']['requestedAccessTokenVersion'] == 1
            assert app['identifierUris'] == ['api://' + app['appId']]
            assert {scope['value'] for scope in app['api']['oauth2PermissionScopes'] if scope['isEnabled']} == {'access_as_user'}
            assert {role['value'] for role in app['appRoles']} == set(ROLES)
            assert all(role['allowedMemberTypes'] == ['User'] and role['isEnabled'] for role in app['appRoles'])
            required = app['requiredResourceAccess']
            assert len(required) == 1 and required[0]['resourceAppId'] == app['appId']
            assert required[0]['resourceAccess'] == [{'id': state['portalScopeId'], 'type': 'Scope'}]
            principal = api('GET', 'servicePrincipals/' + state['portalPrincipalId'])
            assert principal['appRoleAssignmentRequired']
            assert not collection('servicePrincipals/' + state['portalPrincipalId'] + '/appRoleAssignments')
            assignments = collection('servicePrincipals/' + state['portalPrincipalId'] + '/appRoleAssignedTo')
            admin = next(role['id'] for role in app['appRoles'] if role['value'] == 'Admin')
            assert len(assignments) == 1 and assignments[0]['principalId'] == owner and assignments[0]['appRoleId'] == admin
            grants = collection('oauth2PermissionGrants', **{'$filter': "clientId eq '" + state['portalPrincipalId'] + "'"})
            assert len(grants) == 1 and grants[0]['resourceId'] == state['portalPrincipalId']
            assert grants[0]['consentType'] == 'AllPrincipals' and grants[0]['scope'] == 'access_as_user'
        else:
            assert app['signInAudience'] == 'AzureADMultipleOrgs'
            assert web['redirectUris'] == ['https://sikkerheit.vardahei.tech/consent-complete']
            graph = api('GET', "servicePrincipals(appId='" + GRAPH_APP + "')?" + urlencode({'$select': 'id,appRoles'}))
            expected = {role['id'] for role in graph['appRoles'] if role.get('value') in PERMISSIONS}
            required = app['requiredResourceAccess']
            assert len(required) == 1 and required[0]['resourceAppId'] == GRAPH_APP
            assert {item['id'] for item in required[0]['resourceAccess']} == expected
            assert all(item['type'] == 'Role' for item in required[0]['resourceAccess'])
            grants = collection('servicePrincipals/' + state['graphPrincipalId'] + '/appRoleAssignments')
            assert len(grants) == len(PERMISSIONS) and {item['appRoleId'] for item in grants} == expected
            assert all(item['resourceId'] == graph['id'] for item in grants)
            assert not collection('oauth2PermissionGrants', **{'$filter': "clientId eq '" + state['graphPrincipalId'] + "'"})
        result[name] = {'appId': app['appId'], 'certificateThumbprintBase64': app['keyCredentials'][0]['customKeyIdentifier'],
                        'certificateExpires': app['keyCredentials'][0]['endDateTime'], 'passwordCredentials': 0,
                        'verified': True}
    return {'tenantId': state['tenantId'], 'applications': result, 'graphPermissions': list(PERMISSIONS),
            'portalOwnerAdminAssigned': True, 'portalAssignmentRequired': True, 'portalMfaLoginTested': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--registrations', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = verify(json.loads(args.registrations.read_text()))
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
