#!/usr/bin/env python3
"""Configure only owned VPS Entra applications; never provisions Azure infrastructure or client secrets."""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import urlencode
import uuid

GRAPH = 'https://graph.microsoft.com/v1.0/'
GRAPH_APP = '00000003-0000-0000-c000-000000000000'
PERMISSIONS = ('Organization.Read.All', 'User.Read.All', 'UserAuthenticationMethod.Read.All',
               'RoleManagement.Read.Directory', 'GroupMember.Read.All', 'Policy.Read.All')
ROLES = ('Admin', 'Technician', 'Reader')
MARKER = 'Sikkerheit managed VPS test; sikkerheit.vardahei.tech'


def az(*args):
    result = subprocess.run(['az', *args, '--output', 'json', '--only-show-errors'],
                            capture_output=True, text=True, check=True)
    return json.loads(result.stdout) if result.stdout.strip() else None


def api(method, path, body=None):
    url = path if path.startswith(GRAPH) else GRAPH + path
    if not url.startswith(GRAPH):
        raise ValueError('Only Microsoft Graph v1.0 is allowed')
    arguments = ['rest', '--method', method, '--url', url]
    if body is None:
        return az(*arguments)
    # Public certificate and application metadata only; no tokens/private keys in request files.
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json') as request:
        json.dump(body, request)
        request.flush()
        return az(*arguments, '--headers', 'Content-Type=application/json', '--body', '@' + request.name)


def collection(path, **query):
    result = []
    url = path + ('?' + urlencode(query) if query else '')
    while url:
        page = api('GET', url)
        result.extend(page['value'])
        url = page.get('@odata.nextLink')
        if url and not url.startswith(GRAPH):
            raise ValueError('Unexpected Graph pagination origin')
    return result


def identifier(tenant, name):
    return str(uuid.uuid5(uuid.UUID(tenant), MARKER + ':' + name))


def public_key(path, tenant, name):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    # openssl x509 rejects a PKCS#12/private-key file, even if renamed .cer.
    expiry = subprocess.check_output(['openssl', 'x509', '-inform', 'DER', '-in', str(path),
                                      '-noout', '-enddate'], text=True).strip().split('=', 1)[1]
    until = datetime.strptime(expiry, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    if until <= now + timedelta(days=30):
        raise ValueError('Public certificate expires too soon')
    return {'keyId': identifier(tenant, name + ':' + hashlib.sha256(raw).hexdigest()),
            'displayName': 'Sikkerheit VPS test ' + name, 'type': 'AsymmetricX509Cert', 'usage': 'Verify',
            'key': base64.b64encode(raw).decode(),
            'customKeyIdentifier': base64.b64encode(hashlib.sha1(raw).digest()).decode(),
            'startDateTime': (now - timedelta(minutes=1)).isoformat(), 'endDateTime': until.isoformat()}


def owned_application(name):
    matches = collection('applications', **{'$filter': "displayName eq '" + name + "'",
                                          '$select': 'id,appId,displayName,notes'})
    if len(matches) > 1:
        raise ValueError('Ambiguous application display name; refusing changes')
    if matches and matches[0].get('notes') != MARKER:
        raise ValueError('Existing application is not marked as managed VPS test; refusing changes')
    return matches[0] if matches else None


def ensure_application(name, audience):
    existing = owned_application(name)
    if existing:
        return existing
    return api('POST', 'applications', {'displayName': name, 'signInAudience': audience, 'notes': MARKER})


def ensure_owner(kind, object_id, owner):
    path = kind + '/' + object_id + '/owners'
    if owner not in {item['id'] for item in collection(path, **{'$select': 'id'})}:
        api('POST', path + '/$ref', {'@odata.id': GRAPH + 'directoryObjects/' + owner})


def ensure_principal(application, assignment_required, owner):
    matches = collection('servicePrincipals', **{'$filter': "appId eq '" + application['appId'] + "'",
                                                '$select': 'id,appId,appRoleAssignmentRequired'})
    if len(matches) > 1:
        raise ValueError('Ambiguous service principal')
    principal = matches[0] if matches else api('POST', 'servicePrincipals',
        {'appId': application['appId'], 'appRoleAssignmentRequired': assignment_required})
    if principal.get('appRoleAssignmentRequired') != assignment_required:
        api('PATCH', 'servicePrincipals/' + principal['id'], {'appRoleAssignmentRequired': assignment_required})
    ensure_owner('servicePrincipals', principal['id'], owner)
    return principal


def update_application(application, payload, certificate):
    current = api('GET', 'applications/' + application['id'] + '?' + urlencode({
        '$select': 'id,keyCredentials,passwordCredentials,requiredResourceAccess,appRoles,notes'}))
    if current.get('notes') != MARKER or current.get('passwordCredentials'):
        raise ValueError('Unexpected ownership or password credential; refusing replacement')
    keys = current.get('keyCredentials', [])
    if any(key['keyId'] != certificate['keyId'] for key in keys):
        raise ValueError('Unexpected certificate; explicit rotation is required')
    if any(role.get('value') not in ROLES for role in current.get('appRoles', [])):
        raise ValueError('Unexpected role; refusing replacement')
    desired = {(item['resourceAppId'], grant['id'], grant['type'])
               for item in payload['requiredResourceAccess'] for grant in item['resourceAccess']}
    actual = {(item['resourceAppId'], grant['id'], grant['type'])
              for item in current.get('requiredResourceAccess', []) for grant in item['resourceAccess']}
    if not actual.issubset(desired):
        raise ValueError('Unexpected API permissions; refusing replacement')
    if keys:
        certificate = {**certificate, 'startDateTime': keys[0]['startDateTime'],
                       'endDateTime': keys[0]['endDateTime']}
    api('PATCH', 'applications/' + application['id'], {**payload, 'keyCredentials': [certificate]})


def apply(tenant, user, keys, graph):
    portal = ensure_application('Sikkerheit Portal (VPS test)', 'AzureADMyOrg')
    graph_app = ensure_application('Sikkerheit Graph Reader (VPS test)', 'AzureADMultipleOrgs')
    scope = identifier(tenant, 'access_as_user')
    roles = [{'id': identifier(tenant, value), 'value': value, 'displayName': value,
              'description': 'Sikkerheit ' + value, 'allowedMemberTypes': ['User'], 'isEnabled': True} for value in ROLES]
    web = {'implicitGrantSettings': {'enableIdTokenIssuance': False, 'enableAccessTokenIssuance': False}}
    portal_payload = {'signInAudience': 'AzureADMyOrg', 'identifierUris': ['api://' + portal['appId']],
        'web': {**web, 'redirectUris': ['https://sikkerheit.vardahei.tech/auth/callback']},
        'api': {'requestedAccessTokenVersion': 1, 'oauth2PermissionScopes': [
            {'id': scope, 'value': 'access_as_user', 'type': 'User', 'isEnabled': True,
             'adminConsentDisplayName': 'Use Sikkerheit', 'adminConsentDescription': 'Sign in to Sikkerheit.',
             'userConsentDisplayName': 'Use Sikkerheit', 'userConsentDescription': 'Sign in to Sikkerheit.'}]},
        'appRoles': roles, 'requiredResourceAccess': [{'resourceAppId': portal['appId'],
            'resourceAccess': [{'id': scope, 'type': 'Scope'}]}]}
    graph_payload = {'signInAudience': 'AzureADMultipleOrgs',
        'web': {**web, 'redirectUris': ['https://sikkerheit.vardahei.tech/consent-complete']},
        'requiredResourceAccess': [{'resourceAppId': GRAPH_APP, 'resourceAccess': [
            {'id': graph['permissions'][value], 'type': 'Role'} for value in PERMISSIONS]}]}
    update_application(portal, portal_payload, keys['portal'])
    update_application(graph_app, graph_payload, keys['graph'])
    for application in [portal, graph_app]:
        ensure_owner('applications', application['id'], user)
    portal_sp = ensure_principal(portal, True, user)
    graph_sp = ensure_principal(graph_app, False, user)
    assignments = collection('servicePrincipals/' + portal_sp['id'] + '/appRoleAssignedTo')
    admin_id = identifier(tenant, 'Admin')
    if not any(item['principalId'] == user and item['appRoleId'] == admin_id for item in assignments):
        api('POST', 'servicePrincipals/' + portal_sp['id'] + '/appRoleAssignedTo',
            {'principalId': user, 'resourceId': portal_sp['id'], 'appRoleId': admin_id})
    grants = collection('oauth2PermissionGrants', **{'$filter': "clientId eq '" + portal_sp['id'] + "'"})
    if not any(item['resourceId'] == portal_sp['id'] and item['consentType'] == 'AllPrincipals'
               and 'access_as_user' in item['scope'].split() for item in grants):
        api('POST', 'oauth2PermissionGrants', {'clientId': portal_sp['id'], 'resourceId': portal_sp['id'],
            'consentType': 'AllPrincipals', 'scope': 'access_as_user'})
    granted = collection('servicePrincipals/' + graph_sp['id'] + '/appRoleAssignments')
    for value in PERMISSIONS:
        role = graph['permissions'][value]
        if not any(item['resourceId'] == graph['id'] and item['appRoleId'] == role for item in granted):
            api('POST', 'servicePrincipals/' + graph_sp['id'] + '/appRoleAssignments',
                {'principalId': graph_sp['id'], 'resourceId': graph['id'], 'appRoleId': role})
    public_metadata = lambda app: {key: app[key] for key in ['id', 'appId', 'displayName']}
    return {'tenantId': tenant, 'ownerId': user, 'portal': public_metadata(portal), 'portalPrincipalId': portal_sp['id'],
            'graph': public_metadata(graph_app), 'graphPrincipalId': graph_sp['id'], 'graphPermissions': list(PERMISSIONS),
            'portalScopeId': scope, 'portalRoles': roles}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['plan', 'apply'])
    parser.add_argument('--tenant', required=True)
    parser.add_argument('--public-certificates', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    tenant = str(uuid.UUID(args.tenant))
    if az('account', 'show')['tenantId'] != tenant:
        raise ValueError('Active tenant differs from the explicitly chosen tenant')
    user = az('ad', 'signed-in-user', 'show')['id']
    keys = {name: public_key(args.public_certificates / (name + '.cer'), tenant, name) for name in ['portal', 'graph']}
    graph = api('GET', "servicePrincipals(appId='" + GRAPH_APP + "')?" + urlencode({'$select': 'id,appRoles'}))
    enabled = {role['value']: role['id'] for role in graph['appRoles'] if role['isEnabled'] and 'Application' in role['allowedMemberTypes']}
    graph = {'id': graph['id'], 'permissions': {name: enabled[name] for name in PERMISSIONS}}
    if args.mode == 'plan':
        report = {'tenantId': tenant, 'ownerId': user, 'host': 'sikkerheit.vardahei.tech',
                  'appNames': ['Sikkerheit Portal (VPS test)', 'Sikkerheit Graph Reader (VPS test)'],
                  'graphPermissions': list(PERMISSIONS), 'azureInfrastructure': False,
                  'privateKeyUpload': False, 'portalRoles': list(ROLES)}
    else:
        report = apply(tenant, user, keys, graph)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(args.output, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as output:
        json.dump(report, output, indent=2)
        output.write('\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
