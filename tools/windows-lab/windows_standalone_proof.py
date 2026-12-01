"""Accept a genuine standard-user primary process and independent Windows logon evidence."""

NAMES = {'read_agent_database', 'read_protected_enrollment', 'open_installed_executable_for_write',
    'create_agent_configuration', 'registry_configuration_write_access', 'service_stop_right',
    'service_change_configuration_right', 'machine_cng_key_not_usable'}


def identity(proof, sid, operator_sid, operator_logon):
    current = proof['result']['identity']
    if not proof['passed'] or not proof['result']['passed'] or sid in ['S-1-5-18', operator_sid]:
        raise ValueError('A distinct real local user is required')
    if current['primarySid'] != sid or current['effectiveSid'] != sid or proof['process']['ownerSid'] != sid:
        raise ValueError('Independent process owner and both token identities must agree')
    if any(current[k] for k in ['system', 'administrator', 'elevated', 'restricted', 'threadImpersonating']):
        raise ValueError('No SYSTEM process, impersonation, restricted token or administrator substitution')
    if current['primaryTokenType'] != 1 or current['integritySid'] != 'S-1-16-8192' or current['elevationType'] != 1:
        raise ValueError('An ordinary Medium primary token is required')
    if current['logonIdHex'] in ['00000000000003e7', operator_logon]:
        raise ValueError('A separate Windows logon session is required')
    if len([s for s in proof['sessions'] if s['id'] == current['logonIdDecimal'] and s['type'] == 4]) != 1:
        raise ValueError('A real associated Batch logon must be independently observed')
    if not proof['usersMembership'] or proof['administratorsMembership'] or current['pid'] != proof['process']['pid']:
        raise ValueError('Actual Users membership, no Administrators membership and a live process are required')


def verify(control, full, before, after, material, task, operator_sid, operator_logon):
    sid = full['accountSid']
    identity(control, sid, operator_sid, operator_logon); identity(full, sid, operator_sid, operator_logon)
    if not control['result']['tokenControlOnly'] or full['result']['tokenControlOnly']:
        raise ValueError('Access checks must be separate from the identity-only control')
    if task['logonType'] != 'Password' or task['runLevel'] != 'Limited' or task['passwordExported']:
        raise ValueError('Use a normal password logon without exporting its temporary credential')
    access = full['result']['access']; checks = access['checks']
    if not access['passed'] or len(checks) != 8 or {c['name'] for c in checks} != NAMES or not all(c['passed'] for c in checks):
        raise ValueError('Eight actual denied operations are required')
    if not before['key']['present'] or not before['dpapiDecrypts'] or material['efsEncrypted']:
        raise ValueError('Existing machine key and real DPAPI material, without an EFS restriction, are required')
    if access['keyProvider'] != before['key']['proofs'][0]['provider']:
        raise ValueError('Probe the actual SYSTEM-proven key provider')
    if any(before[k] != after[k] for k in ['pid', 'installationId', 'dpapiSha256']):
        raise ValueError('The installed agent and protected material must remain unchanged')
    if before['key']['proofs'][0] != after['key']['proofs'][0]:
        raise ValueError('The machine key must remain unchanged')
    return {'passed': True, 'deniedOperations': 8, 'primaryUserProcess': True, 'impersonation': False,
        'logonType': 4, 'logonId': full['result']['identity']['logonIdHex'], 'pid': full['process']['pid'], 'sid': sid}
