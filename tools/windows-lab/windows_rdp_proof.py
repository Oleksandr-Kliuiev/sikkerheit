"""Reject batch, impersonation or console-only evidence when qualifying actual GUI/RDP."""
EXPECTED = {'read_agent_database', 'read_protected_enrollment', 'open_installed_executable_for_write',
    'create_agent_configuration', 'registry_configuration_write_access', 'service_stop_right',
    'service_change_configuration_right', 'machine_cng_key_not_usable'}


def verify(proof, sid, operator_sid, before, after):
    def require(value, message):
        if not value: raise ValueError(message)
    require(proof['passed'] is True and sid != operator_sid, 'Separate successful ordinary user required')
    result = proof['result']; i = result['identity']; session = i['processSessionId']; luid = i['logonIdDecimal']
    require(result['passed'] is True and i['primarySid'] == i['effectiveSid'] == proof['ownerSid'] == sid, 'Primary/effective/CIM SID mismatch')
    require(i['primaryTokenType'] == 1 and i['integritySid'] == 'S-1-16-8192', 'Medium primary token required')
    require(all(i[k] is False for k in ('system', 'administrator', 'elevated', 'restricted', 'threadImpersonating')), 'Elevated/restricted/impersonated token refused')
    require(session > 0 and proof['guiSessionId'] == session and proof['guiOwnerSid'] == sid, 'GUI process/session mismatch')
    for records in (proof['logs'], proof['guiLogs']):
        require(len([x for x in records if x['id'] == luid and x['type'] == 10]) == 1, 'RemoteInteractive logon 10 required for GUI and child')
    sessions = proof['sessions']
    # Windows PowerShell 5.1 can serialize an array returned by ConvertFrom-Json with its ETS wrapper.
    if isinstance(sessions, dict):
        require(set(sessions) == {'value', 'Count'} and isinstance(sessions['value'], list) and sessions['Count'] == len(sessions['value']), 'Invalid PS array envelope')
        sessions = sessions['value']
    require(len([s for s in sessions if s['Id'] == session and s['Protocol'] == 2 and s['State'] == 0 and s['User'] == i['environmentUser']]) == 1,
        'An active actual RDP session is required')
    checks = result['access']['checks']
    require(len(checks) == 8 and {c['name'] for c in checks} == EXPECTED and all(c['passed'] is True for c in checks), 'Eight distinct real access denials required')
    require(result['access']['publicFixtureReadable'] is True, 'Positive public fixture control required')
    require(before['key']['present'] is True and after['key']['present'] is True and after['dpapiDecrypts'] is True, 'Actual SYSTEM key/material proof required')
    for k in ('pid', 'installationId', 'dpapiSha256'): require(before[k] == after[k], 'Agent material changed: ' + k)
    require(before['key']['proofs'] == after['key']['proofs'], 'Actual CNG provider/key changed')
    require(all(c['passed'] is True for c in proof['checks']), 'SYSTEM verification failed')
    return {'passed': True, 'logonType': 10, 'rdpProtocol': 2, 'sessionId': session, 'denials': 8, 'ordinaryPrimaryToken': True}
