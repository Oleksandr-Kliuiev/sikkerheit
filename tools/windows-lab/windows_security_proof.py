"""Independent acceptance of actual access denials, live audit controls and native SCM evidence."""
from datetime import datetime


def at(value):
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if result.tzinfo is None: raise ValueError('Aware native timestamps required')
    return result


def verify(user, launch, audit, critical, exited, recovered, scm, com, wmi, worker_sha, operator_sid):
    expected = {'read_agent_database', 'read_protected_enrollment', 'open_installed_executable_for_write',
        'create_agent_configuration', 'registry_configuration_write_access', 'service_stop_right',
        'service_change_configuration_right', 'machine_cng_key_not_usable'}
    if not user['passed'] or user['system'] or user['administrator'] or user['sid'] != operator_sid or user['integritySid'] != 'S-1-16-8192':
        raise ValueError('Actual existing-user medium non-administrator token required')
    if {c['name'] for c in user['checks']} != expected or len(user['checks']) != 8 or not all(c['passed'] for c in user['checks']):
        raise ValueError('Every real denied operation required')
    if launch['exitCode'] != 0 or not launch['disabledMaximumPrivileges'] or not launch['administratorsDenyOnly'] or launch['passwordUsed']:
        raise ValueError('Restricted token proof required; no password or privileged token')
    if launch['context'] != 'thread_impersonation' or not launch['hostProcessSystem']:
        raise ValueError('Explicit restricted thread context required; a separate user process is not qualified')
    logs = {'Application', 'Security', 'Microsoft-Windows-PowerShell/Operational'}
    if not audit['passed'] or set(audit['positiveControlChannels']) != logs or set(audit['recordsReviewed']) != logs:
        raise ValueError('Positive controls in all live channels required')
    if any(n <= 0 for n in audit['recordsReviewed'].values()) or audit['credentialCanaries'] < 2 or audit['agentApplicationRecords'] <= 0 or audit['findings']:
        raise ValueError('Empty logs, unused canaries or actual leaks cannot qualify')
    if critical['abandoned'] != 3 or not critical['shouldExit'] or critical['productionWorkerSha256'] != worker_sha:
        raise ValueError('Exact production worker and three abandoned collectors required')
    if exited['exitCode'] != 1 or exited['pid'] != critical['pid'] or scm['oldPid'] != critical['pid']:
        raise ValueError('Actual process exit one required')
    if recovered['pid'] == exited['pid'] or recovered['pid'] != scm['newPid'] or recovered['serviceStarts'] < 2 or not recovered['lastCrashAt']:
        raise ValueError('SCM new PID and persisted crash telemetry required')
    if recovered['abandoned'] != 0 or recovered['shouldExit']:
        raise ValueError('Recovered process must be healthy')
    seconds = (at(recovered['at']) - at(critical['at'])).total_seconds()
    if not 55 <= seconds < 115: raise ValueError('Actual configured 60s SCM recovery window required')
    events = [e for e in scm['events'] if e['id'] in [7031, 7034] and at(critical['at']) <= at(e['at']) <= at(recovered['at'])]
    if not events: raise ValueError('SCM event inside this native exit/recovery window required')
    if com['slot'] != 1 or com['serverPid'] == exited['pid']:
        raise ValueError('A real different-process COM call required')
    if sorted(v['slot'] for v in wmi) != [2, 3] or any(v['clientPid'] != exited['pid'] or not v['nativeNamespaceConnected'] or v['waitSeconds'] <= 30 for v in wmi):
        raise ValueError('Two real connected native WMI waits required')
    intervals = [(at(critical['at']) - at(v['at'])).total_seconds() for v in [com, *wmi]]
    if any(t < 25 or t > 120 for t in intervals): raise ValueError('Actual collector budget must elapse, not a synthetic immediate failure')
    return {'passed': True, 'deniedOperations': 8, 'auditChannels': 3, 'nativeBlockedCollectors': 3,
        'recoverySeconds': seconds, 'oldPid': exited['pid'], 'newPid': recovered['pid'], 'scmEvents': events}
