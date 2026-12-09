"""Organization assurance and application governance; closed, optional contracts."""
APP_CHECKS = [('M365-011', 'application_permissions', 'P1', 'informational', 'graph', 'tenant'),
              ('M365-012', 'application_lifecycle', 'P1', 'informational', 'graph', 'tenant')]
ORG_CHECKS = [(f'SYS-{i:03}', name, 'P1', 'informational', 'server', 'organization') for i, name in [
    (4, 'device_coverage'), (5, 'backup_sla'), (6, 'restore_verification'),
    (7, 'mail_forwarding'), (8, 'smtp_authentication'), (9, 'mail_domain_protection')]]
APP_IDS = [c[0] for c in APP_CHECKS]
ORG_IDS = [c[0] for c in ORG_CHECKS]


def facts(obj, string, integer, boolean, nullable, array, enum, time):
    uuid = string(36, pattern=r'^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$')
    reference = string(120, pattern=r'^[A-Za-z0-9_.:-]+$')
    source = obj({'observedAt': nullable(time), 'complete': boolean})
    status = nullable(enum('present', 'missing', 'stale', 'unmapped', 'conflict'))
    coverage = obj({'atera': source, 'agent': source, 'intune': source, 'defender': source,
        'unmatchedAgentCount': integer(0), 'ambiguousBindings': integer(0),
        'excludedDevices': array(obj({'source': enum('atera', 'agent'), 'id': reference,
            'reason': string(500, pattern=r'^[^\u0000-\u001F<>]+$'), 'expiresAt': time}), 2000),
        'devices': array(obj({'ateraAgentId': reference, 'deviceId': nullable(uuid), 'entraDeviceId': nullable(uuid),
            'agent': status, 'intune': status, 'defender': status,
            # The computer name Atera reports, so a gap can be acted on; absent in file inventories and older results.
            'name': nullable(string(256, pattern=r'^[^\u0000-\u001F<>]+$'))}), 2000)})
    coverage['required'].remove('excludedDevices')
    coverage['properties']['devices']['items']['required'].remove('name')
    backups = obj({'provider': reference, 'observedAt': time, 'complete': boolean, 'workloads': array(obj({
        'id': reference, 'lastSuccessAt': nullable(time), 'lastAttemptAt': nullable(time),
        'lastAttemptStatus': enum('success', 'failed', 'running', 'unknown'),
        'retentionDays': nullable(integer(0, maximum=36500)), 'immutable': nullable(boolean),
        'lastRestoreTestAt': nullable(time), 'lastRestoreTestResult': enum('success', 'failed', 'unknown')}), 2000)})
    mail = obj({'tenantId': uuid, 'observedAt': time, 'complete': boolean,
        'smtpAuthDisabled': nullable(boolean),
        'mailboxes': array(obj({'id': uuid, 'forwardingExternal': nullable(boolean),
            'externalInboxRules': nullable(integer(0)), 'suspiciousInboxRules': nullable(integer(0)),
            'smtpAuthDisabled': nullable(boolean)}), 2000),
        # mtaSts/tlsRpt are facts of SYS-009 only (owner decision 2026-12-09): optional, null for a domain without MX.
        'domains': array(obj({'name': string(253, pattern=r'^[a-z0-9.-]+$'), 'spf': enum('pass', 'fail', 'unknown'),
            'dkim': enum('pass', 'fail', 'unknown'), 'dmarc': enum('pass', 'fail', 'unknown'),
            'mtaSts': nullable(enum('enforce', 'testing', 'none', 'missing', 'invalid', 'unknown')),
            'tlsRpt': nullable(enum('present', 'missing', 'unknown'))},
            required=['name', 'spf', 'dkim', 'dmarc']), 100)})
    apps = obj({'observedAt': time, 'complete': boolean, 'applications': array(obj({
        'id': uuid, 'appId': uuid, 'managedLocally': boolean, 'enabled': nullable(boolean), 'ownerCount': nullable(integer(0)),
        'applicationPermissions': array(reference, 500, unique=True),
        'delegatedPermissions': array(reference, 500, unique=True),
        'credentials': array(obj({'id': uuid, 'kind': enum('secret', 'certificate'), 'expiresAt': nullable(time)}), 100),
        'credentialsComplete': boolean, 'permissionsComplete': boolean}), 1000)})
    return {'SYS-004': coverage, 'SYS-005': backups, 'SYS-006': backups,
            'SYS-007': mail, 'SYS-008': mail, 'SYS-009': mail, 'M365-011': apps, 'M365-012': apps}


def parameters(obj, string, integer, boolean, array):
    b = lambda value: {**boolean, 'default': value}
    ids = lambda: array(string(120, pattern=r'^[A-Za-z0-9_.:-]+$'), 2000, unique=True, default=[])
    age = lambda: integer(1, maximum=720, default=24)
    return {
        # The customer's number in Atera (owner decision 2026-12-01): the service reads its PCs from the Atera API itself.
        'SYS-004': obj({'maxSnapshotAgeHours': age(), 'requireIntune': b(False), 'requireDefender': b(False),
            'ateraCustomerId': {'type': ['string', 'null'], 'maxLength': 20, 'pattern': r'^[1-9][0-9]{0,19}$', 'default': None}}),
        'SYS-005': obj({'maxSnapshotAgeHours': age(), 'expectedWorkloadIds': ids(),
            'maxBackupAgeHours': integer(1, maximum=8760, default=48),
            'minimumRetentionDays': integer(1, maximum=36500, default=30), 'requireImmutable': b(False),
            # Event logs carry no retention: the technician declares it per workload; source values win.
            'declaredWorkloads': array(obj({'id': string(120, pattern=r'^[A-Za-z0-9_.:-]+$'),
                'retentionDays': integer(0, maximum=36500), 'immutable': {'type': ['boolean', 'null']}}), 2000, default=[])}),
        'SYS-006': obj({'maxSnapshotAgeHours': age(), 'expectedWorkloadIds': ids(),
            'maxRestoreTestAgeDays': integer(1, maximum=3650, default=90)}),
        'SYS-007': obj({'maxSnapshotAgeHours': age(), 'expectedMailboxIds': ids(), 'allowedForwardingMailboxIds': ids()}),
        'SYS-008': obj({'maxSnapshotAgeHours': age(), 'expectedMailboxIds': ids(), 'allowedSmtpMailboxIds': ids()}),
        'SYS-009': obj({'maxSnapshotAgeHours': age(), 'expectedDomains': array(string(253, pattern=r'^[a-z0-9.-]+$'), 100, unique=True, default=[])}),
        'M365-011': obj({'maxSnapshotAgeHours': age(), 'allowedApplicationIds': ids(),
            'riskyPermissions': array(string(120), 100, unique=True, default=['00000003-0000-0000-c000-000000000000:' + p for p in [
                'Mail.Read', 'Mail.ReadWrite', 'Mail.Send', 'Files.Read.All', 'Files.ReadWrite.All',
                'Sites.Read.All', 'Sites.ReadWrite.All', 'Directory.ReadWrite.All', 'RoleManagement.ReadWrite.Directory',
                'AppRoleAssignment.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All']])}),
        'M365-012': obj({'maxSnapshotAgeHours': age(), 'requireOwner': b(True),
            'warnCredentialDays': integer(1, maximum=365, default=30)}),
    }


def input_schema(obj, string, uuid, time, nullable, evidence):
    return obj({'schemaVersion': {'const': 'assurance-v1'}, 'organizationId': uuid, 'revision': string(120),
        'collectedAt': time, 'backup': nullable(evidence['SYS-005']), 'mail': nullable(evidence['SYS-007'])})
