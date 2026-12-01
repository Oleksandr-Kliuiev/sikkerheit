"""Security expansion: closed facts, opt-in checks and portable assessment parameters."""
CLOUD_CHECKS = [
    ('M365-008', 'intune_device_compliance', 'P1', 'informational', 'graph', 'tenant'),
    ('M365-009', 'defender_endpoint_health', 'P1', 'informational', 'graph', 'tenant'),
    ('M365-010', 'secure_score', 'P1', 'informational', 'graph', 'tenant'),
]
WINDOWS_CHECKS = [(f'WIN-{i:03}', name, 'P2', 'informational', 'agent', 'device') for i, name in [
    (15, 'software_inventory'), (16, 'software_version_risk'), (17, 'defender_hardening'),
    (18, 'local_login_policy'), (19, 'audit_policy'), (20, 'local_account_hygiene'),
    (21, 'windows_laps'), (22, 'virtualization_security'), (23, 'legacy_services'),
]]
CLOUD_IDS = [c[0] for c in CLOUD_CHECKS]
WINDOWS_IDS = [c[0] for c in WINDOWS_CHECKS]
MODULES = ['intune_devices', 'defender_endpoint', 'secure_score']
OPTIONAL_PERMISSIONS = {'intune_devices': ['DeviceManagementManagedDevices.Read.All'],
                        'secure_score': ['SecurityEvents.Read.All'],
                        'defender_endpoint': ['Machine.Read.All']}


def evidence(obj, integer, enum, boolean, nullable, string, array, time):
    software = obj({'name': string(160), 'publisher': string(160), 'version': string(80),
                    'architecture': enum('x64', 'x86', 'arm64', 'unknown'),
                    'scope': enum('machine', 'loaded_user')})
    return {
        'WIN-015': obj({'products': array(software, 500), 'complete': boolean,
                        'scope': enum('machine_and_loaded_users')}),
        'WIN-016': obj({'inventoryCheckId': {'const': 'WIN-015'}}),
        'WIN-017': obj({**{k: nullable(boolean) for k in ['tamperProtected', 'cloudProtection',
                        'blockAtFirstSeen', 'puaProtection']}, 'exclusionCount': nullable(integer(0)),
                        'asrRules': array(obj({'id': string(36, pattern=r'^[a-f0-9-]{36}$'),
                                              'action': enum('block', 'audit', 'disabled', 'warn', 'unknown')}), 100)}),
        'WIN-018': obj({'inactivitySeconds': nullable(integer(0)), 'uacEnabled': nullable(boolean),
                        'minimumPasswordLength': nullable(integer(0)), 'lockoutThreshold': nullable(integer(0)),
                        'scope': enum('machine_and_local_accounts')}),
        'WIN-019': obj({'subcategories': array(obj({'id': string(36, pattern=r'^[a-f0-9-]{36}$'),
                         'success': boolean, 'failure': boolean}), 100), 'complete': boolean}),
        'WIN-020': obj({'accounts': array(obj({'sid': string(184, pattern=r'^S-1-\d+(-\d+)+$'),
                         'disabled': nullable(boolean), 'passwordRequired': nullable(boolean),
                         'passwordExpires': nullable(boolean)}), 200), 'complete': boolean}),
        'WIN-021': obj({'policySource': enum('csp', 'gpo', 'local', 'legacy', 'none'),
                        'backupDirectory': nullable(integer(0, maximum=2)),
                        'passwordAgeDays': nullable(integer(1, maximum=365)),
                        'lastBackupAt': nullable(time), 'backupEventId': nullable({'type': 'integer', 'enum': [10018, 10029]})}),
        'WIN-022': obj({'vbsRunning': nullable(boolean), 'hvciRunning': nullable(boolean),
                        'credentialGuardRunning': nullable(boolean)}),
        'WIN-023': obj({'smb1ClientEnabled': nullable(boolean), 'services': array(obj({
            'name': enum('RemoteRegistry', 'TlntSvr', 'SNMP'), 'installed': boolean,
            'running': nullable(boolean), 'startMode': enum('auto', 'manual', 'disabled', 'absent', 'unknown')}), 3)}),
    }


def cloud_evidence(obj, integer, enum, boolean, nullable, string, array, time):
    identity = {'id': string(80), 'entraDeviceId': nullable(string(36, pattern=r'^[a-fA-F0-9-]{36}$')),
                'lastSeenAt': nullable(time)}
    return {
        'M365-008': obj({'complete': boolean, 'devices': array(obj({**identity,
            'complianceState': enum('compliant', 'noncompliant', 'inGracePeriod', 'unknown', 'conflict',
                                    'error', 'configManager', 'notApplicable'),
            'encrypted': nullable(boolean)}), 2000)}),
        'M365-009': obj({'complete': boolean, 'devices': array(obj({**identity,
            'health': enum('active', 'inactive', 'impaired', 'unknown'),
            'risk': enum('none', 'low', 'medium', 'high', 'unknown'),
            'onboarded': nullable(boolean)}), 2000)}),
        'M365-010': obj({'createdAt': time, 'currentScore': {'type': 'number', 'minimum': 0},
                         'maxScore': {'type': 'number', 'minimum': 0}}),
    }


def parameters(obj, integer, boolean, string, array, enum, nullable, time):
    kev = obj({'sourceUrl': {'const': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'},
        'catalogVersion': string(10, pattern=r'^[0-9]{4}\.[0-9]{2}\.[0-9]{2}$'),
        'dateReleased': time, 'retrievedAt': time, 'sha256': string(64, pattern=r'^[a-f0-9]{64}$'),
        'entries': array(obj({'id': string(32, pattern=r'^CVE-[0-9]{4}-[0-9]{4,19}$'),
            'dateAdded': {'type': 'string', 'format': 'date'},
            'ransomwareCampaignUse': enum('known', 'unknown'), 'forensicTriage': enum('yes', 'no', 'unknown')}), 500)})
    product = obj({'name': string(160), 'publisher': string(160),
        'architecture': enum('x64', 'x86', 'arm64', 'any'), 'latestVersion': nullable(string(80)),
        'cpe': nullable(string(512)), 'advisoriesComplete': boolean,
        'advisories': array(obj({'id': string(32, pattern=r'^CVE-[0-9]{4}-[0-9]{4,}$'),
            'startIncluding': nullable(string(80)), 'startExcluding': nullable(string(80)),
            'endIncluding': nullable(string(80)), 'endExcluding': nullable(string(80)),
            'exactVersion': nullable(string(80))}), 500)})
    return {
        'WIN-016': obj({'catalog': {**nullable(obj({'revision': string(80), 'publishedAt': time,
            'products': array(product, 100), 'kev': nullable(kev)}, ['revision', 'publishedAt', 'products'])), 'default': None}, 'maxCatalogAgeDays': integer(1, maximum=30, default=7)},
            ['catalog', 'maxCatalogAgeDays']),
        'WIN-017': obj({**{k: {**boolean, 'default': True} for k in ['requireTamperProtection',
            'requireCloudProtection', 'requireBlockAtFirstSeen', 'requirePuaProtection']},
            'maxExclusions': integer(0, maximum=1000, default=0),
            'requiredAsrRuleIds': array(string(36, pattern=r'^[a-f0-9-]{36}$'), 100, unique=True, default=[])}),
        'WIN-018': obj({'maxInactivitySeconds': integer(60, maximum=86400, default=900),
            'minimumPasswordLength': integer(1, maximum=128, default=14),
            'maxLockoutThreshold': integer(1, maximum=100, default=10),
            'requireUac': {**boolean, 'default': True}}),
        'WIN-019': obj({'requiredSuccessIds': array(string(36), 100, unique=True,
            default=['0cce9215-69ae-11d9-bed3-505054503030']),
            'requiredFailureIds': array(string(36), 100, unique=True,
            default=['0cce9215-69ae-11d9-bed3-505054503030'])}),
        'WIN-020': obj({'allowGuest': {**boolean, 'default': False},
            'requirePasswords': {**boolean, 'default': True}}),
        'WIN-021': obj({'maxBackupAgeDays': integer(1, maximum=365, default=35),
            'maxPasswordAgeDays': integer(1, maximum=365, default=30)}),
        'WIN-022': obj({'requireVbs': {**boolean, 'default': True},
            'requireHvci': {**boolean, 'default': True}, 'requireCredentialGuard': {**boolean, 'default': False}}),
        'WIN-023': obj({'disabledServices': array(enum('RemoteRegistry', 'TlntSvr', 'SNMP'), 3, unique=True,
            default=['RemoteRegistry', 'TlntSvr', 'SNMP']), 'requireSmb1ClientDisabled': {**boolean, 'default': True}}),
        'M365-008': obj({'maxSyncAgeHours': integer(1, maximum=720, default=72),
            'requireEncryption': {**boolean, 'default': True}}),
        'M365-009': obj({'maxSeenAgeHours': integer(1, maximum=720, default=72),
            'expectedEntraDeviceIds': array(string(36, pattern=r'^[a-fA-F0-9-]{36}$'), 2000, unique=True, default=[]),
            'failOnMediumRisk': {**boolean, 'default': True}}),
        'M365-010': obj({'minimumPercent': integer(0, maximum=100, default=70),
            'maxScoreAgeHours': integer(1, maximum=720, default=72)}),
    }


SYNTHETIC = {
    'WIN-015': {'products': [], 'complete': True, 'scope': 'machine_and_loaded_users'},
    'WIN-016': {'inventoryCheckId': 'WIN-015'},
    'WIN-017': {'tamperProtected': True, 'cloudProtection': True, 'blockAtFirstSeen': True,
                'puaProtection': True, 'exclusionCount': 0, 'asrRules': []},
    'WIN-018': {'inactivitySeconds': 900, 'uacEnabled': True, 'minimumPasswordLength': 14,
                'lockoutThreshold': 10, 'scope': 'machine_and_local_accounts'},
    'WIN-019': {'subcategories': [{'id': '0cce9215-69ae-11d9-bed3-505054503030',
                                 'success': True, 'failure': True}], 'complete': True},
    'WIN-020': {'accounts': [], 'complete': True},
    'WIN-021': {'policySource': 'gpo', 'backupDirectory': 2, 'passwordAgeDays': 30,
                'lastBackupAt': '2026-10-14T06:00:00Z', 'backupEventId': 10029},
    'WIN-022': {'vbsRunning': True, 'hvciRunning': True, 'credentialGuardRunning': False},
    'WIN-023': {'smb1ClientEnabled': False, 'services': [
        {'name': name, 'installed': False, 'running': None, 'startMode': 'absent'}
        for name in ['RemoteRegistry', 'TlntSvr', 'SNMP']]},
}
CLOUD_SYNTHETIC = {
    'M365-008': {'complete': True, 'devices': []},
    'M365-009': {'complete': True, 'devices': []},
    'M365-010': {'createdAt': '2026-10-14T06:00:00Z', 'currentScore': 70, 'maxScore': 100},
}
