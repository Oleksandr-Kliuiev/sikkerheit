"""Read-only pilot extensions; optional members preserve policies issued before these checks."""

WINDOWS_CHECK = ('WIN-024', 'firewall_management_rules', 'P2', 'informational', 'agent', 'device')
MAC_CHECKS = [('MAC-009', 'mac_screen_lock', 'P2', 'informational', 'agent', 'device'),
              ('MAC-010', 'mac_security_update_receipts', 'P2', 'informational', 'agent', 'device')]
IDS = ['WIN-024', 'MAC-009', 'MAC-010']


def evidence(obj, integer, boolean, nullable, enum, string, time):
    return {
        'WIN-024': obj({'scope': enum('active_store'), 'rulesInspected': integer(0, maximum=2000),
                        'broadManagementAllowCount': integer(0, maximum=2000),
                        'unresolvedRuleCount': integer(0, maximum=2000), 'complete': boolean}),
        'MAC-009': obj({'scope': enum('console_user'), 'passwordRequired': nullable(boolean),
                        'passwordDelaySeconds': nullable(integer(0, maximum=2147483647)),
                        'maxDisplayIdleSeconds': nullable(integer(0, maximum=2147483647)),
                        'screenSaverIdleSeconds': nullable(integer(0, maximum=2147483647)),
                        'powerProfilesComplete': boolean}),
        'MAC-010': obj({'configurationVersion': nullable(string(64, pattern=r'^[0-9]+(?:\.[0-9]+)*$')),
                        'configurationInstalledAt': nullable(time),
                        'payloadVersion': nullable(string(64, pattern=r'^[0-9]+(?:\.[0-9]+)*$')),
                        'payloadInstalledAt': nullable(time), 'automaticSecurityUpdatesEnabled': nullable(boolean),
                        'configurationBundleVersion': nullable(string(64, pattern=r'^[0-9]+(?:\.[0-9]+)*$')),
                        'payloadBundleVersion': nullable(string(64, pattern=r'^[0-9]+(?:\.[0-9]+)*$'))},
                       ['configurationVersion', 'configurationInstalledAt', 'payloadVersion', 'payloadInstalledAt',
                        'automaticSecurityUpdatesEnabled']),
    }


def parameters(obj, integer):
    return {'MAC-009': obj({'maxLockSeconds': integer(1, maximum=86400, default=900),
                            'maxPasswordDelaySeconds': integer(0, maximum=86400, default=60)})}


SYNTHETIC = {
    'WIN-024': {'scope': 'active_store', 'rulesInspected': 40, 'broadManagementAllowCount': 0,
                'unresolvedRuleCount': 0, 'complete': True},
    'MAC-009': {'scope': 'console_user', 'passwordRequired': True, 'passwordDelaySeconds': 0,
                'maxDisplayIdleSeconds': 600, 'screenSaverIdleSeconds': None, 'powerProfilesComplete': True},
    'MAC-010': {'configurationVersion': '5300', 'configurationInstalledAt': '2026-10-14T08:00:00Z',
                'payloadVersion': None, 'payloadInstalledAt': None, 'automaticSecurityUpdatesEnabled': True},
}
