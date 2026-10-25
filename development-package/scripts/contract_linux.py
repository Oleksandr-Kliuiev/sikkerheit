"""Linux v2 checks: closed evidence, explicit scope and no Windows semantics."""

CHECKS = [
    ('LIN-001', 'linux_root_disk_space', 'P2', 'assessed', 'agent', 'device'),
    ('LIN-002', 'linux_root_encryption', 'P2', 'assessed', 'agent', 'device'),
    ('LIN-003', 'linux_firewall_management', 'P2', 'informational', 'agent', 'device'),
    ('LIN-004', 'linux_ssh_settings', 'P2', 'informational', 'agent', 'device'),
    ('LIN-005', 'linux_automatic_updates', 'P2', 'informational', 'agent', 'device'),
    ('LIN-006', 'linux_security_modules', 'P2', 'informational', 'agent', 'device'),
    ('LIN-007', 'linux_secure_boot', 'P2', 'assessed', 'agent', 'device'),
    ('LIN-008', 'linux_time_sync', 'P2', 'assessed', 'agent', 'device'),
    ('LIN-009', 'linux_kernel_hardening', 'P2', 'informational', 'agent', 'device'),
    ('LIN-010', 'linux_os_inventory', 'P2', 'informational', 'agent', 'device'),
    ('LIN-011', 'linux_privileged_groups', 'P2', 'informational', 'agent', 'device'),
    ('LIN-012', 'linux_audit_persistence', 'P2', 'informational', 'agent', 'device'),
]
IDS = [c[0] for c in CHECKS]
INFORMATIONAL = [c[0] for c in CHECKS if c[3] == 'informational']


def evidence(obj, integer, enum, boolean, nullable, string):
    return {
        'LIN-001': obj({'totalBytes': integer(1), 'freeBytes': integer(0)}),
        'LIN-002': obj({'enabled': boolean, 'coverage': enum('root_volume_only'),
                        'technology': enum('luks', 'dm_crypt', 'none')}),
        'LIN-003': obj({'ufwEnabled': nullable(boolean), 'firewalldRunning': nullable(boolean),
                        'coverage': enum('managed_services_only')}),
        'LIN-004': obj({'permitRootLogin': enum('yes', 'no', 'prohibit-password', 'forced-commands-only'),
                        'passwordAuthentication': boolean, 'publicKeyAuthentication': boolean,
                        'permitEmptyPasswords': boolean, 'maxAuthenticationTries': integer(1, maximum=100),
                        'coverage': enum('global_defaults_only')}),
        'LIN-005': obj({'periodicEnabled': nullable(boolean),
                        'updatePackageListsDays': nullable(integer(0, maximum=365)),
                        'unattendedUpgradeDays': nullable(integer(0, maximum=365)),
                        'upgradeTimerActive': nullable(boolean), 'upgradeTimerEnabled': nullable(boolean)}),
        'LIN-006': obj({'apparmorEnabled': nullable(boolean),
                        'apparmorEnforcingProfiles': nullable(integer(0, maximum=100000)),
                        'selinuxMode': enum('enforcing', 'permissive', 'disabled', 'unknown')}),
        'LIN-007': obj({'enabled': boolean, 'source': enum('efi_variable')}),
        'LIN-008': obj({'enabled': boolean, 'source': enum('timedatectl_ntp_synchronized')}),
        'LIN-009': obj({'kernelPointerRestriction': nullable(integer(0, maximum=2)),
                        'dmesgRestricted': nullable(boolean), 'ptraceScope': nullable(integer(0, maximum=3)),
                        'protectedHardlinks': nullable(boolean), 'protectedSymlinks': nullable(boolean)}),
        'LIN-010': obj({'distributionId': string(32, pattern=r'^[a-z0-9][a-z0-9._-]*$'),
                        'versionId': string(32, pattern=r'^[A-Za-z0-9.+_~-]+$'),
                        'kernelRelease': string(64, pattern=r'^[A-Za-z0-9.+_~-]+$'),
                        'architecture': enum('x64', 'arm64')}),
        'LIN-011': obj({'count': integer(0, maximum=1000), 'membershipScope': enum('direct_sudo_wheel_members'),
                        'sudoGroupPresent': boolean, 'wheelGroupPresent': boolean}),
        'LIN-012': obj({'auditdRunning': nullable(boolean),
                        'journalStorage': enum('persistent', 'volatile', 'auto', 'none', 'unknown'),
                        'persistentJournalDirectory': boolean, 'coverage': enum('service_configuration')}),
    }


def parameters(obj, integer, boolean):
    return {cid: obj({'warnFreeBytes': integer(0, default=10737418240),
                     'criticalFreeBytes': integer(0, default=2147483648)}) if cid == 'LIN-001'
            else obj({'required': {**boolean, 'default': True}}) if cid in ('LIN-002', 'LIN-007', 'LIN-008')
            else obj({}) for cid in IDS}


SYNTHETIC = {
    'LIN-001': {'totalBytes': 256000000000, 'freeBytes': 18000000000},
    'LIN-002': {'enabled': True, 'coverage': 'root_volume_only', 'technology': 'luks'},
    'LIN-003': {'ufwEnabled': True, 'firewalldRunning': None, 'coverage': 'managed_services_only'},
    'LIN-004': {'permitRootLogin': 'prohibit-password', 'passwordAuthentication': False,
                'publicKeyAuthentication': True, 'permitEmptyPasswords': False, 'maxAuthenticationTries': 6,
                'coverage': 'global_defaults_only'},
    'LIN-005': {'periodicEnabled': True, 'updatePackageListsDays': 1, 'unattendedUpgradeDays': 1,
                'upgradeTimerActive': True, 'upgradeTimerEnabled': True},
    'LIN-006': {'apparmorEnabled': True, 'apparmorEnforcingProfiles': 10, 'selinuxMode': 'disabled'},
    'LIN-007': {'enabled': True, 'source': 'efi_variable'},
    'LIN-008': {'enabled': True, 'source': 'timedatectl_ntp_synchronized'},
    'LIN-009': {'kernelPointerRestriction': 2, 'dmesgRestricted': True, 'ptraceScope': 1,
                'protectedHardlinks': True, 'protectedSymlinks': True},
    'LIN-010': {'distributionId': 'ubuntu', 'versionId': '24.04', 'kernelRelease': '6.8.0-generic', 'architecture': 'x64'},
    'LIN-011': {'count': 1, 'membershipScope': 'direct_sudo_wheel_members', 'sudoGroupPresent': True, 'wheelGroupPresent': False},
    'LIN-012': {'auditdRunning': None, 'journalStorage': 'auto', 'persistentJournalDirectory': True, 'coverage': 'service_configuration'},
}
