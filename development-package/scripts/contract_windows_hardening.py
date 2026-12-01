"""Native Windows x64 credential protection facts; configured LSA policy never proves runtime PPL."""
CHECKS = [('WIN-025', 'credential_process_protection', 'P2', 'informational', 'agent', 'device')]
IDS = [row[0] for row in CHECKS]


def evidence(obj, nullable, enum, boolean):
    return {'WIN-025': obj({'scope': enum('machine'),
        'lsaProtectionMode': enum('disabled', 'uefi_lock', 'without_uefi_lock', 'not_configured', 'unknown'),
        'lsaProtectionRunning': nullable(boolean), 'wdigestUseLogonCredential': nullable(boolean)})}


def parameters(obj, boolean):
    return {'WIN-025': obj({'requireLsaProtection': {**boolean, 'default': True},
                           'requireWdigestDisabled': {**boolean, 'default': True}})}


SYNTHETIC = {'WIN-025': {'scope': 'machine', 'lsaProtectionMode': 'uefi_lock',
                        'lsaProtectionRunning': True, 'wdigestUseLogonCredential': False}}
