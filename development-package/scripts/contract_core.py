"""The core of the service: 18 controls in four areas. A control is one question to a client and may cover a Windows and a
Mac check. Everything else in the catalog is off in a new policy and is enabled per client with a reason (03, 05)."""

CORE_AREAS = ['accounts', 'pcs', 'data', 'visibility']
# control slug: (area, checks of the control)
CORE_CONTROLS = {
    'mfa-required': ('accounts', ['M365-003']),
    'mfa-users': ('accounts', ['M365-001']),
    'mfa-admins': ('accounts', ['M365-002']),
    'legacy-auth': ('accounts', ['M365-004']),
    'global-admins': ('accounts', ['M365-005']),
    'app-consent': ('accounts', ['M365-006']),
    'disk-encryption': ('pcs', ['WIN-002', 'MAC-002']),
    'antivirus': ('pcs', ['WIN-003']),
    'av-updates': ('pcs', ['WIN-004']),
    'firewall': ('pcs', ['WIN-005', 'MAC-003']),
    'os-supported': ('pcs', ['SYS-002']),
    'os-updates': ('pcs', ['SYS-003']),
    'local-admins': ('pcs', ['WIN-008', 'MAC-007']),
    'exploited-software': ('pcs', ['WIN-016']),
    'backup': ('data', ['SYS-005']),
    'restore-test': ('data', ['SYS-006']),
    'agent-coverage': ('visibility', ['SYS-004']),
    'fresh-data': ('visibility', ['SYS-001']),
}
CORE_CHECK_IDS = [cid for _, ids in CORE_CONTROLS.values() for cid in ids]
# Data the core is judged on, active with it and never a decision of a technician: WIN-011 (edition for WIN-002, build for
# SYS-002 and SYS-003), WIN-015 (programs for WIN-016), MAC-008 (required whenever a macOS check is active).
CORE_PREREQUISITES = ['WIN-011', 'WIN-015', 'MAC-008']
# Same kind of check, but no core control runs on Linux: LIN-010 is active only together with a Linux check.
DATA_PREREQUISITES = CORE_PREREQUISITES + ['LIN-010']
ENABLED_REASON_MAX = 200
