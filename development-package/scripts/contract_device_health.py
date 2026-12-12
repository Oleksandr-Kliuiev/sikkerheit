"""Read-only device diagnostics. Never include raw logs, user paths, certificates or hardware identifiers."""
WINDOWS = ['storage_health', 'battery_capacity', 'defender_scan_age', 'update_failures',
           'unexpected_shutdowns', 'automatic_services', 'certificate_expiry', 'windows_backup',
           'clock_offset', 'application_crashes', 'hardware_configuration']
MAC = ['mac_storage_health', 'mac_battery_capacity', 'time_machine', 'mac_applications',
       'mac_update_availability', 'mac_hardware_configuration']


def rows(prefix, start, names):
    return [(f'{prefix}-{i:03}', name, 'P2', 'informational', 'agent', 'device')
            for i, name in enumerate(names, start)]


WIN_CHECKS = rows('WIN', 26, WINDOWS)
MAC_CHECKS = rows('MAC', 11, MAC)
WIN_IDS = [c[0] for c in WIN_CHECKS]
MAC_IDS = [c[0] for c in MAC_CHECKS]


def evidence(obj, integer, enum, boolean, nullable, string, array, safe, time):
    count = integer(0, maximum=1000000)
    storage = obj({'status': enum('healthy', 'warning', 'failed', 'unknown'), 'drives': integer(1, maximum=1024)})
    battery = obj({'present': boolean, 'capacityPercent': nullable(integer(0, maximum=100))})
    backup = obj({'configured': nullable(boolean), 'lastSuccessAt': nullable(time), 'lastFailureAt': nullable(time)})
    def optional(base, extra):
        return obj({**base['properties'], **extra}, base['required'])
    update = optional(obj({'consecutiveFailures': count, 'lastAttemptAt': nullable(time)}),
                      {'lastFailedUpdate': nullable(string(12, pattern=r'^KB[0-9]{5,10}$')), 'sameUpdateFailures': count})
    certificates = optional(obj({'checked': count, 'earliestExpiry': nullable(time)}),
                            {'boundCount': count, 'boundExpiry': nullable(time)})
    time_machine = optional(backup, {'destinations': count, 'withoutSnapshot': count, 'oldestSuccessAt': nullable(time)})
    hardware = obj({'logicalCpus': integer(1, maximum=4096), 'memoryMiB': integer(1, maximum=1073741824),
                    'model': nullable(safe(96))})
    return {
        'WIN-026': storage, 'WIN-027': battery,
        'WIN-028': obj({'enabled': nullable(boolean), 'lastScanAt': nullable(time)}),
        'WIN-029': update,
        'WIN-030': obj({'count': count}),
        'WIN-031': obj({'checked': count, 'stopped': array(enum('Winmgmt', 'EventLog', 'Schedule', 'VeeamEndpointBackupSvc',
                                                              'VeeamBackupSvc', 'VSS', 'W32Time'), 7, unique=True)}),
        'WIN-032': certificates,
        'WIN-033': backup, 'WIN-034': obj({'offsetSeconds': integer(0, maximum=2147483647)}),
        'WIN-035': obj({'count': count, 'topApplication': nullable(safe(80)), 'topCount': count}),
        'WIN-036': hardware, 'MAC-011': storage, 'MAC-012': battery, 'MAC-013': time_machine,
        'MAC-014': obj({'complete': boolean, 'products': array(obj({'name': safe(100),
                 'bundleId': string(160, pattern=r'^[a-zA-Z0-9._-]+$'), 'version': nullable(safe(64))}), 250)}),
        'MAC-015': obj({'lastCheckedAt': nullable(time), 'availableUpdates': nullable(count)}),
        'MAC-016': hardware,
    }


def parameters(obj, integer, string, array):
    def limit(name, value, maximum=365):
        return obj({name: integer(1, maximum=maximum, default=value)})
    targets = array(obj({'bundleId': string(160, pattern=r'^[a-zA-Z0-9._-]+$'),
                         'minimumVersion': string(64, pattern=r'^[0-9]+(?:\.[0-9]+){0,7}$')}), 100, default=[])
    return {
        'WIN-027': limit('minimumPercent', 70, 100), 'MAC-012': limit('minimumPercent', 70, 100),
        'WIN-028': limit('maxDays', 30), 'WIN-029': limit('threshold', 3, 100),
        'WIN-030': limit('threshold', 3, 100), 'WIN-032': limit('warnDays', 14),
        'WIN-033': limit('maxDays', 7), 'MAC-013': limit('maxDays', 7),
        'WIN-034': limit('maxSeconds', 120, 86400), 'WIN-035': limit('threshold', 10, 1000),
        'MAC-014': obj({'minimumVersions': targets}), 'MAC-015': limit('maxDays', 7),
    }


AT = '2026-10-14T08:00:00Z'
STORAGE = {'status': 'healthy', 'drives': 1}
BATTERY = {'present': True, 'capacityPercent': 92}
HARDWARE = {'logicalCpus': 8, 'memoryMiB': 16384, 'model': 'Sample'}
BACKUP = {'configured': True, 'lastSuccessAt': AT, 'lastFailureAt': None}
SYNTHETIC = {
    'WIN-026': STORAGE, 'WIN-027': BATTERY, 'WIN-028': {'enabled': True, 'lastScanAt': AT},
    'WIN-029': {'consecutiveFailures': 0, 'lastAttemptAt': AT}, 'WIN-030': {'count': 0},
    'WIN-031': {'checked': 3, 'stopped': []}, 'WIN-032': {'checked': 0, 'earliestExpiry': None},
    'WIN-033': BACKUP, 'WIN-034': {'offsetSeconds': 1},
    'WIN-035': {'count': 0, 'topApplication': None, 'topCount': 0}, 'WIN-036': HARDWARE,
    'MAC-011': STORAGE, 'MAC-012': BATTERY, 'MAC-013': BACKUP,
    'MAC-014': {'complete': True, 'products': [{'name': 'Example', 'bundleId': 'test.example.app', 'version': '1.2'}]},
    'MAC-015': {'lastCheckedAt': AT, 'availableUpdates': 0}, 'MAC-016': HARDWARE,
}
