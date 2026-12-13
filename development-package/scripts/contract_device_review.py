"""Operational device review, kept separate from policy assessment and reports."""


def extend(schemas, obj, array, integer, string, enum, nullable, time, uuid, boolean):
    software_item = obj({'name': string(160), 'installedVersion': nullable(string(80)),
        'targetVersion': nullable(string(64)), 'architecture': string(20), 'scope': string(80),
        'status': enum('outdated', 'current', 'newer_than_catalog', 'unknown'), 'reason': nullable(string(80))})
    software = obj({'status': string(80), 'observedAt': nullable(time), 'catalogFetchedAt': nullable(time),
        'inventoryComplete': nullable(boolean), 'otherProducts': integer(0), 'products': array(software_item, 2000)})
    patches = obj({'status': enum('none_reported', 'updates_reported', 'unknown'), 'sourceAt': nullable(time),
        'rawCount': nullable(integer(0)), 'groups': array(obj({'kind': string(80), 'count': integer(0),
            'names': array(string(512), 10)}), 6), 'rebootRequired': nullable(boolean), 'rebootObservedAt': nullable(time)})
    history = obj({'family': enum('XProtectPlistConfigData', 'XProtectPayloads'),
        'version': string(64, pattern=r'^[0-9]+(?:\.[0-9]+)*$'), 'installedAt': time})
    schemas['AteraSecurityInstall'] = history
    patch_schema = schemas['AteraPatchInventory']
    patch_schema['properties'].update({'securityHistory': nullable(array(history, 2)),
                                      'securityHistoryError': nullable(string(80))})
    # The embedded copy is intentionally separate in the old schema generator.
    schemas['AteraInventoryDevice']['properties']['patches'] = nullable(patch_schema)
    schemas['Device']['properties']['atera'] = {**nullable(schemas['AteraInventoryDevice']),
        'description': schemas['Device']['properties']['atera']['description']}
    xprotect = obj({'status': string(80), 'observedAt': nullable(time),
        **{name: nullable(string(64)) for name in ('configurationReceiptVersion', 'payloadReceiptVersion',
            'configurationBundleVersion', 'payloadBundleVersion')},
        'automaticUpdatesEnabled': nullable(boolean), 'historySourceAt': nullable(time),
        'history': nullable(array(history, 2)), 'historyError': nullable(string(80)),
        'currentProtectionConfirmed': {'type': 'boolean', 'const': False}})
    schemas['DeviceCheckReview'] = obj({'deviceId': uuid, 'informationalOnly': {'type': 'boolean', 'const': True},
        'software': nullable(software), 'updates': patches, 'xProtect': nullable(xprotect)})
    change = obj({'at': time, 'kind': string(64), 'item': nullable(string(160)),
                  'before': nullable(string(160)), 'after': nullable(string(160))})
    disk = obj({'totalBytes': integer(1), 'freeBytes': integer(), 'changeBytes': nullable(integer(-2**63)),
                'samples': integer(1, maximum=90), 'since': time, 'estimatedDays': nullable(integer(1, maximum=365))})
    app = obj({'name': string(100), 'bundleId': string(160), 'installed': nullable(string(64)),
               'minimum': nullable(string(64)), 'status': enum('unknown', 'unrated', 'meets', 'outdated')})
    schemas['DeviceCheckReview']['properties']['diagnostics'] = nullable(obj({
        'asOf': time, 'since': time, 'stale': boolean, 'scans': integer(1, maximum=90),
        'totalChanges': integer(), 'changes': array(change, 60), 'disk': nullable(disk),
        'readings': array(obj({'key': string(96), 'value': string(256)}), 64),
        'applications': array(app, 250), 'applicationsComplete': nullable(boolean)}))

    # Optional additions preserve old check-in payloads and historical device responses.
    review = schemas['DeviceCheckReview']['properties']['diagnostics']['properties']
    review['correlations'] = array(obj({'at': time, 'name': string(160), 'before': string(80),
                                      'after': string(80), 'additionalCrashes': integer(1)}), 10)
    count = integer()
    signal = obj({'kind': enum('disk', 'battery', 'crashes', 'shutdowns'), 'since': time,
                  'before': count, 'after': count, 'days': nullable(integer(1, maximum=365))})
    failure = obj({'checkId': string(7), 'reasons': array(string(80), 100),
        'attempts': count, 'failures': count, 'consecutiveFailures': count, 'lastCollectedAt': nullable(time)})
    schemas['Device']['properties']['latestCollection'] = obj({
        'completedAt': time, 'agentVersion': schemas['Device']['properties']['agentVersion'],
        'policyVersion': integer(1), 'expected': count, 'reported': count, 'missingChecks': array(string(7), 100),
        'matchesRequest': boolean, 'errors': array(failure, 100), 'currentPolicyVersion': integer(1),
        'unsupportedChecks': nullable(array(string(7), 100)), 'capabilitiesAt': nullable(time),
    })
    schemas['Device']['properties']['timeoutHistory'] = array(obj({
        'checkId': string(7), 'attempts': integer(1), 'timeouts': integer(1), 'collected': count,
        'consecutiveTimeouts': count, 'lastAttemptAt': time, 'lastTimeoutAt': time, 'lastCollectedAt': nullable(time),
        'lastTimeoutVersion': schemas['Device']['properties']['agentVersion'],
        'lastCollectedVersion': schemas['Device']['properties']['agentVersion'],
        'latest': enum('timeout', 'collected', 'unavailable'),
    }), 100)
    schemas['Device']['properties']['health'] = nullable(obj({
        'checkedInAt': nullable(time), 'version': nullable(string(64)), 'previousVersion': nullable(string(64)),
        'versionSince': nullable(time), 'verifiedAt': nullable(time), 'supportedScanAt': nullable(time),
        'queueDepth': nullable(count), 'memoryMiB': nullable(count), 'cpuSeconds': nullable(count),
        'cpuPercent': nullable(integer(0, maximum=100)), 'resourceAlert': nullable(enum('memory', 'cpu', 'both')),
        'starts': count, 'dropped': count, 'rejected': count, 'abandoned': count, 'configRejected': boolean,
        'lastCrashAt': nullable(time), 'missingChecks': array(string(7), 100),
        'timeouts': array(string(7), 100), 'measuredAt': nullable(time), 'signals': array(signal, 4),
    }))
