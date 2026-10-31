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
