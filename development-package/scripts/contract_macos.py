"""macOS evidence and policy definitions; no Windows fields are reused as macOS facts."""


def evidence(obj, integer, enum, boolean, string):
    return {
        'MAC-001': obj({'totalBytes': integer(1), 'freeBytes': integer(0)}),
        'MAC-002': obj({'enabled': boolean}),
        'MAC-003': obj({'enabled': boolean}),
        'MAC-004': obj({'enabled': boolean}),
        'MAC-005': obj({'enabled': boolean}),
        'MAC-006': obj({'automaticCheckEnabled': {'type': ['boolean', 'null']},
                        'automaticDownloadEnabled': {'type': ['boolean', 'null']},
                        'criticalUpdateInstallEnabled': {'type': ['boolean', 'null']}}),
        'MAC-007': obj({'count': integer(0, maximum=100), 'membershipScope': enum('direct_members')}),
        'MAC-008': obj({'productVersion': string(32, pattern=r'^[0-9]+(?:\.[0-9]+){1,2}$'),
                        'buildVersion': string(32, pattern=r'^[A-Za-z0-9.]+$'), 'architecture': enum('arm64', 'x64')}),
    }


def parameters(obj, integer, boolean):
    return {'MAC-001': obj({'warnFreeBytes': integer(0, default=10737418240),
                             'criticalFreeBytes': integer(0, default=2147483648)}),
            **{cid: obj({'required': {**boolean, 'default': True}})
               for cid in ['MAC-002', 'MAC-003', 'MAC-004', 'MAC-005']}}


def with_defaults(cid, schema):
    if not cid.startswith('MAC-'):
        return schema

    def value(node):
        if 'default' in node:
            return node['default']
        return {k: value(v) for k, v in node.get('properties', {}).items()
                if k in node.get('required', []) or 'default' in v}
    return {**schema, 'default': value(schema)}


SYNTHETIC = {
    'MAC-001': {'totalBytes': 256000000000, 'freeBytes': 18000000000},
    **{cid: {'enabled': True} for cid in ['MAC-002', 'MAC-003', 'MAC-004', 'MAC-005']},
    'MAC-006': {'automaticCheckEnabled': True, 'automaticDownloadEnabled': None, 'criticalUpdateInstallEnabled': True},
    'MAC-007': {'count': 1, 'membershipScope': 'direct_members'},
    'MAC-008': {'productVersion': '26.0.1', 'buildVersion': '25A362', 'architecture': 'arm64'},
}
