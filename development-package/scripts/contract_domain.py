"""Independent domain controls. Identity is the external asset UUID, never an M365 tenant."""
from contract_external_checks import dns_facts

CHECKS = [(f'DNS-{n:03}', name, 'P2', 'informational', 'server', 'domain') for n, name in [
    (1, 'domain_spf_policy'), (2, 'domain_dmarc_policy'), (3, 'domain_mta_sts'),
    (4, 'domain_tls_reporting'), (5, 'domain_dnssec')]]
IDS = [row[0] for row in CHECKS]
SOURCE_CHECKS = dict(zip(IDS, ['spf', 'dmarc', 'mta_sts', 'tls_reporting', 'dnssec']))


def evidence(obj, string, integer, boolean, nullable, enum, time, uuid):
    facts = dns_facts(obj, integer, boolean, nullable, enum)
    return {control: obj({
        'assetId': uuid, 'assetRevision': integer(1), 'runId': uuid, 'scopeId': uuid,
        'scopeRevision': integer(1), 'profileId': uuid, 'profileRevision': integer(1),
        'toolVersion': string(80), 'toolSha256': string(64, pattern='^[0-9a-f]{64}$'),
        'rulesRevision': string(71, pattern='^sha256:[0-9a-f]{64}$'),
        'sourceBinding': string(64, pattern='^[0-9a-f]{64}$'),
        'sourceKind': nullable(enum('managed_runner', 'operator_provided')),
        'runCreatedAt': time, 'observedAt': time, 'receivedAt': nullable(time),
        'runState': enum('completed', 'partial', 'failed', 'cancelled'),
        'checkStatus': enum('observed', 'skipped', 'unsupported', 'error', 'failed', 'cancelled'),
        'checkReason': nullable(enum('cancelled', 'not_executed', 'scope_expired', 'unsupported',
                                     'permission_denied', 'timeout', 'network_error', 'tool_error')),
        'dkimStatus': enum('not_checked'), 'facts': nullable(facts[source]),
    }) for control, source in SOURCE_CHECKS.items()}


def parameters(obj, integer, boolean):
    return {
        'DNS-001': obj({'requireHardFail': {**boolean, 'default': True},
                        'minimumIpv4PrefixLength': integer(1, maximum=32, default=8),
                        'minimumIpv6PrefixLength': integer(1, maximum=128, default=32)}),
        'DNS-002': obj({'requireReject': {**boolean, 'default': False},
                        'minimumLegacyPercentage': integer(1, maximum=100, default=100)}),
    }


def with_defaults(cid, schema):
    if cid in IDS:
        schema['default'] = {'assessmentMode': 'informational', 'freshnessWindowHours': 72,
            'parameters': {key: value['default'] for key, value in schema['properties']['parameters']['properties'].items()}}
    return schema
