"""Qualified external service controls; source identity is a stable external asset UUID."""

CHECKS = [(cid, name, 'P2', 'informational', 'server', 'service') for cid, name in [
    ('TLS-001', 'service_certificate_trust'), ('TLS-002', 'service_certificate_hostname'),
    ('TLS-003', 'service_certificate_expiry'), ('TLS-004', 'service_tls_protocols'),
    ('TLS-005', 'service_tested_ciphers'), ('SSH-001', 'service_ssh_algorithms'),
    ('WEB-001', 'service_directory_index'), ('WEB-002', 'service_git_head'),
    ('WEB-003', 'service_registry_catalog')]]
IDS = [row[0] for row in CHECKS]
SOURCE_CHECKS = dict(zip(IDS, ['certificate_chain', 'certificate_hostname', 'certificate_expiry',
    'tls_protocols', 'tls_ciphers', 'ssh_algorithms', 'sikkerheit-directory-index',
    'sikkerheit-git-head', 'sikkerheit-docker-catalog']))


def evidence(obj, string, integer, boolean, nullable, enum, time, uuid, array):
    shapes = {
        'TLS-001': obj({'trusted': nullable(boolean)}),
        'TLS-002': obj({'matches': nullable(boolean)}),
        'TLS-003': obj({'notAfter': nullable(time)}),
        'TLS-004': obj({key: nullable(boolean) for key in ('tls10', 'tls11', 'tls12', 'tls13')}),
        'TLS-005': obj({'weakCipherCount': nullable(integer(0, maximum=10000))}),
        'SSH-001': obj({'weakAlgorithmCount': nullable(integer(0, maximum=1000)),
                        'hostKeyMinimumBits': nullable(integer(0, maximum=32768))}),
    }
    shapes.update({cid: obj({'matched': nullable(boolean),
                            'evidenceKind': nullable(enum('content', 'protocol', 'version', 'response'))})
                   for cid in IDS if cid.startswith('WEB-')})
    return {cid: obj({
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
        'limitations': array(enum('positive_only', 'gost_engine_unsupported', 'client_simulation_not_run'), 3, unique=True),
        'facts': nullable(shapes[cid]),
    }) for cid in IDS}


def parameters(obj, integer):
    return {'TLS-003': obj({'minimumValidityDays': integer(0, maximum=365, default=14)})}


def with_defaults(cid, schema):
    if cid in IDS:
        schema['default'] = {'assessmentMode': 'informational', 'freshnessWindowHours': 72,
            'parameters': {key: value['default'] for key, value in schema['properties']['parameters']['properties'].items()}}
    return schema
