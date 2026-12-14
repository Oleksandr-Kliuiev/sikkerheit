"""Compatibility negotiation and bounded read-only operational previews."""
from contract_catalog import AGENT_IDS, CHECK_IDS


def extend(schemas, obj, array, integer, string, enum, nullable, ref, time, uuid, boolean):
    request = schemas['CheckIn']
    request['properties']['configSchemaVersion']['maximum'] = 2147483647
    for key in ('queueDepth', 'bufferBytes', 'droppedBatchCount', 'rejectedBatchCount', 'serviceStarts',
                'workingSetMb', 'cpuSeconds', 'abandonedCollectors'):
        request['properties'][key]['maximum'] = 9223372036854775807
    request['properties']['supportedCheckIds'] = array(string(7, pattern=r'^(WIN|MAC|LIN)-[0-9]{3}$'), 100, unique=True)
    request['allOf'] = [{'if': {'properties': {'configSchemaVersion': {'minimum': 2}}, 'required': ['configSchemaVersion']},
                         'then': {'required': ['supportedCheckIds']},
                         'else': {'not': {'required': ['supportedCheckIds']}}}]
    current = schemas['Configuration']
    current['properties']['configSchemaVersion'] = integer(1, maximum=2)
    current['properties']['activeCheckIds']['minItems'] = 0
    # Descriptive future IDs are not executable active checks. Keep the active enum closed.
    current['properties']['unsupportedCheckIds'] = array(string(7, pattern=r'^(WIN|MAC|LIN)-[0-9]{3}$'), 100, unique=True)
    current['allOf'] = [{'if': {'properties': {'configSchemaVersion': {'const': 2}}},
                         'then': {'required': ['unsupportedCheckIds']},
                         'else': {'not': {'required': ['unsupportedCheckIds']},
                                  'properties': {'activeCheckIds': {'minItems': 1}}}}]
    count = integer(0, maximum=100000)
    counts = obj({key: count for key in ('critical', 'warning', 'unknown', 'pass', 'informational', 'notApplicable', 'inactive')})
    state = enum('critical', 'warning', 'unknown', 'pass', 'informational', 'not_applicable', 'inactive')
    schemas['ImpactTransition'] = obj({'checkId': string(8), 'before': state, 'after': state, 'count': count})
    schemas['PolicyImpact'] = obj({'policyVersion': integer(1), 'ruleVersion': string(40), 'evaluatedAt': time,
        'subjects': integer(0, maximum=5000), 'pairs': count, 'stalePairs': count, 'before': counts, 'after': counts,
        'transitions': array(ref('ImpactTransition'), 4000)})
    schemas['QualityReason'] = obj({'reasonCode': string(80), 'count': count})
    schemas['CheckQuality'] = obj({'checkId': string(8), 'subjects': count, 'collected': count, 'missing': count,
        'unavailable': count, 'stale': count, 'lastObservedAt': nullable(time), 'reasons': array(ref('QualityReason'), 64)})
    schemas['DeviceCompatibility'] = obj({'deviceId': uuid, 'displayName': string(256), 'platform': enum('windows', 'macos', 'linux'),
        'agentVersion': nullable(string(40)), 'configSchemaVersion': nullable(integer(1)), 'lastSeenAt': nullable(time),
        'capabilitiesObservedAt': nullable(time), 'capabilitiesDeclared': boolean,
        'unsupportedCheckIds': array(enum(*AGENT_IDS), len(AGENT_IDS), unique=True)})
    context = obj({'environment': string(256), 'executionContext': string(256), 'evidence': string(100)})
    case = enum('recorded', 'not_recorded')
    schemas['CheckQualification'] = obj({'checkId': string(8), 'source': string(40), 'contexts': array(context, 20),
        'positiveNativeCase': case, 'negativeNativeCase': case, 'missingNativeCase': case})
    schemas['CollectionQuality'] = obj({'asOf': time, 'policyVersion': integer(1), 'checks': array(ref('CheckQuality'), len(CHECK_IDS)),
        'devices': array(ref('DeviceCompatibility'), 5000), 'qualification': array(ref('CheckQualification'), len(CHECK_IDS))})
