"""Agent enrollment and check-in requests. Loaded after the shared schema primitives."""


def schemas():
    from contract_schemas import (AGENT_IDS, B64_32, BOOL, CAPABILITY_STATUSES, FINGERPRINT, GRAPH_MODULES,
                                  NONCE, SIGNATURE, TIME_UTC, UUID, VERSION, array, enum, integer, nullable, obj, ref, safe_text, string)
    capability = obj({'module': enum(*GRAPH_MODULES), 'status': enum(*CAPABILITY_STATUSES)})
    return {
        'Capability': capability,
        'ChallengeRequest': {
            **obj({'purpose': enum('enroll', 'session'), 'deviceId': nullable(UUID)}, ['purpose']),
            'allOf': [{'if': {'properties': {'purpose': {'const': 'session'}}, 'required': ['purpose']},
                       'then': {'required': ['deviceId'], 'properties': {'deviceId': UUID}},
                       'else': {'not': {'required': ['deviceId']}}}]},
        'Challenge': obj({'nonce': NONCE, 'expiresAt': TIME_UTC}),
        'PublicKeyJwk': obj({'kty': {'const': 'EC'}, 'crv': {'const': 'P-256'}, 'x': B64_32, 'y': B64_32}),
        'EnrollmentRequest': {
            **obj({'registrationRequestId': UUID, 'installationId': UUID, 'displayName': safe_text(120),
                   'machineFingerprint': FINGERPRINT, 'publicKey': ref('PublicKeyJwk'),
                   'platform': enum('windows', 'macos', 'linux'), 'keyProtection': enum('tpm', 'software'), 'nonce': NONCE, 'signature': SIGNATURE,
                   'previousKeySignature': SIGNATURE}, ['registrationRequestId', 'installationId', 'displayName',
                                                        'machineFingerprint', 'publicKey', 'keyProtection', 'nonce',
                                                        'signature']),
            'description': 'signature — подпись ключом publicKey строки "sikkerheit-enroll-v1\\n<nonce>\\n'
                           '<registrationRequestId>\\n<installationId>\\n<machineFingerprint>\\n<keyProtection>\\n'
                           '<JWK thumbprint RFC 7638>" в UTF-8. previousKeySignature — подпись той же строки текущим '
                           'ключом устройства на сервере, когда агент меняет ключ, который у него ещё есть; без неё '
                           'замена ключа идёт через разбор конфликта идентичности. keyProtection — заявление агента, '
                           'для решений доверия не используется; platform=macos меняет prefix на sikkerheit-macos-enroll-v1.'},
        'Enrollment': obj({'deviceId': UUID, 'enrolledAt': TIME_UTC, 'reenrolled': BOOL}),
        'PendingRegistrationRequest': obj({'registrationRequestId': UUID, 'installationId': UUID,
            'displayName': safe_text(120), 'machineFingerprint': FINGERPRINT, 'publicKey': ref('PublicKeyJwk'),
            'platform': {'const': 'windows'}, 'keyProtection': enum('tpm', 'software'),
            'nonce': NONCE, 'signature': SIGNATURE},
            ['registrationRequestId', 'installationId', 'displayName', 'machineFingerprint',
             'publicKey', 'keyProtection', 'nonce', 'signature']),
        'PendingRegistration': obj({'requestId': UUID, 'expiresAt': TIME_UTC}),
        'PendingClaimRequest': obj({'signature': SIGNATURE}),
        'PendingClaim': obj({'status': enum('pending', 'claimed'), 'deviceId': UUID}, ['status']),
        'PendingApprovalRequest': obj({'verificationCode': {'type': 'string', 'pattern': '^[0-9a-f]{8}-[A-Za-z0-9_-]{16}$'}}),
        'PendingRegistrationSummary': obj({'requestId': UUID, 'displayName': safe_text(120),
            'keyProtection': enum('tpm', 'software'), 'createdAt': TIME_UTC, 'expiresAt': TIME_UTC}),
        'PendingRegistrationList': obj({'items': array(ref('PendingRegistrationSummary'), 100, 0),
                                        'nextCursor': nullable(string(2048))}),
        'SessionRequest': {
            **obj({'deviceId': UUID, 'nonce': NONCE, 'signature': SIGNATURE}),
            'description': 'signature — подпись ключом устройства строки "sikkerheit-session-v1\\n<nonce>\\n'
                           '<deviceId>" в UTF-8.'},
        'AgentSession': obj({'accessToken': B64_32, 'expiresAt': TIME_UTC}),
        'CheckIn': obj({'observedAt': TIME_UTC, 'agentVersion': VERSION, 'configSchemaVersion': integer(1),
                        'machineFingerprint': FINGERPRINT, 'reportedDisplayName': safe_text(120),
                        'queueDepth': integer(), 'bufferBytes': integer(), 'droppedBatchCount': integer(),
                        'rejectedBatchCount': integer(), 'configRejected': BOOL, 'serviceStarts': integer(),
                        'lastCrashAt': nullable(TIME_UTC), 'workingSetMb': integer(), 'cpuSeconds': integer(),
                        'abandonedCollectors': integer()}),
        'Configuration': obj({
            'configSchemaVersion': integer(1, description='Версия схемы, которую агент указал в CheckIn.'),
            'policyVersion': integer(1),
            'activeCheckIds': array({'type': 'string', 'enum': AGENT_IDS}, len(AGENT_IDS), 1, unique=True),
            'scanIntervalHours': integer(1, maximum=168), 'checkInIntervalHours': integer(1, maximum=24),
            'scanJitterMinutes': integer(0, maximum=60), 'maxBatchBytes': integer(1, maximum=262144),
            'maxBufferBytes': integer(1, maximum=104857600), 'maxBufferDays': integer(1, maximum=30),
            'lastAcceptedSequence': integer(0), 'lastAcceptedCompletedAt': nullable(TIME_UTC),
            'minimumAgentVersion': VERSION, 'pendingScanRequestId': nullable(UUID), 'serverTime': TIME_UTC}),
        'ScanReceipt': obj({'scanId': UUID, 'sequence': integer(1), 'acceptedAt': TIME_UTC, 'duplicate': BOOL,
                            'clockInconsistent': BOOL}),
    }
