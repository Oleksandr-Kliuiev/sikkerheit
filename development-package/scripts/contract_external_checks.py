"""Closed operator intake for independent, explicitly authorized external assets."""


def extend(schemas, obj, array, integer, string, enum, nullable, ref, time, uuid, boolean):
    digest = string(64, pattern='^[0-9a-f]{64}$')
    rules = string(71, pattern='^sha256:[0-9a-f]{64}$')
    check_ref = string(128, pattern='^[a-z][a-z0-9_.:-]*$')
    version = string(80, pattern='^[A-Za-z0-9.+-]+$')
    adapters = ['checkdmarc', 'testssl', 'ssh-audit', 'nuclei']
    services = enum('http', 'https', 'tls', 'smtp_starttls', 'imap_starttls', 'ssh')
    target = obj({'kind': enum('domain', 'service'), 'host': string(253),
                  'service': nullable(services), 'port': nullable(integer(1, maximum=65535))})
    target['allOf'] = [{'if': {'properties': {'kind': {'const': 'domain'}}},
                        'then': {'properties': {'service': {'type': 'null'}, 'port': {'type': 'null'}}},
                        'else': {'properties': {'service': services, 'port': integer(1, maximum=65535)}}}]
    facts = {
        'checkdmarc': dns_facts(obj, integer, boolean, nullable, enum),
        'testssl': {
            'certificate_chain': obj({'trusted': nullable(boolean)}),
            'certificate_hostname': obj({'matches': nullable(boolean)}),
            'certificate_expiry': obj({'notAfter': nullable(time)}),
            'tls_protocols': obj({key: nullable(boolean) for key in ['tls10', 'tls11', 'tls12', 'tls13']}),
            'tls_ciphers': obj({'weakCipherCount': nullable(integer(0, maximum=10000))}),
        },
        'ssh-audit': {'ssh_algorithms': obj({'weakAlgorithmCount': nullable(integer(0, maximum=1000)),
                                             'hostKeyMinimumBits': nullable(integer(0, maximum=32768))})},
        'nuclei': {'*': obj({'matched': nullable(boolean),
                             'evidenceKind': nullable(enum('content', 'protocol', 'version', 'response'))})},
    }
    _extend(schemas, obj, array, integer, string, enum, nullable, ref, time, uuid, boolean,
            digest, rules, check_ref, version, adapters, target, facts)


def dns_facts(obj, integer, boolean, nullable, enum):
    return {
            'spf': obj({'recordPresent': nullable(boolean), 'valid': nullable(boolean),
                        'lookupCount': nullable(integer(0, maximum=100)),
                        'allAction': nullable(enum('pass', 'fail', 'softfail', 'neutral')),
                        'authorization': nullable(obj({'complete': boolean,
                            'ipv4PassPrefixMinimum': nullable(integer(0, maximum=32)),
                            'ipv6PassPrefixMinimum': nullable(integer(0, maximum=128))}))},
                       ['recordPresent', 'valid', 'lookupCount', 'allAction']),
            'dmarc': obj({'recordPresent': nullable(boolean), 'valid': nullable(boolean),
                          'policy': nullable(enum('none', 'quarantine', 'reject')),
                          'subdomainPolicy': nullable(enum('none', 'quarantine', 'reject')),
                          'legacyPercentage': {'oneOf': [
                              obj({'valid': {'type': 'boolean', 'const': True}, 'value': integer(0, maximum=100)}),
                              obj({'valid': {'type': 'boolean', 'const': False}, 'value': {'type': 'null'}}),
                              {'type': 'null'}]}},
                         ['recordPresent', 'valid', 'policy', 'subdomainPolicy']),
            'dnssec': obj({'validated': nullable(boolean)}),
            'mta_sts': obj({'policyPresent': nullable(boolean), 'valid': nullable(boolean),
                            'mode': nullable(enum('none', 'testing', 'enforce'))}),
            'tls_reporting': obj({'recordPresent': nullable(boolean), 'valid': nullable(boolean)}),
    }


def _extend(schemas, obj, array, integer, string, enum, nullable, ref, time, uuid, boolean,
            digest, rules, check_ref, version, adapters, target, facts):
    profile = {'adapter': enum(*adapters), 'toolVersion': version, 'toolSha256': digest,
               'rulesRevision': rules, 'checks': array(check_ref, 256, 1, unique=True)}
    profile_rules = [{'if': {'properties': {'adapter': {'const': adapter}}},
                      'then': {'properties': {'checks': array(enum(*checks), len(checks), 1, unique=True)}}}
                     for adapter, checks in facts.items() if adapter != 'nuclei']
    schemas.update({
        'ExternalTarget': target,
        'ExternalAssetCreate': obj({'idempotencyKey': uuid, 'target': ref('ExternalTarget')}),
        'ExternalAsset': obj({'id': uuid, 'target': ref('ExternalTarget'), 'revision': integer(1),
                              'status': enum('active', 'retired'), 'createdAt': time, 'updatedAt': time}),
        'ExternalProfileCreate': {**obj({'idempotencyKey': uuid, **profile}), 'allOf': profile_rules},
        'ExternalProfile': {**obj({'id': uuid, 'revision': integer(1), **profile}), 'allOf': profile_rules},
        'ExternalScopeCreate': obj({'idempotencyKey': uuid, 'assetId': uuid, 'assetRevision': integer(1),
                                    'profileId': uuid, 'profileRevision': integer(1), 'authorizedFrom': time,
                                    'expiresAt': time, 'authorityReference': string(128,
                                        pattern='^[A-Za-z0-9][A-Za-z0-9_.:-]*$')}),
        'ExternalScope': obj({'id': uuid, 'revision': integer(1), 'assetId': uuid, 'assetRevision': integer(1),
                              'profileId': uuid, 'profileRevision': integer(1), 'authorizedFrom': time,
                              'expiresAt': time, 'authorityReference': string(128), 'revokedAt': nullable(time),
                              'quarantinedAt': nullable(time)}),
        'ExternalRunCreate': obj({'id': uuid, 'scopeId': uuid, 'scopeRevision': integer(1)}),
        'ExternalScheduleCreate': obj({'idempotencyKey': uuid, 'scopeId': uuid, 'scopeRevision': integer(1),
                                       'cadence': enum('daily', 'weekly'), 'firstDueAt': time}),
        'ExternalSchedule': obj({'id': uuid, 'scopeId': uuid, 'scopeRevision': integer(1),
            'cadence': enum('daily', 'weekly'), 'firstDueAt': time, 'nextDueAt': time, 'createdAt': time,
            'createdBy': uuid, 'disabledAt': nullable(time), 'quarantinedAt': nullable(time),
            'lastDueAt': nullable(time), 'lastRunId': nullable(uuid),
            'lastOutcome': nullable(enum('queued', 'missed_window', 'approval_removed', 'execution_budget', 'execution_active', 'scope_inactive'))}),
        'ExternalScheduleSlotAuditDetails': {
            **obj({'dueAt': time, 'nextDueAt': time, 'skippedPeriods': integer(0), 'runId': nullable(uuid),
                   'outcome': enum('queued', 'missed_window', 'approval_removed', 'execution_budget', 'execution_active', 'scope_inactive')}),
            'allOf': [{'if': {'properties': {'outcome': {'const': 'queued'}}},
                       'then': {'properties': {'runId': uuid}}, 'else': {'properties': {'runId': {'type': 'null'}}}}]},
        'ExternalRun': obj({'id': uuid, 'scopeId': uuid, 'scopeRevision': integer(1), 'createdAt': time,
                            'executionMode': enum('operator', 'managed'),
                            'state': enum('awaiting_report', 'queued', 'running', 'completed', 'partial', 'failed', 'cancelled'),
                            'completedAt': nullable(time), 'receivedAt': nullable(time),
                            'sourceKind': nullable(enum('operator_provided', 'managed_runner')),
                            'reportSha256': nullable(digest)}),
        'ExternalCoverage': obj({**{key: integer(0, maximum=256) for key in
                                     ['expected', 'executed', 'skipped', 'unsupported', 'errored']}, 'complete': boolean}),
        'ExternalImportReceipt': obj({'runId': uuid, 'digest': digest, 'sourceKind': enum('operator_provided'),
                                      'state': enum('completed', 'partial', 'failed', 'cancelled'),
                                      'coverage': ref('ExternalCoverage'), 'replayed': boolean}),
        'ExternalManagedProfile': obj({'adapter': enum('checkdmarc', 'testssl', 'ssh-audit', 'nuclei'), 'runnerId': string(64,pattern='^[a-z][a-z0-9_.-]*$'),
                                       'imageId': rules, 'approvalSha256': digest, **{k:v for k,v in profile.items() if k!='adapter'}}),
        'ExternalManagedCapabilities': obj({'enabled': boolean,'profiles': array(ref('ExternalManagedProfile'),16)}),
        'ExternalExecution': obj({'runId': uuid,'runnerId': string(64),'imageId': rules,'approvalSha256': digest,
            'state': enum('queued','running','completed','partial','failed','cancelled'),
            'jobId': nullable(uuid),'leaseToken': nullable(integer(1)), 'startedAt': nullable(time),'deadlineAt': nullable(time),
            'finishedAt': nullable(time),'reasonCode': nullable(enum('scope_inactive','organization_inactive','approval_removed',
                'execution_budget','execution_deadline','normalizer_failed','cancelled')),
            'dnsRequests': integer(0,maximum=256),'policyRequests': integer(0,maximum=1),'normalizations': integer(0,maximum=32),
            'cancelRequestedAt': nullable(time),'cancelRequestedBy': nullable(uuid)}),
    })
    for entity in ['ExternalAsset', 'ExternalProfile', 'ExternalScope', 'ExternalRun', 'ExternalSchedule']:
        schemas[entity + 'Page'] = obj({'items': array(ref(entity), 100), 'nextCursor': nullable(string(2048))})
    branches = []
    for adapter, checks in facts.items():
        entries = []
        for check_id, shape in checks.items():
            check_id_schema = check_ref if check_id == '*' else {'const': check_id, 'type': 'string'}
            entries.append(obj({'checkId': check_id_schema, 'status': enum('observed'),
                                'reasonCode': {'type': 'null'}, 'facts': shape}))
            for status, reasons in [('skipped', ['cancelled', 'not_executed', 'scope_expired']),
                                     ('unsupported', ['unsupported']),
                                     ('error', ['permission_denied', 'timeout', 'network_error', 'tool_error'])]:
                entries.append(obj({'checkId': check_id_schema, 'status': enum(status),
                                    'reasonCode': enum(*reasons), 'facts': {'type': 'null'}}))
        branches.append(obj({'schemaVersion': enum('sikkerheit-external-result-v1'),
                             'organizationId': uuid, 'runId': uuid, 'assetId': uuid, 'scopeRevision': integer(1),
                             'profileRevision': integer(1), 'adapter': enum(adapter), 'toolVersion': version,
                             'toolSha256': digest, 'rulesRevision': rules, 'startedAt': time, 'completedAt': time,
                             'state': enum('completed', 'partial', 'failed', 'cancelled'),
                             'checks': array({'oneOf': entries}, 256, 1)}))
    schemas['ExternalReport'] = {'oneOf': branches, 'description': (
        'Не более 1 MiB UTF-8. Дубликаты JSON keys запрещены; exact expected set, времена и immutable '
        'binding проверяются intake. Только минимизированные факты; сырой scanner output не принимается.')}


def paths(operation, org_path, org, page, pathparam, if_match, read_roles, admin_roles, work_roles):
    base = org_path + '/external-checks'

    def op(name, summary, method, output, request=None, extra=None, admin=False, code=200):
        return operation(name, summary, 'P2', 'portal' if method == 'get' else 'portal_mutation',
                         code, output, request, admin_roles if admin else read_roles if method == 'get' else work_roles,
                         org + (extra or []))

    asset = [pathparam('assetId')]
    profile = [pathparam('profileId'), pathparam('revision', {'type': 'integer', 'minimum': 1})]
    scope = [pathparam('scopeId'), pathparam('revision', {'type': 'integer', 'minimum': 1})]
    run = [pathparam('runId')]
    return {
        base + '/schedules': {
            'get': op('listExternalSchedules', 'Расписания внешних проверок', 'get', 'ExternalSchedulePage', extra=page),
            'post': op('createExternalSchedule', 'Явно включить регулярную внешнюю проверку', 'post',
                       'ExternalSchedule', 'ExternalScheduleCreate', admin=True, code=201)},
        base + '/schedules/{scheduleId}': {
            'get': op('getExternalSchedule', 'Состояние расписания', 'get', 'ExternalSchedule', extra=[pathparam('scheduleId')])},
        base + '/schedules/{scheduleId}/disable': {
            'post': op('disableExternalSchedule', 'Отключить будущие регулярные запуски', 'post', 'ExternalSchedule',
                       extra=[pathparam('scheduleId')], admin=True)},
        base + '/managed-profiles': {
            'get': op('getExternalManagedProfiles','Одобренные сервером профили','get','ExternalManagedCapabilities')},
        base + '/managed-runs': {
            'post': op('createExternalManagedRun','Поставить одобренную внешнюю проверку в очередь','post','ExternalRun','ExternalRunCreate',code=201)},
        base + '/assets': {
            'get': op('listExternalAssets', 'Внешние объекты клиента', 'get', 'ExternalAssetPage', extra=page),
            'post': op('createExternalAsset', 'Добавить внешний объект', 'post', 'ExternalAsset',
                       'ExternalAssetCreate', admin=True, code=201)},
        base + '/assets/{assetId}': {
            'get': op('getExternalAsset', 'Внешний объект', 'get', 'ExternalAsset', extra=asset)},
        base + '/assets/{assetId}/retire': {
            'post': op('retireExternalAsset', 'Вывести внешний объект', 'post', 'ExternalAsset',
                       extra=asset + [if_match], admin=True)},
        base + '/profiles': {
            'get': op('listExternalProfiles', 'Профили клиента', 'get', 'ExternalProfilePage', extra=page + [
                {'name': 'adapter', 'in': 'query', 'schema': {'type': 'string',
                 'enum': ['checkdmarc', 'testssl', 'ssh-audit', 'nuclei']}}]),
            'post': op('createExternalProfile', 'Зафиксировать профиль operator intake', 'post', 'ExternalProfile',
                       'ExternalProfileCreate', admin=True, code=201)},
        base + '/profiles/{profileId}/revisions/{revision}': {
            'get': op('getExternalProfile', 'Неизменяемый профиль', 'get', 'ExternalProfile', extra=profile)},
        base + '/scopes': {
            'get': op('listExternalScopes', 'Разрешения клиента', 'get', 'ExternalScopePage', extra=page + [
                {'name': 'assetId', 'in': 'query', 'schema': org[0]['schema']}]),
            'post': op('createExternalScope', 'Зафиксировать разрешение проверки', 'post', 'ExternalScope',
                       'ExternalScopeCreate', admin=True, code=201)},
        base + '/scopes/{scopeId}/revisions/{revision}': {
            'get': op('getExternalScope', 'Разрешение проверки', 'get', 'ExternalScope', extra=scope)},
        base + '/scopes/{scopeId}/revisions/{revision}/revoke': {
            'post': op('revokeExternalScope', 'Отозвать разрешение проверки', 'post', 'ExternalScope', extra=scope, admin=True)},
        base + '/runs': {
            'get': op('listExternalRuns', 'Запуски клиента', 'get', 'ExternalRunPage', extra=page + [
                {'name': 'scopeId', 'in': 'query', 'schema': org[0]['schema']}]),
            'post': op('createExternalRun', 'Зарегистрировать ожидаемый operator report', 'post', 'ExternalRun',
                       'ExternalRunCreate', code=201)},
        base + '/runs/{runId}': {
            'get': op('getExternalRun', 'Состояние и происхождение результата', 'get', 'ExternalRun', extra=run)},
        base + '/runs/{runId}/operator-report': {
            'post': op('importExternalOperatorReport', 'Принять минимизированные operator facts', 'post',
                       'ExternalImportReceipt', 'ExternalReport', extra=run)},
        base + '/runs/{runId}/execution': {
            'get': op('getExternalExecution','Состояние исполнения и лимиты','get','ExternalExecution',extra=run)},
        base + '/runs/{runId}/cancel': {
            'post': op('cancelExternalRun','Запросить отмену внешнего запуска','post','ExternalExecution',extra=run)},
    }
