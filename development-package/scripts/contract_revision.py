"""Half-yearly security revision of a customer: draft, technician checklist, carried recommendations, stored metrics (0.3.3)."""
CHECKLIST_KEYS = ['network', 'wifi', 'nas', 'ups', 'servers', 'vpn', 'ad_review', 'm365_review', 'restore_test',
                  'response_plan', 'segmentation', 'server_room', 'm365_backup']
CHECKLIST_STATES = ['ok', 'attention', 'not_checked', 'not_applicable']
DEVICE_KINDS = ['switch', 'router', 'firewall', 'wifi', 'nas', 'ups', 'server', 'vpn', 'other']
DEVICE_ACTIONS = ['checked', 'updated', 'not_updated', 'not_possible']
RECOMMENDATION_STATES = ['open', 'in_progress', 'done', 'dropped']
# Checks whose pass/fail/unknown counts at period end are kept with a final revision (decision 6).
METRIC_CHECKS = ['SYS-003', 'SYS-002', 'WIN-002', 'WIN-003', 'WIN-008', 'M365-001', 'M365-003', 'M365-007', 'DNS-002',
                 'SYS-004', 'SYS-005', 'SYS-006', 'SYS-010']
NUMBER = r'^[1-9][0-9]{0,2}-[0-9]{4}$'


def extend(schemas, obj, array, integer, string, enum, nullable, ref, time, uuid, boolean, safe_text):
    count = integer(0, maximum=1000000)
    schemas['RevisionChecklistItem'] = obj({'key': enum(*CHECKLIST_KEYS), 'status': enum(*CHECKLIST_STATES),
                                            'note': nullable(safe_text(1000))})
    schemas['RevisionDevice'] = obj({'kind': enum(*DEVICE_KINDS), 'name': safe_text(120), 'model': nullable(safe_text(120)),
                                     'version': nullable(safe_text(120)), 'action': enum(*DEVICE_ACTIONS),
                                     'note': nullable(safe_text(500))})
    schemas['RevisionRecommendation'] = obj({'id': uuid, 'text': safe_text(500), 'status': enum(*RECOMMENDATION_STATES),
                                             'createdInRevisionId': uuid, 'updatedAt': time})
    schemas['RevisionRecommendationInput'] = obj({'id': nullable(uuid), 'text': safe_text(500),
                                                  'status': enum(*RECOMMENDATION_STATES)})
    # informational: required in responses, the service always sends it (manual previous metrics: false).
    schemas['RevisionMetric'] = {**obj({'checkId': enum(*METRIC_CHECKS), 'pass': count, 'fail': count, 'unknown': count,
                                        'manual': boolean, 'informational': {**boolean, 'description': (
                                            'Политика клиента на конец периода только показывает проверку (informational, '
                                            'без оценки). Счёт не меняется: её пары остаются в unknown. У черновика — по '
                                            'политике на periodEnd, у финальной ревизии — из снимка финализации (снимок без '
                                            'списка informational-проверок даёт false); у manual всегда false. Сервис '
                                            'передаёт поле всегда.')}},
                                       ['checkId', 'pass', 'fail', 'unknown', 'manual', 'informational']),
        'description': 'Пары проверки на конец периода: pass, fail и unknown (нет свежих или полных данных) отдельно. '
                       'unknown никогда не входит в pass. manual — число прошлой ревизии, внесённое техником.'}
    schemas['RevisionMetricInput'] = obj({'checkId': enum(*METRIC_CHECKS), 'pass': count, 'fail': count, 'unknown': count})
    schemas['RevisionPerformer'] = obj({'id': uuid, 'name': nullable(safe_text(200))})
    common = {
        'periodEnd': time, 'performerIds': array(uuid, 10, 1, unique=True),
        'work': array(safe_text(300), 30), 'checklist': array(ref('RevisionChecklistItem'), len(CHECKLIST_KEYS)),
        'devices': array(ref('RevisionDevice'), 100),
    }
    schemas['RevisionCreate'] = {**obj({'periodStart': nullable(time), 'periodEnd': time,
                                        'performerIds': array(uuid, 10, 1, unique=True)}),
        'description': 'periodStart обязателен только для первой ревизии клиента; у следующих он равен концу прошлой '
                       'финальной ревизии и задаётся сервером (иначе 422). Одновременно — один черновик (иначе 409).'}
    schemas['RevisionUpdate'] = {**obj({**common, 'recommendations': array(ref('RevisionRecommendationInput'), 100),
                                        'previousMetrics': array(ref('RevisionMetricInput'), len(METRIC_CHECKS))}),
        'description': 'Полная замена черновика. Каждая открытая рекомендация организации должна прийти со своим id, '
                       'иначе 422: рекомендация не исчезает молча. previousMetrics принимаются только для первой ревизии. '
                       'Показатели этой ревизии считает сервер.'}
    schemas['RevisionBackups'] = {**obj({'total': count, 'ok': count, 'failed': count, 'unknown': count,
                                         'lastRestoreTestAt': nullable(time)}),
        'description': 'Задания бэкапа из expectedWorkloadIds SYS-005 на periodEnd с оценкой задания по правилу SYS-005 '
                       '(как снимок отчёта v8); старые или неполные данные — unknown.'}
    schemas['RevisionDirectory'] = {**obj({'observedAt': time, 'complete': boolean, 'inactiveDays': integer(30, maximum=365),
                                           'users': count, 'staleUsers': count, 'computers': count, 'staleComputers': count,
                                           'admins': count}),
        'description': 'Количества из последних документов каталога AD (SYS-011/SYS-012), без имён. users и computers — '
                       'включённые учётные записи.'}
    schemas['Revision'] = obj({
        'id': uuid, 'number': string(8, pattern=NUMBER), 'state': enum('draft', 'final'), 'periodStart': time, **common,
        'performers': array(ref('RevisionPerformer'), 10), 'recommendations': array(ref('RevisionRecommendation'), 200),
        'metrics': array(ref('RevisionMetric'), len(METRIC_CHECKS)),
        'previousMetrics': array(ref('RevisionMetric'), len(METRIC_CHECKS)),
        'previousNumber': nullable(string(8, pattern=NUMBER)),
        'backups': {'oneOf': [ref('RevisionBackups'), {'type': 'null'}]},
        'directory': {'oneOf': [ref('RevisionDirectory'), {'type': 'null'}]},
        'createdAt': time, 'createdBy': uuid, 'finalizedAt': nullable(time), 'finalizedBy': nullable(uuid),
        'revision': integer(1)})
    schemas['RevisionSummary'] = obj({'id': uuid, 'number': string(8, pattern=NUMBER), 'state': enum('draft', 'final'),
                                      'periodStart': time, 'periodEnd': time, 'finalizedAt': nullable(time)})
    schemas['RevisionSummaryPage'] = obj({'items': array(ref('RevisionSummary'), 100), 'nextCursor': nullable(string(2048))})


def paths(operation, org_path, org, page, pathparam, if_match, add_etag, read_roles, work_roles):
    item = org_path + '/revisions/{revisionId}'
    rid = [pathparam('revisionId')]
    return {
        org_path + '/revisions': {
            'get': operation('listRevisions', 'Ревизии клиента', 'P1', 'portal', 200, 'RevisionSummaryPage',
                             roles=read_roles, parameters=org + page),
            'post': operation('createRevision', 'Новый черновик ревизии', 'P1', 'portal_mutation', 201, 'Revision',
                              'RevisionCreate', work_roles, org, description=(
                                  'Номер N-ГГГГ: порядковый в году окончания периода в timezone организации. '
                                  'Рекомендации прошлых ревизий в статусах open и in_progress переносятся в черновик.'))},
        item: {
            'get': add_etag(operation('getRevision', 'Ревизия с показателями', 'P1', 'portal', 200, 'Revision',
                                      roles=read_roles, parameters=org + rid, description=(
                                          'У черновика показатели считаются на periodEnd при каждом чтении; у финальной '
                                          'ревизии — сохранённые при финализации.'))),
            'put': add_etag(operation('updateRevision', 'Сохранить черновик ревизии', 'P1', 'portal_mutation', 200,
                                      'Revision', 'RevisionUpdate', work_roles, org + rid + [if_match], description=(
                                          'Финальная ревизия не меняется: 409 workflow_transition_forbidden.')))},
        item + '/finalize': {'post': add_etag(operation(
            'finalizeRevision', 'Финализация ревизии', 'P1', 'portal_mutation', 200, 'Revision',
            roles=work_roles, parameters=org + rid + [if_match], description=(
                'Считает и сохраняет показатели на periodEnd и делает ревизию неизменяемой; periodEnd не позже текущего '
                'времени. Числа хранятся, пока клиент на обслуживании, и удаляются только с данными организации.')))},
    }
