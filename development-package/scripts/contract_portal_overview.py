"""Overview across customers (0.3.3): weekly summary, reports of one week, the progress of a collection run, the coverage
counts of the customer list and the last reopening of a finding."""
from contract_catalog import GRAPH_MODULES, LANGUAGES

# ISO week key YYYY-Www, as report files and the portal name weeks.
WEEK_PATTERN = r'^[0-9]{4}-W(0[1-9]|[1-4][0-9]|5[0-3])$'
SUMMARY_WEEKS = 26
SUMMARY_DEFAULT_WEEKS = 8
PROGRESS_PHASES = ['collecting', 'assessing']
RUN_RESULTS = ['completed', 'partial', 'failed']


def week_key(string):
    return string(8, 8, pattern=WEEK_PATTERN)


# Month key YYYY-MM, as monthly reports name their period.
MONTH_PATTERN = r'^[0-9]{4}-(0[1-9]|1[0-2])$'


def month_key(string):
    return string(7, 7, pattern=MONTH_PATTERN)


def extend(schemas, obj, array, integer, number, string, enum, nullable, ref, time, boolean):
    count = integer(0)
    finding = schemas['Finding']['properties']
    schemas['VerifiedFindingEvent'] = obj({'id': finding['id'], 'organizationId': finding['organizationId'],
                                          'findingId': finding['id'], 'checkId': finding['checkId'],
                                          'subject': string(1024), 'occurredAt': time})
    schemas['VerifiedFindingEventPage'] = obj({'items': array(ref('VerifiedFindingEvent'), 100),
                                              'nextCursor': nullable(string(2048))})
    schemas['Device']['properties']['latestScanRequest'] = {'oneOf': [ref('ScanRequest'), {'type': 'null'}]}
    schemas['ScanRequest']['properties']['createdAt'] = time
    schemas['FindingWeek'] = obj({
        'week': {**week_key(string), 'description': 'ISO-неделя; у каждого клиента — в его timezone.'},
        'complete': {**boolean, 'description': 'Неделя закончилась у всех учтённых клиентов.'},
        'opened': {**count, 'description': 'Первые открытия (opened с source_change). Возвраты учитываются отдельно.'},
        'verified': {**count, 'description': 'Один раз на отклонение, если последнее изменение состояния в неделе — resolved с source_change.'},
        'openedOther': {**count, 'description': 'opened и reopened с rule_change или policy_change.'},
        'closedOther': {**count, 'description': (
            'Закрытия без засчитывания как исправление: resolved с rule_change, policy_change или '
            'applicability_change, policy_changed и subject_retired.')}})
    schemas['FindingWeeklySummary'] = {
        **obj({'generatedAt': time, 'weeks': array(ref('FindingWeek'), SUMMARY_WEEKS, 1)}),
        'description': 'Суммы недель по активным клиентам, по порядку, последняя — текущая; только числа '
                       '(05, «Сводка недель по всем клиентам»).'}
    schemas['ReportPeriodSummary'] = {
        **obj({'newFindings': {**count, 'description': 'С v21 только первые открытия по данным проверок. До v21 месяц включал fromCheckChanges, повторные открытия считались новыми.'},
               'fromCheckChanges': {**count, 'description': 'Открыты из-за изменения проверок в периоде и остались открыты.'},
               'confirmedFixes': count, 'otherClosures': count,
               'devices': {**count, 'description': 'Компьютеры с агентом в снимке, включая не ответившие.'},
               'freshDevices': count,
               'ateraPcs': {**nullable(count), 'description': 'Все ПК в инвентаризации Atera. null при отсутствии данных.'},
               'missingAgents': {**nullable(count), 'description': 'ПК без подтверждённого агента из списка Atera.'},
               'noAnswers': boolean, 'cloudMissing': boolean, 'm365AssessmentDisabled': boolean, 'unknownBackups': count,
               'partialFrom': {**nullable(string(10, 10, pattern=r'^\d{4}-\d{2}-\d{2}$')), 'description': (
                   'Первая дата наблюдений в часовом поясе клиента, если наблюдение началось в середине месяца.')}}),
        'description': 'Сводка по правилам документа v18, включая ограничения данных на конец периода.'}
    schemas['ReportPeriodSummary']['properties'].update({
        'returnedFindings': {**count, 'description': 'С v21 число разных отклонений, повторно открытых по данным проверок.'},
        'unconfirmedOpen': {**count, 'description': 'Открытые отклонения без свежего отрицательного результата на конец периода.'},
        'unconfirmedCritical': {**count, 'description': 'Сколько из них критические.'}})
    schemas['ReportSummary'] = {
        **obj({'openCritical': count, 'openWarning': count, 'opened': count, 'verified': count,
               'coverageAt': nullable(number(0, 1)), 'compliance': nullable(number(0, 1)),
               'freshPairs': {**nullable(count), 'description': (
                   'Числитель coverageAt на конец периода: пары со свежим pass или fail из снимка. null — сводка записана '
                   'до появления поля; записанная сводка не пересчитывается.')},
               'requiredPairs': {**nullable(count), 'description': (
                   'Знаменатель coverageAt на конец периода: все обязательные применимые пары снимка; null — как у '
                   'freshPairs.')},
               'unavailable': {**count, 'description': 'Пары раздела «Недоступные данные» на конец периода.'},
               'lastRunState': {**nullable(enum(*RUN_RESULTS)), 'description': (
                   'Последний завершённый запуск сбора M365 до конца периода; null — запуска не было.')}}),
        'description': 'Числа сводки HTML-отчёта из его снимка (05, «Отчёт и покрытие»).'}
    schemas['ReportSummary']['properties']['period'] = ref('ReportPeriodSummary')
    report = schemas['Report']
    report['properties']['summary'] = {
        'oneOf': [ref('ReportSummary'), {'type': 'null'}],
        'description': 'Записывается из снимка вместе с переходом в ready; null у queued и failed и у отчёта ready, '
                       'сформированного до появления поля: неизменяемую строку не переписывают.'}
    report['required'].append('summary')
    report['allOf'] = [{'if': {'properties': {'state': {'const': 'ready'}}, 'required': ['state']},
                        'else': {'properties': {'summary': {'type': 'null'}}}}]
    schemas['OrganizationWeekReports'] = {
        **obj({'organization': ref('Organization'), 'periodStart': time, 'periodEnd': time,
               'reports': array(ref('Report'), len(LANGUAGES))}),
        'description': 'Границы недели в timezone клиента — те, что принимает createReport; reports — отчёты этой '
                       'недели, по одному на язык, новые первыми.'}
    schemas['OrganizationWeekReportsPage'] = obj({'items': array(ref('OrganizationWeekReports'), 100),
                                                  'nextCursor': nullable(string(2048))})
    schemas['CollectionRunProgress'] = {
        **obj({'phase': enum(*PROGRESS_PHASES),
               'module': {**nullable(enum(*GRAPH_MODULES)), 'description': 'Модуль, который читается сейчас.'},
               'modulesTotal': integer(1, maximum=len(GRAPH_MODULES))}),
        'allOf': [{'if': {'properties': {'phase': {'const': 'collecting'}}, 'required': ['phase']},
                   'then': {'properties': {'module': {'type': 'string'}}},
                   'else': {'properties': {'module': {'type': 'null'}}}}],
        'description': 'collecting — чтение модулей Graph; assessing — модули прочитаны, идёт оценка и запись итога.'}
    run = schemas['CollectionRun']
    run['properties']['progress'] = {
        'oneOf': [ref('CollectionRunProgress'), {'type': 'null'}],
        'description': 'Ход запуска; только в running (05, «Подключение M365 и сбор»).'}
    run['required'].append('progress')
    run['properties']['capabilities']['description'] = (
        'В running — модули, завершённые к этому моменту, каждый один раз; в итоговом состоянии — итог запуска, а у '
        'отменённого и закрытого как зависший — модули, завершённые до этого.')
    run['allOf'] = [{'if': {'properties': {'state': {'const': 'running'}}, 'required': ['state']},
                     'else': {'properties': {'progress': {'type': 'null'}}}}]
    # The counts behind coverageAt; required, the service always sends them.
    schemas['OrganizationOverview']['properties'].update({
        'freshPairs': {**count, 'description': (
            'Числитель coverageAt: обязательные применимые пары активных субъектов со свежим pass или fail на момент '
            'запроса; устаревший ответ, unknown и пара без данных сюда не входят. Сервис передаёт поле всегда.')},
        'requiredPairs': {**count, 'description': (
            'Знаменатель coverageAt: все обязательные применимые пары активных субъектов на момент запроса; 0 — пар нет, '
            'и coverageAt равен null. Оба числа даёт та же функция, что строку отчёта о парах со свежим ответом '
            '(05, «Отчёт и покрытие»). Сервис передаёт поле всегда.')}})
    schemas['OrganizationOverview']['required'].extend(['freshPairs', 'requiredPairs'])
    finding = schemas['Finding']
    finding['properties']['reopenedAt'] = {**nullable(time), 'description': (
        'Время последнего события reopened этой проблемы; null — повторных открытий в журнале событий нет. openedAt '
        'повторное открытие не меняет. Последнее открытие открытой проблемы хранится всегда, у закрытой проблемы '
        'событие старше срока хранения finding_event может быть удалено (04, «Сроки хранения»).')}
    finding['required'].append('reopenedAt')
