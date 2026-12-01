"""Composition of weekly and monthly reports: the block catalog, stored named templates, a draft preview that stores nothing and
corrected versions of a ready report (05 «Состав отчёта»). The half-year revision keeps its fixed layout."""
from contract_catalog import (ADMIN_ROLES, REPORT_ALWAYS_BLOCKS, REPORT_BLOCK_IDS, REPORT_BLOCK_OPTIONS, REPORT_BLOCKS,
                              REPORT_DEFAULT_BLOCKS, REPORT_KINDS)

COMMENT_MAX = 1000
TEMPLATE_NAME_MAX = 80
TEMPLATE_DESCRIPTION_MAX = 500
PREVIEW_TOKEN_MAX = 8000
FREE_TEXT = r'^[^\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069<>]*$'
OPTION_VALUES = {option: values for options in REPORT_BLOCK_OPTIONS.values() for option, values in options.items()}


def extend(schemas, obj, array, integer, string, enum, nullable, ref, time, uuid, boolean, safe_text):
    block_id = enum(*REPORT_BLOCK_IDS)
    max_blocks = max(len(blocks) for blocks in REPORT_BLOCKS.values())
    options = obj({option: enum(*values) for option, values in OPTION_VALUES.items()}, [])
    schemas['ReportCompositionBlock'] = {
        **obj({'id': block_id, 'options': {**options, 'description': (
            'Варианты объёма блока: weeks у trend, groups у done, which у open, size у appendix; иначе 422 validation_failed.')}},
              ['id']),
        'description': 'Один включённый блок отчёта в порядке показа. Обложка не входит в состав и показывается всегда.'}
    schemas['ReportComposition'] = {
        **obj({'blocks': array(ref('ReportCompositionBlock'), max_blocks, 1),
               'comment': {**nullable(string(COMMENT_MAX, minimum=0, pattern=FREE_TEXT)), 'description': (
                   'Комментарий техника клиенту, только у monthly; пустой не показывается.')}}, ['blocks']),
        'description': 'Состав отчёта; закреплённые блоки обязательны, а блок asks сервис возвращает, пока в нём есть пункты. '
                       'Порядок: только guide может стоять перед итоговым блоком, limits и appendix — последними.'}
    schemas['ReportTemplateComposition'] = {
        **obj({'blocks': array(ref('ReportCompositionBlock'), max_blocks, 1)}),
        'description': 'Состав шаблона: только блоки, порядок и варианты; комментария и данных клиента в шаблоне нет.'}
    localized = obj({'nb': string(400), 'nn': string(400), 'en': string(400)})
    schemas['ReportLocalizedText'] = localized
    schemas['ReportBlockOption'] = obj({'id': enum(*OPTION_VALUES), 'label': ref('ReportLocalizedText'),
                                        'values': array(obj({'value': string(16), 'label': ref('ReportLocalizedText')}), 4, 2)})
    schemas['ReportBlockInfo'] = {
        **obj({'id': block_id, 'name': ref('ReportLocalizedText'), 'description': ref('ReportLocalizedText'),
               'lock': {**nullable(enum('always', 'has_items')), 'description': (
                   'always — блок всегда в отчёте; has_items — нельзя убрать, пока в нём есть пункты.')},
               'lockNote': {'oneOf': [ref('ReportLocalizedText'), {'type': 'null'}]},
               'tail': {**boolean, 'description': 'Блок стоит в конце отчёта и не перемещается.'},
               'options': array(ref('ReportBlockOption'), 2)}),
        'description': 'Блок каталога: название и фраза о том, что он показывает, на трёх языках.'}
    schemas['ReportKindBlocks'] = {
        **obj({'kind': enum(*REPORT_KINDS), 'blocks': array(ref('ReportBlockInfo'), max_blocks, 1),
               'defaultBlocks': array(ref('ReportCompositionBlock'), max_blocks, 1)}),
        'description': 'Блоки вида отчёта в порядке каталога и состав по умолчанию (встроенный шаблон).'}
    schemas['ReportBlockCatalog'] = {
        **obj({'kinds': array(ref('ReportKindBlocks'), len(REPORT_KINDS), len(REPORT_KINDS))}),
        'description': 'Каталог блоков; полугодовая ревизия имеет фиксированный состав и здесь не входит.'}

    template = {'name': safe_text(TEMPLATE_NAME_MAX),
                'description': string(TEMPLATE_DESCRIPTION_MAX, minimum=0, pattern=FREE_TEXT),
                'composition': ref('ReportTemplateComposition')}
    schemas['ReportTemplateCreate'] = {
        **obj({'kind': enum(*REPORT_KINDS), **template}),
        'description': 'Имя уникально среди неархивных шаблонов этого вида и встроенных; иначе 422 validation_failed.'}
    schemas['ReportTemplateUpdate'] = {
        **obj({**template, 'archived': boolean}),
        'description': 'Переименование, новый состав или архивирование. Встроенный шаблон не меняется: '
                       '409 workflow_transition_forbidden. Архивный шаблон не выбирается для нового клиента.'}
    schemas['ReportTemplate'] = {
        **obj({'id': uuid, 'kind': enum(*REPORT_KINDS), **template,
               'builtIn': {**boolean, 'description': 'Шаблон из кода; его нельзя изменить, только скопировать.'},
               'archived': boolean, 'revision': integer(1),
               'createdAt': nullable(time), 'createdBy': nullable(uuid)}),
        'description': 'Именованный состав для одного вида отчёта. Данных клиента в шаблоне нет.'}
    schemas['ReportTemplatePage'] = obj({'items': array(ref('ReportTemplate'), 100), 'nextCursor': nullable(string(2048))})
    schemas['OrganizationReportSettings'] = {
        **obj({'weeklyTemplateId': {**nullable(uuid), 'description': (
            'Шаблон недельного отчёта по расписанию; null — встроенный. Архивный шаблон заменяется встроенным при создании отчёта.')}}),
        'description': 'Настройка автоматического недельного отчёта клиента.'}
    schemas['ReportPreviewRequest'] = {
        **obj({'periodStart': time, 'periodEnd': time, 'kind': enum(*REPORT_KINDS), 'composition': ref('ReportComposition')},
              ['periodStart', 'periodEnd', 'kind']),
        'description': 'Период проверяется, как в createReport. Без состава — состав по умолчанию вида.'}
    schemas['ReportPreviewBlock'] = {
        **obj({'id': block_id, 'included': boolean,
               'locked': {**boolean, 'description': 'Блок нельзя убрать из этого отчёта прямо сейчас.'},
               'count': {**nullable(integer(0)), 'description': (
                   'Сколько данных у блока в периоде; null — у блока нет счёта или он считается только при построении HTML.')}}),
        'description': 'Состояние блока в этом черновике.'}
    schemas['ReportPreview'] = {
        **obj({'href': {**string(PREVIEW_TOKEN_MAX + 200), 'description': (
                   'Адрес HTML черновика внутри сервиса со своей CSP, для iframe. Живёт expiresAt и только для этого сотрудника.')},
               'expiresAt': time, 'blocks': array(ref('ReportPreviewBlock'), max_blocks, 1)}),
        'description': 'Ничего не сохранено. HTML строится из текущих данных при открытии href.'}
    report = schemas['Report']
    report['properties'].update({
        'version': {**integer(1), 'description': 'Версия за этот kind, период и язык; исправление — следующая версия.'},
        'replacesReportId': {**nullable(uuid), 'description': 'Какую готовую версию заменяет этот отчёт; null у первой версии.'},
        'replacedByReportId': {**nullable(uuid), 'description': 'Готовая версия, заменившая этот отчёт; сам отчёт не меняется и скачивается как прежде.'},
        'composition': {'oneOf': [ref('ReportComposition'), {'type': 'null'}], 'description': (
            'Состав отчёта. После перехода в ready — фактический состав снимка; null — отчёт сформирован до появления состава.')},
        'createdAt': time,
        'createdBy': {**nullable(uuid), 'description': 'Сотрудник, создавший отчёт; null у автоматического недельного отчёта.'}})
    report['required'].extend(['version', 'replacesReportId', 'replacedByReportId', 'composition', 'createdAt', 'createdBy'])
    create = schemas['ReportCreate']
    create['properties']['composition'] = ref('ReportComposition')
    create['properties']['replacesReportId'] = {**uuid, 'description': (
        'Исправление готового отчёта: создаётся следующая версия того же kind, периода и языка, прежняя остаётся готовой '
        'и отмечается как заменённая. Только ready-отчёт этого периода; иначе 422 validation_failed или 409 resource_not_ready.')}


def paths(operation, org_path, org, page, pathparam, if_match, add_etag, read_roles, work_roles):
    base = '/api/v1/report-templates'
    tid = [pathparam('templateId')]
    reports = org_path + '/reports'
    return {
        '/api/v1/report-blocks': {'get': operation('listReportBlocks', 'Каталог блоков отчётов', 'P1', 'portal', 200,
                                                   'ReportBlockCatalog', roles=read_roles)},
        base: {
            'get': operation('listReportTemplates', 'Шаблоны отчётов: встроенные и сохранённые', 'P1', 'portal', 200,
                             'ReportTemplatePage', roles=read_roles, parameters=page + [
                                 {'name': 'kind', 'in': 'query', 'schema': {'type': 'string', 'enum': REPORT_KINDS}},
                                 {'name': 'includeArchived', 'in': 'query', 'schema': {'type': 'string', 'enum': ['true']}}]),
            'post': add_etag(operation('createReportTemplate', 'Создать шаблон отчёта', 'P1', 'portal_mutation', 201,
                                       'ReportTemplate', 'ReportTemplateCreate', ADMIN_ROLES))},
        base + '/{templateId}': {
            'get': add_etag(operation('getReportTemplate', 'Шаблон отчёта', 'P1', 'portal', 200, 'ReportTemplate',
                                      roles=read_roles, parameters=tid)),
            'put': add_etag(operation('updateReportTemplate', 'Переименовать, изменить или архивировать шаблон', 'P1',
                                      'portal_mutation', 200, 'ReportTemplate', 'ReportTemplateUpdate', ADMIN_ROLES,
                                      tid + [if_match], description='Встроенный шаблон не меняется: 409 workflow_transition_forbidden.'))},
        org_path + '/report-settings': {
            'get': operation('getOrganizationReportSettings', 'Настройка недельного отчёта клиента', 'P1', 'portal', 200,
                             'OrganizationReportSettings', roles=read_roles, parameters=org),
            'put': operation('updateOrganizationReportSettings', 'Выбрать шаблон недельного отчёта клиента', 'P1',
                             'portal_mutation', 200, 'OrganizationReportSettings', 'OrganizationReportSettings',
                             ADMIN_ROLES, org, description=(
                                 'Шаблон должен быть неархивным и вида weekly, иначе 422 validation_failed. '
                                 'Действует на следующий автоматический отчёт; уже созданные отчёты не меняются.'))},
        reports + '/preview': {'post': operation('previewReport', 'Черновик отчёта из текущих данных без сохранения', 'P1',
                                                 'portal_mutation', 200, 'ReportPreview', 'ReportPreviewRequest',
                                                 work_roles, org, description=(
                                                     'Те же период и роли, что createReport. Строка report и файл не создаются. '
                                                     'href — адрес HTML (getReportPreview); ничего никому не отправляется.'))},
    }
