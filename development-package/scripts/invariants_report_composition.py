"""Reports made of blocks: locks, immutable composition, versions and the draft preview; appended after the existing records."""
SECTION = ('05', 'Состав, шаблоны и версии отчёта')
A = 'AT-07'


def _http(status, code):
    return {'http': status, 'code': code}


NONE = {'effect': 'none'}
BLOCKS = [('P1', [
    ('Состав отчёта без закреплённого блока отклоняется: неделя — wsummary, wunknown, limits, месяц — glance, limits; перед итоговым блоком '
     'может стоять только guide, limits и appendix последние. Правило проверяет сервис, а не только портал, и для отчёта, и для черновика, и для шаблона.',
     SECTION, 'portal_api', 'createReport с составом без блока wunknown.', _http(422, 'validation_failed'), A),
    ('Блок «Trenger svar fra dere» нельзя убрать, пока в нём есть пункты: в снимке и HTML он стоит сразу после итогового блока, даже если '
     'состав его не включал.', SECTION, 'worker', 'Состав без asks при открытой SYS-002: вопрос клиенту пропадает из отчёта.', NONE, A),
    ('Убранный блок назван одной строкой в «Hva rapporten ikke sier», а фразы, ссылающиеся на него, меняются.', SECTION, 'worker',
     'Приложение убрано, а отчёт отсылает к нему или молчит о нём.', NONE, A),
    ('Составом управляет только снимок: повторный createReport с другим составом возвращает готовый отчёт без изменений; состав ready не меняется.',
     SECTION, 'portal_api', 'Повторный POST с другим составом переписывает composition или snapshot готового отчёта.', NONE, A),
    ('Исправление — следующая версия того же kind, периода и языка только для ready-отчёта; прежняя версия остаётся ready, её файл скачивается, '
     'она отмечена replacedByReportId.', SECTION, 'portal_api', 'replacesReportId указывает на queued-отчёт.',
     _http(409, 'resource_not_ready'), A),
    ('Задание weekly_report создаёт не больше одной версии за неделю и язык: при наличии отчёта новой строки нет, в том числе после исправления сотрудником.',
     SECTION, 'worker', 'Повторный weekly_report создаёт следующую версию за ту же неделю.', {'effect': 'single'}, A),
    ('Версия больше первой — только с replaces_report_id и автором: ограничение базы не даёт записать исправление без человека.',
     SECTION, 'db_rls', 'INSERT второй версии без created_by.', NONE, A),
    ('Черновик ничего не хранит: previewReport и getReportPreview не создают строку report, файл или задание и строят HTML из текущих данных.',
     SECTION, 'portal_api', 'Предпросмотр создаёт строку report или задание report_generate.', NONE, A),
    ('Черновик доступен тем же ролям, что создание отчёта: Admin и Technician; Reader получает 403.', SECTION, 'portal_api',
     'Reader запрашивает previewReport.', _http(403, 'forbidden'), A),
    ('Ссылка на черновик связана с сотрудником, клиентом и сроком: чужая, изменённая или просроченная ссылка не открывает отчёт.', SECTION, 'portal_api',
     'getReportPreview с токеном другого сотрудника.', _http(400, 'invalid_cursor'), A),
    ('В «Verifisert løst» входит только resolved с source_change; принятый риск и «Andre lukkinger» показаны отдельно и не считаются улучшением.',
     SECTION, 'worker', 'Закрытие policy_changed увеличивает число «Verifisert løst».', NONE, A),
    ('Неизвестное никогда не в порядке: ПК без свежих данных и контрольная точка без ответа названы с причиной; день с неизвестным не входит в «I orden hele måneden».',
     SECTION, 'worker', 'Молчащий ПК не назван, строка с неизвестным днём показана в порядке.', NONE, A),
    ('Клиентские страницы месячного отчёта не содержат checkId, процентов и имён учётных записей; техническое приложение необязательно и короткое.',
     SECTION, 'worker', 'UPN или WIN-002 на странице клиента.', NONE, A),
    ('Шаблон не содержит данных клиента: комментарий в составе шаблона отклоняется схемой.', SECTION, 'portal_api',
     'createReportTemplate с полем comment в composition.', _http(422, 'schema_violation'), A),
    ('Встроенный шаблон не меняется.', SECTION, 'portal_api', 'updateReportTemplate с id встроенного шаблона.',
     _http(409, 'workflow_transition_forbidden'), A),
    ('Сохранённые шаблоны создаёт и меняет только Admin; Technician и Reader их читают.', SECTION, 'portal_api',
     'Technician вызывает createReportTemplate.', _http(403, 'forbidden'), A),
    ('Шаблон недельного отчёта клиента — только неархивный шаблон вида weekly; задание берёт шаблон клиента, а архивный заменяет встроенным.',
     SECTION, 'portal_api', 'updateOrganizationReportSettings с шаблоном вида monthly.', _http(422, 'validation_failed'), A),
    ('Со снимка v10 каждая открытая проблема видна в недельном отчёте: открытая сменой политики или правил идёт отдельным разделом и новой не считается, '
     'задание резервного копирования не в порядке названо поимённо. Отчёты снимка v9 сохраняют байты.', SECTION, 'worker',
     'Проблема, открытая сменой политики в отчётной неделе, не попала ни в один список отчёта.', NONE, A),
])]
