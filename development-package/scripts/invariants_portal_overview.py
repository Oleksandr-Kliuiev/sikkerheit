"""Overview across customers and collection progress (0.3.3); appended after the Linux records."""
WEEKLY = ('05', 'Сводка недель по всем клиентам')
TENANCY = ('02', 'Разделение клиентов')
PORTAL = ('05', 'API портала')
REPORT = ('05', 'Отчёт и покрытие')
COLLECTION = ('05', 'Подключение M365 и сбор')
NONE = {'effect': 'none'}
INVALID = {'http': 422, 'code': 'validation_failed'}

BLOCKS = [('P1', [
    ('Сводка недель относит событие к ISO-неделе в timezone клиента с границами его недельного отчёта, поэтому '
     'opened и verified завершённой недели равны сумме «Новых проблем» и «Исправленных» отчётов клиентов.', WEEKLY,
     'portal_api', 'Событие opened в понедельник 00:30 Europe/Oslo, то есть в воскресенье по UTC.', NONE, 'AT-07'),
    ('В verified входят только resolved с source_change; resolved с rule_change, policy_change или '
     'applicability_change, policy_changed и subject_retired считаются в closedOther.', WEEKLY, 'portal_api',
     'Проблема закрыта как неприменимая (resolved, applicability_change).', NONE, 'AT-07'),
    ('Недельная сводка и отчёты недели учитывают только клиентов в статусе active; сводка содержит только числа, '
     'без имён клиентов, субъектов и идентификаторов.', TENANCY, 'portal_api',
     'События и отчёт отключённого клиента за неделю.', NONE, 'AT-01'),
    ('getFindingWeeklySummary принимает weeks только от 1 до 26.', PORTAL, 'portal_api', 'weeks=27.', INVALID,
     'AT-07'),
    ('listReportsAcrossOrganizations принимает только существующую ISO-неделю не позже текущей.', WEEKLY,
     'portal_api', 'week=2026-W54 или неделя после текущей.', INVALID, 'AT-07'),
    ('Cursor listReportsAcrossOrganizations связан с неделей: cursor другой недели отклоняется.', PORTAL,
     'portal_api', 'Cursor недели 2026-W41 в запросе недели 2026-W42.', {'http': 400, 'code': 'invalid_cursor'},
     'AT-01'),
    ('Отчёт получает summary из снимка в той же транзакции, что и переход в ready, и summary совпадает со сводкой '
     'HTML; переход в ready без summary отклоняет база, summary готового отчёта не переписывается.', REPORT,
     'worker', 'UPDATE report SET state = ready без summary.', NONE, 'AT-07'),
    ('progress есть только у запуска running: при выходе из running база обнуляет его при любом завершении, '
     'отмене и закрытии зависшего запуска.', COLLECTION, 'worker',
     'Подключение отключено во время сбора, запуск отменён.', NONE, 'AT-04'),
    ('Ход сбора пишется только при удержании аренды задания и только для запуска running: он не меняет '
     'отменённый запуск и TenantConnection.capabilities, а в пределах попытки задания завершённые модули не '
     'повторяются и не исчезают.',
     COLLECTION, 'worker', 'Запись хода после отмены запуска и после потери аренды.', NONE, 'AT-04'),
])]
