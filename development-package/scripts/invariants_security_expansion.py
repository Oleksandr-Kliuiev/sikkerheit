"""Append-only security extension invariants; IDs are assigned by invariants_data block order."""
WINDOWS = ('03', 'Проверки Windows')
CLOUD = ('03', 'Дополнительные облачные проверки')
PSA = ('05', 'Интеграция с Atera PSA')


def unknown(reason):
    return {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': reason}


P2 = [
    ('WIN-016 не даёт pass при неоднозначном сопоставлении или неполном каталоге CVE; продукт вне каталога не проверяется '
     'и пробелом не считается.', WINDOWS, 'evaluator',
     'Сопоставленный продукт с advisoriesComplete=false.', unknown('partial_data'), 'AT-14'),
    ('Неизвестные обязательные настройки Defender не становятся включённой защитой.', WINDOWS, 'evaluator',
     'WIN-017 tamperProtected=null.', unknown('unmapped_state'), 'AT-14'),
    ('LAPS без подтверждённого успешного backup не доказывает ротацию.', WINDOWS, 'evaluator',
     'WIN-021 с политикой, но lastBackupAt=null.', unknown('unmapped_state'), 'AT-14'),
    ('Отсутствующая обязательная подкатегория аудита не даёт pass.', WINDOWS, 'evaluator',
     'WIN-019 с пустым subcategories.', unknown('unmapped_state'), 'AT-14'),
    ('Неизвестное состояние SMBv1 клиента не считается отключённым.', WINDOWS, 'evaluator',
     'WIN-023 smb1ClientEnabled=null.', unknown('unmapped_state'), 'AT-14'),
    ('Неизвестная машинная блокировка и локальная политика паролей не дают pass.', WINDOWS, 'evaluator',
     'WIN-018 inactivitySeconds=null.', unknown('unmapped_state'), 'AT-14'),
    ('Неизвестное состояние VBS/HVCI не становится активной защитой.', WINDOWS, 'evaluator',
     'WIN-022 hvciRunning=null при обязательной HVCI.', unknown('unmapped_state'), 'AT-14'),
    ('Неполный перечень локальных аккаунтов не даёт pass.', WINDOWS, 'evaluator',
     'WIN-020 complete=false без выявленного отрицательного факта.', unknown('unmapped_state'), 'AT-14'),
]
P1 = [
    ('После неопределённого результата создания заявки Atera повторный POST не выполняется.', PSA, 'worker',
     'Atera приняла заявку, но ответ потерян.', {'effect': 'none'}, 'AT-06'),
    ('Журнал Atera изолирован organization scope и не даёт клиенту менять чужую доставку.', PSA, 'worker',
     'Клиент A пытается получить запись доставки клиента B.', {'effect': 'none'}, 'AT-01'),
    ('Без явного включения отправки и подтверждённого API-контракта Atera сетевых записей нет.', PSA, 'worker',
     'LiveWritesApproved=false при включённом планировании.', {'effect': 'none'}, 'AT-06'),
    ('Неполные или устаревшие данные Intune не подтверждают соответствие устройств.', CLOUD, 'evaluator',
     'M365-008 с устаревшей lastSeenAt.', unknown('partial_data'), 'AT-05'),
    ('Defender без списка ожидаемых идентификаторов не подтверждает покрытие парка.', CLOUD, 'evaluator',
     'M365-009 с expectedEntraDeviceIds=[].', unknown('partial_data'), 'AT-05'),
    ('Устаревший, будущий или некорректный Secure Score не даёт pass.', CLOUD, 'evaluator',
     'M365-010 createdAt позже observedAt.', unknown('partial_data'), 'AT-05'),
]
