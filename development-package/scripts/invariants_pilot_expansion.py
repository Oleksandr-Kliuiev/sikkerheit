"""Additional negative cases; append after every previously allocated invariant."""

BLOCKS = [('P2', [
    ('WIN-024 не даёт pass при неполном ActiveStore или неразобранном фильтре.', ('03', 'Проверки Windows'),
     'evaluator', 'complete=false без найденной широкой разрешающей записи.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'partial_data'}, 'AT-14'),
    ('MAC-009 не выводит безопасную блокировку из неизвестного требования пароля.', ('03', 'Проверки macOS'),
     'evaluator', 'passwordRequired=null при известном display timeout.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'unmapped_state'}, 'AT-14'),
]), ('P2', [
    ('MAC-009 не читает настройки root/SSH-пользователя как настройки другого консольного пользователя.',
     ('03', 'Проверки macOS'), 'agent', 'Непривилегированный UID процесса не совпадает с владельцем /dev/console.',
     {'effect': 'none'}, 'AT-14'),
])]
