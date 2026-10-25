"""Organization assurance invariants, appended after INV-227."""
REF = ('03', 'Охват, резервные копии, приложения и почта')
U = {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'partial_data'}
P1 = [
    ('Неполный источник или неоднозначные привязки устройств не подтверждают охват.', REF, 'evaluator',
     'SYS-004 ambiguousBindings>0.', U, 'AT-05'),
    ('Успешное копирование без подтверждённых retention/immutability не даёт pass обязательным требованиям.', REF, 'evaluator',
     'SYS-005 retentionDays=null.', U, 'AT-05'),
    ('Успешный backup не является успешным restore test.', REF, 'evaluator',
     'SYS-006 lastRestoreTestAt=null при свежем lastSuccessAt.', U, 'AT-05'),
    ('Неразрешённые или неполные сведения о grants приложений не доказывают безопасные права.', REF, 'evaluator',
     'M365-011 permissionsComplete=false.', U, 'AT-05'),
    ('Неизвестный срок credential не считается безопасным сроком.', REF, 'evaluator',
     'M365-012 expiresAt=null.', U, 'AT-05'),
    ('Неизвестные правила и переадресация почты не считаются отключёнными.', REF, 'evaluator',
     'SYS-007 externalInboxRules=null.', U, 'AT-05'),
    ('Неизвестное наследуемое состояние SMTP AUTH не считается отключённым.', REF, 'evaluator',
     'SYS-008 smtpAuthDisabled=null.', U, 'AT-05'),
    ('Отсутствующий ожидаемый домен не доказывает SPF/DKIM/DMARC.', REF, 'evaluator',
     'SYS-009 expectedDomains задан, но domains пуст.', U, 'AT-05'),
    ('Snapshot другой организации не становится источником её оценок.', ('05', 'Организационные источники проверок'), 'worker',
     'Snapshot organizationId=B загружен для A.', {'effect': 'none'}, 'AT-01'),
    ('Общие шаблоны не переносят workload/mailbox/domain/app исключения клиента.', ('05', 'Организационные источники проверок'), 'schema',
     'PolicyTemplateContent содержит expectedWorkloadIds.', {'http': 422, 'code': 'schema_violation'}, 'AT-05'),
]
