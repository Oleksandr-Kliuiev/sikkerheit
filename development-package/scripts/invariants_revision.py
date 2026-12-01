"""Half-yearly revision, appended after INV-309."""
REV = ('05', 'Полугодовая ревизия')
BLOCKS = [('P1', [
    ('Финальная ревизия неизменяема: сохранение черновика после финализации отклоняется.', REV, 'portal_api',
     'updateRevision финальной ревизии с актуальным If-Match.', {'http': 409, 'code': 'workflow_transition_forbidden'}, 'AT-07'),
    ('Показатели ревизии считает сервер: клиент не передаёт их в черновике.', REV, 'schema',
     'RevisionUpdate с полем metrics.', {'http': 422, 'code': 'schema_violation'}, 'AT-07'),
    ('Открытая рекомендация не исчезает молча: черновик без неё не сохраняется.', REV, 'portal_api',
     'updateRevision без рекомендации прошлой ревизии в статусе open.', {'http': 422, 'code': 'validation_failed'}, 'AT-07'),
    ('Следующая ревизия начинается в конце прошлой финальной; второй черновик не создаётся.', REV, 'portal_api',
     'createRevision с собственным periodStart после финальной ревизии.', {'http': 422, 'code': 'validation_failed'}, 'AT-07'),
    ('Пара без свежих, полных или вовсе без данных считается unknown, а не pass.', REV, 'evaluator',
     'ПК без наблюдения SYS-003 к periodEnd.', {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'missing_observation'}, 'AT-07'),
    ('Ревизии хранятся в области организации под FORCE RLS, экспортируются и удаляются только с организацией.', REV, 'db_rls',
     'Ревизия организации A видна в области B.', {'effect': 'none'}, 'AT-01'),
])]
