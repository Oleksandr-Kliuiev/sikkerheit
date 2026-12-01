"""Backup evidence upload by an organization upload key, appended after INV-300."""
UPLOAD = ('05', 'Загрузка доказательств бэкапа')
KEY = ('04', 'Ключ загрузки доказательств бэкапа')
U = {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'partial_data'}
BLOCKS = [('P2', [
    ('Неизвестный или отозванный ключ загрузки, как и ключ неактивной организации, не принимает документ.', UPLOAD, 'agent_api',
     'uploadBackupEvidence с отозванным sikb_-ключом.', {'http': 401, 'code': 'upload_key_invalid'}, 'AT-13'),
    ('Документ другой организации не принимается ключом этой организации.', UPLOAD, 'agent_api',
     'Ключ организации A, organizationId=B в теле.', {'http': 422, 'code': 'validation_failed'}, 'AT-01'),
    ('Ключ загрузки хранится только как SHA-256 и не заменяет ключ регистрации: enrollAgent его не принимает.', KEY, 'agent_api',
     'enrollAgent с Authorization: Enrollment sikb_….', {'http': 401, 'code': 'enrollment_key_invalid'}, 'AT-12'),
    ('Документ с более ранним observedAt, чем сохранённый для ключа, не заменяет более новый.', UPLOAD, 'agent_api',
     'Повтор вчерашнего документа после сегодняшнего.', {'effect': 'none'}, 'AT-13'),
    ('Документ отозванного ключа не участвует в SYS-005/SYS-006.', UPLOAD, 'worker',
     'Ключ отозван, его последний документ остался в таблице.', {'effect': 'none'}, 'AT-13'),
]), ('P1', [
    ('Заявленный техником срок хранения дополняет только пустое значение источника; без него журнал не даёт pass.', UPLOAD,
     'evaluator', 'Задание из журнала с retentionDays=null без declaredWorkloads.', U, 'AT-05'),
    ('Загруженные документы хранятся в области организации под FORCE RLS, экспортируются и удаляются с организацией.', UPLOAD,
     'db_rls', 'Документ организации A виден в области B.', {'effect': 'none'}, 'AT-01'),
    ('Restore-тест с testedAt в будущем не записывается и не подтверждает восстановление.', UPLOAD, 'portal_api',
     'createBackupRestoreTest с testedAt через сутки.', {'http': 422, 'code': 'validation_failed'}, 'AT-05'),
    ('Более новый неудачный restore-тест перекрывает прежний успешный: SYS-006 даёт fail.', UPLOAD, 'evaluator',
     'success 1 марта, failed 2 марта по тому же заданию.', {'assessmentMode': 'assessed', 'result': 'fail'}, 'AT-05'),
])]
