"""Active Directory hygiene (SYS-011, SYS-012) from uploaded directory documents, appended after INV-319."""
RULE = ('03', 'Правило SYS-011 и SYS-012')
DATA = ('05', 'Данные каталога AD')
PRIVACY = ('04', 'Данные каталога AD')
BLOCKS = [('P2', [
    ('Документ каталога AD другой организации не принимается ключом этой организации.', DATA, 'agent_api',
     'Ключ организации A, organizationId=B в документе directory-evidence-v1.', {'http': 422, 'code': 'validation_failed'}, 'AT-13'),
]), ('P1', [
    ('SYS-011 и SYS-012 не дают pass по неполному или старому документу каталога.', RULE, 'evaluator',
     'directory-evidence-v1 complete=false, ни одной устаревшей записи.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'partial_data'}, 'AT-05'),
    ('Учётная запись, созданная позже inactiveDays и ещё без входа, не считается устаревшей.', RULE, 'evaluator',
     'Пользователь создан 10 суток назад, lastLogonAt=null, inactiveDays=90, maxStaleAccounts=0.',
     {'assessmentMode': 'assessed', 'result': 'pass'}, 'AT-05'),
    ('Имена учётных записей AD не видны роли Reader.', PRIVACY, 'portal_api',
     'listDirectoryAccounts от Reader.', {'http': 403, 'code': 'forbidden'}, 'AT-01'),
    ('Evidence оценок SYS-011 и SYS-012 не содержит имён и идентификаторов учётных записей.', PRIVACY, 'worker',
     'Документ с sAMAccountName и objectGUID прошёл цикл оценки.', {'effect': 'none'}, 'AT-05'),
    ('Документы каталога AD хранятся в области организации под FORCE RLS, экспортируются и удаляются с организацией.', DATA,
     'db_rls', 'Документ организации A виден в области B.', {'effect': 'none'}, 'AT-01'),
])]
