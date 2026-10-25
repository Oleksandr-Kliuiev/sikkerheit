"""Additional negative cases; append after every previously allocated invariant."""

BLOCKS = [('P1', [
    ('M365-002 при явном требовании phishing-resistant регистрации не засчитывает SMS/Authenticator/OATH.',
     ('03', 'Правило M365-001 и M365-002'), 'evaluator', 'Только microsoft_authenticator при новом требовании.',
     {'assessmentMode': 'assessed', 'result': 'fail'}, 'AT-05'),
    ('Диагностика CA-исключений и пустых групп не доказывает отсутствие MFA у конкретного пользователя.',
     ('03', 'Правило M365-003'), 'evaluator', 'Активная условная MFA policy с исключённой привилегированной ролью.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'enforcement_unconfirmed'}, 'AT-05'),
])]
