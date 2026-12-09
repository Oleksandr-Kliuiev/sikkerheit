BLOCKS = [('P2', [
    ('WEB даёт pass только по свежему managed-результату matched=false/evidenceKind=response (сервер ответил, признака нет); отсутствие ответа, '
     'Nuclei без результата, matched=false без response и version-only совпадение не доказывают ни безопасность, ни экспозицию.',
     ('03', 'Внешние сервисы TLS, SSH и HTTP'), 'evaluator',
     'WEB-002 managed result unsupported без facts, matched=false/evidenceKind=content либо matched=true/evidenceKind=version.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'partial_data'}, 'AT-14'),
    ('Service assessment требует свежий managed source; pass другого scope/profile не закрывает последний подтверждённый fail.',
     ('03', 'Внешние сервисы TLS, SSH и HTTP'), 'evaluator',
     'TLS-001 trusted=true из operator report либо другого sourceBinding открытой находки.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'partial_data'}, 'AT-14'),
])]
