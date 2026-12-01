BLOCKS = [('P2', [
    ('Отсутствие Nuclei finding и version-only совпадение не доказывают безопасность или подтверждённую экспозицию; WEB не даёт pass.',
     ('03', 'Внешние сервисы TLS, SSH и HTTP'), 'evaluator',
     'WEB-002 managed result matched=false либо matched=true/evidenceKind=version.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'partial_data'}, 'AT-14'),
    ('Service assessment требует свежий managed source; pass другого scope/profile не закрывает последний подтверждённый fail.',
     ('03', 'Внешние сервисы TLS, SSH и HTTP'), 'evaluator',
     'TLS-001 trusted=true из operator report либо другого sourceBinding открытой находки.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'partial_data'}, 'AT-14'),
])]
