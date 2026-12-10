"""WEB negative evidence from the managed Nuclei adapter; appended after the existing records."""
SOURCE = ('03', 'Внешние сервисы TLS, SSH и HTTP')

BLOCKS = [('P2', [
    ('Managed Nuclei сообщает observed matched=false только с evidenceKind=response, когда сервер ответил на единственный запрос '
     'шаблона; ошибка соединения, TLS или таймаут остаются unsupported без facts. Observed matched=true допускается только с content.',
     SOURCE, 'worker',
     'Ответ транспорта nuclei: observed matched=false/evidenceKind=content, matched=true/evidenceKind=response либо прежнее '
     'ограничение positive_only рядом с matched=false.',
     {'effect': 'none'}, 'AT-13'),
])]
