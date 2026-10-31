BLOCKS = [('P2', [
    ('Настроенная LSA protection не доказывает работающую защиту процесса; неизвестные обязательные факты не дают pass.',
     ('03', 'Проверки Windows'), 'evaluator',
     'WIN-025 lsaProtectionMode=uefi_lock, lsaProtectionRunning=null, wdigestUseLogonCredential=false.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'unmapped_state'}, 'AT-14'),
    ('Наличие CVE в KEV не доказывает применимость к установленному продукту; отсутствие в KEV не превращает неизвестную версию в pass.',
     ('03', 'Проверки Windows'), 'evaluator',
     'WIN-016 с KEV entry, но версия продукта неизвестна или вне применимого reviewed диапазона CVE.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'partial_data'}, 'AT-14'),
])]
