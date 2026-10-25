"""Append-only Linux invariants after INV-242."""
BLOCKS = [('P2', [
    ('Linux platform закреплена отдельной enrollment-подписью и получает только LIN-возможности в v2.',
     ('05', 'Расширение P2: платформа Linux'), 'agent_api', 'Подписать linux enrollment, затем заменить platform на windows.',
     {'http': 401, 'code': 'challenge_invalid'}, 'AT-14'),
    ('Недоступный или неизвестный Linux источник не доказывает безопасное состояние.',
     ('03', 'Проверки Linux'), 'agent', 'UFW permission denied или неизвестный EFI payload вместо известного значения.',
     {'effect': 'none'}, 'AT-14'),
    ('Linux software keys не заменяются при неизвестном состоянии и не принимаются с широкими правами.',
     ('04', 'Расширение P2: Linux'), 'agent', 'PKCS8 файл читаем группой или уже существует при Create.',
     {'effect': 'none'}, 'AT-14'),
    ('Linux transport не принимает embedded credentials и сохраняет системное доверие с минимумом TLS1.2.',
     ('04', 'Расширение P2: Linux'), 'agent', 'Agent origin содержит user:secret или непустой path/query.',
     {'effect': 'none'}, 'AT-14'),
    ('Недоступный источник оцениваемой Linux-проверки даёт unknown, а не pass или fail.',
     ('03', 'Проверки Linux'), 'evaluator',
     'LIN-001, LIN-002, LIN-007 или LIN-008: источник unavailable/permission_denied при assessed.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'permission_denied'}, 'AT-14'),
])]
