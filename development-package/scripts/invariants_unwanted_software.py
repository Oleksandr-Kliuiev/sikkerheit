"""Unwanted software (SYS-010) on the server from the WIN-015 inventory, appended after INV-315."""
RULE = ('03', 'Правило SYS-010')
BLOCKS = [('P2', [
    ('SYS-010 не даёт pass по неполному инвентарю без совпадений.', RULE, 'evaluator',
     'WIN-015 complete=false, ни одна программа не совпала с правилом.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'partial_data'}, 'AT-14'),
    ('SYS-010 без свежего инвентаря WIN-015 — unknown, а не pass.', RULE, 'evaluator',
     'Последний collected WIN-015 старше окна свежести WIN-015.',
     {'assessmentMode': 'assessed', 'result': 'unknown', 'reasonCode': 'missing_observation'}, 'AT-14'),
    ('Найденная по списку программа даёт fail и при неполном инвентаре.', RULE, 'evaluator',
     'WIN-015 complete=false, программа PokerStars совпала с правилом critical.',
     {'assessmentMode': 'assessed', 'result': 'fail'}, 'AT-14'),
    ('Assessed SYS-010 требует WIN-015 в activeCheckIds и хотя бы одно правило.', RULE, 'portal_api',
     'createPolicyRevision: SYS-010 assessed, rules=[].', {'http': 422, 'code': 'policy_inputs_missing'}, 'AT-14'),
])]
