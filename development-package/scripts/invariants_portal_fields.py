"""Read fields of the portal (0.3.3): coverage counts of the customer list, the last reopening of a finding and
informational revision metrics; appended after INV-325."""
REPORT = ('05', 'Отчёт и покрытие')
STATES = ('05', 'Состояния проблем')
REVISION = ('05', 'Полугодовая ревизия')
NONE = {'effect': 'none'}
BLOCKS = [('P1', [
    ('freshPairs и requiredPairs списка клиентов — числитель и знаменатель coverageAt той же функции покрытия, что и '
     'отчёт на тот же момент: устаревший ответ, unknown и пара без данных в freshPairs не входят, а при requiredPairs = 0 '
     'coverageAt равен null. Report.summary несёт те же два числа из снимка отчёта; сводка, записанная до появления '
     'полей, отдаёт null и не пересчитывается.', REPORT, 'portal_api',
     'Пара с pass старше окна свежести учтена в freshPairs.', NONE, 'AT-07'),
    ('Повторное открытие не меняет openedAt; reopenedAt — время последнего события reopened, а до первого повторного '
     'открытия — null.', STATES, 'portal_api',
     'Проблема закрыта свежим pass и дважды снова открыта свежим fail.',
     {'event': {'eventType': 'reopened', 'cause': 'source_change'}}, 'AT-06'),
    ('Признак informational показателя ревизии не меняет счёт: пары остаются unknown, признак истинен только для '
     'проверки, которую политика на конец периода только показывает, у финальной ревизии берётся из снимка финализации, '
     'а у ручных чисел прошлой ревизии всегда ложен.', REVISION, 'portal_api',
     'WIN-003 informational в политике клиента: его пары учтены как pass или показатель отдан без признака; политика '
     'изменена после финализации.', NONE, 'AT-07'),
])]
