"""Manual calendar-month reports; weekly operations and released snapshots stay compatible."""
from contract_catalog import REPORT_KINDS


def extend(schemas):
    for name in ('Report', 'ReportCreate'):
        schemas[name]['properties']['kind'] = {'type': 'string', 'enum': REPORT_KINDS}
        schemas[name]['required'].append('kind')
    schemas['ReportCreate']['description'] = (
        'kind=weekly: завершённая ISO-неделя. kind=monthly: завершённый календарный месяц от первого числа '
        '00:00 до первого числа следующего месяца 00:00 в timezone организации (годы2000–9998). Незавершённый период или '
        'неверные границы — 422 validation_failed. Месяц создаёт техник вручную; готовый отчёт неизменяем.')
