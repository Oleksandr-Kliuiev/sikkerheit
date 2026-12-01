"""Unwanted software (SYS-010): a client list of programs matched on the server against the WIN-015 inventory."""
CHECKS = [('SYS-010', 'unwanted_software', 'P2', 'informational', 'server', 'device')]
IDS = [row[0] for row in CHECKS]
MAX_RULES = 200
MAX_MATCHES = 100


def evidence(obj, string, integer, boolean, enum, array):
    match = obj({'name': string(160), 'publisher': string(160), 'version': string(80),
                 'scope': enum('machine', 'loaded_user'), 'severity': enum('warning', 'critical')})
    return {'SYS-010': obj({'complete': boolean, 'products': integer(0, maximum=500), 'rules': integer(0, maximum=MAX_RULES),
                            'matches': array(match, MAX_MATCHES)})}


def parameters(obj, array, enum, nullable, safe_text):
    rule = obj({'name': safe_text(120), 'publisher': nullable(safe_text(120)), 'severity': enum('warning', 'critical')})
    return {'SYS-010': {**obj({'rules': array(rule, MAX_RULES, default=[])}),
        'description': 'Программа совпадает с правилом, если её имя содержит name, а издатель — publisher (без учёта '
                       'регистра; publisher=null — любой издатель). Список не зависит от клиента и переносится '
                       'шаблонами политики.'}}
