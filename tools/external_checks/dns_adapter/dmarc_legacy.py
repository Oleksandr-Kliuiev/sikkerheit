"""Minimized RFC 7489 sampling facts, independent of RFC 9989 parser validity."""
import re


def percentage(result):
    record = result.get('record')
    if not isinstance(record, str):
        return None
    values = []
    for tag in record.split(';'):
        key, separator, value = tag.partition('=')
        if separator and key.strip().lower() == 'pct':
            values.append(value.strip())
    if not values:
        return {'valid': True, 'value': 100}
    if len(values) != 1 or re.fullmatch(r'[0-9]{1,3}', values[0]) is None or int(values[0]) > 100:
        return {'valid': False, 'value': None}
    return {'valid': True, 'value': int(values[0])}
