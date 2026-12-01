"""Bounded raw transport-tool input; errors never reproduce banners, keys or source text."""
import json

MAX_BYTES = 1048576


class InvalidTransportOutput(ValueError):
    def __init__(self):
        super().__init__('invalid_transport_output')


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidTransportOutput()
        result[key] = value
    return result


def reject_constant(_):
    raise InvalidTransportOutput()


def bounded(value, level=0):
    if level > 12:
        raise InvalidTransportOutput()
    if isinstance(value, dict):
        for key, child in value.items():
            if len(key) > 256:
                raise InvalidTransportOutput()
            bounded(child, level + 1)
    elif isinstance(value, list):
        if len(value) > 1000:
            raise InvalidTransportOutput()
        for child in value:
            bounded(child, level + 1)
    elif isinstance(value, str) and len(value) > 65536:
        raise InvalidTransportOutput()


def read(raw):
    try:
        if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
            raise InvalidTransportOutput()
        value = json.loads(raw.decode('utf-8', errors='strict'), object_pairs_hook=unique,
                           parse_constant=reject_constant)
        bounded(value)
        return value
    except (ValueError, UnicodeError, RecursionError):
        raise InvalidTransportOutput() from None
