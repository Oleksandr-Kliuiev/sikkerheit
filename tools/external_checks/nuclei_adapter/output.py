"""Nuclei positive-only JSONL minimization. Empty output never establishes a negative measurement."""
from nuclei_adapter.arguments import validate_target
from nuclei_adapter.registry import decode, InvalidNucleiInput


def normalize(raw, exit_code, registry, check, target, relay_port):
    validate_target(target)
    if not isinstance(raw, bytes) or len(raw) > 262144 or type(exit_code) is not int or exit_code != 0:
        raise InvalidNucleiInput('nuclei_execution_failed')
    entries = [entry for entry in registry['templates'] if entry['id'] == check]
    if len(entries) != 1: raise InvalidNucleiInput()
    entry = entries[0]
    lines = raw.splitlines()
    if len(lines) > 1: raise InvalidNucleiInput('unexpected_nuclei_result_count')
    if not lines:
        return {'checkId': check, 'status': 'unsupported', 'reasonCode': 'unsupported', 'facts': None}
    value = decode(lines[0], 262144)
    if not isinstance(value, dict): raise InvalidNucleiInput()
    expected = f"{target['service']}://127.0.0.1:{relay_port}"
    if value.get('template-id') != check or value.get('type') != 'http' \
            or value.get('matched-at') != expected + entry['path'] \
            or value.get('host') != '127.0.0.1' \
            or value.get('port') != str(relay_port) \
            or value.get('scheme') != target['service'] \
            or value.get('matcher-status') is not True \
            or not isinstance(value.get('info'), dict) \
            or value['info'].get('severity') != entry['severity']:
        raise InvalidNucleiInput('nuclei_result_scope_mismatch')
    # Even if a future tool version adds extracted-results/request/response/template fields,
    # they are not copied. Only the expected ID and a measured positive leave this adapter.
    return {'checkId': check, 'status': 'observed', 'reasonCode': None,
            'facts': {'matched': True, 'evidenceKind': entry['evidenceKind']}}
