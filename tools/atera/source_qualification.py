"""Offline field/source qualification over reviewed IDs. Advisory only: never disables collectors or evaluates security."""
from datetime import timedelta
import math
import re

from inventory_bridge import canonical_guid, moment, require, rows
from source_history import history, quality, validate_history

WINDOWS = {
    1: 'os_volume_space', 2: 'bitlocker', 3: 'antivirus_state', 4: 'antivirus_signature_time',
    5: 'firewall_profiles', 6: 'update_search_install_wsus', 7: 'reboot_required_and_boot_time',
    8: 'direct_administrators', 9: 'secure_boot', 10: 'join_and_tenant', 11: 'os_inventory',
    12: 'tpm', 13: 'rdp_nla', 14: 'smb1_server', 15: 'software_inventory',
    16: 'software_assessment_input_reference', 17: 'defender_hardening', 18: 'login_policy',
    19: 'audit_policy', 20: 'local_accounts', 21: 'laps', 22: 'device_guard',
    23: 'legacy_services', 24: 'firewall_management',
}
MAC = {1: 'root_volume_space', 2: 'filevault', 3: 'firewall', 4: 'gatekeeper', 5: 'sip',
       6: 'update_preferences', 7: 'direct_administrators', 8: 'os_inventory',
       9: 'screen_lock', 10: 'security_component_receipts_and_preferences'}


def _id(value):
    require(type(value) is int and 0 < value <= 2**63 - 1, 'invalid_external_id')
    return value


def _index(items, key, code):
    require(all(isinstance(v, dict) and key in v for v in items), code)
    result = {v[key]: v for v in items}
    require(len(result) == len(items), code)
    return result


def _platform(os_name):
    require(isinstance(os_name, str), 'missing_atera_os')
    text = os_name.lower()
    return 'windows' if 'windows' in text else 'macos' if 'mac' in text else 'linux' if 'linux' in text else None


def _reported_architecture(detail):
    match = re.search(r'\b(x64|arm64)\s*$', detail.get('OS') or '', re.IGNORECASE)
    return match.group(1).lower() if match else None


def _disk_diagnostics(external, evidence, platform):
    drive = 'C:' if platform == 'windows' else '/'
    # An arbitrary Windows OS drive cannot be assumed to be C:. SystemDrive must explicitly confirm it.
    if platform == 'windows' and external['detail'].get('SystemDrive') not in ('C', 'C:'):
        return {'status': 'unknown_volume_scope', 'unitDeclaredByApi': False}
    matches = [d.get('values', {}) for d in external.get('hardwareDisks') or []
               if d.get('values', {}).get('Drive') == drive]
    if len(matches) != 1:
        return {'status': 'ambiguous_or_missing_volume', 'unitDeclaredByApi': False}
    total, native = matches[0].get('Total'), evidence.get('totalBytes')
    if type(total) not in (int, float) or type(native) is not int or total <= 0 or native <= 0 or not math.isfinite(total):
        return {'status': 'unknown_units', 'unitDeclaredByApi': False}
    candidates = [name for name, factor in [('decimal_MB', 1000000), ('binary_MiB', 1048576)]
                  if abs(total * factor - native) < factor]
    return {'status': 'partial_overlap', 'drive': drive, 'ateraRawTotal': total, 'nativeTotalBytes': native,
            'unitDeclaredByApi': False, 'totalSizeCompatibleWith': candidates,
            'freeSpaceEquivalenceConfirmed': False, 'scopeSemanticsQualified': False}


def _row(check, observation, external, platform, native_quality, now, independent):
    evidence = observation.get('evidence') or {}
    area = (WINDOWS if platform == 'windows' else MAC if platform == 'macos' else {}).get(int(check.split('-')[-1]), 'unqualified_check')
    result = {'checkId': check, 'area': area, 'collectorAction': 'retain', 'replacementEligible': False,
              'nativeQuality': native_quality, 'nativeFields': observation.get('evidenceFields', []),
              'decision': 'keep_security_fact', 'reasonCodes': ['no_equivalent_supported_api_fact']}
    if check in ('WIN-001', 'MAC-001'):
        result.update(decision='keep_partial_overlap', diagnostics=_disk_diagnostics(external, evidence, platform),
                      reasonCodes=['inventory_source_time_unknown', 'disk_units_not_declared', 'free_space_semantics_not_qualified'])
    elif check in ('WIN-011', 'MAC-008'):
        detail = external['detail']
        comparisons = {}
        if platform == 'windows':
            expected = f"{evidence.get('build')}.{evidence.get('ubr')}" if all(type(evidence.get(k)) is int for k in ('build', 'ubr')) else None
            pairs = [('release', detail.get('OSVersion'), evidence.get('displayVersion')),
                     ('build_and_ubr', detail.get('OSBuild'), expected)]
        else:
            pairs = [('product_version', detail.get('OSVersion'), evidence.get('productVersion')),
                     ('build_version', detail.get('OSBuild'), evidence.get('buildVersion'))]
        for name, left, right in pairs:
            comparisons[name] = {'atera': left, 'native': right, 'valuesMatch': left is not None and right is not None and left == right}
        reported = _reported_architecture(detail)
        arch = evidence.get('architecture')
        comparisons['architecture_label'] = {'atera': reported, 'native': arch,
            'conflict': reported is not None and arch is not None and reported != arch}
        result.update(decision='keep_partial_overlap', diagnostics=comparisons,
                      reasonCodes=['inventory_source_time_unknown', 'architecture_label_not_trusted'])
        if platform == 'windows': result['reasonCodes'].append('canonical_edition_not_available')
    elif check == 'WIN-007':
        left, right = external['detail'].get('LastRebootTime'), evidence.get('lastBootAt')
        result.update(decision='keep_partial_overlap', diagnostics={'bootTimeValuesMatch': left is not None and right is not None and moment(left) == moment(right)},
                      reasonCodes=['reboot_required_not_available', 'inventory_source_time_unknown'])
    elif check == 'WIN-015':
        result.update(decision='keep_no_supported_api', reasonCodes=['no_software_inventory_route_in_qualified_api', 'manual_excel_is_not_regular_import'])
    elif check == 'WIN-016' and evidence.get('inventoryCheckId') == 'WIN-015':
        result.update(decision='keep_already_reuses_inventory', reasonCodes=['uses_win015_evidence_no_second_inventory_collection'],
                      diagnostics={'inventoryCheckId': evidence.get('inventoryCheckId')})
    elif check == 'MAC-010':
        reported = history(external.get('patches', {}).get('installed-patches', {'sourceAt': None, 'items': None}), now)
        validation = validate_history(reported, independent, now)
        result.update(decision='keep_history_is_not_current_state', diagnostics={'reportedHistory': reported, 'independentValidation': validation},
                      reasonCodes=['history_not_current_receipt', 'automatic_update_preferences_not_available_in_api', 'no_security_assessment_from_patch_count'])
    return result


def qualify(scope, atera, native, now, independent_histories=None):
    require(scope.get('schemaVersion') == 'source-qualification-scope-v1', 'invalid_scope')
    canonical_guid(scope.get('reviewId'))
    bindings = rows(scope.get('devices'), 'invalid_scope_devices', 2000)
    require(bool(bindings), 'empty_scope')
    expected = _index(bindings, 'agentId', 'duplicate_scope_agent')
    require(len({b['deviceId'] for b in bindings}) == len(bindings), 'duplicate_scope_device')
    require(len({b['deviceGuid'] for b in bindings}) == len(bindings), 'duplicate_scope_guid')
    orgs = {canonical_guid(b['organizationId']) for b in bindings}
    require(len(orgs) == 1 and native.get('organizationId') in orgs, 'organization_mismatch')
    require(len({_id(b['customerId']) for b in bindings}) == 1, 'customer_scope_mismatch')
    require(atera.get('reviewId') == scope['reviewId'], 'binding_review_mismatch')
    external = _index(rows(atera.get('devices'), 'invalid_atera_devices', 2000), 'agentId', 'duplicate_atera_agent')
    internal = _index(rows(native.get('devices'), 'invalid_native_devices', 2000), 'deviceId', 'duplicate_native_device')
    require(set(external) <= set(expected), 'unscoped_atera_device')
    require(set(internal) <= {b['deviceId'] for b in bindings}, 'unscoped_native_device')
    captures_fresh = all(quality(v.get('capturedAt'), now) == 'fresh' for v in (atera, native))
    devices, complete = [], captures_fresh
    histories = independent_histories or {}
    require(set(histories) <= set(internal), 'unscoped_independent_history')
    for b in bindings:
        _id(b['agentId'])
        for field in ('organizationId', 'deviceId', 'deviceGuid'): canonical_guid(b[field])
        require(b['platform'] in ('windows', 'macos', 'linux'), 'invalid_platform')
        a, d = external.get(b['agentId']), internal.get(b['deviceId'])
        if a is None or d is None:
            complete = False
            devices.append({'deviceId': b['deviceId'], 'agentId': b['agentId'], 'status': 'missing_source', 'checks': []})
            continue
        require(all(type(a.get(k)) is int for k in ('agentId', 'customerId'))
                and all(a.get(k) == b[k] for k in ('agentId', 'customerId', 'deviceGuid', 'deviceId', 'organizationId')), 'external_identity_mismatch')
        require(a['detail'].get('AgentID') == b['agentId'] and type(a['detail'].get('AgentID')) is int
                and a['detail'].get('CustomerID') == b['customerId'] and type(a['detail'].get('CustomerID')) is int
                and canonical_guid(a['detail'].get('DeviceGuid')) == b['deviceGuid'], 'detail_identity_mismatch')
        require(d.get('platform') == b['platform'] == _platform(a['detail'].get('OS')), 'platform_mismatch')
        require(d.get('status') == 'active' and d.get('identityState') == 'ok', 'native_registration_not_active_unique')
        batch = d.get('batch')
        if batch is None:
            complete = False
            devices.append({'deviceId': b['deviceId'], 'agentId': b['agentId'], 'status': 'missing_native_projection', 'checks': []})
            continue
        require(batch.get('sequence') == d.get('projectionSequence') and type(batch.get('sequence')) is int, 'wrong_projection_sequence')
        observations = _index(rows(batch.get('observations'), 'invalid_observations', 100), 'checkId', 'ambiguous_native_check')
        prefix = {'windows': 'WIN-', 'macos': 'MAC-', 'linux': 'LIN-'}[b['platform']]
        active = native.get('policy', {}).get('configuration', {}).get('activeCheckIds')
        require(isinstance(active, list) and all(isinstance(c, str) for c in active), 'invalid_active_checks')
        require(len(set(active)) == len(active), 'duplicate_active_check')
        expected_checks = {c for c in active if c.startswith(prefix)}
        require(bool(expected_checks), 'empty_platform_checks')
        missing_checks = expected_checks - observations.keys()
        if missing_checks: complete = False
        for check in missing_checks: observations[check] = {'collectionStatus': 'unavailable', 'evidence': None, 'evidenceFields': []}
        batch_quality = quality(batch.get('completedAt'), now)
        if batch.get('isFull') is not True or batch.get('clockInconsistent') is not False or not re.fullmatch('[a-f0-9]{64}', batch.get('payloadHash') or ''):
            batch_quality = 'unqualified_projection'
        if type(batch.get('policyVersion')) is not int or type(native.get('policy', {}).get('version')) is not int or batch.get('policyVersion') != native.get('policy', {}).get('version'): batch_quality = 'different_policy_version'
        if not captures_fresh: batch_quality = 'stale_snapshot'
        if batch_quality != 'fresh': complete = False
        checks = []
        for check, o in sorted(observations.items()):
            require(re.fullmatch(r'(WIN|MAC|LIN)-[0-9]{3}', check) is not None, 'invalid_check_id')
            require(check.startswith({'windows': 'WIN-', 'macos': 'MAC-', 'linux': 'LIN-'}[b['platform']]), 'check_platform_mismatch')
            q = batch_quality
            if o.get('source') != 'agent' or o.get('collectionStatus') != 'collected' or not isinstance(o.get('evidence'), dict): q = 'unavailable_or_unqualified_fact'
            elif quality(o.get('observedAt'), now) != 'fresh': q = quality(o.get('observedAt'), now)
            if q != 'fresh': complete = False
            row = _row(check, o, a, b['platform'], q, now, histories.get(b['deviceId']))
            # Current API has no per-inventory observation time; LastSeen/Modified/fetch time are not substituted.
            row['ateraInventoryQuality'] = 'unknown_source_time'
            if row['area'] == 'unqualified_check': complete = False
            checks.append(row)
        devices.append({'deviceId': b['deviceId'], 'agentId': b['agentId'], 'platform': b['platform'],
                        'status': 'compared', 'nativeBatchAt': batch.get('completedAt'), 'checks': checks})
    checks = [r for d in devices for r in d['checks']]
    arch_conflicts = [d['deviceId'] for d in devices if any(r.get('diagnostics', {}).get('architecture_label', {}).get('conflict') for r in d['checks'])]
    history_matches = sum(r.get('diagnostics', {}).get('independentValidation', {}).get('matches', 0) for r in checks)
    return {'schemaVersion': 'source-qualification-result-v1', 'asOf': now.isoformat(), 'comparisonComplete': complete,
            'advisoryOnly': True, 'changesApplied': False, 'assessmentResult': None, 'reviewId': scope['reviewId'],
            'summary': {'devices': len(devices), 'comparedChecks': len(checks), 'collectorReplacementsApproved': 0,
                        'architectureConflicts': len(arch_conflicts), 'independentlyMatchedHistoryEvents': history_matches},
            'devices': devices, 'operationalOwnership': {
                'customer_and_rmm_inventory': 'atera_with_reviewed_id_bindings',
                'available_and_installed_patch_history': 'atera_source_time_and_scope_required',
                'cpu_ram_hardware_monitoring': 'atera_no_new_sikkerheit_collector',
                'security_facts_and_confirmation': 'sikkerheit_authenticated_agent',
                'xprotect_install_history': 'atera_reported_history_supplement_only'}}
