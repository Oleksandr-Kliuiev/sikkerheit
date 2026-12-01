"""Version-only operational report. Partial inventory never becomes a clean bill of health."""
from collections import Counter
from datetime import timedelta
import hashlib


def analyze(inventory, catalog, matches, now, max_catalog_days=7, max_inventory_hours=24):
    def fresh(value):
        return now - timedelta(hours=max_inventory_hours) <= value <= now + timedelta(minutes=5)
    source_reasons = []
    if not fresh(inventory['capturedAt']): source_reasons.append('inventory_snapshot_stale_or_future')
    if not fresh(inventory['scopeCapturedAt']): source_reasons.append('device_scope_stale_or_future')
    if not inventory['complete']: source_reasons.append('inventory_snapshot_incomplete')
    if not inventory['scopeComplete']: source_reasons.append('device_scope_incomplete')
    catalog_current = now - timedelta(days=max_catalog_days) <= catalog['publishedAt'] <= now
    devices, offset, all_statuses, proposals = [], 0, Counter(), []
    present = {row['deviceId'] for row in inventory['devices']}
    for device in inventory['devices']:
        blockers = [code for code in source_reasons if code not in ('inventory_snapshot_incomplete', 'device_scope_incomplete')]
        if not fresh(device['observedAt']): blockers.append('software_observation_stale_or_future')
        if not catalog_current: blockers.append('catalog_stale_or_future')
        if catalog['publishedAt'] > device['observedAt']: blockers.append('catalog_newer_than_observation')
        if device['registration']['status'] != 'active': blockers.append('registration_revoked')
        if device['registration']['identityState'] != 'ok': blockers.append('device_identity_conflict')
        if device['collectionStatus'] != 'collected': blockers.append('software_not_collected')
        device_reasons = [*blockers]
        if not device['complete']: device_reasons.append('software_inventory_incomplete')
        if not device['products']: device_reasons.append('software_inventory_empty')
        products = []
        for product in device['products']:
            match = matches[offset]
            offset += 1
            mapping = catalog['products'][match['catalogIndex']] if match['catalogIndex'] is not None else None
            status = 'unknown' if blockers else match['versionStatus']
            reasons = [*blockers]
            if match['matchStatus'] != 'matched': reasons.append(match['matchStatus'])
            elif match['versionStatus'] == 'unknown': reasons.append('version_not_comparable')
            if product['architecture'] == 'unknown': reasons.append('installed_architecture_unknown')
            if mapping and mapping['architecture'] == 'any': reasons.append('catalog_any_architecture_not_detection')
            row = {**product, 'installedVersion': product['version'], 'latestVersion': mapping['latestVersion'] if mapping else None,
                'catalogArchitecture': mapping['architecture'] if mapping else None, 'matchStatus': match['matchStatus'],
                'matchCount': match['matchCount'], 'versionStatus': status, 'reasons': reasons}
            del row['version']
            products.append(row)
            all_statuses[status] += 1
            if status == 'outdated':
                stable = '|'.join((inventory['organizationId'], device['deviceId'], product['name'], product['publisher'],
                    product['architecture'], product['scope'], product['version'], mapping['latestVersion']))
                task_id = hashlib.sha256(stable.encode()).hexdigest()[:24]
                proposals.append({'taskId': task_id, 'deviceId': device['deviceId'], 'name': product['name'], 'publisher': product['publisher'],
                    'installedVersion': product['version'], 'targetVersion': mapping['latestVersion'], 'scope': product['scope'],
                    'actionCode': 'review_software_update', 'humanReviewRequired': True, 'automaticActionAllowed': False,
                    'owner': None, 'dueAt': None})
        complete = not device_reasons and all(row['versionStatus'] != 'unknown' for row in products)
        devices.append({'deviceId': device['deviceId'], 'observedAt': device['observedAt'].isoformat(),
            'comparisonComplete': complete, 'reasons': sorted(set(device_reasons)), 'products': products})
    missing = sorted(inventory['activeDeviceIds'] - present)
    if missing: source_reasons.append('active_devices_without_software_observation')
    complete = not source_reasons and catalog_current and bool(devices) and all(row['comparisonComplete'] for row in devices)
    unique_proposals = {}
    for proposal in proposals:
        if proposal['taskId'] not in unique_proposals:
            unique_proposals[proposal['taskId']] = {**proposal, 'affectedEntries': 0}
        unique_proposals[proposal['taskId']]['affectedEntries'] += 1
    return {'schemaVersion': 'sikkerheit-software-versions-v1', 'organizationId': inventory['organizationId'], 'asOf': now.isoformat(),
        'comparisonComplete': complete, 'assessmentStatus': 'outdated_detected' if all_statuses['outdated'] else 'compared' if complete else 'unknown',
        'catalog': {'revision': catalog['revision'], 'publishedAt': catalog['publishedAt'].isoformat(), 'currentAtAsOf': catalog_current},
        'inventoryCapturedAt': inventory['capturedAt'].isoformat(), 'deviceScopeCapturedAt': inventory['scopeCapturedAt'].isoformat(),
        'reasons': source_reasons, 'missingActiveDeviceIds': missing, 'devices': devices,
        'summary': {'devicesObserved': len(devices), 'productEntries': sum(all_statuses.values()),
            'versionStatuses': {key: all_statuses[key] for key in ('outdated', 'current', 'newer_than_catalog', 'unknown')},
            'matchStatuses': dict(Counter(row['matchStatus'] for device in devices for row in device['products'])),
            'proposedUpdates': len(unique_proposals)},
        'proposals': list(unique_proposals.values()),
        'limitations': ['Only the supplied reviewed catalog and machine/loaded-user registry entries are compared.',
            'Exact name/publisher and architecture only; no fuzzy CPE/channel inference.',
            'A current version is not a security pass; CVEs and vendor support are not assessed here.',
            'No API access, policy update, package installation, download or ticket creation.']}
