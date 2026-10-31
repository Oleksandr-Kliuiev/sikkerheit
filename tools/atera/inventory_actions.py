"""Operational proposals derived from reconciliation; never installation or ticket commands."""
from collections import Counter
from datetime import timedelta
import hashlib

from inventory_snapshots import timestamp

# Stable action codes make repeats recognizable; they do not represent accepted tickets or findings.
ACTIONS = {
    'identity_conflict': ('high', 'investigate_identity', 'Verify device identity before trusting its observations.'),
    'revoked': ('normal', 'review_revoked_binding', 'Check whether revocation was intended; review this binding before any enrollment.'),
    'unlinked_agent': ('normal', 'verify_binding', 'Verify exact IDs with the technician; a matching name does not prove an installation is missing.'),
    'unlinked_device': ('normal', 'verify_binding', 'Check the selected Atera scope and exact device binding; do not link by name.'),
    'mapped_device_missing': ('normal', 'verify_registration', 'The linked registration is absent from the fresh complete snapshot. Verify the binding and installation locally.'),
    'mapped_atera_agent_missing': ('normal', 'verify_atera_membership', 'The linked agent is absent from the fresh complete Atera snapshot. Check removal, replacement or a changed customer.'),
    'last_seen_old': ('normal', 'restore_contact', 'Check expected uptime, service and connectivity. RMM online presence is not confirmed.'),
    'version_below_minimum': ('normal', 'review_agent_update', 'Review the explicitly selected minimum and approved artifact before scheduling an agent update.'),
    'version_unknown': ('low', 'verify_agent_version', 'Obtain the agent version; no update requirement can be established yet.'),
    'clock_inconsistent': ('normal', 'verify_device_clock', 'Check device time and timestamps before treating the contact as recent.'),
    'coverage_unconfirmed': ('high', 'refresh_inventory', 'Obtain complete fresh source pages before concluding that a registration is missing.'),
    'organization_coverage_unconfirmed': ('high', 'refresh_inventory', 'Obtain all device pages for this organization and check source freshness.'),
}
ORDER = {'high': 0, 'normal': 1, 'low': 2}


def action_plan(snapshot, report, metadata, now, stale_hours=48):
    tasks = {}

    def propose(org, agent, device, kind):
        priority, action, instruction = ACTIONS[kind]
        key = (org, agent, device, action)
        if key not in tasks:
            stable = '|'.join((org, str(agent or ''), device or '', action))
            tasks[key] = {'taskId': hashlib.sha256(stable.encode()).hexdigest()[:24], 'organizationId': org,
                'agentId': agent, 'deviceId': device, 'priority': priority, 'actionCode': action,
                'instruction': instruction, 'reasons': [], 'status': 'proposed', 'owner': None, 'dueAt': None,
                'humanReviewRequired': True, 'automaticActionAllowed': False, 'blockedBy': []}
        if kind not in tasks[key]['reasons']:
            tasks[key]['reasons'].append(kind)

    organizations = []
    for customer, org in sorted(snapshot['customers'].items()):
        organization = snapshot['organizations'].get(org)
        scoped_agents = [row for row in snapshot['agents'].values() if row['customerId'] == customer]
        observed_active, observed_fresh = 0, 0
        for agent in scoped_agents:
            link = snapshot['deviceMappings'].get(agent['agentId'])
            device = organization['devices'].get(link['deviceId']) if link and organization else None
            if device and device['status'] == 'active' and device['identityState'] == 'ok':
                observed_active += 1
                seen = timestamp(device['lastSeenAt'], 'lastSeenAt') if device.get('lastSeenAt') else None
                if seen and now - timedelta(hours=stale_hours) <= seen <= now + timedelta(minutes=5):
                    observed_fresh += 1
        complete = report['snapshots']['ateraCompleteAndFresh'] and report['snapshots']['sikkerheitCompleteAndFresh'] \
            and organization is not None and organization['complete']
        if not complete:
            propose(org, None, None, 'organization_coverage_unconfirmed')
        organizations.append({'customerId': customer, 'organizationId': org, 'comparisonComplete': complete,
            'ateraAgentsObserved': len(scoped_agents), 'mappedActiveRegistrationsObserved': observed_active,
            'recentContactRegistrationsObserved': observed_fresh,
            'mappingCoveragePercent': round(100 * observed_active / len(scoped_agents), 1) if complete and scoped_agents else None,
            'emptyAteraInventory': complete and not scoped_agents, 'rmmOnlinePresenceConfirmed': False})
    for issue in report['issues']:
        propose(issue['organizationId'], issue['agentId'], issue['deviceId'], issue['kind'])
    refresh = {row['organizationId']: row['taskId'] for row in tasks.values()
        if row['actionCode'] == 'refresh_inventory' and row['agentId'] is None}
    identities = {(row['organizationId'], row['deviceId']): row['taskId'] for row in tasks.values()
        if row['actionCode'] == 'investigate_identity'}
    for row in tasks.values():
        if row['actionCode'] != 'refresh_inventory':
            blockers = [refresh.get(row['organizationId']), identities.get((row['organizationId'], row['deviceId']))]
            row['blockedBy'] = sorted({value for value in blockers if value and value != row['taskId']})
    ordered = sorted(tasks.values(), key=lambda row: (ORDER[row['priority']], len(row['blockedBy']),
        row['organizationId'], row['actionCode'], row['taskId']))
    for row in ordered:
        row['reasons'].sort()
    return {'schemaVersion': 'sikkerheit-inventory-actions-v1', 'asOf': now.isoformat(),
        'comparisonComplete': report['comparisonComplete'], 'review': metadata, 'organizations': organizations,
        'summary': {'organizations': len(organizations), 'proposedTasks': len(ordered),
            'tasksByPriority': dict(sorted(Counter(row['priority'] for row in ordered).items()))}, 'tasks': ordered,
        'limitations': ['Operator-supplied IDs are not independently authenticated device identity.',
            'Mapping coverage is not security check coverage or proof of a complete physical fleet.',
            'Stale or partial inventory cannot establish absence; empty inventory has no percentage.',
            'No API calls, deployments, ticket creation, owner assignment or automatic remediation.']}
