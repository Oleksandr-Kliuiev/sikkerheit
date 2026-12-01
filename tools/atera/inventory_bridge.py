"""Convert minimized local exports using explicit reviewed IDs. Never infer a binding from a name."""
from datetime import timedelta
import re

from inventory_snapshots import InvalidSnapshot, guid, name, read_snapshot, timestamp, version


class PlanningError(ValueError):
    """Static codes only; source values and paths must not appear in errors."""


def require(condition, code):
    if not condition:
        raise PlanningError(code)


def rows(value, code, maximum=10000):
    require(isinstance(value, list) and len(value) <= maximum, code)
    require(all(isinstance(item, dict) for item in value), code)
    return value


def positive_id(value):
    require(isinstance(value, str) and re.fullmatch(r'[1-9][0-9]{0,17}', value) is not None, 'invalid_external_id')
    return int(value)


def canonical_guid(value):
    try:
        result = guid(value, 'id')
        require(result == value and result != '00000000-0000-0000-0000-000000000000', 'invalid_uuid')
        return result
    except InvalidSnapshot:
        raise PlanningError('invalid_uuid') from None


def moment(value):
    require(isinstance(value, str) and len(value) <= 64, 'invalid_timestamp')
    try:
        return timestamp(value, 'timestamp')
    except (InvalidSnapshot, OverflowError):
        raise PlanningError('invalid_timestamp') from None


def label(value):
    try:
        return name('' if value is None else value)
    except InvalidSnapshot:
        raise PlanningError('invalid_device_label') from None


def boolean(value):
    require(type(value) is bool, 'explicit_completeness_required')
    return value


def _atera(document):
    require(isinstance(document, dict) and document.get('schemaVersion') == 'atera-readonly-inventory-v1', 'invalid_atera_export')
    captured = moment(document.get('capturedAt'))
    complete = boolean(document.get('complete'))
    customers, agents = set(), {}
    for row in rows(document.get('customers'), 'invalid_atera_customers', 2000):
        customer = positive_id(row.get('customerId'))
        require(customer not in customers, 'duplicate_customer_id')
        customers.add(customer)
    for row in rows(document.get('agents'), 'invalid_atera_agents', 2000):
        agent, customer = positive_id(row.get('agentId')), positive_id(row.get('customerId'))
        require(agent not in agents, 'duplicate_agent_id')
        require(customer in customers, 'agent_customer_not_in_export')
        agents[agent] = {'agentId': agent, 'customerId': customer, 'name': label(row.get('name'))}
    return captured, complete, customers, agents


def _sikkerheit(document):
    require(isinstance(document, dict) and document.get('schemaVersion') == 'sikkerheit-device-export-v1', 'invalid_sikkerheit_export')
    captured, complete = moment(document.get('capturedAt')), boolean(document.get('complete'))
    organizations, owners, total = {}, {}, 0
    for row in rows(document.get('organizations'), 'invalid_organizations', 100):
        org = canonical_guid(row.get('organizationId'))
        require(org not in organizations, 'duplicate_organization_id')
        pages = []
        for page in rows(row.get('pages'), 'invalid_pages', 1000):
            require(set(page) == {'cursor', 'items', 'nextCursor'}, 'invalid_page_fields')
            for cursor in (page['cursor'], page['nextCursor']):
                require(cursor is None or isinstance(cursor, str) and 1 <= len(cursor) <= 4096, 'invalid_cursor')
            devices = []
            for device in rows(page['items'], 'invalid_devices'):
                total += 1
                require(total <= 10000, 'device_limit')
                device_id = canonical_guid(device.get('id'))
                require(device_id not in owners, 'duplicate_device_id')
                owners[device_id] = org
                require(device.get('status') in ('active', 'revoked'), 'invalid_device_status')
                require(device.get('identityState') in ('ok', 'identity_conflict'), 'invalid_identity_state')
                seen, agent_version = device.get('lastSeenAt'), device.get('agentVersion')
                if seen is not None:
                    moment(seen)
                if agent_version is not None:
                    try:
                        version(agent_version)
                    except InvalidSnapshot:
                        raise PlanningError('invalid_agent_version') from None
                devices.append({'id': device_id, 'displayName': label(device.get('displayName')),
                    'status': device['status'], 'identityState': device['identityState'],
                    'lastSeenAt': seen, 'agentVersion': agent_version})
            pages.append({'cursor': page['cursor'], 'items': devices, 'nextCursor': page['nextCursor']})
        organizations[org] = {'organizationId': org, 'pages': pages}
    return captured, complete, organizations, owners


def prepare(atera, sikkerheit, bindings, now):
    """Return the existing reconciliation input plus review metadata, stripped to allowlisted fields."""
    a_at, a_complete, customers, agents = _atera(atera)
    s_at, s_complete, organizations, owners = _sikkerheit(sikkerheit)
    require(isinstance(bindings, dict) and set(bindings) ==
        {'schemaVersion', 'reviewId', 'reviewedAt', 'customerMappings', 'deviceMappings'}
        and bindings['schemaVersion'] == 'sikkerheit-inventory-bindings-v1', 'invalid_bindings')
    review_id, reviewed = canonical_guid(bindings['reviewId']), moment(bindings['reviewedAt'])
    require(reviewed <= now + timedelta(minutes=5), 'binding_review_in_future')
    customer_links, org_links = {}, set()
    for row in rows(bindings['customerMappings'], 'invalid_customer_mappings', 100):
        require(set(row) == {'customerId', 'organizationId'}, 'invalid_customer_mapping_fields')
        customer, org = positive_id(row['customerId']), canonical_guid(row['organizationId'])
        require(customer in customers, 'mapped_customer_not_in_export')
        require(customer not in customer_links and org not in org_links, 'customer_mapping_not_one_to_one')
        customer_links[customer] = org
        org_links.add(org)
    require(bool(customer_links), 'empty_customer_scope')
    device_links, linked_devices = [], set()
    linked_agents = set()
    for row in rows(bindings['deviceMappings'], 'invalid_device_mappings', 2000):
        require(set(row) == {'agentId', 'customerId', 'organizationId', 'deviceId'}, 'invalid_device_mapping_fields')
        agent, customer = positive_id(row['agentId']), positive_id(row['customerId'])
        org, device = canonical_guid(row['organizationId']), canonical_guid(row['deviceId'])
        require(customer_links.get(customer) == org, 'binding_crosses_customer')
        require(agent not in agents or agents[agent]['customerId'] == customer, 'binding_crosses_customer')
        require(device not in owners or owners[device] == org, 'binding_crosses_organization')
        require(agent not in linked_agents and device not in linked_devices, 'device_mapping_not_one_to_one')
        linked_agents.add(agent)
        linked_devices.add(device)
        device_links.append({'agentId': agent, 'organizationId': org, 'deviceId': device})
    document = {'schemaVersion': 1,
        'atera': {'capturedAt': a_at.isoformat(), 'complete': a_complete,
            'agents': [agents[key] for key in sorted(agents) if agents[key]['customerId'] in customer_links]},
        'sikkerheit': {'capturedAt': s_at.isoformat(), 'complete': s_complete,
            'organizations': [organizations[org] for org in sorted(org_links) if org in organizations]},
        'customerMappings': [{'customerId': customer, 'organizationId': org} for customer, org in sorted(customer_links.items())],
        'deviceMappings': sorted(device_links, key=lambda row: row['agentId'])}
    try:
        read_snapshot(document)  # Reuse the actual cursor-chain and reconciliation invariants.
    except InvalidSnapshot:
        raise PlanningError('invalid_reconciliation_pages') from None
    metadata = {'reviewId': review_id, 'reviewedAt': reviewed.isoformat(),
        'identityAssurance': 'operator_asserted_not_independently_verified',
        'outsideScopeAgentsExcluded': len(agents) - len(document['atera']['agents'])}
    return document, metadata
