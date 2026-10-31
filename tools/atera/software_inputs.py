"""Validate local software evidence and a reviewed version catalog; no live collection."""
import unicodedata

from inventory_bridge import PlanningError, boolean, canonical_guid, moment, require, rows
from inventory_snapshots import InvalidSnapshot, read_snapshot


def text(value, maximum, code):
    require(isinstance(value, str) and 1 <= len(value) <= maximum and not any(
        unicodedata.category(char) in ('Cc', 'Cf', 'Cs') for char in value), code)
    return value


def read_catalog(document):
    require(isinstance(document, dict) and {'revision', 'publishedAt', 'products'} <= document.keys()
        and document.keys() <= {'revision', 'publishedAt', 'products', 'kev'}, 'invalid_catalog')
    if document.get('kev') is not None:
        from software_kev import validate_enrichment
        validate_enrichment(document['kev'])
    revision = text(document['revision'], 80, 'invalid_catalog_revision')
    published = moment(document['publishedAt'])
    products = []
    for row in rows(document['products'], 'invalid_catalog_products', 100):
        require(set(row) == {'name', 'publisher', 'architecture', 'latestVersion', 'cpe', 'advisoriesComplete', 'advisories'},
            'invalid_catalog_product_fields')
        require(row['architecture'] in ('x64', 'x86', 'arm64', 'any'), 'invalid_catalog_architecture')
        name = text(row['name'], 160, 'invalid_product_name')
        publisher = text(row['publisher'], 160, 'invalid_publisher')
        if row['latestVersion'] is not None:
            text(row['latestVersion'], 80, 'invalid_latest_version')
        if row['cpe'] is not None:
            text(row['cpe'], 512, 'invalid_cpe')
        boolean(row['advisoriesComplete'])
        # CVE applicability is evaluated by server WIN-016, not this version-only report.
        for advisory in rows(row['advisories'], 'invalid_advisories', 500):
            require(set(advisory) == {'id', 'exactVersion', 'startIncluding', 'startExcluding', 'endIncluding', 'endExcluding'},
                'invalid_advisory_fields')
            text(advisory['id'], 32, 'invalid_advisory_id')
            for key, value in advisory.items():
                if key != 'id' and value is not None:
                    text(value, 80, 'invalid_advisory_version')
        products.append({'name': name, 'publisher': publisher, 'architecture': row['architecture'], 'latestVersion': row['latestVersion']})
    return {'revision': revision, 'publishedAt': published, 'products': products}


def read_inputs(document, scope, organization_id):
    organization_id = canonical_guid(organization_id)
    require(isinstance(document, dict) and set(document) ==
        {'schemaVersion', 'organizationId', 'capturedAt', 'complete', 'devices'}
        and document['schemaVersion'] == 'sikkerheit-software-inventory-v1', 'invalid_software_inventory')
    require(document['organizationId'] == organization_id, 'software_organization_mismatch')
    captured, complete = moment(document['capturedAt']), boolean(document['complete'])
    try:
        snapshot = read_snapshot(scope)
    except (InvalidSnapshot, TypeError, KeyError):
        raise PlanningError('invalid_device_scope') from None
    organization = snapshot['organizations'].get(organization_id)
    require(organization is not None and organization_id in snapshot['customers'].values(), 'organization_not_in_device_scope')
    result, seen, total = [], set(), 0
    for row in rows(document['devices'], 'invalid_software_devices', 2000):
        require(set(row) == {'deviceId', 'observedAt', 'collectionStatus', 'evidence'}, 'invalid_software_device_fields')
        device_id = canonical_guid(row['deviceId'])
        require(device_id not in seen, 'duplicate_software_device')
        seen.add(device_id)
        require(device_id in organization['devices'], 'software_device_outside_scope')
        observed = moment(row['observedAt'])
        require(observed <= captured, 'software_observed_after_capture')
        status, evidence = row['collectionStatus'], row['evidence']
        require(status in ('collected', 'unavailable', 'error'), 'invalid_software_collection_status')
        products = []
        if status == 'collected':
            require(isinstance(evidence, dict) and set(evidence) == {'products', 'complete', 'scope'}
                and evidence['scope'] == 'machine_and_loaded_users', 'invalid_software_evidence')
            boolean(evidence['complete'])
            for product in rows(evidence['products'], 'invalid_installed_products', 500):
                require(set(product) == {'name', 'publisher', 'version', 'architecture', 'scope'}, 'invalid_installed_product_fields')
                require(product['architecture'] in ('x64', 'x86', 'arm64', 'unknown'), 'invalid_installed_architecture')
                require(product['scope'] in ('machine', 'loaded_user'), 'invalid_product_scope')
                products.append({'name': text(product['name'], 160, 'invalid_product_name'),
                    'publisher': text(product['publisher'], 160, 'invalid_publisher'),
                    'version': text(product['version'], 80, 'invalid_installed_version'),
                    'architecture': product['architecture'], 'scope': product['scope']})
            total += len(products)
            require(total <= 10000, 'software_product_limit')
        else:
            require(evidence is None, 'uncollected_evidence_must_be_null')
        result.append({'deviceId': device_id, 'observedAt': observed, 'collectionStatus': status,
            'complete': status == 'collected' and evidence['complete'], 'products': products,
            'registration': organization['devices'][device_id]})
    return {'organizationId': organization_id, 'capturedAt': captured, 'complete': complete, 'devices': result,
        'scopeCapturedAt': snapshot['sikkerheitCapturedAt'],
        'scopeComplete': snapshot['sikkerheitComplete'] and organization['complete'],
        'activeDeviceIds': {key for key, value in organization['devices'].items() if value['status'] == 'active'}}
