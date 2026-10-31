"""Intentionally invented products/versions. No vendor-currentness claim or real device data."""
from plan_inventory import demo_inputs
from inventory_bridge import prepare, moment

AS_OF = '2026-10-17T12:00:00Z'


def demo():
    inputs = demo_inputs()
    scope, _metadata = prepare(**inputs, now=moment(AS_OF))
    org = scope['customerMappings'][0]['organizationId']
    devices = scope['sikkerheit']['organizations'][0]['pages'][0]['items']
    def product(name, version, architecture='x64', scope='machine', publisher='Demo Vendor'):
        return {'name': name, 'publisher': publisher, 'version': version, 'architecture': architecture, 'scope': scope}
    def mapping(name, latest):
        return {'name': name, 'publisher': 'Demo Vendor', 'architecture': 'x64', 'latestVersion': latest,
            'cpe': None, 'advisoriesComplete': False, 'advisories': []}
    catalog = {'revision': 'synthetic-demo-not-a-production-catalog', 'publishedAt': '2026-10-17T11:00:00Z',
        'products': [mapping('Demo Browser', '1.10'), mapping('Demo Current', '2.0'),
            mapping('Demo Ahead', '2.0'), mapping('Demo Preview', '1.0')]}
    products = [product('Demo Browser', '1.9'), product('Demo Current', '2.0.0'), product('Demo Ahead', '3.0'),
        product('Demo Missing', '5.0'), product('Demo Preview', '1.0-beta'),
        product('Demo Browser', '1.9', scope='loaded_user'), product('Demo Browser', '1.9', publisher='Other Vendor')]
    inventory = {'schemaVersion': 'sikkerheit-software-inventory-v1', 'organizationId': org, 'capturedAt': AS_OF,
        'complete': True, 'devices': [
            {'deviceId': devices[0]['id'], 'observedAt': AS_OF, 'collectionStatus': 'collected',
                'evidence': {'products': products, 'complete': True, 'scope': 'machine_and_loaded_users'}},
            {'deviceId': devices[1]['id'], 'observedAt': AS_OF, 'collectionStatus': 'collected',
                'evidence': {'products': [product('Demo Browser', '1.0', 'x86')], 'complete': False, 'scope': 'machine_and_loaded_users'}}]}
    return inventory, catalog, scope, org
