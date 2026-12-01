"""Bind one explicit Windows agent software diagnostic to reviewed device IDs, entirely offline."""
from datetime import datetime, timedelta, timezone
import copy
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inventory_bridge import PlanningError, canonical_guid, moment, require
from plan_inventory import Parser, decode
from software_inputs import read_inputs
from password_audit.private_output import PrivateOutputs
from password_audit.readers import AuditInputError, private_text


def bind(document, scope, organization_id, device_id, now):
    organization_id, device_id = canonical_guid(organization_id), canonical_guid(device_id)
    require(isinstance(document, dict) and set(document) == {'schemaVersion', 'capturedAt', 'platform', 'checkId',
        'collectionStatus', 'reasonCode', 'evidence', 'identityBound', 'allUserProfilesCovered'}, 'invalid_native_software_diagnostic')
    require(document['schemaVersion'] == 'sikkerheit-windows-software-diagnostic-v1' and document['platform'] == 'windows'
        and document['checkId'] == 'WIN-015' and document['identityBound'] is False
        and document['allUserProfilesCovered'] is False, 'unsupported_software_diagnostic')
    observed = moment(document['capturedAt'])
    require(observed <= now + timedelta(minutes=5), 'software_observation_in_future')
    status = document['collectionStatus']
    require(status in ('collected', 'unavailable', 'error'), 'invalid_software_collection_status')
    require(document['reasonCode'] is None if status == 'collected' else document['reasonCode'] in
        ('native_windows_64_required', 'software_inventory_failed'), 'invalid_software_reason')
    inventory = {'schemaVersion': 'sikkerheit-software-inventory-v1', 'organizationId': organization_id,
        'capturedAt': document['capturedAt'], 'complete': False,
        'devices': [{'deviceId': device_id, 'observedAt': document['capturedAt'], 'collectionStatus': status,
            'evidence': copy.deepcopy(document['evidence'])}]}
    checked = read_inputs(inventory, scope, organization_id)
    registration = checked['devices'][0]['registration']
    require(registration['status'] == 'active' and registration['identityState'] == 'ok', 'software_device_not_active_and_unique')
    # The single-device export never claims a complete fleet, even if its registry read was complete.
    return inventory


def main(argv=None):
    try:
        parser = Parser(description=__doc__)
        for name in ('diagnostic', 'device-scope', 'output'): parser.add_argument('--' + name, type=Path, required=True)
        parser.add_argument('--organization-id', required=True); parser.add_argument('--device-id', required=True)
        args = parser.parse_args(argv)
        with PrivateOutputs({'inventory': args.output}) as outputs:
            document = decode(private_text(args.diagnostic, 2 * 1024 * 1024))
            scope = decode(private_text(args.device_scope, 10 * 1024 * 1024))
            inventory = bind(document, scope, args.organization_id, args.device_id, datetime.now(timezone.utc))
            outputs.write('inventory', inventory)
        print(json.dumps({'importedDevices': 1, 'fleetComplete': False, 'identityAssurance': 'operator_supplied_not_authenticated'}))
        return 0
    except (PlanningError, AuditInputError) as error:
        print(json.dumps({'failed': True, 'errorCode': str(error)}), file=sys.stderr); return 1
    except Exception:
        print(json.dumps({'failed': True, 'errorCode': 'local_software_import_failed'}), file=sys.stderr); return 1


if __name__ == '__main__': raise SystemExit(main())
