"""Private offline installed-software/version comparison using the shared WIN-016 matcher."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS / 'atera'))
sys.path.insert(0, str(TOOLS))
from inventory_bridge import PlanningError, moment, require
from plan_inventory import Parser, decode, positive_hours
from software_demo import demo
from software_engine import DEFAULT_ENGINE, match_products
from software_inputs import read_catalog, read_inputs
from software_report import analyze
from password_audit.private_output import PrivateOutputs
from password_audit.readers import AuditInputError, private_text


def main(argv=None):
    try:
        parser = Parser(description=__doc__)
        parser.add_argument('--demo', action='store_true')
        for key in ('inventory', 'catalog', 'device-scope'):
            parser.add_argument('--' + key, type=Path)
        parser.add_argument('--organization-id')
        parser.add_argument('--report', type=Path, required=True)
        parser.add_argument('--engine', type=Path, default=DEFAULT_ENGINE)
        parser.add_argument('--dotnet')
        parser.add_argument('--as-of')
        parser.add_argument('--max-catalog-age-days', type=positive_hours, default=7)
        parser.add_argument('--max-inventory-age-hours', type=positive_hours, default=24)
        args = parser.parse_args(argv)
        require(args.max_catalog_age_days <= 30, 'catalog_age_limit')
        paths = {'inventory': args.inventory, 'catalog': args.catalog, 'deviceScope': args.device_scope}
        require(all(path is None for path in paths.values()) and args.organization_id is None if args.demo
            else all(paths.values()) and args.organization_id is not None, 'select_software_demo_or_inputs')
        require(args.engine.is_file(), 'software_engine_not_built')
        now = moment(args.as_of) if args.as_of else datetime.now(timezone.utc)
        with PrivateOutputs({'report': args.report}) as outputs:
            if args.demo:
                raw_inventory, raw_catalog, scope, org = demo()
                raw = dict(zip(paths, (raw_inventory, raw_catalog, scope)))
                texts = {key: json.dumps(value, sort_keys=True) for key, value in raw.items()}
            else:
                texts = {key: private_text(path, 10 * 1024 * 1024) for key, path in paths.items()}
                raw = {key: decode(value) for key, value in texts.items()}
                raw_inventory, raw_catalog, scope, org = raw['inventory'], raw['catalog'], raw['deviceScope'], args.organization_id
            inventory, catalog = read_inputs(raw_inventory, scope, org), read_catalog(raw_catalog)
            products = [product for device in inventory['devices'] for product in device['products']]
            matches = match_products(products, catalog['products'], args.engine, args.dotnet)
            report = analyze(inventory, catalog, matches, now, args.max_catalog_age_days, args.max_inventory_age_hours)
            report['inputReview'] = {'syntheticDemo': args.demo, 'identityAssurance': 'operator_supplied_not_authenticated',
                'inputContentSha256': {key: hashlib.sha256(value.encode('utf-8')).hexdigest() for key, value in texts.items()},
                'fingerprintMode': 'sorted_json_demo' if args.demo else 'utf8_decoded_text_without_bom',
                'engineSha256': hashlib.sha256(args.engine.read_bytes()).hexdigest()}
            outputs.write('report', report)
        print(json.dumps({'comparisonComplete': report['comparisonComplete'], 'assessmentStatus': report['assessmentStatus'],
            'syntheticDemo': args.demo, 'summary': report['summary']}))
        return 0 if report['comparisonComplete'] else 2
    except (PlanningError, AuditInputError) as error:
        print(json.dumps({'failed': True, 'errorCode': str(error)}), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(json.dumps({'failed': True, 'errorCode': 'cancelled'}), file=sys.stderr)
        return 130
    except Exception:
        print(json.dumps({'failed': True, 'errorCode': 'local_software_comparison_failed'}), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
