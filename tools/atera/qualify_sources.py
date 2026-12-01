"""Compare minimized source snapshots offline. No network, collector disable, policy edit, finding or report write."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS / 'atera'))
sys.path.insert(0, str(TOOLS))
from inventory_bridge import PlanningError, canonical_guid, moment, require
from password_audit.private_output import PrivateOutputs
from password_audit.readers import AuditInputError, private_text
from source_qualification import qualify


def decode(text):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, 'duplicate_json_key')
            value[key] = item
        return value
    try:
        return json.loads(text, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(PlanningError('nonfinite_json')))
    except (ValueError, TypeError):
        raise PlanningError('invalid_json') from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('scope', 'atera', 'native', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--history', action='append', default=[], help='Reviewed device UUID=local history JSON; not a name match.')
    parser.add_argument('--as-of')
    args = parser.parse_args(argv)
    try:
        texts = {key: private_text(getattr(args, key), 10 * 1024 * 1024) for key in ('scope', 'atera', 'native')}
        inputs = {key: decode(text) for key, text in texts.items()}
        histories = {}
        for arg in args.history:
            device, separator, path = arg.partition('=')
            require(separator == '=' and bool(path), 'invalid_history_argument')
            device = canonical_guid(device)
            require(device not in histories, 'duplicate_history_device')
            text = private_text(Path(path), 2 * 1024 * 1024)
            texts['history:' + device] = text
            histories[device] = decode(text)
        now = moment(args.as_of) if args.as_of else datetime.now(timezone.utc)
        result = qualify(inputs['scope'], inputs['atera'], inputs['native'], now, histories)
        result['inputSha256'] = {key: hashlib.sha256(text.encode()).hexdigest() for key, text in texts.items()}
        with PrivateOutputs({'qualification': args.output}) as output:
            output.write('qualification', result)
        print(json.dumps({'comparisonComplete': result['comparisonComplete'], **result['summary'], 'changesApplied': False}))
        return 0 if result['comparisonComplete'] else 2
    except (PlanningError, AuditInputError) as error:
        print(json.dumps({'failed': True, 'errorCode': str(error)}), file=sys.stderr)
        return 1
    except Exception:
        print(json.dumps({'failed': True, 'errorCode': 'source_qualification_failed'}), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
