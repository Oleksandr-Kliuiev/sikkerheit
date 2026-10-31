"""Prepare a private local reconciliation bundle and technician proposals. No network access."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS / 'atera'))
sys.path.insert(0, str(TOOLS))
from inventory_actions import action_plan
from inventory_bridge import PlanningError, moment, prepare, require
from inventory_snapshots import InvalidSnapshot, read_snapshot, version
from reconciliation import reconcile
# Reuse the descriptor/ACL-checked local JSON I/O already exercised by password-audit QA.
# These utilities do not invoke password analysis, browser access or a network client.
from password_audit.private_output import PrivateOutputs
from password_audit.readers import AuditInputError, private_text


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        raise PlanningError('invalid_arguments')


def decode(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'duplicate_json_key')
            result[key] = value
        return result
    def constant(_value):
        raise PlanningError('invalid_json')
    try:
        return json.loads(text, object_pairs_hook=unique, parse_constant=constant)
    except PlanningError:
        raise
    except (ValueError, RecursionError):
        raise PlanningError('invalid_json') from None


def demo_inputs():
    fixture = decode(Path(__file__).with_name('examples').joinpath('pilot-snapshot.json').read_text(encoding='utf-8'))
    at = fixture['atera']['capturedAt']
    bindings = {'schemaVersion': 'sikkerheit-inventory-bindings-v1',
        'reviewId': '00000000-0000-4000-8000-000000000010', 'reviewedAt': at,
        'customerMappings': [{**row, 'customerId': str(row['customerId'])} for row in fixture['customerMappings']],
        'deviceMappings': [{**row, 'agentId': str(row['agentId']), 'customerId': str(next(
            mapping['customerId'] for mapping in fixture['customerMappings'] if mapping['organizationId'] == row['organizationId']))}
            for row in fixture['deviceMappings']]}
    atera = {'schemaVersion': 'atera-readonly-inventory-v1', 'capturedAt': at, 'complete': True,
        'customers': [{'customerId': row['customerId']} for row in bindings['customerMappings']],
        'agents': [{**row, 'agentId': str(row['agentId']), 'customerId': str(row['customerId'])} for row in fixture['atera']['agents']]}
    sikkerheit = {'schemaVersion': 'sikkerheit-device-export-v1', **fixture['sikkerheit']}
    return {'atera': atera, 'sikkerheit': sikkerheit, 'bindings': bindings}


def positive_hours(value):
    try:
        result = int(value)
        require(str(result) == value and 1 <= result <= 8760, 'invalid_hours')
        return result
    except ValueError:
        raise PlanningError('invalid_hours') from None


def main(argv=None):
    directory, directory_identity, success = None, None, False
    try:
        parser = Parser(description=__doc__)
        parser.add_argument('--demo', action='store_true')
        for key in ('atera', 'sikkerheit', 'bindings'):
            parser.add_argument('--' + key, type=Path)
        parser.add_argument('--output-directory', type=Path, required=True)
        parser.add_argument('--as-of')
        parser.add_argument('--minimum-agent-version')
        parser.add_argument('--stale-hours', type=positive_hours, default=48)
        parser.add_argument('--snapshot-max-age-hours', type=positive_hours, default=24)
        args = parser.parse_args(argv)
        selected = {key: getattr(args, key) for key in ('atera', 'sikkerheit', 'bindings')}
        require(all(path is None for path in selected.values()) if args.demo else all(selected.values()), 'select_demo_or_three_inputs')
        if args.minimum_agent_version:
            try:
                version(args.minimum_agent_version)
            except InvalidSnapshot:
                raise PlanningError('invalid_minimum_agent_version') from None
        now = moment(args.as_of) if args.as_of else datetime.now(timezone.utc)
        directory = args.output_directory.absolute()
        directory.mkdir(mode=0o700)  # New bundle only; never reuse an existing destination.
        info = directory.lstat()
        directory_identity = (info.st_dev, info.st_ino)
        paths = {key: directory / (key + '.json') for key in ('normalized', 'reconciliation', 'actions')}
        with PrivateOutputs(paths) as output:
            if args.demo:
                inputs = demo_inputs()
                fingerprints = {key: hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest() for key, value in inputs.items()}
            else:
                texts = {key: private_text(path, 10 * 1024 * 1024) for key, path in selected.items()}
                fingerprints = {key: hashlib.sha256(text.encode()).hexdigest() for key, text in texts.items()}
                inputs = {key: decode(text) for key, text in texts.items()}
            normalized, metadata = prepare(inputs['atera'], inputs['sikkerheit'], inputs['bindings'], now)
            metadata.update(inputContentSha256=fingerprints, syntheticDemo=args.demo,
                fingerprintMode='sorted_json_demo' if args.demo else 'utf8_decoded_text_without_bom')
            snapshot = read_snapshot(normalized)
            report = reconcile(snapshot, now, args.minimum_agent_version, args.stale_hours, args.snapshot_max_age_hours)
            report['review'] = metadata
            plan = action_plan(snapshot, report, metadata, now, args.stale_hours)
            for key, value in (('normalized', normalized), ('reconciliation', report), ('actions', plan)):
                output.write(key, value)
        success = True
        print(json.dumps({'comparisonComplete': report['comparisonComplete'], 'syntheticDemo': args.demo,
            'organizations': plan['summary']['organizations'], 'proposedTasks': plan['summary']['proposedTasks']}))
        return 0 if report['comparisonComplete'] else 2
    except (PlanningError, AuditInputError) as error:
        print(json.dumps({'failed': True, 'errorCode': str(error)}), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(json.dumps({'failed': True, 'errorCode': 'cancelled'}), file=sys.stderr)
        return 130
    except Exception:
        print(json.dumps({'failed': True, 'errorCode': 'local_inventory_planning_failed'}), file=sys.stderr)
        return 1
    finally:
        if not success and directory_identity is not None:
            try:
                info = directory.lstat()
                if (info.st_dev, info.st_ino) == directory_identity:
                    directory.rmdir()  # Empty own folder only. Never recursively delete a bundle.
            except OSError:
                print(json.dumps({'failed': True, 'errorCode': 'bundle_cleanup_incomplete'}), file=sys.stderr)


if __name__ == '__main__':
    raise SystemExit(main())
