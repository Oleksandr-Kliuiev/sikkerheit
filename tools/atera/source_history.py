"""Bounded normalization of reported installation history. Never asserts current protection or a security result."""
from datetime import timedelta
import re

from inventory_bridge import PlanningError, moment, require

FAMILIES = ('XProtectPlistConfigData', 'XProtectPayloads')
PATTERN = re.compile(r'^(XProtectPlistConfigData|XProtectPayloads) \(([0-9]{1,12}(?:\.[0-9]{1,12}){0,3})\)$')


def quality(value, now, hours=24):
    if value is None:
        return 'unknown_source_time'
    try:
        at = moment(value)
    except PlanningError:
        return 'invalid_source_time'
    if at > now + timedelta(minutes=5):
        return 'future_source_time'
    return 'stale' if at < now - timedelta(hours=hours) else 'fresh'


def history(patch, now):
    require(isinstance(patch, dict), 'invalid_patch_history')
    state = quality(patch.get('sourceAt'), now)
    items = patch.get('items')
    require(items is None or isinstance(items, list) and len(items) <= 2000, 'invalid_patch_items')
    result = {'meaning': 'reported_installation_history', 'currentProtectionConfirmed': False,
              'assessmentEligible': False, 'sourceAt': patch.get('sourceAt'), 'quality': state, 'families': {}}
    for family in FAMILIES:
        found, invalid = [], False
        for item in items or []:
            require(isinstance(item, dict), 'invalid_patch_item')
            name = item.get('name')
            if not isinstance(name, str) or not name.startswith(family):
                continue
            match = PATTERN.fullmatch(name)
            if match is None:
                invalid = True
                continue
            try:
                at = moment(item.get('installDate'))
                source = moment(patch.get('sourceAt'))
                if at > source + timedelta(minutes=5):
                    raise PlanningError('future_install_event')
                found.append((at, match.group(2)))
            except PlanningError:
                invalid = True
        row = {'status': 'unavailable' if items is None else 'no_reported_history', 'latestReportedInstall': None}
        if invalid:
            row['status'] = 'ambiguous_or_invalid_history'
        elif found:
            latest = max(at for at, _ in found)
            versions = {version for at, version in found if at == latest}
            if len(versions) != 1:
                row['status'] = 'ambiguous_or_invalid_history'
            else:
                row.update(status='reported', latestReportedInstall={
                    'version': next(iter(versions)), 'installedAt': latest.isoformat()})
        result['families'][family] = row
    return result


def validate_history(reported, independent, now):
    """Compare the latest received events, not a receipt/current-version assertion or a complete lifetime history."""
    if independent is None:
        return {'status': 'not_independently_checked', 'matches': 0, 'differences': []}
    require(independent.get('meaning') == 'installation_history_not_current_effective_state', 'wrong_history_semantics')
    if quality(independent.get('capturedAt'), now) != 'fresh' or reported['quality'] != 'fresh':
        return {'status': 'unqualified_time', 'matches': 0, 'differences': []}
    events = independent.get('events')
    require(isinstance(events, list) and len(events) <= 10000, 'invalid_independent_history')
    matches, differences = 0, []
    for family, row in reported['families'].items():
        available = []
        for event in events:
            require(isinstance(event, dict), 'invalid_independent_history_item')
            if event.get('name') == family:
                available.append((moment(event.get('installedAt')), event.get('version')))
        if not available or row['status'] != 'reported':
            differences.append(family)
            continue
        at = max(at for at, _ in available)
        versions = {version for when, version in available if when == at}
        if len(versions) == 1 and row['latestReportedInstall'] == {'version': next(iter(versions)), 'installedAt': at.isoformat()}:
            matches += 1
        else:
            differences.append(family)
    return {'status': 'sample_verified' if matches == len(FAMILIES) else 'different_or_incomplete',
            'matches': matches, 'differences': differences}
