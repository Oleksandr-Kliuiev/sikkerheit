"""Compare saved policy modes without printing identities or evidence."""
import argparse
import json
from pathlib import Path

COUNTS = {'M365': 12, 'WIN': 24, 'MAC': 10, 'LIN': 12, 'SYS': 9}
EXPECTED = {f'{prefix}-{i:03}' for prefix, count in COUNTS.items() for i in range(1, count + 1)}


def configuration(policy):
    config = policy['configuration']
    if isinstance(config, str):
        config = json.loads(config)
    checks = config['checks']
    active_list = config['activeCheckIds']
    active = set(active_list)
    if (not set(checks) <= EXPECTED or not active <= set(checks)
            or len(active) != len(active_list)):
        raise ValueError('unexpected catalog')
    if any(row['assessmentMode'] not in ('assessed', 'informational') for row in checks.values()):
        raise ValueError('unexpected mode')
    return checks, active


def label(check, config):
    checks, active = config
    if check not in checks:
        return 'нет записи' if check.startswith('SYS-') else 'выкл.; нет записи'
    mode = checks[check]['assessmentMode']
    if check.startswith('SYS-'):
        return 'сервер: оценка' if mode == 'assessed' else 'сервер: инфо'
    if check not in active:
        return 'выкл.'
    if check == 'M365-007':
        return 'инфо*' if mode == 'informational' else 'оценка*'
    return 'оценка' if mode == 'assessed' else 'инфо'


def render(company, adale, lab):
    if company['policy']['version'] != 4 or adale['policy']['version'] != 1:
        raise ValueError('unexpected policy version')
    policies = [p for p in lab['policies'] if p['version'] == 2]
    if len(policies) != 1:
        raise ValueError('unexpected lab policy')
    configs = [configuration(company['policy']), configuration(adale['policy']), configuration(policies[0])]
    lines = ['| Проверка | Компания v4 | A Dale v1 | hermes v2 |', '|---|---|---|---|']
    for prefix, count in COUNTS.items():
        for i in range(1, count + 1):
            check = f'{prefix}-{i:03}'
            lines.append('| ' + ' | '.join([check] + [label(check, config) for config in configs]) + ' |')
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('company', 'adale', 'lab'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        snapshots = []
        for path in (args.company, args.adale, args.lab):
            if path.stat().st_size > 10_000_000:
                raise ValueError('input too large')
            snapshots.append(json.loads(path.read_text()))
        print(render(*snapshots))
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit('Invalid or unreadable saved input') from None


if __name__ == '__main__':
    main()
