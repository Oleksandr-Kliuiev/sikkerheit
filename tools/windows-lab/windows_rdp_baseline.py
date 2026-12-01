"""Separate a precisely bounded Windows license-timer update from lab configuration drift."""
import copy
from datetime import datetime
import re


def compare(before, after):
    normalized = copy.deepcopy(after); expected = []
    key = ('\\Microsoft\\Windows\\SoftwareProtectionPlatform\\', 'SvcRestartTask')
    tasks = {(t['path'], t['name']): t for t in before['tasks']}
    for task in normalized['tasks']:
        if (task['path'], task['name']) != key or key not in tasks: continue
        prior = tasks[key]
        if task == prior: continue
        pattern = r'<StartBoundary>([^<]+)</StartBoundary>'
        old, new = re.findall(pattern, prior['definition']), re.findall(pattern, task['definition'])
        if len(old) != 1 or len(new) != 1: continue
        try:
            old_time, new_time = datetime.fromisoformat(old[0]), datetime.fromisoformat(new[0])
            seconds = (new_time - old_time).total_seconds()
        except ValueError: continue
        if not (old_time.year == new_time.year and old_time.year > 2026 and 0 <= seconds < 86400): continue
        candidate = copy.deepcopy(task)
        candidate['definition'] = re.sub(pattern, lambda _: '<StartBoundary>' + old[0] + '</StartBoundary>', task['definition'])
        if candidate != prior: continue
        expected.append({'taskPath': key[0], 'taskName': key[1], 'field': 'StartBoundary', 'before': old[0], 'after': new[0],
            'reason': 'Windows Software Protection Platform rescheduled its own timer; definition otherwise byte-identical; left intact'})
        task['definition'] = candidate['definition']
    raw = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    changed = sorted(k for k in set(before) | set(normalized) if before.get(k) != normalized.get(k))
    return {'rawBaselineChanged': raw, 'baselineChanged': changed, 'expectedWindowsRuntimeChanges': expected}
