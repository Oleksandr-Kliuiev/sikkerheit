import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from windows_rdp_baseline import compare


class RdpBaselineTests(unittest.TestCase):
    def test_only_exact_spp_future_timer_change_is_recognized(self):
        before = {'tasks': [{'path': '\\Microsoft\\Windows\\SoftwareProtectionPlatform\\', 'name': 'SvcRestartTask',
            'definition': '<Task><StartBoundary>2126-09-30T19:11:19+02:00</StartBoundary><Action>existing</Action></Task>'}], 'firewallRules': ['original']}
        after = copy.deepcopy(before)
        after['tasks'][0]['definition'] = after['tasks'][0]['definition'].replace('19:11:19', '19:28:57')
        result = compare(before, after)
        self.assertEqual([], result['baselineChanged']); self.assertEqual(['tasks'], result['rawBaselineChanged'])
        self.assertEqual(1, len(result['expectedWindowsRuntimeChanges']))
        for mutate in [lambda a: a['tasks'][0].update(path='\\Other\\'),
            lambda a: a['tasks'][0].update(definition=a['tasks'][0]['definition'].replace('existing', 'new')),
            lambda a: a['tasks'][0].update(definition=a['tasks'][0]['definition'].replace('2126-09-30', '2126-10-02')),
            lambda a: a.update(firewallRules=['extra'])]:
            value = copy.deepcopy(after); mutate(value)
            self.assertTrue(compare(before, value)['baselineChanged'])


if __name__ == '__main__': unittest.main()
