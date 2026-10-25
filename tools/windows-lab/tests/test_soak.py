import hashlib
import importlib.util
import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

spec = importlib.util.spec_from_file_location('soak', Path(__file__).parents[1]/'verify_soak.py')
soak = importlib.util.module_from_spec(spec)
spec.loader.exec_module(soak)
START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def fixture():
    plan = dict(marker='SikkerheitSoak-v1', requiredSeconds=604800, intervalSeconds=900,
                maximumGapSeconds=1800, profile='native-offline-seven-day',
                startedAtUtc=START.isoformat(), notBeforeUtc=(START+timedelta(days=7)).isoformat(),
                msiSha256='a'*64, sourceTreeSha256='b'*64, architecture='ARM64', unsignedLabOnly=True)
    samples = []
    for i in range(673):
        now = START+timedelta(minutes=15*i)
        batches = [dict(scanId=str(day), completedAt=(START+timedelta(days=day)).isoformat(),
                        sequence=day+1, bytes=100, sha256='c'*64) for day in range(i//96+1)]
        samples.append(dict(utc=now.isoformat(), error=None, agentSha256='d'*64,
                            configurationSha256='e'*64, tickMilliseconds=i*900000,
                            workingSetBytes=30000000,
                            configuration=dict(maxBufferBytes=10000000, maxBufferDays=30, scanIntervalHours=24),
                            snapshot=dict(installationId='lab', publicKeyHash='key', dpapiHash='secret-hash',
                                          serviceState='Running', account='LocalSystem', startMode='Auto',
                                          path='agent --Agent:Proxy=http://127.0.0.1:9',
                                          dpapiDecrypts=True, boot=START.isoformat(), batches=batches,
                                          state=dict(deviceId='lab-device', state='Backoff', lastAliveAt=now.isoformat(),
                                                     lastAssignedSequence=i//96+1, lastCrashAt=None))))
    return plan, samples


def chain(samples):
    result, previous = [], '0'*64
    for sample in samples:
        payload = json.dumps(sample)
        sha = hashlib.sha256((previous+'\n'+payload).encode()).hexdigest()
        result.append(json.dumps(dict(previous=previous, sha256=sha, payload=payload)))
        previous = sha
    return result


class SoakVerification(unittest.TestCase):
    def test_complete_real_duration_profile(self):
        plan, samples = fixture()
        self.assertTrue(soak.verify(plan, chain(samples), START+timedelta(days=7))['passed'])

    def test_first_offline_scan_can_follow_a_recent_online_scan_after_24_hours(self):
        plan, samples = fixture()
        for sample in samples:
            sample['snapshot']['batches'] = [b for b in sample['snapshot']['batches'] if b['scanId'] != '0']
        self.assertTrue(soak.verify(plan, chain(samples), START+timedelta(days=7))['passed'])

    def test_failures_cannot_qualify(self):
        cases = {
            'accelerated': lambda p, s: p.update(requiredSeconds=60),
            'missing interval': lambda p, s: s.__delitem__(slice(20, 30)),
            'missing final': lambda p, s: s.pop(),
            'new identity': lambda p, s: s[50]['snapshot'].update(installationId='other'),
            'lost buffer': lambda p, s: s[100]['snapshot'].update(batches=[]),
            'changed buffer': lambda p, s: s[100]['snapshot']['batches'][0].update(sha256='f'*64),
            'transport changed': lambda p, s: s[100]['snapshot'].update(path='agent direct'),
            'heartbeat stalled': lambda p, s: s[100]['snapshot']['state'].update(lastAliveAt=START.isoformat()),
            'wrong policy': lambda p, s: s[100]['configuration'].update(scanIntervalHours=1),
            'crash': lambda p, s: s[100]['snapshot']['state'].update(lastCrashAt=START.isoformat()),
            'clock jump': lambda p, s: s[100].update(tickMilliseconds=1),
            'binary swap': lambda p, s: s[100].update(agentSha256='f'*64),
            'no daily scans': lambda p, s: [x['snapshot'].update(batches=[]) for x in s],
            'observer error': lambda p, s: s[100].update(error='IOException'),
            'memory leak': lambda p, s: s[100].update(workingSetBytes=200000000),
        }
        for name, mutate in cases.items():
            with self.subTest(name=name):
                plan, samples = fixture()
                mutate(plan, samples)
                self.assertFalse(soak.verify(plan, chain(samples), START+timedelta(days=7))['passed'])

    def test_early_verification_and_tampering(self):
        plan, samples = fixture()
        self.assertFalse(soak.verify(plan, chain(samples), START+timedelta(days=1))['passed'])
        lines = chain(samples)
        lines[10] = lines[10].replace('Running', 'Stopped')
        self.assertFalse(soak.verify(plan, lines, START+timedelta(days=7))['passed'])


if __name__ == '__main__':
    unittest.main()
