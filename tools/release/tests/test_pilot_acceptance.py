import datetime as dt
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import uuid

spec = importlib.util.spec_from_file_location('pilot_gate', Path(__file__).parents[1] / 'verify_pilot_acceptance.py')
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class PilotGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.artifact = b'synthetic candidate fixture, never native qualification'
        (self.root / 'agent.dll').write_bytes(self.artifact)
        self.sha = hashlib.sha256(self.artifact).hexdigest()
        self.run_id = str(uuid.uuid4())
        self.run = {'profile': 'internal-pilot-4h', 'platform': 'windows', 'runtime': 'installed_agent',
                    'agentSha256': self.sha, 'agentFile': 'agent.dll', 'runId': self.run_id,
                    'startedAt': '2026-10-23T00:00:00Z', 'finishedAt': '2026-10-23T05:00:00Z', 'baselinePreserved': True, 'cleanupPassed': True,
                    'pid': 4242, 'limits': dict(workingSetBytes=1000, queueBytes=1000, databaseBytes=1000, cpuPercentOfOneCore=10)}
        start = dt.datetime(2026, 10, 23, tzinfo=dt.timezone.utc)
        self.samples = [dict(elapsedSeconds=i, at=(start + dt.timedelta(seconds=i)).isoformat(),
                             agentSha256=self.sha, runId=self.run_id, pid=4242, cpuSeconds=i*0.01, healthy=True, workingSetBytes=1, queueBytes=1, databaseBytes=1)
                        for i in range(0, 14401, 60)]
        self.scenarios = []
        h = 'b' * 64
        for name in sorted(gate.SCENARIOS):
            assertions = {
                'network_recovery': dict(queuedBodyHashes=[h], receivedBodyHashes=[h], remainingQueueCount=0, duplicateRows=0),
                'lost_response_retry': dict(firstBodySha256=h, retryBodySha256=h, acceptedRows=1, duplicateRows=0),
                'process_restart': dict(identityBeforeSha256=h, identityAfterSha256=h, queueBeforeSha256=h, queueAfterSha256=h, healthyAfter=True, nextSequence=2, lastAssignedSequence=1),
                'os_restart': dict(identityBeforeSha256=h, identityAfterSha256=h, queueBeforeSha256=h, queueAfterSha256=h, healthyAfter=True, bootIdentityChanged=True, startedAutomatically=True),
                'sleep_wake': dict(identityBeforeSha256=h, identityAfterSha256=h, queueBeforeSha256=h, queueAfterSha256=h, healthyAfter=True, resumed=True, sleepSeconds=30),
                'session_expiry': dict(expiredSessionAccepted=False, renewedSessionAccepted=True, duplicateRows=0),
                'retention_expiry': dict(expiredRemaining=0, expectedLive=2, liveRemaining=2),
                'clock_boundaries': dict(timezone='Europe/Oslo', dstWeekHours=169, weeklyJobs=1, duplicateReports=0),
            }.get(name, dict(faultObserved=True, faultCode={'crash_during_write':'process_terminated','disk_full':'SQLITE_FULL','write_denied':'SQLITE_READONLY'}.get(name), integrityCheck='ok', partialBatchRows=0, queueCountBefore=1, queueCountAfter=1, nextSequence=2, lastAssignedSequence=1))
            self.write_proof(name, assertions)

    def write_proof(self, name, assertions):
        proof = json.dumps(dict(scenario=name, runId=self.run_id, platform='windows',
                                agentSha256=self.sha, passed=True, at='2026-10-23T04:30:00Z', assertions=assertions)).encode()
        path = name + '.json'
        (self.root / path).write_bytes(proof)
        item = dict(scenario=name, passed=True, agentSha256=self.sha,
                    proof=dict(file=path, sha256=hashlib.sha256(proof).hexdigest()))
        self.scenarios = [s for s in self.scenarios if s['scenario'] != name] + [item]

    def qualify(self):
        (self.root / 'pilot-run.json').write_text(json.dumps(self.run))
        (self.root / 'pilot-scenarios.json').write_text(json.dumps(self.scenarios))
        (self.root / 'pilot-samples.jsonl').write_text('\n'.join(map(json.dumps, self.samples)))
        return gate.qualify(self.root)

    def test_complete_fixture_is_explicitly_limited_to_internal_pilot(self):
        result = self.qualify()
        self.assertTrue(result['passed'])
        self.assertFalse(result['productionReleaseApproved'])
        self.assertFalse(result['longTermStabilityVerified'])

    def test_collector_harness_cannot_substitute_for_installed_agent(self):
        self.run['runtime'] = 'collector_harness'
        with self.assertRaises(ValueError): self.qualify()

    def test_short_or_accelerated_run_fails(self):
        self.samples = self.samples[:31]
        with self.assertRaises(ValueError): self.qualify()

    def test_wall_time_cannot_be_accelerated(self):
        self.samples[20]['at'] = self.samples[19]['at']
        with self.assertRaises(ValueError): self.qualify()

    def test_sample_gaps_fail(self):
        self.samples.pop(20)
        with self.assertRaises(ValueError): self.qualify()

    def test_memory_ceiling_and_invalid_numbers_fail(self):
        for value in (1001, -1, float('nan'), True):
            with self.subTest(value=value):
                self.samples[20]['workingSetBytes'] = value
                with self.assertRaises(ValueError): self.qualify()

    def test_missing_or_skipped_scenario_fails(self):
        self.scenarios.pop()
        with self.assertRaises(ValueError): self.qualify()

    def test_artifact_changes_fail(self):
        self.samples[20]['agentSha256'] = 'b' * 64
        with self.assertRaises(ValueError): self.qualify()

    def test_proof_tampering_fails(self):
        (self.root / self.scenarios[0]['proof']['file']).write_text('changed')
        with self.assertRaises(ValueError): self.qualify()

    def test_incorrect_assertions_fail_even_after_updating_the_hash(self):
        self.write_proof('network_recovery', dict(queuedBodyHashes=['b'*64], receivedBodyHashes=['c'*64], remainingQueueCount=0, duplicateRows=0))
        with self.assertRaises(ValueError): self.qualify()

    def test_receipt_from_another_run_is_rejected(self):
        self.samples[0]['runId'] = str(uuid.uuid4())
        with self.assertRaises(ValueError): self.qualify()

    def test_candidate_tampering_fails(self):
        (self.root / 'agent.dll').write_bytes(b'changed')
        with self.assertRaises(ValueError): self.qualify()

    def test_incrementally_accelerated_wall_clock_fails(self):
        start = dt.datetime(2026, 10, 23, tzinfo=dt.timezone.utc)
        for index, sample in enumerate(self.samples): sample['at'] = (start + dt.timedelta(seconds=index*59)).isoformat()
        with self.assertRaises(ValueError): self.qualify()

    def test_cpu_budget_and_counter_reset_fail(self):
        self.samples[-1]['cpuSeconds'] = 14400
        with self.assertRaises(ValueError): self.qualify()
        self.samples[-1]['cpuSeconds'] = 0
        with self.assertRaises(ValueError): self.qualify()

    def test_wrong_fault_code_cannot_substitute_for_disk_full(self):
        self.write_proof('disk_full', dict(faultObserved=True, faultCode='SQLITE_READONLY', integrityCheck='ok',
                         partialBatchRows=0, queueCountBefore=1, queueCountAfter=1, nextSequence=2, lastAssignedSequence=1))
        with self.assertRaises(ValueError): self.qualify()

    def test_external_proofs_fail_even_with_a_correct_hash(self):
        self.scenarios[0]['proof']['file'] = '../proof.txt'
        with self.assertRaises((ValueError, OSError)): self.qualify()


if __name__ == '__main__':
    unittest.main()
