"""Collect-BackupEvidence.ps1 on synthetic event logs: job results, partial reads, refusals and the upload contract.

Each case runs the script in its own pwsh with Get-WinEvent and Invoke-RestMethod replaced by functions; nothing is read
from a real event log and nothing leaves the machine.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import backup_import  # noqa: E402

SCRIPT = ROOT / 'Collect-BackupEvidence.ps1'
PWSH = shutil.which('pwsh')
ORG = '6f1f8f3e-2b7a-4c55-9d7e-0a1b2c3d4e5f'
NOW = '2026-11-03T12:00:00Z'
KEY = 'sikb_' + 'A' * 43


def event(log, event_id, at, message, data=None):
    return {'log': log, 'id': event_id, 'at': at, 'message': message, 'data': data or {}}


VEEAM = [
    event('Veeam Backup', 190, '2026-11-01T01:30:00Z', "Backup job 'Daily VMs' finished with Failed.", {'JobName': 'Daily VMs', 'JobResult': '2'}),
    event('Veeam Backup', 190, '2026-11-02T01:30:00Z', 'Backup job finished (C:\\Secret\\vm.vbk).', {'JobName': 'Daily VMs', 'JobResult': '0'}),
    event('Veeam Backup', 490, '2026-11-02T19:00:00Z', "Backup Copy job 'Offsite copy' finished with Warning."),
    event('Veeam Backup', 790, '2026-11-01T18:00:00Z', 'Agent Backup job "Hosts" finished with "Success".'),
    event('Veeam Backup', 790, '2026-11-02T18:00:00Z', 'Agent Backup job "Hosts" finished with "Failed".'),
    event('Microsoft-Windows-Backup', 4, '2026-11-01T21:00:00Z', 'The backup operation has finished successfully.'),
    event('Microsoft-Windows-Backup', 517, '2026-11-02T21:00:00Z', 'Backup started at x failed with error code 0x8 (user secret).'),
]


def bootstrap(events, missing=(), broken=(), rest='ok'):
    """A pwsh script that defines the replacements and runs the collector with the remaining arguments."""
    lines = ['$ErrorActionPreference = "Stop"', '$fixtures = @(']
    for e in events:
        data = ''.join(f'<Data Name="{k}">{v}</Data>' for k, v in e['data'].items())
        xml = f'<Event><EventData>{data}</EventData></Event>'
        lines.append("  @{ Log = '%s'; Id = %d; At = [datetime]::Parse('%s').ToUniversalTime(); Message = @'\n%s\n'@; Xml = '%s' }"
                     % (e['log'], e['id'], e['at'], e['message'], xml))
    lines.append(')')
    lines.append('$missing = @(%s)' % ','.join(f"'{m}'" for m in missing))
    lines.append('$broken = @(%s)' % ','.join(f"'{b}'" for b in broken))
    lines.append(r'''
function Get-WinEvent { param([hashtable]$FilterHashtable, $ErrorAction)
    $log = $FilterHashtable.LogName
    if ($missing -contains $log) { throw 'NoMatchingLogsFound,Microsoft.PowerShell.Commands.GetWinEventCommand' }
    if ($broken -contains $log) { throw 'AccessDenied,Microsoft.PowerShell.Commands.GetWinEventCommand' }
    $rows = @($fixtures | Where-Object { $_.Log -eq $log -and $FilterHashtable.Id -contains $_.Id -and $_.At -ge $FilterHashtable.StartTime })
    if ($rows.Count -eq 0) { throw 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand' }
    foreach ($row in $rows) {
        $o = [pscustomobject]@{ Id = $row.Id; TimeCreated = $row.At; Message = $row.Message.Trim(); LogName = $log }
        $xml = $row.Xml
        $o | Add-Member -MemberType ScriptMethod -Name ToXml -Value ([scriptblock]::Create("'" + $xml + "'"))
        $o
    }
}
function Invoke-RestMethod { param($Method, $Uri, $ContentType, $Body, $Headers, [switch]$UseBasicParsing, $TimeoutSec)
    $record = @{ Method = $Method; Uri = [string]$Uri; ContentType = $ContentType; Authorization = $Headers.Authorization;
        Body = [Text.Encoding]::UTF8.GetString($Body) }
    [IO.File]::WriteAllText($env:BACKUP_TEST_CAPTURE, (ConvertTo-Json $record -Compress))
''')
    if rest == 'refused':
        lines.append('    $e = [Exception]::new("refused"); $e | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 403 }) -Force; throw $e')
    elif rest == 'down':
        lines.append('    throw [Exception]::new("unreachable")')
    lines.append('}')
    lines.append(f"& '{SCRIPT}' @args")
    lines.append('exit $LASTEXITCODE')
    return '\n'.join(lines) + '\n'


@unittest.skipIf(PWSH is None, 'pwsh is required')
class BackupCollectorTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='backup-collector-'))
        self.capture = self.dir / 'capture.json'

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def run_case(self, script, *args, key=None):
        boot = self.dir / f'boot-{uuid.uuid4().hex}.ps1'
        boot.write_text(script, encoding='utf-8')
        env = {k: v for k, v in os.environ.items() if k != 'SIKKERHEIT_BACKUP_UPLOAD_KEY'}
        env['BACKUP_TEST_CAPTURE'] = str(self.capture)
        if key is not None:
            env['SIKKERHEIT_BACKUP_UPLOAD_KEY'] = key
        result = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-File', str(boot), '-OrganizationId', ORG,
                                 '-HostName', 'K3-HV01', '-Now', NOW, *args],
                                capture_output=True, text=True, env=env, timeout=120)
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        self.assertEqual(1, len(lines), result.stdout + result.stderr)
        return result.returncode, lines[0]

    def document(self, *, missing=('Veeam Agent',), broken=(), events=VEEAM):
        out = self.dir / f'evidence-{uuid.uuid4().hex}.json'
        code, line = self.run_case(bootstrap(events, missing, broken), '-OutputPath', str(out))
        return code, line, json.loads(out.read_text(encoding='utf-8')), out.read_text(encoding='utf-8')

    def test_job_results_per_product(self):
        code, line, doc, text = self.document()
        self.assertEqual(0, code)
        self.assertEqual('SIKKERHEIT-BACKUP result=ok code=0 reason=complete workloads=4', line)
        rows = {r['id']: r for r in doc['workloads']}
        self.assertEqual(['veeam-vbr:k3-hv01:daily-vms', 'veeam-vbr:k3-hv01:hosts', 'veeam-vbr:k3-hv01:offsite-copy',
                          'wsb:k3-hv01:scheduled'], sorted(rows))
        daily = rows['veeam-vbr:k3-hv01:daily-vms']
        self.assertEqual(('2026-11-02T01:30:00Z', 'success', '2026-11-02T01:30:00Z'),
                         (daily['lastAttemptAt'], daily['lastAttemptStatus'], daily['lastSuccessAt']))
        hosts = rows['veeam-vbr:k3-hv01:hosts']
        self.assertEqual(('failed', '2026-11-01T18:00:00Z'), (hosts['lastAttemptStatus'], hosts['lastSuccessAt']))
        self.assertEqual('success', rows['veeam-vbr:k3-hv01:offsite-copy']['lastAttemptStatus'])
        wsb = rows['wsb:k3-hv01:scheduled']
        self.assertEqual(('failed', '2026-11-01T21:00:00Z'), (wsb['lastAttemptStatus'], wsb['lastSuccessAt']))
        for row in doc['workloads']:
            self.assertEqual((None, None, None, 'unknown'), (row['retentionDays'], row['immutable'], row['lastRestoreTestAt'],
                                                              row['lastRestoreTestResult']))
        for private in ('Secret', 'vm.vbk', 'user secret', 'error code'):
            self.assertNotIn(private, text)

    def test_document_is_accepted_by_the_existing_importer(self):
        _, _, doc, _ = self.document()
        wrapped = backup_import.normalize(doc, ORG, now=backup_import.timestamp(NOW))
        self.assertEqual(4, len(wrapped['backup']['workloads']))
        self.assertTrue(wrapped['backup']['complete'])

    def test_window_excludes_old_events(self):
        old = [event('Veeam Backup', 190, '2026-10-01T01:00:00Z', "Backup job 'Old' finished with Success.")]
        code, line, doc, _ = self.document(events=old)
        self.assertEqual((0, []), (code, doc['workloads']))
        self.assertIn('workloads=0', line)

    def test_unreadable_log_or_unknown_event_is_partial_never_success(self):
        _, line, doc, _ = self.document(broken=('Microsoft-Windows-Backup',))
        self.assertFalse(doc['complete'])
        self.assertIn('reason=partial', line)
        self.assertNotIn('wsb:k3-hv01:scheduled', [r['id'] for r in doc['workloads']])
        strange = [event('Veeam Backup', 190, '2026-11-02T01:00:00Z', 'Something else happened.')]
        _, _, doc, _ = self.document(events=strange)
        self.assertEqual((False, []), (doc['complete'], doc['workloads']))

    def test_refusals(self):
        boot = bootstrap(VEEAM, ('Veeam Agent',))
        self.assertEqual((10, 'SIKKERHEIT-BACKUP result=refused code=10 reason=no_output workloads=0'), self.run_case(boot))
        existing = self.dir / 'exists.json'
        existing.write_text('{}', encoding='utf-8')
        self.assertEqual(10, self.run_case(boot, '-OutputPath', str(existing))[0])
        self.assertEqual('{}', existing.read_text(encoding='utf-8'))
        self.assertEqual(10, self.run_case(boot, '-Upload', '-ServerUrl', 'http://agent.example.invalid')[0])
        self.assertEqual((30, 'SIKKERHEIT-BACKUP result=refused code=30 reason=key_missing workloads=4'), self.run_case(boot, '-Upload'))
        self.assertEqual(31, self.run_case(boot, '-Upload', key='sikk_' + 'A' * 43)[0])
        self.assertFalse(self.capture.exists())

    def test_upload_sends_the_document_with_the_key_header_only(self):
        code, line = self.run_case(bootstrap(VEEAM, ('Veeam Agent',)), '-Upload', '-ServerUrl', 'https://agent.example.invalid/',
                                   key=KEY)
        self.assertEqual((0, 'SIKKERHEIT-BACKUP result=ok code=0 reason=complete workloads=4'), (code, line))
        sent = json.loads(self.capture.read_text(encoding='utf-8'))
        self.assertEqual(('Post', 'https://agent.example.invalid/api/v1/agent/backup-evidence', 'application/json',
                          'BackupUpload ' + KEY), (sent['Method'], sent['Uri'], sent['ContentType'], sent['Authorization']))
        body = json.loads(sent['Body'])
        self.assertEqual(('backup-evidence-v1', ORG, 4), (body['schemaVersion'], body['organizationId'], len(body['workloads'])))
        self.assertNotIn(KEY, line)

    def test_upload_errors_are_classified_without_the_key(self):
        refused = self.run_case(bootstrap(VEEAM, ('Veeam Agent',), rest='refused'), '-Upload', key=KEY)
        self.assertEqual((40, 'SIKKERHEIT-BACKUP result=refused code=40 reason=http_403 workloads=4'), refused)
        down = self.run_case(bootstrap(VEEAM, ('Veeam Agent',), rest='down'), '-Upload', key=KEY)
        self.assertEqual((41, 'SIKKERHEIT-BACKUP result=failed code=41 reason=upload_failed workloads=4'), down)


if __name__ == '__main__':
    unittest.main()
