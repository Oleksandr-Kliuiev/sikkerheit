"""Collect-DirectoryEvidence.ps1 on a synthetic directory: accounts, privileged members, partial reads and the upload.

Each case runs the script in its own pwsh with the ActiveDirectory cmdlets and Invoke-RestMethod replaced by functions;
nothing is read from a real directory and nothing leaves the machine.
"""
import json
import os
import sys
import shutil
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPECS = ROOT.parents[1] / 'development-package' / 'specs'
sys.path.insert(0, str(ROOT.parents[1] / 'development-package' / 'scripts'))
import schema_check  # noqa: E402
SCRIPT = ROOT / 'Collect-DirectoryEvidence.ps1'
PWSH = shutil.which('pwsh')
ORG = '6f1f8f3e-2b7a-4c55-9d7e-0a1b2c3d4e5f'
NOW = '2026-11-04T06:00:00Z'
KEY = 'sikb_' + 'B' * 43
ADMIN = 'aaaaaaaa-0000-4000-8000-000000000001'
OLD = 'aaaaaaaa-0000-4000-8000-000000000002'
PC = 'bbbbbbbb-0000-4000-8000-000000000001'


def bootstrap(group_failure=False, rest='ok', extra_users=0):
    """A pwsh script that defines the replacements and runs the collector with the remaining arguments."""
    lines = [r'''$ErrorActionPreference = "Stop"
function Get-ADDomain { [pscustomobject]@{ DNSRoot = 'Kontor.local'; Forest = 'Kontor.local';
    DomainSID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3' } } }
function Get-ADGroupMember { param($Identity, [switch]$Recursive, $ErrorAction)
''']
    if group_failure:
        lines.append("    if ($Identity -eq 'S-1-5-21-1-2-3-519') { throw 'ADIdentityNotFoundException' }")
    lines.append(r'''    if ($Identity -eq 'S-1-5-21-1-2-3-512') { [pscustomobject]@{ objectClass = 'user'; ObjectGUID = [guid]'%s' } }
    if ($Identity -eq 'S-1-5-32-544') { [pscustomobject]@{ objectClass = 'group'; ObjectGUID = [guid]::NewGuid() } }
}
function Get-ADUser { param($Filter, $Properties, $ErrorAction)
    [pscustomobject]@{ ObjectGUID = [guid]'%s'; SamAccountName = 'adm.kari'; Enabled = $true;
        lastLogonTimestamp = [datetime]::Parse('2026-11-02T08:00:00Z').ToUniversalTime().ToFileTimeUtc();
        whenCreated = [datetime]::Parse('2023-01-01T08:00:00Z').ToUniversalTime(); PasswordNeverExpires = $true;
        mail = 'kari@kontor.no'; DisplayName = 'Kari Nordmann'; telephoneNumber = '+47 99999999' }
    [pscustomobject]@{ ObjectGUID = [guid]'%s'; SamAccountName = 'ola.gammel<x>'; Enabled = $true; lastLogonTimestamp = 0;
        whenCreated = [datetime]::Parse('2020-01-01T08:00:00Z').ToUniversalTime(); PasswordNeverExpires = $null }
    for ($i = 0; $i -lt %d; $i++) { [pscustomobject]@{ ObjectGUID = [guid]::NewGuid(); SamAccountName = "u$i"; Enabled = $false;
        lastLogonTimestamp = $null; whenCreated = $null; PasswordNeverExpires = $false } }
}
function Get-ADComputer { param($Filter, $Properties, $ErrorAction)
    [pscustomobject]@{ ObjectGUID = [guid]'%s'; SamAccountName = 'K3-PC17$'; Enabled = $true;
        lastLogonTimestamp = [datetime]::Parse('2025-09-01T08:00:00Z').ToUniversalTime().ToFileTimeUtc();
        whenCreated = [datetime]::Parse('2019-01-01T08:00:00Z').ToUniversalTime(); OperatingSystem = 'Windows 7 Professional' }
}
function Invoke-RestMethod { param($Method, $Uri, $ContentType, $Body, $Headers, [switch]$UseBasicParsing, $TimeoutSec)
    $record = @{ Uri = [string]$Uri; Authorization = $Headers.Authorization; Body = [Text.Encoding]::UTF8.GetString($Body) }
    [IO.File]::WriteAllText($env:DIRECTORY_TEST_CAPTURE, (ConvertTo-Json $record -Compress))
''' % (ADMIN, ADMIN, OLD, extra_users, PC))
    if rest == 'refused':
        lines.append('    $e = [Exception]::new("refused"); $e | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 401 }) -Force; throw $e')
    lines.append('}')
    lines.append(f"& '{SCRIPT}' @args")
    lines.append('exit $LASTEXITCODE')
    return '\n'.join(lines) + '\n'


@unittest.skipIf(PWSH is None, 'pwsh is required')
class DirectoryCollectorTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='directory-collector-'))
        self.capture = self.dir / 'capture.json'

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def run_case(self, script, *args, key=None):
        boot = self.dir / f'boot-{uuid.uuid4().hex}.ps1'
        boot.write_text(script, encoding='utf-8')
        env = {k: v for k, v in os.environ.items() if k != 'SIKKERHEIT_BACKUP_UPLOAD_KEY'}
        env['DIRECTORY_TEST_CAPTURE'] = str(self.capture)
        if key is not None:
            env['SIKKERHEIT_BACKUP_UPLOAD_KEY'] = key
        result = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-File', str(boot), '-OrganizationId', ORG, '-Now', NOW, *args],
                                capture_output=True, text=True, env=env, timeout=120)
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        self.assertEqual(1, len(lines), result.stdout + result.stderr)
        return result.returncode, lines[0], result.stderr

    def document(self, **options):
        out = self.dir / f'directory-{uuid.uuid4().hex}.json'
        code, line, _ = self.run_case(bootstrap(**options), '-OutputPath', str(out))
        return code, line, json.loads(out.read_text(encoding='utf-8')), out.read_text(encoding='utf-8')

    def test_accounts_with_only_the_allowed_fields(self):
        code, line, doc, text = self.document()
        self.assertEqual((0, 'SIKKERHEIT-DIRECTORY result=ok code=0 reason=complete users=2 computers=1'), (code, line))
        self.assertEqual(('directory-evidence-v1', ORG, 'kontor.local', NOW, True),
                         (doc['schemaVersion'], doc['organizationId'], doc['domain'], doc['observedAt'], doc['complete']))
        users = {u['id']: u for u in doc['users']}
        self.assertEqual({'id', 'name', 'enabled', 'lastLogonAt', 'createdAt', 'privileged', 'passwordNeverExpires'}, set(users[ADMIN]))
        self.assertEqual(('adm.kari', True, '2026-11-02T08:00:00Z', True, True),
                         (users[ADMIN]['name'], users[ADMIN]['enabled'], users[ADMIN]['lastLogonAt'], users[ADMIN]['privileged'],
                          users[ADMIN]['passwordNeverExpires']))
        # Never signed in (0), no privileged membership, angle brackets removed from the name.
        self.assertEqual(('ola.gammelx', None, False, None),
                         (users[OLD]['name'], users[OLD]['lastLogonAt'], users[OLD]['privileged'], users[OLD]['passwordNeverExpires']))
        computer = doc['computers'][0]
        self.assertEqual(('K3-PC17', '2025-09-01T08:00:00Z', 'Windows 7 Professional'),
                         (computer['name'], computer['lastLogonAt'], computer['operatingSystem']))
        for private in ('kari@kontor.no', 'Kari Nordmann', '99999999'):
            self.assertNotIn(private, text)
        # The document is exactly the contract the service validates (DirectoryEvidenceDocument in openapi.json).
        openapi = schema_check.read_json(SPECS / 'openapi.json')
        schema = openapi['components']['schemas']['DirectoryEvidenceDocument']
        schema_check.validate(doc, schema, SPECS / 'openapi.json', SPECS.parent.resolve())

    def test_a_failed_group_read_or_too_many_accounts_is_partial(self):
        code, line, doc, _ = self.document(group_failure=True)
        self.assertEqual((0, False), (code, doc['complete']))
        self.assertIn('reason=partial', line)
        code, line, doc, _ = self.document(extra_users=5000)
        self.assertEqual((0, False, 5000), (code, doc['complete'], len(doc['users'])))

    def test_upload_uses_the_environment_key_and_never_prints_it(self):
        code, line, err = self.run_case(bootstrap(), '-Upload', key=KEY)
        self.assertEqual((0, 'SIKKERHEIT-DIRECTORY result=ok code=0 reason=complete users=2 computers=1'), (code, line))
        sent = json.loads(self.capture.read_text(encoding='utf-8'))
        self.assertEqual(('https://agent.sikkerheit.vardahei.tech/api/v1/agent/directory-evidence', 'BackupUpload ' + KEY),
                         (sent['Uri'], sent['Authorization']))
        self.assertEqual('directory-evidence-v1', json.loads(sent['Body'])['schemaVersion'])
        self.assertNotIn(KEY, line + err)

    def test_refusals(self):
        self.assertEqual(30, self.run_case(bootstrap(), '-Upload')[0])
        self.assertEqual(31, self.run_case(bootstrap(), '-Upload', key='sikb_short')[0])
        self.assertEqual(40, self.run_case(bootstrap(rest='refused'), '-Upload', key=KEY)[0])
        self.assertEqual(10, self.run_case(bootstrap(), '-Upload', '-ServerUrl', 'http://insecure.example', key=KEY)[0])
        self.assertEqual(10, self.run_case(bootstrap())[0])


if __name__ == '__main__':
    unittest.main()
