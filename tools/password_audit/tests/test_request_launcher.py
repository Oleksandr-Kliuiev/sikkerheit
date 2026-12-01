"""Execute the launcher's actual pure argument router; no runtime or export is opened."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / 'tools/password_audit/Run-PasswordAudit.ps1'
POWERSHELL = shutil.which('pwsh')


@unittest.skipUnless(POWERSHELL, 'PowerShell parser/router verification requires pwsh')
class RequestLauncherTests(unittest.TestCase):
    def test_actual_powershell_request_routing_and_injection_refusal(self):
        command = r'''
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($args[0],[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'parse_failed'}
$function=$ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-PasswordAuditRunArguments'},$true)
if($function.Count -ne 1){throw 'routing_function_missing'}
. ([ScriptBlock]::Create($function[0].Extent.Text))
$request='C:\Users\Bruker\Downloads\audit request.json'
$rows=@()
$rows+=@{case='request';actual=(Get-PasswordAuditRunArguments -SessionRequest $request);expected=(' --session-request "'+$request+'"')}
$rows+=@{case='manual';actual=(Get-PasswordAuditRunArguments -OrganizationId '00000000-0000-4000-8000-000000000001' -Language nn);expected=' --organization-id 00000000-0000-4000-8000-000000000001 --language nn'}
$invalid=@(
 @{case='missing';arguments=@{};code='runtime_session_binding_required'},
 @{case='both';arguments=@{OrganizationId='00000000-0000-4000-8000-000000000001';SessionRequest=$request};code='runtime_session_binding_required'},
 @{case='language_override';arguments=@{SessionRequest=$request;Language='en';LanguageExplicit=$true};code='runtime_session_binding_required'}
)
foreach($path in @('relative.json','\\server\share\request.json','C:\request" --organization-id injected',('C:\request'+[char]10+'.json'),'C:\request\')){
 $invalid+=@{case='unsafe_path';arguments=@{SessionRequest=$path};code='runtime_invalid_request_path'}
}
foreach($item in $invalid){
 $raised=$null
 try{$routing=$item.arguments;[void](Get-PasswordAuditRunArguments @routing)}catch{$raised=$_.Exception.Message}
 $rows+=@{case=$item.case;actual=$raised;expected=$item.code}
}
foreach($row in $rows){if($row.actual -cne $row.expected){throw ('routing_mismatch_'+$row.case)}}
@{parseErrors=$errors.Count;cases=$rows.Count;passed=$true;requestPayloadExecuted=$false}|ConvertTo-Json -Compress
'''
        command = command.replace('$args[0]', "'" + str(SCRIPT).replace("'", "''") + "'")
        result = subprocess.run([POWERSHELL, '-NoProfile', '-NonInteractive', '-Command', command],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
        self.assertEqual(0, result.returncode, result.stderr)
        proof = json.loads(result.stdout)
        self.assertTrue(proof['passed'])
        self.assertEqual(10, proof['cases'])
        self.assertEqual(0, proof['parseErrors'])
        self.assertFalse(proof['requestPayloadExecuted'])


if __name__ == '__main__':
    unittest.main()
