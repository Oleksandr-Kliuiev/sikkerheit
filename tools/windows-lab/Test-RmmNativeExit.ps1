#Requires -Version 5.1
# Exercise the actual RMM native-process helper with a missing MSI; no installation occurs.
param([Parameter(Mandatory=$true)][string]$RmmScript, [Parameter(Mandatory=$true)][string]$OutputFile)
$ErrorActionPreference='Stop'
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'SYSTEM required'}
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $RmmScript).Path,[ref]$tokens,[ref]$errors)
if($errors){throw 'RMM AST errors'}
$function=$ast.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-Msiexec'},$true)
if(-not $function){throw 'Native process function missing'}
Invoke-Expression $function.Extent.Text
$missing=Join-Path (Split-Path -Parent $OutputFile) ('missing-'+[Guid]::NewGuid().ToString('N')+'.msi')
$arguments=@('/i',('"'+$missing+'"'),'/qn','/norestart','REBOOT=ReallySuppress')
$code=Invoke-Msiexec $arguments
$result=[ordered]@{passed=($code -eq 1619);exitCode=$code;expected=1619;powerShell=$PSVersionTable.PSVersion.ToString();architecture=$env:PROCESSOR_ARCHITECTURE}
$result|ConvertTo-Json|Set-Content $OutputFile -Encoding UTF8
if(-not $result.passed){throw 'Fast native MSI failure was not preserved'}
