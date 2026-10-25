#Requires -Version 5.1
#Requires -RunAsAdministrator
param([Parameter(Mandatory=$true)][string]$LabRoot)
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath $LabRoot).Path
if($root -notmatch '^C:\\ProgramData\\SikkerheitLabAccess\\pipeline-tailscale-[a-f0-9]{32}$'){throw 'Owned isolated root required'}
$owner=Get-Content (Join-Path $root 'lab-owner.json') -Raw|ConvertFrom-Json
if($root -ne $owner.windowsRoot){throw 'Owner root mismatch'}
if($env:PROCESSOR_ARCHITECTURE -ne 'AMD64'){throw 'Native x64 process required'}
. (Join-Path $root 'TailscaleBaseline.ps1')
Get-TailscaleLabBaseline|ConvertTo-Json -Depth 12|Set-Content (Join-Path $root 'before.json') -Encoding UTF8
$worker=@'
$ErrorActionPreference='Stop'
$root='__ROOT__'
$result=[ordered]@{startedAt=[DateTime]::UtcNow.ToString('o');account='LocalSystem';architecture=$env:PROCESSOR_ARCHITECTURE;passed=$false}
try {
    if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'SYSTEM required'}
    $env:SIKKERHEIT_WINDOWS_LAB_DIRECTORY=$root
    $env:DOTNET_EnableDiagnostics='0'
    $env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
    & (Join-Path $root 'payload\Sikkerheit.Agent.Tests.exe') -noColor -parallelMode none -maxThreads 1 -class- '*.WindowsLabPipelineTests' -result-xml (Join-Path $root 'native-tests.xml') *> (Join-Path $root 'native-tests.private.log')
    $result.exitCode=$LASTEXITCODE
    [xml]$xml=Get-Content (Join-Path $root 'native-tests.xml')
    $a=$xml.assemblies.assembly
    $result.tests=[ordered]@{total=[int]$a.total;passed=[int]$a.passed;failed=[int]$a.failed;skipped=[int]$a.skipped}
    if($result.exitCode -ne 0){throw 'Native test run failed; inspect private log'}
    if([int]$a.failed -or [int]$a.skipped -or [int]$a.errors -or [int]$a.'not-run'){throw 'Failed, skipped or incomplete native run'}
    $evidence=Get-Content (Join-Path $root 'native-evidence.json') -Raw|ConvertFrom-Json
    $checks=[ordered]@{}
    $items=$evidence.batch.observations
    $tpm=Get-Tpm
    $rdp=Get-CimInstance -Namespace 'root\CIMV2\TerminalServices' -ClassName Win32_TerminalServiceSetting
    $smb=Get-SmbServerConfiguration
    foreach($id in @('WIN-012','WIN-013','WIN-014')){
        if(($items|Where-Object checkId -eq $id).collectionStatus -ne 'collected'){throw 'Independent comparison requires collected native fact'}
    }
    $checks.tpmPresent=([bool]($items|Where-Object checkId -eq 'WIN-012').evidence.present -eq [bool]$tpm.TpmPresent)
    $checks.rdpEnabled=([bool]($items|Where-Object checkId -eq 'WIN-013').evidence.rdpEnabled -eq [bool]$rdp.AllowTSConnections)
    $checks.smb1ServerEnabled=([bool]($items|Where-Object checkId -eq 'WIN-014').evidence.smb1ServerEnabled -eq [bool]$smb.EnableSMB1Protocol)
    if(@($checks.Values|Where-Object {$_ -ne $true}).Count){throw 'Native independent comparison failed'}
    $result.independentChecks=$checks
    $loopback=Get-Content (Join-Path $root 'loopback-result.json') -Raw|ConvertFrom-Json
    if(-not $loopback.passed -or -not $loopback.cngKeyDeleted -or -not $loopback.runtimeDirectoryDeleted -or -not $loopback.temporaryTlsKeyDeleted){throw 'Loopback or key cleanup incomplete'}
    $result.loopback=$loopback
    $result.passed=$true
}catch{
    $result.failure=$_.Exception.Message
    throw
}finally{
    $result.finishedAt=[DateTime]::UtcNow.ToString('o')
    $result|ConvertTo-Json -Depth 9|Set-Content (Join-Path $root 'result.json') -Encoding UTF8
    Remove-Item Env:\SIKKERHEIT_WINDOWS_LAB_DIRECTORY -ErrorAction SilentlyContinue
}
'@
$worker=$worker.Replace('__ROOT__',$root.Replace("'","''"))
$workerPath=Join-Path $root 'worker.ps1'
Set-Content -LiteralPath $workerPath -Value $worker -Encoding UTF8
$taskName='Sikkerheit-Tailscale-Lab-'+$owner.identifier
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -ExecutionPolicy Bypass -File "'+$workerPath+'"') -WorkingDirectory $root
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
if(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){throw 'Existing task refused'}
try {
    Register-ScheduledTask -TaskName $taskName -Action $action -Settings $settings -User SYSTEM -RunLevel Highest|Out-Null
    Start-ScheduledTask -TaskName $taskName
    $deadline=(Get-Date).AddMinutes(15)
    do {
        Start-Sleep -Seconds 1
        $task=Get-ScheduledTask -TaskName $taskName
        $info=Get-ScheduledTaskInfo -TaskName $taskName
        if((Get-Date) -gt $deadline){throw 'Lab deadline exceeded; preserve evidence'}
    }while($task.State -eq 'Running' -or $info.LastRunTime.Year -lt 2026)
    if($info.LastTaskResult -ne 0){throw 'Lab failed; inspect private result and log'}
    Get-Content (Join-Path $root 'result.json') -Raw
}finally{
    $task=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if($task -and $task.State -ne 'Running'){Unregister-ScheduledTask -TaskName $taskName -Confirm:$false}
    Get-TailscaleLabBaseline|ConvertTo-Json -Depth 12|Set-Content (Join-Path $root 'after.json') -Encoding UTF8
}
