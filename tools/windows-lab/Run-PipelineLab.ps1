#Requires -Version 5.1
#Requires -RunAsAdministrator
# Explicit disposable pipeline lab. Existing service/data/CNG/CA and all previous soak evidence are preserved.
param([Parameter(Mandatory=$true)][string]$LabRoot)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
. (Join-Path $PSScriptRoot 'LabSsh.Common.ps1')
$root=(Resolve-Path -LiteralPath $LabRoot).Path
if($root -notlike 'C:\ProgramData\SikkerheitLabAccess\pipeline-*'){throw 'Dedicated protected pipeline root required'}
if($env:PROCESSOR_ARCHITECTURE -ne 'ARM64'){throw 'Native ARM64 process required'}
Set-LabAdminAcl $root -Directory
$manifest=Get-Content (Join-Path $root 'transport.json') -Raw|ConvertFrom-Json
$zip=Join-Path $root 'native-tests.zip'
if((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne $manifest.zipSha256){throw 'Payload transport mismatch'}
$payload=Join-Path $root 'payload'
if(Test-Path -LiteralPath $payload){throw 'Existing payload refused'}
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::ExtractToDirectory($zip,$payload)
foreach($file in $manifest.files.PSObject.Properties){
    if((Get-FileHash -LiteralPath (Join-Path $payload $file.Name) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $file.Value){throw 'Published file mismatch'}
}
$taskName='Sikkerheit-Pipeline-'+[Guid]::NewGuid().ToString('N')
$worker=@'
$ErrorActionPreference='Stop'
$root='__ROOT__'
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'LocalSystem required'}
$before=Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"|Select-Object Name,State,StartMode,StartName,PathName,ProcessId
$before|ConvertTo-Json|Set-Content (Join-Path $root 'installed-service-before.json') -Encoding UTF8
$protectedFiles=@('C:\ProgramData\Sikkerheit\Agent\installation.id','C:\ProgramData\SikkerheitLabAccess\sshd_config','C:\ProgramData\SikkerheitLabAccess\authorized_keys')
$hashes=@{}
foreach($file in $protectedFiles){if(Test-Path -LiteralPath $file){$hashes[$file]=(Get-FileHash -LiteralPath $file).Hash}}
$result=[ordered]@{startedAt=[DateTime]::UtcNow.ToString('o');account='LocalSystem';architecture=$env:PROCESSOR_ARCHITECTURE;passed=$false}
try {
    $env:SIKKERHEIT_WINDOWS_LAB_DIRECTORY=$root
    & (Join-Path $root 'payload\Sikkerheit.Agent.Tests.exe') -noColor -parallelMode none -maxThreads 1 -result-xml (Join-Path $root 'native-tests.xml') *> (Join-Path $root 'native-tests.private.log')
    $result.exitCode=$LASTEXITCODE
    if($LASTEXITCODE -ne 0){throw 'Native tests failed; private evidence retained'}
    [xml]$xml=Get-Content (Join-Path $root 'native-tests.xml')
    $assembly=$xml.assemblies.assembly
    $result.tests=[ordered]@{total=[int]$assembly.total;passed=[int]$assembly.passed;failed=[int]$assembly.failed;skipped=[int]$assembly.skipped}
    if([int]$assembly.failed -or [int]$assembly.skipped -or [int]$assembly.errors -or [int]$assembly.'not-run'){throw 'Failures or skips in native run'}
    $after=Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"|Select-Object Name,State,StartMode,StartName,PathName,ProcessId
    if(($before|ConvertTo-Json -Compress) -ne ($after|ConvertTo-Json -Compress)){throw 'Previous installed service changed; do not repair automatically'}
    foreach($file in $hashes.Keys){if((Get-FileHash -LiteralPath $file).Hash -ne $hashes[$file]){throw 'Protected previous material changed'}}
    $native=Get-Content (Join-Path $root 'native-evidence.json') -Raw|ConvertFrom-Json
    $items=$native.batch.observations
    # Independent read-only PowerShell/CIM sources for three added native checks.
    $tpm=Get-Tpm
    $rdp=Get-CimInstance -Namespace 'root\CIMV2\TerminalServices' -ClassName Win32_TerminalServiceSetting
    $smb=Get-SmbServerConfiguration
    $checks=[ordered]@{
        tpmPresent=([bool]($items|Where-Object checkId -eq 'WIN-012').evidence.present -eq [bool]$tpm.TpmPresent)
        rdpEnabled=([bool]($items|Where-Object checkId -eq 'WIN-013').evidence.rdpEnabled -eq [bool]$rdp.AllowTSConnections)
        smb1ServerEnabled=([bool]($items|Where-Object checkId -eq 'WIN-014').evidence.smb1ServerEnabled -eq [bool]$smb.EnableSMB1Protocol)
    }
    foreach($id in @('WIN-012','WIN-013','WIN-014')){
        if(($items|Where-Object checkId -eq $id).collectionStatus -ne 'collected'){throw 'Comparison requires an actual collected fact'}
    }
    $checks|ConvertTo-Json|Set-Content (Join-Path $root 'independent-native-checks.json') -Encoding UTF8
    if(@($checks.Values|Where-Object {$_ -ne $true}).Count){throw 'Independent native comparison failed'}
    $result.previousInstalledServiceAndMaterialPreserved=$true
    $result.settingsChanged=$false
    $result.passed=$true
}catch{
    $result.failure=$_.Exception.Message
    throw
}finally{
    $result.finishedAt=[DateTime]::UtcNow.ToString('o')
    $result|ConvertTo-Json -Depth 5|Set-Content (Join-Path $root 'result.json') -Encoding UTF8
    Remove-Item Env:\SIKKERHEIT_WINDOWS_LAB_DIRECTORY -ErrorAction SilentlyContinue
}
'@
$worker=$worker.Replace('__ROOT__',$root.Replace("'","''"))
$workerPath=Join-Path $root 'worker.ps1'
Set-Content -LiteralPath $workerPath -Value $worker -Encoding UTF8
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -ExecutionPolicy Bypass -File "'+$workerPath+'"')
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 12) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
try {
    Register-ScheduledTask -TaskName $taskName -Action $action -Settings $settings -User SYSTEM -RunLevel Highest|Out-Null
    Start-ScheduledTask -TaskName $taskName
    $deadline=(Get-Date).AddMinutes(12)
    do {
        Start-Sleep -Seconds 1
        $task=Get-ScheduledTask -TaskName $taskName
        $info=Get-ScheduledTaskInfo -TaskName $taskName
        if((Get-Date) -gt $deadline){throw 'Pipeline deadline reached; preserve owned evidence'}
    }while($task.State -eq 'Running' -or $info.LastRunTime.Year -lt 2026)
    if($info.LastTaskResult -ne 0){throw 'Pipeline task failed; inspect protected result.json'}
    Get-Content (Join-Path $root 'result.json') -Raw
}finally{
    $task=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if($task -and $task.State -ne 'Running'){Unregister-ScheduledTask -TaskName $taskName -Confirm:$false}
}
