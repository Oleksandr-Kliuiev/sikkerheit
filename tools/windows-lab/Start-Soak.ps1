#Requires -Version 5.1
#Requires -RunAsAdministrator
# Start only after explicit enrollment into the isolated local lab and forcing the owned service offline.
param([Parameter(Mandatory)][string]$Directory,[Parameter(Mandatory)][string]$SqliteLibrary,
    [Parameter(Mandatory)][string]$MsiPath,[Parameter(Mandatory)][string]$SourceTreeSha256)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'LabSsh.Common.ps1')
$Directory=[IO.Path]::GetFullPath($Directory)
if($Directory -notlike 'C:\ProgramData\SikkerheitLabAccess\*' -or (Test-Path $Directory)){throw 'New protected lab directory required'}
$service=Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"
if($service.State -ne 'Running' -or $service.PathName -notlike '*--Agent:Proxy=http://127.0.0.1:9*'){throw 'Owned lab agent must be running with an unreachable loopback proxy'}
if($SourceTreeSha256 -notmatch '^[a-f0-9]{64}$'){throw 'Source tree digest required'}
[void](New-Item -ItemType Directory -Path $Directory)
Set-LabAdminAcl $Directory -Directory
$now=[DateTime]::UtcNow
$name='Sikkerheit-Soak-'+[Guid]::NewGuid().ToString('N')
$signature=Get-AuthenticodeSignature -LiteralPath $MsiPath
$unsigned=($signature.Status -ne 'Valid' -or $null -eq $signature.TimeStamperCertificate)
# unsignedLabOnly is retained as a legacy observation field, not a ban on internal SHA-pinned deployment.
$plan=[ordered]@{marker='SikkerheitSoak-v1';schemaVersion=1;profile='native-offline-seven-day';startedAtUtc=$now.ToString('o');notBeforeUtc=$now.AddDays(7).ToString('o');requiredSeconds=604800;intervalSeconds=900;maximumGapSeconds=1800;taskName=$name;architecture=$env:PROCESSOR_ARCHITECTURE;sourceTreeSha256=$SourceTreeSha256;msiSha256=(Get-FileHash $MsiPath).Hash.ToLowerInvariant();sqliteLibrary=(Resolve-Path $SqliteLibrary).Path;unsignedLabOnly=$unsigned}
$plan|ConvertTo-Json|Set-Content (Join-Path $Directory 'plan.json') -Encoding UTF8
$observer=Join-Path $PSScriptRoot 'Measure-Soak.ps1'
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -ExecutionPolicy Bypass -File "'+$observer+'" -Directory "'+$Directory+'"')
$triggers=@((New-ScheduledTaskTrigger -AtStartup),(New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15) -RepetitionDuration (New-TimeSpan -Days 8)))
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 3) -StartWhenAvailable -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $name -Action $action -Trigger $triggers -Settings $settings -User SYSTEM -RunLevel Highest|Out-Null
Start-ScheduledTask -TaskName $name
$plan|ConvertTo-Json
