#Requires -Version 5.1
<# Historical one-device script: executed 2026-10-28; do not rerun. #>
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Stage)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$phase = 'preflight'
$data = Join-Path $env:ProgramData 'Sikkerheit\Agent'
$parent = Join-Path $env:ProgramData 'Sikkerheit'
$backup = Join-Path $parent 'Agent-pilot-reinstall-20261028'
$msi = Join-Path $Stage 'candidate-ready.msi'
$result = Join-Path $Stage 'result.json'
$product = '{14E546D6-AC4D-D8C3-CDF0-8C5620380420}'
$expected = 'c33a8c0a0997373ce2e95f8c2cb419fc42c9f4b624342f4b5fbb79dcec8db638'
$moved = $false
function Save-Result([string]$status,[string]$step) {
    [ordered]@{status=$status;phase=$step;utc=[DateTime]::UtcNow.ToString('o');backupPresent=(Test-Path -LiteralPath $backup)} |
        ConvertTo-Json -Compress | Set-Content -LiteralPath $result -Encoding UTF8
}
function Assert-NoLink([string]$path) {
    if ((Get-Item -Force -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'reparse_refused' }
}
function Wait-Service([string]$name) {
    (Get-Service -Name 'Sikkerheit.Agent' -ErrorAction Stop).WaitForStatus($name,[TimeSpan]::FromSeconds(90))
}
function Invoke-Msi([string[]]$arguments) {
    $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $arguments -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw ('msi_exit_' + $p.ExitCode) }
}
try {
    if ($env:COMPUTERNAME -ine 'OPTIPLEX7040') { throw 'host_refused' }
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'system_required' }
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'architecture_refused' }
    foreach ($path in @($parent,$data,$Stage,$msi)) { Assert-NoLink $path }
    if (Test-Path -LiteralPath $backup) { throw 'backup_already_exists' }
    if ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) { throw 'msi_hash_refused' }
    foreach ($name in @('agent.db','installation.id','enrollment.key.dpapi')) {
        $path = Join-Path $data $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'required_state_missing' }
        Assert-NoLink $path
    }
    if (Get-ChildItem -LiteralPath $data -Force -Recurse | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } | Select-Object -First 1) { throw 'data_link_refused' }
    $svc = Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"
    if ($null -eq $svc -or $svc.State -ne 'Running' -or $svc.StartName -ne 'LocalSystem') { throw 'service_refused' }
    if ([string]$svc.PathName -notmatch '(?i)--Agent:ServerUrl=https://agent\.sikkerheit\.vardahei\.tech' -or
        [string]$svc.PathName -notmatch '(?i)--Agent:Proxy=(?:""|(?="))') { throw 'configuration_refused' }
    $installer = New-Object -ComObject WindowsInstaller.Installer
    if ($installer.ProductInfo($product,'VersionString') -ne '0.3.7') { throw 'product_refused' }
    if (Get-Process -Name 'msiexec','dotnet','MSBuild','makecab' -ErrorAction SilentlyContinue) { throw 'concurrent_build_or_msi' }
    Save-Result 'started' $phase
    $phase = 'stop_old'
    Stop-Service -Name 'Sikkerheit.Agent' -ErrorAction Stop
    Wait-Service 'Stopped'
    $phase = 'preserve_state'
    Move-Item -LiteralPath $data -Destination $backup
    $moved = $true
    Save-Result 'started' $phase
    $phase = 'uninstall_old'
    Invoke-Msi -arguments @('/x',$product,'/qn','/norestart')
    $phase = 'install_new'
    Invoke-Msi -arguments @('/i',('"' + $msi + '"'),'/qn','/norestart')
    $phase = 'stop_new'
    Stop-Service -Name 'Sikkerheit.Agent' -ErrorAction Stop
    Wait-Service 'Stopped'
    $phase = 'restore_state'
    if (-not (Test-Path -LiteralPath $data -PathType Container)) { throw 'new_data_missing' }
    Assert-NoLink $data
    if (Test-Path -LiteralPath (Join-Path $data 'enrollment.key.dpapi')) { throw 'new_registration_present' }
    # Only the new installation's unregistered data directory is removed.
    Remove-Item -LiteralPath $data -Recurse -Force
    Move-Item -LiteralPath $backup -Destination $data
    $moved = $false
    $phase = 'start_new'
    Start-Service -Name 'Sikkerheit.Agent' -ErrorAction Stop
    Wait-Service 'Running'
    $phase = 'complete'
    Save-Result 'installed' $phase
} catch {
    if (-not $moved -and $phase -in @('stop_old','preserve_state') -and (Test-Path -LiteralPath $data)) {
        try { Start-Service -Name 'Sikkerheit.Agent' -ErrorAction Stop } catch { }
    }
    try { Save-Result 'failed' $phase } catch { }
    Write-Output ('sikkerheit_reinstall_failed phase=' + $phase + ' preserved=' + $moved)
    exit 1
}
Write-Output 'sikkerheit_reinstall_installed'
