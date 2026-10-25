#Requires -Version 5.1
#Requires -RunAsAdministrator
# Local disposable VM only. Owner runs this script and enters the NEW lab password locally.
param([string]$SettingsFile = (Join-Path $PSScriptRoot 'lab-access.json'))
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabSsh.Common.ps1')
if ($env:OS -ne 'Windows_NT') { throw 'Windows required' }
$os = Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000 -or $env:ProgramData -ne 'C:\ProgramData') {
    throw 'This setup requires a disposable Windows 11 client with C:\ProgramData'
}
$settings = Get-Content -LiteralPath $SettingsFile -Raw | ConvertFrom-Json
$prefix = Get-LabHostPrefix $settings.hostAddress
Assert-LabPublicKey $settings.publicKey
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
    $_.IPAddress.StartsWith($prefix, [StringComparison]::Ordinal) -and $_.PrefixLength -eq 24 -and $_.AddressState -eq 'Preferred'
})
if ($addresses.Count -ne 1) { throw 'Expected one Windows address in the Fusion NAT /24 subnet; check the VM uses NAT' }
$guestAddress = $addresses[0].IPAddress
$config = Get-LabSshConfig $settings.hostAddress $guestAddress $env:SystemRoot
$root = 'C:\ProgramData\SikkerheitLabAccess'
# Existing inbox OpenSSH may be reused without changing its service/configuration/keys.
$conflicts = @()
if (Test-Path $root) { $conflicts += $root }
if (Get-LocalUser 'sikkerheitlab' -ErrorAction SilentlyContinue) { $conflicts += 'local user sikkerheitlab' }
foreach ($taskName in @('Sikkerheit-Lab-SSH-Expire','Sikkerheit-Lab-SSH-Server')) {
    if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { $conflicts += "scheduled task $taskName" }
}
if (Get-NetFirewallRule -Name 'Sikkerheit-Lab-SSH' -ErrorAction SilentlyContinue) { $conflicts += 'firewall rule Sikkerheit-Lab-SSH' }
if (Get-NetTCPConnection -State Listen -LocalPort 2222 -ErrorAction SilentlyContinue) { $conflicts += 'TCP 2222 already listening' }
Assert-LabAccessAvailable $conflicts
$capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
$bin = Join-Path $env:SystemRoot 'System32\OpenSSH'
$sshd = Join-Path $bin 'sshd.exe'
Write-Output "OpenSSH capability: $($capability.State); existing ssh directory: $(Test-Path 'C:\ProgramData\ssh'); native sshd: $(Test-Path $sshd)"
if ($capability.State -notin @('Installed','NotPresent')) { throw 'OpenSSH installation is pending; restart Windows first. No changes made.' }
if ($capability.State -eq 'Installed' -and -not (Test-Path $sshd)) { throw 'Inbox OpenSSH is installed but sshd.exe is missing; no changes made' }
if ($capability.State -eq 'NotPresent' -and (Get-Service sshd -ErrorAction SilentlyContinue)) {
    throw 'A non-inbox sshd service exists; refusing to replace it with Windows capability. No changes made.'
}
$existingDefaultRule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
Write-Output "This creates TEMPORARY ADMINISTRATOR access to this VM for the Mac $($settings.hostAddress)."
Write-Output 'SSH key only, TCP 2222, eight hours; no RDP, personal password changes or Internet port forwarding.'
Write-Output 'Existing OpenSSH settings stay intact. A separate SYSTEM task runs the lab listener with its own keys/config.'
Write-Output 'If absent, Windows OpenSSH is installed from Windows Update; Internet access may be needed.'
Write-Output 'Enter a NEW password for the separate sikkerheitlab account. Do not enter your Windows PIN.'
if ((Read-Host 'To authorize, type ENABLE LAB SSH') -cne 'ENABLE LAB SSH') { throw 'Cancelled without changes' }
$password = Read-Host 'New lab account password (hidden; keep it local)' -AsSecureString
if ($password.Length -lt 14) { $password.Dispose(); throw 'Use a new lab password of at least 14 characters' }
$state = [ordered]@{
    marker = 'SikkerheitLabAccess-v2'; installAttempted = $false; userSid = $null
    defaultFirewallOwned = -not [bool]$existingDefaultRule; hostAddress = $settings.hostAddress
}
function Save-LabState { $state | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'state.json') -Encoding UTF8 }
try {
    [void](New-Item -ItemType Directory -Path $root)
    Set-LabAdminAcl $root -Directory
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Disable-LabSsh.ps1') -Destination $root
    Save-LabState
    if ($capability.State -eq 'NotPresent') {
        # Persist BEFORE installation; disable only the default service/rule created by us.
        $state.installAttempted = $true
        Save-LabState
        $installed = Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
        if ($state.defaultFirewallOwned) {
            Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Disable-NetFirewallRule | Out-Null
        }
        Stop-Service sshd -ErrorAction SilentlyContinue
        Set-Service sshd -StartupType Disabled
        if ($installed.RestartNeeded) { throw 'Windows requires a restart after installing OpenSSH; access not enabled' }
    }
    $expires = (Get-Date).AddHours(8)
    # Password is never serialized or passed to another process.
    $user = New-LocalUser -Name 'sikkerheitlab' -Password $password -AccountExpires $expires -Description 'Temporary Sikkerheit VM lab access'
    $state.userSid = $user.SID.Value
    $state.expiresAt = $expires.ToUniversalTime().ToString('o')
    Save-LabState
    $administrators = Get-LocalGroup -SID 'S-1-5-32-544'
    Add-LocalGroupMember -Group $administrators -Member $user
    $keyFile = Join-Path $root 'authorized_keys'
    $keyLine = 'from="' + $settings.hostAddress + '",no-agent-forwarding,no-port-forwarding,no-pty ' + $settings.publicKey
    Set-Content -LiteralPath $keyFile -Value $keyLine -Encoding ASCII
    Set-LabAdminAcl $keyFile
    $configFile = Join-Path $root 'sshd_config'
    Set-Content -LiteralPath $configFile -Value $config -Encoding ASCII
    Set-LabAdminAcl $configFile
    $hostKey = Join-Path $root 'ssh_host_ed25519_key'
    # Avoid Windows PowerShell 5.1 dropping the empty -N argument. No shell/password argument.
    $startInfo = New-Object Diagnostics.ProcessStartInfo
    $startInfo.FileName = Join-Path $bin 'ssh-keygen.exe'
    $startInfo.Arguments = '-q -t ed25519 -N "" -f "' + $hostKey + '"'
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $keygen = [Diagnostics.Process]::Start($startInfo)
    try {
        if (-not $keygen.WaitForExit(10000)) { $keygen.Kill(); throw 'Host key generation timed out' }
        if ($keygen.ExitCode -ne 0) { throw 'Host key generation failed' }
    } finally { $keygen.Dispose() }
    Set-LabAdminAcl $hostKey
    & $sshd -t -f $configFile
    if ($LASTEXITCODE) { throw 'sshd rejected the configuration' }
    $cleanup = Join-Path $root 'Disable-LabSsh.ps1'
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $cleanup + '"')
    $trigger = New-ScheduledTaskTrigger -Once -At $expires
    $taskSettings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    [void](Register-ScheduledTask -TaskName 'Sikkerheit-Lab-SSH-Expire' -Action $action -Trigger $trigger -Settings $taskSettings -User SYSTEM -RunLevel Highest)
    $serverAction = New-ScheduledTaskAction -Execute $sshd -Argument ('-D -f "' + $configFile + '" -E "' + (Join-Path $root 'sshd.log') + '"') -WorkingDirectory $root
    $serverSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 8) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    [void](Register-ScheduledTask -TaskName 'Sikkerheit-Lab-SSH-Server' -Action $serverAction -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $serverSettings -User SYSTEM -RunLevel Highest)
    [void](New-NetFirewallRule -Name 'Sikkerheit-Lab-SSH' -DisplayName 'Sikkerheit lab SSH - Mac only' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 2222 -LocalAddress $guestAddress -RemoteAddress $settings.hostAddress -Profile Any)
    Start-ScheduledTask -TaskName 'Sikkerheit-Lab-SSH-Server'
    $deadline = (Get-Date).AddSeconds(15)
    do {
        Start-Sleep -Milliseconds 500
        $listener = Get-NetTCPConnection -State Listen -LocalAddress $guestAddress -LocalPort 2222 -ErrorAction SilentlyContinue
    } until ($listener -or (Get-Date) -gt $deadline)
    if (-not $listener) { throw "Lab listener did not start; inspect $root\sshd.log and Task Scheduler" }
    $publicHostKey = $hostKey + '.pub'
    $fingerprint = & (Join-Path $bin 'ssh-keygen.exe') -lf $publicHostKey -E sha256
    if ($LASTEXITCODE) { throw 'Cannot display SSH host fingerprint' }
    Write-Output ''
    Write-Output 'LAB SSH READY'
    Write-Output "Guest IP: $guestAddress   Port: 2222   User: sikkerheitlab"
    Write-Output "Mac source: $($settings.hostAddress)   Expires UTC: $($state.expiresAt)"
    Write-Output "Host fingerprint: $fingerprint"
    Write-Output 'Keep this window visible. The Mac must verify this fingerprint before connecting.'
    Write-Output "Revoke now (administrator PowerShell): & '$cleanup'"
}
catch {
    $failure = $_
    if (Test-Path (Join-Path $root 'state.json')) {
        try { & (Join-Path $root 'Disable-LabSsh.ps1') } catch { Write-Warning ('Automatic revocation needs attention: ' + $_.Exception.Message) }
    }
    throw $failure
}
finally { $password.Dispose() }
