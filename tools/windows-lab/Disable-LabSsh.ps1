#Requires -Version 5.1
#Requires -RunAsAdministrator
# Revoke this dedicated lab channel; retain logs/component/disabled account for inspection.
$ErrorActionPreference = 'Stop'
$root = 'C:\ProgramData\SikkerheitLabAccess'
$stateFile = Join-Path $root 'state.json'
if (-not (Test-Path -LiteralPath $stateFile)) { throw 'No lab access state found; no changes made' }
$state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
if ($state.marker -notin @('SikkerheitLabAccess-v1','SikkerheitLabAccess-v2')) { throw 'Unrecognized lab state' }
$errors = @()
function Invoke-RevokeStep([scriptblock]$Action) {
    try { & $Action } catch { $script:errors += $_.Exception.Message }
}
# Continue through independent revocation steps even if one fails.
Invoke-RevokeStep {
    $server = Get-ScheduledTask -TaskName 'Sikkerheit-Lab-SSH-Server' -ErrorAction SilentlyContinue
    if ($server) { Stop-ScheduledTask -InputObject $server; Unregister-ScheduledTask -InputObject $server -Confirm:$false }
}
Invoke-RevokeStep {
    $user = Get-LocalUser -Name 'sikkerheitlab' -ErrorAction SilentlyContinue
    if ($user) {
        if (-not $state.userSid -or $user.SID.Value -ne $state.userSid) { throw 'Lab user SID differs; account was not changed' }
        Disable-LocalUser -InputObject $user
        $group = Get-LocalGroup -SID 'S-1-5-32-544'
        $member = Get-LocalGroupMember -Group $group | Where-Object { $_.SID.Value -eq $state.userSid }
        if ($member) { Remove-LocalGroupMember -Group $group -Member $user }
    }
}
Invoke-RevokeStep {
    $keyFile = Join-Path $root 'authorized_keys'
    if (Test-Path -LiteralPath $keyFile) { Set-Content -LiteralPath $keyFile -Value '' -Encoding ASCII }
}
Invoke-RevokeStep {
    if ($state.installAttempted) {
        $service = Get-Service -Name sshd -ErrorAction SilentlyContinue
        if ($service) { Stop-Service sshd -Force; Set-Service sshd -StartupType Disabled }
        if ($state.marker -eq 'SikkerheitLabAccess-v1' -or $state.defaultFirewallOwned) {
            Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Disable-NetFirewallRule | Out-Null
        }
    }
}
Invoke-RevokeStep {
    Get-NetFirewallRule -Name 'Sikkerheit-Lab-SSH' -ErrorAction SilentlyContinue | Remove-NetFirewallRule | Out-Null
}
if ($errors.Count) { throw ('Revocation incomplete: ' + ($errors -join '; ')) }
$state | Add-Member -NotePropertyName revokedAt -NotePropertyValue ([DateTime]::UtcNow.ToString('o')) -Force
$state | ConvertTo-Json | Set-Content -LiteralPath $stateFile -Encoding UTF8
Write-Output 'LAB ACCESS REVOKED. Lab SSH task stopped, lab key revoked and lab account disabled.'
Write-Output 'OpenSSH component and lab files are retained. Running test tasks may finish independently.'
