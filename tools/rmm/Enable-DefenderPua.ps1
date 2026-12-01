#Requires -Version 5.1
<#
Turns on Microsoft Defender protection against potentially unwanted applications (PUA: adware, bundled installers) in
block mode. Run from Atera as LocalSystem on the PCs where Sikkerheit shows WIN-017 «Defender-vernet treng gjennomgang»
because of PUA. Changes only this one Defender setting and prints the result as JSON. A Group Policy or Intune value
wins over the local one: the script then reports «managed_by_policy» and changes nothing, fix it in that policy instead.
Exit codes: 0 enabled (or already enabled), 2 refused (not SYSTEM / no Defender), 3 managed by policy, 4 not applied.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Write-Result([string]$status, [hashtable]$extra = @{}) {
    $result = [ordered]@{ schemaVersion = 1; computer = $env:COMPUTERNAME; status = $status }
    foreach ($key in $extra.Keys) { $result[$key] = $extra[$key] }
    $result | ConvertTo-Json -Compress
}

if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') {
    Write-Result 'refused' @{ reason = 'system_required' }; exit 2
}
try { $before = Get-MpPreference } catch {
    Write-Result 'refused' @{ reason = 'defender_unavailable' }; exit 2
}
# 0 = off, 1 = block, 2 = audit. Only 1 counts as on in Sikkerheit.
$previous = [int]$before.PUAProtection
if ($previous -eq 1) { Write-Result 'already_enabled' @{ previous = $previous }; exit 0 }

$policyKeys = @('HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine')
foreach ($key in $policyKeys) {
    foreach ($name in @('PUAProtection', 'MpEnablePus')) {
        $item = Get-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue
        if ($null -ne $item -and [int]$item.$name -ne 1) {
            Write-Result 'managed_by_policy' @{ previous = $previous; policyKey = $key; policyValue = [int]$item.$name }; exit 3
        }
    }
}

Set-MpPreference -PUAProtection Enabled
$after = [int](Get-MpPreference).PUAProtection
if ($after -ne 1) { Write-Result 'not_applied' @{ previous = $previous; current = $after }; exit 4 }
Write-Result 'enabled' @{ previous = $previous; current = $after }
exit 0
