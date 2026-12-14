#Requires -Version 5.1
# Local checks only. Never start a scan, change a service, or return machine names, raw CIM data or logs.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]{1,63}$')][string]$ExpectedComputerName,
    [switch]$IncludeTpmAndServices
)

function Read-CollectionSource([scriptblock]$Query) {
    $ErrorActionPreference = 'Stop'
    try {
        $rows = @(& $Query)
        if ($rows.Count -eq 0) { return 'no_rows' }
        return 'read'
    } catch [UnauthorizedAccessException] { return 'denied' }
      catch [TimeoutException] { return 'timeout' }
      catch { return 'unavailable' }
}

function Get-LocalCollectionStatus([string]$ExpectedName, [bool]$Extended) {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    if (-not $ExpectedName -or [Environment]::MachineName -ine $ExpectedName) {
        return [ordered]@{ readOnly = $true; result = 'wrong_target' }
    }
    $report = [ordered]@{ readOnly = $true; result = 'observed'; observedAt = [DateTimeOffset]::UtcNow.ToString('o') }
    # The service manager can still be available if the WMI provider is down.
    try { $report.service = [string](Get-Service -Name 'Sikkerheit.Agent' -ErrorAction Stop).Status }
    catch { $report.service = 'unavailable' }
    $report.serviceQuery = Read-CollectionSource {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='Sikkerheit.Agent'" -Property StartMode,StartName -OperationTimeoutSec 8
        if ($null -ne $service) {
            $report.startMode = [string]$service.StartMode
            $report.localSystem = $service.StartName -eq 'LocalSystem'
            $service
        }
    }
    # First record only. This does not reproduce WIN-024's full rule and filter traversal.
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $report.firewallProvider = Read-CollectionSource {
        Get-CimInstance -Namespace 'root\StandardCimv2' -ClassName MSFT_NetFirewallRule -Property Enabled -OperationTimeoutSec 8 |
            Select-Object -First 1
    }
    if ($report.firewallProvider -eq 'read') { $report.firstRuleMilliseconds = $timer.ElapsedMilliseconds }
    if ($Extended) {
        $report.tpmQuery = Read-CollectionSource {
            Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftTpm' -ClassName Win32_Tpm -OperationTimeoutSec 8 `
                -Property SpecVersion,IsActivated_InitialValue,IsEnabled_InitialValue
        }
        $report.serviceInventory = Read-CollectionSource {
            Get-CimInstance -ClassName Win32_Service -Property Name,State,StartMode -OperationTimeoutSec 8 `
                -Filter "Name='RemoteRegistry' OR Name='TlntSvr' OR Name='SNMP'"
        }
        $report.legacySetting = Read-CollectionSource {
            Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' -Name Start -ErrorAction Stop
        }
    }
    return $report
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        [ordered]@{ readOnly = $true; result = 'windows_required' } | ConvertTo-Json -Compress
        exit 2
    }
    $status = Get-LocalCollectionStatus $ExpectedComputerName $IncludeTpmAndServices.IsPresent
    $status | ConvertTo-Json -Compress
    if ($status.result -ne 'observed') { exit 2 }
}
