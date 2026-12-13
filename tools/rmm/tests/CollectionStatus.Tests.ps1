# Loaded by Run-RmmTests.ps1. Only synthetic service, registry and CIM results.
$script:CollectionProbe = Join-Path (Split-Path -Parent $PSScriptRoot) 'Get-CollectionStatus.ps1'

Test-Case 'collection.wrong_target' {
    . $script:CollectionProbe -ExpectedComputerName 'LAB-01'
    $calls = [Collections.Generic.List[string]]::new()
    function Get-Service { $calls.Add('service') }
    function Get-CimInstance { $calls.Add('cim') }
    function Get-ItemProperty { $calls.Add('registry') }
    $result = Get-LocalCollectionStatus ([Environment]::MachineName + '-other') $true
    Assert-That ($result.result -eq 'wrong_target' -and $calls.Count -eq 0) 'must refuse before any device reads'
}

Test-Case 'collection.basic' {
    . $script:CollectionProbe -ExpectedComputerName 'LAB-01'
    $calls = [Collections.Generic.List[string]]::new()
    function Get-Service { @{ Status = 'Running' } }
    function Get-CimInstance($ClassName, $OperationTimeoutSec) {
        $calls.Add($ClassName)
        if ($OperationTimeoutSec -ne 8) { throw 'missing timeout' }
        if ($ClassName -eq 'Win32_Service') { return @{ StartMode = 'Auto'; StartName = 'private-account' } }
        return @{ Name = 'private-rule' }
    }
    function Get-ItemProperty { $calls.Add('registry') }
    $result = Get-LocalCollectionStatus ([Environment]::MachineName.ToLowerInvariant()) $false
    Assert-That (($calls -join ',') -ceq 'Win32_Service,MSFT_NetFirewallRule') 'unexpected source read'
    Assert-That ($result.readOnly -and $result.service -eq 'Running' -and $result.serviceQuery -eq 'read') 'service results lost'
    Assert-That ($result.startMode -eq 'Auto' -and $result.localSystem -eq $false) 'service configuration'
    Assert-That ($result.firewallProvider -eq 'read' -and $result.Contains('firstRuleMilliseconds')) 'provider result'
    Assert-That (($result | ConvertTo-Json) -notmatch 'private-') 'raw source data in the result'
}

Test-Case 'collection.independent_failures' {
    . $script:CollectionProbe -ExpectedComputerName 'LAB-01'
    function Get-Service { @{ Status = 'Stopped' } }
    function Get-CimInstance($ClassName, $Filter) {
        if ($ClassName -eq 'Win32_Tpm') { throw [UnauthorizedAccessException]::new() }
        if ($ClassName -eq 'MSFT_NetFirewallRule') { throw [TimeoutException]::new() }
        if ($Filter -eq "Name='Sikkerheit.Agent'") { throw 'provider failed' }
    }
    function Get-ItemProperty { @{ Start = 4 } }
    $result = Get-LocalCollectionStatus ([Environment]::MachineName) $true
    Assert-That ($result.service -eq 'Stopped' -and $result.serviceQuery -eq 'unavailable') 'SCM result must survive WMI failure'
    Assert-That ($result.firewallProvider -eq 'timeout' -and -not $result.Contains('firstRuleMilliseconds')) 'no timing without a rule'
    Assert-That ($result.tpmQuery -eq 'denied' -and $result.serviceInventory -eq 'no_rows') 'access denial differs from empty results'
    Assert-That ($result.legacySetting -eq 'read') 'registry result must survive other failures'
}
