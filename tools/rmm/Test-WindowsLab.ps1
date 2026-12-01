#Requires -Version 5.1
<# Run in a disposable Windows VM as SYSTEM, with a native .NET SDK or self-contained published tests.
   No service installation, enrollment, network API requests or production configuration.
   NuGet restore needs network/cache. Evidence goes to .dev/windows-lab/<architecture>.
#>
param(
    [ValidateSet('x64', 'arm64')][string]$Architecture = 'arm64',
    [string]$PublishedTests
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows required' }
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'Run this lab as LocalSystem' }
$os = Get-CimInstance Win32_OperatingSystem
$version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$native = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
$expected = if ($Architecture -eq 'arm64') { 'ARM64' } else { 'AMD64' }
$minimumBuild = if ($Architecture -eq 'arm64') { 22000 } else { 17763 }
if ($os.ProductType -ne 1 -or $native -ne $expected -or [int]$os.BuildNumber -lt $minimumBuild) {
    throw 'The selected architecture or Windows client build does not match this lab'
}
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$directory = Join-Path $root ('.dev\windows-lab\' + $Architecture)
[void](New-Item -ItemType Directory -Path $directory -Force)
$result = [ordered]@{
    architecture = $Architecture; nativeArchitecture = $native; build = [int]$os.BuildNumber
    startedAt = [DateTime]::UtcNow.ToString('o'); account = 'LocalSystem'; passed = $false
    editionId = $version.EditionID; displayVersion = $version.DisplayVersion; ubr = $version.UBR
    testMode = $(if ($PublishedTests) { 'self-contained' } else { 'sdk' })
}
Push-Location $root
try {
    if ($PublishedTests) {
        . (Join-Path $root 'src\Agent\Installer\Test-Payload.ps1')
        foreach ($name in @('Sikkerheit.Agent.Tests.exe', 'e_sqlite3.dll')) {
            if ((Get-AgentPeArchitecture (Join-Path $PublishedTests $name)) -ne $Architecture) { throw 'Test payload architecture mismatch' }
        }
        $deps = Get-Content (Join-Path $PublishedTests 'Sikkerheit.Agent.Tests.deps.json') -Raw | ConvertFrom-Json
        if (-not $deps.runtimeTarget.name.EndsWith('/win-' + $Architecture, [StringComparison]::Ordinal)) { throw 'Test payload RID mismatch' }
        & (Join-Path $PublishedTests 'Sikkerheit.Agent.Tests.exe') *> (Join-Path $directory 'agent-tests.log')
    }
    else {
        $dotnet = (Get-Command dotnet -ErrorAction Stop).Source
        & $dotnet --info *> (Join-Path $directory 'dotnet.log')
        if ($LASTEXITCODE) { throw 'dotnet --info failed' }
        & $dotnet restore tests/Sikkerheit.Agent.Tests --locked-mode *> (Join-Path $directory 'restore.log')
        if ($LASTEXITCODE) { throw 'Restore failed; inspect restore.log' }
        # WindowsSmokeTests rejects emulated processes; the other tests exercise real native SQLite.
        & $dotnet test --project tests/Sikkerheit.Agent.Tests -c Release --no-restore *> (Join-Path $directory 'agent-tests.log')
    }
    if ($LASTEXITCODE) { throw 'Agent tests failed; inspect agent-tests.log' }
    & (Join-Path $PSScriptRoot 'tests\Run-RmmTests.ps1') *> (Join-Path $directory 'rmm-tests.log')
    if ($LASTEXITCODE) { throw 'RMM tests failed; inspect rmm-tests.log' }
    & (Join-Path $PSScriptRoot 'tests\Run-PayloadTests.ps1') *> (Join-Path $directory 'payload-tests.log')
    if ($LASTEXITCODE) { throw 'Payload tests failed; inspect payload-tests.log' }
    $result.passed = $true
}
finally {
    $result.finishedAt = [DateTime]::UtcNow.ToString('o')
    $result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $directory 'result.json') -Encoding UTF8
    Pop-Location
}
Write-Output "Windows $Architecture lab passed; evidence: $directory"
