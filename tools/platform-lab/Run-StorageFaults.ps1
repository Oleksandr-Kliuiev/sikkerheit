#Requires -Version 5.1
#Requires -RunAsAdministrator
# Own disposable AgentDatabase/BatchBuffer process laboratory under LocalSystem. Does not install the agent service.
param(
    [Parameter(Mandatory=$true)][string]$Payload,
    [Parameter(Mandatory=$true)][string]$Output,
    [Parameter(Mandatory=$true)][ValidateSet('AMD64','ARM64')][string]$ExpectedArchitecture,
    [ValidatePattern('^[0-9a-f]{32}$')][string]$RunId = ([Guid]::NewGuid().ToString('N'))
)
$ErrorActionPreference = 'Stop'
$Payload = [IO.Path]::GetFullPath($Payload)
$Output = [IO.Path]::GetFullPath($Output)
if (Test-Path -LiteralPath $Output) { throw 'Output must be a new directory' }
$manifest = Get-Content -LiteralPath (Join-Path $Payload 'payload-manifest.json') -Raw | ConvertFrom-Json
$id = $RunId
$root = Join-Path $env:ProgramData ('SikkerheitAdvancedLab-' + $id)
$name = 'Sikkerheit-StorageFaults-' + $id
$registered = $false
$owned = $false
if ((Test-Path -LiteralPath $root) -or (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) { throw 'Fresh laboratory identity required' }
function Protect([string]$Path) {
    & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot protect owned laboratory directory' }
}
try {
    if ((Get-Item -LiteralPath $Payload).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Payload must not be a reparse point' }
    [void](New-Item -ItemType Directory -Path $root); $owned=$true; Protect $root
    $files = @($manifest.files.PSObject.Properties)
    if ($files.Count -eq 0 -or $files.Count -gt 500) { throw 'Invalid manifest size' }
    foreach ($entry in $files) {
        $relative = [string]$entry.Name
        if ($relative -notmatch '^[a-zA-Z0-9_./-]+$' -or $relative -match '(^|/)\.\.(/|$)' -or $relative.StartsWith('/')) { throw 'Unsafe payload path' }
        $source = Join-Path $Payload $relative
        if ((Get-Item -LiteralPath $source).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Payload file is a reparse point' }
        if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant() -ne $entry.Value) { throw 'Source checksum mismatch' }
        $target = Join-Path $root ('payload/' + $relative)
        [void](New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force)
        Copy-Item -LiteralPath $source -Destination $target
        if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant() -ne $entry.Value) { throw 'Copied checksum mismatch' }
    }
    Copy-Item -LiteralPath (Join-Path $Payload 'payload-manifest.json') -Destination $root
    $exe = Join-Path $root 'payload/Sikkerheit.FaultProbe.exe'
    $bytes = [IO.File]::ReadAllBytes($exe); $pe = [BitConverter]::ToInt32($bytes, 60)
    $machine = [BitConverter]::ToUInt16($bytes, $pe + 4)
    $expected = if ($ExpectedArchitecture -eq 'ARM64') { 0xAA64 } else { 0x8664 }
    if ($machine -ne $expected) { throw 'FaultProbe is not native for the requested architecture' }
    $worker = @'
$ErrorActionPreference = 'Stop'
$root = '__ROOT__'
$result = [ordered]@{passed=$false;sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;processArchitecture=$env:PROCESSOR_ARCHITECTURE;startedAt=[DateTime]::UtcNow.ToString('o');installedAgentService=$false}
try {
    if ($result.sid -ne 'S-1-5-18' -or $result.processArchitecture -ne '__ARCH__') { throw 'Wrong execution context' }
    $result.osBuild = [Environment]::OSVersion.Version.ToString()
    & (Join-Path $root 'payload/Sikkerheit.FaultProbe.exe') run (Join-Path $root 'evidence') *> (Join-Path $root 'faults.log')
    if ($LASTEXITCODE -ne 0) { throw 'FaultProbe failed' }
    $faults = Get-Content -LiteralPath (Join-Path $root 'evidence/result.json') -Raw | ConvertFrom-Json
    if ($faults.status -ne 'passed' -or $faults.total -ne 10) { throw 'Incomplete fault evidence' }
    $tests = Join-Path $root 'payload/Sikkerheit.Agent.Tests.exe'
    if (Test-Path -LiteralPath $tests) {
        & $tests -noColor -result-xml (Join-Path $root 'evidence/agent-tests.xml') *> (Join-Path $root 'evidence/agent-tests.log')
        if ($LASTEXITCODE -ne 0) { throw 'Agent regressions failed' }
        $result.agentTestsPassed=$true
    }
    $native = Join-Path $root 'payload/Sikkerheit.NativeProbe.exe'
    if (Test-Path -LiteralPath $native) {
        . (Join-Path $root 'payload/FirewallReference.ps1')
        $beforeReference = Reference
        $beforeReference | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath (Join-Path $root 'evidence/reference-before.json') -Encoding UTF8
        & $native collect-new (Join-Path $root 'evidence/new-collectors') *> (Join-Path $root 'evidence/new-collectors.log')
        if ($LASTEXITCODE -ne 0) { throw 'New collectors failed' }
        $facts = Get-Content -LiteralPath (Join-Path $root 'evidence/new-collectors/native.json') -Raw | ConvertFrom-Json
        if ($facts.qualification.privilege -ne 'LocalSystem' -or @($facts.replacements).Count -ne 0 -or $facts.abandoned -ne 0) { throw 'Wrong native context or guarded evidence' }
        $afterReference = Reference
        $afterReference | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath (Join-Path $root 'evidence/reference-after.json') -Encoding UTF8
        $observations = @($facts.batch.observations)
        if ($observations.Count -ne 1 -or $observations[0].checkId -ne 'WIN-024' -or $observations[0].collectionStatus -ne 'collected') { throw 'Expected exactly one collected WIN-024' }
        foreach ($field in @('scope','rulesInspected','broadManagementAllowCount','unresolvedRuleCount','complete')) {
            if ($observations[0].evidence.$field -cne $beforeReference.evidence.$field -or
                $observations[0].evidence.$field -cne $afterReference.evidence.$field) { throw 'Native/reference comparison failed' }
        }
        $result.referenceComparisons=13
        $result.newCollectorsPassed=$true
    }
    $result.passed=$true
} catch { $result.errorType=$_.Exception.GetType().Name }
finally { $result.finishedAt=[DateTime]::UtcNow.ToString('o');$result|ConvertTo-Json -Depth 10|Set-Content -LiteralPath (Join-Path $root 'context.json') -Encoding UTF8 }
if (-not $result.passed) { exit 1 }
'@
    $worker = $worker.Replace('__ROOT__', $root.Replace("'", "''")).Replace('__ARCH__', $ExpectedArchitecture)
    $workerFile = Join-Path $root 'worker.ps1'; Set-Content -LiteralPath $workerFile -Value $worker -Encoding UTF8
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $workerFile + '"')
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 8) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    [void](Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -User SYSTEM -RunLevel Highest)
    $registered=$true; Start-ScheduledTask -TaskName $name
    $deadline=(Get-Date).AddMinutes(8)
    while (-not (Test-Path -LiteralPath (Join-Path $root 'context.json'))) {
        if ((Get-Date) -ge $deadline) { throw 'Fault laboratory timed out' }
        Start-Sleep -Seconds 1
    }
    # Wait for the worker to release files before copying/cleanup.
    while ((Get-ScheduledTask -TaskName $name).State -eq 'Running') {
        if ((Get-Date) -ge $deadline) { throw 'Worker did not exit' }
        Start-Sleep -Seconds 1
    }
    [void](New-Item -ItemType Directory -Path $Output); Protect $Output
    Copy-Item -LiteralPath (Join-Path $root 'context.json') -Destination $Output
    Copy-Item -LiteralPath (Join-Path $root 'payload-manifest.json') -Destination $Output
    Copy-Item -LiteralPath (Join-Path $root 'faults.log') -Destination $Output
    if (Test-Path -LiteralPath (Join-Path $root 'evidence')) { Copy-Item -LiteralPath (Join-Path $root 'evidence') -Destination $Output -Recurse }
    $result = Get-Content -LiteralPath (Join-Path $root 'context.json') -Raw | ConvertFrom-Json
    if (-not $result.passed) { throw 'Storage fault cases failed; review own evidence' }
} finally {
    if ($registered) {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
    # Only processes from this exact owned GUID root can be terminated.
    if ($owned) {
        Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
    }
    if (Test-Path -LiteralPath $Output) {
        [ordered]@{taskRemoved=($null -eq (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue));ownedRootRemoved=(-not (Test-Path -LiteralPath $root))} |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Output 'cleanup.json') -Encoding UTF8
    }
}
