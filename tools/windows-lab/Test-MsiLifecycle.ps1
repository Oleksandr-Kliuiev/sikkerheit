#Requires -Version 5.1
# Run only in the owner's disposable, native Windows VM as SYSTEM. Unsigned MSI accepted here only.
param([Parameter(Mandatory=$true)][string]$LabRoot, [Parameter(Mandatory=$true)][string]$OutputDirectory, [switch]$RollbackOnly, [ValidatePattern('^\d+\.\d+\.\d+$')][string]$BaseVersion='0.3.3', [ValidatePattern('^\d+\.\d+\.\d+$')][string]$UpgradeVersion='0.3.4', [ValidateSet('arm64','x64')][string]$Architecture='arm64', [string]$ServerUrl='https://127.0.0.1:9')
$ErrorActionPreference = 'Stop'
$origin = $null
if (-not [Uri]::TryCreate($ServerUrl, [UriKind]::Absolute, [ref]$origin) -or $origin.Scheme -ne 'https' -or
    $origin.UserInfo -or $origin.Query -or $origin.Fragment -or $origin.AbsolutePath -ne '/') { throw 'HTTPS origin required' }
$ServerUrl = $origin.GetLeftPart([UriPartial]::Authority)
. (Join-Path $PSScriptRoot 'MsiLab.Common.ps1')
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'SYSTEM required' }
$native=if($Architecture -eq 'arm64'){'ARM64'}else{'AMD64'}
if ($env:PROCESSOR_ARCHITECTURE -ne $native) { throw 'Matching native Windows process required' }
if($LabRoot -notlike 'C:\ProgramData\SikkerheitLabAccess\*'){throw 'Protected disposable lab required'}
$script:Install = Join-Path $env:ProgramFiles 'Sikkerheit\Agent'
$script:Data = Join-Path $env:ProgramData 'Sikkerheit\Agent'
$script:KeyName = 'Sikkerheit.MsiLab.' + [Guid]::NewGuid().ToString('N')
if ((Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue) -or (Read-LabProducts).Count -or (Test-Path $script:Install) -or (Test-Path $script:Data)) { throw 'Clean VM required: existing agent/data will not be touched' }
if (-not (Test-Path $OutputDirectory -PathType Container)) { throw 'Protected output directory required' }
$old = Join-Path $LabRoot ("Sikkerheit.Agent-$BaseVersion-$Architecture.msi")
$new = Join-Path $LabRoot ("Sikkerheit.Agent-$UpgradeVersion-$Architecture.msi")
foreach ($file in @($old,$new)) { if (-not (Test-Path $file -PathType Leaf)) { throw 'Build both lab MSI versions first' } }
$result = [ordered]@{startedAt=[DateTime]::UtcNow.ToString('o');passed=$false;account='LocalSystem';nativeArchitecture=$native;stages=@();cleanup=$false}
$result.baseMsiSha256=(Get-FileHash $old).Hash.ToLowerInvariant()
$result.upgradeMsiSha256=(Get-FileHash $new).Hash.ToLowerInvariant()
$owned = $false
$keyCreated = $false
try {
    $owned = $true
    $code = Invoke-LabMsi "/i `"$old`"" (Join-Path $OutputDirectory 'install.log')
    if ($code -notin @(0,3010)) { throw "Install failed: $code" }
    $stage = Assert-LabInstall $BaseVersion (Join-Path $LabRoot "releases\$BaseVersion\publish") '' $ServerUrl
    $stage.action = 'install'; $stage.msiExitCode = $code
    $flag = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Sikkerheit.Agent').FailureActionsOnNonCrashFailures
    if ($flag -ne 1) { throw 'Service recovery does not apply to non-crash failures' }
    $recovery = (& "$env:SystemRoot\System32\sc.exe" qfailure Sikkerheit.Agent | Out-String)
    $recovery | Set-Content (Join-Path $OutputDirectory 'service-recovery.txt') -Encoding UTF8
    if (($recovery | Select-String -Pattern 'RESTART -- Delay = 60000' -AllMatches).Matches.Count -ne 3) { throw 'Wrong recovery actions/delay' }
    $stage.recoveryVerified = $true
    $result.stages += $stage
    Stop-Service Sikkerheit.Agent
    Initialize-LabSqlite (Join-Path $LabRoot "releases\$BaseVersion\publish\e_sqlite3.dll")
    [void][MsiLabSqlite]::Execute("$script:Data\agent.db", "INSERT OR REPLACE INTO kv(key,value) VALUES('lastAssignedSequence','147'); INSERT INTO batch(scan_id,sequence,completed_at,body,bytes) VALUES('msi-lab-marker',147,'2026-10-18T00:00:00Z',X'01020304',4)")
    Add-Type -AssemblyName System.Security
    $blob = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes('synthetic-msi-lab-marker'),$null,[Security.Cryptography.DataProtectionScope]::LocalMachine)
    [IO.File]::WriteAllBytes("$script:Data\msi-lab.dpapi",$blob)
    $parameters = New-Object Security.Cryptography.CngKeyCreationParameters
    $parameters.Provider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
    $parameters.KeyCreationOptions = [Security.Cryptography.CngKeyCreationOptions]::MachineKey
    $parameters.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
    $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256,$script:KeyName,$parameters)
    $keyCreated = $true; $key.Dispose()
    Set-Content (Join-Path $OutputDirectory 'synthetic-key-name.txt') $script:KeyName -Encoding ASCII
    $before = Read-LabContinuity
    $result.continuityBefore = $before
    $result | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $OutputDirectory 'progress.json') -Encoding UTF8
    $steps = if ($RollbackOnly) { @() } else { @(@('upgrade',$new,$UpgradeVersion,'http://127.0.0.1:9'),@('downgrade',$old,$BaseVersion,'')) }
    foreach ($step in $steps) {
        $args = "/i `"$($step[1])`""
        if ($step[3]) { $args += " PROXY=`"$($step[3])`"" }
        $code = Invoke-LabMsi $args (Join-Path $OutputDirectory ($step[0]+'.log'))
        if ($code -notin @(0,3010)) { throw "$($step[0]) failed: $code" }
        $stage = Assert-LabInstall $step[2] (Join-Path $LabRoot ("releases\"+$step[2]+'\publish')) $step[3] $ServerUrl
        Stop-Service Sikkerheit.Agent
        $after = Read-LabContinuity
        if (($after | ConvertTo-Json -Compress) -cne ($before | ConvertTo-Json -Compress)) { throw "Continuity changed during $($step[0])" }
        $stage.action = $step[0]; $stage.msiExitCode=$code; $stage.continuityPreserved=$true
        $result.stages += $stage
        $result | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $OutputDirectory 'progress.json') -Encoding UTF8
    }
    # The failed upgrade must begin with a running old service, as in normal operation.
    Start-Service Sikkerheit.Agent
    [void](Wait-LabAgent)
    $failure = Join-Path $OutputDirectory 'deliberate-failure.msi'
    $prepare = New-Object Diagnostics.ProcessStartInfo
    $prepare.FileName = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $helper = Join-Path $PSScriptRoot 'MsiLab.Common.ps1'
    $prepare.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$helper`" -FailureSource `"$new`" -FailureDestination `"$failure`""
    $prepare.UseShellExecute = $false
    $process = [Diagnostics.Process]::Start($prepare)
    try {
        if (-not $process.WaitForExit(30000) -or $process.ExitCode -ne 0) { throw 'Cannot prepare deliberate failure MSI' }
    } finally { $process.Dispose() }
    $code = Invoke-LabMsi "/i `"$failure`"" (Join-Path $OutputDirectory 'failed-upgrade-rollback.log')
    if ($code -ne 1603) { throw "Deliberate failure must return 1603, got $code" }
    $stage = Assert-LabInstall $BaseVersion (Join-Path $LabRoot "releases\$BaseVersion\publish") '' $ServerUrl
    Stop-Service Sikkerheit.Agent
    if (((Read-LabContinuity) | ConvertTo-Json -Compress) -cne ($before | ConvertTo-Json -Compress)) { throw 'Continuity changed after transactional rollback' }
    $stage.action='failed-upgrade-rollback'; $stage.msiExitCode=$code; $stage.continuityPreserved=$true
    $result.stages += $stage
    $product = @(Read-LabProducts)[0].PSChildName
    $code = Invoke-LabMsi "/x $product" (Join-Path $OutputDirectory 'uninstall.log')
    if ($code -notin @(0,3010)) { throw "Uninstall failed: $code" }
    if ((Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue) -or (Read-LabProducts).Count -or (Test-Path $script:Install) -or (Test-Path $script:Data) -or (Test-Path 'HKLM:\SOFTWARE\Sikkerheit\Agent')) { throw 'Uninstall left service/product/files/data/remembered path' }
    $result.stages += [ordered]@{action='uninstall';msiExitCode=$code;serviceRemoved=$true;filesRemoved=$true;dataRemoved=$true;registryRemoved=$true}
    $rmm = Join-Path $LabRoot 'Sikkerheit-Rmm.ps1'
    if (-not (Test-Path $rmm)) { throw 'Copy the actual RMM script into the lab root' }
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    # Pin the approved upgrade, then offer the deliberately modified copy. Signature is not required internally.
    $hash = (Get-FileHash $new).Hash
    $start.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$rmm`" -Action Install -Architecture $Architecture -MsiPath `"$failure`" -ApprovedVersion $UpgradeVersion -ApprovedSha256 $hash -StagingDirectory `"$OutputDirectory\rmm-staging`""
    $start.UseShellExecute = $false; $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout=$process.StandardOutput.ReadToEndAsync(); $stderr=$process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) { throw 'RMM refusal timed out' }
        $output=$stdout.Result+$stderr.Result
        $output | Set-Content (Join-Path $OutputDirectory 'tampered-rmm-refusal.log') -Encoding UTF8
        if ($process.ExitCode -ne 31 -or $output -notmatch 'sha256_mismatch') { throw "Modified MSI was not refused as expected: $($process.ExitCode)" }
    } finally { $process.Dispose() }
    if ((Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue) -or (Test-Path $script:Data)) { throw 'Refused RMM install left an agent/data' }
    $result.stages += [ordered]@{action='tampered-rmm-refusal';exitCode=31;noAgentInstalled=$true}
    $result.passed = $true
} catch {
    $result.error = $_.Exception.Message
    $service = Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"
    $result.failureService = $service | Select-Object State,PathName,StartName,ExitCode
    $result.failureEnvironment = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Sikkerheit.Agent' -ErrorAction SilentlyContinue).Environment
    $result.failureFiles = @(Get-ChildItem $script:Install -File -Filter 'Sikkerheit.Agent*' -ErrorAction SilentlyContinue | ForEach-Object { [ordered]@{name=$_.Name;hash=(Get-FileHash $_.FullName).Hash;version=$_.VersionInfo.FileVersion} })
    $events = @(Get-WinEvent -FilterHashtable @{LogName='Application';StartTime=[DateTime]::Parse($result.startedAt);ProviderName='.NET Runtime'} -ErrorAction SilentlyContinue | Where-Object {$_.Message -match 'Sikkerheit.Agent'})
    $result.failureApplicationErrors = @($events | ForEach-Object { $_.Message })
    throw
} finally {
    if ($owned) {
        foreach ($product in @(Read-LabProducts)) {
            [void](Invoke-LabMsi "/x $($product.PSChildName)" (Join-Path $OutputDirectory 'cleanup-uninstall.log'))
        }
        $result.cleanup = -not [bool](Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue) -and -not (Test-Path $script:Data)
    }
    if ($keyCreated) {
        $key = [Security.Cryptography.CngKey]::Open($script:KeyName,[Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)
        try { $key.Delete() } finally { $key.Dispose() }
        $result.syntheticCngKeyRemoved = $true
    }
    $result.finishedAt = [DateTime]::UtcNow.ToString('o')
    $result | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $OutputDirectory 'result.json') -Encoding UTF8
}
