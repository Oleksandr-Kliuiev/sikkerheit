#Requires -Version 5.1
# Definitions only. Preflight is read-only; Run samples an existing service and never controls it.
Set-StrictMode -Version 2.0

function Get-PilotHash([string]$Path) {
    if ((Get-Item -LiteralPath $Path -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked input refused' }
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-PilotUnlinkedAncestors([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected input refused' }
        if ($item -is [IO.DirectoryInfo]) { $item = $item.Parent } else { $item = $item.Directory }
    }
}

function Assert-PilotPrivateDirectory([string]$Path) {
    Assert-PilotUnlinkedAncestors $Path
    $acl = Get-Acl -LiteralPath $Path
    $trusted = @('S-1-5-18','S-1-5-32-544')
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw 'Untrusted output owner' }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
            $rule.IdentityReference.Value -notin $trusted) { throw 'Private System/Admin output parent required' }
    }
}

function Assert-PilotDataSettings($Settings, [string]$StandardDirectory) {
    $values = @()
    foreach ($property in $Settings.PSObject.Properties) {
        if ($property.Name -ieq 'Agent:DataDirectory') { $values += ,$property.Value }
        if ($property.Name -ieq 'Agent') {
            if ($property.Value -isnot [Management.Automation.PSCustomObject]) { throw 'Invalid Agent settings' }
            foreach ($nested in $property.Value.PSObject.Properties) {
                if ($nested.Name -ieq 'DataDirectory') { $values += ,$nested.Value }
            }
        }
    }
    foreach ($value in $values) {
        if ($value -isnot [string] -or [IO.Path]::GetFullPath($value).TrimEnd('\') -ine $StandardDirectory) {
            throw 'Configuration data override refused'
        }
    }
}

function Read-PilotPlan([string]$Path, [switch]$ForExecution) {
    if ((Get-Item -LiteralPath $Path).Length -gt 65536) { throw 'Oversized plan refused' }
    [void](Get-PilotHash $Path)
    $p = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    $id = [Guid]::Empty
    if ($p.schemaVersion -cne 'sikkerheit-windows-pilot-preparation-v1' -or
        $p.profile -cne 'internal-pilot-4h' -or $p.version -cne '0.3.13' -or
        $p.platform -cne 'windows' -or $p.architecture -cne 'AMD64' -or
        -not [Guid]::TryParse([string]$p.runId, [ref]$id) -or $id -eq [Guid]::Empty -or
        $p.targetHostname -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$' -or
        $p.durationSeconds -ne 14400 -or $p.intervalSeconds -ne 10 -or $p.maximumRuntimeSeconds -ne 14520) {
        throw 'Exact four-hour Windows x64 plan required'
    }
    foreach ($name in @('msiSha256','agentSha256','executableSha256','sourceTreeSha256','samplerManifestSha256')) {
        if ($p.bindings.$name -cnotmatch '^[0-9a-f]{64}$') { throw 'Missing exact artifact binding' }
    }
    $candidate = @{
        msiSha256='e0eee1b36156c0f975716311762437d20d77563190be076c3fe94723d9a76235';
        agentSha256='4139cf44729a394067723fd7fd19dfcf713acff6662982efdb6100cfa2a2ac17';
        executableSha256='d1c251f0a3d8c969c23d9e81e6b07e23a53b76ec152a6dfd2d35d97f41bd098a';
        sourceTreeSha256='1a044ad29325075efacfabb138a3d3a892baa7c5a74e6631ad4389bbaa42ba0c'
    }
    foreach ($name in $candidate.Keys) {
        if ($p.bindings.$name -cne $candidate[$name]) { throw 'Different .13 candidate refused' }
    }
    if ($p.bindings.sourceFiles -ne 455) { throw 'Frozen source455 binding required' }
    foreach ($name in @('workingSetBytes','queueBytes','databaseBytes','cpuPercentOfOneCore')) {
        $v = $p.limits.$name
        if ($v -is [bool] -or $v -is [string] -or [double]$v -le 0 -or
            [double]::IsNaN([double]$v) -or [double]::IsInfinity([double]$v)) { throw 'Positive finite limits required' }
    }
    if ([double]$p.limits.cpuPercentOfOneCore -gt 1024) { throw 'Invalid CPU limit' }
    if ($ForExecution -and ($p.limitsApprovedByOwner -isnot [bool] -or $p.limitsApprovedByOwner -cne $true -or
        $p.resourceSamplingApproval.approved -isnot [bool] -or $p.resourceSamplingApproval.approved -cne $true -or
        [string]$p.resourceSamplingApproval.reference -notmatch '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')) {
        throw 'Explicit resource sampling and limit approval required'
    }
    $p
}

function Assert-PilotSampler([string]$Directory, [string]$ExpectedManifestSha256) {
    $root = [IO.Path]::GetFullPath($Directory).TrimEnd([IO.Path]::DirectorySeparatorChar)
    Assert-PilotUnlinkedAncestors $root
    $manifestPath = Join-Path $root 'sampler-manifest.json'
    if ((Get-PilotHash $manifestPath) -cne $ExpectedManifestSha256) { throw 'Sampler manifest changed' }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $rows = @($manifest.files)
    if ($manifest.schemaVersion -cne 'sikkerheit-pilot-sampler-files-v1' -or $rows.Count -lt 2 -or $rows.Count -gt 500) { throw 'Invalid sampler inventory' }
    $seen = @{}
    foreach ($row in $rows) {
        $name = [string]$row.path
        if ($name -notmatch '^[A-Za-z0-9_.-]+$' -or $name -in @('.','..','sampler-manifest.json') -or
            $row.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $seen.ContainsKey($name)) { throw 'Unsafe sampler inventory' }
        $seen[$name] = $true
        $file = Join-Path $root $name
        if ((Get-PilotHash $file) -cne $row.sha256 -or (Get-Item -LiteralPath $file).Length -ne $row.bytes) { throw 'Sampler file changed' }
    }
    if (-not $seen.ContainsKey('Sikkerheit.PilotSampler.exe') -or -not $seen.ContainsKey('Sikkerheit.PilotSampler.dll')) { throw 'Native sampler required' }
    $all = @(Get-ChildItem -LiteralPath $root -Force)
    if ($all.Count -ne $rows.Count + 1 -or @($all | Where-Object { $_.PSIsContainer }).Count -ne 0) { throw 'Unexpected sampler file' }
    $manifest
}

function Get-InstalledPilotBinding($Plan, [switch]$Stopped) {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or
        $env:COMPUTERNAME -ine $Plan.targetHostname -or
        $env:PROCESSOR_ARCHITECTURE -cne 'AMD64' -or -not [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem -or
        [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'Selected native x64 LocalSystem computer required' }
    $install = Join-Path $env:ProgramFiles 'Sikkerheit\Agent'
    $data = Join-Path $env:ProgramData 'Sikkerheit\Agent'
    $exe = Join-Path $install 'Sikkerheit.Agent.exe'
    $dll = Join-Path $install 'Sikkerheit.Agent.dll'
    $db = Join-Path $data 'agent.db'
    $service = @(Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'")
    $expectedState = if ($Stopped) { 'Stopped' } else { 'Running' }
    if ($service.Count -ne 1 -or $service[0].State -cne $expectedState -or
        $service[0].StartMode -cne 'Auto' -or $service[0].StartName -cne 'LocalSystem' -or
        ($Stopped -and [int]$service[0].ProcessId -ne 0) -or (-not $Stopped -and [int]$service[0].ProcessId -le 0)) {
        throw 'One automatic LocalSystem agent service in the required state is necessary'
    }
    $proc = $null; $processStart = $null; $processId = 0; $processStartedAt = $null
    if (-not $Stopped) {
        $proc = Get-Process -Id ([int]$service[0].ProcessId)
        $processStart = $proc.StartTime.ToUniversalTime(); $processId = $proc.Id; $processStartedAt = $processStart.ToString('o')
    }
    $command = [string]$service[0].PathName
    $pattern = '^"' + [regex]::Escape($exe) + '"\s+"--Agent:ServerUrl=https://[^"\s]+"\s+"--Agent:Proxy=[^"]*"$'
    if ($command -notmatch $pattern) { throw 'Only the standard MSI service arguments are supported' }
    # Only a standard data directory is supported. Never emit command lines or environment values.
    $registryData = [string](Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Sikkerheit\Agent' -Name DataDirectory)
    if ([IO.Path]::GetFullPath($registryData).TrimEnd('\') -ine $data) { throw 'Nonstandard data directory refused' }
    foreach ($scope in @('Machine','User','Process')) {
        $variables = [Environment]::GetEnvironmentVariables($scope)
        foreach ($name in $variables.Keys) {
            if ([string]$name -match '(?i)^(SIKKERHEIT_)?Agent(__|:)DataDirectory$') { throw 'Environment data override refused' }
            if ([string]$name -match '(?i)^(DOTNET|ASPNETCORE)_ENVIRONMENT$' -and [string]$variables[$name] -cne 'Production') { throw 'Nonproduction configuration environment refused' }
        }
    }
    $serviceProperties = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Sikkerheit.Agent'
    if ($serviceProperties.PSObject.Properties['Environment']) {
        foreach ($entry in @($serviceProperties.Environment)) {
            if ([string]$entry -match '(?i)^(SIKKERHEIT_)?Agent(__|:)DataDirectory=') { throw 'Service data override refused' }
            if ([string]$entry -match '(?i)^(DOTNET|ASPNETCORE)_ENVIRONMENT=(.+)$' -and $Matches[2] -cne 'Production') { throw 'Nonproduction service environment refused' }
        }
    }
    $configurationFiles = @()
    foreach ($name in @('appsettings.json','appsettings.Production.json')) {
        $settings = Join-Path $install $name
        if (Test-Path -LiteralPath $settings) {
            $settingsHash = Get-PilotHash $settings
            Assert-PilotUnlinkedAncestors $settings
            $configurationFiles += [ordered]@{file=$name;sha256=$settingsHash}
            if ($null -ne $processStart -and (Get-Item -LiteralPath $settings).LastWriteTimeUtc -gt $processStart) { throw 'Configuration changed after process start' }
            $json = Get-Content -LiteralPath $settings -Raw | ConvertFrom-Json
            Assert-PilotDataSettings $json $data
        }
    }
    if ((-not $Stopped -and $proc.MainModule.FileName -ine $exe) -or
        (Get-PilotHash $dll) -cne $Plan.bindings.agentSha256 -or (Get-PilotHash $exe) -cne $Plan.bindings.executableSha256 -or
        -not (Test-Path -LiteralPath $db -PathType Leaf)) { throw 'Installed process or payload binding mismatch' }
    Assert-PilotUnlinkedAncestors $dll
    Assert-PilotUnlinkedAncestors $exe
    Assert-PilotUnlinkedAncestors $db
    $fingerprintInput = [ordered]@{standardDataDirectory=$data;configurationFiles=$configurationFiles;
        dataEnvironmentOverridesAbsent=$true;configurationEnvironment='Production';standardServiceArguments=$true}
    $fingerprintBytes = [Text.Encoding]::UTF8.GetBytes(($fingerprintInput | ConvertTo-Json -Depth 6 -Compress))
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { $fingerprint = ([BitConverter]::ToString($hasher.ComputeHash($fingerprintBytes))).Replace('-','').ToLowerInvariant() }
    finally { $hasher.Dispose() }
    $bootAt = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
    [ordered]@{schemaVersion=1;runtime='installed_agent';serviceName='Sikkerheit.Agent';installedServiceVerified=(-not $Stopped);
        serviceState=$expectedState;serviceAccount='LocalSystem';serviceStartMode='Auto';pid=$processId;processStartedAt=$processStartedAt;
        agentSha256=$Plan.bindings.agentSha256;executableSha256=$Plan.bindings.executableSha256;
        agentAssembly=$dll;agentExecutable=$exe;database=$db;databaseBinding='standard_msi_inputs_checked';
        configurationFingerprintSha256=$fingerprint;bootedAt=$bootAt;
        effectiveDatabaseIndependentlyVerified=$false;databaseBindingReviewRequired=$true;
        at=[DateTime]::UtcNow.ToString('o');commandOrEnvironmentExported=$false}
}

function Assert-PilotStartupBinding($Captured, $Running, $Plan) {
    if ($Captured.schemaVersion -ne 1 -or $Captured.runId -cne $Plan.runId -or
        $Captured.serviceState -cne 'Stopped' -or $Captured.pid -ne 0 -or
        $Captured.agentSha256 -cne $Plan.bindings.agentSha256 -or
        $Captured.executableSha256 -cne $Plan.bindings.executableSha256 -or
        $Captured.configurationFingerprintSha256 -cne $Running.configurationFingerprintSha256 -or
        $Captured.database -cne $Running.database -or $Captured.bootedAt -cne $Running.bootedAt) { throw 'Startup binding changed or belongs to another run' }
    $capture = [DateTimeOffset]::Parse([string]$Captured.at)
    $start = [DateTimeOffset]::Parse([string]$Running.processStartedAt)
    $now = [DateTimeOffset]::Parse([string]$Running.at)
    if ($start -lt $capture -or ($start - $capture).TotalSeconds -gt 600 -or
        $now -lt $start -or ($now - $start).TotalSeconds -gt 600) { throw 'A fresh post-capture service start is required' }
}

function Protect-PilotChildEnvironment($StartInfo) {
    # Only the new inspection/sampler child is affected; never change machine or agent environment.
    foreach ($name in @($StartInfo.EnvironmentVariables.Keys)) {
        if ([string]$name -match '(?i)^(DOTNET_|COMPLUS_|CORECLR_|COR_|COREHOST_)') { $StartInfo.EnvironmentVariables.Remove([string]$name) }
    }
}

function Invoke-PilotDatabaseBinding([string]$SamplerDirectory, $Binding, $Plan) {
    if ($Plan.databaseBindingInspectionApproval.approved -isnot [bool] -or $Plan.databaseBindingInspectionApproval.approved -cne $true -or
        [string]$Plan.databaseBindingInspectionApproval.reference -notmatch '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$') { throw 'database_binding_inspection_not_approved' }
    Assert-PilotPrivateDirectory $SamplerDirectory
    foreach ($file in Get-ChildItem -LiteralPath $SamplerDirectory -Force) {
        if ($file.PSIsContainer) { throw 'Unexpected observer runtime directory' }
        Assert-PilotPrivateDirectory $file.FullName
    }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $SamplerDirectory 'Sikkerheit.PilotDatabaseBinding.exe'
    $start.UseShellExecute=$false; $start.RedirectStandardInput=$true; $start.RedirectStandardOutput=$true; $start.RedirectStandardError=$true
    Protect-PilotChildEnvironment $start
    $process=$null
    try {
        $process=[Diagnostics.Process]::Start($start)
        $stdout=$process.StandardOutput.ReadToEndAsync(); $stderr=$process.StandardError.ReadToEndAsync()
        $request=[ordered]@{databasePath=$Binding.database;processId=$Binding.pid;processStartedAt=$Binding.processStartedAt;agentSha256=$Plan.bindings.agentSha256}
        $process.StandardInput.Write(($request | ConvertTo-Json -Compress)); $process.StandardInput.Close()
        if (-not $process.WaitForExit(30000)) { throw 'database_binding_timeout_cleanup_unknown' }
        $text=$stdout.GetAwaiter().GetResult(); $errorText=$stderr.GetAwaiter().GetResult()
        if ($text.Length -gt 4096 -or $errorText.Length -ne 0) { throw 'database_binding_output_invalid' }
        $result=$text | ConvertFrom-Json
        if ($process.ExitCode -ne 0 -or $result.matched -isnot [bool] -or $result.matched -cne $true -or
            $result.sessionEnded -isnot [bool] -or $result.sessionEnded -cne $true -or
            $result.registeredFiles -ne 1 -or $result.attempts -lt 1 -or $result.attempts -gt 10) { throw 'effective_database_binding_unknown' }
        $result
    } finally {
        if ($null -ne $process) {
            if (-not $process.HasExited) { $process.Kill(); [void]$process.WaitForExit(5000) }
            $process.Dispose()
        }
    }
}

function Quote-PilotArgument([string]$Value) {
    if ([string]::IsNullOrEmpty($Value) -or $Value.Contains('"') -or $Value.Contains("`r") -or $Value.Contains("`n") -or $Value.EndsWith('\')) { throw 'Unsafe process argument' }
    '"' + $Value + '"'
}
