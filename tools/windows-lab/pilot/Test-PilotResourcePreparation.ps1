#Requires -Version 7.0
<# Local, portable guard tests. No Windows reads, installation, service/task control or pilot result generation. #>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'PilotResource.Common.ps1')
if (Test-Path -LiteralPath $OutputDirectory) { throw 'Fresh local test output required' }
[void](New-Item -ItemType Directory -Path $OutputDirectory)
$results = [Collections.Generic.List[object]]::new()
function Check([string]$Name, [scriptblock]$Body) {
    & $Body
    $results.Add([ordered]@{name=$Name;passed=$true})
}
function Refuses([scriptblock]$Body) {
    $refused = $false
    try { & $Body | Out-Null } catch { $refused = $true }
    if (-not $refused) { throw 'Expected refusal' }
}
$sha = 'a' * 64
$planPath = Join-Path $OutputDirectory 'plan.json'
$plan = [ordered]@{schemaVersion='sikkerheit-windows-pilot-preparation-v1';profile='internal-pilot-4h';version='0.3.13';platform='windows';architecture='AMD64';
    runId=[Guid]::NewGuid().ToString();targetHostname='TEST-VM';durationSeconds=14400;intervalSeconds=10;maximumRuntimeSeconds=14520;
    bindings=[ordered]@{msiSha256='e0eee1b36156c0f975716311762437d20d77563190be076c3fe94723d9a76235';
        agentSha256='4139cf44729a394067723fd7fd19dfcf713acff6662982efdb6100cfa2a2ac17';
        executableSha256='d1c251f0a3d8c969c23d9e81e6b07e23a53b76ec152a6dfd2d35d97f41bd098a';
        sourceTreeSha256='1a044ad29325075efacfabb138a3d3a892baa7c5a74e6631ad4389bbaa42ba0c';sourceFiles=455;samplerManifestSha256=$sha};
    limits=[ordered]@{workingSetBytes=536870912;queueBytes=104857600;databaseBytes=268435456;cpuPercentOfOneCore=10};
    limitsApprovedByOwner=$false;resourceSamplingApproval=[ordered]@{approved=$false;reference=$null};
    databaseBindingInspectionApproval=[ordered]@{approved=$false;reference=$null}}
function Save-Plan { $plan | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $planPath -Encoding utf8 }
Save-Plan
Check 'pending_plan_can_be_inspected_but_not_run' {
    [void](Read-PilotPlan $planPath)
    Refuses { Read-PilotPlan $planPath -ForExecution }
}
Check 'pending_database_inspection_refused_before_native_api' {
    Refuses { Invoke-PilotDatabaseBinding 'unused' ([pscustomobject]@{}) (Read-PilotPlan $planPath) }
}
Check 'child_only_environment_blocks_clr_hook_injection' {
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.EnvironmentVariables['DOTNET_STARTUP_HOOKS']='unreviewed.dll'
    $start.EnvironmentVariables['CORECLR_ENABLE_PROFILING']='1'
    $start.EnvironmentVariables['PILOT_TEST_KEEP']='keep'
    Protect-PilotChildEnvironment $start
    if ($start.EnvironmentVariables.ContainsKey('DOTNET_STARTUP_HOOKS') -or $start.EnvironmentVariables.ContainsKey('CORECLR_ENABLE_PROFILING') -or
        $start.EnvironmentVariables['PILOT_TEST_KEEP'] -cne 'keep') { throw 'Child environment was not isolated' }
}
Check 'shortened_resource_duration_refused' {
    $plan.durationSeconds=60; Save-Plan
    Refuses { Read-PilotPlan $planPath }
    $plan.durationSeconds=14400; Save-Plan
}
Check 'different_candidate_hash_cannot_reuse_version_label' {
    $original=$plan.bindings.agentSha256;$plan.bindings.agentSha256=$sha;Save-Plan
    Refuses { Read-PilotPlan $planPath }
    $plan.bindings.agentSha256=$original;Save-Plan
}
Check 'zero_run_identity_refused' {
    $original=$plan.runId; $plan.runId=[Guid]::Empty.ToString(); Save-Plan
    Refuses { Read-PilotPlan $planPath }
    $plan.runId=$original; Save-Plan
}
Check 'nonfinite_or_boolean_limits_refused' {
    $plan.limits.cpuPercentOfOneCore=$true; Save-Plan
    Refuses { Read-PilotPlan $planPath }
    $plan.limits.cpuPercentOfOneCore=10; Save-Plan
}
Check 'text_is_not_explicit_boolean_approval' {
    $plan.limitsApprovedByOwner='True';$plan.resourceSamplingApproval.approved='True';$plan.resourceSamplingApproval.reference='test-only'; Save-Plan
    Refuses { Read-PilotPlan $planPath -ForExecution }
    $plan.limitsApprovedByOwner=$false;$plan.resourceSamplingApproval.approved=$false; Save-Plan
}
Check 'process_argument_quote_and_newline_refused' {
    Refuses { Quote-PilotArgument 'a"b' }
    Refuses { Quote-PilotArgument "a`nb" }
    if ((Quote-PilotArgument 'C:\Program Files\sampler.exe') -cne '"C:\Program Files\sampler.exe"') { throw 'Path quoting changed' }
}
Check 'flat_and_nested_configuration_cannot_redirect_database' {
    $standard=[IO.Path]::GetFullPath((Join-Path $OutputDirectory 'standard'))
    $other=[IO.Path]::GetFullPath((Join-Path $OutputDirectory 'other'))
    $nested=[ordered]@{Agent=[ordered]@{DataDirectory=$other}} | ConvertTo-Json | ConvertFrom-Json
    $flat=[ordered]@{'agent:datadirectory'=$other} | ConvertTo-Json | ConvertFrom-Json
    Refuses { Assert-PilotDataSettings $nested $standard }
    Refuses { Assert-PilotDataSettings $flat $standard }
    Assert-PilotDataSettings ([ordered]@{Agent=[ordered]@{DataDirectory=$standard}} | ConvertTo-Json | ConvertFrom-Json) $standard
}
Check 'startup_binding_requires_new_pid_after_stopped_capture' {
    $captured=[pscustomobject]@{schemaVersion=1;runId=$plan.runId;serviceState='Stopped';pid=0;agentSha256=$plan.bindings.agentSha256;executableSha256=$plan.bindings.executableSha256;
        configurationFingerprintSha256=$sha;database='standard';bootedAt='2026-10-30T08:00:00Z';at='2026-10-30T09:00:00Z'}
    $running=[pscustomobject]@{configurationFingerprintSha256=$sha;database='standard';bootedAt=$captured.bootedAt;
        processStartedAt='2026-10-30T09:01:00Z';at='2026-10-30T09:02:00Z'}
    Assert-PilotStartupBinding $captured $running (Read-PilotPlan $planPath)
    $running.processStartedAt='2026-10-30T08:59:59Z'
    Refuses { Assert-PilotStartupBinding $captured $running (Read-PilotPlan $planPath) }
    $running.processStartedAt='2026-10-30T09:11:00Z';$running.at='2026-10-30T09:12:00Z'
    Refuses { Assert-PilotStartupBinding $captured $running (Read-PilotPlan $planPath) }
}
Check 'startup_binding_rejects_config_and_boot_change' {
    $captured=[pscustomobject]@{schemaVersion=1;runId=$plan.runId;serviceState='Stopped';pid=0;agentSha256=$plan.bindings.agentSha256;executableSha256=$plan.bindings.executableSha256;
        configurationFingerprintSha256=$sha;database='standard';bootedAt='2026-10-30T08:00:00Z';at='2026-10-30T09:00:00Z'}
    $running=[pscustomobject]@{configurationFingerprintSha256=('b'*64);database='standard';bootedAt=$captured.bootedAt;
        processStartedAt='2026-10-30T09:01:00Z';at='2026-10-30T09:02:00Z'}
    Refuses { Assert-PilotStartupBinding $captured $running (Read-PilotPlan $planPath) }
    $running.configurationFingerprintSha256=$sha;$running.bootedAt='2026-10-30T08:59:00Z'
    Refuses { Assert-PilotStartupBinding $captured $running (Read-PilotPlan $planPath) }
}
$sampler = Join-Path $OutputDirectory 'sampler'
[void](New-Item -ItemType Directory -Path $sampler)
'fixture-apphost' | Set-Content -LiteralPath (Join-Path $sampler 'Sikkerheit.PilotSampler.exe')
'fixture-dll' | Set-Content -LiteralPath (Join-Path $sampler 'Sikkerheit.PilotSampler.dll')
$rows = @('Sikkerheit.PilotSampler.exe','Sikkerheit.PilotSampler.dll') | ForEach-Object {
    $file=Join-Path $sampler $_;[ordered]@{path=$_;sha256=(Get-PilotHash $file);bytes=(Get-Item -LiteralPath $file).Length}
}
$samplerManifest=Join-Path $sampler 'sampler-manifest.json'
function Save-Sampler($Entries) {
    [ordered]@{schemaVersion='sikkerheit-pilot-sampler-files-v1';files=@($Entries)} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $samplerManifest
    Get-PilotHash $samplerManifest
}
$manifestHash=Save-Sampler $rows
Check 'exact_sampler_inventory_accepted' { [void](Assert-PilotSampler $sampler $manifestHash) }
Check 'changed_sampler_bytes_refused' {
    $file=Join-Path $sampler 'Sikkerheit.PilotSampler.dll';$original=[IO.File]::ReadAllBytes($file)
    'changed' | Set-Content -LiteralPath $file
    Refuses { Assert-PilotSampler $sampler $manifestHash }
    [IO.File]::WriteAllBytes($file,$original)
}
Check 'unexpected_sampler_member_refused' {
    $extra=Join-Path $sampler 'unreviewed.dll'; 'extra' | Set-Content -LiteralPath $extra
    Refuses { Assert-PilotSampler $sampler $manifestHash }
    Remove-Item -LiteralPath $extra
}
Check 'manifest_traversal_and_duplicate_refused' {
    $bad=@($rows[0],[ordered]@{path='../escape';sha256=$sha;bytes=1});$h=Save-Sampler $bad
    Refuses { Assert-PilotSampler $sampler $h }
    $h=Save-Sampler @($rows[0],$rows[0]); Refuses { Assert-PilotSampler $sampler $h }
    $script:manifestHash=Save-Sampler $rows
}
Check 'powershell_syntax_and_forbidden_service_mutations' {
    foreach ($name in @('PilotResource.Common.ps1','Invoke-PilotResource.ps1')) {
        $tokens=$null;$errors=$null
        $tree=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $name),[ref]$tokens,[ref]$errors)
        if ($errors.Count -gt 0) { throw 'PowerShell syntax error' }
        $commands=$tree.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]},$true)
        foreach ($command in $commands) {
            if ($command.GetCommandName() -in @('Start-Service','Stop-Service','Restart-Service','Restart-Computer','Suspend-Computer','Register-ScheduledTask','Unregister-ScheduledTask','Invoke-WebRequest','Invoke-RestMethod','msiexec','msiexec.exe')) {
                throw 'Resource wrapper acquired a lifecycle or network operation'
            }
        }
    }
}
Check 'nonwindows_binding_refused_before_cim' {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { Refuses { Get-InstalledPilotBinding (Read-PilotPlan $planPath) } }
}
[ordered]@{schemaVersion=1;kind='local_preparation_guard_tests';passed=$true;tests=$results.Count;results=@($results.ToArray());
    windowsRuntimeExecuted=$false;fourHourResourceExecuted=$false;faultMatrixExecuted=$false;pilotQualified=$false} |
    ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'result.json')
[ordered]@{passed=$true;tests=$results.Count;pilotQualified=$false} | ConvertTo-Json -Compress
