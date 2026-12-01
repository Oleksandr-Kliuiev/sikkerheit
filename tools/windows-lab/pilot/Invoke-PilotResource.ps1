#Requires -Version 5.1
<# Foreground resource wrapper for an already installed exact .13 service. No installation, service control, fault injection, power, network or task registration. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Preflight','CaptureBinding','Run')][string]$Mode,
    [Parameter(Mandatory)][string]$PlanPath,
    [Parameter(Mandatory)][string]$SamplerDirectory,
    [switch]$InspectDatabase
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'PilotResource.Common.ps1')
try {
    $plan = Read-PilotPlan $PlanPath -ForExecution:($Mode -ne 'Preflight')
    $manifest = Assert-PilotSampler $SamplerDirectory $plan.bindings.samplerManifestSha256
    $before = Get-InstalledPilotBinding $plan -Stopped:($Mode -eq 'CaptureBinding')
    if ($Mode -ne 'Preflight' -or $InspectDatabase) { Assert-PilotPrivateDirectory $PlanPath }
    $databaseProof = $null
    if ($Mode -eq 'Run' -or $InspectDatabase) {
        if ($Mode -eq 'CaptureBinding') { throw 'A stopped service cannot provide active database binding' }
        $databaseProof = Invoke-PilotDatabaseBinding $SamplerDirectory $before $plan
        $before.effectiveDatabaseIndependentlyVerified=$true; $before.databaseBindingReviewRequired=$false
        $before.databaseBinding='restart_manager_exact_file_service_pid_start'
    }
    if ($Mode -eq 'Preflight') {
        [ordered]@{status='preflight_only';runId=$plan.runId;installedService=$before;resourceSamplingStarted=$false;
            resourceApproval=$plan.resourceSamplingApproval.approved;limitsApproved=$plan.limitsApprovedByOwner;
            pilotQualified=$false;faultMatrixExecuted=$false} | ConvertTo-Json -Depth 7
        exit 0
    }
    $id = ([Guid]$plan.runId).ToString('N')
    $bindingRoot = Join-Path $env:ProgramData ('SikkerheitLabAccess\pilot-binding-' + $id)
    if ($Mode -eq 'Run') {
        Assert-PilotPrivateDirectory $bindingRoot
        $bindingPath = Join-Path $bindingRoot 'startup-binding.json'
        [void](Get-PilotHash $bindingPath)
        if ((Get-Item -LiteralPath $bindingPath).Length -gt 65536) { throw 'Oversized binding refused' }
        $captured = Get-Content -LiteralPath $bindingPath -Raw | ConvertFrom-Json
        Assert-PilotStartupBinding $captured $before $plan
    }
    $runRoot = if ($Mode -eq 'CaptureBinding') { $bindingRoot } else { Join-Path $env:ProgramData ('SikkerheitLabAccess\pilot-' + $id) }
    if (Test-Path -LiteralPath $runRoot) { throw 'Fresh output identity required' }
    # Refuse redirected ancestors; protect only this fresh owned directory, never the installed agent.
    $parent = Split-Path -Parent $runRoot
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'Existing protected lab parent required' }
    Assert-PilotPrivateDirectory $parent
    [void](New-Item -ItemType Directory -Path $runRoot)
    & icacls.exe $runRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Private output ACL failed' }
    Assert-PilotPrivateDirectory $runRoot
    if ($Mode -eq 'CaptureBinding') {
        $before['runId']=$plan.runId
        $before | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $runRoot 'startup-binding.json') -Encoding UTF8
        [ordered]@{status='stopped_service_binding_captured';runId=$plan.runId;serviceStarted=$false;pilotQualified=$false} | ConvertTo-Json -Compress
        exit 0
    }
    $inputRoot = Join-Path $runRoot 'sampler'
    [void](New-Item -ItemType Directory -Path $inputRoot)
    foreach ($row in @($manifest.files)) { Copy-Item -LiteralPath (Join-Path $SamplerDirectory $row.path) -Destination $inputRoot }
    Copy-Item -LiteralPath (Join-Path $SamplerDirectory 'sampler-manifest.json') -Destination $inputRoot
    [void](Assert-PilotSampler $inputRoot $plan.bindings.samplerManifestSha256)
    $plan | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $runRoot 'resource-plan.json') -Encoding UTF8
    $before | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $runRoot 'installed-binding-before.json') -Encoding UTF8
    Copy-Item -LiteralPath $bindingPath -Destination (Join-Path $runRoot 'startup-binding.json')
    $databaseProof | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $runRoot 'database-observer-before.json') -Encoding UTF8
    $sampleRoot = Join-Path $runRoot 'resource'
    $argv = @('--pid',[string]$before.pid,'--agent-assembly',$before.agentAssembly,'--agent-executable',$before.agentExecutable,
        '--database',$before.database,'--output',$sampleRoot,'--run-id',$plan.runId,'--duration-seconds','14400','--interval-seconds','10')
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $inputRoot 'Sikkerheit.PilotSampler.exe'
    $start.UseShellExecute = $false
    $start.Arguments = (($argv | ForEach-Object { Quote-PilotArgument ([string]$_) }) -join ' ')
    Protect-PilotChildEnvironment $start
    $ownedProcess = $null
    $resourceCompleted = $false
    $errorClass = $null
    try {
        $ownedProcess = [Diagnostics.Process]::Start($start)
        if (-not $ownedProcess.WaitForExit([int]($plan.maximumRuntimeSeconds * 1000))) { throw 'Resource sampler exceeded its bound' }
        if ($ownedProcess.ExitCode -ne 0) { throw 'Resource sampler failed' }
        $receipt = Get-Content -LiteralPath (Join-Path $sampleRoot 'pilot-resource-receipt.json') -Raw | ConvertFrom-Json
        $after = Get-InstalledPilotBinding $plan
        $after | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $runRoot 'installed-binding-after.json') -Encoding UTF8
        if ($receipt.passed -cne $true -or $receipt.runId -cne $plan.runId -or $receipt.agentSha256 -cne $plan.bindings.agentSha256 -or
            $receipt.processId -ne $before.pid -or $receipt.observedSeconds -lt 14400 -or
            $before.pid -ne $after.pid -or $before.processStartedAt -cne $after.processStartedAt -or $before.database -cne $after.database -or
            $before.configurationFingerprintSha256 -cne $after.configurationFingerprintSha256 -or $before.bootedAt -cne $after.bootedAt) {
            throw 'Installed resource continuity failed'
        }
        # AgentDatabase holds an immutable connection string but Pooling=false closes idle handles.
        # Reuse the initial independent observation only for this unchanged process and inputs.
        [ordered]@{initialIndependentObservation=$true;samePidAndStart=$true;sameInputsAndBoot=$true;
            repeatedRestartManagerObservation=$false;reason='initial_rm_observation_plus_process_continuity'} |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path $runRoot 'database-binding-continuity.json') -Encoding UTF8
        $resourceCompleted = $true
    } catch { $errorClass = $_.Exception.GetType().Name }
    finally {
        if ($null -ne $ownedProcess) {
            try {
                if (-not $ownedProcess.HasExited) { $ownedProcess.Kill(); [void]$ownedProcess.WaitForExit(5000) }
                $ownedProcess.Dispose()
            } catch { $resourceCompleted=$false; $errorClass='SamplerCleanupFailed' }
        }
        # Preserve failed samples and service bindings. This receipt is never pilot-run.json.
        [ordered]@{schemaVersion=1;status=$(if ($resourceCompleted) {'resource_window_completed'} else {'resource_window_failed'});
            errorClass=$errorClass;runId=$plan.runId;platform='windows';agentSha256=$plan.bindings.agentSha256;
            installedServiceVerified=$true;requestedSeconds=14400;baselineReviewRequired=$true;cleanupReviewRequired=$true;
            startupConfigurationBindingVerified=$true;effectiveDatabaseIndependentlyVerified=($resourceCompleted -and $null -ne $databaseProof);
            resourceLimitsChecked=$false;faultMatrixExecuted=$false;pilotQualified=$false;productionReleaseApproved=$false;
            finishedAt=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Depth 5 |
            Set-Content -LiteralPath (Join-Path $runRoot 'installed-resource-receipt.json') -Encoding UTF8
    }
    [ordered]@{status=$(if ($resourceCompleted) {'resource_window_completed_requires_review'} else {'resource_window_failed'});
        runId=$plan.runId;pilotQualified=$false;faultMatrixExecuted=$false} | ConvertTo-Json -Compress
    if (-not $resourceCompleted) { exit 4 }
} catch {
    # Fixed summary only: exception messages may contain private paths or process details.
    $known=@('database_binding_inspection_not_approved','database_binding_timeout_cleanup_unknown','database_binding_output_invalid','effective_database_binding_unknown')
    $reason=if ($_.Exception.Message -in $known) { $_.Exception.Message } else { 'preflight_guard_failed' }
    [ordered]@{status='refused_or_failed';reasonCode=$reason;errorClass=$_.Exception.GetType().Name;pilotQualified=$false;faultMatrixExecuted=$false} | ConvertTo-Json -Compress
    exit 2
}
