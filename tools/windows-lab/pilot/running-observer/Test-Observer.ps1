# Portable synthetic guards/metrics tests. Never reads Windows state or executes frozen RM/sampler.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$PreparedDirectory)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Observer.Gates.ps1')
$script:Count=0
function Case([string]$Name,[scriptblock]$Body,[switch]$Reject) {
 $failed=$false;try{& $Body|Out-Null}catch{$failed=$true}
 if($failed-eq(-not$Reject)){throw ('observer_test_failed_'+$Name)};$script:Count++
}
function Clone($Object){Convert-ObserverJson ($Object|ConvertTo-Json -Depth 15 -Compress)}
$p=Convert-ObserverJson (Get-Content (Join-Path $PreparedDirectory 'operation-plan.pending.json') -Raw)
$root='C:\ProgramData\SikkerheitLabAccess\optiplex-observer4h-'+$p.nonce
Case 'pending_template_inspectable' {Assert-ObserverPlan $p $root}
Case 'pending_template_cannot_execute' {Assert-ObserverPlan $p $root -Run} -Reject
$p.resourceSamplingApproval.approved=$true;$p.resourceSamplingApproval.reference='synthetic-test-only';$p.databaseBindingInspectionApproval.approved=$true;$p.databaseBindingInspectionApproval.reference='synthetic-test-only';$p.expiresAtUtc=[DateTimeOffset]::UtcNow.AddMinutes(20).ToString('o');$p.upgradeReceiptSha256='a'*64
$p.expectedRunningBinding=[pscustomobject]@{pid=123;processStartedAt='2099-01-01T00:00:00Z';bootedAt='2098-12-31T00:00:00Z';configurationFingerprintSha256=('a'*64)}
Case 'synthetic_approved_plan_only_model' {Assert-ObserverPlan $p $root -Run}
foreach($name in @('allowServiceControl','allowScanRequest','allowFaults','allowNetworkActions','allowPower','allowIdentityChanges','allowStartupCapture','qualifyProductNfr','fullPilotQualified')){
 $x=Clone $p;$x.$name=$true;Case ('reject_'+$name) {Assert-ObserverPlan $x $root -Run} -Reject
}
$x=Clone $p;$x.durationSeconds=20;Case 'smoke_is_not_four_hours' {Assert-ObserverPlan $x $root -Run} -Reject
$x=Clone $p;$x.resourceSamplingApproval.approved='true';Case 'approval_must_be_boolean' {Assert-ObserverPlan $x $root -Run} -Reject
$x=Clone $p;$x.expectedRunningBinding.pid=$null;Case 'missing_actual_postupgrade_pid' {Assert-ObserverPlan $x $root -Run} -Reject
$x=Clone $p;$x.limits.workingSetBytes=999999999;Case 'agreed_limits_cannot_drift' {Assert-ObserverPlan $x $root -Run} -Reject
$x=Clone $p;$x.expiresAtUtc=[DateTimeOffset]::UtcNow.AddSeconds(-1).ToString('o');Case 'expired_plan' {Assert-ObserverPlan $x $root -Run} -Reject
$rm=[pscustomobject]@{matched=$true;sessionEnded=$true;reason='exact_file_service_pid_start_matched';registeredFiles=1;attempts=10}
Case 'positive_exact_rm_only_model' {Assert-ObserverRmResult $rm}
foreach($name in @('matched','sessionEnded')){$x=Clone $rm;$x.$name=$false;Case ('unknown_rm_'+$name) {Assert-ObserverRmResult $x} -Reject}
$x=Clone $rm;$x.registeredFiles=2;Case 'additional_rm_files_refused' {Assert-ObserverRmResult $x} -Reject
$b=Clone $p.expectedRunningBinding;$b|Add-Member installedServiceVerified $true;$b|Add-Member serviceState 'Running';$b|Add-Member agentSha256 $p.bindings.agentSha256
Case 'running_exact_binding_model' {Assert-ObserverRunningBinding $p.expectedRunningBinding $b}
foreach($name in @('pid','processStartedAt','bootedAt','configurationFingerprintSha256')){$x=Clone $b;$x.$name='changed';Case ('binding_'+$name) {Assert-ObserverRunningBinding $b $x} -Reject}
$task=[pscustomobject]@{TaskName=('Sikkerheit-Observer4h-'+$p.nonce);TaskPath='\';Triggers=$null;State='Running';Principal=@{UserId='S-1-5-18';LogonType='ServiceAccount';RunLevel='Highest'};Settings=@{ExecutionTimeLimit='PT4H10M';RestartCount=0;MultipleInstances='IgnoreNew';StartWhenAvailable=$false};Actions=@(@{Execute='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe';WorkingDirectory=$root;Arguments=('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$root+'\Invoke-RunningObserver.ps1" -Mode Run -ExpectedManifestSha256 '+('a'*64)+' -ExpectedPlanSha256 '+('b'*64))})}
Case 'actual_task_shape_no_triggers_runtime_bound' {Assert-ObserverTask $task $p $root ('a'*64) ('b'*64)}
$x=Clone $task;$x.Settings.ExecutionTimeLimit='PT20M';Case 'short_job_cannot_wrap_four_hours' {Assert-ObserverTask $x $p $root ('a'*64) ('b'*64)} -Reject
$x=Clone $task;$x.Settings.RestartCount=1;Case 'task_retry_refused' {Assert-ObserverTask $x $p $root ('a'*64) ('b'*64)} -Reject
$x=Clone $task;$x.State='Ready';Case 'unbounded_manual_launch_refused' {Assert-ObserverTask $x $p $root ('a'*64) ('b'*64)} -Reject
$x=Clone $task;$x.Actions[0].Arguments+=' -OtherScope';Case 'task_scope_cannot_expand' {Assert-ObserverTask $x $p $root ('a'*64) ('b'*64)} -Reject
$tmp=Join-Path ([IO.Path]::GetTempPath()) ('sikkerheit-observer-model-'+[Guid]::NewGuid().ToString('N'));[void][IO.Directory]::CreateDirectory($tmp)
try{
 $path=Join-Path $tmp 'synthetic-metrics.jsonl';$start=[DateTimeOffset]::Parse('2099-01-01T00:00:00Z');$rows=[Collections.Generic.List[object]]::new()
 for($i=0;$i-le1440;$i++){$rows.Add([ordered]@{runId=$p.runId;pid=123;agentSha256=$p.bindings.agentSha256;healthy=$true;elapsedSeconds=10*$i;at=$start.AddSeconds(10*$i).ToString('o');cpuSeconds=.5*$i;workingSetBytes=1024;privateBytes=2048;queueBytes=32;databaseBytes=4096})}
 function Save-Metrics{$lines=@($rows|ForEach-Object{$_|ConvertTo-Json -Compress});[IO.File]::WriteAllLines($path,$lines)}
 Save-Metrics
 Case 'full_synthetic_clock_and_limits_pass_is_model_only' {$m=Read-ObserverMetrics $path $p $b;if(-not$m.acceptedFunctionalObservationLimitsPassed-or$m.productNfrQualified-or$m.fullPilotQualified-or$m.observedSeconds-ne14400){throw 'model_result'}}
 $rows[1].workingSetBytes=536870913;Save-Metrics
 Case 'over_limit_window_preserves_false_acceptance' {$m=Read-ObserverMetrics $path $p $b;if($m.acceptedFunctionalObservationLimitsPassed){throw 'false_limit_pass'}}
 $rows[1].workingSetBytes=1024;$rows[1440].elapsedSeconds=14399;Save-Metrics
 Case 'accelerated_utc_stopwatch_mismatch_refused' {Read-ObserverMetrics $path $p $b} -Reject
 $rows[1440].elapsedSeconds=14400;$rows[500].at=$start.AddSeconds(9999).ToString('o');Save-Metrics
 Case 'clock_jump_refused' {Read-ObserverMetrics $path $p $b} -Reject
 $rows[500].at=$start.AddSeconds(5000).ToString('o');$rows[500].pid=124;Save-Metrics
 Case 'replaced_pid_refused' {Read-ObserverMetrics $path $p $b} -Reject
 $intent=Join-Path $tmp 'intent.json';Save-ObserverJson $intent @{synthetic=$true};Case 'no_overwrite_intent' {Save-ObserverJson $intent @{synthetic=$false}} -Reject
}finally{Remove-Item -LiteralPath $tmp -Recurse -Force}
foreach($name in @('Invoke-RunningObserver.ps1','Observer.Gates.ps1')){
 $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $name),[ref]$tokens,[ref]$errors)
 Case ('syntax_'+$name) {if($errors.Count){throw 'syntax_error'}}
 $commands=@($ast.FindAll({param($n)$n-is[Management.Automation.Language.CommandAst]},$true)|ForEach-Object{$_.GetCommandName()})
 Case ('no_service_task_network_or_fault_mutators_'+$name) {if(@($commands|Where-Object{$_-match'^(Stop-Service|Start-Service|Restart-Service|Stop-Process|Restart-Computer|Stop-Computer|Register-ScheduledTask|Start-ScheduledTask|Invoke-WebRequest|Invoke-RestMethod|Invoke-Command|Set-ItemProperty|Remove-Item|msiexec|shutdown)(\.exe)?$'}).Count){throw 'forbidden_action'}}
}
Add-Type -Path (Join-Path $PSScriptRoot 'Observer.Process.cs') -CompilerOptions '/langversion:5'
Case 'owned_child_nonfixed_duration_refused_before_start' {[OptiplexRunningObserverV1]::Run('unused','','unused',1,'')} -Reject
Case 'owned_child_oversized_input_refused_before_start' {[OptiplexRunningObserverV1]::Run('unused','','unused',30,('a'*8193))} -Reject
@{portableCases=$script:Count;passed=$true;syntheticOnly=$true;windowsActionsExecuted=$false;nativeRmExecuted=$false;realFourHoursObserved=$false}|ConvertTo-Json -Compress
