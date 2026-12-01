#Requires -Version 5.1
# Own read-only RM inspector, then own sampler. Never controls the installed service, requests scans or injects faults.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Preflight','Run')][string]$Mode,
 [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedManifestSha256,
 [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedPlanSha256)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$WarningPreference='SilentlyContinue';$VerbosePreference='SilentlyContinue'
$root=$PSScriptRoot;$phase='fence';$r=[ordered]@{schemaVersion='sikkerheit-optiplex-running-observer-receipt-v1';observationOnly=$true;actual14400SecondsObserved=$false;acceptedFunctionalObservationLimitsPassed=$false;productNfrQualified=$false;fullPilotQualified=$false;faultMatrixExecuted=$false;serviceControlPerformed=$false;scanRequested=$false;networkActionsPerformed=$false;powerActionsPerformed=$false;startupStoppedBindingCaptured=$false;failureCode=$null;startedAtUtc=[DateTime]::UtcNow.ToString('o')}
try{
 if($env:OS-cne'Windows_NT'-or$env:COMPUTERNAME-cne'OPTIPLEX7040'-or$env:PROCESSOR_ARCHITECTURE-cne'AMD64'-or-not[Environment]::Is64BitProcess-or[Security.Principal.WindowsIdentity]::GetCurrent().User.Value-cne'S-1-5-18'){throw 'native_system_optiplex_required'}
 if([IO.Path]::GetFullPath($root)-cnotmatch'^C:\\ProgramData\\SikkerheitLabAccess\\optiplex-observer4h-[a-f0-9]{32}$'){throw 'fixed_observer_root_required'}
 $item=[IO.DirectoryInfo]::new($root);while($item){if($item.Attributes-band[IO.FileAttributes]::ReparsePoint){throw 'observer_reparse_refused'};$item=$item.Parent}
 $mp=Join-Path $root 'manifest.json';if((Get-Item $mp).Length-gt65536-or(Get-FileHash $mp).Hash.ToLowerInvariant()-cne$ExpectedManifestSha256){throw 'observer_manifest_pin'}
 $manifest=Get-Content $mp -Raw|ConvertFrom-Json;$seen=@{};$total=0L
 if($manifest.schemaVersion-cne'sikkerheit-running-observer-files-v1'-or@($manifest.files).Count-gt270){throw 'observer_manifest_scope'}
 foreach($entry in $manifest.files){
  if($entry.path-cnotmatch'^(Invoke-RunningObserver\.ps1|Observer\.Gates\.ps1|Observer\.Process\.cs|runtime/PilotResource\.Common\.ps1|runtime/sampler/[A-Za-z0-9_.-]+)$'-or$entry.path.Split('/')-contains'..'-or$seen.ContainsKey($entry.path)-or$entry.sha256-cnotmatch'^[a-f0-9]{64}$'-or$entry.bytes-lt0-or$entry.bytes-gt134217728){throw 'observer_manifest_member'}
  $seen[$entry.path]=$true;$file=Get-Item (Join-Path $root $entry.path);if(($file.Attributes-band[IO.FileAttributes]::ReparsePoint)-or$file.Length-ne$entry.bytes-or(Get-FileHash $file.FullName).Hash.ToLowerInvariant()-cne$entry.sha256){throw 'observer_runtime_pin'}
  $ancestor=$file.Directory;while($ancestor){if($ancestor.Attributes-band[IO.FileAttributes]::ReparsePoint){throw 'observer_runtime_reparse'};$ancestor=$ancestor.Parent};$total+=[long]$file.Length;if($total-gt536870912){throw 'observer_runtime_total'}
 }
 foreach($name in @('Observer.Gates.ps1','Observer.Process.cs','runtime/PilotResource.Common.ps1')){if(-not$seen.ContainsKey($name)){throw 'observer_required_runtime_missing'}}
 . (Join-Path $root 'runtime\PilotResource.Common.ps1');. (Join-Path $root 'Observer.Gates.ps1')
 Assert-PilotPrivateDirectory $root
 $pp=Join-Path $root 'operation-plan.private.json';Assert-PilotUnlinkedAncestors $pp
 Need-Observer ((Get-Item $pp).Length-le65536-and(Get-PilotHash $pp)-ceq$ExpectedPlanSha256) 'observer_plan_pin'
 [void](Read-PilotPlan $pp);$plan=Convert-ObserverJson (Get-Content $pp -Raw);Assert-ObserverPlan $plan $root -Run:($Mode-ceq'Run')
 $sampler=Join-Path $root 'runtime\sampler';[void](Assert-PilotSampler $sampler $plan.bindings.samplerManifestSha256)
 $before=Get-ObserverRunningBinding $plan;$commandHash=$before.commandSha256
 if($Mode-ceq'Preflight'){
  @{schemaVersion='sikkerheit-running-observer-preflight-v1';readOnly=$true;observedRunningBinding=$before;commandSha256=$commandHash;resourceSamplingStarted=$false;nativeRmExecuted=$false;fullPilotQualified=$false}|ConvertTo-Json -Depth 7 -Compress;exit 0
 }
 Assert-ObserverRunningBinding $plan.expectedRunningBinding $before
 $task=Get-ScheduledTask -TaskName ('Sikkerheit-Observer4h-'+$plan.nonce) -TaskPath '\'
 Assert-ObserverTask $task $plan $root $ExpectedManifestSha256 $ExpectedPlanSha256
 Need-Observer (-not(Test-Path (Join-Path $root 'run-intent.json'))-and-not(Test-Path (Join-Path $root 'resource'))-and-not(Test-Path (Join-Path $root 'observer-receipt.json'))) 'fresh_observer_run_required'
 Save-ObserverJson (Join-Path $root 'run-intent.json') @{nonce=$plan.nonce;runId=$plan.runId;planSha256=$ExpectedPlanSha256;manifestSha256=$ExpectedManifestSha256;taskMaximumSeconds=15000;samplerMaximumSeconds=14520;atUtc=[DateTime]::UtcNow.ToString('o')}
 Save-ObserverJson (Join-Path $root 'binding-before.json') $before
 Add-Type -TypeDefinition (Get-Content (Join-Path $root 'Observer.Process.cs') -Raw) -Language CSharp
 $r.runId=$plan.runId;$r.pid=$before.pid;$r.processStartedAt=$before.processStartedAt;$r.bootedAt=$before.bootedAt;$r.agentSha256=$before.agentSha256
 $phase='positive_native_rm'
 $request=@{databasePath=$before.database;processId=$before.pid;processStartedAt=$before.processStartedAt;agentSha256=$plan.bindings.agentSha256}|ConvertTo-Json -Compress
 $rm=[OptiplexRunningObserverV1]::Run((Join-Path $sampler 'Sikkerheit.PilotDatabaseBinding.exe'),'',$root,30,$request)
 Need-Observer ($rm.exited-and-not$rm.timedOut-and$rm.pipeCompleted-and-not$rm.overflow-and$rm.exitCode-eq0-and$rm.stderrBytes-eq0-and$rm.stdoutBytes-le4096) 'native_rm_unknown_no_sampling_started'
 $proof=Convert-ObserverJson $rm.stdout;Assert-ObserverRmResult $proof;Save-ObserverJson (Join-Path $root 'rm-positive.json') $proof
 $running=Get-ObserverRunningBinding $plan;Assert-ObserverRunningBinding $before $running
 $r.positiveExactFileNativeRmVerified=$true;$phase='actual_resource_window'
 $argv=@('--pid',[string]$before.pid,'--agent-assembly',$before.agentAssembly,'--agent-executable',$before.agentExecutable,'--database',$before.database,'--output',(Join-Path $root 'resource'),'--run-id',$plan.runId,'--duration-seconds','14400','--interval-seconds','10')
 $arguments=(($argv|ForEach-Object{Quote-PilotArgument ([string]$_)})-join' ')
 $child=[OptiplexRunningObserverV1]::Run((Join-Path $sampler 'Sikkerheit.PilotSampler.exe'),$arguments,$root,14520,'')
 $r.samplerOutcome=@{pid=$child.pid;timedOut=$child.timedOut;ownedChildKilled=$child.ownedChildKilled;exited=$child.exited;exitCode=$child.exitCode;pipeCompleted=$child.pipeCompleted;stdoutBytes=$child.stdoutBytes;stderrBytes=$child.stderrBytes;stderrSha256=$child.stderrSha256}
 Need-Observer ($child.exited-and-not$child.timedOut-and$child.pipeCompleted-and-not$child.overflow-and$child.exitCode-eq0-and$child.stderrBytes-eq0) 'actual_sampler_window_failed'
 $phase='review_actual_metrics';$rp=Join-Path $root 'resource\pilot-resource-receipt.json';Assert-PilotUnlinkedAncestors $rp;Need-Observer ((Get-Item $rp).Length-le65536) 'sampler_receipt_bound';$receipt=Convert-ObserverJson (Get-Content $rp -Raw)
 Need-Observer ($receipt.passed-is[bool]-and$receipt.passed-and$receipt.runId-ceq$plan.runId-and$receipt.processId-eq$before.pid-and$receipt.agentSha256-ceq$plan.bindings.agentSha256-and$receipt.executableSha256-ceq$plan.bindings.executableSha256-and$receipt.observedSeconds-ge14400-and$receipt.requestedSeconds-eq14400-and$receipt.faultMatrixExecuted-is[bool]-and-not$receipt.faultMatrixExecuted) 'actual_sampler_receipt_mismatch'
 $after=Get-ObserverRunningBinding $plan;Assert-ObserverRunningBinding $before $after;Save-ObserverJson (Join-Path $root 'binding-after.json') $after
 $r.metrics=Read-ObserverMetrics (Join-Path $root 'resource\pilot-samples.jsonl') $plan $before
 $r.actual14400SecondsObserved=$true;$r.acceptedFunctionalObservationLimitsPassed=$r.metrics.acceptedFunctionalObservationLimitsPassed
 $r.databaseBindingContinuity='initial_positive_exact_file_rm_plus_unchanged_running_pid_start_boot_inputs';$r.repeatedNativeRmInspection=$false
 Need-Observer $r.acceptedFunctionalObservationLimitsPassed 'agreed_functional_observation_limits_exceeded'
}catch{
 $e=$_.Exception;while($e.InnerException){$e=$e.InnerException};$r.failureCode=if($e.Message-cmatch'^[a-z0-9_]{1,100}$'){$e.Message}else{'observer_guard_or_execution_failed'};$r.failurePhase=$phase;$r.failureClass=$e.GetType().Name
}finally{
 $r.finishedAtUtc=[DateTime]::UtcNow.ToString('o')
 if($Mode-ceq'Run'-and(Get-Command Save-ObserverJson -ErrorAction SilentlyContinue)){try{Save-ObserverJson (Join-Path $root 'observer-receipt.json') $r}catch{$r.acceptedFunctionalObservationLimitsPassed=$false;$r.receiptPersistenceFailed=$true}}
}
$r|ConvertTo-Json -Depth 8 -Compress
if(-not$r.acceptedFunctionalObservationLimitsPassed){exit 2}
