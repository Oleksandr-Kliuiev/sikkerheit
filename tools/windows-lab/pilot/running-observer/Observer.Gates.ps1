# Definitions only. No native inspection or process/service control.
function Convert-ObserverJson([string]$Text) {
 if((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')){return ConvertFrom-Json -InputObject $Text -DateKind String}
 ConvertFrom-Json -InputObject $Text
}
function Need-Observer([bool]$Value,[string]$Code) { if(-not$Value){throw $Code} }
function Save-ObserverJson([string]$Path,$Value) {
 $bytes=[Text.Encoding]::UTF8.GetBytes(($Value|ConvertTo-Json -Depth 12 -Compress))
 Need-Observer ($bytes.Length-le65536) 'observer_json_bound'
 $file=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 try{$file.Write($bytes,0,$bytes.Length);$file.Flush($true)}finally{$file.Dispose()}
}
function Assert-ObserverPlan($Plan,[string]$Root,[switch]$Run,[DateTimeOffset]$Now=[DateTimeOffset]::UtcNow) {
 $p=$Plan;$id=[Guid]::Empty
 Need-Observer ($p.schemaVersion-ceq'sikkerheit-windows-pilot-preparation-v1'-and$p.profile-ceq'internal-pilot-4h'-and$p.targetHostname-ceq'OPTIPLEX7040'-and$p.version-ceq'0.3.13') 'exact13_optiplex_plan_required'
 Need-Observer ($p.executionScope-ceq'exact13_running_rm_then_resource14400'-and$p.nonce-cmatch'^[a-f0-9]{32}$'-and$Root-ceq('C:\ProgramData\SikkerheitLabAccess\optiplex-observer4h-'+$p.nonce)) 'observer_owned_scope_required'
 Need-Observer ([Guid]::TryParse([string]$p.runId,[ref]$id)-and$id-ne[Guid]::Empty-and$id.ToString('N')-ceq$p.nonce) 'observer_run_nonce_binding_required'
 Need-Observer ($p.durationSeconds-eq14400-and$p.intervalSeconds-eq10-and$p.maximumRuntimeSeconds-eq14520-and$p.taskMaximumSeconds-eq15000-and$p.maximumGapSeconds-eq90) 'real_four_hour_bounds_required'
 foreach($name in @('allowServiceControl','allowScanRequest','allowFaults','allowNetworkActions','allowPower','allowIdentityChanges','allowStartupCapture','qualifyProductNfr','fullPilotQualified')){Need-Observer ($p.$name-is[bool]-and-not$p.$name) 'observer_forbidden_scope'}
 if($Run){
  foreach($fact in @($p.resourceSamplingApproval,$p.databaseBindingInspectionApproval)){
   Need-Observer ($fact.approved-is[bool]-and$fact.approved-and$fact.reference-cmatch'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$') 'explicit_observer_approval_required'
  }
  $expires=[DateTimeOffset]::Parse([string]$p.expiresAtUtc)
  Need-Observer ($expires.Offset-eq[TimeSpan]::Zero-and$expires-gt$Now-and($expires-$Now).TotalMinutes-le60) 'fresh_observer_approval_required'
  Need-Observer ($p.limitsApprovedByOwner-is[bool]-and$p.limitsApprovedByOwner-and$p.limits.workingSetBytes-eq536870912-and$p.limits.queueBytes-eq104857600-and$p.limits.databaseBytes-eq268435456-and$p.limits.cpuPercentOfOneCore-eq10) 'agreed_functional_limits_required'
  $expected=$p.expectedRunningBinding
  Need-Observer (($expected.pid-is[int]-or$expected.pid-is[long])-and$expected.pid-gt0-and$expected.processStartedAt-and$expected.bootedAt-and$expected.configurationFingerprintSha256-cmatch'^[a-f0-9]{64}$') 'post_upgrade_running_binding_required'
  Need-Observer ($p.upgradeReceiptSha256-cmatch'^[a-f0-9]{64}$'-and$p.expectedCommandSha256-ceq'c01daa482053d916eda1a13a86a90cdf3f6fcc6db732c54de81e51c33e76e6c2') 'exact_upgrade_and_origin_binding_required'
 }
}
function Get-ObserverRunningBinding($Plan) {
 $binding=Get-InstalledPilotBinding $Plan
 $command=[string](Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'").PathName
 $sha=[Security.Cryptography.SHA256]::Create()
 try{$hash=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($command)))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose();$command=$null}
 Need-Observer ($hash-ceq'c01daa482053d916eda1a13a86a90cdf3f6fcc6db732c54de81e51c33e76e6c2') 'exact13_origin_or_proxy_changed'
 $binding.commandSha256=$hash
 $binding
}
function Assert-ObserverRunningBinding($Expected,$Current) {
 foreach($name in @('pid','processStartedAt','bootedAt','configurationFingerprintSha256')){Need-Observer ($Expected.$name-ceq$Current.$name) 'running_binding_changed'}
 Need-Observer ($Current.installedServiceVerified-is[bool]-and$Current.installedServiceVerified-and$Current.serviceState-ceq'Running'-and$Current.agentSha256-ceq'4139cf44729a394067723fd7fd19dfcf713acff6662982efdb6100cfa2a2ac17') 'running_exact13_required'
}
function Assert-ObserverRmResult($Result) {
 Need-Observer ($Result.matched-is[bool]-and$Result.matched-and$Result.sessionEnded-is[bool]-and$Result.sessionEnded-and$Result.reason-ceq'exact_file_service_pid_start_matched'-and$Result.registeredFiles-eq1-and$Result.attempts-ge1-and$Result.attempts-le10) 'positive_native_exact_file_rm_required'
}
function Read-ObserverMetrics([string]$Path,$Plan,$Binding) {
 $item=Get-Item -LiteralPath $Path;Need-Observer (-not($item.Attributes-band[IO.FileAttributes]::ReparsePoint)-and$item.Length-le4194304) 'observer_samples_bound'
 $reader=[IO.StreamReader]::new($Path);$count=0;$first=$null;$previous=$null;$maximumGap=0.;$maxWs=0L;$maxQueue=0L;$maxDatabase=0L;$maxPrivate=0L
 try{
  while($null-ne($line=$reader.ReadLine())){
   Need-Observer ($line.Length-le4096-and++$count-le1500) 'observer_sample_count_or_line_bound';$row=Convert-ObserverJson $line
   Need-Observer ($row.runId-ceq$Plan.runId-and$row.pid-eq$Binding.pid-and$row.agentSha256-ceq$Plan.bindings.agentSha256-and$row.healthy-is[bool]-and$row.healthy) 'observer_sample_identity_changed'
   foreach($key in @('elapsedSeconds','workingSetBytes','queueBytes','databaseBytes','cpuSeconds','privateBytes')){Need-Observer ($row.$key-isnot[bool]-and$row.$key-isnot[string]-and$null-ne$row.$key-and[double]$row.$key-ge0-and-not[double]::IsNaN([double]$row.$key)-and-not[double]::IsInfinity([double]$row.$key)) 'observer_metric_invalid'}
   $at=[DateTimeOffset]::Parse([string]$row.at);Need-Observer ($at.Offset-eq[TimeSpan]::Zero) 'observer_utc_required'
   if($null-ne$previous){
    $gap=[double]$row.elapsedSeconds-[double]$previous.elapsedSeconds;$utcGap=($at-[DateTimeOffset]::Parse([string]$previous.at)).TotalSeconds
    Need-Observer ($gap-gt0-and$gap-le90-and$utcGap-gt0-and$utcGap-le90-and[Math]::Abs($gap-$utcGap)-le5-and[double]$row.cpuSeconds-ge[double]$previous.cpuSeconds) 'observer_gap_clock_or_cpu_changed'
    $maximumGap=[Math]::Max($maximumGap,$gap)
   }else{$first=$row}
   $maxWs=[Math]::Max($maxWs,[long]$row.workingSetBytes);$maxQueue=[Math]::Max($maxQueue,[long]$row.queueBytes);$maxDatabase=[Math]::Max($maxDatabase,[long]$row.databaseBytes);$maxPrivate=[Math]::Max($maxPrivate,[long]$row.privateBytes);$previous=$row
  }
 }finally{$reader.Dispose()}
 Need-Observer ($count-ge2) 'observer_samples_missing';$elapsed=[double]$previous.elapsedSeconds-[double]$first.elapsedSeconds;$utc=([DateTimeOffset]::Parse([string]$previous.at)-[DateTimeOffset]::Parse([string]$first.at)).TotalSeconds
 Need-Observer ($elapsed-ge14400-and$utc-ge14400-and[Math]::Abs($elapsed-$utc)-le5) 'actual_four_hours_not_observed'
 $cpu=100*([double]$previous.cpuSeconds-[double]$first.cpuSeconds)/$elapsed
 $limitsPassed=($maxWs-le536870912-and$maxQueue-le104857600-and$maxDatabase-le268435456-and$cpu-le10)
 [ordered]@{samples=$count;observedSeconds=$elapsed;utcSeconds=$utc;maximumGapSeconds=$maximumGap;maximumWorkingSetBytes=$maxWs;maximumPrivateBytes=$maxPrivate;maximumQueueBytes=$maxQueue;maximumDatabaseWalShmBytes=$maxDatabase;averageCpuPercentOfOneCore=$cpu;includesChildProcessResources=$false;acceptedFunctionalObservationLimitsPassed=$limitsPassed;productNfrQualified=$false;fullPilotQualified=$false}
}
function Assert-ObserverTask($Task,$Plan,[string]$Root,[string]$ManifestSha256,[string]$PlanSha256) {
 $name='Sikkerheit-Observer4h-'+$Plan.nonce
 Need-Observer ($Task.TaskName-ceq$name-and$Task.TaskPath-ceq'\'-and@($Task.Triggers|Where-Object{$null-ne$_}).Count-eq0-and$Task.State-eq'Running'-and@($Task.Actions).Count-eq1) 'own_manual_observer_task_required'
 Need-Observer ($Task.Principal.UserId-in@('SYSTEM','S-1-5-18','NT AUTHORITY\SYSTEM')-and$Task.Principal.LogonType-eq'ServiceAccount'-and$Task.Principal.RunLevel-eq'Highest') 'observer_task_system_required'
 Need-Observer ([Xml.XmlConvert]::ToTimeSpan([string]$Task.Settings.ExecutionTimeLimit).TotalSeconds-eq15000-and$Task.Settings.RestartCount-eq0-and$Task.Settings.MultipleInstances-eq'IgnoreNew'-and-not$Task.Settings.StartWhenAvailable) 'observer_task_real_runtime_bound_required'
 $action=@($Task.Actions)[0]
 $arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+($Root+'\Invoke-RunningObserver.ps1')+'" -Mode Run -ExpectedManifestSha256 '+$ManifestSha256+' -ExpectedPlanSha256 '+$PlanSha256
 Need-Observer ($action.Execute-ceq'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'-and$action.Arguments-ceq$arguments-and$action.WorkingDirectory-ceq$Root) 'observer_task_exact_action_required'
}
