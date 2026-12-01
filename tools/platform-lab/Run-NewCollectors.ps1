#Requires -Version 5.1
param([Parameter(Mandatory=$true)][string]$LabRoot)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$result=@{passed=$false;keyStoreUsed=$false;serviceInstalled=$false}
function Save-Lab($name,$value){$value|ConvertTo-Json -Depth 15|Set-Content -LiteralPath (Join-Path $LabRoot ($name+'.json')) -Encoding UTF8}
function Baseline {
    $value=Get-TailscaleLabBaseline
    # Preserve every other task, including other laboratories; omit this run's one temporary task only.
    $value.tasks=@(Get-ScheduledTask|Where-Object {$_.TaskName -ne $taskName}|Sort-Object TaskPath,TaskName|ForEach-Object {
        [ordered]@{path=$_.TaskPath;name=$_.TaskName;definition=(Export-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath)}
    })
    $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore|Sort-Object InstanceID|Select-Object InstanceID,Profile,Enabled,Direction,Action,PolicyStoreSourceType)
    $hash=[Security.Cryptography.SHA256]::Create()
    try {$value.activeRuleStateSha256=([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes(($rules|ConvertTo-Json -Depth 5 -Compress))))).Replace('-','').ToLowerInvariant()}
    finally {$hash.Dispose()}
    return $value
}
function Port-Match([string]$text) {
    if($text -ceq 'Any'){return $true}
    if($text -notmatch '^([0-9]{1,5})(?:-([0-9]{1,5}))?$'){return $null}
    $lo=[int]$Matches[1];$hi=$lo
    if($Matches[2]){$hi=[int]$Matches[2]}
    if($lo -gt 65535 -or $hi -gt 65535 -or $lo -gt $hi){return $null}
    foreach($port in @(445,3389,5985,5986)){if($port -ge $lo -and $port -le $hi){return $true}}
    return $false
}
function Address-Match([string]$text) {
    if($text -cin @('Any','0.0.0.0/0','::/0','0.0.0.0-255.255.255.255')){return $true}
    if($text -cin @('LocalSubnet','LocalSubnet4','LocalSubnet6','DNS','DHCP','WINS','DefaultGateway')){return $false}
    $parts=$text.Split('/');$ip=$null
    if($parts.Count -eq 1 -and [Net.IPAddress]::TryParse($text,[ref]$ip)){return $false}
    $prefix=0
    if($parts.Count -eq 2 -and [Net.IPAddress]::TryParse($parts[0],[ref]$ip) -and [int]::TryParse($parts[1],[ref]$prefix) -and $prefix -ge 0 -and $prefix -le $ip.GetAddressBytes().Length*8){return ($prefix -eq 0)}
    return $null
}
function Any-Match($values,[bool]$ports) {
    if(@($values).Count -eq 0 -or @($values).Count -gt 128){return $null}
    $unknown=$false
    foreach($value in $values){
        $match=if($ports){Port-Match ([string]$value)}else{Address-Match ([string]$value)}
        if($match -eq $true){return $true}
        if($null -eq $match){$unknown=$true}
    }
    if($unknown){return $null};return $false
}
function Reference {
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow|Select-Object -First 2001)
    $complete=$rules.Count -le 2000;$broad=0;$unresolved=0
    $rows=@(foreach($rule in ($rules|Select-Object -First 2000)) {
        $profiles=[int]$rule.Profile;$protocol='unknown';$ports=@();$addresses=@();$filtersComplete=$false
        try {
            $p=@($rule|Get-NetFirewallPortFilter);$a=@($rule|Get-NetFirewallAddressFilter)
            if($p.Count -ne 1 -or $a.Count -ne 1){throw 'Unexpected filter count'}
            $protocol=[string]$p[0].Protocol;$ports=@($p[0].LocalPort);$addresses=@($a[0].RemoteAddress)
            $filtersComplete=$ports.Count -le 128 -and $addresses.Count -le 128
        } catch {$profiles=-1}
        $portMatch=Any-Match $ports $true;$addressMatch=Any-Match $addresses $false
        if($profiles -lt 0 -or $profiles -gt 7){$unresolved++}
        elseif($profiles -eq 0 -or ($profiles -band 4) -ne 0){
            if($protocol -cin @('TCP','6','Any','256')){
                if($portMatch -eq $true -and $addressMatch -eq $true){$broad++}
                elseif(($portMatch -ne $false -and $addressMatch -ne $false) -or -not $filtersComplete){$unresolved++}
            }elseif($protocol -cnotin @('UDP','17','ICMPv4','ICMPv6','1','58')){$unresolved++}
        }
        # Bounded private reference contains no rule names or remote addresses.
        [ordered]@{profiles=$profiles;protocol=$protocol;portMatch=$portMatch;addressMatch=$addressMatch;filtersComplete=$filtersComplete}
    })
    return [ordered]@{evidence=[ordered]@{scope='active_store';rulesInspected=$rows.Count;broadManagementAllowCount=$broad;unresolvedRuleCount=$unresolved;complete=$complete};rows=$rows;elapsedSeconds=$timer.Elapsed.TotalSeconds}
}
try {
    if($LabRoot -notmatch '^C:\\ProgramData\\SikkerheitLabAccess\\pipeline-tailscale-[0-9a-f]{32}$'){throw 'Invalid root'}
    $owner=Get-Content (Join-Path $LabRoot 'profile.json') -Raw|ConvertFrom-Json
    if($owner.windowsRoot -ne $LabRoot){throw 'Owner mismatch'}
    $taskName='Sikkerheit-Tailscale-Lab-'+$owner.identifier
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if($sid -ne 'S-1-5-18'){throw 'LocalSystem required'}
    Save-Lab 'identity' @{sid=$sid;isSystem=$true;pid=$PID;process64Bit=[Environment]::Is64BitProcess;os=[Environment]::OSVersion.Version.ToString()}
    . (Join-Path $LabRoot 'Baseline.ps1')
    $manifest=Get-Content (Join-Path $LabRoot 'windows-manifest.json') -Raw|ConvertFrom-Json
    foreach($file in $manifest.files.PSObject.Properties){
        if((Get-FileHash (Join-Path (Join-Path $LabRoot 'payload') $file.Name)).Hash.ToLowerInvariant() -ne $file.Value){throw 'Payload mismatch'}
    }
    Save-Lab 'payload-verified' @{files=@($manifest.files.PSObject.Properties).Count;collectorSha256=$manifest.files.'Sikkerheit.Agent.Collectors.dll'}
    $before=Baseline;Save-Lab 'before' $before
    $reference=Reference;Save-Lab 'reference-before' $reference
    $env:DOTNET_EnableDiagnostics='0';$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
    $timer=[Diagnostics.Stopwatch]::StartNew()
    & 'C:\Program Files\dotnet\dotnet.exe' (Join-Path $LabRoot 'payload\Sikkerheit.NativeProbe.dll') collect-new (Join-Path $LabRoot 'run') *> (Join-Path $LabRoot 'native.private.log')
    $result.nativeExitCode=$LASTEXITCODE;$result.elapsedSeconds=$timer.Elapsed.TotalSeconds
    if($LASTEXITCODE -ne 0){throw 'Native probe failed'}
    $native=Get-Content (Join-Path $LabRoot 'run\native.json') -Raw|ConvertFrom-Json
    $later=Reference;Save-Lab 'reference-after' $later
    $obs=@($native.batch.observations)
    $checks=@(@{name='only_WIN024_collected';passed=($obs.Count -eq 1 -and $obs[0].checkId -eq 'WIN-024' -and $obs[0].collectionStatus -eq 'collected')},
        @{name='LocalSystem_inside_probe';passed=($native.qualification.privilege -eq 'LocalSystem')},
        @{name='no_replacement_or_abandoned';passed=(@($native.replacements).Count -eq 0 -and $native.abandoned -eq 0)})
    foreach($field in @('scope','rulesInspected','broadManagementAllowCount','unresolvedRuleCount','complete')){
        $checks+=@{name='before_'+$field;passed=($obs[0].evidence.$field -ceq $reference.evidence.$field)}
        $checks+=@{name='after_'+$field;passed=($obs[0].evidence.$field -ceq $later.evidence.$field)}
    }
    Save-Lab 'comparison' @{passed=(@($checks|Where-Object {-not $_.passed}).Count -eq 0);total=$checks.Count;checks=$checks}
    $result.passed=@($checks|Where-Object {-not $_.passed}).Count -eq 0
}catch{$result.errorType=$_.Exception.GetType().FullName;$result.passed=$false}
finally {
    if($before){
        try {$after=Baseline;Save-Lab 'after' $after
            $changed=@(foreach($key in $before.Keys){if(($before[$key]|ConvertTo-Json -Depth 15 -Compress) -cne ($after[$key]|ConvertTo-Json -Depth 15 -Compress)){$key}})
            $result.baselineChanged=$changed;if($changed.Count){$result.passed=$false}
        }catch{$result.baselineErrorType=$_.Exception.GetType().FullName;$result.passed=$false}
    }
    Save-Lab 'result' $result
}
