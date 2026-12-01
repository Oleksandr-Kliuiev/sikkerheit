#Requires -Version 5.1
# Read-only independent aggregate reference; no rule names or addresses are retained.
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
