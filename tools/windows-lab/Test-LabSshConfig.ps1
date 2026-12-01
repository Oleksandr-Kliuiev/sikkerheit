#Requires -Version 5.1
# Cross-platform checks for the access boundary; no Windows changes or network calls.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabSsh.Common.ps1')
$count = 0
function Reject([scriptblock]$Action) {
    $rejected = $false
    try { & $Action | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Unsafe input was accepted' }
    $script:count++
}
foreach ($bad in @('8.8.8.1','127.0.0.1','0.0.0.0','192.168.32.0/24','192.168.32.2','192.168.032.1',"192.168.32.1`nPasswordAuthentication yes",'::1')) {
    Reject { Get-LabHostPrefix $bad }
}
foreach ($bad in @('192.168.1.10','192.168.32.0','192.168.32.1','192.168.32.2','192.168.32.255',"192.168.32.10`nPort 22")) {
    Reject { Get-LabSshConfig '192.168.32.1' $bad 'C:\Windows' }
}
Reject { Get-LabSshConfig '192.168.32.1' '192.168.32.130' "C:\Windows`nPasswordAuthentication yes" }
$header = [byte[]](0,0,0,11,115,115,104,45,101,100,50,53,53,49,57,0,0,0,32)
$key = 'ssh-ed25519 ' + [Convert]::ToBase64String([byte[]]($header + (New-Object byte[] 32)))
Assert-LabPublicKey $key
foreach ($bad in @('ssh-rsa AAAA','ssh-ed25519 AAAA',($key + ' comment'),("$key`nssh-ed25519 AAAA"),('command="whoami" ' + $key))) {
    Reject { Assert-LabPublicKey $bad }
}
$corrupted = $header.Clone(); $corrupted[18] = 31
Reject { Assert-LabPublicKey ('ssh-ed25519 ' + [Convert]::ToBase64String([byte[]]($corrupted + (New-Object byte[] 32)))) }
$config = Get-LabSshConfig '192.168.32.1' '192.168.32.130' 'C:\Windows'
foreach ($line in @('Port 2222','ListenAddress 192.168.32.130','PasswordAuthentication no',
    'AuthenticationMethods publickey','AllowUsers sikkerheitlab@192.168.32.1',
    'AllowAgentForwarding no','AllowTcpForwarding no','PermitTTY no',
    'HostKey C:/ProgramData/SikkerheitLabAccess/ssh_host_ed25519_key',
    'AuthorizedKeysFile C:/ProgramData/SikkerheitLabAccess/authorized_keys')) {
    if ($config.Split("`n").Trim() -cnotcontains $line) { throw "Missing access boundary: $line" }
    $count++
}
# An existing inbox SSH directory/service is not a lab conflict. Only owned names/port conflict.
Assert-LabAccessAvailable @()
$count++
foreach ($conflict in @('C:\ProgramData\SikkerheitLabAccess','local user sikkerheitlab','scheduled task Sikkerheit-Lab-SSH-Server','TCP 2222 already listening')) {
    Reject { Assert-LabAccessAvailable @($conflict) }
}
if ($config -match 'C:/ProgramData/ssh/') { throw 'Lab config must not use default SSH host keys' }
$count++
Write-Output "$count lab SSH configuration checks passed; Windows installation/login not exercised."
