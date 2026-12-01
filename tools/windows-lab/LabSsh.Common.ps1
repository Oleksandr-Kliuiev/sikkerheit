#Requires -Version 5.1
# Pure validation/configuration helpers; dot-sourcing does not change the machine.
function Get-LabHostPrefix([string]$Address) {
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$ip) -or
        $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -cne $Address) {
        throw 'A canonical private IPv4 address for the Mac is required'
    }
    $bytes = $ip.GetAddressBytes()
    $private = $bytes[0] -eq 10 -or ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
        ($bytes[0] -eq 192 -and $bytes[1] -eq 168)
    if (-not $private -or $bytes[3] -ne 1) { throw 'Use the Fusion host interface address ending in .1' }
    return ($Address.Substring(0, $Address.LastIndexOf('.') + 1))
}

function Assert-LabPublicKey([string]$Key) {
    if ($Key -cnotmatch '^ssh-ed25519 ([A-Za-z0-9+/]+={0,2})$') { throw 'Only a bare Ed25519 public key is accepted' }
    $blob = [Convert]::FromBase64String($Matches[1])
    $header = [byte[]](0,0,0,11,115,115,104,45,101,100,50,53,53,49,57,0,0,0,32)
    if ($blob.Length -ne 51) { throw 'Invalid Ed25519 key length' }
    for ($i = 0; $i -lt $header.Length; $i++) {
        if ($blob[$i] -ne $header[$i]) { throw 'Invalid Ed25519 key encoding' }
    }
}

function Get-LabSshConfig([string]$HostAddress, [string]$GuestAddress, [string]$SystemRoot) {
    $prefix = Get-LabHostPrefix $HostAddress
    $guest = $null
    if (-not [Net.IPAddress]::TryParse($GuestAddress, [ref]$guest) -or $guest.ToString() -cne $GuestAddress -or
        -not $GuestAddress.StartsWith($prefix, [StringComparison]::Ordinal) -or
        $guest.GetAddressBytes()[3] -lt 3 -or $guest.GetAddressBytes()[3] -gt 254) { throw 'Guest must be in the same Fusion /24 subnet' }
    if ($SystemRoot -notmatch '^[A-Za-z]:\\[A-Za-z0-9_-]+$') { throw 'Unexpected Windows directory' }
    $windows = $SystemRoot.Replace('\', '/')
    return @"
# Temporary Sikkerheit lab access. No personal account/password authentication.
Port 2222
ListenAddress $GuestAddress
HostKey C:/ProgramData/SikkerheitLabAccess/ssh_host_ed25519_key
PubkeyAuthentication yes
PasswordAuthentication no
AuthenticationMethods publickey
AuthorizedKeysFile C:/ProgramData/SikkerheitLabAccess/authorized_keys
AllowUsers sikkerheitlab@$HostAddress
AllowAgentForwarding no
AllowTcpForwarding no
PermitTTY no
MaxAuthTries 3
LoginGraceTime 30
LogLevel VERBOSE
Subsystem sftp $windows/System32/OpenSSH/sftp-server.exe
"@
}

function Assert-LabAccessAvailable([string[]]$Conflicts) {
    if ($Conflicts.Count) { throw ('Lab access conflict; no changes made: ' + ($Conflicts -join '; ')) }
}

function Set-LabAdminAcl([string]$Path, [switch]$Directory) {
    $acl = if ($Directory) { New-Object Security.AccessControl.DirectorySecurity } else { New-Object Security.AccessControl.FileSecurity }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $identity = New-Object Security.Principal.SecurityIdentifier($sid)
        $rule = if ($Directory) {
            New-Object Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        } else { New-Object Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', 'Allow') }
        [void]$acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}
