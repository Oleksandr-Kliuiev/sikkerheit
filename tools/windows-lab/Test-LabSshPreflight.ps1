#Requires -Version 5.1
# Execute real preflight against fake OS facts; always stop at the owner prompt, before mutation.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('sikkerheit-ssh-preflight-' + [Guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $root)
$createdDrive = $false
$oldOs = $env:OS; $oldData = $env:ProgramData; $oldSystem = $env:SystemRoot
try {
    if (-not (Get-PSDrive C -ErrorAction SilentlyContinue)) {
        [void](New-PSDrive -Name C -PSProvider FileSystem -Root $root); $createdDrive = $true
    }
    $env:OS = 'Windows_NT'; $env:ProgramData = 'C:\ProgramData'; $env:SystemRoot = 'C:\Windows'
    $header = [byte[]](0,0,0,11,115,115,104,45,101,100,50,53,53,49,57,0,0,0,32)
    $settingsFile = Join-Path $root 'settings.json'
    @{hostAddress='192.168.32.1'; publicKey=('ssh-ed25519 ' + [Convert]::ToBase64String([byte[]]($header + (New-Object byte[] 32))))} |
        ConvertTo-Json | Set-Content -LiteralPath $settingsFile
    # The only removed requirement is local elevation, which cannot be exercised on macOS.
    $text = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Enable-LabSsh.ps1') -Raw
    $text = $text.Replace('$PSScriptRoot', ("'" + $PSScriptRoot.Replace("'", "''") + "'"))
    $script = [scriptblock]::Create(($text -replace '(?m)^#Requires -RunAsAdministrator\r?\n', ''))
    function Get-CimInstance { @{ProductType=1; BuildNumber=26300} }
    function Get-NetIPAddress { @{IPAddress='192.168.32.130'; PrefixLength=24; AddressState='Preferred'} }
    function Get-LocalUser { if ($script:scenario -eq 'lab-user') { @{Name='sikkerheitlab'} } }
    function Get-ScheduledTask { }
    function Get-NetFirewallRule { param($Name); if ($Name -eq 'OpenSSH-Server-In-TCP') { @{Name=$Name} } }
    function Get-NetTCPConnection { if ($script:scenario -eq 'port-used') { @{LocalPort=2222} } }
    function Get-WindowsCapability { @{State=$(if ($script:scenario -in @('directory-only','non-inbox')) { 'NotPresent' } else { 'Installed' })} }
    function Get-Service { if ($script:scenario -ne 'directory-only') { @{Name='sshd'; Status='Running'} } }
    function Test-Path {
        param([string]$Path)
        if ($Path -eq 'C:\ProgramData\SikkerheitLabAccess') { return $script:scenario -eq 'lab-directory' }
        return $Path.Replace('\','/') -match '(ProgramData/ssh$|System32/OpenSSH/sshd.exe$)'
    }
    function Read-Host { throw 'OWNER_AUTHORIZATION_REACHED' }
    # Any attempted mutation is a test failure, even if caught by the setup script.
    function New-LocalUser { $script:mutation = $true; throw 'Unexpected mutation' }
    function Add-WindowsCapability { $script:mutation = $true; throw 'Unexpected mutation' }
    function Set-Service { $script:mutation = $true; throw 'Unexpected mutation' }
    function Stop-Service { $script:mutation = $true; throw 'Unexpected mutation' }
    $expected = @{
        'existing-inbox'='OWNER_AUTHORIZATION_REACHED'; 'directory-only'='OWNER_AUTHORIZATION_REACHED'
        'lab-directory'='C:\ProgramData\SikkerheitLabAccess'; 'lab-user'='local user sikkerheitlab'
        'port-used'='TCP 2222 already listening'; 'non-inbox'='non-inbox sshd service exists'
    }
    foreach ($case in $expected.Keys) {
        $script:scenario = $case; $script:mutation = $false; $message = ''
        try { & $script -SettingsFile $settingsFile | Out-Null } catch { $message = $_.Exception.Message }
        if ($script:mutation -or -not $message.Contains($expected[$case])) { throw "Preflight $case failed: $message" }
    }
    Write-Output '6 real preflight scenarios passed; no OS changes, credentials, installation or login exercised.'
}
finally {
    $env:OS = $oldOs; $env:ProgramData = $oldData; $env:SystemRoot = $oldSystem
    if ($createdDrive) { Remove-PSDrive C }
    Microsoft.PowerShell.Management\Remove-Item -LiteralPath $root -Recurse -Force
}
