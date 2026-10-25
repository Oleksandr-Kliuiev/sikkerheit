#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\..\src\Agent\Installer\Test-Payload.ps1')
$directory = Join-Path ([IO.Path]::GetTempPath()) ('sikk-payload-' + [Guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $directory)
function Write-Pe([string]$Name, [uint16]$Machine) {
    $bytes = New-Object byte[] 128
    [BitConverter]::GetBytes([uint16]0x5A4D).CopyTo($bytes, 0)
    [BitConverter]::GetBytes([int]64).CopyTo($bytes, 60)
    [BitConverter]::GetBytes([uint32]0x4550).CopyTo($bytes, 64)
    [BitConverter]::GetBytes($Machine).CopyTo($bytes, 68)
    [IO.File]::WriteAllBytes((Join-Path $directory $Name), $bytes)
}
function Assert-Refused([scriptblock]$Body) {
    $refused = $false
    try { & $Body } catch { $refused = $true }
    if (-not $refused) { throw 'Invalid payload was accepted' }
}
try {
    foreach ($arch in @('x64', 'arm64')) {
        $machine = if ($arch -eq 'arm64') { 0xAA64 } else { 0x8664 }
        Write-Pe 'Sikkerheit.Agent.exe' $machine
        Write-Pe 'e_sqlite3.dll' $machine
        @{ runtimeTarget = @{ name = ".NETCoreApp,Version=v10.0/win-$arch" } } | ConvertTo-Json | Set-Content (Join-Path $directory 'Sikkerheit.Agent.deps.json')
        Assert-AgentPayload $directory $arch
        $opposite = if ($arch -eq 'arm64') { 'x64' } else { 'arm64' }
        Assert-Refused { Assert-AgentPayload $directory $opposite }
        Write-Pe 'e_sqlite3.dll' 0x14C
        Assert-Refused { Assert-AgentPayload $directory $arch }
        Write-Pe 'e_sqlite3.dll' $machine
        @{ runtimeTarget = @{ name = ".NETCoreApp,Version=v10.0/win-$opposite" } } | ConvertTo-Json | Set-Content (Join-Path $directory 'Sikkerheit.Agent.deps.json')
        Assert-Refused { Assert-AgentPayload $directory $arch }
    }
    [IO.File]::WriteAllBytes((Join-Path $directory 'Sikkerheit.Agent.exe'), (New-Object byte[] 4))
    Assert-Refused { Get-AgentPeArchitecture (Join-Path $directory 'Sikkerheit.Agent.exe') }
    Write-Output 'payload: 9 architecture cases passed'
}
finally { Remove-Item -LiteralPath $directory -Recurse -Force }
