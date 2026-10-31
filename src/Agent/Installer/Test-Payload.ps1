#Requires -Version 5.1
# Architecture checks of apphost, native SQLite and the resolved RID; works without executing Windows binaries.
function Get-AgentPeArchitecture([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $reader = New-Object IO.BinaryReader($stream)
    try {
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) { throw 'Invalid PE payload' }
        $stream.Position = 0x3C
        $offset = $reader.ReadInt32()
        if ($offset -lt 64 -or $offset -gt ($stream.Length - 6)) { throw 'Invalid PE header position' }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550) { throw 'Invalid PE signature' }
        switch ($reader.ReadUInt16()) {
            0x8664 { return 'x64' }
            0xAA64 { return 'arm64' }
            default { throw 'Unsupported PE architecture' }
        }
    }
    finally { $reader.Dispose(); $stream.Dispose() }
}

function Assert-AgentPayload([string]$Directory, [ValidateSet('x64','arm64')][string]$Architecture) {
    foreach ($name in @('Sikkerheit.Agent.exe', 'e_sqlite3.dll')) {
        if ((Get-AgentPeArchitecture (Join-Path $Directory $name)) -ne $Architecture) {
            throw 'Published apphost or SQLite architecture does not match the candidate'
        }
    }
    $deps = Get-Content -LiteralPath (Join-Path $Directory 'Sikkerheit.Agent.deps.json') -Raw | ConvertFrom-Json
    if (-not $deps.runtimeTarget.name.EndsWith('/win-' + $Architecture, [StringComparison]::Ordinal)) {
        throw 'Published dependency RID does not match the candidate'
    }
    $tray = Join-Path $Directory 'Tray'
    if (Test-Path $tray) {
        if ((Get-AgentPeArchitecture (Join-Path $tray 'Sikkerheit.Agent.Tray.exe')) -ne $Architecture) { throw 'Tray apphost architecture mismatch' }
        $trayDeps = Get-Content -LiteralPath (Join-Path $tray 'Sikkerheit.Agent.Tray.deps.json') -Raw | ConvertFrom-Json
        if (-not $trayDeps.runtimeTarget.name.EndsWith('/win-' + $Architecture, [StringComparison]::Ordinal)) { throw 'Tray dependency RID mismatch' }
        foreach ($file in @('System.Windows.Forms.dll', 'coreclr.dll', 'Sikkerheit.Agent.Status.dll')) {
            if (-not (Test-Path (Join-Path $tray $file))) { throw 'Incomplete self-contained tray payload' }
        }
        if ((Get-AgentPeArchitecture (Join-Path $tray 'coreclr.dll')) -ne $Architecture) { throw 'Tray runtime architecture mismatch' }
    }
}
