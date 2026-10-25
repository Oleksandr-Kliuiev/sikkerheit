#Requires -Version 5.1
# Temporary SCM smoke in the disposable VM; SYSTEM only. No enrollment/key/network service setup.
param([Parameter(Mandatory=$true)][string]$PublishedAgent, [Parameter(Mandatory=$true)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'SYSTEM required' }
if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE -ne 'ARM64') { throw 'ARM64 required' }
if (Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue) { throw 'An agent service already exists; no changes made' }
$exe = Join-Path $PublishedAgent 'Sikkerheit.Agent.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Published agent missing' }
if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) { throw 'Protected output directory must already exist' }
$data = Join-Path $OutputDirectory 'data'
if (Test-Path -LiteralPath $data) { throw 'Fresh service data directory required' }
$result = [ordered]@{startedAt=[DateTime]::UtcNow.ToString('o');account='LocalSystem';passed=$false;cleanupRequested=$false}
$created = $false
function Read-AgentService { Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'" }
function Wait-AgentReady {
    $deadline = (Get-Date).AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 500
        $s = Read-AgentService
        if ($s.State -eq 'Stopped') { throw 'Agent service stopped unexpectedly; inspect the Windows event log' }
        $ready = $s.State -eq 'Running' -and (Test-Path (Join-Path $data 'agent.db')) -and (Test-Path (Join-Path $data 'installation.id'))
    } until ($ready -or (Get-Date) -gt $deadline)
    if (-not $ready) { throw 'Agent service did not initialize within 30 seconds' }
}
try {
    $service = New-Service -Name 'Sikkerheit.Agent' -BinaryPathName ('"' + $exe + '"') -StartupType Manual -DisplayName 'Sikkerheit Agent - temporary lab smoke'
    $created = $true
    $service.Dispose()
    $environment = @('SIKKERHEIT_Agent__ServerUrl=https://agent.invalid', ('SIKKERHEIT_Agent__DataDirectory=' + $data))
    [void](New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Sikkerheit.Agent' -Name Environment -PropertyType MultiString -Value $environment)
    Start-Service Sikkerheit.Agent
    Wait-AgentReady
    $s = Read-AgentService
    if ($s.StartName -ne 'LocalSystem') { throw 'Service account is not LocalSystem' }
    $result.serviceAccount = $s.StartName
    $owner = Invoke-CimMethod -InputObject (Get-CimInstance Win32_Process -Filter "ProcessId=$($s.ProcessId)") -MethodName GetOwnerSid
    if ($owner.Sid -ne 'S-1-5-18') { throw 'Agent process is not SYSTEM' }
    $acl = Get-Acl -LiteralPath $data
    $rules = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-18' -or
        $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -ne 'S-1-5-18' -or
        $rules[0].AccessControlType -ne 'Allow' -or $rules[0].FileSystemRights -ne 'FullControl') { throw 'Data ACL is not SYSTEM-only' }
    $result.dataAclSystemOnly = $true
    $listeners = @(Get-NetTCPConnection -State Listen -OwningProcess $s.ProcessId -ErrorAction SilentlyContinue)
    if ($listeners.Count) { throw 'Agent unexpectedly listens on TCP' }
    $result.tcpListeners = 0
    $children = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($s.ProcessId)")
    if ($children.Count) { throw 'Agent unexpectedly launched a child process' }
    $result.childProcessesAtSnapshot = 0
    $identityBefore = [string](Get-Content -LiteralPath (Join-Path $data 'installation.id') -Raw)
    $parsed = [Guid]::Empty
    if (-not [Guid]::TryParse($identityBefore.Trim(),[ref]$parsed)) { throw 'Invalid installation identifier' }
    Stop-Service Sikkerheit.Agent
    Start-Service Sikkerheit.Agent
    Wait-AgentReady
    $identityAfter = [string](Get-Content -LiteralPath (Join-Path $data 'installation.id') -Raw)
    if ($identityBefore -cne $identityAfter) { throw 'Installation identity changed across restart' }
    $result.identityPreservedAcrossServiceRestart = $true
    $result.databaseBytes = (Get-Item -LiteralPath (Join-Path $data 'agent.db')).Length
    if ($result.databaseBytes -le 0) { throw 'SQLite database is empty' }
    Stop-Service Sikkerheit.Agent
    if ((Read-AgentService).State -ne 'Stopped') { throw 'Service did not stop cleanly' }
    $result.cleanStop = $true
    $result.passed = $true
}
finally {
    if ($created) {
        Stop-Service Sikkerheit.Agent -ErrorAction SilentlyContinue
        & "$env:SystemRoot\System32\sc.exe" delete Sikkerheit.Agent | Out-Null
        $result.cleanupRequested = $LASTEXITCODE -eq 0
        if (-not $result.cleanupRequested) { $result.passed = $false }
    }
    $result.finishedAt = [DateTime]::UtcNow.ToString('o')
    $result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputDirectory 'result.json') -Encoding UTF8
}
if (-not $result.passed) { throw 'Service smoke failed; inspect result.json and worker.log' }
