#Requires -Version 5.1
#Requires -RunAsAdministrator
# Negative test on ARM64 only: an x64 agent must exit before initializing production data.
param([Parameter(Mandatory=$true)][string]$Archive, [Parameter(Mandatory=$true)][string]$Manifest)
$ErrorActionPreference = 'Stop'
if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE -ne 'ARM64') { throw 'ARM64 guest required' }
. (Join-Path $PSScriptRoot 'LabSsh.Common.ps1')
$output = Join-Path $PSScriptRoot ('x64-refusal-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8))
[void](New-Item -ItemType Directory -Path $output)
Set-LabAdminAcl $output -Directory
$payload = Join-Path $output 'payload'
Expand-Archive -LiteralPath $Archive -DestinationPath $payload
$manifestData = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
if ($manifestData.rid -ne 'win-x64') { throw 'Expected the x64 lab payload' }
foreach ($file in $manifestData.files) {
    # Manifest was created on the Mac for this lab; still reject traversal/absolute paths.
    if ($file.path -match '(^[/\\]|:|(^|[/\\])\.\.([/\\]|$))') { throw 'Unsafe manifest path' }
    $item = Join-Path $payload $file.path
    if ((Get-FileHash -LiteralPath $item -Algorithm SHA256).Hash.ToLowerInvariant() -ne $file.sha256) { throw "Payload hash mismatch: $($file.path)" }
}
$dataDirectory = 'C:\ProgramData\Sikkerheit\Agent'
$beforeDirectory = Test-Path -LiteralPath $dataDirectory
$beforeService = [bool](Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue)
$result = [ordered]@{startedAt=[DateTime]::UtcNow.ToString('o');nativeArchitecture='ARM64';payloadArchitecture='x64';passed=$false;exitCode=$null;dataDirectoryExistedBefore=$beforeDirectory;serviceExistedBefore=$beforeService}
try {
    # Process.Start retains the process handle for fast exits; PS 5.1 Start-Process can return a null ExitCode.
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = Join-Path $payload 'Sikkerheit.Agent.exe'
    $start.WorkingDirectory = $payload
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) { $process.Kill(); throw 'Emulated x64 agent did not refuse within 30 seconds' }
        $result.exitCode = $process.ExitCode
        Set-Content -LiteralPath (Join-Path $output 'stdout.log') -Value $stdout.GetAwaiter().GetResult() -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $output 'stderr.log') -Value $stderr.GetAwaiter().GetResult() -Encoding UTF8
    } finally { $process.Dispose() }
    $result.dataDirectoryExistsAfter = Test-Path -LiteralPath $dataDirectory
    $result.serviceExistsAfter = [bool](Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue)
    $errorText = Get-Content -LiteralPath (Join-Path $output 'stderr.log') -Raw
    if ($result.exitCode -ne 2 -or $errorText -notmatch 'Use the native agent build:') { throw 'Expected native-architecture refusal with exit 2' }
    if ($result.dataDirectoryExistsAfter -ne $beforeDirectory -or $result.serviceExistsAfter -ne $beforeService) { throw 'Unexpected production agent initialization' }
    $result.passed = $true
}
finally {
    $result.finishedAt = [DateTime]::UtcNow.ToString('o')
    $result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output 'result.json') -Encoding UTF8
}
[ordered]@{directory=$output;result=$result}|ConvertTo-Json -Depth 4
