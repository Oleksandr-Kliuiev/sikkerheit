#Requires -Version 5.1
<# Read-only proof for matching a new Atera device to its pending portal registration. Run as LocalSystem. #>
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') {
    throw 'system_windows_required'
}
$programFiles=if($env:ProgramW6432){$env:ProgramW6432}else{$env:ProgramFiles}
$agent=Join-Path $programFiles 'Sikkerheit\Agent\Sikkerheit.Agent.exe'
if(-not (Test-Path -LiteralPath $agent -PathType Leaf)){throw 'agent_not_installed'}
$dll=Join-Path (Split-Path $agent) 'Sikkerheit.Agent.dll'
if(-not (Test-Path -LiteralPath $dll -PathType Leaf) -or
    [version]([Diagnostics.FileVersionInfo]::GetVersionInfo($dll).FileVersion) -lt [version]'0.3.12.0'){
    throw 'registration_proof_requires_0_3_12'
}
$process=New-Object Diagnostics.ProcessStartInfo
$process.FileName=$agent
$process.Arguments='--registration-proof'
$process.UseShellExecute=$false
$process.CreateNoWindow=$true
$process.RedirectStandardOutput=$true
$process.RedirectStandardError=$true
foreach($name in @($process.EnvironmentVariables.Keys)){
    if($name -like 'SIKKERHEIT_*' -or $name -like 'DOTNET_*' -or $name -like 'CORECLR_*' -or $name -like 'COMPLUS_*'){
        $process.EnvironmentVariables.Remove($name)
    }
}
$child=[Diagnostics.Process]::Start($process)
try {
    $stdout=$child.StandardOutput.ReadToEndAsync()
    $stderr=$child.StandardError.ReadToEndAsync()
    if(-not $child.WaitForExit(15000)){
        & ($env:SystemRoot+'\System32\taskkill.exe') /PID $child.Id /T /F *> $null
        if(-not $child.WaitForExit(5000)){throw 'registration_proof_exit_unconfirmed'}
        throw 'registration_proof_timeout'
    }
    $output=$stdout.GetAwaiter().GetResult().Trim()
    if($child.ExitCode -ne 0 -or $output -notmatch '(?m)^verificationCode=[0-9a-f]{8}-[A-Za-z0-9_-]{16}$'){
        throw 'registration_proof_unavailable'
    }
    Write-Output $output
}
finally { $child.Dispose() }
