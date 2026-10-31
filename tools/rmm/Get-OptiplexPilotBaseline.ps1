#Requires -Version 5.1
<# Read-only baseline for the explicitly selected OPTIPLEX7040. No network, install, service control or secret reads. #>
[CmdletBinding()]
param()
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ine 'OPTIPLEX7040') {
    [ordered]@{schemaVersion=1;status='refused';reason='unexpected_computer';readOnly=$true} | ConvertTo-Json -Compress
    exit 2
}
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($identity.User.Value -ne 'S-1-5-18') {
        [ordered]@{schemaVersion=1;status='refused';reason='system_required';readOnly=$true} | ConvertTo-Json -Compress
        exit 3
    }
    $os = Get-CimInstance Win32_OperatingSystem
    $services = @(Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'")
    $products = [Collections.Generic.List[object]]::new()
    $registryComplete = $true
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        try {
            foreach ($key in @(Get-ChildItem -LiteralPath $root -ErrorAction Stop)) {
                try {
                    $item = Get-ItemProperty -LiteralPath $key.PSPath -Name 'DisplayName' -ErrorAction Stop
                    if ($item.PSObject.Properties['DisplayName'] -and $item.DisplayName -eq 'Sikkerheit Agent') {
                        $version = $null
                        try { $version = [string](Get-ItemPropertyValue -LiteralPath $key.PSPath -Name 'DisplayVersion' -ErrorAction Stop) }
                        catch { $registryComplete = $false }
                        $products.Add([ordered]@{productCode=$key.PSChildName;version=$version})
                    }
                } catch { $registryComplete = $false }
            }
        } catch { $registryComplete = $false }
    }
    $installDir = Join-Path $env:ProgramFiles 'Sikkerheit\Agent'
    $files = [ordered]@{}
    foreach ($name in @('Sikkerheit.Agent.exe','Sikkerheit.Agent.dll','Sikkerheit.Agent.Collectors.dll','Sikkerheit.Agent.Status.dll','Sikkerheit.Contracts.dll')) {
        $path = Join-Path $installDir $name
        try {
            if (Test-Path -LiteralPath $path -PathType Leaf) { $files[$name] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
            else { $files[$name] = $null }
        } catch { $files[$name] = $null }
    }
    $service = $null
    if ($services.Count -eq 1) {
        $entry = $services[0]
        $expectedExe = Join-Path $installDir 'Sikkerheit.Agent.exe'
        $command = [string]$entry.PathName
        # Never emit the command line or proxy value: they may contain sensitive data.
        $service = [ordered]@{state=[string]$entry.State;startMode=[string]$entry.StartMode;account=[string]$entry.StartName;
            standardExecutablePath=($command.StartsWith('"' + $expectedExe + '"', [StringComparison]::OrdinalIgnoreCase));
            proxyArgumentPresent=($command -match '(?i)(?:^|\s|\")--Agent:Proxy=');effectiveProxy='not_checked'}
    }
    $arch = [Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITEW6432')
    if (-not $arch) { $arch = [Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITECTURE') }
    [ordered]@{schemaVersion=1;status='observed';readOnly=$true;computer='OPTIPLEX7040';utc=[DateTime]::UtcNow.ToString('o');
        operatingSystem=[ordered]@{build=[string]$os.BuildNumber;productType=[int]$os.ProductType;architecture=$arch};
        serviceCount=$services.Count;service=$service;productRegistryComplete=$registryComplete;products=@($products.ToArray());
        standardInstallFileSha256=$files;dataContentsRead=$false;keyContentsRead=$false;
        installationApproved=$false;rollbackVerified=$false} | ConvertTo-Json -Depth 6 -Compress
} catch {
    # Exception text may include a path or command line; output a fixed failure only.
    [ordered]@{schemaVersion=1;status='unavailable';reason='baseline_read_failed';readOnly=$true} | ConvertTo-Json -Compress
    exit 4
}
