#Requires -Version 5.1
# Builds MSI with supported Windows Installer APIs and makecab; no WiX, SDK or OSMF dependency.
# The project maintains the authoring code. Signing remains a separate release step.
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [Parameter(Mandatory)][string]$Manufacturer,
    [Parameter(Mandatory)][string]$ServerUrl,
    [ValidateSet('x64', 'arm64')][string]$Architecture = 'x64',
    [string]$Output,
    [switch]$PublishOnly,
    [switch]$PackageOnly,
    [switch]$IncludeTray
)
$ErrorActionPreference = 'Stop'
$origin = $null
if (-not [Uri]::TryCreate($ServerUrl, [UriKind]::Absolute, [ref]$origin) -or $origin.Scheme -ne 'https' -or
    $origin.UserInfo -or $origin.Query -or $origin.Fragment -or $origin.AbsolutePath -ne '/') {
    throw 'ServerUrl must be an HTTPS origin without credentials'
}
$ServerUrl = $origin.GetLeftPart([UriPartial]::Authority)
$project = Join-Path $PSScriptRoot '..\Sikkerheit.Agent\Sikkerheit.Agent.csproj'
$directory = Join-Path $PSScriptRoot ('out\' + $Architecture)
$publish = Join-Path $directory 'publish'
if (-not $Output) { $Output = Join-Path $directory 'Sikkerheit.Agent.msi' }
. (Join-Path $PSScriptRoot 'Test-Payload.ps1')
if ($PublishOnly -and $PackageOnly) { throw 'Choose PublishOnly or PackageOnly' }
if (-not $PackageOnly) {
    dotnet restore $project --locked-mode
    if ($LASTEXITCODE -ne 0) { throw 'Locked dependency restore failed' }
    # RID-specific publish restores must not rewrite the shared libraries' checked-in neutral lock files.
    # Seed private publish locks from the approved dependency graph, keeping existing version resolutions.
    foreach ($relative in @('..\Sikkerheit.Agent', '..\Sikkerheit.Agent.Collectors', '..\Sikkerheit.Agent.Status', '..\..\Sikkerheit.Contracts')) {
        $projectDirectory = Join-Path $PSScriptRoot $relative
        [void](New-Item -ItemType Directory -Path (Join-Path $projectDirectory 'obj') -Force)
        Copy-Item (Join-Path $projectDirectory 'packages.lock.json') (Join-Path $projectDirectory "obj\publish-$Architecture.packages.lock.json") -Force
    }
    if (Test-Path $publish) { Remove-Item $publish -Recurse -Force }
    dotnet publish $project -c Release -r ("win-" + $Architecture) --self-contained true -p:Version=$Version `
        "-p:NuGetLockFilePath=obj/publish-$Architecture.packages.lock.json" -p:RestoreLockedMode=false -o $publish
    if ($LASTEXITCODE -ne 0) { throw 'dotnet publish failed' }
    if ($IncludeTray) {
        $trayProject = Join-Path $PSScriptRoot '..\Sikkerheit.Agent.Tray\Sikkerheit.Agent.Tray.csproj'
        dotnet restore $trayProject --locked-mode
        if ($LASTEXITCODE -ne 0) { throw 'Locked tray restore failed' }
        dotnet publish $trayProject -c Release -r ("win-" + $Architecture) --self-contained true -p:Version=$Version `
            "-p:NuGetLockFilePath=obj/tray-publish-$Architecture.packages.lock.json" -p:RestoreLockedMode=false -o (Join-Path $publish 'Tray')
        if ($LASTEXITCODE -ne 0) { throw 'Tray publish failed' }
    }
}
if ($IncludeTray -and -not (Test-Path (Join-Path $publish 'Tray\Sikkerheit.Agent.Tray.exe'))) { throw 'Tray payload is missing' }
Assert-AgentPayload -Directory $publish -Architecture $Architecture
if ($PublishOnly) { Write-Output "published $publish"; exit 0 }
if (-not (Test-Path (Join-Path $publish 'Sikkerheit.Agent.exe'))) { throw 'Publish the agent before packaging' }
& (Join-Path $PSScriptRoot 'Native\Build-Msi.ps1') -Version $Version -Manufacturer $Manufacturer `
    -ServerUrl $ServerUrl -Architecture $Architecture -PublishDirectory $publish -Output $Output
& (Join-Path $PSScriptRoot 'Native\Test-Msi.ps1') -Path $Output -Architecture $Architecture -Version $Version
