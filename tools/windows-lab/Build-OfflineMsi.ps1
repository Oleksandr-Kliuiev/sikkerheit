#Requires -Version 5.1
# Run from a verified, extracted candidate kit. No downloads, signing, registration or installation.
[CmdletBinding(DefaultParameterSetName='Build')]
param(
    [string]$Bundle,
    [Parameter(Mandatory, ParameterSetName='Build')][ValidateNotNullOrEmpty()][string]$Manufacturer,
    [Parameter(Mandatory, ParameterSetName='Check')][switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
# Windows PowerShell 5.1 can leave PSScriptRoot empty in a parameter default.
if (-not $PSBoundParameters.ContainsKey('Bundle')) { $Bundle = $PSScriptRoot }
$root = (Resolve-Path -LiteralPath $Bundle).Path
$installer = Join-Path $root 'src/Agent/Installer'
$hashes = @(Get-Content -LiteralPath (Join-Path $root 'SHA256SUMS'))

function Assert-KitFile([string]$Relative) {
    $lines = @($hashes | Where-Object { $_.EndsWith('  ' + $Relative, [StringComparison]::Ordinal) })
    if ($lines.Count -ne 1 -or $lines[0] -notmatch '^[0-9a-f]{64}  ' -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root $Relative)).Hash -ne $lines[0].Substring(0,64)) {
        throw "Missing or mismatched SHA-256 for $Relative"
    }
}

# Verify all inputs before loading a helper or creating either output tree.
Assert-KitFile 'candidate.json'
$candidate = Get-Content -Raw -LiteralPath (Join-Path $root 'candidate.json') | ConvertFrom-Json
$version = $candidate.version
if ($version -notmatch '^\d+\.\d+\.\d+$' -or $candidate.sourceCommit -notmatch '^[0-9a-f]{40}$') {
    throw 'Invalid candidate metadata'
}
foreach ($file in 'build.ps1','Test-Payload.ps1','Native/Build-Msi.ps1','Native/Database.ps1',
    'Native/Product.ps1','Native/Tables.ps1','Native/Test-Msi.ps1','Native/Tray.ps1') {
    Assert-KitFile "src/Agent/Installer/$file"
}
$architectures = @('x64','arm64')
foreach ($arch in $architectures) {
    Assert-KitFile "Sikkerheit.Agent-$version-win-$arch-publish.zip"
}
if (-not $CheckOnly) {
    if ($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSEdition -ne 'Desktop') {
        throw 'Use Windows PowerShell 5.1 to build the MSI files'
    }
    if ([string]::IsNullOrWhiteSpace($Manufacturer)) { throw 'Use the manufacturer of the current MSI' }
}

. (Join-Path $installer 'Test-Payload.ps1')
$output = if ($CheckOnly) {
    Join-Path ([IO.Path]::GetTempPath()) ('Sikkerheit-verify-' + [Guid]::NewGuid().ToString('N'))
} else { Join-Path $installer 'out' }
if (Test-Path -LiteralPath $output) { throw 'Use a fresh kit directory. Existing output will not be replaced.' }
[void](New-Item -ItemType Directory -Path $output)
try {
    foreach ($arch in $architectures) {
        $zip = Join-Path $root "Sikkerheit.Agent-$version-win-$arch-publish.zip"
        $folder = Join-Path $output $arch
        Expand-Archive -LiteralPath $zip -DestinationPath $folder
        $publish = Join-Path $folder 'publish'
        Assert-AgentPayload -Directory $publish -Architecture $arch
        foreach ($app in 'Sikkerheit.Agent','Sikkerheit.Agent.Tray') {
            $base = if ($app.EndsWith('.Tray')) { Join-Path $publish 'Tray' } else { $publish }
            $deps = Get-Content -LiteralPath (Join-Path $base "$app.deps.json") -Raw | ConvertFrom-Json
            if ("$app/$version" -cnotin $deps.libraries.PSObject.Properties.Name) {
                throw "Unexpected $app version in $arch"
            }
        }
        Write-Output "Verified $arch payload and tray $version"
    }
    if ($CheckOnly) { return }
    foreach ($arch in $architectures) {
        & (Join-Path $installer 'build.ps1') -PackageOnly -IncludeTray -Version $version -Manufacturer $Manufacturer `
            -Architecture $arch -ServerUrl $candidate.serverUrl
        $folder = Join-Path $output $arch
        $msi = Join-Path $folder 'Sikkerheit.Agent.msi'
        $build = Get-Content -LiteralPath ($msi + '.build.json') -Raw | ConvertFrom-Json
        $sha = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($build.builder -cne 'sikkerheit-native-msi-v1' -or $build.version -cne $version -or
            $build.architecture -cne $arch -or $build.serverUrl -cne $candidate.serverUrl -or $build.msiSha256 -cne $sha) {
            throw "Unexpected $arch MSI build metadata"
        }
        $publish = Join-Path $folder 'publish'
        $expected = @{}
        foreach ($file in Get-ChildItem -LiteralPath $publish -File -Recurse) {
            if ($file.Extension -ne '.pdb') { $expected[$file.FullName.Substring($publish.Length + 1)] = $file.FullName }
        }
        foreach ($entry in $build.files) {
            if (-not $expected.ContainsKey($entry.path) -or
                (Get-FileHash -LiteralPath $expected[$entry.path] -Algorithm SHA256).Hash -ne $entry.sha256) {
                throw "Unexpected payload in $arch build record"
            }
            $expected.Remove($entry.path)
        }
        if ($expected.Count) { throw "Incomplete $arch MSI build record" }
        Write-Output "$sha  $msi"
    }
} finally {
    if ($CheckOnly) { Remove-Item -LiteralPath $output -Recurse -Force }
}
