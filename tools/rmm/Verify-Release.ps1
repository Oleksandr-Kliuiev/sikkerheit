#Requires -Version 5.1
# The internal release gate runs on Windows; paid signing is optional. Never installs the candidate.
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [switch]$RequireAuthenticode,
    [string]$PublisherCommonName,
    [string]$PublisherOrganization,
    [ValidateSet('x64', 'arm64')][string]$Architecture = 'x64',
    [string]$Directory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if ($RequireAuthenticode -and (-not $PublisherCommonName -or -not $PublisherOrganization)) { throw 'Signed release requires publisher CN and O' }
if (-not $Directory) { $Directory = Join-Path $PSScriptRoot ('..\..\src\Agent\Installer\out\' + $Architecture) }
. (Join-Path $PSScriptRoot '..\..\src\Agent\Installer\Test-Payload.ps1')
Assert-AgentPayload -Directory (Join-Path $Directory 'publish') -Architecture $Architecture

# The standalone RMM uses the same DN rules: quoted/escaped commas, exactly one CN and one O, case-sensitive values.
function Read-Subject([string]$Subject) {
    $parts = New-Object System.Collections.Generic.List[string]
    $text = New-Object System.Text.StringBuilder
    $quoted = $false
    $escaped = $false
    foreach ($ch in $Subject.ToCharArray()) {
        if ($escaped) { [void]$text.Append($ch); $escaped = $false; continue }
        if ($ch -eq '\') { $escaped = $true; continue }
        if ($ch -eq '"') { $quoted = -not $quoted; continue }
        if ($ch -eq ',' -and -not $quoted) { $parts.Add($text.ToString()); [void]$text.Clear(); continue }
        [void]$text.Append($ch)
    }
    if ($quoted -or $escaped) { throw 'Invalid publisher subject' }
    $parts.Add($text.ToString())
    $pairs = @($parts | ForEach-Object {
        $at = $_.IndexOf('=')
        if ($at -gt 0) { [pscustomobject]@{ Name = $_.Substring(0, $at).Trim(); Value = $_.Substring($at + 1).Trim() } }
    })
    $cn = @($pairs | Where-Object { $_.Name -eq 'CN' })
    $org = @($pairs | Where-Object { $_.Name -eq 'O' })
    if ($cn.Count -ne 1 -or $org.Count -ne 1 -or $cn[0].Value -cne $PublisherCommonName -or $org[0].Value -cne $PublisherOrganization) {
        throw 'Unexpected release publisher'
    }
}

$msi = Join-Path $Directory 'Sikkerheit.Agent.msi'
$payload = @(Get-ChildItem (Join-Path $Directory 'publish') -File | Where-Object { $_.Name -like 'Sikkerheit*' -and $_.Extension -in '.exe', '.dll' })
if ($payload.Count -lt 3 -or -not (Test-Path $msi)) { throw 'Release files are missing' }
if ($RequireAuthenticode) {
    foreach ($file in @($msi) + @($payload.FullName)) {
        $signature = Get-AuthenticodeSignature -LiteralPath $file
        if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or $null -eq $signature.TimeStamperCertificate) {
            throw 'Release signature or timestamp is invalid'
        }
        Read-Subject $signature.SignerCertificate.Subject
    }
}
& (Join-Path $PSScriptRoot '..\..\src\Agent\Installer\Native\Test-Msi.ps1') -Path $msi -Architecture $Architecture -Version $Version
$build = Get-Content ($msi + '.build.json') -Raw | ConvertFrom-Json
if ($build.builder -ne 'sikkerheit-native-msi-v1' -or $build.architecture -ne $Architecture -or $build.version -ne $Version) { throw 'Native build provenance mismatch' }
# Signing changes the MSI hash. Without signing, the final MSI must equal the native build output.
if (-not $RequireAuthenticode -and (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLowerInvariant() -ne $build.msiSha256) { throw 'MSI build provenance mismatch' }
foreach ($entry in $build.files) {
    $full = [IO.Path]::GetFullPath((Join-Path (Join-Path $Directory 'publish') $entry.path))
    $root = [IO.Path]::GetFullPath((Join-Path $Directory 'publish')) + [IO.Path]::DirectorySeparatorChar
    if (-not $full.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or (Get-FileHash $full).Hash.ToLowerInvariant() -ne $entry.sha256) { throw 'Packaged payload provenance mismatch' }
}
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $installer.OpenDatabase((Resolve-Path $msi).Path, 0)
$view = $database.OpenView("SELECT Value FROM Property WHERE Property='ProductVersion'")
$view.Execute()
$record = $view.Fetch()
if ($record.StringData(1) -cne $Version) { throw 'MSI version does not match the approved candidate' }
$view.Close()
$template = [string]$database.SummaryInformation(0).Property(7)
if ($template.Split(';')[0].ToLowerInvariant() -ne $Architecture) { throw 'MSI architecture does not match the approved candidate' }
$dirty = @(git status --porcelain --untracked-files=normal -- src/Agent src/Sikkerheit.Contracts tools/rmm tools/release tools/windows-lab .github/workflows/agent-release.yml .github/workflows/agent-candidate.yml Directory.Build.props Directory.Packages.props global.json)
if ($LASTEXITCODE -ne 0 -or $dirty.Count) { throw 'Commit the verified release inputs before preparing a release candidate' }
$commit = git rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify the source commit' }
$manifest = [ordered]@{
    version = $Version
    architecture = $Architecture
    runtimeIdentifier = "win-$Architecture"
    distributionScope = 'internal'
    signaturePolicy = $(if ($RequireAuthenticode) { 'authenticode' } else { 'sha256' })
    sha256 = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLowerInvariant()
    publisherCommonName = $PublisherCommonName
    publisherOrganization = $PublisherOrganization
    builder = $build.builder
    unsignedMsiSha256 = $build.msiSha256
    sourceCommit = $commit
    createdAt = [DateTime]::UtcNow.ToString('o')
    status = 'candidate_requires_SP04_SP05_and_pilot_acceptance'
}
$manifest | ConvertTo-Json | Set-Content (Join-Path $Directory 'release.json') -Encoding UTF8
Write-Output 'Release provenance, payload, SHA-256, MSI version and architecture verified; candidate manifest created.'
