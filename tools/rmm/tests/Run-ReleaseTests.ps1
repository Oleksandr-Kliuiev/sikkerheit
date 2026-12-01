#Requires -Version 5.1
# Exercise the actual release verifier on synthetic files. Only Windows COM, payload PE validation and git are faked.
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
class ReleaseTestRecord { [string] StringData([int]$index) { return '0.3.3' } }
class ReleaseTestView {
    [void] Execute() {}
    [ReleaseTestRecord] Fetch() { return [ReleaseTestRecord]::new() }
    [void] Close() {}
}
class ReleaseTestSummary { [string] Property([int]$index) { return 'x64;1033' } }
class ReleaseTestDatabase {
    [ReleaseTestView] OpenView([string]$query) { return [ReleaseTestView]::new() }
    [ReleaseTestSummary] SummaryInformation([int]$updateCount) { return [ReleaseTestSummary]::new() }
}
class ReleaseTestInstaller {
    [ReleaseTestDatabase] OpenDatabase([string]$path, [int]$mode) { return [ReleaseTestDatabase]::new() }
}
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'Verify-Release.ps1'
$root = Join-Path ([IO.Path]::GetTempPath()) ('sikkerheit-release-tests-' + [Guid]::NewGuid().ToString('N'))
$verifier = Join-Path $root 'tools/rmm/Verify-Release.ps1'
$installer = Join-Path $root 'src/Agent/Installer'
$directory = Join-Path $root 'candidate'
$passed = 0; $failed = 0
function Assert-ReleaseTest([bool]$condition, [string]$message) { if (-not $condition) { throw $message } }
function Run-ReleaseCase([hashtable]$changes) {
    [void](New-Item -ItemType Directory -Path (Join-Path $directory 'publish') -Force)
    $msi = Join-Path $directory 'Sikkerheit.Agent.msi'
    Set-Content $msi 'synthetic native MSI'
    $entries = @('Sikkerheit.Agent.exe','Sikkerheit.Contracts.dll','Sikkerheit.Agent.Collectors.dll') | ForEach-Object {
        $path = Join-Path (Join-Path $directory 'publish') $_
        Set-Content $path ('synthetic ' + $_)
        @{path=$_;sha256=(Get-FileHash $path).Hash.ToLowerInvariant()}
    }
    $build = @{builder='sikkerheit-native-msi-v1';architecture='x64';version='0.3.3';msiSha256=(Get-FileHash $msi).Hash.ToLowerInvariant();files=@($entries)}
    $build | ConvertTo-Json -Depth 4 | Set-Content ($msi+'.build.json')
    Remove-Item (Join-Path $directory 'release.json') -Force -ErrorAction SilentlyContinue
    if ($changes.ContainsKey('MsiChanged')) { Add-Content $msi 'changed' }
    if ($changes.ContainsKey('PayloadChanged')) { Add-Content (Join-Path $directory 'publish/Sikkerheit.Agent.exe') 'changed' }
    $fake = @{SignatureReads=0;Status='NotSigned';Subject='CN=Sikkerheit Test, O=Sikkerheit Test AS';Dirty=$false;MsiChecked=$false;PayloadChecked=$false}
    foreach ($key in @('Status','Subject','Dirty')) { if ($changes.ContainsKey($key)) { $fake[$key]=$changes[$key] } }
    $parameters = @{Version='0.3.3';Architecture='x64';Directory=$directory}
    if ($changes.ContainsKey('Signed')) {
        $parameters.RequireAuthenticode=$true
        $parameters.PublisherCommonName='Sikkerheit Test'; $parameters.PublisherOrganization='Sikkerheit Test AS'
    }
    if ($changes.ContainsKey('MissingPublisher')) { $parameters.Remove('PublisherOrganization') }
    $reply = & {
        function Get-AuthenticodeSignature([string]$LiteralPath) {
            $fake.SignatureReads++
            [pscustomobject]@{Status=$fake.Status;SignerCertificate=[pscustomobject]@{Subject=$fake.Subject};TimeStamperCertificate=[pscustomobject]@{}}
        }
        function New-Object {
            param([Parameter(Position=0)][string]$TypeName,[string]$ComObject)
            if ($ComObject -eq 'WindowsInstaller.Installer') { return [ReleaseTestInstaller]::new() }
            Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName
        }
        function git {
            param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments)
            $global:LASTEXITCODE=0
            if ($Arguments[0] -eq 'status') { if ($fake.Dirty) { ' M src/Agent/changed.cs' } }
            elseif ($Arguments[0] -eq 'rev-parse') { 'a'*40 }
            else { throw 'Unexpected git command' }
        }
        try { & $verifier @parameters | Out-Null; @{Error=$null} }
        catch { @{Error=$_.Exception.Message} }
    }
    $reply.Fake=$fake
    if (-not $reply.Error) { $reply.Manifest=Get-Content (Join-Path $directory 'release.json') -Raw | ConvertFrom-Json }
    return $reply
}
try {
    [void](New-Item -ItemType Directory -Path (Split-Path $verifier), (Join-Path $installer 'Native') -Force)
    Copy-Item $source $verifier
    Set-Content (Join-Path $installer 'Test-Payload.ps1') 'function Assert-AgentPayload { param($Directory,$Architecture) $fake.PayloadChecked=$true }'
    Set-Content (Join-Path $installer 'Native/Test-Msi.ps1') 'param($Path,$Architecture,$Version) $fake.MsiChecked=$true'
    $cases = @{
        'internal_unsigned' = @{}
        'signed_optional' = @{Signed=$true;Status='Valid'}
        'signed_unsigned_refused' = @{Signed=$true;Error='signature or timestamp'}
        'signed_foreign_publisher' = @{Signed=$true;Status='Valid';Subject='CN=Other, O=Other';Error='publisher'}
        'signed_missing_publisher' = @{Signed=$true;MissingPublisher=$true;Error='publisher CN and O'}
        'msi_provenance' = @{MsiChanged=$true;Error='MSI build provenance'}
        'payload_provenance' = @{PayloadChanged=$true;Error='payload provenance'}
        'uncommitted_inputs' = @{Dirty=$true;Error='Commit the verified'}
    }
    foreach ($name in $cases.Keys) {
        try {
            $result = Run-ReleaseCase $cases[$name]
            if ($cases[$name].ContainsKey('Error')) {
                Assert-ReleaseTest ($result.Error -match $cases[$name].Error) "Expected refusal, got: $($result.Error)"
            } else {
                Assert-ReleaseTest (-not $result.Error) "Unexpected refusal: $($result.Error)"
                $signed=$cases[$name].ContainsKey('Signed')
                $policy=if($signed){'authenticode'}else{'sha256'}
                Assert-ReleaseTest ($result.Manifest.signaturePolicy -eq $policy -and $result.Manifest.distributionScope -eq 'internal') 'Incorrect release policy'
                Assert-ReleaseTest ($result.Manifest.sha256 -eq (Get-FileHash (Join-Path $directory 'Sikkerheit.Agent.msi')).Hash.ToLowerInvariant()) 'Incorrect manifest hash'
                Assert-ReleaseTest ($result.Fake.SignatureReads -eq $(if($signed){4}else{0})) 'Unexpected signature queries'
                Assert-ReleaseTest ($result.Fake.MsiChecked -and $result.Fake.PayloadChecked) 'MSI/payload validation omitted'
            }
            $passed++; Write-Output "PASS release.$name"
        } catch { $failed++; Write-Output "FAIL release.${name}: $($_.Exception.Message)" }
    }
} finally { Remove-Item $root -Recurse -Force }
Write-Output "SUMMARY passed=$passed failed=$failed"
exit ([int]($failed -gt 0))
