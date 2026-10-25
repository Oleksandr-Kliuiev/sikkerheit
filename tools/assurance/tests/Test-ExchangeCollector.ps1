$ErrorActionPreference = 'Stop'
$global:AssuranceTestTenant = [guid]::NewGuid()
$global:AssuranceIncompleteRule = $false
function Get-ConnectionInformation { [pscustomobject]@{ TenantID = $global:AssuranceTestTenant } }
function Get-TransportConfig { [pscustomobject]@{ SmtpClientAuthenticationDisabled = $true } }
function Get-AcceptedDomain { [pscustomobject]@{ DomainName = 'example.invalid' } }
function Get-EXOMailbox { param($ResultSize,$Properties)
    [pscustomobject]@{ ExternalDirectoryObjectId = '11111111-1111-4111-8111-111111111111';
        ForwardingSmtpAddress = 'external@outside.invalid'; ForwardingAddress = $null; PrimarySmtpAddress = 'private@example.invalid' }
}
function Get-InboxRule { param($Mailbox,[switch]$IncludeHidden)
    $row = @{ Enabled = $true; InError = $false; DeleteMessage = $true; MarkAsRead = $true;
        ForwardTo = @([pscustomobject]@{ Address = 'secret-destination@outside.invalid' }); RedirectTo = @(); ForwardAsAttachmentTo = @() }
    if ($global:AssuranceIncompleteRule) { $row.Remove('Enabled') }
    [pscustomobject]$row
}
function Get-CASMailbox { param($Identity) [pscustomobject]@{ SmtpClientAuthenticationDisabled = $null } }
function Get-Recipient { param($Identity) throw 'No lookup was expected.' }
function Get-DkimSigningConfig { param($Identity) [pscustomobject]@{ Enabled = $true;
    Selector1CNAME = 'selector1.example.invalid'; Selector2CNAME = 'selector2.example.invalid' } }
$org = [guid]::NewGuid()
$paths = @()
try {
    foreach ($incomplete in @($false,$true)) {
        $global:AssuranceIncompleteRule = $incomplete
        $path = Join-Path ([System.IO.Path]::GetTempPath()) ('assurance-mail-' + [guid]::NewGuid() + '.json')
        $paths += $path
        & "$PSScriptRoot/../Collect-ExchangeMail.ps1" -OrganizationId $org -TenantId $global:AssuranceTestTenant -OutputPath $path | Out-Null
        $text = Get-Content -LiteralPath $path -Raw
        $json = $text | ConvertFrom-Json
        if ($text -match 'private@|external@|secret-destination@') { throw 'Private email leaked into snapshot.' }
        if ($incomplete) {
            if ($null -ne $json.mailboxes[0].externalInboxRules) { throw 'Unknown rule state became a count.' }
        } else {
            if ($json.mailboxes[0].forwardingExternal -ne $true -or $json.mailboxes[0].externalInboxRules -ne 1 -or $json.mailboxes[0].suspiciousInboxRules -ne 1) { throw 'Forwarding/rules were not measured.' }
        }
        if ($null -ne $json.mailboxes[0].smtpAuthDisabled) { throw 'Inheritance was lost.' }
    }
    Write-Output 'Exchange collector synthetic checks passed (2 scenarios, no network).'
} finally { foreach ($path in $paths) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue } }
