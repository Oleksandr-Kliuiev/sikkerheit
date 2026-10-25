<# Read-only Exchange metadata exporter. Requires an existing, single connection to the expected tenant.
No module installation, connection, grants, mailbox writes or message reads are performed by this script. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$OrganizationId,
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][string]$OutputPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputPath) { throw 'Output already exists; choose a new draft.' }
foreach ($command in @('Get-ConnectionInformation','Get-EXOMailbox','Get-InboxRule','Get-CASMailbox',
    'Get-TransportConfig','Get-AcceptedDomain','Get-DkimSigningConfig','Get-Recipient')) {
    if (-not (Get-Command $command -ErrorAction SilentlyContinue)) { throw "Required read command is unavailable: $command" }
}
$connections = @(Get-ConnectionInformation)
if ($connections.Count -ne 1 -or [guid]$connections[0].TenantID -ne $TenantId) { throw 'Connect only to the expected Exchange tenant first.' }
function Property($Object, [string]$Name) {
    if ($null -eq $Object) { return $null }
    $item = $Object.PSObject.Properties[$Name]
    if ($null -eq $item) { return $null }
    return $item.Value
}
function Boolean($Value) { if ($Value -is [bool]) { return $Value }; return $null }
$domains = @(Get-AcceptedDomain | ForEach-Object { ([string]$_.DomainName).ToLowerInvariant() })
if ($domains.Count -gt 100) { throw 'Domain limit exceeded.' }
function External($Value) {
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $false }
    $address = [string]$Value -replace '^(?i)smtp:', ''
    try { $domain = ([System.Net.Mail.MailAddress]::new($address)).Host.ToLowerInvariant() }
    catch { return $null }
    return $domain -notin $domains
}
$complete = $true
$organizationSmtp = Boolean (Property (Get-TransportConfig) 'SmtpClientAuthenticationDisabled')
$mailboxes = @(Get-EXOMailbox -ResultSize Unlimited -Properties ExternalDirectoryObjectId,ForwardingAddress,ForwardingSmtpAddress)
if ($mailboxes.Count -gt 2000) { throw 'Mailbox limit exceeded.' }
$rows = @()
foreach ($mailbox in $mailboxes) {
    $id = [guid]::Empty
    if (-not [guid]::TryParse([string](Property $mailbox 'ExternalDirectoryObjectId'), [ref]$id) -or $id -eq [guid]::Empty) {
        $complete = $false; continue
    }
    $forwarding = $null; $externalRules = $null; $hiddenRules = $null; $smtp = $null
    try {
        foreach ($field in @('ForwardingSmtpAddress','ForwardingAddress')) {
            if ($null -eq $mailbox.PSObject.Properties[$field]) { throw 'Missing forwarding property.' }
        }
        $forwarding = External (Property $mailbox 'ForwardingSmtpAddress')
        $target = Property $mailbox 'ForwardingAddress'
        if ($null -ne $target -and -not [string]::IsNullOrWhiteSpace([string]$target)) {
            $recipient = Get-Recipient -Identity $target
            $destination = Property $recipient 'ExternalEmailAddress'
            if ([string]::IsNullOrWhiteSpace([string]$destination)) { $destination = Property $recipient 'PrimarySmtpAddress' }
            $other = if ([string]::IsNullOrWhiteSpace([string]$destination)) { $null } else { External $destination }
            if ($other -eq $true) { $forwarding = $true }
            elseif ($null -eq $other) { $forwarding = $null }
        }
        $rules = @(Get-InboxRule -Mailbox $mailbox.PrimarySmtpAddress -IncludeHidden)
        if ($rules.Count -gt 500) { throw 'Inbox rule limit exceeded.' }
        $externalRules = 0; $hiddenRules = 0
        foreach ($rule in $rules) {
            foreach ($field in @('Enabled','InError','DeleteMessage','MarkAsRead')) {
                if ($null -eq $rule.PSObject.Properties[$field]) { throw 'Missing rule state property.' }
            }
            $enabled = Boolean (Property $rule 'Enabled')
            if ($null -eq $enabled) { $externalRules = $null; $hiddenRules = $null; break }
            if ($enabled -eq $false) { continue }
            if ((Boolean (Property $rule 'InError')) -eq $true) { $externalRules = $null; $hiddenRules = $null; break }
            $external = $false; $unknown = $false
            foreach ($kind in @('ForwardTo','RedirectTo','ForwardAsAttachmentTo')) {
                if ($null -eq $rule.PSObject.Properties[$kind]) { throw 'Missing rule action property.' }
                foreach ($destination in @(Property $rule $kind)) {
                    if ($null -eq $destination) { continue }
                    $address = Property $destination 'Address'
                    if ($null -eq $address) { $address = [string]$destination }
                    $state = External $address
                    if ($state -eq $true) { $external = $true }; if ($null -eq $state) { $unknown = $true }
                }
            }
            if ($unknown) { $externalRules = $null }
            elseif ($external -and $null -ne $externalRules) { $externalRules++ }
            if ((Boolean (Property $rule 'DeleteMessage')) -eq $true -and (Boolean (Property $rule 'MarkAsRead')) -eq $true) { $hiddenRules++ }
        }
        $cas = Get-CASMailbox -Identity $mailbox.PrimarySmtpAddress
        if ($null -eq $cas.PSObject.Properties['SmtpClientAuthenticationDisabled']) { throw 'Missing SMTP property.' }
        $smtp = Boolean (Property $cas 'SmtpClientAuthenticationDisabled')
    } catch { $complete = $false; $forwarding = $null; $externalRules = $null; $hiddenRules = $null; $smtp = $null }
    $rows += @{ id = $id.ToString('D'); forwardingExternal = $forwarding; externalInboxRules = $externalRules;
        suspiciousInboxRules = $hiddenRules; smtpAuthDisabled = $smtp }
}
$dns = @()
foreach ($domain in $domains) {
    $enabled = $null; $selectors = @()
    try {
        $config = Get-DkimSigningConfig -Identity $domain
        $enabled = Boolean (Property $config 'Enabled')
        foreach ($name in @('Selector1CNAME','Selector2CNAME')) {
            $target = Property $config $name
            if (-not [string]::IsNullOrWhiteSpace([string]$target)) { $selectors += ([string]$target).ToLowerInvariant().TrimEnd('.') }
        }
    } catch { $enabled = $null }
    $dns += @{ name = $domain; dkimEnabled = $enabled; selectors = $selectors }
}
$document = @{ schemaVersion = 'exchange-mail-readonly-v1'; organizationId = $OrganizationId.ToString('D');
    tenantId = $TenantId.ToString('D'); observedAt = [DateTimeOffset]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.ffffff'Z'");
    complete = $complete; smtpAuthDisabled = $organizationSmtp; mailboxes = $rows; domains = $dns }
# No display names, SMTP addresses, rule names/conditions, subjects or message content are exported.
$fullPath = [System.IO.Path]::GetFullPath($OutputPath)
$fileOptions = [System.IO.FileStreamOptions]::new()
$fileOptions.Mode = [System.IO.FileMode]::CreateNew
$fileOptions.Access = [System.IO.FileAccess]::Write
if (-not $IsWindows) { $fileOptions.UnixCreateMode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite }
$stream = [System.IO.File]::Open($fullPath, $fileOptions)
try {
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes(($document | ConvertTo-Json -Depth 12))
    $stream.Write($bytes, 0, $bytes.Length)
} finally { $stream.Dispose() }
Write-Output 'Read-only mail metadata draft created. DNS checks and server import are separate steps.'
