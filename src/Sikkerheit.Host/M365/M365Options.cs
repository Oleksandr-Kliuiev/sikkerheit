namespace Sikkerheit.Host.M365;

/// <summary>Configuration of the read-only multi-tenant Graph application (04 «Доступ к Microsoft 365»).</summary>
public sealed class M365Options
{
    /// <summary>Application (client) id of «Sikkerheit Graph Reader».</summary>
    public string? ClientId { get; set; }

    /// <summary>Tenant of the company itself: consent there needs allowCompanyTenant=true.</summary>
    public Guid? CompanyTenantId { get; set; }

    /// <summary>Public passive page that Microsoft returns the browser to after admin consent.</summary>
    public string? ConsentRedirectUri { get; set; }

    /// <summary>Key Vault with the non-exportable certificate key of the application.</summary>
    public string? KeyVaultUri { get; set; }

    public string? CertificateName { get; set; }

    public string? CertificateFile { get; set; }
    public string? CertificatePasswordFile { get; set; }

    public bool PerUserMfa { get; set; } = true;

    /// <summary>
    /// Conditional Access What If simulations for up to this many privileged users per collection (0 = off, at most 100).
    /// Two simulations per user (Exchange Online and SharePoint Online in a browser) through Policy.Read.All; the result only
    /// refines the M365-003 explanation and never changes its status.
    /// </summary>
    public int WhatIfPrivilegedUsers { get; set; }
    public bool IntuneEnabled { get; set; }
    public bool DefenderEndpointEnabled { get; set; }
    public bool SecureScoreEnabled { get; set; }
    public bool ApplicationGovernanceEnabled { get; set; }
}
