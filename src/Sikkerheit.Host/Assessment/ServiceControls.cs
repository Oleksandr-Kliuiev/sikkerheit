namespace Sikkerheit.Host.Assessment;

public sealed record ServiceSource(string Adapter, string Check);

/// <summary>Exact control/source and applicability map. A service UUID cannot be mistaken for a device or tenant.</summary>
public static class ServiceControls
{
    public static readonly IReadOnlyDictionary<string, ServiceSource> Sources = new Dictionary<string, ServiceSource>(StringComparer.Ordinal)
    {
        ["TLS-001"] = new("testssl", "certificate_chain"), ["TLS-002"] = new("testssl", "certificate_hostname"),
        ["TLS-003"] = new("testssl", "certificate_expiry"), ["TLS-004"] = new("testssl", "tls_protocols"),
        ["TLS-005"] = new("testssl", "tls_ciphers"), ["SSH-001"] = new("ssh-audit", "ssh_algorithms"),
        ["WEB-001"] = new("nuclei", "sikkerheit-directory-index"), ["WEB-002"] = new("nuclei", "sikkerheit-git-head"),
        ["WEB-003"] = new("nuclei", "sikkerheit-docker-catalog"),
    };

    public static bool IsControl(string id) => Sources.ContainsKey(id);
    public static bool Applies(string id, string? service) => Sources.GetValueOrDefault(id)?.Adapter switch
    {
        "testssl" => service is "https" or "tls" or "smtp_starttls" or "imap_starttls",
        "ssh-audit" => service == "ssh", "nuclei" => service is "http" or "https", _ => false,
    };

    internal static string[] Limitations(string control, string version, string toolSha256) => control switch
    {
        "WEB-001" or "WEB-002" or "WEB-003" => ["positive_only"],
        "TLS-005" when version is "3.2.4" or "3.2.4+sikkerheit.1" &&
            toolSha256 == "96033ee5ad7e0fa3fdb65962b67dd222c1f8c5dfb58ef92f7d5afc22c58c6f7b"
            => ["gost_engine_unsupported", "client_simulation_not_run"],
        _ => [],
    };
}
