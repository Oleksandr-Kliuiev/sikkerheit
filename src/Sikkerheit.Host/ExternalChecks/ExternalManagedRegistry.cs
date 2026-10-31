using System.Text.Json;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalDnsApproval(string RunnerId, string ImageId, string ToolVersion, string ToolSha256,
    string RulesRevision, IReadOnlyList<string> Checks)
{
    public string Adapter { get; init; }="checkdmarc";
}

/// <summary>A server-owned immutable allowlist. Neither an operator profile nor candidate metadata is an approval.</summary>
public sealed class ExternalManagedRegistry
{
    internal int TransportSlots { get; init; }=2;
    private readonly ExternalDnsApproval[] approvals;
    public ExternalManagedRegistry(IEnumerable<ExternalDnsApproval> approved)
    {
        approvals = approved.Select(a => a with { Checks = Array.AsReadOnly(a.Checks.Order(StringComparer.Ordinal).ToArray()) }).ToArray();
        if (approvals.Length > 16) throw new ExternalValidationException("invalid_managed_registry");
        foreach (var a in approvals)
        {
            if (a.RunnerId.Length is < 1 or > 64 || a.RunnerId[0] is < 'a' or > 'z'
                || a.RunnerId.Any(c => c is not (>= 'a' and <= 'z') and not (>= '0' and <= '9') and not '_' and not '-' and not '.')
                || !a.ImageId.StartsWith("sha256:", StringComparison.Ordinal) || !ExternalNormalizerAuthentication.IsHash(a.ImageId[7..])
                || a.ToolVersion != (a.Adapter switch { "checkdmarc"=>"6.0.4","ssh-audit"=>"3.9.0","testssl"=>"3.2.4+sikkerheit.1","nuclei"=>ExternalNucleiProfile.Version,_=>"" })
                || a.Adapter is not ("checkdmarc" or "ssh-audit" or "testssl" or "nuclei") || !ExternalNormalizerAuthentication.IsHash(a.ToolSha256)
                || a.Adapter == "nuclei" && !ExternalNucleiProfile.Matches(a)
                || !a.RulesRevision.StartsWith("sha256:", StringComparison.Ordinal) || !ExternalNormalizerAuthentication.IsHash(a.RulesRevision[7..])
                || a.Checks.Count is < 1 or > 5 || a.Checks.Distinct(StringComparer.Ordinal).Count()!=a.Checks.Count
                || a.Checks.Any(c => !ExternalFacts.IsCheckAllowed(a.Adapter,c)))
                throw new ExternalValidationException("invalid_managed_registry");
        }
        if (approvals.Select(Hash).Distinct(StringComparer.Ordinal).Count()!=approvals.Length)
            throw new ExternalValidationException("invalid_managed_registry");
    }

    public ExternalDnsApproval Require(ExternalReportBinding binding)
    {
        var candidates = approvals.Where(a => a.Adapter==binding.Adapter && a.ToolVersion==binding.ToolVersion && a.ToolSha256==binding.ToolSha256
            && a.RulesRevision==binding.RulesRevision && a.Checks.SequenceEqual(binding.ExpectedChecks.Order(StringComparer.Ordinal))).ToArray();
        if (candidates.Length!=1) throw new ExternalValidationException("approval_removed");
        return candidates[0];
    }

    public IReadOnlyList<ExternalDnsApproval> List()=>Array.AsReadOnly(approvals);

    public static string Hash(ExternalDnsApproval approval) => ExternalNormalizerAuthentication.Hash(
        JsonSerializer.SerializeToUtf8Bytes(approval with { Checks = approval.Checks.Order(StringComparer.Ordinal).ToArray() }, ApiJson.Options));
}
