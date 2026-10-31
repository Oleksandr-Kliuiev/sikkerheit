using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalDnsCollected(byte[] Report, int DnsRequests, int PolicyRequests, int Normalizations,
    string ResolverIdentity);

/// <summary>Adaptive snapshot collection. Every external effect requires a current authorization and a budget reserve.</summary>
public sealed class ExternalDnsCoordinator(IExternalDnsNormalizer normalizer, IExternalDnsNetwork network, TimeProvider clock)
{
    public const int MaximumDnsRequests = 256;
    public const int MaximumRounds = 32;
    public static readonly TimeSpan Deadline = TimeSpan.FromSeconds(90);

    public async Task<ExternalDnsCollected> CollectAsync(ExternalReportBinding binding, string domain,
        IExternalDnsAuthority authority, CancellationToken ct)
    {
        ExternalReports.ValidateBinding(binding);
        if (binding.Adapter != "checkdmarc" || binding.ToolVersion != "6.0.4"
            || ExternalTarget.Create("domain", domain, null, null).Host != domain)
            throw new ExternalValidationException("invalid_dns_profile");
        var started = clock.GetUtcNow(); var remaining = binding.ScopeExpiresAt - started;
        if (started < binding.EarliestStartedAt || remaining <= TimeSpan.Zero) throw new ExternalValidationException("scope_inactive");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(remaining < Deadline ? remaining : Deadline);
        var token = deadline.Token;
        var snapshots = new List<ExternalDnsSnapshot>(); var seen = new HashSet<ExternalDnsQuestion>();
        ExternalMtaPolicySnapshot? policy = null; var policyRequests = 0;
        for (var round = 1; round <= MaximumRounds; round++)
        {
            await ActiveAsync(binding, authority, token);
            await authority.ReserveAsync("normalize", "round:" + round, token);
            var input = new ExternalDnsWorkerInput(domain, binding.ExpectedChecks, Array.AsReadOnly(snapshots.ToArray()), policy);
            if (JsonSerializer.SerializeToUtf8Bytes(input, ApiJson.Options).Length > ExternalReports.MaximumBytes)
                throw new ExternalValidationException("dns_snapshot_limit");
            var reply = ExternalDnsWorkerReply.Parse(await normalizer.NormalizeAsync(input, token), binding.ExpectedChecks);
            if (reply.NeedsPolicy && !binding.ExpectedChecks.Contains("mta_sts", StringComparer.Ordinal))
                throw new ExternalValidationException("invalid_worker_reply");
            if (!reply.NeedsInput)
            {
                await ActiveAsync(binding, authority, token);
                return new(reply.Report(binding, started, clock.GetUtcNow()), snapshots.Count, policyRequests, round,
                    ExternalDnsNetwork.ResolverIdentity);
            }
            foreach (var query in reply.Questions)
            {
                if (seen.Count >= MaximumDnsRequests || !seen.Add(query)) throw new ExternalValidationException("dns_budget_or_progress");
                await ActiveAsync(binding, authority, token);
                await authority.ReserveAsync("dns", Hash(query.Name + "\n" + query.Type), token);
                var snapshot = await network.QueryAsync(query, token);
                if (snapshot.Name != query.Name || snapshot.Type != query.Type) throw new ExternalValidationException("dns_snapshot_binding");
                snapshots.Add(snapshot);
            }
            if (reply.NeedsPolicy)
            {
                if (policy is not null || ++policyRequests > 1) throw new ExternalValidationException("dns_budget_or_progress");
                await ActiveAsync(binding, authority, token);
                await authority.ReserveAsync("policy", Hash(domain), token);
                policy = await network.PolicyAsync(domain, token);
            }
        }
        throw new ExternalValidationException("dns_round_limit");
    }

    private async Task ActiveAsync(ExternalReportBinding binding, IExternalDnsAuthority authority, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (clock.GetUtcNow() >= binding.ScopeExpiresAt) throw new ExternalValidationException("scope_inactive");
        await authority.AssertActiveAsync(ct);
    }

    private static string Hash(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
