using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Assessment;

/// <summary>
/// Public DNS of a mail domain over DNS-over-HTTPS (cloudflare-dns.com): only TXT, CNAME and MX of names derived from the
/// customer's own verified domains, at most <see cref="QueryLimit"/> queries per run. Public data only; no credentials.
/// </summary>
public sealed partial class MailDomainResolver(HttpClient http)
{
    public const string HttpClientName = "doh";
    public const string Host = "cloudflare-dns.com";
    public const int QueryLimit = 300;

    private readonly Dictionary<(string, string), IReadOnlyList<string>?> _cache = [];
    private int _queries;

    /// <summary>The records of the name, empty when it does not exist; null when the answer could not be read.</summary>
    public async Task<IReadOnlyList<string>?> QueryAsync(string name, string type, CancellationToken ct)
    {
        if (_cache.TryGetValue((name, type), out var cached)) return cached;
        if (!NamePattern().IsMatch(name) || type is not ("TXT" or "CNAME" or "MX") || ++_queries > QueryLimit) return null;
        IReadOnlyList<string>? values = null;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"/dns-query?name={Uri.EscapeDataString(name)}&type={type}");
            request.Headers.Accept.ParseAdd("application/dns-json");
            using var response = await http.SendAsync(request, ct);
            if (response.StatusCode == HttpStatusCode.OK)
            {
                using var document = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
                var status = document.RootElement.TryGetProperty("Status", out var s) && s.ValueKind == JsonValueKind.Number ? s.GetInt32() : -1;
                if (status is 0 or 3)
                {
                    var code = type switch { "TXT" => 16, "CNAME" => 5, _ => 15 };
                    var list = new List<string>();
                    if (document.RootElement.TryGetProperty("Answer", out var answers) && answers.ValueKind == JsonValueKind.Array)
                        foreach (var answer in answers.EnumerateArray())
                        {
                            if (!answer.TryGetProperty("type", out var t) || t.GetInt32() != code) continue;
                            if (!string.Equals(answer.GetProperty("name").GetString()?.TrimEnd('.'), name, StringComparison.OrdinalIgnoreCase)) continue;
                            var data = answer.GetProperty("data").GetString() ?? "";
                            list.Add(type == "TXT" ? string.Concat(TxtChunk().Matches(data).Select(m => m.Groups[1].Value)) : data.TrimEnd('.').ToLowerInvariant());
                        }
                    values = list;
                }
            }
        }
        catch (Exception error) when (error is HttpRequestException or TaskCanceledException or JsonException or InvalidOperationException
            or KeyNotFoundException)
        {
            values = null;
        }
        _cache[(name, type)] = values;
        return values;
    }

    [GeneratedRegex("^[a-z0-9_.-]{1,253}$")]
    private static partial Regex NamePattern();

    [GeneratedRegex("\"((?:[^\"\\\\]|\\\\.)*)\"")]
    private static partial Regex TxtChunk();
}

/// <summary>SPF, DKIM and DMARC of one domain (SYS-009): pass, fail or unknown, never a guess.</summary>
public static class MailDomainRules
{
    /// <summary>
    /// One SPF record that ends with -all or ~all (the domain itself) and whose includes resolve; +all, all and ?all let anyone
    /// send. More than 10 includes, a loop or two records fail; ptr, macros and unreadable DNS are unknown.
    /// </summary>
    public static Task<string> SpfAsync(MailDomainResolver dns, string name, CancellationToken ct) => Spf(dns, name, true, [], [0], ct);

    private static async Task<string> Spf(MailDomainResolver dns, string name, bool top, HashSet<string> seen, int[] lookups, CancellationToken ct)
    {
        if (!seen.Add(name) || lookups[0] > 10) return "fail";
        var txt = await dns.QueryAsync(name, "TXT", ct);
        if (txt is null) return "unknown";
        var records = txt.Where(v => v.StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase)).ToList();
        if (records.Count != 1) return "fail";
        var terms = records[0].ToLowerInvariant().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var result = "pass";
        var terminal = false;
        for (var i = 1; i < terms.Length; i++)
        {
            var term = terms[i];
            if (term is "-all" or "~all" or "?all" or "+all" or "all")
            {
                if (i != terms.Length - 1 || term is "+all" or "all" || (top && term == "?all")) return "fail";
                terminal = true;
            }
            else if (term.StartsWith("include:", StringComparison.Ordinal) || term.StartsWith("redirect=", StringComparison.Ordinal))
            {
                lookups[0]++;
                var redirect = term.StartsWith("redirect=", StringComparison.Ordinal);
                var child = await Spf(dns, term[(redirect ? 9 : 8)..], redirect && top, seen, lookups, ct);
                if (child == "fail") return "fail";
                if (child == "unknown") result = "unknown";
                if (redirect) terminal = true;
            }
            else if (term.StartsWith("ptr", StringComparison.Ordinal) || term.Contains('%', StringComparison.Ordinal))
            {
                result = "unknown";
            }
        }
        return top && !terminal ? "fail" : result;
    }

    public static async Task<string> DmarcAsync(MailDomainResolver dns, string name, CancellationToken ct)
    {
        var txt = await dns.QueryAsync("_dmarc." + name, "TXT", ct);
        if (txt is null) return "unknown";
        var records = txt.Where(v => v.StartsWith("v=dmarc1", StringComparison.OrdinalIgnoreCase)).ToList();
        if (records.Count != 1) return "fail";
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in records[0].Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var at = part.IndexOf('=', StringComparison.Ordinal);
            if (at <= 0 || !fields.TryAdd(part[..at].Trim(), part[(at + 1)..].Trim())) return "unknown";
        }
        var policy = fields.GetValueOrDefault("p")?.ToLowerInvariant();
        return policy is "quarantine" or "reject" && fields.GetValueOrDefault("pct", "100") == "100" ? "pass" : "fail";
    }

    /// <summary>
    /// A domain without MX does not take part in mail and needs no DKIM. Otherwise Microsoft 365's selector1/selector2 (CNAME to
    /// the tenant's key) or a TXT key at selector1 must publish a key that is not revoked. DNS cannot show whether Exchange signs
    /// with it; that is the extended Microsoft 365 check.
    /// </summary>
    public static async Task<string> DkimAsync(MailDomainResolver dns, string name, CancellationToken ct)
    {
        var mx = await dns.QueryAsync(name, "MX", ct);
        if (mx is null) return "unknown";
        if (mx.Count == 0) return "pass";
        var anyKey = false;
        foreach (var selector in new[] { "selector1", "selector2" })
        {
            var host = $"{selector}._domainkey.{name}";
            var cname = await dns.QueryAsync(host, "CNAME", ct);
            if (cname is null) return "unknown";
            var target = cname.Count == 1 ? cname[0] : host;
            var txt = await dns.QueryAsync(target, "TXT", ct);
            if (txt is null) return "unknown";
            var key = txt.Select(v => v.Split(';', StringSplitOptions.TrimEntries).FirstOrDefault(p => p.StartsWith("p=", StringComparison.Ordinal)))
                .FirstOrDefault(p => p is not null);
            if (key is null) continue;
            if (key.Length <= 2) return "fail";
            anyKey = true;
        }
        return anyKey ? "pass" : "fail";
    }

    /// <summary>
    /// MTA-STS of a mail domain, a fact only (owner decision 2026-12-09: it does not change the SYS-009 result). Null for a domain
    /// without MX. No _mta-sts TXT with v=STSv1 is missing; a record whose policy cannot be fetched over HTTPS (public address,
    /// verified certificate, no redirect) or does not read as STSv1 with a mode is invalid; otherwise the policy's mode.
    /// </summary>
    public static async Task<string?> MtaStsAsync(MailDomainResolver dns, IExternalPublicHttps https, string name, CancellationToken ct)
    {
        var mx = await dns.QueryAsync(name, "MX", ct);
        if (mx is null) return "unknown";
        if (mx.Count == 0) return null;
        var txt = await dns.QueryAsync("_mta-sts." + name, "TXT", ct);
        if (txt is null) return "unknown";
        if (!txt.Any(v => v.StartsWith("v=STSv1", StringComparison.OrdinalIgnoreCase))) return "missing";
        try
        {
            var response = await https.SendAsync(ExternalHttpsRequest.Policy(name), ct);
            return response.Status == HttpStatusCode.OK ? PolicyMode(response.Body) ?? "invalid" : "invalid";
        }
        catch (Exception error) when (error is ExternalFetchException or ExternalValidationException)
        {
            return "invalid";
        }
    }

    /// <summary>The mode of an MTA-STS policy (RFC 8461 section 3.2): version STSv1 and one mode of enforce, testing or none.</summary>
    public static string? PolicyMode(byte[] body)
    {
        string text;
        try { text = new System.Text.UTF8Encoding(false, true).GetString(body); }
        catch (System.Text.DecoderFallbackException) { return null; }
        var fields = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in text.Split('\n'))
        {
            var trimmed = line.TrimEnd('\r');
            if (trimmed.Length == 0) continue;
            var at = trimmed.IndexOf(':', StringComparison.Ordinal);
            if (at <= 0) return null;
            var key = trimmed[..at].Trim();
            if (!fields.TryGetValue(key, out var values)) fields[key] = values = [];
            values.Add(trimmed[(at + 1)..].Trim());
        }
        if (fields.GetValueOrDefault("version") is not ["STSv1"]) return null;
        return fields.GetValueOrDefault("mode") is [var mode] && mode.ToLowerInvariant() is "enforce" or "testing" or "none"
            ? mode.ToLowerInvariant() : null;
    }

    /// <summary>SMTP TLS reporting (RFC 8460) of a mail domain, a fact only: null without MX, present with v=TLSRPTv1 and rua.</summary>
    public static async Task<string?> TlsRptAsync(MailDomainResolver dns, string name, CancellationToken ct)
    {
        var mx = await dns.QueryAsync(name, "MX", ct);
        if (mx is null) return "unknown";
        if (mx.Count == 0) return null;
        var txt = await dns.QueryAsync("_smtp._tls." + name, "TXT", ct);
        if (txt is null) return "unknown";
        return txt.Any(v => v.StartsWith("v=TLSRPTv1", StringComparison.OrdinalIgnoreCase)
            && v.Contains("rua=", StringComparison.OrdinalIgnoreCase)) ? "present" : "missing";
    }
}

/// <summary>
/// mail_domain_check (daily, organizations with an active Microsoft 365 connection; owner decision 2026-12-01): the verified
/// domains of the tenant from Graph, their SPF, DKIM and DMARC from public DNS (with MTA-STS and TLS reporting as facts only),
/// written as the SYS-009 fact of the organization.
/// No domain list in the policy and no file on the server is needed.
/// </summary>
public sealed class MailDomainCheckJob(DbScopes scopes, GraphClient graph, IHttpClientFactory http, ContractSchemas schemas,
    TimeProvider clock, ILogger<MailDomainCheckJob> logger, IExternalPublicHttps https, StandardPolicy? standardPolicy = null) : IJobHandler
{
    public string Type => "mail_domain_check";

    public const int DomainLimit = 50;

    public async Task ExecuteAsync(JobLease lease, CancellationToken ct)
    {
        var org = lease.OrganizationId!.Value;
        Guid tenant;
        await using (var start = await scopes.OrganizationAsync(org, ct))
        {
            if (!await lease.HoldAsync(start, ct)) throw new JobLeaseLostException();
            var connection = await TenantConnections.FindAsync(start, org, ct);
            if (connection is not { Status: "active", EntraTenantId: { } id })
            {
                await lease.CompleteAsync(start, ct);
                await start.CommitAsync(ct);
                return;
            }
            tenant = id;
            await start.CommitAsync(ct);
        }
        var names = new List<string>();
        var complete = true;
        try
        {
            var body = await graph.GetAsync(tenant, "v1.0/organization?$select=verifiedDomains", GraphLimit.Default, ct);
            foreach (var organization in body.GetProperty("value").EnumerateArray())
                foreach (var domain in organization.GetProperty("verifiedDomains").EnumerateArray())
                    if (domain.GetProperty("name").GetString()?.ToLowerInvariant() is { } name
                        && !name.EndsWith(".onmicrosoft.com", StringComparison.Ordinal) && !names.Contains(name))
                        names.Add(name);
        }
        catch (Exception error) when (error is HttpRequestException or JsonException or InvalidOperationException or KeyNotFoundException)
        {
            logger.LogWarning("Mail domain check: the verified domains could not be read ({Type})", error.GetType().Name);
            complete = false;
        }
        if (names.Count > DomainLimit) { names = names.Take(DomainLimit).ToList(); complete = false; }
        var dns = new MailDomainResolver(http.CreateClient(MailDomainResolver.HttpClientName));
        var domains = new JsonArray();
        foreach (var name in names)
        {
            domains.Add(new JsonObject
            {
                ["name"] = name,
                ["spf"] = await MailDomainRules.SpfAsync(dns, name, ct),
                ["dkim"] = await MailDomainRules.DkimAsync(dns, name, ct),
                ["dmarc"] = await MailDomainRules.DmarcAsync(dns, name, ct),
                ["mtaSts"] = await MailDomainRules.MtaStsAsync(dns, https, name, ct),
                ["tlsRpt"] = await MailDomainRules.TlsRptAsync(dns, name, ct),
            });
        }
        var now = clock.GetUtcNow();
        var evidence = new JsonObject
        {
            ["tenantId"] = tenant.ToString(), ["observedAt"] = UtcTimeConverter.Format(now),
            ["complete"] = complete && names.Count > 0, ["smtpAuthDisabled"] = null, ["mailboxes"] = new JsonArray(), ["domains"] = domains,
        };
        await using var scope = await scopes.OrganizationAsync(org, ct);
        if (!await lease.HoldAsync(scope, ct)) throw new JobLeaseLostException();
        if (await OrganizationLifecycle.FindAsync(scope, forUpdate: true, ct) is { Status: "active" } && await Policies.CurrentAsync(scope, ct) is { } policy)
        {
            await OrganizationAssurance.WriteAsync(scope, policy, new Dictionary<string, JsonObject?> { ["SYS-009"] = evidence }, schemas, now,
                "source_change", ct, standardPolicy?.Enabled == true, only: ["SYS-009"]);
        }
        await lease.CompleteAsync(scope, ct);
        await scope.CommitAsync(ct);
    }
}
