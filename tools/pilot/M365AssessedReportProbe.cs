// Read-only current-week report slice against exact deployed assemblies; never creates a ready weekly report.
using System.Security.Cryptography;
using System.Text.Json;
using Npgsql;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;

try
{
    string Hash(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));
    if (Hash(typeof(ReportHtml).Assembly.Location) != args[0]
        || Hash(typeof(Sikkerheit.Contracts.Catalog).Assembly.Location) != args[1])
        throw new InvalidOperationException("exact_live_assemblies_required");
    var connection = new NpgsqlConnectionStringBuilder(PrivateMaterial.ReadText("/probe/connection"));
    connection.Options = ((connection.Options ?? "") + " -c default_transaction_read_only=on").Trim();
    await using var source = NpgsqlDataSource.Create(connection.ConnectionString);
    var org = Guid.Parse("01a16311-1796-750c-907d-f878392c5bb2");
    await using var scope = await new DbScopes(source).OrganizationReadSnapshotAsync(org, CancellationToken.None);
    await using (var check = new NpgsqlCommand("show transaction_read_only", scope.Connection, scope.Transaction))
        if ((string?)await check.ExecuteScalarAsync() != "on") throw new InvalidOperationException("readonly_required");
    var organization = await OrganizationLifecycle.FindAsync(scope, false, CancellationToken.None)
        ?? throw new InvalidOperationException("organization_missing");
    var policy = await Policies.CurrentAsync(scope, CancellationToken.None);
    if (policy?.Version != 4) throw new InvalidOperationException("approved_policy_required");
    var now = DateTimeOffset.UtcNow;
    using var configuration = JsonDocument.Parse(policy.Configuration);
    var impact = PolicyImpact.Calculate(await SavedFacts.ReadAsync(scope, CancellationToken.None),
        configuration.RootElement, configuration.RootElement, policy.Version, new([], null), now);
    if (impact.Pairs != 69 || impact.After.Unknown != 1 || impact.StalePairs != 0
        || impact.Transitions.Any(t => t.CheckId == "M365-002" && t.After == "unknown"))
        throw new InvalidOperationException("unexpected_preview_applicability");
    var start = DateTimeOffset.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture);
    if (start >= now) throw new InvalidOperationException("draft_period_invalid");
    var html = new Dictionary<string, string>(); var csv = new Dictionary<string, string>();
    ReportSnapshot? first = null;
    foreach (var language in new[] { "nb", "nn", "en" })
    {
        var report = new Report { Id = Guid.NewGuid(), OrganizationId = org, Language = language,
            Timezone = organization.Timezone, PeriodStart = start, PeriodEnd = now, Format = "html" };
        var snapshot = await ReportBuilder.BuildAsync(scope, organization, report, now, CancellationToken.None);
        var graph = snapshot.Coverage.Rows.Where(r => r.CheckId.StartsWith("M365-", StringComparison.Ordinal)).ToArray();
        if (snapshot.M365AssessmentDisabled != false || !snapshot.PolicyVersions.Contains(4)
            || snapshot.OpenAtEnd.Count != 8 || graph.Length != 63
            || graph.Count(r => r.Result == "unknown") != 1 || graph.Count(r => r.Result == "fail") != 8
            || snapshot.InformationalChecks?.Any(i => i.CheckId.StartsWith("M365-", StringComparison.Ordinal)) == true
            || ReportHtml.MissingTranslations(snapshot).Count != 0)
            throw new InvalidOperationException("unexpected_assessed_report");
        var marker = "AUDIT DRAFT: current-week slice, not a completed weekly report. Read-only verification; no report was saved.";
        html[language] = ReportHtml.Render(snapshot).Replace("<body>",
            "<body><aside style=\"padding:16px;border:2px solid #945b00;background:#fff3d6\">" + marker + "</aside>", StringComparison.Ordinal);
        csv[language] = Convert.ToBase64String(ReportCsv.Render(snapshot));
        first ??= snapshot;
    }
    Console.WriteLine(JsonSerializer.Serialize(new { readonlyTransaction = true, graphRequests = false,
        reportCreated = false, genuineCompletedWeeklyReport = false, policyVersion = 4,
        periodStart = start, periodEnd = now, languages = new[] { "nb", "nn", "en" },
        preview = impact, snapshot = first, htmlByLanguage = html, csvBase64ByLanguage = csv }, ApiJson.Options));
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(JsonSerializer.Serialize(new { failed = true, type = error.GetType().Name,
        code = System.Text.RegularExpressions.Regex.IsMatch(error.Message, "^[a-z_]+$") ? error.Message : "redacted",
        sqlState = (error as PostgresException)?.SqlState }));
    return 1;
}
