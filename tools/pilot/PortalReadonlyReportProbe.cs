// Runs once against the deployed DLLs. No sessions, jobs, files or Microsoft requests are created.
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sikkerheit.Host.Access;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;

try
{
    var configuration = new ConfigurationManager();
    configuration.AddJsonFile("/etc/sikkerheit/appsettings.vps.json").AddEnvironmentVariables();
    PrivateMaterial.LoadConfiguration(configuration);
    var automation = ReportAutomationDto.From(configuration);
    if (automation.ProcessingEnabled || automation.ScheduledReportsEnabled) throw new InvalidOperationException("jobs_not_closed");
    var hostHash = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(typeof(ReportHtml).Assembly.Location)));
    if (hostHash != "ebf1dda5f766ebac47638128a1c6b58386cd0652426039901cbd32ea5cd3e152")
        throw new InvalidOperationException("wrong_host_assembly");
    var connection = new NpgsqlConnectionStringBuilder(configuration.GetConnectionString("Sikkerheit")!);
    connection.Options = ((connection.Options ?? "") + " -c default_transaction_read_only=on").Trim();
    await using var source = NpgsqlDataSource.Create(connection.ConnectionString);
    await using var scope = await new DbScopes(source).OrganizationAsync(Guid.Parse("01a16311-1796-750c-907d-f878392c5bb2"), CancellationToken.None);
    await using (var check = new NpgsqlCommand("show transaction_read_only", scope.Connection, scope.Transaction))
        if ((string?)await check.ExecuteScalarAsync() != "on") throw new InvalidOperationException("readonly_transaction_required");
    var organization = await OrganizationLifecycle.FindAsync(scope, false, CancellationToken.None)
        ?? throw new InvalidOperationException("organization_missing");
    var rendered = new Dictionary<string, string>();
    var report = new Report { Id = Guid.NewGuid(), OrganizationId = organization.Id, Language = "nb", Timezone = "Europe/Oslo",
        PeriodStart = DateTimeOffset.Parse("2026-10-18T22:00:00Z"), PeriodEnd = DateTimeOffset.Parse("2026-10-25T23:00:00Z"), Format = "html" };
    foreach (var language in new[] { "nb", "nn", "en" })
    {
        report.Language = language;
        var snapshot = await ReportBuilder.BuildAsync(scope, organization, report, report.PeriodEnd.AddHours(6), CancellationToken.None);
        if (snapshot.M365AssessmentDisabled != true || snapshot.InformationalChecks?.Count != 63 ||
            snapshot.Coverage.Compliance is not null || snapshot.Coverage.CoverageAt is not null ||
            snapshot.Coverage.Rows.Any(r => r.CheckId.StartsWith("M365-", StringComparison.Ordinal) && r.Result is not null))
            throw new InvalidOperationException("unexpected_assessment_state");
        if (ReportHtml.MissingTranslations(snapshot).Count != 0) throw new InvalidOperationException("missing_translation");
        var html = ReportHtml.Render(snapshot);
        if (Enumerable.Range(1,6).Any(n => !html.Contains("M365-00"+n, StringComparison.Ordinal)) ||
            html.Contains("<script", StringComparison.OrdinalIgnoreCase) || html.Contains("class=\"card good\"", StringComparison.Ordinal))
            throw new InvalidOperationException("report_render_failed");
        var marker = "LOCAL ACCEPTANCE SIMULATION: week 43 is not complete on 22 October. Generated date is simulated. NOT A PRODUCTION REPORT.";
        rendered[language] = html.Replace("<body>", "<body><aside style=\"padding:20px;background:#fff1c4;color:#332000;border:3px solid #be8d00;font-weight:bold\">"+marker+"</aside>", StringComparison.Ordinal);
    }
    Console.WriteLine(JsonSerializer.Serialize(new { readonlyTransaction = true, microsoftRequestsMade = false,
        productionReportCreated = false, reportJobsCreated = false, assessmentEnabled = false,
        jobsEnabled = false, schedulerEnabled = false, simulatedWeek = "2026-W43", savedExplanations = 63,
        individualChecks = 6, hostAssemblySha256 = hostHash, htmlByLanguage = rendered }, ApiJson.Options));
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(JsonSerializer.Serialize(new { failed = true, type = error.GetType().Name,
        code = System.Text.RegularExpressions.Regex.IsMatch(error.Message,"^[a-z_]+$") ? error.Message : "redacted",
        sqlState = (error as PostgresException)?.SqlState }));
    return 1;
}
