// Only mounted into the disposable portal acceptance lab. No Microsoft calls or global job runner.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Reports;
using Sikkerheit.Host.Jobs;

try
{
    var config = new ConfigurationManager(); config.AddJsonFile("/etc/sikkerheit/appsettings.vps.json");
    PrivateMaterial.LoadConfiguration(config);
    if (config.GetValue<bool>("Jobs:Enabled") || config.GetValue<bool>("Jobs:SchedulerEnabled")) throw new InvalidOperationException("jobs_enabled");
    var orgId = Guid.Parse("01a16311-1796-750c-907d-f878392c5bb2");
    await using var source = NpgsqlDataSource.Create(config.GetConnectionString("Sikkerheit")!);
    var scopes = new DbScopes(source); var ct = CancellationToken.None;
    var files = new LocalFileStore(config["Storage:LocalDirectory"]!);
    if (args[0] == "sessions")
    {
        await using (var cleanup = source.CreateCommand("""
            delete from staff_session where entra_user_id in(select entra_user_id from staff_user where display_name like 'LOCAL ACCEPTANCE %');
            delete from staff_user where display_name like 'LOCAL ACCEPTANCE %';
            """)) await cleanup.ExecuteNonQueryAsync(ct);
        var sessions = new Dictionary<string, object>();
        foreach (var role in new[] { "Admin", "Technician", "Reader", "NoRole" })
        {
            var user = Guid.NewGuid(); var token = Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
            var csrf = Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
            var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
            var roles = role == "NoRole" ? Array.Empty<string>() : new[] { role };
            await using var command = source.CreateCommand("""
                insert into staff_user(entra_user_id,display_name,roles,created_at,last_sign_in_at,last_refresh_ok)
                  values(@user,@name,@directory_roles,now(),now(),true);
                insert into staff_session(id_hash,entra_user_id,roles,csrf_token,token_cache,created_at,last_seen_at,refresh_due_at,expires_at)
                  values(@hash,@user,@roles,@csrf,null,now(),now(),now()+interval '4 hours',now()+interval '4 hours');
                """);
            command.Parameters.AddWithValue("user", user); command.Parameters.AddWithValue("name", "LOCAL ACCEPTANCE " + role);
            command.Parameters.AddWithValue("roles", roles); command.Parameters.AddWithValue("hash", hash); command.Parameters.AddWithValue("csrf", csrf);
            command.Parameters.AddWithValue("directory_roles", role == "NoRole" ? new[] { "Reader" } : roles);
            await command.ExecuteNonQueryAsync(ct);
            sessions[role] = new { session = token, csrf, userId = user };
        }
        // Captured only into a private lab file; never echoed to chat or copied to the live service.
        Console.WriteLine(JsonSerializer.Serialize(sessions));
    }
    else if (args[0] == "generate")
    {
        var reportId = Guid.Parse(args[1]);
        JobLease lease;
        await using (var command = source.CreateCommand("""
            update job set state='running',lease_owner='local-portal-acceptance',lease_token=lease_token+1,lease_until=now()+interval '10 minutes'
            where type='report_generate' and organization_id=@org and input_id=@report and state='queued'
            returning id,lease_token,attempts
            """))
        {
            command.Parameters.AddWithValue("org", orgId); command.Parameters.AddWithValue("report", reportId.ToString());
            await using var reader = await command.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct)) throw new InvalidOperationException("one_queued_report_required");
            lease = new JobLease(reader.GetGuid(0), reader.GetInt64(1), "report_generate", orgId, reportId.ToString(), null,
                reader.GetInt32(2) + 1);
        }
        var handler = new ReportService(scopes, files, TimeProvider.System, NullLogger<ReportService>.Instance);
        await handler.ExecuteAsync(lease, ct);
        await using var scope = await scopes.OrganizationAsync(orgId, ct);
        await using var check = new NpgsqlCommand("select state,snapshot::text from report where organization_id=@org and id=@id", scope.Connection, scope.Transaction);
        check.Parameters.AddWithValue("org", orgId); check.Parameters.AddWithValue("id", reportId);
        await using var row = await check.ExecuteReaderAsync(ct);
        if (!await row.ReadAsync(ct) || row.GetString(0) != "ready") throw new InvalidOperationException("report_not_ready");
        using var snapshot = JsonDocument.Parse(row.GetString(1));
        Console.WriteLine(JsonSerializer.Serialize(new { reportReady = true, onlyOneReportHandlerExecuted = true,
            jobsEnabled = false, schedulerEnabled = false, isoWeek = snapshot.RootElement.GetProperty("isoWeek").GetString() }));
    }
    else if (args[0] == "preview")
    {
        await using var scope = await scopes.OrganizationAsync(orgId, ct);
        var organization = await OrganizationLifecycle.FindAsync(scope, false, ct) ?? throw new InvalidOperationException("organization_missing");
        // An explicitly simulated completed week: the real API must reject this period on 22 October.
        var report = new Report { Id = Guid.NewGuid(), OrganizationId = orgId, Language = "nb", Timezone = "Europe/Oslo",
            PeriodStart = DateTimeOffset.Parse("2026-10-18T22:00:00Z"), PeriodEnd = DateTimeOffset.Parse("2026-10-25T23:00:00Z"), Format = "html" };
        ReportSnapshot? snapshot = null;
        foreach (var language in new[] { "nb", "nn", "en" })
        {
            report.Language = language;
            var localized = await ReportBuilder.BuildAsync(scope, organization, report, report.PeriodEnd.AddHours(6), ct);
            snapshot ??= localized;
            if (ReportHtml.MissingTranslations(localized).Count != 0) throw new InvalidOperationException("missing_translation");
            await files.PutAsync("reports", "acceptance-preview/" + language + ".html", Encoding.UTF8.GetBytes(ReportHtml.Render(localized)), "text/html", ct);
        }
        Console.WriteLine(JsonSerializer.Serialize(new { localSimulation = true, genuineCompletedProductionReport = false,
            isoWeek = snapshot!.IsoWeek, policyVersions = snapshot.PolicyVersions, languages = new[] { "nb", "nn", "en" },
            coverage = snapshot.Coverage, observationsUsedOnlyLocally = true }, Sikkerheit.Host.Platform.ApiJson.Options));
    }
    else throw new InvalidOperationException("unknown_mode");
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(JsonSerializer.Serialize(new { failed = true, type = error.GetType().Name,
        code = System.Text.RegularExpressions.Regex.IsMatch(error.Message, "^[a-z_]+$") ? error.Message : "redacted",
        sqlState = (error as PostgresException)?.SqlState, constraint = (error as PostgresException)?.ConstraintName }));
    return 1;
}
