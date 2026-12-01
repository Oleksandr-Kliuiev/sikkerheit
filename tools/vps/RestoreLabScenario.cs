// Supplemental fixtures only in a second local database. No production S3 or Microsoft requests.
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;

static class RestoreLabScenario
{
    public static async Task<object> RunAsync(string connectionString)
    {
        var builder = new NpgsqlConnectionStringBuilder(connectionString) { Database = "sikkerheit_scenario" };
        await using var source = NpgsqlDataSource.Create(builder.ConnectionString);
        var scopes = new DbScopes(source);
        var ct = CancellationToken.None;
        var now = DateTimeOffset.UtcNow;
        var since = now.AddMinutes(-2);
        var company = Guid.Parse("01a16311-1796-750c-907d-f878392c5bb2");
        var orgs = new Dictionary<string, Guid>();
        foreach (var kind in new[] { "disable", "schedule", "cancel", "delete", "grace" })
        {
            var id = Guid.NewGuid(); orgs[kind] = id;
            await using var scope = await scopes.OrganizationAsync(id, ct);
            await using var cmd = new NpgsqlCommand("""
                insert into organization(id,name,timezone,report_language,status,deletion_due_at,created_at)
                values (@id,@name,'Europe/Oslo','nb',@status,@due,@now)
                """, scope.Connection, scope.Transaction);
            cmd.Parameters.AddWithValue("id", id); cmd.Parameters.AddWithValue("name", "LOCAL RESTORE FIXTURE " + kind);
            var scheduled = kind is "cancel" or "grace";
            cmd.Parameters.AddWithValue("status", scheduled ? "deletion_scheduled" : "active");
            cmd.Parameters.AddWithValue("due", NpgsqlTypes.NpgsqlDbType.TimestampTz, scheduled ? now.AddDays(1) : DBNull.Value);
            cmd.Parameters.AddWithValue("now", now);
            await cmd.ExecuteNonQueryAsync(ct); await scope.CommitAsync(ct);
        }
        await using (var platform = await scopes.PlatformAsync(ct))
        {
            await using var cmd = new NpgsqlCommand("""
                insert into job(id,type,organization_id,period_key,state,lease_owner,lease_token,lease_until,attempts,next_attempt_at,created_at)
                values(gen_random_uuid(),'retention_purge',@org,'local-restore-fixture','running','lost-worker',3,@until,1,@now,@now)
                """, platform.Connection, platform.Transaction);
            cmd.Parameters.AddWithValue("org", company); cmd.Parameters.AddWithValue("until", now.AddHours(1)); cmd.Parameters.AddWithValue("now", now);
            await cmd.ExecuteNonQueryAsync(ct); await platform.CommitAsync(ct);
        }
        var root = "/tmp/restore-scenario-" + Guid.NewGuid().ToString("N");
        var log = new FileSecurityLog(Path.Combine(root, "journal"));
        var files = new LocalFileStore(Path.Combine(root, "files"));
        var at = since.AddSeconds(1);
        foreach (var kind in new[] { "disable", "schedule", "cancel", "delete" })
        {
            var action = "organization." + (kind switch { "schedule" => "schedule_deletion", "cancel" => "cancel_deletion", _ => kind });
            await log.AppendAsync(new SecurityLogRecord(Guid.NewGuid(), action, orgs[kind], "organization", orgs[kind].ToString(),
                at, "local-restore-fixture", null, kind == "schedule" ? now.AddDays(1) : null), ct);
            at = at.AddSeconds(1);
        }
        await log.AppendAsync(new SecurityLogRecord(Guid.NewGuid(), "m365.disconnect", company, "tenant_connection", company.ToString(),
            at, "local-restore-fixture", null), ct);
        var orphan = company + "/2026-W43/" + Guid.NewGuid() + ".html";
        var deletedFile = orgs["delete"] + "/2026-W43/" + Guid.NewGuid() + ".html";
        await files.PutAsync("reports", orphan, "local orphan"u8.ToArray(), "text/html", ct);
        await files.PutAsync("reports", deletedFile, "local deleted org"u8.ToArray(), "text/html", ct);
        var replay = new RestoreReplay(scopes, log, files, TimeProvider.System, NullLogger<RestoreReplay>.Instance);
        var first = await replay.RunAsync(new RestoreOptions(since, Drill: false), ct);
        Console.Error.WriteLine(System.Text.Json.JsonSerializer.Serialize(new { localFixtureDiagnostics = true,
            first.Verification, first.RecordsRead, outcomes = first.Records.Select(x => x.Outcome), first.LeasesReset,
            orphanFiles = first.OrphanFiles.Count, weeklyReports = first.WeeklyReportsMarked.Count }));
        if (!first.Verification.Passed || first.RecordsRead != 5 || first.Records.Any(x => x.Outcome != "applied")
            || first.LeasesReset != 1 || first.OrphanFiles.Count != 1 || !first.OrphanFiles[0].Moved
            || first.WeeklyReportsMarked.Count != 1) throw new InvalidOperationException("first_scenario_replay");
        async Task<string?> Status(Guid id)
        {
            await using var scope = await scopes.OrganizationAsync(id, ct);
            await using var cmd = new NpgsqlCommand("select status from organization where id=@id", scope.Connection, scope.Transaction);
            cmd.Parameters.AddWithValue("id", id); return await cmd.ExecuteScalarAsync(ct) as string;
        }
        if (await Status(orgs["disable"]) != "disabled" || await Status(orgs["cancel"]) != "disabled"
            || await Status(orgs["schedule"]) != "deletion_scheduled" || await Status(orgs["delete"]) is not null)
            throw new InvalidOperationException("scenario_lifecycle");
        if (await files.GetAsync("reports", deletedFile, ct) is not null
            || await files.GetAsync("reports", orphan, ct) is not null
            || await files.GetAsync("reports", "restore-orphans/" + orphan, ct) is null)
            throw new InvalidOperationException("scenario_files");
        if (!first.DeletionsPostponed.Any(x => x.OrganizationId == orgs["grace"] && x.To >= now.AddDays(7)))
            throw new InvalidOperationException("scenario_deletion_grace");
        var second = await replay.RunAsync(new RestoreOptions(since, Drill: false), ct);
        if (!second.Verification.Passed || second.Records.Any(x => x.Outcome is not ("already_applied" or "already_satisfied"))
            || second.LeasesReset != 0 || second.OrphanFiles.Count != 0 || second.PolicyEpochs.Any(x => !x.AlreadyAdvanced)
            || second.PolicyEpochs.Any(x => first.PolicyEpochs.Single(y => y.OrganizationId == x.OrganizationId).NextVersion != x.NextVersion))
            throw new InvalidOperationException("scenario_idempotence");
        return new { separateLocalDatabase = true, syntheticRecords = true, recordsRead = first.RecordsRead,
            appliedActions = first.Records.Select(x => x.Action), verificationPassed = true, idempotencePassed = true,
            disconnectedLocalConnection = true, deletionGraceDays = 7, crashedLeaseReset = true,
            orphanQuarantined = true, deletedOrganizationFileRemoved = true, weeklyPeriodMarked = true,
            policyEpochAdvancedOnce = true, productionS3Writes = false, microsoftRequests = false };
    }
}
