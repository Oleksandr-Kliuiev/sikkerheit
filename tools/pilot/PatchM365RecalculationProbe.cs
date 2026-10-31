// Diagnostic only: run on an isolated, disposable migrated database with no external network.
// It calls the candidate's saved-facts evaluator and emits aggregate counts, never customer data.
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Organizations;
using System.Text.Json;

public static class PatchM365RecalculationProbe
{
    public static void ValidateEndpoint(string connection)
    {
        var builder = new NpgsqlConnectionStringBuilder(connection);
        if (builder.Host != "patch-db" || builder.Username != "sikkerheit_app" ||
            !builder.Database!.StartsWith("patch_rehearsal_", StringComparison.Ordinal))
            throw new InvalidOperationException("Refusing a database outside the isolated rehearsal endpoint");
    }

    // The caller must isolate the database and validate its identity before calling this function.
    public static async Task<string> RunAsync(string connection, DateTimeOffset now, bool fullJob = false)
    {
await using var source = NpgsqlDataSource.Create(connection);
var scopes = new DbScopes(source);
var ct = CancellationToken.None;
List<Guid> organizations;
await using (var all = await scopes.ReadAllAsync(ct))
    organizations = (await OrganizationDirectory.ListAsync(all, ct)).Where(o => o.Status == "active").Select(o => o.Id).ToList();

async Task<(Dictionary<string, string> Assessments, Dictionary<string, string> Findings, int Events)> Snapshot(Guid org)
{
    await using var scope = await scopes.OrganizationAsync(org, ct);
    var assessments = await scope.Db.Assessments.AsNoTracking()
        .Where(a => (fullJob || a.CheckId.StartsWith("M365-")) && a.AssessmentScope == "current")
        .OrderByDescending(a => a.EvaluatedAt).ThenByDescending(a => a.Id).ToListAsync(ct);
    var findings = await scope.Db.Findings.AsNoTracking().Where(f => fullJob || f.CheckId.StartsWith("M365-")).ToListAsync(ct);
    var events = await scope.Db.FindingEvents.AsNoTracking().CountAsync(ct);
    return (assessments.GroupBy(a => (a.SubjectId, a.CheckId)).ToDictionary(g => $"{g.Key.SubjectId}/{g.Key.CheckId}",
            g => JsonSerializer.Serialize(new { g.First().ObservationId, g.First().AssessmentMode, g.First().Result,
                g.First().Severity, g.First().ReasonCode, g.First().SourcePolicyVersion, g.First().EvaluatedPolicyVersion })),
        findings.ToDictionary(f => f.Id.ToString(), f => JsonSerializer.Serialize(new { f.SubjectId, f.CheckId,
            f.TechnicalState, f.WorkflowState, f.AssessmentResult, f.Severity, f.Quality, f.AssigneeId, f.DueAt })), events);
}

int assessmentBefore = 0, assessmentAfter = 0, assessmentChanged = 0, assessmentAdded = 0, assessmentRemoved = 0;
int findingBefore = 0, findingAfter = 0, findingChanged = 0, findingAdded = 0, findingRemoved = 0, eventDelta = 0, subjectCount = 0;
int completedJobs = 0;
var changedChecks = new Dictionary<string, int>();
var changedFields = new Dictionary<string, int>();
foreach (var org in organizations)
{
    var before = await Snapshot(org);
    if (fullJob)
    {
        var id = Guid.NewGuid();
        await using (var platform = await scopes.PlatformAsync(ct))
        {
            await using var command = new NpgsqlCommand("""
                insert into job(id,type,organization_id,input_id,state,lease_token,lease_owner,lease_until,next_attempt_at,created_at)
                values (@id,'recalculate_policy',@org,@input,'running',1,'isolated-probe',@until,@now,@now)
                """, platform.Connection, platform.Transaction);
            command.Parameters.AddWithValue("id", id);
            command.Parameters.AddWithValue("org", org);
            command.Parameters.AddWithValue("input", "isolated-probe:" + id.ToString("N"));
            command.Parameters.AddWithValue("until", now.AddMinutes(15));
            command.Parameters.AddWithValue("now", now);
            await command.ExecuteNonQueryAsync(ct);
            await platform.CommitAsync(ct);
        }
        var handler = new RecalculatePolicyJob(scopes, new FixedClock(now), new ConfigurationBuilder().Build());
        await handler.ExecuteAsync(new JobLease(id, 1, "recalculate_policy", org, null, null), ct);
        await using var verify = await scopes.PlatformAsync(ct);
        await using var check = new NpgsqlCommand("select state from job where id=@id", verify.Connection, verify.Transaction);
        check.Parameters.AddWithValue("id", id);
        if ((string?)await check.ExecuteScalarAsync(ct) != "succeeded") throw new InvalidOperationException("Job did not complete");
        completedJobs++;
    }
    else
    {
    Guid after = Guid.Empty;
    while (true)
    {
        await using var scope = await scopes.OrganizationAsync(org, ct);
        var subjects = await scope.Db.Subjects.FromSqlInterpolated($"""
            select * from subject where organization_id = {org} and type = any({M365Evaluator.SubjectTypes})
            and retired_at is null and id > {after} order by id limit 200
            """).ToListAsync(ct);
        if (subjects.Count == 0) break;
        var policy = await Policies.CurrentAsync(scope, ct) ?? throw new InvalidOperationException("Missing policy");
        await M365Evaluator.RecalculateAsync(scope, subjects, policy, now, ct);
        await scope.CommitAsync(ct);
        subjectCount += subjects.Count;
        after = subjects[^1].Id;
    }
    }
    var result = await Snapshot(org);
    foreach (var (key, beforeValue) in before.Assessments)
    {
        if (!result.Assessments.TryGetValue(key, out var afterValue) || beforeValue == afterValue) continue;
        var checkId = key[(key.LastIndexOf('/') + 1)..];
        changedChecks[checkId] = changedChecks.GetValueOrDefault(checkId) + 1;
        using var previous = JsonDocument.Parse(beforeValue);
        using var current = JsonDocument.Parse(afterValue);
        foreach (var field in previous.RootElement.EnumerateObject())
            if (field.Value.GetRawText() != current.RootElement.GetProperty(field.Name).GetRawText())
                changedFields[field.Name] = changedFields.GetValueOrDefault(field.Name) + 1;
    }
    assessmentBefore += before.Assessments.Count; assessmentAfter += result.Assessments.Count;
    assessmentChanged += before.Assessments.Count(p => result.Assessments.TryGetValue(p.Key, out var v) && v != p.Value);
    assessmentAdded += result.Assessments.Keys.Except(before.Assessments.Keys).Count();
    assessmentRemoved += before.Assessments.Keys.Except(result.Assessments.Keys).Count();
    findingBefore += before.Findings.Count; findingAfter += result.Findings.Count;
    findingChanged += before.Findings.Count(p => result.Findings.TryGetValue(p.Key, out var v) && v != p.Value);
    findingAdded += result.Findings.Keys.Except(before.Findings.Keys).Count();
    findingRemoved += before.Findings.Keys.Except(result.Findings.Keys).Count();
    eventDelta += result.Events - before.Events;
}
return JsonSerializer.Serialize(new { activeOrganizations = organizations.Count, subjectCount, completedJobs, fullJob, changedChecks, changedFields,
    assessments = new { before = assessmentBefore, after = assessmentAfter, changed = assessmentChanged, added = assessmentAdded, removed = assessmentRemoved },
    findings = new { before = findingBefore, after = findingAfter, changed = findingChanged, added = findingAdded, removed = findingRemoved }, eventDelta });
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}

