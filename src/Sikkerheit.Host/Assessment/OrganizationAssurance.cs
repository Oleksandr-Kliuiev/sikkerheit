using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.Assessment;

public static class OrganizationAssurance
{
    public static readonly string[] CheckIds = [.. Enumerable.Range(4, 6).Select(n => $"SYS-{n:000}"), "SYS-011", "SYS-012"];

    /// <param name="standard">Under the standard policy (INV-352) a check whose source never delivered a fact for this organization is
    /// not assessed: it waits for its source instead of being unknown every week.</param>
    /// <param name="only">The checks this source writes; null is all of them. SYS-009 has its own source (MailDomainCheckJob).</param>
    public static async Task WriteAsync(DbScope scope, PolicyRevision policy, IReadOnlyDictionary<string, JsonObject?> facts,
        ContractSchemas schemas, DateTimeOffset now, string cause, CancellationToken ct, bool standard = false,
        IReadOnlyCollection<string>? only = null)
    {
        var written = only is null ? CheckIds : CheckIds.Where(only.Contains).ToArray();
        using var document = JsonDocument.Parse(policy.Configuration);
        var configuration = document.RootElement;
        if (!CheckIds.Any(id => configuration.GetProperty("checks").TryGetProperty(id, out _))) return;
        var org = scope.OrganizationId!.Value;
        if (standard)
        {
            var delivered = await scope.Db.Observations.AsNoTracking().Where(o => o.OrganizationId == org && o.Source == "server"
                && CheckIds.Contains(o.CheckId) && o.CollectionStatus == "collected").Select(o => o.CheckId).Distinct().ToListAsync(ct);
            var node = JsonNode.Parse(configuration.GetRawText())!;
            foreach (var id in written.Where(id => node["checks"]![id] is JsonObject && facts.GetValueOrDefault(id) is null && !delivered.Contains(id)))
                node["checks"]![id]!["assessmentMode"] = "informational";
            configuration = JsonSerializer.SerializeToElement(node);
        }
        var subject = await scope.Db.Subjects.SingleOrDefaultAsync(s => s.OrganizationId == org && s.Type == "organization", ct);
        if (subject is null)
        {
            subject = new Subject { OrganizationId = org, Id = Guid.CreateVersion7(), Type = "organization", Key = org.ToString(),
                FirstSeenAt = now, LastSeenAt = now };
            scope.Db.Subjects.Add(subject);
        }
        subject.LastSeenAt = now; subject.RetiredAt = null;
        subject.DisplayName = (await OrganizationLifecycle.FindAsync(scope, forUpdate: false, ct))?.Name;
        var findings = await scope.Db.Findings.Where(f => f.OrganizationId == org && f.SubjectId == subject.Id).ToListAsync(ct);
        var assessor = new Assessor(scope, policy, configuration, "current", cause, now, findings);
        foreach (var id in written.Where(id => configuration.GetProperty("checks").TryGetProperty(id, out _)))
        {
            var evidence = facts.GetValueOrDefault(id);
            var valid = evidence is not null && schemas.ValidateComponent(id.Replace("-", "", StringComparison.Ordinal) + "Evidence",
                JsonSerializer.SerializeToElement(evidence)).Count == 0;
            var observed = valid && id != "SYS-004" ? DateTimeOffset.Parse(evidence!["observedAt"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture) : now;
            if (observed > now) valid = false;
            var previousTime = await scope.Db.Observations.AsNoTracking().Where(o => o.OrganizationId == org && o.CheckId == id
                && o.Source == "server" && o.CollectionStatus == "collected").MaxAsync(o => (DateTimeOffset?)o.ObservedAt, ct);
            if (previousTime > observed) valid = false;
            var observation = new Observation { OrganizationId = org, Id = Guid.CreateVersion7(), SubjectId = subject.Id,
                CheckId = id, Source = "server", ObservedAt = observed, ReceivedAt = now, CollectionStatus = valid ? "collected" : "unavailable",
                Evidence = valid ? evidence!.ToJsonString() : null, ReasonCode = valid ? null : "partial_data" };
            scope.Db.Observations.Add(observation);
            var input = new RuleInput(id, subject.Key, observation.CollectionStatus, valid ? JsonSerializer.SerializeToElement(evidence) : null,
                observation.ReasonCode, now);
            assessor.Add(subject, id, RuleEngine.Evaluate(input, id, configuration), observation, observed, now, policy.Version);
        }
        await scope.Db.SaveChangesAsync(ct);
    }

    public static async Task RecalculateAsync(DbScope scope, PolicyRevision policy, ContractSchemas schemas, DateTimeOffset now, CancellationToken ct,
        bool standard = false)
    {
        var org = scope.OrganizationId!.Value;
        // A check is on while the policy has an entry for it: the open finding of one that lost its entry leaves the queue.
        using (var document = JsonDocument.Parse(policy.Configuration))
        {
            var checks = document.RootElement.GetProperty("checks");
            var removed = CheckIds.Where(id => !checks.TryGetProperty(id, out _)).ToArray();
            var machine = new FindingMachine(scope.Db, org, now);
            foreach (var finding in await scope.Db.Findings.Where(f => f.OrganizationId == org && removed.Contains(f.CheckId)).ToListAsync(ct))
                machine.PolicyRemoved(finding);
            await scope.Db.SaveChangesAsync(ct);
        }
        var facts = new Dictionary<string, JsonObject?>();
        foreach (var id in CheckIds)
        {
            var observation = await scope.Db.Observations.AsNoTracking().Where(o => o.OrganizationId == org && o.CheckId == id && o.Source == "server")
                .OrderByDescending(o => o.ReceivedAt).ThenByDescending(o => o.Id).FirstOrDefaultAsync(ct);
            facts[id] = observation?.CollectionStatus == "collected" ? JsonNode.Parse(observation.Evidence!)!.AsObject() : null;
        }
        await WriteAsync(scope, policy, facts, schemas, now, "policy_change", ct, standard);
    }
}

public sealed partial class OrganizationAssuranceWorker(DbScopes scopes, AssuranceOptions options, ContractSchemas schemas,
    TimeProvider clock, ILogger<OrganizationAssuranceWorker> logger, StandardPolicy? standardPolicy = null) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await RunOnceAsync(stoppingToken); }
            catch (Exception error) when (error is not OperationCanceledException)
            { logger.LogError("Organization assurance cycle failed ({Type})", error.GetType().Name); }
            await Task.Delay(TimeSpan.FromHours(1), clock, stoppingToken);
        }
    }

    public async Task RunOnceAsync(CancellationToken ct)
    {
        if (!options.Enabled) return;
        if (options.Customers.Count > 200 || options.Customers.Values.Where(c => c.AteraCustomerId is not null)
            .GroupBy(c => c.AteraCustomerId).Any(g => g.Count() != 1)) throw new InvalidOperationException("Assurance customer mappings must be unique");
        var uploads = await BackupUploads.OrganizationsAsync(scopes, ct);
        var organizations = options.Customers.Keys.Concat(uploads.Where(o => !options.Customers.ContainsKey(o))).ToList();
        foreach (var org in organizations)
        {
            var customer = options.Customers.GetValueOrDefault(org) ?? new AssuranceCustomerOptions();
            await using var scope = await scopes.OrganizationAsync(org, ct);
            if (await OrganizationLifecycle.FindAsync(scope, forUpdate: true, ct) is not { Status: "active" }) continue;
            var policy = await Policies.CurrentAsync(scope, ct);
            if (policy is null) continue;
            // The policy selects one writer. A failing API must not silently switch to a different inventory.
            var direct = AteraCoverageJob.CustomerOf(policy.Configuration) is not null;
            Dictionary<string, JsonObject?> facts;
            try { facts = await OrganizationAssuranceInputs.LoadAsync(scope, customer, schemas, clock.GetUtcNow(), ct, Declared(policy), includeFileInventory: !direct); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidOperationException
                or JsonException or FormatException or KeyNotFoundException)
            {
                logger.LogWarning("Organization assurance input unavailable ({Type})", error.GetType().Name);
                facts = [];
            }
            // SYS-009 comes from the tenant's domains and public DNS (MailDomainCheckJob), and SYS-004 from the Atera API
            // (AteraCoverageJob) once the policy names the Atera customer: not from these inputs.
            var ownSources = direct
                ? new[] { "SYS-009", "SYS-004" } : ["SYS-009"];
            await OrganizationAssurance.WriteAsync(scope, policy, facts, schemas, clock.GetUtcNow(), "source_change", ct, standardPolicy?.Enabled == true,
                only: OrganizationAssurance.CheckIds.Except(ownSources).ToArray());
            await scope.CommitAsync(ct);
        }
    }

    /// <summary>SYS-005 declaredWorkloads of the policy, if the check is in it.</summary>
    private static JsonElement? Declared(PolicyRevision policy)
    {
        using var document = JsonDocument.Parse(policy.Configuration);
        return document.RootElement.GetProperty("checks").TryGetProperty("SYS-005", out var check)
            && check.TryGetProperty("parameters", out var parameters) && parameters.TryGetProperty("declaredWorkloads", out var declared)
            ? declared.Clone() : null;
    }
}
