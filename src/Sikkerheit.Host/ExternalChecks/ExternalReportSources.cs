using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalReportExecution(string RunnerId, string ImageId, string ApprovalSha256, string State,
    DateTimeOffset? StartedAt, DateTimeOffset? DeadlineAt, DateTimeOffset? FinishedAt, string? ReasonCode,
    int DnsRequests, int PolicyRequests, int Normalizations, JsonElement? Manifest);

public sealed record ExternalReportAuthorization(Guid AssetId, int AssetRevision, Guid ProfileId, int ProfileRevision,
    string Adapter, string ToolVersion, string ToolSha256, string RulesRevision, IReadOnlyList<string> ExpectedChecks,
    DateTimeOffset AuthorizedFrom, DateTimeOffset ExpiresAt);

public sealed record ExternalReportSource(Guid RunId, Guid ScopeId, int ScopeRevision, string ExecutionMode,
    string RunState, DateTimeOffset CreatedAt, DateTimeOffset? StartedAt, DateTimeOffset? CompletedAt,
    DateTimeOffset? ReceivedAt, string? SourceKind, string? ReportSha256, ExternalReportExecution? Execution,
    string? ReportSchemaVersion = null, string? Adapter = null, ExternalReportAuthorization? Authorization = null);

/// <summary>Historical owner read model. Revocation does not rewrite a received result's provenance.</summary>
public static class ExternalReportSources
{
    public static async Task<IReadOnlyDictionary<Guid, ExternalReportSource>> ReadAsync(DbScope scope,
        IReadOnlyCollection<Guid> runIds, CancellationToken ct)
    {
        if (runIds.Count > 20000) throw new ExternalValidationException("report_source_limit");
        if (runIds.Count == 0) return new Dictionary<Guid, ExternalReportSource>();
        await using var command = new NpgsqlCommand("""
            select r.id,r.scope_id,r.scope_revision,r.execution_mode,r.state,r.created_at,r.report->>'startedAt',
                r.completed_at,r.received_at,r.source_kind,r.report_sha256,e.runner_id,e.image_id,e.approval_sha256,
                e.state,e.started_at,e.deadline_at,e.finished_at,e.reason_code,e.dns_requests,e.policy_requests,
                e.normalizations,e.manifest::text,r.report->>'schemaVersion',r.report->>'adapter',
                s.asset_id,s.asset_revision,s.profile_id,s.profile_revision,p.adapter,p.tool_version,p.tool_sha256,
                p.rules_revision,p.checks::text,s.authorized_from,s.expires_at
            from external_run r left join external_execution e on e.organization_id=r.organization_id and e.run_id=r.id
            join external_scope s on s.organization_id=r.organization_id and s.id=r.scope_id and s.revision=r.scope_revision
            join external_profile p on p.organization_id=s.organization_id and p.id=s.profile_id and p.revision=s.profile_revision
            where r.organization_id=@org and r.id=any(@ids) order by r.id
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        command.Parameters.AddWithValue("ids", runIds.Distinct().ToArray());
        var rows = new Dictionary<Guid, ExternalReportSource>();
        await using var r = await command.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            var execution = r.IsDBNull(11) ? null : new ExternalReportExecution(r.GetString(11), r.GetString(12),
                r.GetString(13), r.GetString(14), Time(15), Time(16), Time(17), Text(18), r.GetInt32(19),
                r.GetInt32(20), r.GetInt32(21), PublicManifest(Text(22)));
            DateTimeOffset? started = Text(6) is { } raw ? DateTimeOffset.Parse(raw, System.Globalization.CultureInfo.InvariantCulture) : null;
            var row = new ExternalReportSource(r.GetGuid(0), r.GetGuid(1), r.GetInt32(2), r.GetString(3), r.GetString(4),
                r.GetFieldValue<DateTimeOffset>(5), started, Time(7), Time(8), Text(9), Text(10), execution, Text(23), Text(24),
                new(r.GetGuid(25), r.GetInt32(26), r.GetGuid(27), r.GetInt32(28), r.GetString(29), r.GetString(30),
                    r.GetString(31), r.GetString(32), JsonSerializer.Deserialize<string[]>(r.GetString(33))!,
                    r.GetFieldValue<DateTimeOffset>(34), r.GetFieldValue<DateTimeOffset>(35)));
            rows.Add(row.RunId, row);
        }
        return rows;
        string? Text(int index) => r.IsDBNull(index) ? null : r.GetString(index);
        DateTimeOffset? Time(int index) => r.IsDBNull(index) ? null : r.GetFieldValue<DateTimeOffset>(index);
    }

    // Receipts are authenticated at intake. The report keeps their digests, never HMAC signatures or lease tokens.
    internal static JsonElement? PublicManifest(string? manifest)
    {
        if (manifest is null) return null;
        using var source = JsonDocument.Parse(manifest);
        var root = source.RootElement; var result = new JsonObject();
        foreach (var key in new[] { "schemaVersion", "executionBinding", "runnerId", "imageId", "approvalSha256", "jobId",
                     "digest", "dnsRequests", "policyRequests", "normalizations" })
            if (root.TryGetProperty(key, out var value)) result[key] = JsonNode.Parse(value.GetRawText());
        var receipts = new JsonArray();
        if (root.TryGetProperty("receipts", out var list)) foreach (var receipt in list.EnumerateArray())
        {
            var row = new JsonObject();
            foreach (var key in new[] { "requestId", "requestSha256", "outputSha256", "imageId", "executionBinding", "executionMode" })
                if (receipt.TryGetProperty(key, out var value)) row[key] = JsonNode.Parse(value.GetRawText());
            receipts.Add(row);
        }
        result["receipts"] = receipts;
        return JsonSerializer.SerializeToElement(result);
    }
}
