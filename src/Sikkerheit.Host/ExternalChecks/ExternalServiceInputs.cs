using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalServiceInput(Guid RunId, string SourceBinding, DateTimeOffset ObservedAt,
    DateTimeOffset ReceivedAt, JsonElement Evidence);

/// <summary>Latest terminal attempt per adapter/check. Late older receipts cannot restore an earlier successful state.</summary>
public static class ExternalServiceInputs
{
    public static async Task<IReadOnlyDictionary<string, string>> KindsAsync(DbScope scope, CancellationToken ct, IReadOnlyCollection<string> subjectKeys)
    {
        if (subjectKeys.Count == 0) return new Dictionary<string, string>();
        if (subjectKeys.Count > 20000) throw new ExternalValidationException("asset_limit_exceeded");
        await using var command = new NpgsqlCommand("""
            select id,service from external_asset where organization_id=@org and kind='service' and id::text=any(@keys) order by id
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        command.Parameters.AddWithValue("keys", subjectKeys.ToArray());
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) result.Add(reader.GetGuid(0).ToString("D"), reader.GetString(1));
        return result;
    }

    public static async Task<IReadOnlyList<Guid>> ActiveAssetsAsync(DbScope scope, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select id from external_asset where organization_id=@org and kind='service' and status='active' order by id limit 2001
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        var result = new List<Guid>(); await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) result.Add(reader.GetGuid(0));
        if (result.Count > 2000) throw new ExternalValidationException("asset_limit_exceeded");
        return result;
    }

    public static async Task<IReadOnlyDictionary<string, ExternalServiceInput>> ReadAsync(DbScope scope, Guid assetId, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select distinct on (p.adapter,c.check_id) p.adapter,c.check_id,r.id,r.scope_id,r.scope_revision,r.created_at,r.state,
                r.completed_at,r.received_at,r.source_kind,r.report::text,s.asset_revision,s.profile_id,s.profile_revision,
                p.tool_version,p.tool_sha256,p.rules_revision,x.manifest::text
            from external_scope s join external_profile p on p.organization_id=s.organization_id and p.id=s.profile_id and p.revision=s.profile_revision
            join external_run r on r.organization_id=s.organization_id and r.scope_id=s.id and r.scope_revision=s.revision
            left join external_execution x on x.organization_id=r.organization_id and x.run_id=r.id
            cross join lateral jsonb_array_elements_text(p.checks) as c(check_id)
            where s.organization_id=@org and s.asset_id=@asset and
                ((p.adapter='testssl' and c.check_id in ('certificate_chain','certificate_hostname','certificate_expiry','tls_protocols','tls_ciphers'))
                  or (p.adapter='ssh-audit' and c.check_id='ssh_algorithms')
                  or (p.adapter='nuclei' and c.check_id in ('sikkerheit-directory-index','sikkerheit-git-head','sikkerheit-docker-catalog')))
              and r.state in ('completed','partial','failed','cancelled') and r.completed_at is not null
            order by p.adapter,c.check_id,r.created_at desc,r.id desc
            """, scope.Connection, scope.Transaction);
        var org = ExternalAssets.Organization(scope);
        command.Parameters.AddWithValue("org", org); command.Parameters.AddWithValue("asset", assetId);
        var result = new Dictionary<string, ExternalServiceInput>(StringComparer.Ordinal);
        await using var r = await command.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            var adapter = r.GetString(0); var sourceCheck = r.GetString(1);
            var control = ServiceControls.Sources.Single(p => p.Value.Adapter == adapter && p.Value.Check == sourceCheck).Key;
            var run = r.GetGuid(2); var scopeId = r.GetGuid(3); var scopeRevision = r.GetInt32(4);
            var created = r.GetFieldValue<DateTimeOffset>(5); var state = r.GetString(6);
            var observed = r.GetFieldValue<DateTimeOffset>(7); var received = r.IsDBNull(8) ? (DateTimeOffset?)null : r.GetFieldValue<DateTimeOffset>(8);
            var sourceKind = r.IsDBNull(9) ? null : r.GetString(9); var assetRevision = r.GetInt32(11);
            var profileId = r.GetGuid(12); var profileRevision = r.GetInt32(13); var version = r.GetString(14); var sha = r.GetString(15);
            var binding = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
                $"external-service-v1|{org:D}|{assetId:D}|{assetRevision}|{scopeId:D}|{scopeRevision}|{profileId:D}|{profileRevision}|{adapter}|{sourceCheck}")));
            using var report = r.IsDBNull(10) ? null : JsonDocument.Parse(r.GetString(10));
            var check = report?.RootElement.GetProperty("checks").EnumerateArray().Single(row => row.GetProperty("checkId").GetString() == sourceCheck);
            var limitations = ServiceControls.Limitations(control, version, sha).ToList();
            using var manifest = r.IsDBNull(17) ? null : JsonDocument.Parse(r.GetString(17));
            if (control == "TLS-005" && manifest?.RootElement.TryGetProperty("unsupportedCapabilities", out var unsupported) == true &&
                unsupported.EnumerateArray().Any(value => value.GetString() == "gost_engine") && !limitations.Contains("gost_engine_unsupported", StringComparer.Ordinal))
                limitations.Add("gost_engine_unsupported");
            var evidence = new JsonObject
            {
                ["assetId"] = assetId, ["assetRevision"] = assetRevision, ["runId"] = run, ["scopeId"] = scopeId,
                ["scopeRevision"] = scopeRevision, ["profileId"] = profileId, ["profileRevision"] = profileRevision,
                ["toolVersion"] = version, ["toolSha256"] = sha, ["rulesRevision"] = r.GetString(16),
                ["sourceBinding"] = binding, ["sourceKind"] = sourceKind,
                ["runCreatedAt"] = JsonSerializer.SerializeToNode(created, ApiJson.Options),
                ["observedAt"] = JsonSerializer.SerializeToNode(observed, ApiJson.Options),
                ["receivedAt"] = received is { } time ? JsonSerializer.SerializeToNode(time, ApiJson.Options) : null,
                ["runState"] = state, ["checkStatus"] = check?.GetProperty("status").GetString() ?? state,
                ["checkReason"] = check?.GetProperty("reasonCode").GetString(),
                ["limitations"] = JsonSerializer.SerializeToNode(limitations),
                ["facts"] = check is { } value ? JsonNode.Parse(value.GetProperty("facts").GetRawText()) : null,
            };
            result.Add(control, new(run, binding, observed, received ?? observed, JsonSerializer.SerializeToElement(evidence)));
        }
        return result;
    }
}
