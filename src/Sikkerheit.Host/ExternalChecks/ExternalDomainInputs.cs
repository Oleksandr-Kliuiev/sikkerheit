using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalDomainInput(Guid RunId, string SourceBinding, DateTimeOffset ObservedAt,
    DateTimeOffset ReceivedAt, JsonElement Evidence);

/// <summary>Owner read model. A late receipt cannot supersede a later-created terminal attempt of the same check.</summary>
public static class ExternalDomainInputs
{
    public static async Task<IReadOnlyList<Guid>> ActiveAssetsAsync(DbScope scope, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select id from external_asset where organization_id=@org and kind='domain' and status='active' order by id limit 2001
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        var ids = new List<Guid>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) ids.Add(reader.GetGuid(0));
        if (ids.Count > 2000) throw new ExternalValidationException("asset_limit_exceeded");
        return ids.AsReadOnly();
    }

    public static async Task<IReadOnlyDictionary<string, ExternalDomainInput>> ReadAsync(DbScope scope, Guid assetId, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select distinct on (c.check_id) c.check_id,r.id,r.scope_id,r.scope_revision,r.created_at,r.state,
                r.completed_at,r.received_at,r.source_kind,r.report::text,s.asset_revision,s.profile_id,s.profile_revision,
                p.tool_version,p.tool_sha256,p.rules_revision
            from external_scope s join external_profile p on p.organization_id=s.organization_id and p.id=s.profile_id and p.revision=s.profile_revision
            join external_run r on r.organization_id=s.organization_id and r.scope_id=s.id and r.scope_revision=s.revision
            cross join lateral jsonb_array_elements_text(p.checks) as c(check_id)
            where s.organization_id=@org and s.asset_id=@asset and p.adapter='checkdmarc'
              and c.check_id in ('spf','dmarc','mta_sts','tls_reporting','dnssec')
              and r.state in ('completed','partial','failed','cancelled') and r.completed_at is not null
            order by c.check_id,r.created_at desc,r.id desc
            """, scope.Connection, scope.Transaction);
        var org = ExternalAssets.Organization(scope);
        command.Parameters.AddWithValue("org", org); command.Parameters.AddWithValue("asset", assetId);
        var result = new Dictionary<string, ExternalDomainInput>(StringComparer.Ordinal);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var checkId = reader.GetString(0); var runId = reader.GetGuid(1); var scopeId = reader.GetGuid(2);
            var scopeRevision = reader.GetInt32(3); var created = reader.GetFieldValue<DateTimeOffset>(4); var state = reader.GetString(5);
            var observed = reader.GetFieldValue<DateTimeOffset>(6);
            var received = reader.IsDBNull(7) ? (DateTimeOffset?)null : reader.GetFieldValue<DateTimeOffset>(7);
            var source = reader.IsDBNull(8) ? null : reader.GetString(8);
            var assetRevision = reader.GetInt32(10); var profileId = reader.GetGuid(11); var profileRevision = reader.GetInt32(12);
            var binding = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
                $"external-dns-v1|{org:D}|{assetId:D}|{assetRevision}|{scopeId:D}|{scopeRevision}|{profileId:D}|{profileRevision}|{checkId}")));
            using var report = reader.IsDBNull(9) ? null : JsonDocument.Parse(reader.GetString(9));
            var check = report?.RootElement.GetProperty("checks").EnumerateArray().Single(row => row.GetProperty("checkId").GetString() == checkId);
            var evidence = new JsonObject
            {
                ["assetId"] = assetId, ["assetRevision"] = assetRevision, ["runId"] = runId, ["scopeId"] = scopeId,
                ["scopeRevision"] = scopeRevision, ["profileId"] = profileId, ["profileRevision"] = profileRevision,
                ["toolVersion"] = reader.GetString(13), ["toolSha256"] = reader.GetString(14), ["rulesRevision"] = reader.GetString(15),
                ["sourceBinding"] = binding, ["sourceKind"] = source, ["runCreatedAt"] = JsonSerializer.SerializeToNode(created, ApiJson.Options),
                ["observedAt"] = JsonSerializer.SerializeToNode(observed, ApiJson.Options),
                ["receivedAt"] = received is { } time ? JsonSerializer.SerializeToNode(time, ApiJson.Options) : null,
                ["runState"] = state, ["checkStatus"] = check?.GetProperty("status").GetString() ?? state,
                ["checkReason"] = check?.GetProperty("reasonCode").GetString(), ["dkimStatus"] = "not_checked",
                ["facts"] = check is { } row ? JsonNode.Parse(row.GetProperty("facts").GetRawText()) : null,
            };
            result.Add(checkId, new(runId, binding, observed, received ?? observed, JsonSerializer.SerializeToElement(evidence)));
        }
        return result;
    }
}
