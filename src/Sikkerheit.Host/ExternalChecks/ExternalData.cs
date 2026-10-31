using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;

namespace Sikkerheit.Host.ExternalChecks;

/// <summary>The owner participates in organization export, erasure and bounded normalized-evidence retention.</summary>
public static class ExternalData
{
    private static readonly (string Table, string Order)[] ExportTables =
    [
        ("external_asset", "created_at,id"), ("external_profile", "created_at,id,revision"),
        ("external_scope", "created_at,id,revision"), ("external_run", "created_at,id"),
        ("external_execution", "created_at,run_id"), ("external_budget", "window_start,operation"),
        ("external_schedule", "created_at,id"),
    ];

    public static Task ExportAsync(DbScope scope, TableRowsWriter write, CancellationToken ct) =>
        OrganizationRows.ExportAsync(scope, ExportTables, write, ct);

    public static Task DeleteOrganizationDataAsync(DbScope scope, CancellationToken ct) =>
        OrganizationRows.DeleteAsync(scope, ["external_schedule", "external_budget", "external_execution", "external_run", "external_scope", "external_profile", "external_asset"], ct);

    /// <summary>A restored snapshot can predate a revocation. Fresh authorization needs a new scope identity.</summary>
    public static async Task<int> QuarantineScopesAfterRestoreAsync(DbScope scope, DateTimeOffset now, CancellationToken ct)
    {
        await using (var schedules = new NpgsqlCommand("""
            update external_schedule set quarantined_at=greatest(created_at,@now)
            where organization_id=@org and quarantined_at is null and disabled_at is null
            """, scope.Connection, scope.Transaction))
        {
            schedules.Parameters.AddWithValue("org", ExternalAssets.Organization(scope)); schedules.Parameters.AddWithValue("now", now);
            await schedules.ExecuteNonQueryAsync(ct);
        }
        await using var command = new NpgsqlCommand("""
            update external_scope set quarantined_at=greatest(created_at,@now)
            where organization_id=@org and quarantined_at is null and revoked_at is null
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope)); command.Parameters.AddWithValue("now", now);
        return await command.ExecuteNonQueryAsync(ct);
    }

    public static async Task<bool> HasUnquarantinedScopesAsync(DbScope scope, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select exists(select 1 from external_scope where organization_id=@org and quarantined_at is null and revoked_at is null)
                or exists(select 1 from external_schedule where organization_id=@org and quarantined_at is null and disabled_at is null)
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        return (bool)(await command.ExecuteScalarAsync(ct))!;
    }

    public static async Task<int> PurgeRunsAsync(DbScope scope, RetentionCuts cuts, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            delete from external_run where organization_id=@org and created_at<@cut
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        command.Parameters.AddWithValue("cut", cuts.Evidence);
        return await command.ExecuteNonQueryAsync(ct);
    }

    public static async Task<int> PurgeBudgetsAsync(DbScope scope,RetentionCuts cuts,CancellationToken ct)
    {
        await using var command=new NpgsqlCommand("delete from external_budget where organization_id=@org and window_start<@cut",scope.Connection,scope.Transaction);
        command.Parameters.AddWithValue("org",ExternalAssets.Organization(scope)); command.Parameters.AddWithValue("cut",cuts.Evidence);
        return await command.ExecuteNonQueryAsync(ct);
    }
}
