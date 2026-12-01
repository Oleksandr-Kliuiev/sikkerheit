using System.Text.Json;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Agents;

public static class AteraInventoryStore
{
    public static async Task<bool> ClaimAsync(DbScope scope, Guid id, string period, DateTimeOffset now, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            insert into atera_inventory_run(organization_id,id,period_key,started_at,state)
            values (@org,@id,@period,@now,'collecting') on conflict (organization_id,period_key) do nothing returning id
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
        command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("period", period);
        command.Parameters.AddWithValue("now", now);
        return await command.ExecuteScalarAsync(ct) is Guid;
    }

    public static async Task CompleteAsync(DbScope scope, AteraInventorySnapshot value, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            update atera_inventory_run set state=@state,completed_at=@now,document=@document::jsonb
            where organization_id=@org and id=@id and state='collecting'
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
        command.Parameters.AddWithValue("id", value.RunId);
        command.Parameters.AddWithValue("state", value.State);
        command.Parameters.AddWithValue("now", value.CompletedAt);
        command.Parameters.AddWithValue("document", JsonSerializer.Serialize(value, ApiJson.Options));
        if (await command.ExecuteNonQueryAsync(ct) != 1) throw new InvalidOperationException("Atera inventory claim lost");
    }

    public static async Task<IReadOnlyDictionary<Guid, AteraInventoryDevice>> LatestAsync(DbScope scope,
        AteraInventoryOptions options, DateTimeOffset now, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select document from atera_inventory_run where organization_id=@org
            order by started_at desc,id desc limit 1
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
        if (await command.ExecuteScalarAsync(ct) is not string json) return new Dictionary<Guid, AteraInventoryDevice>();
        var value = JsonSerializer.Deserialize<AteraInventorySnapshot>(json, ApiJson.Options)!;
        return value.Devices.ToDictionary(d => d.DeviceId, d => Quality(d, options, now));
    }

    public static AteraInventoryDevice Quality(AteraInventoryDevice device, AteraInventoryOptions options, DateTimeOffset now)
    {
        if (device.Status is "failed" or "partial") return device;
        if (device.ImportedAt < now.AddMinutes(-Math.Max(15, options.IntervalMinutes * 2)))
            return device with { Status = "stale", ErrorCode = "import_overdue" };
        var patches = device.Patches;
        if (patches is null || patches.Available is null || patches.AvailableAt is null
            || patches.InstalledAt is null || patches.InstalledCount is null)
            return device with { Status = "partial", ErrorCode = "patch_data_unavailable" };
        var oldest = now.AddHours(-options.MaximumSourceAgeHours);
        return patches.AvailableAt < oldest || patches.InstalledAt < oldest
            ? device with { Status = "stale", ErrorCode = "patch_source_stale" } : device;
    }
}
