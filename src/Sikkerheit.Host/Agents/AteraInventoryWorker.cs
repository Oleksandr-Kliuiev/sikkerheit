using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.Agents;

/// <summary>Periodic scoped GET-only inventory. It never writes authenticated observations, findings or policy.</summary>
public sealed class AteraInventoryWorker(DbScopes scopes, AteraInventoryClient client, AteraInventoryOptions options,
    TimeProvider clock, ILogger<AteraInventoryWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await RunOnceAsync(stoppingToken); }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                // Do not log remote response bodies, HTTP exception text or credentials.
                logger.LogWarning("Atera inventory tick failed ({ErrorType})", error.GetType().Name);
            }
            await Task.Delay(TimeSpan.FromMinutes(1), clock, stoppingToken);
        }
    }

    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        if (!options.Enabled || options.StopAt is { } stop && clock.GetUtcNow() >= stop) return 0;
        options.Validate();
        var completed = 0;
        foreach (var group in options.Bindings.GroupBy(b => b.OrganizationId))
        {
            var started = clock.GetUtcNow();
            var period = started.ToUnixTimeSeconds() / (options.IntervalMinutes * 60L);
            var id = Guid.CreateVersion7();
            var permitted = new Dictionary<Guid, bool>();
            await using (var scope = await scopes.OrganizationAsync(group.Key, ct))
            {
                if (await OrganizationLifecycle.FindAsync(scope, forUpdate: false, ct) is not { Status: "active" }) continue;
                if (!await AteraInventoryStore.ClaimAsync(scope, id, period.ToString(System.Globalization.CultureInfo.InvariantCulture), started, ct)) continue;
                var devices = await scope.Db.Devices.AsNoTracking().Where(d => d.OrganizationId == group.Key).ToListAsync(ct);
                foreach (var binding in group)
                    permitted[binding.DeviceId] = devices.Any(d => d.Id == binding.DeviceId && d.Status == "active"
                        && d.IdentityState == "ok" && d.Platform == binding.Platform);
                await scope.CommitAsync(ct);
            }
            var rows = new List<AteraInventoryDevice>();
            foreach (var binding in group)
            {
                ct.ThrowIfCancellationRequested();
                AteraInventoryDevice Failed(string code) => new(binding.DeviceId, binding.AgentId, binding.CustomerId,
                    binding.DeviceGuid, "failed", code, clock.GetUtcNow(), null, null, null, null, null);
                if (!permitted[binding.DeviceId]) { rows.Add(Failed("registration_not_active_and_unique")); continue; }
                try { rows.Add(await client.ReadAsync(binding, ct)); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (AteraInventoryException error) { rows.Add(Failed(error.Code)); }
                catch (Exception error) when (error is HttpRequestException or OperationCanceledException or System.Text.Json.JsonException or IOException)
                { rows.Add(Failed("transport_or_format_error")); }
                await Task.Delay(TimeSpan.FromMilliseconds(500), clock, ct);
            }
            var state = rows.All(d => d.Status == "imported") ? "completed"
                : rows.All(d => d.Status == "failed") ? "failed" : "partial";
            await using var finish = await scopes.OrganizationAsync(group.Key, ct);
            await AteraInventoryStore.CompleteAsync(finish, new(id, started, clock.GetUtcNow(), state, rows), ct);
            await finish.CommitAsync(ct);
            completed++;
        }
        return completed;
    }
}
