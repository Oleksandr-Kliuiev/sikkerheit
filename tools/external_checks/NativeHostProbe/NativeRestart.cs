using System.Text.Json;
using Npgsql;
using Sikkerheit.Host.Platform;
using static Sikkerheit.NativeHostQualification.NativeApi;

namespace Sikkerheit.NativeHostQualification;

internal sealed partial class NativeDriver
{
    private sealed record Checkpoint(NativeCase Item, DateTimeOffset StartedAt, DateTimeOffset DeadlineAt,
        int Normalizations, int DnsRequests, int PolicyRequests, Dictionary<string, int> Budget, int ProcessId);

    private async Task RestartAsync(string mode, CancellationToken ct)
    {
        var early = mode is "prepare-early" or "resume-early";
        var path = Path.Combine(config.WorkDirectory, early ? "early-restart.json" : "restart.json");
        if (mode is "prepare-restart" or "prepare-early")
        {
            Require(!File.Exists(path), "fresh_restart_checkpoint_required");
            network.Reset(true); var item = await NativeCase.CreateAsync(api, config.ImageId, ct);
            await api.CreateAsync(item.Path + "/managed-runs", item.QueueBody, "ExternalRun", ct);
            var work = Runner.RunOnceAsync(ct);
            await network.Started.Task.WaitAsync(TimeSpan.FromSeconds(20), ct);
            var state = await api.GetAsync(item.RunPath + "/execution", "ExternalExecution", ct);
            Require(state.GetProperty("normalizations").GetInt32() >= 1, "restart_requires_real_parser_round");
            var checkpoint = new Checkpoint(item, state.GetProperty("startedAt").GetDateTimeOffset(), state.GetProperty("deadlineAt").GetDateTimeOffset(),
                state.GetProperty("normalizations").GetInt32(), state.GetProperty("dnsRequests").GetInt32(),
                state.GetProperty("policyRequests").GetInt32(), await BudgetAsync(item.Org, ct), Environment.ProcessId);
            var temporary = path + ".tmp";
            await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(checkpoint, ApiJson.Options), ct);
            File.Move(temporary, path);
            await SaveAsync("ready.json", new { processId = Environment.ProcessId, checkpointWritten = true }, ct);
            await work; // The external controller kills this exact process while the native job is in progress.
            throw new ProbeFailure("host_crash_not_injected_before_deadline");
        }
        Require(mode is "resume" or "resume-early", "unknown_probe_mode");
        var saved = JsonSerializer.Deserialize<Checkpoint>(await File.ReadAllTextAsync(path, ct), ApiJson.Options)!;
        Require(saved.ProcessId != Environment.ProcessId, "separate_restarted_process_required");
        network.Reset(false);
        var before = await api.GetAsync(saved.Item.RunPath + "/execution", "ExternalExecution", ct);
        Require(before.GetProperty("deadlineAt").GetDateTimeOffset() == saved.DeadlineAt, "restart_changed_saved_deadline");
        await AssertRunAsync(saved.Item, "running", false, ct);
        if (early)
        {
            Require(DateTimeOffset.UtcNow < saved.DeadlineAt, "early_reclaim_was_late");
            await FenceAsync(saved.Item, ct);
            Require(await Runner.RunOnceAsync(ct), "early_reclaim_job_not_captured");
            await AssertRunAsync(saved.Item, "partial", true, ct);
            var finished = await api.GetAsync(saved.Item.RunPath + "/execution", "ExternalExecution", ct);
            Require(finished.GetProperty("startedAt").GetDateTimeOffset() == saved.StartedAt
                && finished.GetProperty("deadlineAt").GetDateTimeOffset() == saved.DeadlineAt
                && finished.GetProperty("normalizations").GetInt32() == saved.Normalizations + 4
                && finished.GetProperty("dnsRequests").GetInt32() == saved.DnsRequests + network.Calls
                && finished.GetProperty("policyRequests").GetInt32() == saved.PolicyRequests + network.PolicyCalls,
                "early_reclaim_replenished_counters_or_time");
            var budget = await BudgetAsync(saved.Item.Org, ct);
            foreach (var operation in new[] { "start", "normalize", "dns", "policy" })
            {
                var extra = operation switch { "start" => 0, "normalize" => 4, "dns" => network.Calls, _ => network.PolicyCalls };
                Require(budget.GetValueOrDefault(operation) == saved.Budget.GetValueOrDefault(operation) + extra,
                    "early_reclaim_replenished_org_budget");
            }
            await SaveAsync("result.json", new { passed = true, separateProcess = true, reclaimedBeforeDeadline = true,
                startedAndDeadlinePreserved = true, cumulativeExecutionCountersPreserved = true,
                organizationBudgetsPreserved = true, normalizations = finished.GetProperty("normalizations").GetInt32(),
                state = "partial", sourceKind = "managed_runner" }, ct);
            Console.WriteLine("{\"passed\":true,\"earlyReclaim\":true}");
            return;
        }
        var wait = saved.DeadlineAt - DateTimeOffset.UtcNow + TimeSpan.FromSeconds(1);
        Require(wait < TimeSpan.FromMinutes(2), "unexpected_restart_deadline");
        await SaveAsync("progress.json", new { stage = "restart_waiting_real_execution_deadline", deadlineAt = saved.DeadlineAt }, ct);
        if (wait > TimeSpan.Zero) await Task.Delay(wait, ct);
        // Deliberate DB lease-loss fault injection; never change the saved business deadline or evidence.
        await FenceAsync(saved.Item, ct);
        Require(await Runner.RunOnceAsync(ct), "restart_job_not_reclaimed");
        await AssertRunAsync(saved.Item, "failed", false, ct);
        var after = await api.GetAsync(saved.Item.RunPath + "/execution", "ExternalExecution", ct);
        Require(after.GetProperty("reasonCode").GetString() == "execution_deadline" && network.Calls == 0
            && after.GetProperty("normalizations").GetInt32() == saved.Normalizations
            && after.GetProperty("deadlineAt").GetDateTimeOffset() == saved.DeadlineAt, "restart_repeated_expired_effects");
        await SaveAsync("result.json", new { passed = true, separateProcess = true, realClock = true,
            deadlinePreserved = true, noNewNetworkOrParser = true, sourceKind = (string?)null }, ct);
        Console.WriteLine("{\"passed\":true,\"restartAfterDeadline\":true}");
    }

    private async Task<Dictionary<string, int>> BudgetAsync(Guid org, CancellationToken ct)
    {
        await using var db = await Scopes.OrganizationAsync(org, ct);
        await using var command = new NpgsqlCommand("select operation,sum(used)::integer from external_budget where organization_id=@org group by operation", db.Connection, db.Transaction);
        command.Parameters.AddWithValue("org", org);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var result = new Dictionary<string, int>();
        while (await reader.ReadAsync(ct)) result.Add(reader.GetString(0), reader.GetInt32(1));
        return result;
    }
}
