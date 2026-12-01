using System.Text.Json;
using Sikkerheit.Host.Platform;
using static Sikkerheit.NativeHostQualification.NativeApi;

namespace Sikkerheit.NativeHostQualification;

internal sealed partial class NativeDriver
{
    private async Task WaitForControlAsync(string name, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(40));
        while (!File.Exists(Path.Combine(output, name))) await Task.Delay(20, timeout.Token);
    }

    private async Task ParserFaultAsync(string mode, CancellationToken ct)
    {
        Require(mode is "parser-cancel" or "parser-revoke" or "parser-lease", "unknown_parser_fault");
        network.Reset(false); var item = await NativeCase.CreateAsync(api, config.ImageId, ct);
        await api.CreateAsync(item.Path + "/managed-runs", item.QueueBody, "ExternalRun", ct);
        await SaveAsync("arming.json", new { ready = true }, ct);
        await WaitForControlAsync("observer-ready", ct);
        var work = Runner.RunOnceAsync(ct);
        await WaitForControlAsync("parser-stopped.json", ct);
        using (var proof = JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(output, "parser-stopped.json"), ct)))
            Require(proof.RootElement.GetProperty("pythonStopped").GetBoolean(), "native_parser_stop_required");
        var before = await api.GetAsync(item.RunPath + "/execution", "ExternalExecution", ct);
        Require(before.GetProperty("state").GetString() == "running"
            && before.GetProperty("normalizations").GetInt32() == 1
            && before.GetProperty("dnsRequests").GetInt32() == 0 && network.Calls == 0,
            "fault_must_precede_first_parser_receipt");
        if (mode == "parser-lease") await FenceAsync(item, ct);
        else await api.SendAsync(HttpMethod.Post, mode == "parser-cancel" ? item.RunPath + "/cancel"
            : item.Path + $"/scopes/{item.Scope}/revisions/1/revoke", null,
            mode == "parser-cancel" ? "ExternalExecution" : "ExternalScope", ct);
        Require(await work.WaitAsync(TimeSpan.FromSeconds(10), ct), "parser_fault_worker_did_not_stop");
        var state = mode == "parser-lease" ? "running" : "cancelled";
        await AssertRunAsync(item, state, false, ct);
        await SaveAsync("worker-stopped.json", new { sourceKind = (string?)null, state }, ct);
        await WaitForControlAsync("parser-cleaned.json", ct);
        // The remote parser may outlive the cancelled socket briefly. Its late output must never commit.
        await AssertRunAsync(item, state, false, ct);
        var after = await api.GetAsync(item.RunPath + "/execution", "ExternalExecution", ct);
        Require(after.GetProperty("normalizations").GetInt32() == 1 && network.Calls == 0
            && after.GetProperty("dnsRequests").GetInt32() == 0
            && after.GetProperty("policyRequests").GetInt32() == 0,
            "cancelled_parser_opened_network_or_repeated_normalization");
        await SaveAsync("result.json", new { passed = true, mode, realHttpAndJob = true,
            beforeFirstReceipt = true, sourceKind = (string?)null, lateOutputNotCommitted = true,
            normalizations = 1, dnsRequests = 0, policyRequests = 0, state }, ct);
        Console.WriteLine(JsonSerializer.Serialize(new { passed = true, mode }));
    }
}
