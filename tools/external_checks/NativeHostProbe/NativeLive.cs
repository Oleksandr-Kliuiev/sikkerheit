using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.Host.ExternalChecks;
using static Sikkerheit.NativeHostQualification.NativeApi;

namespace Sikkerheit.NativeHostQualification;

internal sealed partial class NativeDriver
{
    private async Task LiveAsync(CancellationToken ct)
    {
        Require(config.LiveDomain is "vardahei.tech" or "gmail.com", "explicit_public_reference_required");
        Require(factory.Services.GetRequiredService<IExternalDnsNetwork>() is ExternalDnsNetwork
            && factory.Services.GetRequiredService<IExternalPublicHttps>() is ExternalPublicHttps, "real_public_broker_required");
        var item = await NativeCase.CreateAsync(api, config.ImageId, ct, config.LiveDomain!,
            config.LiveDomain == "vardahei.tech" ? "OWNER-LIVE-DNS-QUALIFICATION" : "PUBLIC-DNS-MTA-STS-REFERENCE");
        await api.CreateAsync(item.Path + "/managed-runs", item.QueueBody, "ExternalRun", ct);
        Require(await Runner.RunOnceAsync(ct), "live_job_not_captured");
        var run = await api.GetAsync(item.RunPath, "ExternalRun", ct);
        var execution = await api.GetAsync(item.RunPath + "/execution", "ExternalExecution", ct);
        await using var db = await Scopes.OrganizationAsync(item.Org, ct);
        await using var query = new NpgsqlCommand("select report::text from external_run where organization_id=@org and id=@id", db.Connection, db.Transaction);
        query.Parameters.AddWithValue("org", item.Org); query.Parameters.AddWithValue("id", item.Run);
        var raw = await query.ExecuteScalarAsync(ct);
        Require(raw is string, "live_report_not_stored");
        using var report = JsonDocument.Parse((string)raw!);
        await SaveAsync("live-report.json", report.RootElement, ct);
        await SaveAsync("live-execution.json", execution, ct);
        await SaveAsync("live-run.json", run, ct);
        var checks = report.RootElement.GetProperty("checks").EnumerateArray().ToArray();
        Require(run.GetProperty("state").GetString() == "partial" && run.GetProperty("sourceKind").GetString() == "managed_runner"
            && checks.Where(c => c.GetProperty("checkId").GetString() is "spf" or "dmarc")
                .All(c => c.GetProperty("status").GetString() == "observed"), "live_dns_not_observed");
        if (config.LiveDomain == "gmail.com")
            Require(execution.GetProperty("policyRequests").GetInt32() == 1
                && checks.Single(c => c.GetProperty("checkId").GetString() == "mta_sts").GetProperty("status").GetString() == "observed",
                "live_reference_https_not_observed");
        await SaveAsync("result.json", new { passed = true, domain = config.LiveDomain, network = "live_dns_https",
            realPublicBroker = true, sourceKind = "managed_runner", state = "partial",
            dnsRequests = execution.GetProperty("dnsRequests").GetInt32(),
            policyRequests = execution.GetProperty("policyRequests").GetInt32(),
            normalizations = execution.GetProperty("normalizations").GetInt32() }, ct);
        Console.WriteLine(JsonSerializer.Serialize(new { passed = true, liveDomain = config.LiveDomain }));
    }
}
