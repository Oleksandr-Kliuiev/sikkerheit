using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>SYS-004 from the Atera API (owner decision 2026-12-01): the customer number in the policy is all that is needed.</summary>
public sealed class AteraCoverageTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class FakeAtera(Func<object> agents) : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            lock (Requests) Requests.Add(request.RequestUri!);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(new { items = agents(), page = 1, totalPages = 1 }), Encoding.UTF8, "application/json"),
            });
        }
    }

    [Fact]
    public async Task The_scheduler_reads_the_customers_atera_pcs_and_a_pc_without_our_agent_is_a_gap_but_servers_and_old_pcs_are_not()
    {
        var key = Path.GetTempFileName();
        await File.WriteAllTextAsync(key, "synthetic-token-only-not-a-live-key", Ct);
        var agents = new List<object>();
        var atera = new FakeAtera(() => agents.ToArray());
        try
        {
            await using var host = await AgentHost.StartAsync(postgres, factory =>
            {
                factory.Settings["AteraInventory:ApiKeyFile"] = key;
                factory.ConfigureExtraServices = services =>
                    services.AddHttpClient<AteraInventoryClient>().ConfigurePrimaryHttpMessageHandler(() => atera);
            });
            var agent = await host.EnrolledAsync("PC-ANNE");
            Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(agent.Batch())).Status);
            Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p =>
            {
                p["checks"]!["SYS-004"]!["assessmentMode"] = "assessed";
                p["checks"]!["SYS-004"]!["parameters"]!["ateraCustomerId"] = "20";
            })).Status);
            agents.Add(new { AgentID = 898, CustomerID = 20, MachineName = "pc-anne", LastSeen = "2026-10-14T06:00:00Z" });
            agents.Add(new { AgentID = 899, CustomerID = 20, MachineName = "PC-BJORN", LastSeen = "2026-10-14T06:00:00Z" });
            // Never gaps (owner decisions 2026-12-01): a server, and a PC that has not reported to Atera for 30 days.
            agents.Add(new { AgentID = 900, CustomerID = 20, MachineName = "DC01", LastSeen = "2026-10-14T06:00:00Z", OS = "Microsoft Windows Server 2022 Standard" });
            agents.Add(new { AgentID = 901, CustomerID = 20, MachineName = "OLD-PC", LastSeen = "2026-08-01T06:00:00Z" });

            await host.Factory.Services.GetRequiredService<Scheduler>().RunOnceAsync(Ct);
            await host.RunJobsAsync();
            // PC-BJORN is in Atera but has no Sikkerheit agent: coverage fails, and names no guess.
            var gap = (await host.AssessmentsAsync("SYS-004", "current"))[0];
            Assert.Equal("fail", gap.Result);
            Assert.Contains(atera.Requests, uri => uri.AbsolutePath == "/api/v3/agents/customer/20");
            // The gap is named as Atera names the PC, so the technician can find it.
            var observed = await host.ReadAsync(s => s.Db.Observations.AsNoTracking().Where(o => o.CheckId == "SYS-004")
                .OrderByDescending(o => o.ObservedAt).FirstAsync(Ct));
            using (var evidence = JsonDocument.Parse(observed.Evidence!))
            {
                var rows = evidence.RootElement.GetProperty("devices").EnumerateArray()
                    .Select(d => (d.GetProperty("name").GetString(), d.GetProperty("agent").GetString())).ToArray();
                Assert.Equal([("pc-anne", "present"), ("PC-BJORN", "unmapped")], rows);
            }

            // A second worker configured with a different file must not overwrite the API result, even on error.
            var count = (await host.AssessmentsAsync("SYS-004", "current")).Count();
            var worker = new OrganizationAssuranceWorker(host.Scopes,
                new AssuranceOptions { Enabled = true, Customers = new() { [host.Org] = new()
                    { AteraCustomerId = "20", AteraInventoryFile = key + ".missing" } } },
                new ContractSchemas(), host.Clock, NullLogger<OrganizationAssuranceWorker>.Instance);
            await worker.RunOnceAsync(Ct);
            Assert.Equal(count, (await host.AssessmentsAsync("SYS-004", "current")).Count());

            // Once the PC is no longer in Atera, every Atera PC in use has our agent.
            agents.RemoveAt(1);
            await host.MoveToAsync(host.Clock.GetUtcNow().AddHours(1));
            await host.Factory.Services.GetRequiredService<Scheduler>().RunOnceAsync(Ct);
            await host.RunJobsAsync();
            Assert.Equal("pass", (await host.AssessmentsAsync("SYS-004", "current"))[0].Result);
        }
        finally { File.Delete(key); }
    }
}
