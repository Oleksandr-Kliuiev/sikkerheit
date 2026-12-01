using System.Net;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>SYS-009 without a domain list or a file (owner decision 2026-12-01): the tenant's verified domains and public DNS.</summary>
public sealed class MailDomainCheckTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_verified_domains_of_the_tenant_are_checked_in_public_dns_and_a_weak_dmarc_opens_a_finding()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var tenant = host.Factory.Graph.AddTenant();
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p => p["checks"]!["SYS-009"]!["assessmentMode"] = "assessed")).Status);
        await using (var scope = await host.Scopes.OrganizationAsync(host.Org, Ct))
        {
            var connection = await scope.Db.TenantConnections.SingleOrDefaultAsync(c => c.OrganizationId == host.Org, Ct);
            if (connection is null) scope.Db.TenantConnections.Add(connection = new TenantConnection { OrganizationId = host.Org });
            connection.Status = "active"; connection.EntraTenantId = tenant.TenantId; connection.ConnectedAt = host.Clock.GetUtcNow();
            await scope.CommitAsync(Ct);
        }
        var dns = host.Factory.Doh.Records;
        dns[("fjord.example", "TXT")] = ["v=spf1 include:spf.protection.outlook.com -all"];
        dns[("spf.protection.outlook.com", "TXT")] = ["v=spf1 ip4:40.92.0.0/15 -all"];
        dns[("_dmarc.fjord.example", "TXT")] = ["v=DMARC1; p=none"];

        async Task CheckAsync(string day)
        {
            await using (var platform = await host.Scopes.PlatformAsync(Ct))
            {
                await JobQueue.EnqueueAsync(platform, "mail_domain_check", host.Org, null, day, host.Clock.GetUtcNow(), Ct);
                await platform.CommitAsync(Ct);
            }
            await host.RunJobsAsync();
        }

        await CheckAsync("2026-12-01");
        var weak = (await host.AssessmentsAsync("SYS-009", "current"))[0];
        Assert.Equal("fail", weak.Result);
        var evidence = await host.ReadAsync(scope => scope.Db.Observations.AsNoTracking()
            .Where(o => o.CheckId == "SYS-009" && o.CollectionStatus == "collected").OrderByDescending(o => o.ReceivedAt).FirstAsync(Ct));
        var domain = JsonNode.Parse(evidence.Evidence!)!["domains"]!.AsArray().Single()!;
        Assert.Equal(("fjord.example", "pass", "pass", "fail"), (domain["name"]!.GetValue<string>(), domain["spf"]!.GetValue<string>(),
            domain["dkim"]!.GetValue<string>(), domain["dmarc"]!.GetValue<string>()));
        Assert.Single(await host.FindingsAsync("SYS-009"));

        // The customer tightens DMARC: the next day's check passes.
        dns[("_dmarc.fjord.example", "TXT")] = ["v=DMARC1; p=reject"];
        await host.MoveToAsync(host.Clock.GetUtcNow().AddDays(1));
        await CheckAsync("2026-12-02");
        Assert.Equal("pass", (await host.AssessmentsAsync("SYS-009", "current"))[0].Result);
        Assert.Contains(host.Factory.Doh.Requests, uri => uri.Host == "cloudflare-dns.com");
    }
}
