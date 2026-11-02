using System.Net;
using System.Text.Json.Nodes;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>
/// listOrganizations describes the PCs of a customer, not only Microsoft 365: active devices, those with a full scan inside
/// the freshness window of their platform, the platforms and the newest scan. A customer monitored only by agents must not
/// look like a customer without data.
/// </summary>
public sealed class OrganizationOverviewDeviceTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Organization_list_counts_active_and_fresh_devices_by_platform()
    {
        await using var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false"; f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false"; f.Settings["AteraTickets:Enabled"] = "false";
        });
        var before = await OverviewAsync(host);
        Assert.Equal((0, 0, 0), (before["activeDevices"]!.GetValue<int>(), before["freshDevices"]!.GetValue<int>(),
            before["devicePlatforms"]!.AsArray().Count));
        Assert.Null(before["lastDeviceDataAt"]);

        var now = host.Clock.GetUtcNow();
        var windows = await host.EnrolledAsync("PC-FERSK");
        var recent = now.AddHours(-1);
        Assert.Equal(HttpStatusCode.OK, (await windows.SubmitAsync(windows.Batch(recent))).Status);

        // A Mac whose only scan is five days old: it is active, but its data is older than the agent window (72 h).
        var mac = host.NewAgent("MAC-GAMMEL", smbiosUuid: "4C4C4544-0042-3510-8058-B4C04F4E3799",
            machineGuid: "9D2F7A2E-3B4D-4E5F-9A6B-7C8D9E0F1A2C");
        await mac.EnrollOkAsync(new() { Platform = "macos" });
        await mac.StartSessionAsync();
        var batch = mac.Batch(now.AddDays(-5));
        using (var stream = typeof(OrganizationOverviewDeviceTests).Assembly.GetManifestResourceStream("MacReportExample.json")!)
        using (var reader = new StreamReader(stream))
        {
            batch["observations"] = JsonNode.Parse(reader.ReadToEnd())!["observations"]!.DeepClone();
        }
        foreach (var o in batch["observations"]!.AsArray()) o!["observedAt"] = batch["completedAt"]!.DeepClone();
        Assert.Equal(HttpStatusCode.OK, (await mac.SubmitAsync(batch)).Status);

        var after = await OverviewAsync(host);
        Assert.Equal(2, after["activeDevices"]!.GetValue<int>());
        Assert.Equal(1, after["freshDevices"]!.GetValue<int>());
        Assert.Equal(["windows", "macos"], after["devicePlatforms"]!.AsArray().Select(p => p!.GetValue<string>()));
        Assert.Equal(FakeAgent.Time(recent), FakeAgent.Time(DateTimeOffset.Parse(after["lastDeviceDataAt"]!.GetValue<string>(),
            System.Globalization.CultureInfo.InvariantCulture)));
        Assert.Equal("not_connected", after["m365Status"]!.GetValue<string>());
    }

    private static async Task<JsonObject> OverviewAsync(AgentHost host)
    {
        var page = await host.Admin.GetAsync("/api/v1/organizations?limit=100", "OrganizationOverviewPage");
        Assert.Equal(HttpStatusCode.OK, page.Status);
        var items = JsonNode.Parse(page.Body.GetRawText())!["items"]!.AsArray();
        return items.Single(i => i!["organization"]!["id"]!.GetValue<string>() == host.Org.ToString())!.AsObject();
    }
}
