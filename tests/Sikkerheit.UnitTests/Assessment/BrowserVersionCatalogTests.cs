using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.UnitTests.Assessment;

public sealed class BrowserVersionCatalogTests
{
    [Theory]
    [InlineData(true, true, null, true)]
    [InlineData(true, true, "true", true)]
    [InlineData(true, true, "false", false)]
    // The catalog serves WIN-016 for every customer, with or without Atera (2026-12-01).
    [InlineData(false, true, "true", true)]
    [InlineData(true, false, "true", false)]
    public void Vendor_refresh_can_be_disabled_without_disabling_other_jobs(bool inventory, bool jobs, string? setting, bool expected)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Jobs:Enabled"] = jobs.ToString(), ["BrowserVersion:Enabled"] = setting }).Build();
        Assert.Equal(expected, BrowserVersionRefresh.ShouldRun(config, inventory));
    }

    private sealed class Factory(Handler handler) : IHttpClientFactory
    { public HttpClient CreateClient(string name) => new(handler, false); }
    private sealed class Handler : HttpMessageHandler
    {
        public bool Fail;
        public List<Uri> Requests = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Null(request.Headers.Authorization);
            Assert.Null(request.Content);
            Requests.Add(request.RequestUri!);
            object body = request.RequestUri!.Host == "versionhistory.googleapis.com"
                ? new { versions = new[] { new { version = "157.0.1.2" } } }
                : new[] { new { Product = "Stable", Releases = new[] { "x86", "x64", "arm64" }
                    .Select(a => new { Platform = "Windows", Architecture = a, ProductVersion = "157.0.1.3" }).ToArray() } };
            return Task.FromResult(new HttpResponseMessage(Fail ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK)
                { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") });
        }
    }

    [Fact]
    public async Task Only_fixed_public_vendor_requests_are_made_and_failed_refresh_preserves_last_good_snapshot()
    {
        using var handler = new Handler();
        var service = new BrowserVersionCatalog(new Factory(handler), TimeProvider.System);
        await service.RefreshAsync(TestContext.Current.CancellationToken);
        Assert.Equal(4, handler.Requests.Count);
        Assert.All(handler.Requests, u => Assert.Contains(u.Host, new[] { "versionhistory.googleapis.com", "edgeupdates.microsoft.com" }));
        Assert.Equal(6, service.Snapshot!.Targets.Count);
        Assert.Equal(2, BrowserVersionCatalog.Mappings(service.Snapshot).GetArrayLength());
        var snapshot = service.Snapshot;
        handler.Fail = true;
        await Assert.ThrowsAsync<HttpRequestException>(() => service.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.Same(snapshot, service.Snapshot);
    }

    [Fact]
    public void Missing_architecture_and_beta_only_are_not_a_reviewed_stable_catalog()
    {
        foreach (var text in new[] { "[]", """[{"Product":"Beta","Releases":[]}]""",
            """[{"Product":"Stable","Releases":[{"Platform":"Windows","Architecture":"x64","ProductVersion":"1.2.3.4"}]}]""" })
            Assert.Throws<JsonException>(() => BrowserVersionCatalog.ParseEdge(JsonSerializer.Deserialize<JsonElement>(text)));
        Assert.Throws<ArgumentException>(() => BrowserVersionCatalog.ChromeUrl("../private"));
        Assert.Contains("order_by=version%20desc", BrowserVersionCatalog.ChromeUrl("x64"));
    }
}
