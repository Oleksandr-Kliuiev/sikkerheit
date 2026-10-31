using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class BrowserRefreshStartupTests(PostgresFixture postgres)
{
    private sealed class DenyNetworkHandler : HttpMessageHandler
    {
        public TaskCompletionSource<Uri> FirstRequest { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            FirstRequest.TrySetResult(request.RequestUri!);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Vendor_switch_controls_only_its_worker(bool enabled)
    {
        await using var factory = await ApiFactory.CreateAsync(postgres);
        factory.Clock.Set(DateTimeOffset.Parse("2026-10-14T07:00:00Z"));
        factory.Settings["Jobs:Enabled"] = "true";
        factory.Settings["Jobs:SchedulerEnabled"] = "false";
        factory.Settings["BrowserVersion:Enabled"] = enabled.ToString();
        factory.Settings["AteraInventory:Enabled"] = "true";
        factory.Settings["AteraInventory:ApiKeyFile"] = "/nonexistent/synthetic-key";
        factory.Settings["AteraInventory:StopAt"] = "2000-01-01T00:00:00Z";
        factory.Settings["AteraInventory:Bindings:0:OrganizationId"] = "11111111-1111-4111-8111-111111111111";
        factory.Settings["AteraInventory:Bindings:0:DeviceId"] = "22222222-2222-4222-8222-222222222222";
        factory.Settings["AteraInventory:Bindings:0:DeviceGuid"] = "33333333-3333-4333-8333-333333333333";
        factory.Settings["AteraInventory:Bindings:0:CustomerId"] = "42";
        factory.Settings["AteraInventory:Bindings:0:AgentId"] = "123";
        factory.Settings["AteraInventory:Bindings:0:Platform"] = "windows";
        // StopAt is already elapsed: even the enabled case cannot make an external request.
        var services = factory.Services.GetServices<IHostedService>().ToArray();
        Assert.Equal(enabled, services.OfType<BrowserVersionRefresh>().Any());
        Assert.Single(services.OfType<AteraInventoryWorker>());
        Assert.Single(services.OfType<JobRunner>());
        Assert.Empty(factory.Graph.Requests);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Switch_works_during_active_scope_with_vendor_http_intercepted(bool enabled)
    {
        await using var factory = await ApiFactory.CreateAsync(postgres);
        factory.Clock.Set(DateTimeOffset.Parse("2026-10-14T07:00:00Z"));
        factory.Settings["Jobs:Enabled"] = "true";
        factory.Settings["Jobs:SchedulerEnabled"] = "false";
        factory.Settings["BrowserVersion:Enabled"] = enabled.ToString();
        factory.Settings["AteraInventory:Enabled"] = "true";
        factory.Settings["AteraInventory:ApiKeyFile"] = "/nonexistent/synthetic-key";
        factory.Settings["AteraInventory:StopAt"] = "2026-10-15T07:00:00Z";
        factory.Settings["AteraInventory:Bindings:0:OrganizationId"] = "11111111-1111-4111-8111-111111111111";
        factory.Settings["AteraInventory:Bindings:0:DeviceId"] = "22222222-2222-4222-8222-222222222222";
        factory.Settings["AteraInventory:Bindings:0:DeviceGuid"] = "33333333-3333-4333-8333-333333333333";
        factory.Settings["AteraInventory:Bindings:0:CustomerId"] = "42";
        factory.Settings["AteraInventory:Bindings:0:AgentId"] = "123";
        factory.Settings["AteraInventory:Bindings:0:Platform"] = "windows";
        var vendor = new DenyNetworkHandler();
        var atera = new DenyNetworkHandler();
        factory.ConfigureExtraServices = services =>
        {
            services.AddHttpClient(nameof(BrowserVersionCatalog)).ConfigurePrimaryHttpMessageHandler(() => vendor);
            services.AddHttpClient<AteraInventoryClient>().ConfigurePrimaryHttpMessageHandler(() => atera);
        };
        var services = factory.Services.GetServices<IHostedService>().ToArray();
        Assert.Equal(enabled, services.OfType<BrowserVersionRefresh>().Any());
        Assert.Single(services.OfType<AteraInventoryWorker>());
        Assert.Single(services.OfType<JobRunner>());
        if (enabled)
        {
            var uri = await vendor.FirstRequest.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
            Assert.Equal("versionhistory.googleapis.com", uri.Host);
        }
        else Assert.False(vendor.FirstRequest.Task.IsCompleted);
    }
}
