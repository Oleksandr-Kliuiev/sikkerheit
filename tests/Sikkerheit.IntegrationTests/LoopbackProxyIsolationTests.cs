using System.Net;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class LoopbackProxyIsolationTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Separate_staff_clients_keep_their_own_session_and_csrf_through_the_proxy()
    {
        await using var factory=await ApiFactory.CreateAsync(postgres);
        factory.Settings["Jobs:Enabled"]="false";factory.Settings["Jobs:SchedulerEnabled"]="false";
        factory.Settings["Assurance:Enabled"]="false";
        await using var proxy=await LoopbackHttpsProxy.StartAsync(factory,TestContext.Current.CancellationToken);
        var admin=await StaffClient.SignInAsync(factory,"Admin");
        var technician=await StaffClient.SignInAsync(factory,"Technician");
        var adminResult=await admin.PostAsync("/api/v1/organizations",new { name="Synthetic proxy isolation",timezone="Europe/Oslo",reportLanguage="en" },"Organization");
        Assert.Equal(HttpStatusCode.Created,adminResult.Status);
        var denied=await technician.PostAsync("/api/v1/organizations",new { name="Synthetic denied",timezone="Europe/Oslo",reportLanguage="en" },"Organization");
        Assert.Equal(HttpStatusCode.Forbidden,denied.Status);Assert.Equal("forbidden",denied.Code);
        var adminAgain=await admin.PostAsync("/api/v1/organizations",new { name="Synthetic proxy admin again",timezone="Europe/Oslo",reportLanguage="en" },"Organization");
        Assert.Equal(HttpStatusCode.Created,adminAgain.Status);
    }
}
