using Microsoft.Extensions.Configuration;
using Sikkerheit.Host.Access;

namespace Sikkerheit.UnitTests.Access;

public sealed class ReportAutomationTests
{
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(false, true, false)]
    [InlineData(true, false, false)]
    [InlineData(true, true, true)]
    public void Effective_report_schedule_requires_both_workers_and_scheduler(bool jobs, bool scheduler, bool scheduled)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
            ["Jobs:Enabled"] = jobs.ToString(), ["Jobs:SchedulerEnabled"] = scheduler.ToString(),
        }).Build();
        Assert.Equal(new ReportAutomationDto(jobs, scheduled), ReportAutomationDto.From(configuration));
    }

    [Fact]
    public void Defaults_match_the_host_registration_guards()
    {
        Assert.Equal(new ReportAutomationDto(false, false), ReportAutomationDto.From(new ConfigurationBuilder().Build()));
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
            ["Jobs:Enabled"] = "true",
        }).Build();
        Assert.Equal(new ReportAutomationDto(true, true), ReportAutomationDto.From(configuration));
    }
}
