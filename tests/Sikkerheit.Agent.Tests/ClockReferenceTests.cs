using System.Text.Json.Nodes;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Runtime;

namespace Sikkerheit.Agent.Tests;

/// <summary>WIN-034 needs a server time reference younger than two hours at the start of a scan.</summary>
public sealed class ClockReferenceTests
{
    private const string CheckIns = "/api/v1/agent/check-ins";

    private static (AgentFixture Fixture, List<int?> Offsets) Fixture(params string[] activeCheckIds)
    {
        var offsets = new List<int?>();
        var fixture = new AgentFixture(() => StubCollectors.With("WIN-034", context =>
        {
            offsets.Add(context.ClockOffsetSeconds);
            return context.ClockOffsetSeconds is { } seconds
                ? CollectorOutcome.Collected(new() { ["offsetSeconds"] = seconds })
                : CollectorOutcome.Unavailable(ReasonCodes.TemporaryError);
        }));
        // Production: scans every 4 hours, check-ins rarely enough that the reference is older than two hours at a scan.
        fixture.Server.ConfigurationOverrides["scanIntervalHours"] = 4;
        fixture.Server.ConfigurationOverrides["checkInIntervalHours"] = 24;
        if (activeCheckIds.Length > 0)
            fixture.Server.ConfigurationOverrides["activeCheckIds"] =
                new JsonArray(activeCheckIds.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
        return (fixture, offsets);
    }

    [Fact]
    public async Task A_scan_after_the_reference_expired_checks_in_first_and_reports_the_clock_offset()
    {
        var (f, offsets) = Fixture();
        using var _ = f;
        await f.EnrolledAsync();
        Assert.Equal(AgentState.Active, f.Engine.State);
        Assert.NotEmpty(offsets);
        Assert.All(offsets, o => Assert.NotNull(o));
        var checkIns = f.Count(CheckIns);
        var scans = offsets.Count;

        f.Advance(TimeSpan.FromHours(5));
        await f.StepAsync(3);

        Assert.True(offsets.Count > scans, "the scan was due");
        Assert.Equal(checkIns + 1, f.Count(CheckIns));
        Assert.NotNull(offsets[^1]);
    }

    [Fact]
    public async Task A_restart_loses_the_reference_and_the_next_scan_still_reports_the_clock_offset()
    {
        var (f, offsets) = Fixture();
        using var _ = f;
        await f.EnrolledAsync();
        var scans = offsets.Count;

        f.Restart();
        f.Advance(TimeSpan.FromHours(5));
        await f.StepAsync(3);

        Assert.True(offsets.Count > scans, "the scan was due");
        Assert.NotNull(offsets[^1]);
    }

    [Fact]
    public async Task Without_WIN_034_a_scan_does_not_add_a_check_in()
    {
        var (f, offsets) = Fixture("WIN-001");
        using var _ = f;
        await f.EnrolledAsync();
        var checkIns = f.Count(CheckIns);
        var accepted = f.Server.Accepted.Count;

        f.Advance(TimeSpan.FromHours(5));
        await f.StepAsync(3);

        Assert.True(f.Server.Accepted.Count > accepted, "the scan was due");
        Assert.Equal(checkIns, f.Count(CheckIns));
        Assert.Empty(offsets);
    }
}
