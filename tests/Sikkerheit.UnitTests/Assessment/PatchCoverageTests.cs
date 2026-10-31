using Sikkerheit.Host.Assessment;

namespace Sikkerheit.UnitTests.Assessment;

public sealed class PatchCoverageTests
{
    private static readonly Guid Actor = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly Guid Device = Guid.Parse("22222222-2222-2222-2222-222222222222");
    private static readonly DateTimeOffset Now = new(2026, 10, 28, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset September = new(2026, 9, 8, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset October = new(2026, 10, 13, 0, 0, 0, TimeSpan.Zero);
    private static PatchCoverageMonth Month(string month, string? kb = "100", bool esu = false) =>
        new(19045, month, kb, esu, Actor, Now.AddDays(-1), "review:fixture");
    private static PatchCoverageRelease Release(string month, DateTimeOffset at, string kb = "100") => new(19045, month, kb, at);
    private static PatchEsuEvidence Esu(DateTimeOffset from, DateTimeOffset until) => new(Device, from, until, Actor, Now.AddDays(-1), "review:fixture");
    private static PatchCoverageStatus Check(string from, string to, PatchCoverageMonth[] months, PatchCoverageRelease[] releases,
        PatchEsuEvidence[]? esu = null, int branch = 19045) => PatchCoverage.Check(branch, from, to, Device, Now, months, releases, esu ?? []);

    [Fact]
    public void Missing_branch_or_month_is_incomplete()
    {
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-08", "2026-10", [Month("2026-08"), Month("2026-10")], []));
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-08", "2026-08", [Month("2026-08")], [], branch: 26100));
    }

    [Fact]
    public void Kb_and_explicit_absence_are_checked_against_releases()
    {
        PatchCoverageMonth[] months = [Month("2026-09", null), Month("2026-10", "200")];
        Assert.Equal(PatchCoverageStatus.Complete, Check("2026-09", "2026-10", months, [Release("2026-10", October, "200")]));
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-09", "2026-10", months, [Release("2026-10", October, "201")]));
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-09", "2026-10", months, [Release("2026-09", September), Release("2026-10", October, "200")]));
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-09", "2026-10", months, [Release("2026-10", October, "200"), Release("2026-10", October, "200")]));
    }

    [Fact]
    public void Every_esu_release_requires_valid_evidence_for_the_device_at_its_release_time()
    {
        PatchCoverageMonth[] months = [Month("2026-08", null), Month("2026-09", esu: true), Month("2026-10", esu: true)];
        PatchCoverageRelease[] releases = [Release("2026-09", September), Release("2026-10", October)];
        var full = Esu(September, October.AddDays(1));
        Assert.Equal(PatchCoverageStatus.EsuUnconfirmed, Check("2026-08", "2026-10", months, releases));
        Assert.Equal(PatchCoverageStatus.EsuUnconfirmed, Check("2026-08", "2026-10", months, releases, [full with { DeviceId = Guid.NewGuid() }]));
        Assert.Equal(PatchCoverageStatus.EsuUnconfirmed, Check("2026-08", "2026-10", months, releases, [full with { ValidUntil = October }]));
        Assert.Equal(PatchCoverageStatus.EsuUnconfirmed, Check("2026-08", "2026-10", months, releases, [full with { ValidFrom = September.AddSeconds(1) }]));
        Assert.Equal(PatchCoverageStatus.EsuUnconfirmed, Check("2026-08", "2026-10", months, releases, [full with { VerifiedBy = Guid.Empty }]));
        Assert.Equal(PatchCoverageStatus.Complete, Check("2026-08", "2026-10", months, releases, [full]));
        Assert.Equal(PatchCoverageStatus.Complete, Check("2026-08", "2026-10", months, releases,
            [Esu(September, September.AddDays(1)), Esu(October, October.AddDays(1))]));
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-07", "2026-10", months, releases, [full]));
    }

    [Fact]
    public void Duplicate_invalid_future_and_unverified_coverage_fails_closed()
    {
        var m = Month("2026-10");
        var r = Release("2026-10", October);
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-10", "2026-10", [m, m], [r]));
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-10", "2026-10", [m with { VerifiedAt = Now.AddDays(1) }], [r]));
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-10", "2026-10", [m], [r with { ReleaseAt = Now.AddDays(1) }]));
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-10", "2026-10", [m], [r with { ReleaseAt = September }]));
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-10", "9999-12", [m], [r]));
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-10", "2026-10", [m with { Source = "" }], [r]));
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("invalid", "2026-10", [m], [r]));
        Assert.Equal(PatchCoverageStatus.Incomplete, Check("2026-11", "2026-10", [m], [r]));
    }

    [Fact]
    public void Already_installed_baseline_does_not_require_retroactive_esu_proof()
    {
        var m = Month("2026-10", esu: true);
        Assert.Equal(PatchCoverageStatus.Complete, Check("2026-10", "2026-10", [m], [Release("2026-10", October)]));
    }
}
