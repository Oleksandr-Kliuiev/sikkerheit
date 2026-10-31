using System.Text.Json;
using Sikkerheit.Host.Agents;

namespace Sikkerheit.UnitTests.Agents;

public sealed class AteraSecurityHistoryTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-28T08:00:00Z");
    private static JsonElement Rows(params (string Name, string Date)[] rows) => JsonSerializer.SerializeToElement(
        rows.Select(r => new { name = r.Name, installDate = r.Date }));

    [Fact]
    public void Latest_date_wins_even_after_a_downgrade_and_cloudkit_is_excluded()
    {
        var (rows, error) = AteraSecurityHistory.Parse(Rows(("XProtectPayloads (170)", "2026-10-26T08:00:00Z"),
            ("XProtectPayloads (169)", "2026-10-27T08:00:00Z"), ("XProtectCloudKitUpdate (999)", "2026-10-28T08:00:00Z")), Now);
        Assert.Equal("169", Assert.Single(rows!).Version); Assert.Null(error);
    }

    [Theory]
    [InlineData("2026-10-27T08:00:00")]
    [InlineData("2026-10-29T08:00:00Z")]
    [InlineData("not a timestamp")]
    public void Invalid_or_future_event_dates_do_not_fall_back_to_an_old_event(string date)
    {
        var (rows, error) = AteraSecurityHistory.Parse(Rows(("XProtectPayloads (169)", "2026-10-26T08:00:00Z"),
            ("XProtectPayloads (170)", date)), Now);
        Assert.Empty(rows!); Assert.NotNull(error);
    }

    [Fact]
    public void Conflicting_latest_events_and_unknown_version_formats_remain_incomplete()
    {
        foreach (var array in new[] { Rows(("XProtectPayloads (169)", "2026-10-27T08:00:00Z"), ("XProtectPayloads (170)", "2026-10-27T08:00:00Z")),
                     Rows(("XProtectPayloads (preview)", "2026-10-27T08:00:00Z")) })
        {
            var (rows, error) = AteraSecurityHistory.Parse(array, Now);
            Assert.Empty(rows!); Assert.NotNull(error);
        }
    }

    [Fact]
    public void Missing_and_empty_history_are_distinct()
    {
        Assert.Null(AteraSecurityHistory.Parse(null, Now).Items);
        Assert.Empty(AteraSecurityHistory.Parse(Rows(), Now).Items!);
    }
}
