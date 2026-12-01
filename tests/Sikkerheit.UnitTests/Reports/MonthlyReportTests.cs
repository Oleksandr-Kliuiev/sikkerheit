using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;
using Sikkerheit.Host.Agents;

namespace Sikkerheit.UnitTests.Reports;

public sealed class MonthlyReportTests
{
    private static readonly TimeZoneInfo Oslo = TimeZoneInfo.FindSystemTimeZoneById("Europe/Oslo");

    [Theory]
    [InlineData("nb", 2026, 9, "September er markert.", "30 sep. 2026")]
    [InlineData("nn", 2026, 9, "September er markert.", "30 sep. 2026")]
    [InlineData("en", 2026, 9, "September is highlighted.", "30 Sept 2026")]
    [InlineData("nb", 2028, 2, "Februar er markert.", "29 feb. 2028")]
    [InlineData("nn", 2028, 2, "Februar er markert.", "29 feb. 2028")]
    [InlineData("en", 2028, 2, "February is highlighted.", "29 Feb 2028")]
    public void Chart_captions_follow_the_selected_month_and_actual_last_day(string language, int year, int month,
        string highlighted, string lastDay)
    {
        var (start, end) = ReportPeriod.Month(Oslo, year, month);
        var snapshot = MonthlyReportFixture.Snapshot("rolig", language);
        snapshot = snapshot with
        {
            PeriodStart = start, PeriodEnd = end, IsoWeek = ReportPeriod.MonthKey(year, month),
            Monthly = snapshot.Monthly! with
            {
                Days = [], Grid = [],
                Trend = MonthlyReport.TrendWindows(Oslo, end).Select(w => new MonthlyWeek(w.Key, w.Start, w.End,
                    w.Partial, 0, 0, 0, 0, false)).ToArray(),
            },
        };
        var html = System.Net.WebUtility.HtmlDecode(ReportHtml.Render(snapshot));
        var client = html.Split("</main>", StringSplitOptions.None)[0];
        Assert.Contains(highlighted, client, StringComparison.Ordinal);
        Assert.Contains(lastDay, client, StringComparison.Ordinal);
        Assert.DoesNotContain("31.\u00a0okt.", client, StringComparison.Ordinal);
        Assert.DoesNotContain("31\u00a0Oct", client, StringComparison.Ordinal);
        Assert.DoesNotContain("{month", client, StringComparison.Ordinal);
        Assert.DoesNotContain("{date}", client, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(2026, 3, "2026-02-28T23:00:00Z", "2026-03-31T22:00:00Z")]
    [InlineData(2026, 10, "2026-09-30T22:00:00Z", "2026-10-31T23:00:00Z")]
    [InlineData(2027, 2, "2027-01-31T23:00:00Z", "2027-02-28T23:00:00Z")]
    public void Calendar_month_uses_both_local_midnights_across_dst(int year, int month, string from, string to)
    {
        var period = ReportPeriod.Month(Oslo, year, month);
        Assert.Equal(DateTimeOffset.Parse(from), period.Start);
        Assert.Equal(DateTimeOffset.Parse(to), period.End);
        Assert.True(ReportPeriod.IsMonth(Oslo, period.Start, period.End, out var key));
        Assert.True(ReportPeriod.TryParseMonthKey(key, out var y, out var m));
        Assert.Equal((year, month), (y, m));
        Assert.False(ReportPeriod.IsMonth(Oslo, period.Start.AddDays(1), period.End, out _));
    }

    [Theory]
    [InlineData("2026-00")]
    [InlineData("2026-13")]
    [InlineData("2026-1")]
    [InlineData("2026-W01")]
    [InlineData("0000-01")]
    public void Invalid_month_key_does_not_become_a_week_or_a_month(string key) =>
        Assert.False(ReportPeriod.TryParseMonthKey(key, out _, out _));

    [Fact]
    public void Out_of_range_year_is_rejected_without_overflowing_the_following_month()
    {
        Assert.False(ReportPeriod.IsMonth(TimeZoneInfo.Utc, DateTimeOffset.Parse("9999-12-01T00:00:00Z"),
            DateTimeOffset.Parse("9999-12-31T00:00:00Z"), out _));
    }

    [Fact]
    public void Missing_or_stale_applicable_device_dominates_green_family_but_mac_is_not_a_defender_pair()
    {
        var good = new CoveragePair("device", "pc", "PC", "WIN-004", "required", "pass", null, null,
            DateTimeOffset.UtcNow, true, true, true);
        Assert.Equal("unknown", MonthlyReport.DayState([good, good with { SubjectKey = "sleeping", Fresh = false }]));
        Assert.Equal("unknown", MonthlyReport.DayState([good with { Result = "unknown" }]));
        Assert.Equal("ok", MonthlyReport.DayState([good, good with { SubjectKey = "mac", Category = "not_applicable", Fresh = false }]));
        Assert.Equal("unknown", MonthlyReport.DayState([]));
        Assert.Equal("crit", MonthlyReport.DayState([good with { Result = "fail", Severity = "critical" }]));
    }

    [Fact]
    public void Only_recorded_work_in_the_same_open_episode_is_credited_to_a_technician()
    {
        var closed = DateTimeOffset.UtcNow;
        var opened = closed.AddDays(-2);
        Assert.Equal("unattributed", MonthlyReport.Attribution("WIN-002", opened, closed, []));
        Assert.Equal("unattributed", MonthlyReport.Attribution("WIN-002", opened, closed, [opened.AddDays(-1), closed.AddDays(1)]));
        Assert.Equal("technician", MonthlyReport.Attribution("WIN-002", opened, closed, [opened.AddHours(1)]));
        Assert.Equal("automatic", MonthlyReport.Attribution("WIN-004", opened, closed, [opened.AddHours(1)]));
    }

    [Fact]
    public void Registered_pc_without_a_first_volume_fact_or_with_retired_subject_still_makes_encryption_unknown()
    {
        using var json = JsonDocument.Parse("""
            {"activeCheckIds":["WIN-002","MAC-002"],"checks":{
              "WIN-002":{"assessmentMode":"assessed"},"MAC-002":{"assessmentMode":"assessed"}}}
            """);
        var at = DateTimeOffset.UtcNow;
        var id = Guid.NewGuid();
        var pc = new MonthlyDeviceScope(id, "Pending PC", "windows", at.AddDays(-100), null);
        var coverage = new CoverageResult(at, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, null, null, null, null, null, null, []);
        var completed = MonthlyDeviceCoverage.Complete(coverage, [pc], json.RootElement);
        Assert.Equal("WIN-002", Assert.Single(completed.Rows).CheckId);
        Assert.Equal("unknown", MonthlyReport.DayState(completed.Rows));
        Assert.Empty(MonthlyDeviceCoverage.Complete(coverage, [pc with { RevokedAt = at.AddDays(-1) }], json.RootElement).Rows);
        var retired = completed.Rows[0] with { ActiveAtEnd = false, Result = "pass", Fresh = true };
        var checkedAgain = MonthlyDeviceCoverage.Complete(coverage with { Rows = [retired] }, [pc], json.RootElement);
        Assert.Equal("unknown", MonthlyReport.DayState(checkedAgain.Rows));
        Assert.Equal("MAC-002", Assert.Single(MonthlyDeviceCoverage.Complete(coverage,
            [pc with { Platform = "macos" }], json.RootElement).Rows).CheckId);
    }

    [Fact]
    public void Daily_snapshot_keeps_states_and_totals_without_copying_every_subject_for_every_day()
    {
        var at = DateTimeOffset.UtcNow;
        var pair = new CoveragePair("device", "pc", "PC", "WIN-002", "required", "pass", null, null, at, true, true, true);
        var coverage = new CoverageResult(at, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, null, null, null, [pair]);
        var first = new DateOnly(2026, 10, 1);
        var compact = MonthlyReport.Compact(new(first, coverage));
        Assert.Empty(compact.Coverage.Rows);
        Assert.Equal(1, compact.Devices);
        Assert.Equal(1, compact.FreshDevices);
        Assert.Equal("ok", Assert.Single(MonthlyReport.Grid([compact], first)).States[0]);
        var volume = pair with { SubjectType = "volume", SubjectKey = "pc/volume" };
        var onlyVolume = MonthlyReport.Compact(new(first, coverage with
        {
            Rows = [pair with { CheckId = "SYS-001", ObservedAt = null, Fresh = false }, volume],
        }));
        Assert.Equal(1, onlyVolume.FreshDevices);
    }

    [Theory]
    [InlineData("travel", 12, 9, 15, 1, 5)]
    [InlineData("rolig", 0, 5, 4, 0, 1)]
    public void Original_Claude_scenarios_balance_without_counting_retirement_as_a_fix(string scenario,
        int beginning, int opened, int fixedCount, int other, int remaining)
    {
        var snapshot = MonthlyReportFixture.Snapshot(scenario);
        var summary = ReportSummary.From(snapshot);
        Assert.Equal(opened, summary.Opened);
        Assert.Equal(fixedCount, summary.Verified);
        Assert.Equal(remaining, snapshot.OpenAtEnd.Count);
        Assert.Equal(other, snapshot.Monthly!.ClosedOther);
        Assert.Equal(beginning + opened - fixedCount - other, remaining);
    }

    [Theory]
    [InlineData("travel", "nb")]
    [InlineData("travel", "nn")]
    [InlineData("travel", "en")]
    [InlineData("rolig", "nb")]
    [InlineData("rolig", "nn")]
    [InlineData("rolig", "en")]
    public void Monthly_html_is_static_private_localized_and_has_three_client_sheets_plus_appendix(string scenario, string language)
    {
        var snapshot = MonthlyReportFixture.Snapshot(scenario, language);
        var html = ReportHtml.Render(snapshot);
        Assert.Equal(3, Regex.Matches(html, "<article class=\"sheet\"").Count);
        Assert.Contains("technical-appendix", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(" style=", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("http://", html, StringComparison.Ordinal);
        Assert.DoesNotContain("https://", html, StringComparison.Ordinal);
        var client = html.Split("<main class=\"report\">", StringSplitOptions.None)[1].Split("</main>", StringSplitOptions.None)[0];
        Assert.DoesNotContain("person@example.test", client, StringComparison.Ordinal);
        Assert.DoesNotMatch(@">[^<]*(?:M365|WIN|MAC|SYS|LIN)-\d{3}", client);
        Assert.DoesNotContain("{date}", client, StringComparison.Ordinal);
        Assert.DoesNotContain("{n}", client, StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic", client, StringComparison.OrdinalIgnoreCase);
        var csv = ReportCsv.Render(snapshot);
        Assert.Equal(new byte[] { 0xef, 0xbb, 0xbf }, csv[..3]);
        Assert.Equal(snapshot.OpenAtEnd.Count + 1, Encoding.UTF8.GetString(csv).Split("\r\n", StringSplitOptions.RemoveEmptyEntries).Length);
        Assert.Contains("2026-10", Encoding.UTF8.GetString(csv), StringComparison.Ordinal);
        var stored = JsonSerializer.Serialize(snapshot, ApiJson.Options);
        Assert.Equal(html, ReportHtml.Render(JsonSerializer.Deserialize<ReportSnapshot>(stored, ApiJson.Options)!));
        var output = Environment.GetEnvironmentVariable("SIKKERHEIT_MONTHLY_REPORT_ROOT");
        if (output is not null)
        {
            Directory.CreateDirectory(output);
            File.WriteAllText(Path.Combine(output, scenario + "-" + language + ".html"), html);
            File.WriteAllBytes(Path.Combine(output, scenario + "-" + language + ".csv"), csv);
            File.WriteAllText(Path.Combine(output, "metadata.json"), JsonSerializer.Serialize(new
            {
                portalPolicy = SecurityHeadersMiddleware.PortalPolicy,
                printPolicy = ReportEndpoints.PrintContentSecurityPolicy, downloadPolicy = ReportEndpoints.ContentSecurityPolicy,
            }));
        }
    }
}
