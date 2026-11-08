using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>Snapshot v7: the report follows the integrations the client actually has.</summary>
public sealed class IntegratedReportTests
{
    private static readonly DateTimeOffset End = IntegratedReportFixture.End;

    private static string Text(string html) => WebUtility.HtmlDecode(html);

    /// <summary>The words a reader sees, without markup.</summary>
    private static string Plain(string html) => Regex.Replace(WebUtility.HtmlDecode(html), "<[^>]+>", "");

    /// <summary>Header, summary, «Kort fortalt» and the sources: everything before the technical sections.</summary>
    private static string ClientPart(string html) => html.Split("<div class=\"technical-details\">", StringSplitOptions.None)[0];

    private static string Section(string html, string cssClass) =>
        html.Split($"<section class=\"{cssClass}\"", StringSplitOptions.None)[1].Split("</section>", StringSplitOptions.None)[0];

    private static string L(string key, string language) => ReportTexts.Get(key, language);

    [Theory]
    [InlineData("nb")] [InlineData("nn")] [InlineData("en")]
    public void Samples_render_in_every_language(string language)
    {
        foreach (var (name, snapshot) in new[]
                 {
                     ("weekly-pc-only", IntegratedReportFixture.PcOnlyWeek(language)),
                     ("weekly-m365-only", IntegratedReportFixture.CloudOnlyWeek(language)),
                     ("monthly-pc-only", IntegratedReportFixture.PcOnlyMonth(language)),
                     ("monthly-m365-only", IntegratedReportFixture.CloudOnlyMonth(language)),
                     ("monthly-busy", IntegratedReportFixture.BusyMonth(language)),
                 })
        {
            Assert.Empty(ReportHtml.MissingTranslations(snapshot));
            var html = ReportHtml.Render(snapshot);
            Assert.StartsWith($"<!doctype html>\n<html lang=\"{language}\">", html, StringComparison.Ordinal);
            Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("://", html, StringComparison.Ordinal);
            Assert.DoesNotMatch(@"<[^>]*\sstyle\s*=", html);
            Assert.Single(Regex.Matches(html, "<style>"));
            var stored = JsonSerializer.Serialize(snapshot, ApiJson.Options);
            Assert.Equal(html, ReportHtml.Render(JsonSerializer.Deserialize<ReportSnapshot>(stored, ApiJson.Options)!));
            var output = Environment.GetEnvironmentVariable("SIKKERHEIT_REPORT_SAMPLES_ROOT");
            if (output is not null)
            {
                Directory.CreateDirectory(output);
                File.WriteAllText(Path.Combine(output, $"fixture-{name}-{language}.html"), html);
            }
        }
    }

    [Theory]
    [InlineData("nb")] [InlineData("nn")] [InlineData("en")]
    public void Pc_only_week_has_no_microsoft_365_section_and_names_the_silent_pc(string language)
    {
        var html = ReportHtml.Render(IntegratedReportFixture.PcOnlyWeek(language));
        Assert.DoesNotContain("<h2>Microsoft 365</h2>", html, StringComparison.Ordinal);
        Assert.DoesNotContain(L("connection.not_connected", language), html, StringComparison.Ordinal);
        Assert.DoesNotContain(L("runs", language), html, StringComparison.Ordinal);
        Assert.DoesNotContain(L("runsM365", language), html, StringComparison.Ordinal);
        Assert.DoesNotContain(L("windowsNone", language), html, StringComparison.Ordinal);
        Assert.Contains("<h2>Windows</h2>", html, StringComparison.Ordinal);
        Assert.Contains("<h2>macOS</h2>", html, StringComparison.Ordinal);

        var sources = Text(Section(html, "sources"));
        Assert.Contains(L("sources.pcs", language), sources, StringComparison.Ordinal);
        Assert.DoesNotContain("<h3>Microsoft 365</h3>", Section(html, "sources"), StringComparison.Ordinal);
        Assert.Contains("4 (Windows 2, macOS 2)", sources, StringComparison.Ordinal);
        Assert.Contains("3 " + L("sources.of", language) + " 4", sources, StringComparison.Ordinal);
        Assert.Contains("KONTOR-MAC2 (macOS): " + L("sources.lastData", language), sources, StringComparison.Ordinal);
        Assert.DoesNotContain("KONTOR-PC1", sources, StringComparison.Ordinal); // Fresh PCs are counted, not listed.
        Assert.Contains("class=\"source warn\"", html, StringComparison.Ordinal);
        Assert.Contains(L("sources.notMonitored", language) + ": Microsoft 365.", Plain(sources), StringComparison.Ordinal);
        Assert.Contains(L("sources.freshRule", language).Replace("{hours}", "72", StringComparison.Ordinal), sources, StringComparison.Ordinal);

        var executive = Text(Section(html, "executive"));
        Assert.Contains(L("executive.silentPcs", language).Replace("{n}", "1", StringComparison.Ordinal)
            .Replace("{total}", "4", StringComparison.Ordinal), executive, StringComparison.Ordinal);
        Assert.DoesNotContain(L("executive.noM365", language), executive, StringComparison.Ordinal);

        var client = Text(ClientPart(html));
        Assert.DoesNotMatch(@"(?:M365|WIN|MAC|SYS|LIN|DNS)-\d{3}", client);
        Assert.DoesNotContain("Europe/Oslo", client, StringComparison.Ordinal);
        Assert.Contains(L("timezone", language) + "Oslo", Regex.Replace(client, "<[^>]+>", ""), StringComparison.Ordinal);
        Assert.Contains(L("summary.note", language), client, StringComparison.Ordinal);
        Assert.DoesNotContain(L("policyVersions", language), client, StringComparison.Ordinal);
        Assert.Contains(L("policyVersions", language), Text(html), StringComparison.Ordinal); // Kept in the technical coverage facts.

        // The technician sees every PC with its last data.
        var technical = Text(html.Split("<div class=\"technical-details\">", StringSplitOptions.None)[1]);
        Assert.Contains(L("devices.title", language), technical, StringComparison.Ordinal);
        Assert.Contains(L("deviceState.stale", language), technical, StringComparison.Ordinal);
        Assert.Contains(L("countDormant", language), technical, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb")] [InlineData("nn")] [InlineData("en")]
    public void Microsoft_365_only_week_has_no_pc_sections_and_counts_the_accounts(string language)
    {
        var html = ReportHtml.Render(IntegratedReportFixture.CloudOnlyWeek(language));
        Assert.Contains("<h2>Microsoft 365</h2>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<h2>Windows</h2>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<h2>macOS</h2>", html, StringComparison.Ordinal);
        Assert.DoesNotContain(L("windowsNone", language), html, StringComparison.Ordinal);
        Assert.DoesNotContain(L("devices.title", language), html, StringComparison.Ordinal);
        Assert.Contains(L("runsM365", language), Text(html), StringComparison.Ordinal);
        var sources = Text(Section(html, "sources"));
        Assert.Contains(L("sources.state.fresh", language), sources, StringComparison.Ordinal);
        Assert.Contains("<dt>" + L("sources.accounts", language) + "</dt><dd>5</dd>", sources, StringComparison.Ordinal);
        Assert.Contains("<dt>" + L("sources.admins", language) + "</dt><dd>2</dd>", sources, StringComparison.Ordinal);
        Assert.DoesNotContain("class=\"source warn\"", html, StringComparison.Ordinal);
        Assert.Contains(L("sources.notMonitored", language) + ": " + L("sources.out.pcs", language) + ".", Plain(sources),
            StringComparison.Ordinal);
        Assert.DoesNotContain(L("executive.silentPcs", language)[..12], Text(Section(html, "executive")), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb")] [InlineData("nn")] [InlineData("en")]
    public void Empty_categories_collapse_into_one_sentence_and_legacy_snapshots_keep_their_tables(string language)
    {
        var quiet = IntegratedReportFixture.PcOnlyWeek(language) with { Events = [], OpenAtEnd = [] };
        var html = ReportHtml.Render(quiet);
        Assert.DoesNotContain("<p class=\"none\">", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<span class=\"count\">0</span>", html, StringComparison.Ordinal);
        var empty = Text(html.Split("<p class=\"note empty-categories\">", StringSplitOptions.None)[1].Split("</p>", StringSplitOptions.None)[0]);
        Assert.StartsWith(L("empty.none", language) + ": ", empty, StringComparison.Ordinal);
        foreach (var key in new[] { "newFindings", "fixed", "criticalNow", "ongoing", "accepted", "suppressed", "ruleChanges",
                     "policyChanges", "becameNotApplicable", "retired", "unavailableChecks" })
        {
            Assert.Contains(L(key, language), empty, StringComparison.Ordinal);
        }
        Assert.DoesNotContain(L("riskDecisions", language), html, StringComparison.Ordinal);
        Assert.DoesNotContain(L("otherChanges", language), html, StringComparison.Ordinal);
        // The quiet week still says what is known: no open issues is not a confirmation, and the silent PC stays named.
        Assert.Contains(L("executive.noOpen", language), Text(html), StringComparison.Ordinal);
        Assert.Contains("KONTOR-MAC2", Text(Section(html, "sources")), StringComparison.Ordinal);

        var legacy = ReportHtml.Render(quiet with { SnapshotVersion = 6, Monitoring = null });
        Assert.Contains("<p class=\"none\">", legacy, StringComparison.Ordinal);
        Assert.DoesNotContain("empty-categories", legacy, StringComparison.Ordinal);
        Assert.DoesNotContain("class=\"sources\"", legacy, StringComparison.Ordinal);
        Assert.Contains("<h2>Microsoft 365</h2>", legacy, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb")] [InlineData("nn")] [InlineData("en")]
    public void A_connection_problem_or_an_old_collection_is_shown_not_hidden(string language)
    {
        var pending = IntegratedReportFixture.CloudOnlyWeek(language) with
        {
            Connection = new("consent_pending", null, null, null, null, null), LastRun = null, Runs = [],
        };
        var html = ReportHtml.Render(pending);
        Assert.Contains("<h2>Microsoft 365</h2>", html, StringComparison.Ordinal);
        var sources = Text(Section(html, "sources"));
        Assert.Contains(L("connection.consent_pending", language), sources, StringComparison.Ordinal);
        Assert.Contains(L("sources.noCollection", language), sources, StringComparison.Ordinal);
        Assert.Contains("class=\"source warn\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain(": Microsoft 365.", sources, StringComparison.Ordinal);
        Assert.Contains(L("executive.noM365", language), Text(html), StringComparison.Ordinal);
        Assert.Contains(L("sources.noCollection", language) + ".", Text(html), StringComparison.Ordinal); // Modules without a run.
        Assert.Contains(L("runsM365", language), Text(html), StringComparison.Ordinal); // Listed as empty: no collection at all.

        var old = IntegratedReportFixture.CloudOnlyWeek(language);
        old = old with { Connection = old.Connection with { LastCollectedAt = End.AddDays(-3) } };
        var stale = ReportHtml.Render(old);
        var oldSources = Text(Section(stale, "sources"));
        Assert.Contains(L("sources.state.stale", language), oldSources, StringComparison.Ordinal);
        Assert.Contains(L("sources.m365.staleNote", language).Replace("{hours}", "48", StringComparison.Ordinal), oldSources,
            StringComparison.Ordinal);
        Assert.Contains(L("executive.m365Stale", language), Text(stale), StringComparison.Ordinal);
    }

    [Fact]
    public void A_pc_is_fresh_only_with_data_inside_the_window_and_never_from_server_calculations()
    {
        var end = End;
        Guid Id(int n) => Guid.Parse("00000000-0000-4000-8000-" + n.ToString("000000000000"));
        CoveragePair Row(int device, string check, DateTimeOffset at, string type = "device") =>
            new(type, type == "volume" ? Id(device) + "/v" : Id(device).ToString(), "PC", check, "required", "pass", null, null, at, true, true, true);
        var coverage = new CoverageResult(end, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, null, null, null, null, null, null,
        [
            Row(2, "WIN-002", end.AddHours(-20), "volume"), // Scanned again after the end: the coverage at the end decides.
            Row(3, "SYS-001", end.AddHours(-1)),             // A server calculation is not data from the PC.
            Row(4, "MAC-002", end.AddDays(-20)),
            Row(8, "WIN-004", end.AddHours(2)),              // Observed after the end does not count.
        ]);
        MonitoredDevice Device(int n, string platform, DateTimeOffset? scan, bool recent = true, int enrolledDays = 60,
            DateTimeOffset? revoked = null) => new(Id(n), "PC-" + n, platform, end.AddDays(-enrolledDays), revoked, scan, recent);
        var result = ReportMonitoringData.Compute(coverage,
        [
            Device(1, "windows", end.AddHours(-10)),
            Device(2, "windows", end.AddHours(5)),
            Device(3, "windows", null),
            Device(4, "macos", end.AddHours(3), recent: false),
            Device(5, "macos", end.AddDays(-4)),
            Device(6, "linux", end.AddDays(-1), revoked: end.AddDays(-1)),
            Device(7, "windows", null, enrolledDays: -1),
            Device(8, "windows", null, enrolledDays: 2),
        ], end, 72, 48);
        var states = result.Devices.ToDictionary(d => d.Name, d => d.State);
        Assert.Equal("fresh", states["PC-1"]);
        Assert.Equal("fresh", states["PC-2"]);
        Assert.Equal("none", states["PC-3"]);
        Assert.Equal("dormant", states["PC-4"]);
        Assert.Equal(end.AddDays(-20), result.Devices.Single(d => d.Name == "PC-4").LastDataAt);
        Assert.Equal("stale", states["PC-5"]);
        Assert.Equal("none", states["PC-8"]);
        Assert.False(states.ContainsKey("PC-6")); // Revoked before the end.
        Assert.False(states.ContainsKey("PC-7")); // Registered after the end.
        Assert.Equal(["windows", "windows", "windows", "windows", "macos", "macos"], result.Devices.Select(d => d.Platform));

        var snapshot = IntegratedReportFixture.PcOnlyWeek("en") with { Monitoring = result };
        // A week of silence (or a registration a week ago without data) needs an answer; four days does not yet.
        Assert.Equal(["PC-3", "PC-4"], ReportMonitoringData.NeedAnswer(snapshot).Select(d => d.Name).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Sources_the_client_does_not_have_are_listed_without_guessing()
    {
        var pcOnly = IntegratedReportFixture.PcOnlyWeek("en");
        Assert.Equal(["sources.out.m365"], ReportMonitoringData.NotMonitored(pcOnly));
        var windowsOnly = pcOnly with { Monitoring = pcOnly.Monitoring! with { Devices = [.. pcOnly.Monitoring.Devices.Where(d => d.Platform == "windows")] } };
        Assert.Equal(["sources.out.m365", "sources.out.mac"], ReportMonitoringData.NotMonitored(windowsOnly));
        Assert.Equal(["sources.out.pcs"], ReportMonitoringData.NotMonitored(IntegratedReportFixture.CloudOnlyWeek("en")));
        // Without the v7 device list the PCs are unknown: they are not claimed to be missing.
        Assert.Equal(["sources.out.m365"], ReportMonitoringData.NotMonitored(pcOnly with { Monitoring = null }));
        Assert.Equal("Oslo", ReportHtml.City("Europe/Oslo"));
        Assert.Equal("New York", ReportHtml.City("America/New_York"));
        Assert.Equal("UTC", ReportHtml.City("UTC"));
    }

    private static string Sheets(string html) =>
        html.Split("<main class=\"report\">", StringSplitOptions.None)[1].Split("</main>", StringSplitOptions.None)[0];

    private static string Sheet(string html, int number) =>
        Sheets(html).Split("<article class=\"sheet\"", StringSplitOptions.None)[number];

    private static string Appendix(string html) => html.Split("<div class=\"technical-appendix\">", StringSplitOptions.None)[1];

    /// <summary>«3 / 4» as the monthly sheets of v7 and v8 write a count.</summary>
    private static string Of(int n, int total, string language) => $"{n} / {total}";

    private static string M(string key, string language)
    {
        var path = Path.Combine(RepoPaths.Root, "src/Sikkerheit.Host/Reports/Monthly/MonthlyReportTexts.json");
        using var json = JsonDocument.Parse(File.ReadAllText(path));
        return json.RootElement.GetProperty(language).GetProperty(key).GetString()!;
    }

    [Theory]
    [InlineData("nb", "oktober")] [InlineData("nn", "oktober")] [InlineData("en", "October")]
    public void Monthly_pc_only_client_answers_for_the_silent_pc_and_sees_microsoft_365_outside_the_agreement(string language, string month)
    {
        var html = Text(ReportHtml.Render(IntegratedReportFixture.PcOnlyMonth(language)));
        var first = Sheet(html, 1);
        var date = TimeZoneInfo.ConvertTime(IntegratedReportFixture.PcOnlyMonth(language).PeriodEnd.AddDays(-10),
            TimeZoneInfo.FindSystemTimeZoneById("Europe/Oslo")).ToString("d MMM yyyy",
            System.Globalization.CultureInfo.GetCultureInfo(language switch { "nb" => "nb-NO", "nn" => "nn-NO", _ => "en-GB" }));
        Assert.Contains(M("d.missing.title", language).Replace("{host}", "KONTOR-MAC2", StringComparison.Ordinal)
            .Replace("{date}", date, StringComparison.Ordinal), first, StringComparison.Ordinal);
        Assert.Contains(M("d.missing.body", language), first, StringComparison.Ordinal);
        Assert.DoesNotContain(M("decisions.none", language), first, StringComparison.Ordinal);
        Assert.Contains(M("k.pcs", language), first, StringComparison.Ordinal);
        Assert.Contains(Of(3, 4, language), first, StringComparison.Ordinal);

        var third = Sheet(html, 3);
        Assert.Contains(M("cov.pcsDesc", language), third, StringComparison.Ordinal);
        Assert.Contains("Windows 2 · macOS 2", third, StringComparison.Ordinal);
        Assert.Contains(M("monthly.lastData", language).Replace("{host}", "KONTOR-MAC2", StringComparison.Ordinal)
            .Replace("{date}", date, StringComparison.Ordinal), third, StringComparison.Ordinal);
        Assert.DoesNotContain("<h3>" + M("cov.m365", language) + "</h3>", third, StringComparison.Ordinal);
        Assert.DoesNotContain(M("cov.m365Desc", language).Replace("{month}", month, StringComparison.Ordinal)
            .Replace("{monthLabel}", month, StringComparison.Ordinal), third, StringComparison.Ordinal);
        Assert.Contains(M("cov.outDesc", language), third, StringComparison.Ordinal);
        Assert.Contains("<span>Microsoft 365</span>", third, StringComparison.Ordinal);
        Assert.DoesNotMatch(@">[^<]*(?:M365|WIN|MAC|SYS|LIN)-\d{3}", Sheets(html));

        // A history cut by retention reads as one sentence: "Ukjent minst siden 1 okt.", not "Ukjent Minst siden".
        var cut = IntegratedReportFixture.PcOnlyMonth(language);
        cut = cut with { Monthly = cut.Monthly! with { Grid = [cut.Monthly.Grid[0] with { SinceTruncated = true }] } };
        var grid = Sheet(Text(ReportHtml.Render(cut)), 3);
        Assert.Contains(" " + M("monthly.sinceAtLeastInline", language).Split('{')[0], grid, StringComparison.Ordinal);
        Assert.DoesNotContain(M("monthly.sinceAtLeast", language).Split('{')[0], grid, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb", "september")] [InlineData("nn", "september")] [InlineData("en", "September")]
    public void Monthly_microsoft_365_only_client_has_no_pc_tile_and_captions_follow_the_month(string language, string month)
    {
        var oslo = TimeZoneInfo.FindSystemTimeZoneById("Europe/Oslo");
        var snapshot = IntegratedReportFixture.CloudOnlyMonth(language);
        var (start, end) = ReportPeriod.Month(oslo, 2026, 9);
        var coverage = snapshot.Monthly!.Days[0].Coverage;
        snapshot = snapshot with
        {
            PeriodStart = start, PeriodEnd = end, IsoWeek = "2026-09",
            Monthly = snapshot.Monthly with
            {
                Grid = [],
                Days = Enumerable.Range(1, 30).Select(day => new MonthlyDay(new(2026, 9, day), coverage,
                    day == 12 ? [] : [new ReportRunCount("completed", null, 1)])).ToArray(),
                Trend = MonthlyReport.TrendWindows(oslo, end).Select(w => new MonthlyWeek(w.Key, w.Start, w.End, w.Partial, 0, 0, 0, 0))
                    .ToArray(),
            },
        };
        var html = Text(ReportHtml.Render(snapshot));
        var first = Sheet(html, 1);
        Assert.Contains("<div class=\"kpis kpis-3\">", first, StringComparison.Ordinal);
        Assert.DoesNotContain(M("k.pcs", language), first, StringComparison.Ordinal);
        Assert.Contains(M("decisions.none", language), first, StringComparison.Ordinal);
        Assert.Empty(snapshot.OpenAtEnd);
        Assert.Contains(M("open.none", language), Sheet(html, 2), StringComparison.Ordinal);
        var third = Sheet(html, 3);
        Assert.Contains("<div class=\"cover-grid covers-2\">", third, StringComparison.Ordinal);
        Assert.DoesNotContain("<h3>" + M("cov.pcs", language) + "</h3>", third, StringComparison.Ordinal);
        var tile = third.Split("<h3>" + M("cov.m365", language) + "</h3>", StringSplitOptions.None)[1].Split("</div>", StringSplitOptions.None)[0];
        Assert.Contains(Of(29, 30, language) + "</p>", tile, StringComparison.Ordinal);
        Assert.Contains(M("cov.m365Desc", language).Replace("{month}", month, StringComparison.Ordinal)
            .Replace("{monthLabel}", month, StringComparison.Ordinal), tile, StringComparison.Ordinal);
        Assert.DoesNotContain(language == "en" ? "October" : "oktober", tile, StringComparison.Ordinal);
        Assert.Contains("<span>" + L("sources.out.pcs", language) + "</span>", third, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb")] [InlineData("nn")] [InlineData("en")]
    public void Monthly_appendix_has_no_second_summary_or_period_line(string language)
    {
        var html = ReportHtml.Render(IntegratedReportFixture.PcOnlyMonth(language));
        var appendix = Appendix(html);
        Assert.DoesNotContain("class=\"executive\"", appendix, StringComparison.Ordinal);
        Assert.DoesNotContain("class=\"sources\"", appendix, StringComparison.Ordinal);
        Assert.DoesNotContain("<h1>", appendix, StringComparison.Ordinal);
        Assert.Single(Regex.Matches(html, "<h1>"));
        Assert.Contains("<h2>" + WebUtility.HtmlEncode(L("appendix.title", language)) + "</h2>", appendix, StringComparison.Ordinal);
        Assert.Single(Regex.Matches(appendix, "<dt>" + Regex.Escape(L("period", language)) + "</dt>"));
        Assert.DoesNotContain("<dd>2026-10</dd>", appendix, StringComparison.Ordinal);
        Assert.Contains(L("devices.title", language), Text(appendix), StringComparison.Ordinal);

        var legacy = Appendix(ReportHtml.Render(MonthlyReportFixture.Snapshot("rolig", language)));
        Assert.Contains("class=\"executive\"", legacy, StringComparison.Ordinal);
        Assert.Equal(2, Regex.Matches(legacy, "<dt>" + Regex.Escape(L("period", language)) + "</dt>").Count);
    }

    [Theory]
    [InlineData("nb")] [InlineData("nn")] [InlineData("en")]
    public void Several_silent_pcs_share_one_answer_with_a_bounded_list(string language)
    {
        var end = MonthlyReportFixture.Snapshot("rolig").PeriodEnd;
        var devices = Enumerable.Range(1, 9).Select(i => new ReportDevice($"PC-{i:00}", "windows", end.AddDays(-90),
                i == 9 ? null : end.AddDays(-8 - i), i == 9 ? "none" : "stale"))
            .Append(new ReportDevice("PC-OK", "windows", end.AddDays(-90), end.AddHours(-3), "fresh")).ToArray();
        var html = Text(ReportHtml.Render(IntegratedReportFixture.PcOnlyMonth(language, devices)));
        var first = Sheet(html, 1);
        Assert.Contains(M("d.missingMany.title", language).Replace("{n}", "9", StringComparison.Ordinal), first, StringComparison.Ordinal);
        Assert.Contains(M("d.missingMany.body", language), first, StringComparison.Ordinal);
        Assert.Contains(M("monthly.moreSilent", language).Replace("{n}", "3", StringComparison.Ordinal), first, StringComparison.Ordinal);
        Assert.Contains("PC-06", first, StringComparison.Ordinal);
        Assert.DoesNotContain("PC-07", first, StringComparison.Ordinal);
        Assert.DoesNotContain("PC-OK", first, StringComparison.Ordinal);
        Assert.Single(Regex.Matches(first, "class=\"decision\""));
        var third = Sheet(html, 3);
        Assert.Contains(Of(1, 10, language), third, StringComparison.Ordinal);
        Assert.Equal(6, Regex.Matches(third, "<li><svg class=\"ico unknown\"").Count);
        // The appendix keeps the whole list for the technician.
        Assert.Contains("PC-09", Appendix(html), StringComparison.Ordinal);
        Assert.Contains(L("deviceState.none", language), Appendix(html), StringComparison.Ordinal);
    }

    [Fact]
    public void Monthly_snapshots_before_v7_keep_the_original_client_sheets()
    {
        var html = ReportHtml.Render(MonthlyReportFixture.Snapshot("travel", "nb"));
        var sheets = Sheets(html);
        Assert.Contains("<div class=\"kpis\">", sheets, StringComparison.Ordinal);
        Assert.DoesNotContain("kpis-3", sheets, StringComparison.Ordinal);
        Assert.DoesNotContain("covers-", sheets, StringComparison.Ordinal);
        Assert.Contains(M("monthly.outside", "nb"), Text(sheets), StringComparison.Ordinal);
        Assert.DoesNotContain(M("cov.outDesc", "nb"), Text(sheets), StringComparison.Ordinal);
        Assert.DoesNotContain(".kpis.kpis-3", html, StringComparison.Ordinal);
        Assert.DoesNotContain(".source-list", html, StringComparison.Ordinal);
    }
}
