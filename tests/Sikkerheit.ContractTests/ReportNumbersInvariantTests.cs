using System.Net;
using System.Text.RegularExpressions;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>One number and one name per check in a report (05 «Снимок v16»).</summary>
[Enforcement("worker")]
public sealed class ReportNumbersInvariantTests(PostgresFixture postgres) : ReportCompositionContext(postgres)
{
    private static readonly DateTimeOffset From = DateTimeOffset.Parse("2026-11-29T23:00:00Z");
    private static readonly DateTimeOffset Until = From.AddDays(7);

    private static string Text(string html) => Regex.Replace(WebUtility.HtmlDecode(Regex.Replace(html, "<[^>]+>", " ")), @"\s+", " ");

    private static string Block(string html, string id) =>
        Text(string.Join(" ", html.Split($"data-block=\"{id}\"").Skip(1).Select(part => part.Split("data-block=\"")[0])));

    /// <summary>Seven PCs, the seventh silent. Outdated software was found on all seven and closed on the sixth; the firewall is in order on the six that answer.</summary>
    private static ReportSnapshot Week(int version)
    {
        ReportSubject Pc(int i) => new("device", $"d{i}", $"PC-{i}");
        var devices = Enumerable.Range(1, 7).Select(i => new ReportDevice($"PC-{i}", "windows", From.AddDays(-30), i == 7 ? From.AddDays(2) : Until.AddHours(-1),
            i == 7 ? "stale" : "fresh", Guid.NewGuid())).ToList();
        var ids = Enumerable.Range(1, 7).ToDictionary(i => i, _ => Guid.NewGuid());
        var events = Enumerable.Range(1, 7).Select(i => new ReportEvent(ids[i], "WIN-016", Pc(i), "opened", "source_change", "warning", From.AddDays(1).AddHours(i)))
            .Append(new ReportEvent(ids[6], "WIN-016", Pc(6), "resolved", "source_change", "warning", From.AddDays(4))).ToList();
        var open = Enumerable.Range(1, 7).Where(i => i != 6)
            .Select(i => new ReportOpenFinding(ids[i], "WIN-016", Pc(i), "warning", "new", From.AddDays(1).AddHours(i), true)).ToList();
        CoveragePair Pair(int i, string check, string result) => new("device", $"d{i}", $"PC-{i}", check, "required", result, result == "fail" ? "warning" : null, null,
            i == 7 ? From.AddDays(2) : Until.AddHours(-1), i != 7, i != 7, true);
        var rows = Enumerable.Range(1, 7).SelectMany(i => new[] { Pair(i, "WIN-016", i == 6 ? "pass" : "fail"), Pair(i, "WIN-005", "pass") }).ToList();
        var coverage = new CoverageResult(Until, 1, 14, 7, 5, 2, 0, 0, 0, 0, 0, 0.86, 0.5, 0.14, 14, 12, 0.86, rows);
        return new ReportSnapshot(version, Guid.NewGuid(), Guid.NewGuid(), "Kontrakt AS", "Europe/Oslo", "nb", "2026-W49", From, Until, Until.AddHours(1), [1],
            new("not_connected", null, null, null, null, null), null, [], events, open, [], [], coverage, false, Kind: "weekly", Monitoring: new(72, 48, devices),
            Weekly: new([new MonthlyFix(events[^1], "unattributed")], null));
    }

    [Fact]
    [Invariant("INV-357")]
    public void From_v16_a_check_has_one_number_and_one_name_and_a_partly_answered_check_is_neither_unknown_nor_in_order()
    {
        var html = ReportHtml.Render(Week(ReportSnapshot.CurrentVersion));
        Assert.True(ReportSnapshot.CurrentVersion >= ReportChecklist.OneNumberVersion);
        var client = Text(html[html.LastIndexOf("</style>", StringComparison.Ordinal)..html.IndexOf("data-block=\"appendix\"", StringComparison.Ordinal)]);
        // The negative example: «7», «6» and «5 av 7 PC-er» for one check, under three names.
        Assert.Contains("6 av 7 PC-er · åpent siden", Block(html, "wsummary"), StringComparison.Ordinal);
        Assert.Contains("6 av 7 PC-er siden", Block(html, "wopen"), StringComparison.Ordinal);
        Assert.Contains("Utdatert programvare: 6 av 7 PC-er (PC-1, PC-2, PC-3 og 3 til)", Block(html, "checks"), StringComparison.Ordinal);
        Assert.DoesNotContain("5 av 7 PC-er", client, StringComparison.Ordinal);
        Assert.DoesNotContain("7 av 7 PC-er", client, StringComparison.Ordinal);
        // What was found and closed is a count of issues.
        Assert.Contains("Hovedsakelig: Utdatert programvare (7).", Block(html, "wsummary"), StringComparison.Ordinal);
        Assert.Contains("Utdatert programvare: PC-6", Block(html, "wfixed"), StringComparison.Ordinal);
        // One name: the control is named once, in the list of checks, and the title of a single issue is not used beside the plural one.
        Assert.Single(Regex.Matches(Text(html), "Programvareoppdateringer og sårbarheter"));
        Assert.DoesNotContain("Utdatert eller sårbar programvare", Text(html), StringComparison.Ordinal);
        // The PC with an open issue and no fresh answer is a deviation; six PCs in order and one silent is «Delvis kontrollert».
        var lines = ReportChecklist.Build(Week(ReportSnapshot.CurrentVersion)).ToDictionary(l => l.CheckId);
        Assert.Equal(("warning", 6, 0), (lines["WIN-016"].State, lines["WIN-016"].Fail, lines["WIN-016"].Unknown));
        Assert.Equal(("partial", 7, 1), (lines["WIN-005"].State, lines["WIN-005"].Total, lines["WIN-005"].Unknown));
        Assert.Contains("Brannmur Delvis kontrollert 6 av 7 PC-er i orden · 1 av 7 PC-er uten ferskt svar", Block(html, "checks"), StringComparison.Ordinal);
        Assert.DoesNotContain("Brannmur I orden", client, StringComparison.Ordinal);
        Assert.DoesNotContain("Brannmur Ukjent", client, StringComparison.Ordinal);
        // A report delivered as v15 keeps what it said.
        var delivered = Text(ReportHtml.Render(Week(15)));
        Assert.Contains("Utdatert programvare (7 av 7 PC-er)", delivered, StringComparison.Ordinal);
        Assert.Contains("Avvik på 5 av 7 PC-er", delivered, StringComparison.Ordinal);
        Assert.Contains("Brannmur Ukjent", delivered, StringComparison.Ordinal);
        Assert.Equal("unknown", ReportChecklist.Build(Week(15)).Single(l => l.CheckId == "WIN-005").State);
    }
}
