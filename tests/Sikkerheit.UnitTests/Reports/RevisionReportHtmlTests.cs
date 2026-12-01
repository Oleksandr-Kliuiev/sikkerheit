using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class RevisionReportHtmlTests
{
    /// <summary>
    /// The boss's revision for Are Treindustrier. From layout 2 the draft also holds what the policy only reports (counted as
    /// unknown in the metrics), a check that was informational at the last revision, and equipment without a version.
    /// </summary>
    internal static RevisionReportModel Sample(string language, bool draft = false, int layout = 1)
    {
        var at = new DateTimeOffset(2026, 11, 3, 23, 0, 0, TimeSpan.Zero);
        RevisionMetricDto[] metrics = [new("SYS-003", 47, 10, 7), new("SYS-002", 40, 24, 0), new("WIN-002", 58, 2, 4), new("SYS-005", 6, 1, 0)];
        RevisionMetricDto[] previous = [new("SYS-003", 44, 12, 8, true), new("SYS-002", 30, 34, 0, true)];
        RevisionDeviceDto[] devices = [new("switch", "HPE Aruba 2530-48G", "J9772A", "YA.16.11.0018", "not_possible", "Venter på ny fiks frå HPE"),
            new("nas", "Synology RS816", null, "7.1.1-42962 Update 9", "checked", null)];
        IReadOnlyList<string>? informational = null;
        if (layout >= 2)
        {
            metrics = [.. metrics, new("M365-001", 40, 3, 3), new("WIN-003", 0, 0, 64), new("WIN-008", 0, 0, 64), new("SYS-010", 0, 0, 64)];
            previous = [.. previous, new("M365-001", 0, 0, 46, true)];
            devices = [.. devices, new("ups", "APC Smart-UPS 1500", null, null, "checked", null)];
            informational = ["WIN-003", "WIN-008", "SYS-010"];
        }
        var revision = new RevisionDto(Guid.NewGuid(), "2-2026", draft ? "draft" : "final", at.AddDays(-202), at,
            [Guid.NewGuid()], ["Oppgradert Aruba 6000 og sjekka tilgjengelege oppdateringar.", "Oppdatert Hyper-V server K3-HV01 med BIOS og iDRAC."],
            [new("network", "attention", "Aruba 2530 kan ikkje oppgraderast pga. feil i firmware."), new("ups", "attention", "Batteri har gått over tid, sjølvtest OK."),
             new("restore_test", "ok", "Testa restore frå Veeam og immutable filtenar."), new("response_plan", "not_checked", null)],
            devices,
            [new(Guid.NewGuid(), "Anders Nordmann"), new(Guid.NewGuid(), "Kari Nordmann")],
            [new(Guid.NewGuid(), "Lage ein responsplan for korleis ein handterer eit dataangrep.", "open", Guid.NewGuid(), at),
             new(Guid.NewGuid(), "Bør ha backup av M365.", "in_progress", Guid.NewGuid(), at),
             new(Guid.NewGuid(), "Fjerne private program og spel.", "done", Guid.NewGuid(), at)],
            metrics, previous, "1-2026", at, Guid.NewGuid(), draft ? null : at, null, 3,
            new RevisionBackupsDto(7, 6, 1, 0, at.AddDays(-42)), new RevisionDirectoryDto(at.AddHours(-17), true, 90, 46, 3, 58, 9, 2));
        return new RevisionReportModel(revision, "Are Treindustrier Kaupanger", language, "Europe/Oslo", draft, layout, informational);
    }

    private static string T(string key, string language, params (string, string)[] values) => RevisionReportTexts.Get(key, language, values);

    private static string Visible(string html) => Regex.Replace(System.Net.WebUtility.HtmlDecode(Regex.Replace(
        Regex.Replace(html, "<style>.*?</style>", "", RegexOptions.Singleline), "<[^>]+>", " ")), @"\s+", " ");

    [Theory]
    [InlineData("nb"), InlineData("nn"), InlineData("en")]
    public void Report_reads_like_the_revision_report_and_stays_static(string language)
    {
        var html = RevisionReportHtml.Build(Sample(language));
        if (Environment.GetEnvironmentVariable("REVISION_REPORT_OUT") is { Length: > 0 } dir)
        {
            File.WriteAllText(Path.Combine(dir, $"revision-{language}.html"), html);
            File.WriteAllText(Path.Combine(dir, $"revision-{language}-draft.html"), RevisionReportHtml.Build(Sample(language, draft: true)));
        }
        Assert.Contains("2-2026", html);
        Assert.Contains("47 av 64 (73 %)".Replace("av", language == "en" ? "of" : "av"), html);
        Assert.Contains(language == "en" ? "up from 69 %" : language == "nn" ? "opp frå 69 %" : "opp fra 69 %", html);
        Assert.Contains(language == "en" ? "6 of 7 jobs backed up in order" : language == "nn" ? "6 av 7 jobbar tok kopi i orden" : "6 av 7 jobber tok kopi i orden", html);
        Assert.Contains(language == "en" ? "2 domain administrators" : language == "nn" ? "2 domeneadministratorar" : "2 domeneadministratorer", html);
        // The per-job line replaces the organization-level SYS-005 row.
        Assert.DoesNotContain("6 av 7 (86 %)".Replace("av", language == "en" ? "of" : "av"), html);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("http", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// A revision finalized before layouts is rendered from its stored snapshot exactly as before: percentages and the names it had.
    /// The digests were taken from the committed renderer.
    /// </summary>
    [Theory]
    [InlineData("nb", false, "7dc3df781a5ec2312d974b45c91a5e61f5af2fe5c3f7950439fc2a092f865fad")]
    [InlineData("nn", false, "cd92862fa246fe449766a2d856b9c5c9d5de6429a380ea71e7edcf6508c333ac")]
    // en as the service renders it (Linux, ICU 74: «23 Sept 2026»); the digest was first taken on macOS. See ReportCulture.
    [InlineData("en", false, "7c77947112a5ed5e56fef9fa66437e0cb06e2f06b167cdb55fe9eae90b2dbad7")]
    [InlineData("nb", true, "4009052a059303319a2dabbbd3fce9db69eed2ca7b66af960577972704ffc6e9")]
    public void A_revision_finalized_before_layouts_keeps_its_report(string language, bool draft, string digest)
    {
        var html = RevisionReportHtml.Build(Sample(language, draft));
        Assert.Equal(digest, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(html))));
        Assert.Contains(ReportTexts.Get("information.SYS-003", language), html, StringComparison.Ordinal);
        if (language != "en") Assert.DoesNotContain(CheckNames.Name("SYS-003", language), html, StringComparison.Ordinal); // Same words in en.
        Assert.DoesNotContain(T("v2.checkedLead", language), html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb"), InlineData("nn"), InlineData("en")]
    public void Layout_2_counts_check_points_without_percentages_and_names_informational_checks_apart(string language)
    {
        var html = RevisionReportHtml.Build(Sample(language, layout: RevisionReportHtml.CurrentLayout));
        var text = Visible(html);
        var table = Visible(html.Split("<tbody>")[1].Split("</tbody>")[0]);
        Assert.DoesNotContain("%", text, StringComparison.Ordinal);
        Assert.Contains(T("v2.checkedLead", language), text, StringComparison.Ordinal);
        Assert.Contains(CheckNames.Name("SYS-003", language) + " " + T("v2.share.other", language, ("ok", "47"), ("all", "64")) + " 10 7 "
            + T("v2.trendUp", language, ("ok", "44"), ("all", "64")), table, StringComparison.Ordinal);
        Assert.Contains(T("v2.trendUp", language, ("ok", "30"), ("all", "64")), table, StringComparison.Ordinal);
        // Informational at the last revision (only unknown then): not a fall to zero, «not measured».
        Assert.Contains(CheckNames.Name("M365-001", language) + " " + T("v2.share.other", language, ("ok", "40"), ("all", "46")) + " 3 3 "
            + T("v2.trendNotMeasured", language), table, StringComparison.Ordinal);
        Assert.Contains(T("v2.trendNone", language), table, StringComparison.Ordinal); // WIN-002 has no previous figure.
        // What the policy only reports is named apart: no row, no «Ikke målt» of 64.
        foreach (var id in new[] { "WIN-003", "WIN-008", "SYS-010" }) Assert.DoesNotContain(CheckNames.Name(id, language), table, StringComparison.Ordinal);
        Assert.Contains(T("v2.informational", language, ("checks", string.Join(", ", new[] { "WIN-003", "WIN-008", "SYS-010" }
            .Select(id => CheckNames.Name(id, language))))), text, StringComparison.Ordinal);
        Assert.DoesNotContain(">64<", html, StringComparison.Ordinal);
        if (language != "en") Assert.DoesNotContain(ReportTexts.Get("information.SYS-003", language), html, StringComparison.Ordinal);
        // No dash stands for a missing value.
        Assert.DoesNotContain(">–<", html, StringComparison.Ordinal);
        Assert.Contains("APC Smart-UPS 1500 " + T("kind.ups", language) + " " + T("v2.unknown", language), text, StringComparison.Ordinal);
        Assert.Contains(T("manualNote", language), text, StringComparison.Ordinal);
        var draft = RevisionReportHtml.Build(Sample(language, draft: true, layout: RevisionReportHtml.CurrentLayout));
        Assert.Contains(T("draft", language), draft, StringComparison.Ordinal);
        Assert.Contains(T("v2.share.other", language, ("ok", "47"), ("all", "64")), draft, StringComparison.Ordinal);
    }

    [Fact]
    public void Layout_2_without_earlier_figures_says_so_once_instead_of_a_column_of_dashes()
    {
        var model = Sample("nb", layout: RevisionReportHtml.CurrentLayout);
        var html = RevisionReportHtml.Build(model with { Revision = model.Revision with { PreviousMetrics = [], PreviousNumber = null } });
        Assert.DoesNotContain(T("trend", "nb"), html, StringComparison.Ordinal);
        Assert.Single(Regex.Matches(html, Regex.Escape(T("v2.noPrevious", "nb"))));
        var none = model with { Revision = model.Revision with { Metrics = [.. model.Revision.Metrics.Where(m => m.CheckId != "SYS-002")] } };
        Assert.Contains(T("v2.noPoints", "nb"), RevisionReportHtml.Build(none), StringComparison.Ordinal);
        Assert.Contains(T("v2.trendWas", "nb", ("ok", "30"), ("all", "64")), RevisionReportHtml.Build(none), StringComparison.Ordinal);
    }

    /// <summary>A final revision's snapshot is JSON in the database; one stored before the layout field reads as layout 1.</summary>
    [Fact]
    public void A_revision_snapshot_stored_before_layouts_reads_as_layout_1()
    {
        var model = Sample("nb");
        var snapshot = new RevisionSnapshot(model.Revision, model.OrganizationName, "nb", "Europe/Oslo", ["WIN-003"], RevisionReportHtml.CurrentLayout);
        var node = JsonSerializer.SerializeToNode(snapshot, ApiJson.Options)!.AsObject();
        Assert.Equal(2, node["layout"]!.GetValue<int>());
        Assert.Equal("WIN-003", node["informationalChecks"]![0]!.GetValue<string>());
        Assert.Equal(snapshot.Revision.Number, JsonSerializer.Deserialize<RevisionSnapshot>(node.ToJsonString(), ApiJson.Options)!.Revision.Number);
        node.Remove("layout");
        node.Remove("informationalChecks");
        var stored = JsonSerializer.Deserialize<RevisionSnapshot>(node.ToJsonString(), ApiJson.Options)!;
        Assert.Equal(1, stored.Layout);
        Assert.Null(stored.InformationalChecks);
        Assert.Equal(model.Revision.Metrics, stored.Revision.Metrics);
        var html = RevisionReportHtml.Build(new RevisionReportModel(stored.Revision, stored.OrganizationName, stored.Language, stored.Timezone,
            Draft: false, stored.Layout, stored.InformationalChecks));
        Assert.Equal(RevisionReportHtml.Build(model), html);
    }

    [Fact]
    public void Informational_metric_checks_are_named_apart_while_the_metrics_keep_counting_them_as_unknown()
    {
        CoveragePair Pair(string check, string category, string? result, bool fresh, bool active = true) =>
            new("device", Guid.NewGuid().ToString(), "PC", check, category, result, null, null, null, fresh, false, active);
        var coverage = new CoverageResult(DateTimeOffset.UnixEpoch, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, null, null, null, null, null, null,
        [
            Pair("WIN-003", "informational", null, false), Pair("WIN-003", "informational", null, false),
            Pair("WIN-008", "informational", null, false, active: false),
            Pair("SYS-003", "required", "pass", true), Pair("SYS-003", "required", null, false),
        ]);
        Assert.Equal(["WIN-003"], Revisions.InformationalMetricChecks(coverage));
        // INV-314: the metrics and the API keep them as unknown; only the report says what they are.
        Assert.Contains(new RevisionMetricDto("WIN-003", 0, 0, 2), Revisions.Metrics(coverage));
        Assert.Contains(new RevisionMetricDto("SYS-003", 1, 0, 1), Revisions.Metrics(coverage));
    }
}
