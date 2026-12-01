using System.Text.Json;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>Backup jobs in snapshot v8: the per-job judgment of SYS-005/SYS-006 and where the reports show it.</summary>
public sealed class ReportBackupsTests
{
    private static readonly DateTimeOffset End = IntegratedReportFixture.End;

    private static JsonElement Json(string text) => JsonDocument.Parse(text).RootElement.Clone();

    private static JsonElement Evidence(DateTimeOffset observed) => Json($$"""
        {"observedAt":"{{observed:O}}","complete":true,"workloads":[
          {"id":"veeam-vbr:k3-hv01:daily-vms","lastSuccessAt":"{{End.AddHours(-6):O}}","lastAttemptAt":"{{End.AddHours(-6):O}}",
           "lastAttemptStatus":"success","retentionDays":30,"immutable":true,
           "lastRestoreTestAt":"{{End.AddDays(-20):O}}","lastRestoreTestResult":"success"},
          {"id":"wsb:k3-dc01:scheduled","lastSuccessAt":"{{End.AddDays(-4):O}}","lastAttemptAt":"{{End.AddHours(-5):O}}",
           "lastAttemptStatus":"failed","retentionDays":14,"immutable":null,
           "lastRestoreTestAt":null,"lastRestoreTestResult":"unknown"}]}
        """);

    private static readonly JsonElement BackupPolicy = Json("""
        {"expectedWorkloadIds":["veeam-vbr:k3-hv01:daily-vms","wsb:k3-dc01:scheduled","veeam-agent:k3-fs01:files"],
         "maxBackupAgeHours":36,"minimumRetentionDays":7,"requireImmutable":false,"maxSnapshotAgeHours":48}
        """);

    private static readonly JsonElement RestorePolicy = Json("""
        {"expectedWorkloadIds":["veeam-vbr:k3-hv01:daily-vms"],"maxRestoreTestAgeDays":180,"maxSnapshotAgeHours":48}
        """);

    public static ReportBackups Sample() =>
        ReportBackupData.Compute(Evidence(End.AddHours(-2)), Evidence(End.AddHours(-2)), BackupPolicy, RestorePolicy, End);

    [Fact]
    public void Each_expected_job_gets_the_check_judgment_and_a_missing_job_is_a_problem()
    {
        var backups = Sample();
        Assert.True(backups.Fresh);
        Assert.Equal(["files", "daily-vms", "scheduled"], backups.Jobs.Select(j => j.Job));
        var vms = backups.Jobs[1];
        Assert.Equal(("Veeam B&R", "K3-HV01", "ok", (string?)"ok"), (vms.Product, vms.Server, vms.State, vms.RestoreState));
        // A job without facts is a problem, as in SYS-005; SYS-006 does not watch it, so it has no restore state.
        Assert.Equal(("fail", (string?)null), (backups.Jobs[0].State, backups.Jobs[0].RestoreState));
        Assert.Null(backups.Jobs[0].LastSuccessAt);
        // A failed run after the last success, older than 36 hours, is a problem.
        Assert.Equal("fail", backups.Jobs[2].State);
        Assert.Equal((1, 2, 0), (backups.Ok, backups.Failed, backups.Unknown));
    }

    [Fact]
    public void Old_facts_are_shown_but_never_counted_as_in_order()
    {
        var backups = ReportBackupData.Compute(Evidence(End.AddDays(-5)), null, BackupPolicy, null, End);
        Assert.False(backups.Fresh);
        Assert.All(backups.Jobs, job => Assert.Equal("unknown", job.State));
        Assert.All(backups.Jobs, job => Assert.Null(job.RestoreState));
        Assert.NotNull(backups.Jobs[1].LastSuccessAt);
        Assert.Equal(0, backups.Ok);
    }

    [Theory]
    [InlineData("null")]
    [InlineData("{\"observedAt\":null,\"complete\":null,\"workloads\":[]}")]
    [InlineData("{\"observedAt\":\"2026-10-11T20:00:00Z\",\"complete\":true,\"workloads\":[{\"id\":\"veeam-vbr:k3-hv01:daily-vms\"}]}")]
    public void A_document_of_another_shape_is_no_source_and_does_not_break_the_report(string document)
    {
        var backups = ReportBackupData.Compute(Json(document), Json(document), BackupPolicy, RestorePolicy, End);
        Assert.False(backups.Fresh);
        Assert.Null(backups.ObservedAt);
        Assert.All(backups.Jobs, job => Assert.Equal(("unknown", (DateTimeOffset?)null), (job.State, job.LastSuccessAt)));
    }

    [Theory]
    [InlineData("nb", "Sikkerhetskopi", "1 av 3 jobber i orden")]
    [InlineData("nn", "Tryggingskopi", "1 av 3 jobbar i orden")]
    [InlineData("en", "Backups", "1 of 3 jobs in order")]
    public void Snapshot_v8_shows_the_jobs_in_the_week_and_on_the_monthly_client_page(string language, string title, string summary)
    {
        var week = IntegratedReportFixture.PcOnlyWeek(language) with { Backups = Sample() };
        var html = ReportHtml.Render(week);
        Assert.Contains("<h2>" + title + "</h2>", html, StringComparison.Ordinal);
        Assert.Contains(summary, html, StringComparison.Ordinal);
        Assert.Contains("daily-vms", html, StringComparison.Ordinal);
        Assert.DoesNotContain("k3-hv01:", html, StringComparison.Ordinal);

        var month = MonthlyReportHtml.Render(IntegratedReportFixture.PcOnlyMonth(language) with { Backups = Sample() });
        var page3 = month.Split("<article class=\"sheet\"")[3];
        Assert.Contains("covers-3", page3, StringComparison.Ordinal);
        Assert.Contains("1 / 3", page3, StringComparison.Ordinal);
        Assert.Contains("scheduled (K3&#x2011;DC01)", page3, StringComparison.Ordinal);
        Assert.Contains("files (K3&#x2011;FS01)", page3, StringComparison.Ordinal);
        if (Environment.GetEnvironmentVariable("BACKUP_REPORT_OUT") is { } output)
        {
            File.WriteAllText(Path.Combine(output, $"week-{language}.html"), html);
            File.WriteAllText(Path.Combine(output, $"month-{language}.html"), month);
        }
    }

    [Fact]
    public void Snapshot_v7_keeps_its_bytes_even_with_backup_data()
    {
        var week = IntegratedReportFixture.PcOnlyWeek("nn") with { SnapshotVersion = 7 };
        Assert.Equal(ReportHtml.Render(week), ReportHtml.Render(week with { Backups = Sample() }));
        var month = IntegratedReportFixture.PcOnlyMonth("nn") with { SnapshotVersion = 7 };
        var html = MonthlyReportHtml.Render(month);
        Assert.Equal(html, MonthlyReportHtml.Render(month with { Backups = Sample() }));
        Assert.DoesNotContain("covers-4", html, StringComparison.Ordinal);
    }
}
