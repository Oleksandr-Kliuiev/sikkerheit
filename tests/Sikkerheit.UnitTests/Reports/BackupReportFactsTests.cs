using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class BackupReportFactsTests
{
    private const string Evidence = """
        {"provider":"windows-eventlog","observedAt":"2026-11-03T05:00:00Z","complete":true,"workloads":[
         {"id":"wsb:k3-hv02:scheduled","lastSuccessAt":null,"lastAttemptAt":"2026-11-02T21:00:00Z","lastAttemptStatus":"failed",
          "retentionDays":null,"immutable":null,"lastRestoreTestAt":null,"lastRestoreTestResult":"unknown"},
         {"id":"veeam-vbr:k3-hv01:daily-vms","lastSuccessAt":"2026-11-03T01:30:00Z","lastAttemptAt":"2026-11-03T01:30:00Z",
          "lastAttemptStatus":"success","retentionDays":60,"immutable":true,"lastRestoreTestAt":"2026-10-08T10:00:00Z",
          "lastRestoreTestResult":"success"}]}
        """;

    [Fact]
    public void Each_job_is_one_line_in_the_report_language_with_product_server_and_times()
    {
        var facts = NativeReportFacts.Read("SYS-005", Evidence, "nn");
        Assert.Equal(["Veeam B&R · K3-HV01 · daily-vms", "Windows Server Backup · K3-HV02 · scheduled"], facts.Select(f => f.Label));
        Assert.Contains("2026-11-03 01:30", facts[0].Value);
        Assert.Contains("vellukka", facts[0].Value);
        Assert.Contains("60", facts[0].Value);
        Assert.Contains("feila", facts[1].Value);
        Assert.DoesNotContain("veeam-vbr", string.Join(" ", facts.Select(f => f.Label + f.Value)));
    }

    [Fact]
    public void Restore_tests_and_missing_evidence_are_said_plainly()
    {
        var restore = NativeReportFacts.Read("SYS-006", Evidence, "en");
        Assert.Contains("succeeded, 2026-10-08 10:00", restore[0].Value);
        Assert.Contains("unknown", restore[1].Value);
        Assert.Single(NativeReportFacts.Read("SYS-005", null, "nb"));
    }
}
