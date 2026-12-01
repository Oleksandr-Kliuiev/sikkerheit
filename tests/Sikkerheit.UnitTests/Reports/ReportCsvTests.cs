using System.Text;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>The CSV table of a report: a BOM, one row per open finding, no formulas from device-controlled strings.</summary>
public sealed class ReportCsvTests
{
    private static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-10-04T22:00:00Z");
    private static readonly DateTimeOffset End = DateTimeOffset.Parse("2026-10-11T22:00:00Z");

    private static ReportSnapshot Snapshot(string language, params ReportOpenFinding[] open) =>
        new(ReportSnapshot.CurrentVersion, Guid.NewGuid(), Guid.NewGuid(), "Fjord; \"AS\"", "Europe/Oslo", language, "2026-W41",
            Start, End, End.AddHours(8), [1], new ReportConnection("active", null, null, null, null, null), null, [], [], open, [],
            [], new CoverageResult(End, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, null, null, null, 0, 0, null, []), false);

    private static string Text(byte[] csv) => Encoding.UTF8.GetString(csv, 3, csv.Length - 3);

    [Fact]
    public void Starts_with_a_byte_order_mark_and_one_row_per_open_finding_in_the_report_language()
    {
        var subject = new ReportSubject("user", "u1", "kari@fjord.example");
        var csv = ReportCsv.Render(Snapshot("en",
            new ReportOpenFinding(Guid.NewGuid(), "M365-001", subject, "warning", "new", Start.AddDays(1), true),
            new ReportOpenFinding(Guid.NewGuid(), "M365-002", subject, "critical", "in_progress", Start.AddDays(-20), false)));
        Assert.Equal([0xEF, 0xBB, 0xBF], csv[..3]);
        var lines = Text(csv).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(3, lines.Length);
        Assert.StartsWith("Week;Customer;Check ID;Check;Type;Applies to;Severity;Status;Opened;new in the period", lines[0], StringComparison.Ordinal);
        Assert.Contains(";Critical;In progress;", lines[1], StringComparison.Ordinal);
        Assert.Contains("\"Fjord; \"\"AS\"\"\"", lines[1], StringComparison.Ordinal);
        Assert.EndsWith(";2026-10-06 00:00;Yes", lines[2], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("=HYPERLINK(\"x\")", "\"'=HYPERLINK(\"\"x\"\")\"")]
    [InlineData("+1", "'+1")]
    [InlineData("-2", "'-2")]
    [InlineData("@SUM(A1)", "'@SUM(A1)")]
    [InlineData("  =SUM(A1)", "'  =SUM(A1)")]
    [InlineData("\t+1", "'\t+1")]
    [InlineData("\r-1", "\"'\r-1\"")]
    [InlineData("\n@SUM(A1)", "\"'\n@SUM(A1)\"")]
    [InlineData("line1\r\nline2", "\"line1\r\nline2\"")]
    [InlineData("a\"b", "\"a\"\"b\"")]
    [InlineData("a;b", "\"a;b\"")]
    [InlineData("plain", "plain")]
    public void Cells_never_start_a_formula(string value, string expected) => Assert.Equal(expected, ReportCsv.Cell(value));

    [Fact]
    public void A_device_name_with_a_formula_is_neutralized_in_the_table()
    {
        var csv = ReportCsv.Render(Snapshot("nb",
            new ReportOpenFinding(Guid.NewGuid(), "WIN-001", new ReportSubject("device", "d1", "=cmd|' /C calc'!A0"), "critical", "new", Start, false)));
        Assert.Contains(";'=cmd|' /C calc'!A0;", Text(csv), StringComparison.Ordinal);
    }
}
