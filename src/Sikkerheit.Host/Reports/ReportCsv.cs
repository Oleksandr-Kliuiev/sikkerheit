using System.Globalization;
using System.Text;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// The open findings of a report as a CSV table for a spreadsheet: one row per finding open at periodEnd, in the report
/// language and time zone. UTF-8 with a byte order mark and «;» as separator so that Excel in a Norwegian locale opens it
/// without an import dialog. Device-controlled strings never start a formula (CSV injection).
/// </summary>
public static class ReportCsv
{
    private const char Separator = ';';

    public static byte[] Render(ReportSnapshot snapshot)
    {
        var language = snapshot.Language;
        var zone = TimeZoneInfo.FindSystemTimeZoneById(snapshot.Timezone);
        string T(string key) => ReportTexts.Get(key, language);
        var csv = new StringBuilder();
        var facts = snapshot.SnapshotVersion >= ReportOutcomes.Version ? new ReportFacts(snapshot) : null;
        var first = facts?.New.Select(e => e.FindingId).ToHashSet();
        Row(csv, [T(snapshot.Kind == "monthly" ? "period" : "week"), T("organization"), T("csv.checkId"), T("col.check"), T("csv.subjectType"), T("col.subject"),
            T("col.severity"), T("col.status"), T("col.openedAt"), T("newMarker"),
            .. facts is null ? Array.Empty<string>() : new[] { T("read.freshFailure"), T("read.confirmedDate") }]);
        var week = snapshot.Kind == "monthly" ? snapshot.PeriodKey : snapshot.IsoWeek[6..] + " " + snapshot.IsoWeek[..4];
        foreach (var o in snapshot.OpenAtEnd.OrderBy(o => o.Severity == "critical" ? 0 : 1).ThenBy(o => o.CheckId, StringComparer.Ordinal)
                     .ThenBy(o => o.Subject.Name ?? o.Subject.Key, StringComparer.Ordinal))
        {
            Row(csv, [week, snapshot.OrganizationName, o.CheckId, ReportNames.Finding(o.CheckId, language, snapshot.SnapshotVersion), o.Subject.Type,
                Subject(o.Subject, T), T("severity." + o.Severity), T("workflow." + o.WorkflowState),
                TimeZoneInfo.ConvertTime(o.OpenedAt, zone).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture),
                (first?.Contains(o.FindingId) ?? o.NewInPeriod) ? T("yes") : T("no"),
                .. facts is null ? Array.Empty<string>() : new[] {
                    T(facts.Unconfirmed.Contains(o.FindingId) ? "no" : "yes"),
                    o.LastFailureAt is { } at ? TimeZoneInfo.ConvertTime(at, zone).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : "" }]);
        }
        return Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(csv.ToString())).ToArray();
    }

    private static string Subject(ReportSubject subject, Func<string, string> t) =>
        subject.Type == "tenant" ? t("wholeTenant") : !string.IsNullOrWhiteSpace(subject.Name) ? subject.Name
            : subject.Type == "device" ? t("device") : subject.Type == "volume" ? t("systemVolume") : subject.Key;

    private static void Row(StringBuilder csv, params string[] cells)
    {
        csv.AppendJoin(Separator, cells.Select(Cell)).Append("\r\n");
    }

    /// <summary>
    /// Quoted when it holds the separator, a quote or a line break. A cell that starts with = + - @ tab or CR is a formula
    /// for a spreadsheet, so it gets a leading apostrophe and stays text.
    /// </summary>
    internal static string Cell(string value)
    {
        var significant = value.AsSpan().TrimStart();
        if (value.Length > 0 && (value[0] is '\t' or '\r' or '\n'
            || !significant.IsEmpty && significant[0] is '=' or '+' or '-' or '@'))
        {
            value = "'" + value;
        }
        return value.IndexOfAny([Separator, '"', '\r', '\n']) >= 0 ? "\"" + value.Replace("\"", "\"\"") + "\"" : value;
    }
}
