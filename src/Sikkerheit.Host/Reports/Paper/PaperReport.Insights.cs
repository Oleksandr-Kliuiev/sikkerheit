namespace Sikkerheit.Host.Reports;

internal sealed partial class PaperReport
{
    private void Insights()
    {
        if (_s.SnapshotVersion < 19 || _s.Insights is not { } insights) return;
        _html.Append("<div class=\"insights\"><h3>").Append(E(T(Weekly ? "ins.week" : "ins.month"))).Append("</h3>");
        void Line(string text) => _html.Append("<p>").Append(E(text)).Append("</p>");
        if (insights.Previous is { } before)
        {
            Line(T("ins.change", ("before", before.NewFindings), ("now", _f.Period.NewFindings),
                ("then", before.ConfirmedFixes), ("fixed", _f.Period.ConfirmedFixes)));
        }
        else Note(T("ins.none"));
        if (!Weekly)
        {
            var points = insights.History.Where(p => p.MonthsAgo is 3 or 6 or 12).ToList();
            if (points.Any(p => p.Critical.HasValue && p.Warning.HasValue))
            {
                _html.Append("<h3>").Append(E(T("ins.open"))).Append("</h3><dl>");
                foreach (var point in points.OrderByDescending(p => p.MonthsAgo))
                {
                    var value = point.Critical is int c && point.Warning is int w
                        ? OpenCounts(c, w) + (point.Complete == true ? "" : " · " + T("ins.limit"))
                        : T("ins.absent");
                    _html.Append("<div><dt>").Append(E(point.Month.ToString("MMM yyyy", _culture)))
                        .Append("</dt><dd>").Append(E(value)).Append("</dd></div>");
                }
                var summary = ReportSummary.From(_s, _f);
                _html.Append("<div><dt>").Append(E(MonthTitle)).Append("</dt><dd>")
                    .Append(E(OpenCounts(summary.OpenCritical, summary.OpenWarning) + (MissingAnswers ? " · " + T("ins.limit") : "")))
                    .Append("</dd></div></dl>");
                Note(T("ins.scope"));
            }
            else Note(T("ins.wait"));
        }
        if (insights.Returned.Count > 0)
        {
            _html.Append("<h3>").Append(E(T("ins.returned"))).Append("</h3><ul>");
            foreach (var item in insights.Returned)
            {
                var status = item.OldestOpen is { } oldest
                    ? T("ins.since", ("n", item.StillOpen), ("date", DateLong(oldest)))
                    : T("ins.ended");
                _html.Append("<li><strong>").Append(E(Issue(item.CheckId))).Append("</strong> · ")
                    .Append(E(T("ins.times", ("n", item.Count)) + " " + status)).Append("</li>");
            }
            _html.Append("</ul>");
        }
        if (insights.Drives + insights.Batteries > 0)
        {
            _html.Append("<h3>").Append(E(T("ins.maintenance"))).Append("</h3>");
            if (insights.Drives > 0) Line(T("ins.disk", ("n", Count("paper.n.pc", insights.Drives))));
            if (insights.Batteries > 0) Line(T("ins.battery", ("n", Count("paper.n.pc", insights.Batteries))));
        }
        var gaps = _s.Coverage;
        if (gaps.Stale + gaps.Unknown + gaps.NoData > 0)
            Note(T("ins.gaps", ("stale", gaps.Stale), ("unknown", gaps.Unknown), ("missing", gaps.NoData)));
        _html.Append("</div>");
    }

    private string OpenCounts(int critical, int warning) =>
        Count("read.critical", critical) + " · " + Count("read.warning", warning);

    private const string InsightsStyle = """
        .insights{margin-top:1em;border-top:1px solid #d7dfde;overflow-wrap:anywhere}
        .insights h3{margin:1em 0 .35em;font-size:1em;break-after:avoid}
        .insights p,.insights dl,.insights ul{margin:.4em 0}
        .insights dl div{display:flex;flex-wrap:wrap;gap:0 .6em;padding:.3em 0;border-bottom:1px solid #e4e9e9;break-inside:avoid}
        .insights dt{flex:1 1 8em;font-weight:600}.insights dd{flex:3 1 16em;margin:0}
        .insights ul{padding-inline-start:1.2em}.insights li{break-inside:avoid}
        """;
}
