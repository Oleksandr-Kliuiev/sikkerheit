using System.Globalization;
using System.Text;

namespace Sikkerheit.Host.Reports;

public sealed partial class MonthlyReportHtml
{
    private void Trend()
    {
        Section(T("trend.title"), () =>
        {
            Note(T("trend.sub"));
            _html.Append("<ul class=\"legend\"><li><span class=\"key crit\"></span>").Append(E(T("sev.crit")))
                .Append("</li><li><span class=\"key warn\"></span>").Append(E(T("sev.warn"))).Append("</li></ul>")
                .Append("<div class=\"chart chart-wide\">").Append(Chart(680, 120)).Append("</div>")
                .Append("<div class=\"chart chart-narrow\">").Append(Chart(360, 156)).Append("</div>")
                .Append("<div class=\"chart chart-print\">").Append(Chart(680, 96)).Append("</div>")
                .Append("<details class=\"numbers\"><summary>").Append(E(T("chart.numbers"))).Append("</summary><div class=\"table-wrap\"><table><thead><tr>");
            foreach (var key in new[] { "col.week", "col.crit", "col.warn", "col.new", "col.fixed" })
                _html.Append("<th scope=\"col\">").Append(E(T(key))).Append("</th>");
            _html.Append("</tr></thead><tbody>");
            foreach (var week in _m.Trend)
            {
                _html.Append("<tr><th scope=\"row\">").Append(E(week.Key))
                    .Append(week.Partial ? " *" : "").Append("</th>");
                foreach (var number in new[] { week.Critical, week.Warning, week.Opened, week.Verified })
                    _html.Append("<td class=\"r\">").Append(week.Observed ? number.ToString(CultureInfo.InvariantCulture) : "—").Append("</td>");
                _html.Append("</tr>");
            }
            _html.Append("</tbody></table></div></details>");
            if (_m.Trend.Any(w => w.Partial)) Note("* " + T("chart.untilEnd", ("date", Date(_s.PeriodEnd.AddTicks(-1)))));
        });
    }

    private string Chart(int width, int height)
    {
        var svg = new StringBuilder();
        const int left = 58;
        var plot = width - left - 12;
        var band = plot / 12d;
        var max = Math.Max(3, _m.Trend.Select(w => w.Critical + w.Warning).DefaultIfEmpty(0).Max());
        string N(double value) => value.ToString("0.##", CultureInfo.InvariantCulture);
        svg.Append("<svg viewBox=\"0 0 ").Append(width).Append(' ').Append(height + 90)
            .Append("\" role=\"img\" aria-label=\"").Append(E(T("trend.title"))).Append("\"><g transform=\"translate(58,24)\">");
        for (var i = 0; i < _m.Trend.Count; i++)
        {
            var w = _m.Trend[i];
            var x = i * band;
            var monthDay = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(_s.PeriodStart, _zone).DateTime);
            var weekDay = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(w.Start, _zone).DateTime);
            var offset = Math.Clamp((monthDay.DayNumber - weekDay.DayNumber) / 7d, 0, 1);
            if (w.End > _s.PeriodStart) svg.Append("<rect class=\"band\" x=\"").Append(N(x + band * offset))
                .Append("\" y=\"-22\" width=\"").Append(N(band * (1 - offset))).Append("\" height=\"").Append(height + 86).Append("\"/>");
        }
        foreach (var step in new[] { 0d, max / 2d, (double)max })
        {
            var y = height - step / max * height;
            svg.Append("<line class=\"grid\" x1=\"0\" x2=\"").Append(plot).Append("\" y1=\"").Append(N(y))
                .Append("\" y2=\"").Append(N(y)).Append("\"/><text class=\"tick\" x=\"-8\" y=\"")
                .Append(N(y)).Append("\" text-anchor=\"end\">").Append(N(step)).Append("</text>");
        }
        foreach (var (label, y) in new[] { (T("chart.week"), height + 17), (T("weekly.new"), height + 41), (T("weekly.fixed"), height + 57) })
            svg.Append("<text class=\"flow-label\" x=\"-8\" y=\"").Append(y).Append("\" text-anchor=\"end\">").Append(E(label)).Append("</text>");
        for (var i = 0; i < _m.Trend.Count; i++)
        {
            var week = _m.Trend[i];
            var x = i * band + band * .22;
            var critical = week.Critical / (double)max * height;
            var warning = week.Warning / (double)max * height;
            svg.Append("<rect class=\"bar-crit\" x=\"").Append(N(x)).Append("\" y=\"").Append(N(height - critical))
                .Append("\" width=\"").Append(N(band * .56)).Append("\" height=\"").Append(N(critical)).Append("\"/>")
                .Append("<rect class=\"bar-warn\" x=\"").Append(N(x)).Append("\" y=\"").Append(N(height - critical - warning))
                .Append("\" width=\"").Append(N(band * .56)).Append("\" height=\"").Append(N(warning)).Append("\"/>");
            var labels = new[] { week.Key[6..] + (week.Partial ? "*" : ""),
                week.Observed ? week.Opened.ToString(CultureInfo.InvariantCulture) : "?",
                week.Observed ? week.Verified.ToString(CultureInfo.InvariantCulture) : "?" };
            for (var j = 0; j < 3; j++) svg.Append("<text class=\"flow\" x=\"").Append(N(i * band + band / 2))
                .Append("\" y=\"").Append(height + (j == 0 ? 17 : j == 1 ? 41 : 57))
                .Append("\" text-anchor=\"middle\">").Append(E(labels[j])).Append("</text>");
        }
        return svg.Append("</g></svg>").ToString();
    }
}
