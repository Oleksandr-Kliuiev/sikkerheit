namespace Sikkerheit.Host.Reports;

public sealed partial class ReportHtml
{
    private void SoftwareRisks()
    {
        if (_s.SoftwareRisks is not { Count: > 0 } rows) return;
        _html.Append("<section class=\"software-risks\"><h3>").Append(E(T("softwareRisk.title")))
            .Append(" <span class=\"id\">WIN-016</span></h3><p class=\"note\">").Append(E(T("softwareRisk.note")))
            .Append("</p><ul class=\"information-list\">");
        foreach (var row in rows)
        {
            _html.Append("<li><p><strong>").Append(E(SubjectText(row.Subject))).Append("</strong></p><p class=\"note\">")
                .Append(E(T("measuredAt"))).Append(": ").Append(E(Time(row.ObservedAt)))
                .Append("</p><p>").Append(E(row.Explanation)).Append("</p>");
            if (!row.Fresh) _html.Append("<p class=\"note\">").Append(E(T("softwareRisk.stale"))).Append("</p>");
            _html.Append("</li>");
        }
        _html.Append("</ul></section>\n");
    }
}
