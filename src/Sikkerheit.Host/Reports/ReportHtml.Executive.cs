using System.Globalization;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.Host.Reports;

public sealed partial class ReportHtml
{
    private void ExecutiveSection()
    {
        var executive = ReportExecutiveSummary.From(_s);
        string Number(int value) => value.ToString(CultureInfo.InvariantCulture);
        void Paragraph(string value) => _html.Append("<p>").Append(E(value)).Append("</p>\n");
        _html.Append("<section class=\"executive\" aria-label=\"").Append(E(T("executive.title")))
            .Append("\"><h2>").Append(E(T("executive.title"))).Append("</h2>\n");
        Paragraph(T(_s.OpenAtEnd.Count > 0 ? "executive.open" : "executive.noOpen"));
        if (executive.Priorities.Count > 0)
        {
            _html.Append("<h3>").Append(E(T("executive.actions"))).Append("</h3><ul>\n");
            foreach (var priority in executive.Priorities)
            {
                _html.Append("<li><strong>").Append(E(Texts.Title(priority.CheckId, _lang))).Append("</strong> · ")
                    .Append(E(T("executive.highestSeverity"))).Append(": ").Append(Severity(priority.Severity))
                    .Append(" · ").Append(E(T("col.count"))).Append(": ")
                    .Append(Number(priority.Count)).Append("<br>")
                    .Append(E(Texts.Recommendation(priority.CheckId, _lang))).Append("</li>\n");
            }
            _html.Append("</ul>\n");
            if (executive.AdditionalChecks > 0)
                Paragraph(T("executive.additional") + ": " + Number(executive.AdditionalChecks));
            Paragraph(T("executive.agreeActions"));
        }
        if (executive.AcceptedRisks + executive.SuppressedIssues > 0)
            Paragraph(T("accepted") + ": " + Number(executive.AcceptedRisks) + ". "
                + T("suppressed") + ": " + Number(executive.SuppressedIssues) + ". " + T("executive.decisions"));
        _html.Append("<div class=\"limits\"><h3>").Append(E(T("executive.scope"))).Append("</h3>\n");
        Paragraph(T("executive.freshRequired") + ": " + Number(executive.FreshRequired) + " / " + Number(executive.Required));
        Paragraph(T("countUnknown") + ": " + Number(_s.Coverage.Unknown) + ". " + T("countNoData") + ": "
            + Number(_s.Coverage.NoData) + ". " + T("countStale") + ": " + Number(_s.Coverage.Stale) + ".");
        if (!executive.ObservedInPeriod) Paragraph(T("executive.noObservations"));
        if (executive.Required == 0) Paragraph(T("executive.noRequired"));
        if (_s.Connection.Status != "active") Paragraph(T("executive.noM365"));
        Paragraph(T("executive.scopeNote"));
        _html.Append("</div></section>\n");
    }
}
