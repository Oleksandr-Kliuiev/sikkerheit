namespace Sikkerheit.Host.Reports;

public sealed partial class ReportHtml
{
    private void ExternalAssessments()
    {
        var rows = (_s.ExternalEvidence ?? []).Where(r => r.LatestAtEnd && r.Mode == "assessed"
            && _s.Coverage.Rows.Any(c => c.ActiveAtEnd && c.CheckId == r.CheckId && c.SubjectKey == r.Subject.Key
                && c.SubjectType == r.Subject.Type)).ToArray();
        if (rows.Length == 0) return;
        foreach (var group in rows.GroupBy(row => row.Subject.Type == "service"))
            ExternalAssessmentGroup(group.ToArray(), group.Key);
    }

    private void ExternalAssessmentGroup(ReportExternalEvidence[] rows, bool services)
    {
        _html.Append("<section class=\"external-assessments\"><h2>").Append(E(T(services ? "service.assessments" : "external.assessments")))
            .Append("</h2><p class=\"note\">").Append(E(T(services ? "service.boundary" : "external.boundary"))).Append("</p><ul class=\"information-list\">\n");
        foreach (var row in rows)
        {
            var fresh = _s.Coverage.Rows.Any(c => c.CheckId == row.CheckId && c.SubjectKey == row.Subject.Key
                && c.SubjectType == row.Subject.Type && c.Fresh);
            var outcome = row.Result is "pass" or "fail" && !fresh ? "stale" : row.Result ?? "unknown";
            _html.Append("<li><h3>").Append(E(Assessment.Texts.Title(row.CheckId, _lang))).Append("</h3><p><strong>")
                .Append(E(SubjectText(row.Subject))).Append("</strong></p><p>").Append(E(T("external.outcome." + outcome)))
                .Append("</p><p>").Append(E(outcome == "stale" ? T("external.staleNote") : row.Explanation))
                .Append("</p><dl class=\"facts information-facts\">");
            Pair(T("measuredAt"), Time(row.ObservedAt));
            Pair(T("external.evaluatedAt"), Time(row.EvaluatedAt));
            Pair(T("external.policy"), row.EvaluatedPolicyVersion.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Pair(T("external.rules"), row.RuleVersion);
            if (row.Evidence is { } evidence)
                foreach (var fact in NativeReportFacts.Read(row.CheckId, evidence.GetRawText(), _lang, legacyLabels: !Integrated))
                    Pair(fact.Label, fact.Value);
            _html.Append("</dl><p class=\"note\">").Append(E(T("external.details." + row.SourceDetails))).Append("</p>");
            if (row.Result is "fail" or "unknown")
                _html.Append("<p>").Append(E(row.Recommendation)).Append("</p>");
            _html.Append("</li>\n");
        }
        _html.Append("</ul></section>\n");
    }
}
