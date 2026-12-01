using System.Globalization;
using System.Text;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// What the revision report is rendered from: the final snapshot, or a draft read now. Layout is the snapshot's (1 for a revision
/// finalized before layouts existed); Informational are the metric checks the policy only reported, named apart from layout 2.
/// </summary>
public sealed record RevisionReportModel(RevisionDto Revision, string OrganizationName, string Language, string Timezone, bool Draft,
    int Layout = 1, IReadOnlyList<string>? Informational = null);

/// <summary>
/// The revision report for the customer in the layout of the boss's Word report (05 «Полугодовая ревизия»): header, checked
/// controls with the change since the last revision, work carried out and suggestions for the next revision. Static HTML
/// without scripts or external resources, printable on A4; a final report is rendered only from its stored snapshot.
/// </summary>
public static class RevisionReportHtml
{
    /// <summary>
    /// The layout a revision is finalized with and a draft is shown in. 2: check point counts with their unit and no percentage,
    /// «Ikke målt» without the informational checks (named apart), the portal's check names, and words instead of dashes.
    /// </summary>
    public const int CurrentLayout = 2;

    private const string Css = """
        :root { color-scheme: light; }
        body { margin: 0; background: #fff; color: #1f2124; font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
        main { max-width: 760px; margin: 0 auto; padding: 32px 24px 48px; }
        h1 { font-size: 26px; line-height: 1.25; margin: 0 0 16px; }
        h2 { font-size: 18px; margin: 32px 0 8px; padding-bottom: 4px; border-bottom: 1px solid #c9ccd1; }
        h3 { font-size: 15px; margin: 24px 0 8px; }
        dl.head { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 4px 16px; margin: 0; }
        dl.head dt { color: #55595f; } dl.head dd { margin: 0; }
        .draft { border: 2px dashed #a35a00; color: #6b3b00; padding: 8px 12px; margin: 0 0 16px; border-radius: 6px; }
        .lead, .note { color: #55595f; }
        .note { font-size: 13px; }
        table { width: 100%; border-collapse: collapse; margin: 8px 0; }
        th, td { text-align: left; vertical-align: top; padding: 8px; border-bottom: 1px solid #e3e5e8; }
        th { font-size: 13px; color: #55595f; font-weight: 600; }
        td.num, th.num { text-align: right; white-space: nowrap; }
        ul { padding-left: 20px; margin: 8px 0; } li { margin: 4px 0; }
        .status { white-space: nowrap; font-weight: 600; }
        .bad { color: #a3241c; } .warn { color: #8a5300; } .good { color: #1d6b3a; } .muted { color: #55595f; }
        /* On a phone every row is a block and each value carries its column name. */
        @media screen and (max-width: 600px) {
          main { padding: 24px 16px 40px; }
          table, tbody, tr, th, td { display: block; }
          thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
          tr { padding: 8px 0; border-bottom: 1px solid #e3e5e8; }
          th, td { border: 0; padding: 4px 0; }
          td.num, th.num { text-align: left; white-space: normal; }
          td[data-label]::before { content: attr(data-label) ": "; color: #55595f; }
        }
        @page { size: A4; margin: 16mm; }
        @media print { main { padding: 0; max-width: none; } h2 { break-after: avoid; } tr { break-inside: avoid; } }
        """;

    public static string Build(RevisionReportModel model)
    {
        var r = model.Revision;
        var lang = model.Language;
        string T(string key, params (string, string)[] values) => RevisionReportTexts.Get(key, lang, values);
        // Only the characters that mean something in HTML: Norwegian letters stay as they are.
        string E(string? value) => (value ?? "").Replace("&", "&amp;", StringComparison.Ordinal).Replace("<", "&lt;", StringComparison.Ordinal)
            .Replace(">", "&gt;", StringComparison.Ordinal).Replace("\"", "&quot;", StringComparison.Ordinal).Replace("'", "&#39;", StringComparison.Ordinal);
        var culture = CultureInfo.GetCultureInfo(lang switch { "nn" => "nn-NO", "en" => "en-GB", _ => "nb-NO" });
        var zone = TimeZoneInfo.FindSystemTimeZoneById(model.Timezone);
        string Date(DateTimeOffset at) => TimeZoneInfo.ConvertTime(at, zone).ToString(lang == "en" ? "d MMM yyyy" : "dd.MM.yyyy", culture);
        var html = new StringBuilder();
        html.Append("<!doctype html><html lang=\"").Append(lang).Append("\"><head><meta charset=\"utf-8\"><title>")
            .Append(E(T("title", ("org", model.OrganizationName)) + " " + r.Number)).Append("</title><style>").Append(Css)
            .Append("</style></head><body><main>");
        if (model.Draft) html.Append("<p class=\"draft\" role=\"note\">").Append(E(T("draft"))).Append("</p>");
        html.Append("<h1>").Append(E(T("title", ("org", model.OrganizationName)))).Append("</h1><dl class=\"head\">");
        var end = TimeZoneInfo.ConvertTime(r.PeriodEnd, zone);
        void Head(string label, string value) => html.Append("<dt>").Append(E(label)).Append("</dt><dd>").Append(E(value)).Append("</dd>");
        Head(T("done"), culture.TextInfo.ToTitleCase(end.ToString("MMMM yyyy", culture)));
        var layout2 = model.Layout >= 2;
        Head(T("by"), string.Join(", ", r.Performers.Select(p => p.Name ?? (layout2 ? T("v2.unknown") : "–"))));
        Head(T("number"), r.Number);
        Head(T("period"), Date(r.PeriodStart) + " – " + Date(r.PeriodEnd.AddSeconds(-1)));
        html.Append("</dl>");

        // Checked controls, with the share in order compared with the last revision.
        html.Append("<h2>").Append(E(T("checked"))).Append("</h2><p class=\"lead\">").Append(E(T(layout2 ? "v2.checkedLead" : "checkedLead"))).Append("</p>");
        // Every check measured now or at the last revision, in catalogue order; a check without pairs now is not measured.
        // With per-job backup figures the organization-level SYS-005 row («1 av 1») would only repeat them less clearly.
        var checks = Revisions.MetricChecks.Where(id => (r.Metrics.Any(m => m.CheckId == id) || r.PreviousMetrics.Any(m => m.CheckId == id))
            && !(id == "SYS-005" && r.Backups is not null)).ToList();
        if (checks.Count == 0) html.Append("<p>").Append(E(T("none"))).Append("</p>");
        else if (layout2) Checked(html, model, checks, culture);
        else
        {
            html.Append("<table><thead><tr><th scope=\"col\">").Append(E(T("control"))).Append("</th><th scope=\"col\" class=\"num\">")
                .Append(E(T("ok"))).Append("</th><th scope=\"col\" class=\"num\">").Append(E(T("problem"))).Append("</th><th scope=\"col\" class=\"num\">")
                .Append(E(T("notMeasured"))).Append("</th><th scope=\"col\">").Append(E(T("trend"))).Append("</th></tr></thead><tbody>");
            static int Share(RevisionMetricDto m) => (int)Math.Round(100.0 * m.Pass / (m.Pass + m.Fail + m.Unknown));
            foreach (var id in checks)
            {
                var m = r.Metrics.FirstOrDefault(x => x.CheckId == id);
                var before = r.PreviousMetrics.FirstOrDefault(x => x.CheckId == id);
                var hasBefore = before is not null && before.Pass + before.Fail + before.Unknown > 0;
                html.Append("<tr><th scope=\"row\">").Append(E(ReportTexts.Get("information." + id, lang))).Append("</th>");
                if (m is null)
                {
                    html.Append("<td class=\"num\" data-label=\"").Append(E(T("ok"))).Append("\">–</td><td class=\"num\" data-label=\"")
                        .Append(E(T("problem"))).Append("\">–</td><td class=\"num warn\" data-label=\"").Append(E(T("notMeasured"))).Append("\">")
                        .Append(E(T("notMeasured"))).Append("</td><td data-label=\"").Append(E(T("trend"))).Append("\">").Append(E(hasBefore ? T("share", ("ok", before!.Pass.ToString(culture)),
                            ("all", (before.Pass + before.Fail + before.Unknown).ToString(culture)), ("percent", Share(before).ToString(culture)))
                            : T("trendNone"))).Append("</td></tr>");
                    continue;
                }
                var all = m.Pass + m.Fail + m.Unknown;
                var percent = Share(m);
                var trend = !hasBefore ? T("trendNone") : Share(before!) is var was
                    ? was < percent ? T("trendUp", ("from", was.ToString(culture))) : was > percent ? T("trendDown", ("from", was.ToString(culture)))
                    : T("trendSame") : "";
                html.Append("<td class=\"num\" data-label=\"").Append(E(T("ok"))).Append("\">").Append(E(T("share", ("ok", m.Pass.ToString(culture)), ("all", all.ToString(culture)),
                        ("percent", percent.ToString(culture))))).Append("</td><td data-label=\"").Append(E(T("problem"))).Append("\" class=\"num").Append(m.Fail > 0 ? " bad" : "").Append("\">")
                    .Append(m.Fail.ToString(culture)).Append("</td><td data-label=\"").Append(E(T("notMeasured"))).Append("\" class=\"num").Append(m.Unknown > 0 ? " warn" : "").Append("\">")
                    .Append(m.Unknown.ToString(culture)).Append("</td><td data-label=\"").Append(E(T("trend"))).Append("\">").Append(E(trend)).Append("</td></tr>");
            }
            html.Append("</tbody></table><p class=\"note\">").Append(E(T("notMeasuredNote"))).Append("</p>");
            if (r.PreviousMetrics.Any(p => p.Manual)) html.Append("<p class=\"note\">").Append(E(T("manualNote"))).Append("</p>");
        }

        // Backups per job and Active Directory counts (no names: owner decision 3).
        if (r.Backups is { } backups)
        {
            html.Append("<h3>").Append(E(T("backups"))).Append("</h3><p>").Append(E(T("backupsLine", ("ok", backups.Ok.ToString(culture)),
                ("all", backups.Total.ToString(culture)), ("failed", backups.Failed.ToString(culture)), ("unknown", backups.Unknown.ToString(culture)))))
                .Append(' ').Append(E(backups.LastRestoreTestAt is { } tested ? T("restoreTested", ("date", Date(tested))) : T("restoreNone"))).Append("</p>");
        }
        if (r.Directory is { } directory)
        {
            html.Append("<h3>").Append(E(T("directory"))).Append("</h3><p>").Append(E(T("directoryLine", ("users", directory.Users.ToString(culture)),
                ("staleUsers", directory.StaleUsers.ToString(culture)), ("days", directory.InactiveDays.ToString(culture)),
                ("computers", directory.Computers.ToString(culture)), ("staleComputers", directory.StaleComputers.ToString(culture)),
                ("admins", directory.Admins.ToString(culture)))));
            if (!directory.Complete) html.Append(' ').Append(E(T("directoryPartial")));
            html.Append("</p>");
        }

        // Work carried out: the technician's lines, the checklist and the equipment.
        html.Append("<h2>").Append(E(T("work"))).Append("</h2>");
        if (r.Work.Count > 0)
        {
            html.Append("<ul>");
            foreach (var line in r.Work) html.Append("<li>").Append(E(line)).Append("</li>");
            html.Append("</ul>");
        }
        if (r.Checklist.Count > 0)
        {
            html.Append("<h3>").Append(E(T("checklist"))).Append("</h3><table><tbody>");
            foreach (var item in r.Checklist)
            {
                var tone = item.Status switch { "ok" => "good", "attention" => "warn", _ => "muted" };
                html.Append("<tr><th scope=\"row\">").Append(E(T("item." + item.Key))).Append("</th><td class=\"status ").Append(tone).Append("\">")
                    .Append(E(T("status." + item.Status))).Append("</td><td>").Append(E(item.Note)).Append("</td></tr>");
            }
            html.Append("</tbody></table>");
        }
        if (r.Devices.Count > 0)
        {
            html.Append("<h3>").Append(E(T("devices"))).Append("</h3><table><thead><tr><th scope=\"col\">").Append(E(T("device.name")))
                .Append("</th><th scope=\"col\">").Append(E(T("device.version"))).Append("</th><th scope=\"col\">").Append(E(T("device.action")))
                .Append("</th><th scope=\"col\">").Append(E(T("note"))).Append("</th></tr></thead><tbody>");
            foreach (var d in r.Devices)
            {
                html.Append("<tr><th scope=\"row\">").Append(E(d.Name)).Append("<div class=\"note\">").Append(E(T("kind." + d.Kind)))
                    .Append(d.Model is { } kindModel ? " · " + E(kindModel) : "").Append("</div></th><td data-label=\"").Append(E(T("device.version")))
                    .Append("\">").Append(E(d.Version ?? (layout2 ? T("v2.unknown") : "–"))).Append("</td><td data-label=\"").Append(E(T("device.action"))).Append("\">")
                    .Append(E(T("action." + d.Action))).Append("</td><td>").Append(E(d.Note)).Append("</td></tr>");
            }
            html.Append("</tbody></table>");
        }
        if (r.Work.Count == 0 && r.Checklist.Count == 0 && r.Devices.Count == 0) html.Append("<p>").Append(E(T("none"))).Append("</p>");

        // Suggestions: what stays open for the next revision, then what this revision closed.
        var open = r.Recommendations.Where(x => x.Status is "open" or "in_progress").ToList();
        var closed = r.Recommendations.Where(x => x.Status is "done" or "dropped").ToList();
        html.Append("<h2>").Append(E(T("recommendations"))).Append("</h2>");
        if (open.Count == 0) html.Append("<p>").Append(E(T("none"))).Append("</p>");
        else
        {
            html.Append("<ul>");
            foreach (var x in open)
                html.Append("<li>").Append(E(x.Text)).Append(x.Status == "in_progress" ? " <span class=\"muted\">(" + E(T("rec.in_progress")) + ")</span>" : "").Append("</li>");
            html.Append("</ul>");
        }
        if (closed.Count > 0)
        {
            html.Append("<h3>").Append(E(T("closed"))).Append("</h3><ul>");
            foreach (var x in closed) html.Append("<li>").Append(E(x.Text)).Append(" <span class=\"muted\">(").Append(E(T("rec." + x.Status))).Append(")</span></li>");
            html.Append("</ul>");
        }
        html.Append("</main></body></html>");
        return html.ToString();
    }

    private static string Escape(string? value) => (value ?? "").Replace("&", "&amp;", StringComparison.Ordinal)
        .Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal)
        .Replace("\"", "&quot;", StringComparison.Ordinal).Replace("'", "&#39;", StringComparison.Ordinal);

    /// <summary>
    /// Layout 2: «47 av 64 kontrollpunkter» in order, problems and «Ikke målt» as counts of the same check points, the change since
    /// the last revision in check points, and the checks the policy only reports named apart instead of counted as not measured.
    /// </summary>
    private static void Checked(StringBuilder html, RevisionReportModel model, IReadOnlyList<string> checks, CultureInfo culture)
    {
        var r = model.Revision;
        var lang = model.Language;
        string T(string key, params (string, string)[] values) => RevisionReportTexts.Get(key, lang, values);
        string N(int value) => value.ToString(culture);
        string Share(int ok, int all) => T(all == 1 ? "v2.share.one" : "v2.share.other", ("ok", N(ok)), ("all", N(all)));
        var informational = (model.Informational ?? []).ToHashSet(StringComparer.Ordinal);
        var measured = checks.Where(id => !informational.Contains(id)).ToList();
        var trend = r.PreviousMetrics.Count > 0;
        if (measured.Count > 0)
        {
            html.Append("<table><thead><tr><th scope=\"col\">").Append(Escape(T("control"))).Append("</th><th scope=\"col\">")
                .Append(Escape(T("ok"))).Append("</th><th scope=\"col\" class=\"num\">").Append(Escape(T("problem")))
                .Append("</th><th scope=\"col\" class=\"num\">").Append(Escape(T("notMeasured"))).Append("</th>");
            if (trend) html.Append("<th scope=\"col\">").Append(Escape(T("trend"))).Append("</th>");
            html.Append("</tr></thead><tbody>");
            foreach (var id in measured)
            {
                var m = r.Metrics.FirstOrDefault(x => x.CheckId == id);
                var before = r.PreviousMetrics.FirstOrDefault(x => x.CheckId == id);
                html.Append("<tr><th scope=\"row\">").Append(Escape(Assessment.CheckNames.Name(id, lang))).Append("</th>");
                if (m is null) html.Append("<td colspan=\"3\">").Append(Escape(T("v2.noPoints"))).Append("</td>");
                else
                {
                    html.Append("<td data-label=\"").Append(Escape(T("ok"))).Append("\">").Append(Escape(Share(m.Pass, m.Pass + m.Fail + m.Unknown)))
                        .Append("</td><td data-label=\"").Append(Escape(T("problem"))).Append("\" class=\"num").Append(m.Fail > 0 ? " bad" : "").Append("\">")
                        .Append(N(m.Fail)).Append("</td><td data-label=\"").Append(Escape(T("notMeasured"))).Append("\" class=\"num")
                        .Append(m.Unknown > 0 ? " warn" : "").Append("\">").Append(N(m.Unknown)).Append("</td>");
                }
                if (trend) html.Append("<td data-label=\"").Append(Escape(T("trend"))).Append("\">").Append(Escape(Change(m, before))).Append("</td>");
                html.Append("</tr>");
            }
            html.Append("</tbody></table><p class=\"note\">").Append(Escape(T("notMeasuredNote"))).Append("</p>");
            if (!trend) html.Append("<p class=\"note\">").Append(Escape(T("v2.noPrevious"))).Append("</p>");
            if (r.PreviousMetrics.Any(p => p.Manual)) html.Append("<p class=\"note\">").Append(Escape(T("manualNote"))).Append("</p>");
        }
        var reported = checks.Where(informational.Contains).Select(id => Assessment.CheckNames.Name(id, lang)).ToList();
        if (reported.Count > 0) html.Append("<p>").Append(Escape(T("v2.informational", ("checks", string.Join(", ", reported))))).Append("</p>");

        // Up or down by the share in order, said in check points; a previous count without any answer was not measured.
        string Change(RevisionMetricDto? now, RevisionMetricDto? was)
        {
            var wasAll = was is null ? 0 : was.Pass + was.Fail + was.Unknown;
            if (was is null || wasAll == 0) return T("v2.trendNone");
            if (was.Pass + was.Fail == 0) return T("v2.trendNotMeasured");
            var values = new[] { ("ok", N(was.Pass)), ("all", N(wasAll)) };
            if (now is null) return T("v2.trendWas", values);
            var compare = ((long)now.Pass * wasAll).CompareTo((long)was.Pass * (now.Pass + now.Fail + now.Unknown));
            return T(compare > 0 ? "v2.trendUp" : compare < 0 ? "v2.trendDown" : "v2.trendSame", values);
        }
    }
}
