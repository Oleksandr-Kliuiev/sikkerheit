using System.Globalization;
using System.Text;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.Host.Reports;

public sealed partial class ReportHtml
{
    private void EventTable(string title, IReadOnlyList<ReportEvent> events, bool withEvent)
    {
        if (Integrated && events.Count == 0)
        {
            _empty.Add(title);
            return;
        }
        Heading(title, events.Count);
        if (events.Count == 0)
        {
            None();
            return;
        }
        _html.Append("<table>\n<thead><tr><th>").Append(E(T("col.check"))).Append("</th><th>").Append(E(T("col.subject")))
            .Append("</th><th>").Append(E(T("col.severity"))).Append("</th>");
        if (withEvent)
        {
            _html.Append("<th>").Append(E(T("col.event"))).Append("</th>");
        }
        _html.Append("<th>").Append(E(T("col.time"))).Append("</th></tr></thead>\n<tbody>\n");
        foreach (var e in events)
        {
            _html.Append("<tr><td>").Append(E(Title(e.CheckId))).Append(" <span class=\"id\">")
                .Append(E(e.CheckId))
                .Append("</span></td><td>").Append(E(SubjectText(e.Subject))).Append("</td><td>").Append(Severity(e.Severity))
                .Append("</td>");
            if (withEvent)
            {
                _html.Append("<td>").Append(E(T("event." + e.EventType))).Append("</td>");
            }
            _html.Append("<td>").Append(E(Time(e.OccurredAt))).Append("</td></tr>\n");
        }
        _html.Append("</tbody>\n</table>\n</section>\n");
    }

    private void OpenTable(string title, IReadOnlyList<ReportOpenFinding> items)
    {
        if (Integrated && items.Count == 0)
        {
            _empty.Add(title);
            return;
        }
        Heading(title, items.Count);
        if (items.Count == 0)
        {
            None();
            return;
        }
        _html.Append("<table>\n<thead><tr><th>").Append(E(T("col.check"))).Append("</th><th>").Append(E(T("col.subject")))
            .Append("</th><th>").Append(E(T("col.severity"))).Append("</th><th>").Append(E(T("col.status"))).Append("</th><th>")
            .Append(E(T("col.openedAt"))).Append("</th></tr></thead>\n<tbody>\n");
        foreach (var o in items)
        {
            _html.Append("<tr><td>").Append(E(Title(o.CheckId))).Append(" <span class=\"id\">").Append(E(o.CheckId))
                .Append("</span></td><td>").Append(E(SubjectText(o.Subject))).Append("</td><td>").Append(Severity(o.Severity))
                .Append("</td><td>").Append(E(T("workflow." + o.WorkflowState))).Append("</td><td>").Append(E(Time(o.OpenedAt)));
            if (o.NewInPeriod)
            {
                _html.Append(" <span class=\"tag\">").Append(E(T("newMarker"))).Append("</span>");
            }
            _html.Append("</td></tr>\n");
        }
        _html.Append("</tbody>\n</table>\n</section>\n");
    }

    private void Decisions()
    {
        var groups = new[] { "risk_accepted", "suppressed" }.Select(kind => (Title: T(kind == "risk_accepted" ? "accepted" : "suppressed"),
            Items: _s.Decisions.Where(d => d.Decision == kind).ToList())).ToList();
        if (Integrated && groups.All(g => g.Items.Count == 0))
        {
            _empty.AddRange(groups.Select(g => g.Title));
            return;
        }
        _html.Append("<h3 class=\"group\">").Append(E(T("riskDecisions"))).Append("</h3>\n");
        foreach (var (title, items) in groups)
        {
            if (Integrated && items.Count == 0)
            {
                _empty.Add(title);
                continue;
            }
            Heading(title, items.Count);
            if (items.Count == 0)
            {
                None();
                continue;
            }
            _html.Append("<table>\n<thead><tr><th>").Append(E(T("col.check"))).Append("</th><th>").Append(E(T("col.subject")))
                .Append("</th><th>").Append(E(T("col.reason"))).Append("</th><th>").Append(E(T("col.reviewAt"))).Append("</th><th>")
                .Append(E(T("col.decidedBy"))).Append("</th></tr></thead>\n<tbody>\n");
            foreach (var d in items)
            {
                _html.Append("<tr><td>").Append(E(Title(d.CheckId))).Append(" <span class=\"id\">").Append(E(d.CheckId))
                    .Append("</span></td><td>").Append(E(SubjectText(d.Subject))).Append("</td><td class=\"text\">")
                    .Append(E(d.Reason ?? "—")).Append("</td><td>").Append(E(Time(d.ReviewAt))).Append("</td><td>")
                    .Append(E(d.DecidedBy ?? "—")).Append(", ").Append(E(Time(d.DecidedAt)));
                if (d.InPeriod)
                {
                    _html.Append(" <span class=\"tag\">").Append(E(T("newMarker"))).Append("</span>");
                }
                _html.Append("</td></tr>\n");
            }
            _html.Append("</tbody>\n</table>\n</section>\n");
        }
    }

    private void OtherChanges()
    {
        var groups = new (string Title, List<ReportEvent> Events, bool WithEvent)[]
        {
            (T("ruleChanges"), _s.Events.Where(e => e.Cause == "rule_change").ToList(), true),
            (T("policyChanges"), _s.Events.Where(e => e.Cause == "policy_change").ToList(), true),
            (T("becameNotApplicable"), _s.Events.Where(e => e.EventType == "resolved" && e.Cause == "applicability_change").ToList(), false),
            (T("retired"), _s.Events.Where(e => e.EventType == "subject_retired").ToList(), false),
        };
        if (Integrated && groups.All(g => g.Events.Count == 0))
        {
            _empty.AddRange(groups.Select(g => g.Title));
            return;
        }
        _html.Append("<h3 class=\"group\">").Append(E(T("otherChanges"))).Append("</h3>\n<p class=\"note\">")
            .Append(E(T("otherChangesNote"))).Append("</p>\n");
        foreach (var (title, events, withEvent) in groups) EventTable(title, events, withEvent);
    }

    private void Unavailable()
    {
        if (Integrated)
        {
            IntegratedUnavailable();
            return;
        }
        _html.Append("<h3 class=\"group\">").Append(E(T("unavailable"))).Append("</h3>\n");
        Modules();
        Heading(T("unavailableChecks"), _s.Unavailable.Sum(u => u.Count));
        if (_s.Unavailable.Count == 0)
        {
            None();
        }
        else
        {
            UnavailableChecks();
        }
        Heading(T("runs"), _s.Runs.Sum(r => r.Count));
        if (_s.Runs.Count == 0)
        {
            None();
            return;
        }
        Runs();
    }

    /// <summary>
    /// v7: Microsoft 365 modules and collections only for a client with a connection (or with saved runs); a connection that
    /// never completed a collection is said so, not shown as an empty category.
    /// </summary>
    private void IntegratedUnavailable()
    {
        var connected = _s.Connection.Status != "not_connected";
        var modules = connected || _s.LastRun is not null;
        var runs = connected || _s.Runs.Count > 0;
        if (!modules && !runs && _s.Unavailable.Count == 0)
        {
            _empty.Add(T("unavailableChecks"));
            return;
        }
        _html.Append("<h3 class=\"group\">").Append(E(T("unavailable"))).Append("</h3>\n");
        if (modules)
        {
            Modules();
        }
        if (_s.Unavailable.Count == 0)
        {
            _empty.Add(T("unavailableChecks"));
        }
        else
        {
            Heading(T("unavailableChecks"), _s.Unavailable.Sum(u => u.Count));
            UnavailableChecks();
        }
        if (runs && _s.Runs.Count == 0)
        {
            _empty.Add(T("runsM365"));
        }
        else if (runs)
        {
            Heading(T("runsM365"), _s.Runs.Sum(r => r.Count));
            Runs();
        }
    }

    private void Modules()
    {
        var modules = _s.LastRun?.Modules ?? [];
        Heading(T("modules"), modules.Count(m => m.Status != "available"));
        if (_s.LastRun is null)
        {
            if (Integrated)
            {
                _html.Append("<p class=\"note\">").Append(E(T("sources.noCollection"))).Append(".</p>\n</section>\n");
                return;
            }
            None();
            return;
        }
        _html.Append("<p class=\"note\">").Append(E(T("lastCollection"))).Append(": ").Append(E(Time(_s.LastRun.CompletedAt)))
            .Append(", ").Append(E(T("run." + _s.LastRun.State)));
        if (_s.LastRun.FailureCode is not null)
        {
            _html.Append(" (").Append(E(T("runFailure." + _s.LastRun.FailureCode))).Append(')');
        }
        _html.Append("</p>\n<table>\n<thead><tr><th>").Append(E(T("col.module"))).Append("</th><th>")
            .Append(E(T("col.status"))).Append("</th></tr></thead>\n<tbody>\n");
        foreach (var module in modules)
        {
            _html.Append("<tr").Append(module.Status == "available" ? "" : " class=\"warn\"").Append("><td>")
                .Append(E(T("module." + module.Module))).Append("</td><td>").Append(E(T("capability." + module.Status)))
                .Append("</td></tr>\n");
        }
        _html.Append("</tbody>\n</table>\n</section>\n");
    }

    private void UnavailableChecks()
    {
        _html.Append("<table class=\"unavailable-checks\">\n<thead><tr><th>").Append(E(T("col.check"))).Append("</th><th>").Append(E(T("col.reason")))
            .Append("</th><th class=\"num\">").Append(E(T("col.count"))).Append("</th></tr></thead>\n<tbody>\n");
        foreach (var u in _s.Unavailable)
        {
            var infoTitle = "information." + u.CheckId;
            var title = _s.Coverage.Rows.Any(r => r.CheckId == u.CheckId && r.Category == "informational") && ReportTexts.Has(infoTitle)
                ? T(infoTitle) : Title(u.CheckId);
            _html.Append("<tr><td>").Append(E(title)).Append(" <span class=\"id\">").Append(E(u.CheckId))
                .Append("</span></td><td>").Append(E(T(ReasonKey(u)))).Append("</td><td class=\"num\">")
                .Append(u.Count).Append("</td></tr>\n");
        }
        _html.Append("</tbody>\n</table>\n</section>\n");
    }

    private static string ReasonKey(ReportUnavailable u) => u.CheckId == "M365-003" && u.ReasonCode == "enforcement_unconfirmed"
        ? "reason.m365_003_enforcement_unconfirmed" : "reason." + (u.ReasonCode ?? "none");

    private void Runs()
    {
        _html.Append("<table>\n<thead><tr><th>").Append(E(T("col.state"))).Append("</th><th class=\"num\">")
            .Append(E(T("col.count"))).Append("</th></tr></thead>\n<tbody>\n");
        foreach (var run in _s.Runs)
        {
            _html.Append("<tr><td>").Append(E(T("run." + run.State)));
            if (run.FailureCode is not null)
            {
                _html.Append(" (").Append(E(T("runFailure." + run.FailureCode))).Append(')');
            }
            _html.Append("</td><td class=\"num\">").Append(run.Count).Append("</td></tr>\n");
        }
        _html.Append("</tbody>\n</table>\n</section>\n");
    }

    private void CoverageSection()
    {
        var c = _s.Coverage;
        _html.Append("<section>\n<h3>").Append(E(T("coverage"))).Append("</h3>\n<dl class=\"facts\">");
        Pair(T("coveragePeriod"), Percent(c.CoveragePeriod));
        Pair(T("coverageAt"), Percent(c.CoverageAt));
        Pair(T("compliance"), Percent(c.Compliance));
        Pair(T("staleShare"), Percent(c.StaleShare));
        Pair(T("pairs"), c.Pairs.ToString(CultureInfo.InvariantCulture));
        Pair(T("countUnknown"), c.Unknown.ToString(CultureInfo.InvariantCulture));
        Pair(T("countStale"), c.Stale.ToString(CultureInfo.InvariantCulture));
        Pair(T("countNoData"), c.NoData.ToString(CultureInfo.InvariantCulture));
        Pair(T("countInformational"), c.Informational.ToString(CultureInfo.InvariantCulture));
        Pair(T("countNotApplicable"), c.NotApplicable.ToString(CultureInfo.InvariantCulture));
        Pair(T("countNotConfigured"), c.NotConfigured.ToString(CultureInfo.InvariantCulture));
        if (Integrated && (_s.Monitoring is { Devices.Count: > 0 } || c.DormantDevices + c.NoPresenceDevices > 0))
        {
            // Silent PCs leave the denominators; the count keeps them visible next to the percentages.
            Pair(T("countDormant"), Number(c.DormantDevices));
            Pair(T("countNoPresence"), Number(c.NoPresenceDevices));
        }
        Pair(T("measuredAt"), Time(c.At));
        if (Integrated)
        {
            Pair(T("policyVersions"), string.Join(", ", _s.PolicyVersions.Select(Number)));
        }
        Pair(T("source"), SourceList());
        _html.Append("</dl>\n<p class=\"note\">").Append(E(T("coverageNote"))).Append("</p>\n</section>\n");
        if (Integrated)
        {
            DeviceTable();
        }
    }

    /// <summary>The data sources behind the numbers, from the checks the snapshot holds.</summary>
    private string SourceList()
    {
        var sources = new List<string>();
        var ids = _s.Coverage.Rows.Select(r => r.CheckId).Concat(_s.CheckIds).ToArray();
        if (_s.Connection.Status != "not_connected" || ids.Any(id => id.StartsWith("M365-", StringComparison.Ordinal))) sources.Add("Microsoft Graph");
        if (ids.Any(id => id.StartsWith("WIN-", StringComparison.Ordinal))) sources.Add(T("source.windows"));
        if (ids.Any(id => id.StartsWith("MAC-", StringComparison.Ordinal))) sources.Add(T("source.macos"));
        if (ids.Any(id => id.StartsWith("LIN-", StringComparison.Ordinal))) sources.Add(T("source.linux"));
        if (ids.Any(id => id.StartsWith("SYS-", StringComparison.Ordinal))) sources.Add(T("source.server"));
        if (ids.Any(id => id.StartsWith("DNS-", StringComparison.Ordinal))) sources.Add(T("source.dns"));
        if (ids.Any(Assessment.ServiceControls.IsControl)) sources.Add(T("source.service"));
        if (Integrated && _s.SoftwareRisks is { Count: > 0 }) sources.Add(T("source.kev"));
        return sources.Count == 0 ? T("noData") : string.Join("; ", sources);
    }
}
