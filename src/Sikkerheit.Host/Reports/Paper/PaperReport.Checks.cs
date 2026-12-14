namespace Sikkerheit.Host.Reports;

internal sealed partial class PaperReport
{
    /// <summary>From this snapshot on the reports can list every check switched on with its state, «Hva vi sjekker» (INV-349).
    /// Reports delivered as v9–v11 keep their bytes: the block is neither printed nor named as left out there.</summary>
    public const int ChecklistVersion = 12;

    private bool HasChecklist => _s.SnapshotVersion >= ChecklistVersion;

    /// <summary>From v13 informational checks with and without data are told apart (INV-350).</summary>
    private bool ChecklistData => _s.SnapshotVersion >= ReportChecklist.DataVersion;

    private void ChecksBlock()
    {
        if (!HasChecklist) return;
        var lines = ReportChecklist.Build(_s);
        Section("checks", T("block.checks.name"),
            T("paper.checks.sub", ("org", _s.OrganizationName), ("date", DateLong(_s.PeriodEnd.AddTicks(-1)))), () =>
        {
            if (lines.Count == 0)
            {
                Note(T("paper.checks.none"));
                return;
            }
            if (ChecklistData && lines.Any(l => l.State is "info" or "nodata")) Note(T("paper.checks.legend"));
            foreach (var group in ReportChecklist.Groups)
            {
                var rows = lines.Where(l => l.Group == group).ToList();
                if (rows.Count == 0) continue;
                _html.Append("<h3>").Append(E(T("paper.checks.group." + group))).Append("</h3>")
                    // From v16 the status column also holds «Delvis kontrollert», which ran into the next column at 18 %.
                    .Append("<table class=\"pt checks\"><colgroup>").Append(OneNumber
                        ? "<col style=\"width:35%\"><col style=\"width:23%\">" : "<col style=\"width:38%\"><col style=\"width:18%\">")
                    .Append("<col></colgroup><thead><tr><th scope=\"col\">")
                    .Append(E(T("paper.checks.col.check"))).Append("</th><th scope=\"col\">").Append(E(T("col.status"))).Append("</th><th scope=\"col\">")
                    .Append(E(T("paper.checks.col.found"))).Append("</th></tr></thead><tbody>");
                foreach (var line in rows)
                {
                    _html.Append("<tr><th scope=\"row\">").Append(E(CheckName(line.CheckId))).Append("</th><td>").Append(ChecklistState(line.State))
                        .Append("</td><td>").Append(E(ChecklistFound(line))).Append("</td></tr>");
                }
                _html.Append("</tbody></table>");
            }
        });
    }

    private string ChecklistState(string state) => state switch
    {
        "critical" or "warning" => SeverityTag(state),
        "unknown" => $"<span class=\"state st-unknown\">{E(T("paper.term.unknown"))}</span>",
        "partial" => $"<span class=\"state st-unknown\">{E(T("paper.v16.checks.state.partial"))}</span>",
        "ok" => $"<span class=\"state st-ok\">{E(T("paper.term.ok"))}</span>",
        "info" => $"<span class=\"state st-plain\">{E(T(ChecklistData ? "paper.checks.state.notAssessed" : "paper.checks.state.info"))}</span>",
        "nodata" => $"<span class=\"state st-unknown\">{E(T("paper.checks.state.nodata"))}</span>",
        _ => $"<span class=\"state st-plain\">{E(T("paper.checks.state.na"))}</span>",
    };

    /// <summary>«Avvik på 2 av 14 PC-er: A og B · 1 av 14 PC-er uten ferskt svar»: what the check found, accounts only as a number.</summary>
    private string ChecklistFound(ReportChecklistLine line)
    {
        var whole = line.Unit == "whole";
        string What(int n) => Count("paper.n." + (line.Unit == "pc" ? "pc" : line.Unit), n);
        if (ChecklistData && line.State is "info" or "nodata")
        {
            var reason = ChecklistReason(line);
            if (line.State == "nodata") return whole ? reason : T("paper.checks.nodata", ("reason", reason), ("what", What(line.Total)));
            if (line.Unknown == 0) return whole ? T("paper.checks.info.whole@13") : T("paper.checks.info", ("what", What(line.Total)));
            return T("paper.checks.info.some", ("n", line.Total - line.Unknown), ("what", What(line.Total)))
                + " · " + T("paper.checks.info.without", ("n", line.Unknown), ("reason", reason));
        }
        switch (line.State)
        {
            case "info": return whole ? T("paper.checks.info.whole") : T("paper.checks.info", ("what", What(line.Total)));
            case "na": return whole ? T("paper.checks.na.whole") : T("paper.checks.na", ("what", What(line.Total)));
            case "ok": return whole ? T("paper.checks.ok.whole") : T("paper.checks.ok", ("what", What(line.Total)));
        }
        var parts = new List<string>();
        // From v16 a check where some PCs are in order and the others did not answer says both, and is not unknown as a whole.
        if (line.State == "partial") parts.Add(T("paper.v16.checks.okSome", ("n", line.Total - line.Unknown), ("what", What(line.Total))));
        if (line.Fail > 0 && OneNumber) parts.Add(ChecklistIssue(line));
        else if (line.Fail > 0)
        {
            var fail = whole ? T("paper.checks.fail.whole") : line.Fail == line.Total ? T("paper.checks.fail.all", ("what", What(line.Total)))
                : T("paper.checks.fail", ("n", line.Fail), ("what", What(line.Total)));
            parts.Add(line.Failing.Count > 0 ? fail + ": " + Names(line.Failing) : fail);
        }
        if (line.Unknown > 0)
            parts.Add(whole ? T("paper.checks.unknown.whole") : line.Unknown == line.Total ? T("paper.checks.unknown.all", ("what", What(line.Total)))
                : T("paper.checks.unknown", ("n", line.Unknown), ("what", What(line.Total))));
        if (Clarity)
        {
            if (line.UnansweredPcs is { Count: > 0 } missing) parts.Add(T("read.missing", ("names", Names(missing))));
            if (line.UnconfirmedPcs is { Count: > 0 } pending) parts.Add(T("read.again", ("names", Names(pending))));
            if (line.Unknown > 0)
                parts.AddRange(_f.Unknown.Where(u => u.Kind == "check" && u.CheckId == line.CheckId && u.ReasonKey is not ("reason.none" or "paper.reason.stale"))
                    .Select(Reason).Distinct(StringComparer.Ordinal));
        }
        return string.Join(" · ", parts);
    }

    /// <summary>Why an informational check has no data, in words: a check of the organization without facts has had none delivered.</summary>
    private string ChecklistReason(ReportChecklistLine line) => line.Reason switch
    {
        null => T("paper.checks.reason.other"),
        "partial_data" when line.Unit == "whole" => T("paper.checks.reason.notDelivered"),
        { } code when ReportTexts.Has("reason." + code) => T("reason." + code),
        _ => T("paper.checks.reason.other"),
    };
}
