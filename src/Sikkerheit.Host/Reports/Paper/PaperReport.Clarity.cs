namespace Sikkerheit.Host.Reports;

/// <summary>v18 separates the end-of-period position, events during the period and the limits of the evidence.</summary>
internal sealed partial class PaperReport
{
    internal const int ClarityVersion = 18;
    private bool Clarity => _s.SnapshotVersion >= ClarityVersion;

    private bool NoAnswers => _f.Period.NoAnswers;

    private bool DistinctFindings => _s.SnapshotVersion >= ReportOutcomes.Version;
    private bool MissingAnswers => _f.Period.UnconfirmedOpen > 0 || NoAnswers || _f.Unknown.Count > 0 || _f.Period.MissingAgents > 0 || _f.Period.M365AssessmentDisabled;

    // Include accepted issues here, like the monthly counters and the checklist. Priorities only concern outstanding work.
    private void Position(ReportSummary summary)
    {
        var lead = _s.OpenAtEnd.Count == 0 ? T(NoAnswers ? "read.noAnswer" : "read.noOpen")
            : T("read.open", ("critical", Count("read.critical", summary.OpenCritical)), ("warning", Count("read.warning", summary.OpenWarning)));
        var detail = new List<string>();
        if (_f.Period.UnconfirmedOpen is > 0 and { } missing)
            detail.Add(T("read.unconfirmed", ("n", missing), ("critical", _f.Period.UnconfirmedCritical ?? 0)));
        if (_f.Returned.Count > 0) detail.Add(T("read.returned", ("n", _f.Returned.Count)));
        if (DistinctFindings && _f.Improved.Count > 0) detail.Add(T("read.final"));
        if (_s.OpenAtEnd.Any(o => o.WorkflowState is "risk_accepted" or "suppressed")) detail.Add(T("read.decisions"));
        if (Weekly)
        {
            if (_f.New.Count > 0 || _f.Improved.Count > 0)
                detail.Add(WeekChanges());
            if (_f.OpenedByChange.Count > 0) detail.Add(T("read.extended", ("n", Count("paper.n.problem", _f.OpenedByChange.Count))));
            if (NothingChanged && !NoAnswers) detail.Add(T("read.noChange"));
        }
        else
        {
            if (PartialLine() is { } partial) detail.Add(partial);
            if (DistinctFindings && _f.OpenedByChange.Count > 0)
                detail.Add(T("read.extended", ("n", Count("paper.n.problem", _f.OpenedByChange.Count))));
            var silent = _f.Unknown.Where(u => u.Kind == "pc").Select(u => u.Name).ToList();
            if (silent.Count > 0) detail.Add(T("read.missing", ("names", Names(silent))) + ". " + T("read.silent"));
        }
        var incomplete = _f.Unknown.Where(u => u.Kind == "partial").Select(u => u.Name).ToList();
        if (incomplete.Count > 0) detail.Add(T("read.partial", ("names", Names(incomplete))));
        if (_f.BackupsNotInOrder.Count > 0) detail.Add(Count("paper.v15.s.backupNotInOrder", _s.Backups!.Failed));
        if (NoAnswers) detail.Add(T(_s.OpenAtEnd.Count == 0 ? "read.noAssessment" : "read.noAnswer"));
        if (MissingAnswers && !NoAnswers && (Weekly || _f.Unknown.Any(u => u.Kind != "pc"))) detail.Add(T(Weekly ? "read.gapWeek" : "read.gapMonth"));
        var tone = summary.OpenCritical > 0 ? "bad"
            : summary.OpenWarning > 0 || MissingAnswers || _f.BackupsNotInOrder.Count > 0 ? "warn" : "good";
        Headline(tone, lead, detail.Count == 0 ? null : string.Join(" ", detail));
    }

    private void MonthChanges(int automatic, int critical)
    {
        var changed = _f.Period.FromCheckChanges;
        Figure(_f.Period.ConfirmedFixes.ToString(System.Globalization.CultureInfo.InvariantCulture), T("read.fixed"),
            automatic > 0 ? T("read.auto", ("n", automatic)) : T("read.verified"), _f.Period.ConfirmedFixes > 0 ? "f-good" : "");
        var note = critical > 0 ? Count("paper.n.critical", critical) : T("paper.m.fig.noCritical");
        if (changed > 0 && !DistinctFindings) note = Small(note, T("read.included", ("n", Count("paper.n.problem", changed))));
        Figure(_f.Period.NewFindings.ToString(System.Globalization.CultureInfo.InvariantCulture), T("paper.m.fig.new"), note, "");
    }

    // Some old labels describe the thing tested, not the actual deviation.
    private string FindingTitle(string id) => Clarity && ReportTexts.Has("read.issue." + id) ? T("read.issue." + id) : Title(id);

    private string AgentGapText(ReportAgentCoverage agents) => T("read.agents", ("n", agents.WithoutAgent),
        ("total", agents.AteraPcs), ("date", DateLong(agents.ObservedAt)));

    private string RiskAndAction(OpenGroup group)
    {
        var id = group.CheckId;
        if (!Clarity) return E(Risk(id));
        var decided = group.Findings.All(o => o.WorkflowState is "risk_accepted" or "suppressed");
        var risk = id == "SYS-004" && _s.AgentCoverage is { WithoutAgent: > 0 } agents ? AgentGapText(agents)
            : ReportTexts.Has("paper.g.risk." + id) ? Risk(id) : null;
        var action = decided ? T("read.revisit")
            : ReportTexts.Has("read.action." + id) ? T("read.action." + id) : Recommendation(id);
        return (risk is null ? "" : E(risk)) + "<small class=\"advice\"><b>" + E(T("read.next")) + "</b> " + E(action) + "</small>";
    }

    private string SinceDate(DateTimeOffset date) =>
        Clarity && Local(date).Year != Local(_s.PeriodEnd.AddTicks(-1)).Year ? DateLong(date) : DayMonth(date);

    private const string ClarityStyle = """

        .plain .c-issue { width: 31%; }
        .plain td .advice { color: var(--ink-2); margin-top: 5px; font-size: inherit; }
        .plain td .advice b { display: block; font-size: 0.95em; color: var(--accent); }
        .pt td, .pt th, .headline, .note, .guide dd { overflow-wrap: anywhere; }
        @media print {
          .sec-head, .src-list > div, .guide, .fig, .plain tr { break-inside: avoid; }
          .sec-head, .sec-head :last-child { break-after: avoid; }
        }
        @media screen and (max-width: 720px) {
          .paper .plain td, .paper .pt td, .paper .pt th, .paper .note, .paper .sec-head p,
          .paper .plain td small, .paper .guide dd, .paper .cover-meta { font-size: 14px; line-height: 1.5; }
          .paper .plain td { padding: 4px 0; }
          .paper .plain tr { padding: 12px 0; }
        }

        """;
}
