using System.Globalization;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// Snapshot v15 (05 «Снимок v15», INV-355): the reports in plain language. The weekly report answers first — a short summary, up to three
/// priority actions and the changes of the period, with the issues opened by a change of checks apart — then lists the open issues one row
/// per check with its risk and scope and without a check id, names what was not checked (PCs in Atera without the agent included) and puts
/// the details per PC with the check ids in a technical appendix. The monthly report shows its open issues the same way.
/// </summary>
internal sealed partial class PaperReport
{
    /// <summary>The first snapshot in plain language; v9 to v14 keep their bytes.</summary>
    public const int PlainVersion = 15;

    private bool Plain => _s.SnapshotVersion >= PlainVersion;

    /// <summary>
    /// The order of the priority actions after severity, the same for every customer: access to Microsoft 365 first, then what protects
    /// the PC and its data, then rights and hardening. A check not named here comes after them.
    /// </summary>
    private static readonly string[] PriorityOrder =
    [
        "M365-002", "M365-003", "M365-001", "M365-004", "WIN-002", "MAC-002", "WIN-003", "WIN-005", "MAC-003", "SYS-002", "SYS-003", "WIN-007",
        "WIN-004", "SYS-005", "WIN-016", "WIN-008", "MAC-007", "M365-005", "M365-006", "WIN-017", "WIN-020", "WIN-018", "WIN-024", "WIN-022",
        "WIN-021", "WIN-010",
    ];

    /// <summary>From v15 the weekly report shows the open issues before what was closed; the stored composition keeps its order.</summary>
    private static readonly List<string> PlainWeeklyOrder =
        ["guide", "wsummary", "wnew", "wopen", "wfixed", "wunknown", "wdecisions", "checks", ReportBlocks.Limits, ReportBlocks.Appendix];

    internal static int PriorityRank(string checkId)
    {
        var index = Array.IndexOf(PriorityOrder, checkId);
        return index < 0 ? PriorityOrder.Length : index;
    }

    /// <summary>One row of «Åpne avvik»: the open findings of one check.</summary>
    private sealed record OpenGroup(string CheckId, string Severity, IReadOnlyList<ReportOpenFinding> Findings, DateTimeOffset Since, bool New)
    {
        public IReadOnlyList<ReportSubject> Subjects => Findings.Select(o => o.Subject).ToList();
    }

    /// <summary>The weekly report names the PCs in Atera without the agent in «Ikke kontrollert»; SYS-004 is then not a row as well.</summary>
    private bool AgentGapApart => Weekly && _s.AgentCoverage is not null;

    private bool AgentGap => AgentGapApart && _s.AgentCoverage!.WithoutAgent > 0;

    /// <summary>Open issues grouped by check: critical first, then the priority order, then the widest scope.</summary>
    private List<OpenGroup> OpenGroups(bool decided)
    {
        var found = _f.New.Select(e => e.FindingId).ToHashSet();
        return _s.OpenAtEnd
            .Where(o => decided || o.WorkflowState is not ("risk_accepted" or "suppressed"))
            .Where(o => !(AgentGapApart && o.CheckId == "SYS-004"))
            .GroupBy(o => o.CheckId, StringComparer.Ordinal)
            .Select(g => new OpenGroup(g.Key, g.Any(o => o.Severity == "critical") ? "critical" : "warning", g.ToList(), g.Min(o => _f.FirstSeen(o)),
                g.Any(o => found.Contains(o.FindingId))))
            .OrderBy(g => g.Severity == "critical" ? 0 : 1).ThenBy(g => PriorityRank(g.CheckId)).ThenByDescending(g => g.Findings.Count)
            .ThenBy(g => g.CheckId, StringComparer.Ordinal).ToList();
    }

    private List<string> Hosts(IEnumerable<ReportSubject> subjects) => subjects.Where(s => s.Type is "device" or "volume")
        .Select(s => ReportFacts.HostName(SubjectName(s))).Where(n => n.Length > 0).Distinct(StringComparer.Ordinal).Order(StringComparer.OrdinalIgnoreCase).ToList();

    private static List<ReportSubject> Accounts(IEnumerable<ReportSubject> subjects) =>
        subjects.Where(s => s.Type == "user").DistinctBy(s => s.Key, StringComparer.Ordinal).ToList();

    /// <summary>«5 av 7 PC-er», «1 PC», «2 kontoer», «Microsoft 365»: how far an issue reaches, never an account name.</summary>
    private string Scope(IReadOnlyList<ReportSubject> subjects)
    {
        var parts = new List<string>();
        var hosts = Hosts(subjects);
        var total = _s.Monitoring?.Devices.Count ?? 0;
        if (hosts.Count > 0)
            parts.Add(hosts.Count > 1 && total >= hosts.Count ? T("paper.v15.pcsOf", ("n", hosts.Count), ("total", total)) : Count("paper.n.pc", hosts.Count));
        var accounts = Accounts(subjects).Count;
        if (accounts > 0) parts.Add(Count("paper.n.account", accounts));
        if (subjects.Any(s => s.Type == "tenant")) parts.Add(T("sources.m365"));
        if (subjects.Any(s => s.Type == "organization")) parts.Add(T("paper.v15.org"));
        var other = subjects.Where(s => s.Type is not ("device" or "volume" or "user" or "tenant" or "organization")).Select(SubjectName)
            .Distinct(StringComparer.Ordinal).Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (other.Count > 0) parts.Add(Names(other));
        return string.Join(" · ", parts);
    }

    /// <summary>The title of a row: one PC (or, in the weekly report, one account) by name, several by the plural title of the check.</summary>
    private string RowTitle(string checkId, IReadOnlyList<ReportSubject> subjects, bool accountNames)
    {
        if (OnlyName(subjects, accountNames) is { } name) return name + ": " + Title(checkId);
        if (Hosts(subjects).Count + Accounts(subjects).Count + subjects.Count(s => s.Type is not ("device" or "volume" or "user")) <= 1) return Title(checkId);
        return ReportTexts.Has("paper.g.title." + checkId) ? T("paper.g.title." + checkId) : Title(checkId);
    }

    /// <summary>The name of the single PC, or of the single account where names may be shown; null for anything else.</summary>
    private string? OnlyName(IReadOnlyList<ReportSubject> subjects, bool accountNames)
    {
        var hosts = Hosts(subjects);
        var accounts = Accounts(subjects);
        var others = subjects.Count(s => s.Type is not ("device" or "volume" or "user"));
        if (hosts.Count == 1 && accounts.Count == 0 && others == 0) return hosts[0];
        return accountNames && accounts.Count == 1 && hosts.Count == 0 && others == 0 ? SubjectName(accounts[0]) : null;
    }

    /// <summary>The risk of an issue in one sentence; a check without one says what to do instead.</summary>
    private string Risk(string checkId) =>
        ReportTexts.Has("paper.g.risk." + checkId) ? T("paper.g.risk." + checkId) : T("paper.v15.action", ("text", Recommendation(checkId)));

    /// <summary>A priority action: «Start IRAS_GLENN på nytt.», or the recommendation of the check.</summary>
    private string Action(OpenGroup group)
    {
        if (!ReportTexts.Has("paper.g.do." + group.CheckId)) return Recommendation(group.CheckId);
        var hosts = Hosts(group.Subjects);
        var total = OneNumber ? PcTotal(group.CheckId) : _s.Monitoring?.Devices.Count ?? 0;
        var who = hosts.Count > 1 && hosts.Count == total ? T("paper.v15.p.all", ("n", total))
            : hosts.Count > 0 ? Names(hosts)
            : Names(Accounts(group.Subjects).Select(SubjectName).Order(StringComparer.OrdinalIgnoreCase).ToList());
        return T("paper.g.do." + group.CheckId, ("who", who)).Replace("  ", " ", StringComparison.Ordinal).Replace(" .", ".", StringComparison.Ordinal);
    }

    /// <summary>«30. nov.» or «30. nov. – 2. des.»: when the issues opened by a change of checks were recorded.</summary>
    private string ChangeDates() => DayRange(_f.OpenedByChange.Select(o => o.OpenedAt).ToList());

    private string WeekChanges()
    {
        var opened = _f.New.Count == 0 ? T("paper.v15.s.new.none") : Count("paper.v15.s.new", _f.New.Count);
        var closed = _f.Improved.Count == 0 ? T("paper.v15.s.closed.none") : Count("paper.v15.s.closed", _f.Improved.Count);
        return T("paper.v15.s.changes", ("new", opened), ("closed", closed));
    }

    private void PlainSummary()
    {
        var groups = OpenGroups(decided: false);
        var critical = groups.Sum(g => g.Findings.Count(o => o.Severity == "critical"));
        var gaps = _f.Unknown.Count > 0 || AgentGap;
        var quiet = WeekQuiet && !AgentGap && (!Clarity || _s.OpenAtEnd.Count == 0);
        Section("wsummary", T("block.wsummary.name"), null, () =>
        {
            if (Clarity)
            {
                Position(ReportSummary.From(_s, _f));
                Insights();
                if (_s.M365AssessmentDisabled == true) Note(T("assessmentDisabledNote"));
                if (_s.CheckIds.Any(id => id is "M365-001" or "M365-002" or "M365-003")) Note(T("read.mfa"));
                return;
            }
            if (quiet)
            {
                Headline("good", T("paper.v15.s.quiet"), null);
                return;
            }
            var lead = critical == 0 ? T("paper.v15.s.critical.none") : Count("paper.v15.s.critical", critical);
            var rest = new List<string>();
            // From v16 a short date that ends the sentence brings its own full stop: «30. nov.», never «30. nov..».
            if (_f.OpenedByChange.Count > 0) rest.Add(T("paper.v15.s.byChange", ("dates", OneNumber ? ChangeDates().TrimEnd('.') : ChangeDates())));
            rest.Add(WeekChanges());
            if (_f.BackupsNotInOrder.Count > 0) rest.Add(Count("paper.v15.s.backupNotInOrder", _s.Backups!.Failed));
            if (gaps) rest.Add(T("paper.v15.s.unchecked"));
            var tone = critical > 0 ? "bad" : groups.Count > 0 || gaps || _f.BackupsNotInOrder.Count > 0 ? "warn" : "good";
            Headline(tone, lead, string.Join(" ", rest));
            if (_s.M365AssessmentDisabled == true) Note(T("assessmentDisabledNote"));
        });
        if (quiet) return;
        if (groups.Count > 0)
        {
            Section("wsummary", T("paper.v15.priorities"), T("paper.v15.priorities.sub"), () =>
            {
                _html.Append("<ol class=\"prio\">");
                foreach (var group in groups.Take(3))
                    _html.Append("<li><div><b>").Append(E(Action(group))).Append("</b><small>")
                        .Append(E(Small(OneNumber ? OpenScope(group.CheckId) : Scope(group.Subjects), T("paper.v15.p.since", ("date", SinceDate(group.Since))))))
                        .Append("</small></div></li>");
                _html.Append("</ol>");
            });
        }
        if (NothingChanged) return;
        Section("wsummary", T("paper.v15.changes"), Clarity ? T("read.changes") : null, () =>
        {
            var byChange = _f.OpenedByChange.Count;
            _html.Append("<div class=\"figures figures-").Append(byChange > 0 ? 3 : 2).Append("\">");
            Figure(_f.Improved.Count.ToString(CultureInfo.InvariantCulture), T("paper.v15.fig.closed"), ClosedFigure(), _f.Improved.Count > 0 ? "f-good" : "");
            Figure(_f.New.Count.ToString(CultureInfo.InvariantCulture), T("paper.v15.fig.new"), NewFigure(), _f.New.Count > 0 ? "f-bad" : "");
            if (byChange > 0)
                Figure(byChange.ToString(CultureInfo.InvariantCulture), T("paper.v15.fig.byChange"), T("paper.v15.fig.byChange.sub", ("dates", Clarity ? ChangeDates().TrimEnd('.') : ChangeDates())), "");
            _html.Append("</div>");
        });
    }

    /// <summary>What was closed, by check: «Sikkerhetsoppdateringer installert (1 PC). Bekreftet av ny kontroll.»</summary>
    private string ClosedFigure()
    {
        var text = _f.Improved.Count == 0 ? T("paper.v15.fig.closed.none")
            : OneNumber ? T("paper.v15.fig.closed.sub", ("what", Mainly(_f.Improved, f => f.Event.CheckId, id => Clarity && !MonthlyReportHtml.HasFixedTitle(id, _lang) ? Issue(id) : ClosedName(id, confirmed: true))))
            : T("paper.v15.fig.closed.sub", ("what", And(_f.Improved.GroupBy(f => f.Event.CheckId, StringComparer.Ordinal)
                .OrderByDescending(g => g.Count()).ThenBy(g => PriorityRank(g.Key)).Take(2)
                .Select(g => FixedTitle(g.Key) + " (" + Scope(g.Select(f => f.Event.Subject).ToList()) + ")").ToList())));
        return _f.Closed.Count > 0 ? text + " " + T("paper.v15.fig.closed.other", ("n", _f.Closed.Count)) : text;
    }

    /// <summary>What was found, by the checks with the most subjects: «Hovedsakelig: Utdatert programvare (6 av 7 PC-er).»</summary>
    private string NewFigure() => _f.New.Count == 0 ? T("paper.v15.fig.new.none")
        : OneNumber ? T("paper.v15.fig.new.sub", ("what", Mainly(_f.New, e => e.CheckId, Issue)))
        : T("paper.v15.fig.new.sub", ("what", And(_f.New.GroupBy(e => e.CheckId, StringComparer.Ordinal)
            .OrderByDescending(g => g.Count()).ThenBy(g => PriorityRank(g.Key)).Take(2)
            .Select(g => RowTitle(g.Key, g.Select(e => e.Subject).ToList(), accountNames: true) is var title && Hosts(g.Select(e => e.Subject)).Count == 1
                ? title : title + " (" + Scope(g.Select(e => e.Subject).ToList()) + ")").ToList())));

    /// <summary>«Åpne avvik»: one row per check with its risk and scope, no check id; the monthly report also shows decided issues.</summary>
    private void OpenTable(bool onlyCritical)
    {
        var groups = OpenGroups(decided: !Weekly);
        if (Weekly && groups.Count == 0) return;
        var shown = groups.Where(g => !onlyCritical || g.Severity == "critical").ToList();
        Section(Weekly ? "wopen" : "open", T("paper.v15.open.title"), T(Weekly ? "paper.v15.open.sub.weekly" : "paper.v15.open.sub.monthly"), () =>
        {
            if (groups.Count == 0)
            {
                _html.Append("<p>").Append(E(T(Clarity && NoAnswers ? "read.noAnswer" : "paper.v15.open.none"))).Append("</p>");
                return;
            }
            var (issue, risk, scope) = (T("paper.v15.col.issue"), T("paper.v15.col.risk"), T("paper.v15.col.scope"));
            _html.Append("<table class=\"pt plain\"><colgroup><col class=\"c-issue\"><col><col class=\"c-scope\"></colgroup><thead><tr><th scope=\"col\">")
                .Append(E(issue)).Append("</th><th scope=\"col\">").Append(E(risk)).Append("</th><th scope=\"col\">").Append(E(scope)).Append("</th></tr></thead><tbody>");
            foreach (var group in shown)
            {
                _html.Append("<tr><td><b>").Append(E(OneNumber ? OpenTitle(group.CheckId, accountNames: Weekly) : RowTitle(group.CheckId, group.Subjects, accountNames: Weekly)))
                    .Append("</b>");
                if (Clarity || group.Severity == "critical") _html.Append(SeverityTag(group.Severity));
                if (Weekly && group.New) _html.Append("<span class=\"state st-plain\">").Append(E(T("paper.v15.new"))).Append("</span>");
                _html.Append("</td><td data-label=\"").Append(E(risk)).Append("\">").Append(RiskAndAction(group)).Append("</td><td data-label=\"").Append(E(scope)).Append("\">")
                    .Append(E(OneNumber ? OpenScope(group.CheckId) : Scope(group.Subjects))).Append("<small>")
                    .Append(E(Small(OpenStatus(group), T("paper.since", ("date", SinceDate(group.Since)))))).Append("</small>");
                if (DistinctFindings && group.Findings.Count(o => _f.Unconfirmed.Contains(o.FindingId)) is > 0 and var missing)
                    _html.Append("<small>").Append(E(T("read.recheck", ("n", missing), ("total", group.Findings.Count)))).Append("</small>");
                _html.Append("</td></tr>");
            }
            _html.Append("</tbody></table>");
            var hidden = groups.Sum(g => g.Findings.Count) - shown.Sum(g => g.Findings.Count);
            if (hidden > 0) Note(T("paper.m.alsoHidden", ("what", Count("paper.m.open.hidden", hidden))) + " " + OnRequest(hidden == 1));
        });
    }

    /// <summary>A status that belongs to the whole row: one decided PC does not speak for the others.</summary>
    private string? OpenStatus(OpenGroup group) =>
        group.CheckId == "SYS-002" && _f.AskWindows.Any(o => group.Findings.Any(g => g.FindingId == o.FindingId)) ? T("paper.m.open.waiting")
        : group.Findings.All(o => o.WorkflowState == "risk_accepted") ? T("paper.m.open.accepted")
        : group.Findings.All(o => o.WorkflowState == "suppressed") ? T("paper.m.open.suppressed")
        : null;

    /// <summary>«Lukket i perioden»: the confirmed fixes and the other closings, one row per check, each said for what it is (INV-265).</summary>
    private void PlainClosed()
    {
        if (_f.Improved.Count == 0 && _f.Closed.Count == 0) return;
        Section("wfixed", T("paper.v15.closed.title"), T("paper.v15.closed.sub"), () =>
        {
            var (issue, scope, note) = (T("paper.v15.col.issue"), T("paper.v15.col.scope"), T("paper.v15.col.note"));
            _html.Append("<table class=\"pt plain\"><colgroup><col class=\"c-issue\"><col class=\"c-scope\"><col></colgroup><thead><tr><th scope=\"col\">")
                .Append(E(issue)).Append("</th><th scope=\"col\">").Append(E(scope)).Append("</th><th scope=\"col\">").Append(E(note)).Append("</th></tr></thead><tbody>");
            void Row(string title, string checkId, IReadOnlyList<ReportSubject> subjects, string remark, string? cls) =>
                _html.Append("<tr><td><b>").Append(E(title)).Append("</b></td><td data-label=\"").Append(E(scope)).Append("\">")
                    .Append(E(OneNumber ? ScopeOf(checkId, subjects) : Scope(subjects)))
                    .Append("</td><td data-label=\"").Append(E(note)).Append("\">").Append(cls is null ? E(remark) : $"<span class=\"state {cls}\">{E(remark)}</span>").Append("</td></tr>");
            foreach (var group in _f.Improved.GroupBy(f => (f.Event.CheckId, Self: f.Attribution == "automatic")).OrderBy(g => g.Min(f => f.Event.OccurredAt)))
                Row(OneNumber ? ClosedTitle(group.Key.CheckId, group.Select(f => f.Event.Subject).ToList(), confirmed: true)
                        : Named(FixedTitle(group.Key.CheckId), group.Select(f => f.Event.Subject).ToList()), group.Key.CheckId, group.Select(f => f.Event.Subject).ToList(),
                    T(group.Key.Self ? "paper.v15.closed.self" : "paper.v15.closed.verified"), "st-ok");
            foreach (var group in _f.Closed.GroupBy(e => (e.CheckId, Reason: ClosedReason(e))).OrderBy(g => g.Min(e => e.OccurredAt)))
                Row(OneNumber ? ClosedTitle(group.Key.CheckId, group.Select(e => e.Subject).ToList(), confirmed: false)
                    : Named(CheckName(group.Key.CheckId), group.Select(e => e.Subject).ToList()), group.Key.CheckId, group.Select(e => e.Subject).ToList(), group.Key.Reason, null);
            _html.Append("</tbody></table>");
        });
    }

    /// <summary>«PC-1: Brannmuren er slått på igjen» for one PC or account of the week, the title alone for several.</summary>
    private string Named(string title, IReadOnlyList<ReportSubject> subjects) => OnlyName(subjects, accountNames: true) is { } name ? name + ": " + title : title;

    /// <summary>«Ikke kontrollert»: PCs in Atera without the agent, backup not connected or not in order, silent PCs and points without an answer.</summary>
    private void PlainUnchecked() => Section("wunknown", T("paper.v15.unchecked.title"), T("paper.v15.unchecked.sub"), () =>
    {
        var any = (Clarity && NoAnswers) || AgentGap || _f.BackupsNotInOrder.Count > 0 || _f.Unknown.Count > 0 || _s.Backups is null;
        if (!any) _html.Append("<p>").Append(E(T("paper.v15.unchecked.none"))).Append("</p>");
        else
        {
            Ticks(() =>
            {
                if (Clarity && NoAnswers) Tick("info", "t-unknown", T("read.noAnswer"), null, T("read.sources"), null);
                if (AgentGap && _s.AgentCoverage is { } agents)
                    Tick("info", "t-unknown", T("paper.v15.u.atera", ("n", agents.WithoutAgent), ("total", agents.AteraPcs)), null,
                        T("paper.v15.u.atera.why", ("date", DateLong(agents.ObservedAt))), null);
                foreach (var job in _f.BackupsNotInOrder)
                    Tick("warning", "t-open-warn", T("paper.unknown.backup", ("name", job.Job + " (" + job.ServerText + ")")),
                        $"<span class=\"state st-warn\">{E(T("paper.backup.notInOrder"))}</span>",
                        (job.LastSuccessAt is { } success ? T("paper.backup.lastOk", ("date", DateLong(success))) : T("paper.backup.noOk")) + BackupDetail(job)
                        + (Clarity ? " " + T("read.backupAction") : ""), null);
                foreach (var unknown in _f.Unknown)
                {
                    var (what, why) = UnknownText(unknown);
                    var help = Clarity && ReportTexts.Has("read.check." + unknown.Kind) ? " " + T("read.check." + unknown.Kind) : "";
                    Tick("info", "t-unknown", what, null, why + help, null);
                }
                if (_s.Backups is null) Tick("info", "t-unknown", T("paper.v15.u.backup"), null, T("paper.v15.u.backup.why"), null);
            });
        }
        var sources = Sources().ToList();
        if (sources.Count == 0) return;
        _html.Append("<h3>").Append(E(T("paper.v15.sources"))).Append("</h3><dl class=\"src-list\">");
        foreach (var (name, line) in sources) _html.Append("<div><dt>").Append(E(name)).Append("</dt><dd>").Append(E(line)).Append("</dd></div>");
        _html.Append("</dl>");
    });

    /// <summary>The weekly technical appendix: every open issue per PC and account, with its check id, on a page of its own.</summary>
    private void PlainAppendix()
    {
        _html.Append("<section class=\"block appendix\" data-block=\"appendix\"><div class=\"sec-head\"><p class=\"cover-kind\">").Append(E(T("block.appendix.name")))
            .Append("</p><h2>").Append(E(T("paper.v15.ap.title"))).Append("</h2><p>").Append(E(T("paper.v15.ap.sub"))).Append("</p></div>");
        var rows = _s.OpenAtEnd.OrderBy(o => SubjectShort(o.Subject), StringComparer.OrdinalIgnoreCase).ThenBy(o => o.Severity == "critical" ? 0 : 1)
            .ThenBy(o => PriorityRank(o.CheckId)).ThenBy(o => o.CheckId, StringComparer.Ordinal).ToList();
        if (rows.Count == 0) Note(T("paper.v15.ap.none"));
        else
        {
            // From v16 the columns follow their content: five equal columns broke the name of the issue and an account inside a word.
            _html.Append("<table class=\"pt\">").Append(OneNumber
                ? "<colgroup><col style=\"width:27%\"><col style=\"width:38%\"><col style=\"width:12%\"><col style=\"width:13%\"><col style=\"width:10%\"></colgroup>" : "")
                .Append("<thead><tr>");
            foreach (var header in new[] { T("paper.v15.ap.col.subject"), T("paper.v15.col.issue"), T("col.check"), T("col.severity"), T("paper.ap.col.found") })
                _html.Append("<th scope=\"col\">").Append(E(header)).Append("</th>");
            _html.Append("</tr></thead><tbody>");
            foreach (var o in rows)
            {
                var decided = o.WorkflowState switch { "risk_accepted" => T("paper.m.open.accepted"), "suppressed" => T("paper.m.open.suppressed"), _ => null };
                _html.Append("<tr><td><b>").Append(E(SubjectShort(o.Subject))).Append("</b></td><td>").Append(E(OneNumber ? Issue(o.CheckId) : Title(o.CheckId))).Append(Explanation(o));
                if (decided is not null) _html.Append("<span class=\"sub\">").Append(E(decided)).Append("</span>");
                _html.Append("</td><td class=\"id\">").Append(E(o.CheckId)).Append("</td><td>").Append(SeverityTag(o.Severity)).Append("</td><td class=\"num\">")
                    .Append(E(SinceDate(_f.FirstSeen(o)))).Append("</td></tr>");
            }
            _html.Append("</tbody></table>");
        }
        _html.Append("</section>\n");
    }
}
