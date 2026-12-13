using System.Globalization;
using System.Text;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.Host.Reports;

/// <summary>The monthly report for the customer's leader: the answer on the first page, then what was done and what is still open, no check ids, percentages or account names.</summary>
internal sealed partial class PaperReport
{
    /// <summary>A text of the monthly report table, with {month} filled in.</summary>
    private string MT(string key, params (string Name, object? Value)[] values) => values.Aggregate(MonthlyReportHtml.Text(_lang, key)
            .Replace("{month}", MonthName, StringComparison.Ordinal),
        (text, value) => text.Replace("{" + value.Name + "}", Convert.ToString(value.Value, CultureInfo.InvariantCulture), StringComparison.Ordinal));

    private string FixedTitle(string checkId) => MonthlyReportHtml.FixedTitle(checkId, _lang);

    /// <summary>A row of the monthly grid is named as the control on «Kontrollene», a topic that never contradicts the state beside it.</summary>
    private string FamilyName(string family) => ReportTexts.Has("paper.family." + family) ? T("paper.family." + family) : MT("family." + family);

    private string OnRequest(bool one) => On(ReportBlocks.Appendix) ? T(one ? "paper.m.inAppendix.one" : "paper.m.inAppendix.other") : T(one ? "paper.m.onRequest.one" : "paper.m.onRequest.other");

    private string Of(int n, int total) => T("paper.of", ("n", n), ("total", total));

    /// <summary>The fixes the headline and the figure call fixed: from v11 every fix confirmed by a collection except what resolves
    /// itself; before, only the technician's.</summary>
    private int FixedCount => Automatic ? _f.Improved.Count(f => f.Attribution != "automatic") : _f.Improved.Count(f => f.Attribution == "technician");

    /// <summary>The first day of the month with anything watched: the month is partial when monitoring started after its first day (v11).</summary>
    private DateOnly? ObservedFrom => _f.Period.PartialFrom;

    private bool PartialMonth => Automatic && ObservedFrom is not null;

    private string? PartialLine() => PartialMonth ? T("paper.m.partial", ("date", DayMonth(ObservedFrom!.Value)), ("month", MonthName)) : null;

    private void Glance() => Section("glance", T("block.glance.name"), T("paper.m.statusAt", ("month", MonthName)), () =>
    {
        var summary = ReportSummary.From(_s, _f);
        var tone = summary.OpenCritical > 0 ? "bad" : summary.OpenWarning > 0 ? "warn" : "good";
        if (Clarity) Position(summary);
        else Headline(tone, MonthHeadline(summary), PartialLine() is { } partial ? SilentLine() is { } silent ? partial + " " + silent : partial : SilentLine());
        var tech = FixedCount;
        var devices = _s.Monitoring?.Devices ?? [];
        _html.Append("<div class=\"figures figures-").Append(devices.Count > 0 ? 4 : 3).Append("\">");
        Figure(summary.OpenCritical.ToString(CultureInfo.InvariantCulture), T("openCritical"), CritDelta(summary), summary.OpenCritical > 0 ? "f-bad" : "");
        if (!Clarity) Figure(tech.ToString(CultureInfo.InvariantCulture), T("paper.m.fig.fixed"), T("paper.m.fig.fixedSub", ("n", Automatic ? _f.Improved.Count(f => f.Attribution == "automatic") : _f.Improved.Count - tech)), tech > 0 ? "f-good" : "");
        // From v11 an issue that first opened through a change of policy, such as the policy set when monitoring starts, is also found this month.
        var byChange = Automatic && _s.SnapshotVersion < ReportOutcomes.Version ? _f.OpenedByChange : [];
        var newCritical = _f.New.Count(e => e.Severity == "critical") + byChange.Count(o => o.Severity == "critical");
        if (Clarity) MonthChanges(_f.Improved.Count(f => f.Attribution == "automatic"), newCritical);
        else Figure((_f.New.Count + byChange.Count).ToString(CultureInfo.InvariantCulture), T("paper.m.fig.new"), newCritical > 0 ? Count("paper.n.critical", newCritical) : T("paper.m.fig.noCritical"), "");
        if (devices.Count > 0)
        {
            var fresh = devices.Count(d => d.Fresh);
            Figure(Of(fresh, devices.Count), T("paper.m.fig.pcs"), PcFigureNote(devices), fresh < devices.Count ? "f-unknown" : "");
        }
        _html.Append("</div>");
        if (Clarity && _s.Monitoring is { Devices.Count: > 0 } monitored)
        {
            var info = T("read.window", ("window", Window(monitored.DeviceFreshnessHours)));
            if (_s.AgentCoverage is { WithoutAgent: > 0 } agents)
                info += " " + T("read.inventory", ("total", Count("paper.n.pc", agents.AteraPcs)));
            Note(info);
        }
        if (!Clarity) Note(T("paper.unknownNote"));
        Insights();
        if (_s.M365AssessmentDisabled == true) Note(T("assessmentDisabledNote"));
        if (_f.AskItems > 0 && On(ReportBlocks.Asks)) AsksMini();
        AfterBox();
    });

    private string MonthHeadline(ReportSummary summary)
    {
        var tech = FixedCount;
        var self = _f.Improved.Count - tech;
        var parts = new List<string>
        {
            tech > 0 && self > 0 ? T("paper.m.hl.both", ("tech", Count("paper.n.problem", tech)), ("self", self), ("month", MonthName))
            : tech > 0 ? T("paper.m.hl.tech", ("tech", Count("paper.n.problem", tech)), ("month", MonthName))
            : self > 0 ? T("paper.m.hl.self", ("self", Count("paper.n.problem", self)), ("month", MonthName))
            : T("paper.m.hl.none", ("month", MonthName)),
        };
        if (summary.OpenCritical > 0)
        {
            var waiting = _f.AskWindows.Count(o => o.Severity == "critical");
            parts.Add(waiting > 0
                ? T("paper.m.hl.critAsk" + (summary.OpenCritical == 1 ? ".one" : waiting == 1 ? ".oneOfMany" : ".other"), ("n", summary.OpenCritical), ("waiting", waiting))
                : Count("paper.m.hl.crit", summary.OpenCritical));
        }
        else if (summary.OpenWarning > 0) parts.Add(Count("paper.m.hl.warnings", summary.OpenWarning));
        else parts.Add(T("paper.m.hl.clean"));
        return string.Join(" ", parts);
    }

    private string CritDelta(ReportSummary summary) => PartialMonth ? T("paper.m.fig.critFrom", ("date", DayMonth(ObservedFrom!.Value)))
        : M.CriticalAtStart is not { } start ? T("paper.m.fig.critEnd")
        : start == summary.OpenCritical ? T("paper.m.fig.critSame")
        : T(start > summary.OpenCritical ? "paper.m.fig.critDown" : "paper.m.fig.critUp", ("n", start));

    /// <summary>The second line of the headline: which PCs we cannot see. A silent PC is never part of a calm summary.</summary>
    private string? SilentLine()
    {
        var devices = _s.Monitoring?.Devices ?? [];
        if (devices.Count == 0) return null;
        var silent = devices.Where(d => !d.Fresh).ToList();
        if (silent.Count == 0)
        {
            if (PartialMonth)
                return M.Days.Where(d => d.Date >= ObservedFrom!.Value).All(d => d.Devices is null || d.FreshDevices == d.Devices)
                    ? T("paper.m.silent.noneFrom", ("date", DayMonth(ObservedFrom!.Value))) : T("paper.m.silent.none");
            return M.Days.Count > 0 && M.Days.All(d => d.Devices is null || d.FreshDevices == d.Devices) ? T("paper.m.silent.noneMonth") : T("paper.m.silent.none");
        }
        if (silent.Count > 1) return T("paper.m.silent.many", ("n", silent.Count));
        var device = silent[0];
        return device.LastDataAt is { } at ? T("paper.m.silent.one", ("host", device.Name), ("date", DayMonth(at))) : T("paper.m.silent.never", ("host", device.Name));
    }

    private string PcFigureNote(IReadOnlyList<ReportDevice> devices)
    {
        var silent = devices.Where(d => !d.Fresh).ToList();
        if (silent.Count == 0) return T("paper.m.fig.pcsAll");
        if (silent.Any(d => d.LastPartialScanAt is not null)) return T("read.full.missing", ("names", Names(silent.Select(d => d.Name).ToList())));
        if (silent.Count > 1) return T("paper.m.fig.pcsSilentMany", ("n", silent.Count));
        var device = silent[0];
        return device.LastDataAt is { } at ? T("paper.m.fig.pcsSilent", ("host", device.Name), ("date", DayMonth(at))) : T("paper.m.fig.pcsNever", ("host", device.Name));
    }

    /// <summary>The questions in short on the first page; the block with the details follows.</summary>
    private void AsksMini()
    {
        _html.Append("<div class=\"asks-mini\"><b>").Append(E(T(_f.AskItems == 1 ? "paper.ask.mini.one" : "paper.ask.mini.other", ("n", _f.AskItems)))).Append("</b><ol>");
        foreach (var question in AskShorts()) _html.Append("<li>").Append(E(question)).Append("</li>");
        _html.Append("</ol><span>").Append(E(T("paper.ask.mini.more"))).Append("</span></div>");
    }

    private IEnumerable<string> AskShorts()
    {
        if (_f.AskWindows.Count > 0) yield return T("paper.ask.win.short", ("hosts", ClientSubjects(_f.AskWindows.Select(o => o.Subject))));
        if (_f.AskSilent.Count > 0) yield return _f.AskSilent.Count == 1 ? T("paper.ask.silent.short.one", ("host", _f.AskSilent[0].Name)) : T("paper.ask.silent.short.many");
    }

    private void AfterBox()
    {
        var after = _s.Monthly?.After ?? [];
        if (after.Count == 0) return;
        _html.Append("<div class=\"after\"><b>").Append(E(T("paper.after.title"))).Append("</b><p>")
            .Append(E(T(after.Count == 1 ? "paper.after.one" : "paper.after.other", ("n", after.Count), ("date", DateLong(_s.PeriodEnd.AddTicks(-1)))))).Append("</p><ul>");
        foreach (var finding in after)
            _html.Append("<li><span class=\"state st-bad\">").Append(E(T("severity.critical"))).Append("</span> <span class=\"cont\">")
                .Append(E(T("paper.after.found", ("date", DayMonth(finding.FoundAt))))).Append("</span> ").Append(E(Title(finding.CheckId)))
                .Append(ClientSubjects([finding.Subject]) is { Length: > 0 } subject ? E(" (" + subject + ")") : "").Append("</li>");
        _html.Append("</ul></div>");
    }

    private void AsksBlock() => Section(ReportBlocks.Asks, T("block.asks.name"), null, () =>
    {
        if (_f.AskItems == 0)
        {
            _html.Append("<p>").Append(E(T("paper.ask.none"))).Append("</p>");
            return;
        }
        if (_f.AskWindows.Count > 0) WindowsAsk();
        if (_f.AskSilent.Count > 0) SilentAsk();
        var contact = Contact;
        Note(contact?.Phone is { Length: > 0 } phone ? T("paper.ask.reply.phone", ("name", contact.Name is { Length: > 0 } name ? name : T("paper.ask.reply.servicedesk")), ("phone", phone)) : T("paper.ask.reply"));
    });

    private void WindowsAsk()
    {
        var hosts = ClientSubjects(_f.AskWindows.Select(o => o.Subject));
        var since = _f.AskWindows.Min(o => Automatic ? _f.FirstSeen(o) : o.OpenedAt);
        Ask("critical", _f.AskWindows.Count == 1 ? T("paper.ask.win.title.one", ("host", hosts)) : T("paper.ask.win.title.many", ("hosts", hosts)), T("paper.ask.win.body"),
        [
            (T("paper.ask.question"), "<b>" + E(T("paper.ask.win.question")) + "</b>"),
            (T("paper.ask.recommend"), E(T("paper.ask.win.rec"))),
            (T("paper.ask.note"), E(T("paper.ask.win.note"))),
            (T("paper.ask.status"), E(T("paper.ask.since", ("date", SinceDate(since))))),
        ]);
    }

    private void SilentAsk()
    {
        var silent = _f.AskSilent;
        string title;
        if (silent.Count == 1)
        {
            var d = silent[0];
            title = d.LastResponseAt is { } at ? T("paper.ask.silent.title.one", ("host", d.Name), ("date", DayMonth(at))) : T("paper.ask.silent.title.never", ("host", d.Name), ("date", DayMonth(d.EnrolledAt)));
        }
        else title = T("paper.ask.silent.title.many", ("n", silent.Count), ("hosts", Names(silent.Select(d => d.Name).ToList())));
        Ask("warning", title, T(silent.Count == 1 ? "paper.ask.silent.body.one" : "paper.ask.silent.body.other"),
        [
            (T("paper.ask.next"), E(T("paper.ask.silent.next"))),
            (T("paper.ask.status"), E(T("paper.ask.waiting"))),
        ]);
    }

    private void Ask(string kind, string title, string body, IReadOnlyList<(string Term, string Html)> rows)
    {
        _html.Append("<div class=\"ask\"><span class=\"ask-icon ").Append(kind == "critical" ? "bad" : "").Append("\" aria-hidden=\"true\">").Append(Icon(kind == "critical" ? "critical" : "question"))
            .Append("</span><div><h3>").Append(E(title)).Append("</h3><p>").Append(E(body)).Append("</p><dl>");
        foreach (var (term, html) in rows) _html.Append("<div><dt>").Append(E(term)).Append("</dt><dd>").Append(html).Append("</dd></div>");
        _html.Append("</dl></div></div>");
    }

    private void CommentBlock()
    {
        if (_composition.Comment is not { } comment) return;
        Section("comment", T("block.comment.name"), null, () =>
        {
            _html.Append("<div class=\"comment\">").Append(E(comment).Replace("&#xA;", "<br>", StringComparison.Ordinal)).Append("<div class=\"by\">");
            _html.Append(E(_s.CommentBy is { Length: > 0 } name ? T("paper.comment.by", ("name", name)) : T("paper.comment.byNone"))).Append("</div></div>");
        });
    }

    private void DoneBlock()
    {
        var all = ReportBlocks.Option(_composition, "done", "groups") != "tech";
        Section("done", T("paper.m.done.title", ("month", MonthName)), null, () =>
        {
            // From v11 a fix confirmed by a collection is one group, «Rettet»: the report names nobody who did the work.
            var technician = _f.Improved.Where(f => Automatic ? f.Attribution != "automatic" : f.Attribution == "technician").ToList();
            // «Løste seg selv» is only what fixes itself; when no work is recorded the report does not claim that nobody worked.
            var self = _f.Improved.Where(f => f.Attribution == "automatic").ToList();
            var unattributed = Automatic ? [] : _f.Improved.Where(f => f.Attribution is not ("technician" or "automatic")).ToList();
            var groups = 0;
            if (technician.Count > 0) { groups++; FixGroup(T("paper.m.done.tech"), T("paper.m.done.tech.sub"), technician); }
            if (all && unattributed.Count > 0) { groups++; FixGroup(T("paper.m.done.unattributed"), T("paper.m.done.unattributed.sub"), unattributed); }
            if (all && self.Count > 0) { groups++; FixGroup(T("paper.m.done.self"), T("paper.m.done.self.sub"), self); }
            if (all && _f.Closed.Count > 0) { groups++; ClosedGroup(); }
            if (groups == 0) _html.Append("<p>").Append(E(T("paper.m.done.none"))).Append("</p>");
            var unrecorded = self.Count + unattributed.Count;
            if (!all && (unrecorded > 0 || _f.Closed.Count > 0))
            {
                var parts = new List<string>();
                if (unrecorded > 0) parts.Add(Count("paper.m.done.hiddenSelf", unrecorded));
                if (_f.Closed.Count > 0) parts.Add(Count("paper.m.done.hiddenClosed", _f.Closed.Count));
                Note(T("paper.m.alsoHidden", ("what", And(parts))) + " " + OnRequest(unrecorded + _f.Closed.Count == 1));
            }
        });
    }

    private void FixGroup(string title, string sub, IReadOnlyList<MonthlyFix> fixes)
    {
        _html.Append("<h3>").Append(E(title)).Append("</h3><p class=\"note\">").Append(E(sub)).Append("</p>");
        Ticks(() =>
        {
            foreach (var group in fixes.GroupBy(f => f.Event.CheckId).OrderBy(g => g.Min(f => f.Event.OccurredAt)))
            {
                var dates = group.Select(f => f.Event.OccurredAt).ToList();
                // From v16 a fix without wording of its own carries the name of the issue, as the rest of the report does, not the control's.
                Tick("check", "t-done", (OneNumber ? ClosedName(group.Key, confirmed: true) : FixedTitle(group.Key)) + (group.Count() > 1 ? " (" + group.Count() + ")" : ""), null,
                    ClientSubjects(group.Select(f => f.Event.Subject)), T("paper.confirmed", ("dates", DayRange(dates))));
            }
        });
    }

    private void ClosedGroup()
    {
        _html.Append("<h3>").Append(E(T("paper.closed.title"))).Append("</h3><p class=\"note\">").Append(E(T("paper.closed.sub"))).Append("</p>");
        Ticks(() =>
        {
            foreach (var group in _f.Closed.GroupBy(ClosedReason).OrderBy(g => g.Min(e => e.OccurredAt)))
                Tick("info", "t-unknown", group.Key + (group.Count() > 1 ? " (" + group.Count() + ")" : ""), null,
                    ClientSubjects(group.Select(e => e.Subject)), DayRange(group.Select(e => e.OccurredAt).ToList()));
        });
    }

    /// <summary>«9. okt.» or «9.–23. okt.»: one date, or the first and last of the same month.</summary>
    private string DayRange(IReadOnlyList<DateTimeOffset> dates)
    {
        var (first, last) = (Local(dates.Min()), Local(dates.Max()));
        if (first.Date == last.Date) return DayMonth(first);
        return first.Month == last.Month && first.Year == last.Year
            ? _lang == "en" ? $"{first.Day}–{DayMonth(last)}" : $"{first.Day}.–{DayMonth(last)}"
            : DayMonth(first) + " – " + DayMonth(last);
    }

    private void OpenBlock()
    {
        var onlyCritical = ReportBlocks.Option(_composition, "open", "which") == "critical";
        if (Plain)
        {
            OpenTable(onlyCritical);
            return;
        }
        Section("open", T("paper.m.open.title"), null, () =>
        {
            if (_s.OpenAtEnd.Count == 0)
            {
                _html.Append("<p>").Append(E(T("paper.m.open.none"))).Append("</p>");
                return;
            }
            var groups = _s.OpenAtEnd.Where(o => !onlyCritical || o.Severity == "critical").OrderBy(o => o.Severity == "critical" ? 0 : 1).ThenBy(o => o.OpenedAt)
                .GroupBy(o => (o.CheckId, o.Severity)).ToList();
            Ticks(() =>
            {
                foreach (var group in groups)
                {
                    // A status belongs to the whole row: one decided PC does not speak for the others in the group.
                    var status = group.Key.CheckId == "SYS-002" && _f.AskWindows.Any(o => group.Any(g => g.FindingId == o.FindingId))
                        ? T("paper.m.open.waiting")
                        : group.All(o => o.WorkflowState == "risk_accepted") ? T("paper.m.open.accepted")
                        : group.All(o => o.WorkflowState == "suppressed") ? T("paper.m.open.suppressed")
                        : !Automatic && group.All(o => o.AteraTicket is not null) ? T("paper.m.open.working") : null;
                    Tick(SeverityIcon(group.Key.Severity), SeverityIconClass(group.Key.Severity), Title(group.Key.CheckId) + (group.Count() > 1 ? " (" + group.Count() + ")" : ""),
                        SeverityTag(group.Key.Severity), Small(ClientSubjects(group.Select(o => o.Subject)), status),
                        T("paper.since", ("date", DayMonth(group.Min(o => _f.FirstSeen(o))))));
                }
            });
            var hidden = _s.OpenAtEnd.Count - groups.Sum(g => g.Count());
            if (hidden > 0) Note(T("paper.m.alsoHidden", ("what", Count("paper.m.open.hidden", hidden))) + " " + OnRequest(hidden == 1));
        });
    }

    private void HeldBlock()
    {
        var rows = M.Grid.Where(g => g.States.Count > 0 && g.States.All(s => s == "ok")).ToList();
        if (rows.Count == 0) return;
        Section("held", T("block.held.name"), T("paper.m.held.sub", ("days", M.Days.Count), ("month", MonthName)), () =>
        {
            _html.Append("<div class=\"okgrid\">");
            foreach (var row in rows)
            {
                var late = (_s.Monthly?.After ?? []).FirstOrDefault(a => row.Checks.Contains(a.CheckId));
                _html.Append("<div class=\"okrow\"><span class=\"ok-mark\">").Append(Icon("check")).Append("</span><span>").Append(E(FamilyName(row.Family)));
                if (late is not null) _html.Append("<small class=\"late\">").Append(E(T("paper.m.held.late", ("date", DayMonth(late.FoundAt))))).Append("</small>");
                _html.Append("</span><span class=\"ok-since\">").Append(E(T(row.SinceTruncated ? "paper.atLeastSince" : "paper.since", ("date", DayMonth(row.Since))))).Append("</span></div>");
            }
            _html.Append("</div>");
        });
    }

    private void CoverageBlock() => Section("coverage", T("block.coverage.name"), null, () =>
    {
        var devices = _s.Monitoring?.Devices ?? [];
        _html.Append("<div class=\"areas\">");
        if (devices.Count > 0)
        {
            var silent = devices.Where(d => !d.Fresh).ToList();
            var fresh = devices.Count - silent.Count;
            Area(T("sources.pcs"), Of(fresh, devices.Count), _s.Monitoring!.DeviceFreshnessHours == 72 ? MT("cov.pcsDesc") : MT("monthly.pcsFreshHours", ("hours", _s.Monitoring.DeviceFreshnessHours)),
                silent.Take(6).Select(d => d.LastPartialScanAt is { } partial ? T("read.partial.last", ("name", d.Name), ("date", DayMonth(partial)))
                    : d.LastDataAt is { } at ? MT("monthly.lastData", ("host", d.Name), ("date", DayMonth(at))) : MT("monthly.noData", ("host", d.Name)))
                    .Concat(silent.Count > 6 ? [MT("monthly.moreSilent", ("n", silent.Count - 6))] : []).ToList());
        }
        if (_s.Connection.Status != "not_connected")
        {
            var collected = M.Days.Count(d => d.Runs?.Any(r => r.State is "completed" or "partial" && r.Count > 0) == true);
            var lines = new List<string>();
            var users = M.Days.LastOrDefault()?.Users ?? 0;
            if (users > 0) lines.Add(MT("monthly.accounts", ("n", users)));
            if (_s.Connection.Status != "active") lines.Add(MT("monthly.m365Status", ("status", T("connection." + _s.Connection.Status))));
            Area(T("sources.m365"), Of(collected, M.Days.Count), MT("cov.m365Desc"), lines);
        }
        if (_s.Backups is { Jobs.Count: > 0 } backups)
        {
            var attention = backups.Jobs.Where(j => j.State != "ok").Take(6).Select(j => j.LastSuccessAt is { } at
                ? MT(j.State == "fail" ? "monthly.backupFailed" : "monthly.backupUnknown", ("job", j.Job), ("date", DayMonth(at))) : MT("monthly.backupNever", ("job", j.Job))).ToList();
            var tested = backups.Jobs.Where(j => j.RestoreTestedAt is not null).Select(j => j.RestoreTestedAt!.Value).ToList();
            if (_s.SnapshotVersion >= 17 && backups.Restore is { } restore)
                attention.Add(RestoreLine(restore));
            else if (backups.Jobs.Any(j => j.RestoreState is not null))
                attention.Add(tested.Count > 0 ? MT("monthly.restoreTested", ("date", DayMonth(tested.Max()))) : MT("monthly.restoreNone"));
            Area(T("paper.src.backup.name"), Of(backups.Ok, backups.Total), MT("cov.backupDesc"), attention);
        }
        var outside = ReportMonitoringData.NotMonitored(_s).Select(key => T(key)).ToList();
        _html.Append("<div class=\"area\"><h3>").Append(E(T("paper.limits.outside"))).Append("</h3><p class=\"tile-lines\">").Append(E(T("paper.m.outside.sub"))).Append("</p><p class=\"tile-lines\">")
            .Append(string.Join("<br>", outside.Append(T("paper.limits.other")).Select(E))).Append("</p></div>");
        _html.Append("</div>");
    });

    private void Area(string title, string big, string caption, IReadOnlyList<string> lines)
    {
        _html.Append("<div class=\"area\"><h3>").Append(E(title)).Append("</h3><p class=\"tile-big\"><b>").Append(E(big)).Append("</b> ").Append(E(caption)).Append("</p>");
        if (lines.Count > 0) _html.Append("<p class=\"tile-lines\">").Append(string.Join("<br>", lines.Select(E))).Append("</p>");
        _html.Append("</div>");
    }

    private void DailyBlock()
    {
        if (M.Grid.Count == 0) return;
        Section("daily", T("paper.m.daily.title", ("month", MonthName)), T("paper.m.daily.sub"), () =>
        {
            var days = M.Days.Count;
            _html.Append("<table class=\"pt daily days-").Append(days).Append("\"><colgroup><col class=\"c-name\"><col><col class=\"c-sum\"></colgroup><thead><tr><th scope=\"col\">")
                .Append(E(T("paper.m.daily.col"))).Append("</th><th scope=\"col\"><span class=\"cells days\" aria-hidden=\"true\">");
            foreach (var mark in new[] { 1, 8, 15, 22, 29 }.Where(d => d <= days)) _html.Append("<em style=\"grid-column:").Append(mark).Append("\">").Append(mark).Append("</em>");
            _html.Append("</span><span class=\"sr-only\">").Append(E(T("paper.m.daily.days", ("n", days)))).Append("</span></th><th scope=\"col\">").Append(E(T("col.status"))).Append("</th></tr></thead><tbody>");
            foreach (var row in M.Grid)
            {
                _html.Append("<tr><td class=\"dl\">").Append(E(FamilyName(row.Family))).Append("</td><td><span class=\"cells days\" aria-hidden=\"true\">");
                for (var i = 0; i < row.States.Count; i++)
                    _html.Append("<i class=\"d-").Append(row.States[i] switch { "ok" => "o", "warn" => "w", "crit" => "c", _ => "u" }).Append("\" title=\"").Append(E(DayMonth(M.Days[i].Date) + ": " + DayLabel(row.States[i]))).Append("\"></i>");
                var latest = row.States.LastOrDefault() ?? "unknown";
                _html.Append("</span></td><td class=\"ds\"><span class=\"state ").Append(latest switch { "ok" => "st-ok", "crit" => "st-bad", "warn" => "st-warn", _ => "st-unknown" }).Append("\">")
                    .Append(E(DayLabel(latest))).Append("</span> ").Append(E(T(row.SinceTruncated ? "paper.atLeastSince" : "paper.since", ("date", DayMonth(row.Since))))).Append("</td></tr>");
            }
            _html.Append("</tbody></table><div class=\"dlegend\">");
            foreach (var (cell, label) in new[] { ("d-o", T("paper.term.ok")), ("d-w", T("paper.m.daily.warn")), ("d-c", T("paper.m.daily.crit")), ("d-u", T("paper.m.daily.unknown")) })
                _html.Append("<span><i class=\"").Append(cell).Append("\"></i>").Append(E(label)).Append("</span>");
            _html.Append("</div>");
        });
    }

    private string DayLabel(string state) => T(state switch { "ok" => "paper.term.ok", "crit" => "severity.critical", "warn" => "severity.warning", _ => "paper.term.unknown" });

    private void EvidenceBlock()
    {
        var facts = EvidenceFacts().ToList();
        if (facts.Count == 0) return;
        Section("evidence", T("block.evidence.name"), T("paper.ev.sub", ("month", MonthName)), () =>
        {
            var docs = new List<string>();
            if (On("daily")) docs.Add(T("paper.ev.doc.daily"));
            if (On(ReportBlocks.Appendix)) docs.Add(T(docs.Count == 0 ? "paper.ev.doc.appendixFirst" : "paper.ev.doc.appendix"));
            _html.Append("<p>").Append(E(docs.Count == 0 ? T("paper.ev.lead.none") : T(docs.Count == 1 ? "paper.ev.lead.one" : "paper.ev.lead.many", ("docs", And(docs))))).Append("</p>");
            Ticks(() =>
            {
                foreach (var (ok, text) in facts) Tick(ok ? "check" : "warning", ok ? "t-done" : "t-open-warn", text, null, null, null, T(ok ? "paper.ev.mark.ok" : "paper.ev.mark.partial"));
                foreach (var after in _s.Monthly?.After ?? [])
                    Tick("critical", "t-open-bad", Period(T("paper.ev.after", ("date", DateLong(_s.PeriodEnd.AddTicks(-1))), ("title", Title(after.CheckId)), ("found", DayMonth(after.FoundAt)))), null, null, null);
            });
        });
    }

    /// <summary>Short facts a customer can pass on. A tick only where everything was in order; what was not says so in numbers, unknown ones included.</summary>
    private IEnumerable<(bool Ok, string Text)> EvidenceFacts()
    {
        var mfaRow = M.Grid.FirstOrDefault(g => g.Family == "mfa_required");
        if (mfaRow is not null && PartialMonth)
        {
            // Days before monitoring started are not days the check failed.
            var watched = mfaRow.States.Where((_, i) => i < M.Days.Count && M.Days[i].Date >= ObservedFrom!.Value).ToList();
            var ok = watched.Count(s => s == "ok");
            var from = DayMonth(ObservedFrom!.Value);
            yield return ok == watched.Count ? (true, T("paper.ev.mfa.allFrom", ("date", from)))
                : (false, T("paper.ev.mfa.partFrom", ("days", Of(ok, watched.Count)), ("date", from)));
        }
        else if (mfaRow is { } mfa)
        {
            var days = mfa.States.Count(s => s == "ok");
            yield return days == mfa.States.Count ? (true, T("paper.ev.mfa.all", ("month", MonthName)))
                : (false, T("paper.ev.mfa.part", ("days", Of(days, mfa.States.Count)), ("month", MonthName)));
        }
        var end = DateLong(_s.PeriodEnd.AddTicks(-1));
        foreach (var (checks, key) in new[] { (Catalog.ReportGrid["disk_encryption"], "paper.ev.encryption"), (Catalog.ReportGrid["os_updates"], "paper.ev.updates") })
        {
            var rows = _s.Coverage.Rows.Where(r => r is { ActiveAtEnd: true, Category: "required" } && checks.Contains(r.CheckId)).ToList();
            if (rows.Count == 0) continue;
            var ok = rows.Count(r => r is { Fresh: true, Result: "pass" });
            var unknown = rows.Count(r => !(r.Fresh && r.Result is "pass" or "fail"));
            var text = T(key, ("ok", ok), ("total", Count("paper.n.pc", rows.Count)), ("date", end));
            if (unknown > 0) text += " " + Count("paper.ev.unknown", unknown);
            yield return (ok == rows.Count, text);
        }
        if (_s.Backups is { Jobs.Count: > 0 } backups)
        {
            var text = T("paper.ev.backup", ("ok", backups.Ok), ("total", backups.Total), ("date", end));
            var tested = backups.Jobs.Where(j => j.RestoreTestedAt is not null).Select(j => j.RestoreTestedAt!.Value).ToList();
            if (_s.SnapshotVersion >= 17)
            {
                if (backups.Restore is { } restore)
                {
                    text += " " + RestoreLine(restore) + ".";
                    if (restore.TestedAt is { } last) text += " " + Period(T("paper.ev.restore", ("date", DayMonth(last))));
                }
            }
            else text += " " + (tested.Count > 0 ? Period(T("paper.ev.restore", ("date", DayMonth(tested.Max())))) : T("paper.ev.noRestore"));
            yield return (backups.Ok == backups.Total && (backups.Restore == null || backups.Restore.Total == backups.Restore.Ok), text);
        }
    }
}
