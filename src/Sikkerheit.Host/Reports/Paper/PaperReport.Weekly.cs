using System.Globalization;

namespace Sikkerheit.Host.Reports;

/// <summary>The weekly report: what changed in the week, with the next step of each problem, the named unknowns and what the numbers rest on.</summary>
internal sealed partial class PaperReport
{
    /// <summary>The «fixed» part of the improvements: from v11 every fix except what resolved itself, before only the technician's.</summary>
    private int ImprovedByTechnician => _f.Improved.Count(f => Automatic ? f.Attribution != "automatic" : f.Attribution == "technician");

    /// <summary>How a fix came about as the report tells it; from v11 the report names no technician.</summary>
    private string Attribution(MonthlyFix fix) => Automatic && fix.Attribution == "technician" ? "unattributed" : fix.Attribution;

    /// <summary>Nothing new, improved or closed in the week.</summary>
    private bool NothingChanged => _f.Returned.Count == 0 && _f.New.Count == 0 && _f.OpenedByChange.Count == 0 && _f.Improved.Count == 0 && _f.Closed.Count == 0;

    /// <summary>The whole report is one page that says so: also nothing open, unknown or accepted.</summary>
    private bool WeekQuiet => NothingChanged && _f.StillOpen.Count == 0 && _f.Unknown.Count == 0 && _f.Decisions.Count == 0 && _f.BackupsNotInOrder.Count == 0;

    /// <summary>What was unknown, as the short name used in the sentence of «Kort fortalt».</summary>
    private string UnknownName(ReportUnknown unknown) => unknown.Kind == "check" ? CheckName(unknown.Name)
        : unknown.Kind == "backup" ? T("paper.src.backup.name") + " " + unknown.Name : unknown.Name;

    private string WeeklySentence()
    {
        if (WeekQuiet) return T("paper.w.quiet");
        string sentence;
        if (NothingChanged)
        {
            sentence = T("paper.w.nothingChanged");
            if (_f.StillOpen.Count > 0) sentence += " " + Count("paper.w.stillOpen", _f.StillOpen.Count);
        }
        else
        {
            var opened = _f.New.Count == 0 ? T("paper.w.noNew") : Count("paper.w.new", _f.New.Count);
            sentence = T(_f.StillOpen.Count == 1 ? "paper.w.sentence.one" : "paper.w.sentence", ("new", opened), ("improved", _f.Improved.Count), ("open", _f.StillOpen.Count));
        }
        if (_f.OpenedByChange.Count > 0) sentence += " " + Count("paper.w.byChange", _f.OpenedByChange.Count);
        if (_f.BackupsNotInOrder.Count > 0) sentence += " " + Count("paper.w.backupNotInOrder", _s.Backups!.Failed);
        if (_f.Unknown.Count > 0)
            sentence += " " + T("paper.w.unknownSentence", ("what", _f.Unknown.Count == 1 ? UnknownName(_f.Unknown[0]) : Count("paper.w.things", _f.UnknownPoints)));
        return sentence;
    }

    private void WeeklySummary()
    {
        if (Plain) PlainSummary();
        else OldWeeklySummary();
    }

    private void OldWeeklySummary() => Section("wsummary", T("block.wsummary.name"), null, () =>
    {
        Headline(_f.New.Count > 0 || _f.OpenedByChange.Count > 0 || _f.BackupsNotInOrder.Count > 0 ? "warn" : _f.Unknown.Count > 0 || _f.StillOpen.Count > 0 ? "warn" : "good", WeeklySentence(), null);
        var critical = _f.New.Count(e => e.Severity == "critical");
        _html.Append("<div class=\"figures\">");
        Figure(_f.New.Count.ToString(CultureInfo.InvariantCulture), T("block.wnew.name"),
            critical > 0 ? Count("paper.n.critical", critical) : T("paper.w.fig.found"), _f.New.Count > 0 ? "f-bad" : "");
        Figure(_f.Improved.Count.ToString(CultureInfo.InvariantCulture), T("block.wfixed.name"), _f.Improved.Count == 0 ? T("paper.w.fig.thisWeek")
            : T("paper.w.fig.improved", ("tech", ImprovedByTechnician), ("self", _f.Improved.Count - ImprovedByTechnician)), _f.Improved.Count > 0 ? "f-good" : "");
        Figure(_f.StillOpen.Count.ToString(CultureInfo.InvariantCulture), T("block.wopen.name"), T("paper.w.fig.before"), "");
        Figure(_f.UnknownPoints.ToString(CultureInfo.InvariantCulture), T("paper.term.unknown"),
            _f.UnknownPoints == 0 ? T("paper.w.fig.unknownNone") : T(_f.UnknownPoints == 1 ? "paper.w.fig.unknown.one" : "paper.w.fig.unknown"), _f.UnknownPoints > 0 ? "f-unknown" : "");
        _html.Append("</div>");
        if (_s.M365AssessmentDisabled == true) Note(T("assessmentDisabledNote"));
    });

    private IEnumerable<ReportEvent> BySeverity(IEnumerable<ReportEvent> events) => events.OrderBy(e => e.Severity == "critical" ? 0 : 1).ThenBy(e => e.OccurredAt);

    /// <summary>«Neste steg: …» or «Trenger svar fra dere: …»; the Atera ticket and the name of the check are appended by the callers.</summary>
    private string NextStep(string checkId) =>
        T(checkId == "SYS-002" ? "paper.w.needsAnswer" : "paper.w.nextStep", ("text", Recommendation(checkId)));

    private string Ticket(string? ateraTicket) => Automatic ? "" : ateraTicket switch
    {
        null => "",
        "" => T("paper.w.ticketLinked"),
        var number => T("paper.w.ticket", ("n", number)),
    };

    private string Small(params string?[] parts) => string.Join(" · ", parts.Where(part => !string.IsNullOrEmpty(part)));

    private void WeeklyNew()
    {
        // From v15 the new issues are rows of «Åpne avvik» and a figure of «Endringer i perioden».
        if (Plain) return;
        if (_f.New.Count > 0) WeeklyFound();
        if (_f.OpenedByChange.Count == 0) return;
        Section("wnew", T("paper.byChange.title"), T("paper.byChange.sub"), () => Ticks(() =>
        {
            foreach (var o in _f.OpenedByChange.OrderBy(o => o.Severity == "critical" ? 0 : 1).ThenBy(o => o.OpenedAt))
                Tick(SeverityIcon(o.Severity), SeverityIconClass(o.Severity), SubjectShort(o.Subject) + ": " + Title(o.CheckId), SeverityTag(o.Severity),
                    Small(NextStep(o.CheckId), Ticket(o.AteraTicket), CheckName(o.CheckId) + " (" + o.CheckId + ")"), DayMonth(o.OpenedAt));
        }));
    }

    private void WeeklyFound()
    {
        Section("wnew", T("block.wnew.name"), T("paper.w.new.sub"), () => Ticks(() =>
        {
            foreach (var e in BySeverity(_f.New))
            {
                var open = _s.OpenAtEnd.FirstOrDefault(o => o.FindingId == e.FindingId);
                Tick(SeverityIcon(e.Severity), SeverityIconClass(e.Severity), SubjectShort(e.Subject) + ": " + Title(e.CheckId), SeverityTag(e.Severity),
                    Small(open is null ? GoneAgain(e) : NextStep(e.CheckId),
                        Ticket(open?.AteraTicket), CheckName(e.CheckId) + " (" + e.CheckId + ")"), DayMonth(e.OccurredAt));
            }
        }));
    }

    /// <summary>A new issue that is not open at the end of the week: only a verified fix may point at «Verified fixed».</summary>
    private string GoneAgain(ReportEvent e)
    {
        var closedOtherwise = _f.Closed.Any(c => c.FindingId == e.FindingId) && _f.Improved.All(f => f.Event.FindingId != e.FindingId);
        var key = closedOtherwise ? "paper.w.closedAgain" : "paper.w.goneAgain";
        return T(On("wfixed") ? key + "See" : key);
    }

    private void WeeklyFixed()
    {
        if (Plain)
        {
            PlainClosed();
            return;
        }
        if (_f.Improved.Count > 0)
        {
            Section("wfixed", T("block.wfixed.name"), T("paper.w.fixed.sub"), () => Ticks(() =>
            {
                foreach (var fix in _f.Improved.OrderBy(f => Attribution(f) == "technician" ? 0 : 1).ThenBy(f => f.Event.OccurredAt))
                {
                    var how = Attribution(fix) switch
                    {
                        "technician" => T("paper.w.fixed.tech") + (fix.By is { Length: > 0 } by ? " (" + by + ")" : ""),
                        "automatic" => T("paper.w.fixed.self"),
                        _ => T("paper.w.fixed.unattributed"),
                    };
                    Tick("check", "t-done", SubjectShort(fix.Event.Subject) + ": " + FixedTitle(fix.Event.CheckId),
                        $"<span class=\"state st-ok\">{E(T("block.wfixed.name"))}</span>",
                        Small(how + ", " + T("paper.w.fixed.confirmed"), CheckName(fix.Event.CheckId) + " (" + fix.Event.CheckId + ")"), DayMonth(fix.Event.OccurredAt));
                }
            }));
        }
        if (_f.Closed.Count > 0)
        {
            Section("wfixed", T("paper.closed.title"), T("paper.closed.sub"), () => Ticks(() =>
            {
                foreach (var e in _f.Closed.OrderBy(e => e.OccurredAt))
                    Tick("info", "t-unknown", SubjectShort(e.Subject) + ": " + CheckName(e.CheckId), null,
                        Small(ClosedReason(e), e.CheckId), DayMonth(e.OccurredAt));
            }));
        }
    }

    /// <summary>Why a finding closed without a fix, in the words of the portal.</summary>
    private string ClosedReason(ReportEvent e) => e.EventType switch
    {
        "subject_retired" => T("paper.closed.retired"),
        "policy_changed" => T("paper.closed.policy"),
        _ when e.Cause == "applicability_change" => T("paper.closed.applicability"),
        _ when e.Cause == "rule_change" => T("paper.closed.rule"),
        _ => T("paper.closed.other"),
    };

    private void WeeklyOpen()
    {
        if (Plain)
        {
            OpenTable(onlyCritical: false);
            return;
        }
        if (_f.StillOpen.Count == 0) return;
        Section("wopen", T("block.wopen.name"), null, () => Ticks(() =>
        {
            foreach (var o in _f.StillOpen.OrderBy(o => o.Severity == "critical" ? 0 : 1).ThenBy(o => o.OpenedAt))
                Tick(SeverityIcon(o.Severity), SeverityIconClass(o.Severity), SubjectShort(o.Subject) + ": " + Title(o.CheckId), SeverityTag(o.Severity),
                    Small(NextStep(o.CheckId), Ticket(o.AteraTicket), CheckName(o.CheckId) + " (" + o.CheckId + ")"), T("paper.since", ("date", DayMonth(o.OpenedAt))));
        }));
    }

    private void WeeklyUnknown()
    {
        if (Plain) PlainUnchecked();
        else OldWeeklyUnknown();
    }

    private void OldWeeklyUnknown() => Section("wunknown", T("block.wunknown.name"), T("paper.w.unknown.sub"), () =>
    {
        _html.Append("<dl class=\"src-list\">");
        var any = false;
        foreach (var (name, line) in Sources())
        {
            any = true;
            _html.Append("<div><dt>").Append(E(name)).Append("</dt><dd>").Append(E(line)).Append("</dd></div>");
        }
        _html.Append("</dl>");
        if (!any) _html.Append("<p>").Append(E(T("sources.none"))).Append("</p>");
        if (_f.Unknown.Count == 0 && _f.BackupsNotInOrder.Count == 0)
        {
            _html.Append("<p>").Append(E(T("paper.w.unknown.none"))).Append("</p>");
            return;
        }
        Ticks(() =>
        {
            foreach (var job in _f.BackupsNotInOrder)
                Tick("warning", "t-open-warn", T("paper.unknown.backup", ("name", job.Job + " (" + job.ServerText + ")")),
                    $"<span class=\"state st-warn\">{E(T("paper.backup.notInOrder"))}</span>",
                    (job.LastSuccessAt is { } success ? T("paper.backup.lastOk", ("date", DateLong(success))) : T("paper.backup.noOk")) + BackupDetail(job), null);
            foreach (var unknown in _f.Unknown)
            {
                var (what, why) = UnknownText(unknown);
                Tick("info", "t-unknown", what, $"<span class=\"state st-unknown\">{E(T("paper.term.unknown"))}</span>", why, null);
            }
        });
    });

    /// <summary>What the numbers of the week rest on, per source the customer has.</summary>
    private IEnumerable<(string Name, string Line)> Sources()
    {
        var c = _s.Connection;
        if (c.Status != "not_connected")
        {
            yield return (T("sources.m365"), c.LastCollectedAt is { } at ? CollectedLine(at) : T("sources.noCollection") + ".");
        }
        if (_s.Monitoring is { Devices.Count: > 0 } monitoring)
        {
            var silent = monitoring.Devices.Where(d => !d.Fresh).ToList();
            var line = T("paper.src.pcs", ("fresh", monitoring.Devices.Count - silent.Count), ("total", Count("paper.n.pc", monitoring.Devices.Count)), ("window", Window(monitoring.DeviceFreshnessHours)));
            if (silent.Count > 0) line += " " + T("paper.src.pcs.missing", ("names", Names(silent.Select(d => d.Name).ToList())));
            yield return (T("sources.pcs"), line);
        }
        if (_s.Backups is { Jobs.Count: > 0 } backups)
            yield return (T("paper.src.backup.name"), BackupLine(backups));
        var external = _s.Coverage.Rows.Where(r => r is { ActiveAtEnd: true, SubjectType: "domain" or "service" }).ToList();
        if (external.Count > 0)
            yield return (T("sources.external"), T("paper.src.external", ("n", external.Select(r => r.SubjectKey).Distinct(StringComparer.Ordinal).Count()),
                ("at", DateTimeLong(external.Max(r => r.ObservedAt) ?? _s.GeneratedAt))));
    }

    /// <summary>The backup line of «Datagrunnlag»: from v10 it also says how many jobs failed and how many nobody could judge.</summary>
    private string RestoreLine(RestoreTotals restore) =>
        T("paper.src.restore.totals", ("ok", restore.Ok), ("total", restore.Total), ("failed", restore.Failed), ("unknown", restore.Unknown));

    private string BackupLine(ReportBackups backups)
    {
        var at = backups.ObservedAt is { } observed ? DateTimeLong(observed) : T("paper.src.backup.never");
        if (_s.SnapshotVersion < EveryOpenIssueVersion) return T("paper.src.backup", ("ok", backups.Ok), ("total", backups.Total), ("at", at));
        var parts = new List<string> { T("paper.src.backup.ok", ("ok", backups.Ok), ("total", backups.Total)) };
        if (backups.Failed > 0) parts.Add(T("paper.src.backup.failed", ("n", backups.Failed)));
        if (backups.Unknown > 0) parts.Add(T("paper.src.backup.unknown", ("n", backups.Unknown)));
        if (_s.SnapshotVersion >= 17 && backups.Restore is { } restore) parts.Add(RestoreLine(restore));
        if (backups.Total > backups.Jobs.Count)
            parts.Add(T("paper.src.backup.hidden", ("n", backups.Total - backups.Jobs.Count)));
        return T("paper.src.backup.line", ("parts", string.Join(", ", parts)), ("at", at));
    }

    /// <summary>How often Microsoft 365 was read: runs in a week, days with a collection in a month.</summary>
    private string CollectedLine(DateTimeOffset at)
    {
        var line = Weekly
            ? Count("paper.src.m365", _s.Runs.Where(r => r.State is "completed" or "partial").Sum(r => r.Count))
            : Count("paper.src.m365.days", M.Days.Count(d => d.Runs?.Any(r => r.State is "completed" or "partial" && r.Count > 0) == true))
                .Replace("{month}", MonthName, StringComparison.Ordinal);
        return line.Replace("{at}", DateTimeLong(at), StringComparison.Ordinal);
    }

    private string Window(int hours) => hours % 24 == 0 ? T("paper.window.days", ("n", hours / 24)) : T("paper.window.hours", ("n", hours));

    /// <summary>A named unknown with why we do not know; a PC without an answer is never counted as in order.</summary>
    private (string What, string Why) UnknownText(ReportUnknown u) => u.Kind switch
    {
        "partial" => (T("read.partial.title", ("name", u.Name)), T("read.partial.detail", ("date", DateTimeLong(u.At!.Value)))),
        "pc" => (T("paper.unknown.pc", ("name", u.Name)), u.State == "none" ? T("paper.unknown.pc.none", ("date", DateLong(u.At ?? _s.PeriodEnd)))
            : T(u.State == "dormant" ? "paper.unknown.pc.dormant" : "paper.unknown.pc.stale", ("date", DateTimeLong(u.At ?? _s.PeriodEnd)))),
        "m365" => (T("paper.unknown.m365"), u.State == "active"
            ? u.At is { } at ? T("paper.unknown.m365.stale", ("date", DateTimeLong(at))) : T("sources.noCollection") + "."
            : T("paper.unknown.m365.connection", ("status", T("connection." + u.State)))),
        "backup" => (T("paper.unknown.backup", ("name", u.Name + (u.State is { Length: > 0 } server ? " (" + server + ")" : ""))), BackupUnknownReason(u)),
        _ => (CheckName(u.CheckId!) + (Plain ? "" : " (" + u.CheckId + ")") + ": " + Names(u.Subjects ?? []), Reason(u)),
    };

    /// <summary>Fresh facts that still leave a job unjudged (no retention, say): v10 gives the last good backup instead of calling the data old.</summary>
    private string BackupUnknownReason(ReportUnknown u) => _s.SnapshotVersion >= EveryOpenIssueVersion && _s.Backups is { Fresh: true } && u.At is { } success
        ? T("paper.backup.incomplete", ("date", DateLong(success))) : T("backups.stale");

    private string Reason(ReportUnknown u) => u.ReasonKey!.StartsWith("reason.", StringComparison.Ordinal) && !ReportTexts.Has(u.ReasonKey) ? T("reason.none") : T(u.ReasonKey);

    private void WeeklyDecisions()
    {
        if (_f.Decisions.Count == 0) return;
        Section("wdecisions", T("block.wdecisions.name"), T("paper.w.decisions.sub"), () => Ticks(() =>
        {
            foreach (var d in _f.Decisions)
                Tick("info", "t-unknown", OneNumber ? IssueOn(d.CheckId, SubjectShort(d.Subject)) : SubjectShort(d.Subject) + ": " + CheckName(d.CheckId),
                    d.Decision == "suppressed" ? $"<span class=\"state st-plain\">{E(T("paper.w.suppressed"))}</span>" : null,
                    Small(d.Reason, d.DecidedBy is { Length: > 0 } by ? T("paper.w.decidedBy", ("by", by)) : null),
                    d.ReviewAt is { } review ? T("paper.w.review", ("date", DateLong(review))) : null);
        }));
    }
}
