using System.Globalization;
using System.Text;

namespace Sikkerheit.Host.Reports;

/// <summary>The optional technical appendix of the monthly report and the trend chart of the customer's pages.</summary>
internal sealed partial class PaperReport
{
    private void AppendixBlock()
    {
        // The weekly appendix exists from v15: details per PC with the check ids.
        if (Weekly)
        {
            if (Plain) PlainAppendix();
            return;
        }
        var full = ReportBlocks.Option(_composition, ReportBlocks.Appendix, "size") == "full";
        _html.Append("<section class=\"block appendix\" data-block=\"appendix\"><div class=\"sec-head\"><p class=\"cover-kind\">").Append(E(T("block.appendix.name"))).Append("</p><h2>")
            .Append(E(T("paper.ap.title", ("org", _s.OrganizationName)))).Append("</h2><p>").Append(E(T("paper.ap.sub", ("month", MonthName)))).Append("</p></div>");
        Findings();
        if (full)
        {
            Changes();
            Decisions();
            Backups();
            DataSources();
        }
        _html.Append("</section>\n");
    }

    private void Table(string title, string? note, string[] headers, Action body)
    {
        _html.Append("<h3>").Append(E(title)).Append("</h3>");
        if (note is not null) Note(note);
        _html.Append("<table class=\"pt\"><thead><tr>");
        foreach (var header in headers) _html.Append("<th scope=\"col\">").Append(E(header)).Append("</th>");
        _html.Append("</tr></thead><tbody>");
        body();
        _html.Append("</tbody></table>");
    }

    private void Findings()
    {
        var rows = _s.OpenAtEnd.OrderBy(o => o.Severity == "critical" ? 0 : 1).ThenBy(o => o.OpenedAt).ToList();
        if (rows.Count == 0)
        {
            _html.Append("<h3>").Append(E(T("paper.ap.findings"))).Append("</h3>");
            Note(T("paper.ap.noFindings"));
            return;
        }
        // From v11 the appendix has no Atera column: the report is made without a person and names no ticket.
        string[] headers = Automatic ? [T("col.check"), T("paper.ap.col.problem"), T("col.severity"), T("paper.ap.col.found")]
            : [T("col.check"), T("paper.ap.col.problem"), T("col.severity"), T("paper.ap.col.found"), T("paper.ap.col.ticket")];
        Table(T("paper.ap.findings"), T("paper.ap.findings.sub"), headers, () =>
        {
            foreach (var o in rows)
            {
                _html.Append("<tr><td>").Append(E(CheckName(o.CheckId))).Append("<span class=\"sub id\">").Append(E(o.CheckId)).Append("</span></td><td>").Append(E(Clarity ? Issue(o.CheckId) : Title(o.CheckId)))
                    .Append("<span class=\"sub\">").Append(E(SubjectName(o.Subject))).Append("</span>").Append(Explanation(o)).Append("</td><td>").Append(SeverityTag(o.Severity)).Append("</td><td class=\"num\">")
                    .Append(E(SinceDate(Automatic ? _f.FirstSeen(o) : o.OpenedAt)));
                if (DistinctFindings)
                {
                    if (_f.Unconfirmed.Contains(o.FindingId))
                        _html.Append("<span class=\"sub\">").Append(E(T("read.unverified"))).Append("</span>");
                    if (o.LastFailureAt is { } at)
                        _html.Append("<span class=\"sub\">").Append(E(T("read.lastConfirmed", ("date", DateLong(at))))).Append("</span>");
                }
                if (!Automatic)
                    _html.Append("</td><td class=\"num\">").Append(E(o.AteraTicket is { Length: > 0 } t ? "#" + t : o.AteraTicket is null ? "–" : T("paper.ap.ticketLinked")));
                _html.Append("</td></tr>");
            }
        });
    }

    private void Changes()
    {
        // From v11 an agent's reinstall is left out here too: its retirement and the issues opened again on the new registration.
        var events = _s.Events.Where(e => ReportEventClass.Of(e.EventType, e.Cause) switch
        {
            null => false,
            ReportEventClass.Verified => _s.SnapshotVersion < ReportOutcomes.Version || _f.Improved.Any(f => f.Event == e),
            ReportEventClass.Opened => !Automatic || _f.New.Contains(e),
            ReportEventClass.ClosedOther => !Automatic || _f.Closed.Contains(e),
            _ => true,
        }).ToList();
        if (events.Count == 0) return;
        Table(T("paper.ap.changes"), T("paper.ap.changes.sub"), [T("paper.ap.col.date"), T("col.check"), T("paper.ap.col.what"), T("col.subject"), T("paper.ap.col.note")], () =>
        {
            foreach (var e in events)
            {
                var kind = ReportEventClass.Of(e.EventType, e.Cause);
                var fix = M.Fixes.FirstOrDefault(f => f.Event.FindingId == e.FindingId && f.Event.OccurredAt == e.OccurredAt);
                var (what, note) = kind switch
                {
                    ReportEventClass.Verified => ($"<span class=\"state st-ok\">{E(T("block.wfixed.name"))}</span>", T((fix is null ? null : Attribution(fix)) switch { "technician" => "paper.ap.note.tech", "automatic" => "paper.ap.note.self", _ => "paper.ap.note.unattributed" })),
                    ReportEventClass.Opened => (E(T("paper.ap.what.new")), T("paper.ap.note.found")),
                    ReportEventClass.OpenedOther => (E(T("paper.ap.what.rule")), ""),
                    _ => (E(T("paper.closed.title")), ClosedReason(e)),
                };
                _html.Append("<tr><td class=\"num\">").Append(E(DayMonth(e.OccurredAt))).Append("</td><td class=\"id\">").Append(E(e.CheckId)).Append("</td><td>").Append(what)
                    .Append("</td><td>").Append(E(SubjectName(e.Subject))).Append("</td><td>").Append(E(note)).Append("</td></tr>");
            }
        });
    }

    private void Decisions()
    {
        if (_f.Decisions.Count == 0)
        {
            _html.Append("<h3>").Append(E(T("block.wdecisions.name"))).Append("</h3>");
            Note(T("paper.ap.noDecisions"));
            return;
        }
        Table(T("block.wdecisions.name"), T("paper.w.decisions.sub"), [T("col.check"), T("col.subject"), T("col.reason"), T("col.reviewAt"), T("col.decidedBy")], () =>
        {
            foreach (var d in _f.Decisions)
                _html.Append("<tr><td class=\"id\">").Append(E(d.CheckId)).Append("</td><td>").Append(E(SubjectName(d.Subject))).Append("</td><td>").Append(E(d.Reason ?? T("value.none")))
                    .Append("</td><td class=\"num\">").Append(E(d.ReviewAt is { } at ? SinceDate(at) : T("value.none"))).Append("</td><td>").Append(E(d.DecidedBy ?? T("unknownValue"))).Append("</td></tr>");
        });
    }

    private void Backups()
    {
        if (_s.Backups is not { Jobs.Count: > 0 } backups) return;
        Table(T("backups.title"), backups.Total > backups.Jobs.Count ? BackupLine(backups) : null, [T("backups.job"), T("paper.ap.col.product"), T("backups.lastSuccess"), T("backups.state")], () =>
        {
            var jobs = _s.SnapshotVersion < 17 ? backups.Jobs.AsEnumerable() :
                backups.Jobs.OrderBy(job => job.State == "fail" || job.RestoreState == "fail" ? 0
                    : job.State == "unknown" || job.RestoreState == "unknown" ? 1 : 2);
            foreach (var job in jobs)
                _html.Append("<tr><td><b>").Append(E(job.Job)).Append("</b></td><td>").Append(E(job.Product + (job.ServerText.Length > 0 ? " · " + job.ServerText : "")))
                    .Append("</td><td class=\"num\">").Append(E(job.LastSuccessAt is { } at ? DateTimeLong(at) : T("value.none"))).Append("</td><td>")
                    .Append("<span class=\"state ").Append(job.State switch { "ok" => "st-ok", "fail" => "st-bad", _ => "st-unknown" }).Append("\">").Append(E(T("backups.state." + job.State))).Append("</span>")
                    .Append(E(BackupDetail(job, includeRestore: true))).Append("</td></tr>");
        });
    }

    private string Explanation(ReportOpenFinding row)
    {
        if (_s.SnapshotVersion < 17 || row.Explanation is not { } details) return "";
        string Format(Assessment.AssessmentReason reason)
        {
            var target = reason.Subject == row.CheckId || reason.Code == reason.Subject ? "" : reason.Subject + " · ";
            if (Clarity && reason.Subject.StartsWith("S-1-", StringComparison.Ordinal))
                target = T("read.sid", ("id", reason.Subject)) + " · ";
            if (Clarity && reason.Code == "rebootSince" && DateTimeOffset.TryParseExact(reason.Actual, "yyyy-MM-dd HH:mm",
                System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var since))
                return T("read.reboot", ("time", DateTimeLong(since)));
            var observed = reason.Actual;
            var expected = reason.Required;
            if (observed is "off" && expected is "on")
                return target + T("paper.reason." + reason.Code) + " · " + T("paper.reason.off");
            var comparison = reason.Code switch
            {
                "exclusionCount" or "inactivitySeconds" or "lockoutThreshold" => "≤ ",
                "minimumPasswordLength" => "≥ ",
                _ => "",
            };
            return target + T("paper.reason." + reason.Code) + (observed == null ? "" : " · " + observed)
                + (expected == null ? "" : " · " + T("paper.reason.requirement") + " " + comparison + expected);
        }
        var observedAt = DateTimeLong(details.ObservedAt);
        var stamp = (Clarity ? T("read.observed", ("time", observedAt)) : observedAt) + " · " + T("paper.reason.policy") + " v" + details.PolicyVersion;
        return "<span class=\"sub\">" + E(stamp) + "<br>" + string.Join("<br>", details.Reasons.Select(r => E(Format(r)))) + "</span>";
    }

    private string BackupDetail(ReportBackupJob job, bool includeRestore = false)
    {
        if (_s.SnapshotVersion < 17) return "";
        var lines = new List<string>();
        void AddReasons(IReadOnlyList<Assessment.AssessmentReason>? reasons)
        {
            foreach (var reason in reasons ?? [])
                lines.Add(T("paper.backup." + reason.Code, ("limit", reason.Required ?? ""), ("actual", reason.Actual ?? "")));
        }
        if (job.LastAttemptAt is { } attempt) lines.Add(T("paper.backup.attempt", ("date", DateTimeLong(attempt))));
        AddReasons(job.Reasons);
        if (includeRestore && job.RestoreState is { } state)
        {
            lines.Add(T("paper.backup.restore") + " · " + T("backups.state." + state)
                + (job.RestoreTestedAt is { } at ? " · " + DateTimeLong(at) : ""));
            AddReasons(job.RestoreReasons);
        }
        return lines.Count == 0 ? "" : " · " + string.Join(" · ", lines);
    }

    private void DataSources()
    {
        var sources = Sources().ToList();
        if (sources.Count > 0)
        {
            _html.Append("<h3>").Append(E(T("paper.ap.sources"))).Append("</h3><dl class=\"src-list\">");
            foreach (var (name, line) in sources) _html.Append("<div><dt>").Append(E(name)).Append("</dt><dd>").Append(E(line)).Append("</dd></div>");
            _html.Append("</dl>");
        }
        if (_f.Unknown.Count == 0)
        {
            Note(T("paper.ap.noGaps"));
            return;
        }
        _html.Append("<h3>").Append(E(T("paper.ap.gaps"))).Append("</h3>");
        Note(T("paper.ap.gaps.sub"));
        Ticks(() =>
        {
            foreach (var unknown in _f.Unknown)
            {
                var (what, why) = UnknownText(unknown);
                Tick("info", "t-unknown", what, null, why, null);
            }
        });
    }

    private void TrendBlock()
    {
        var weeks = int.Parse(ReportBlocks.Option(_composition, "trend", "weeks"), CultureInfo.InvariantCulture);
        var data = M.Trend.TakeLast(weeks).ToList();
        Section("trend", T("paper.m.trend.title"), T(data.Any(w => !w.Observed) ? "paper.m.trend.subFrom" : "paper.m.trend.sub", ("weeks", weeks), ("month", MonthTitle), ("date", DayMonth(M.HistoryFrom))), () =>
        {
            _html.Append("<div class=\"trend\"><div class=\"chart-wide\">").Append(TrendSvg(data, 682, 176)).Append("</div><div class=\"chart-narrow\">").Append(TrendSvg(data, 360, 196)).Append("</div>");
            _html.Append("<ul class=\"trend-key\"><li><i class=\"k-crit\"></i>").Append(E(T("severity.critical"))).Append("</li><li><i class=\"k-warn\"></i>").Append(E(T("severity.warning"))).Append("</li></ul>");
            _html.Append("<table class=\"pt nums\"><thead><tr><th scope=\"col\">").Append(E(T("week"))).Append("</th>");
            foreach (var w in data) _html.Append("<th scope=\"col\" class=\"n\">").Append(E(w.Key[6..].TrimStart('0'))).Append(w.Partial ? " *" : "").Append("</th>");
            _html.Append("</tr></thead><tbody><tr><th scope=\"row\">").Append(E(T("paper.m.trend.found"))).Append("</th>");
            foreach (var w in data) _html.Append("<td class=\"n\">").Append(w.Observed ? w.Opened.ToString(CultureInfo.InvariantCulture) : "?").Append("</td>");
            _html.Append("</tr><tr><th scope=\"row\">").Append(E(T("paper.m.trend.improved"))).Append("</th>");
            foreach (var w in data) _html.Append("<td class=\"n\">").Append(w.Observed ? w.Verified.ToString(CultureInfo.InvariantCulture) : "?").Append("</td>");
            _html.Append("</tr></tbody></table></div>");
            if (data.Any(w => w.Partial)) Note("* " + T("paper.m.trend.partial", ("date", DayMonth(_s.PeriodEnd.AddTicks(-1)))));
        });
    }

    private string TrendSvg(IReadOnlyList<MonthlyWeek> weeks, int width, int height)
    {
        const int left = 26, right = 8, top = 22, bottom = 22;
        static string N(double v) => v.ToString("0.##", CultureInfo.InvariantCulture);
        var maximum = Math.Max(4, weeks.Select(w => w.Critical + w.Warning).DefaultIfEmpty(0).Max());
        var scale = (maximum + 1) / 2 * 2;
        var plot = height - top - bottom;
        var slot = (width - left - right) / (double)Math.Max(weeks.Count, 1);
        var bar = Math.Min(24, slot * 0.5);
        double Y(double v) => top + plot - v / scale * plot;
        var svg = new StringBuilder();
        svg.Append("<svg viewBox=\"0 0 ").Append(width).Append(' ').Append(height).Append("\" role=\"img\" aria-label=\"").Append(E(T("paper.m.trend.title"))).Append("\">");
        for (var i = 0; i < weeks.Count; i++)
        {
            if (weeks[i].End <= _s.PeriodStart) continue;
            var x = left + i * slot;
            svg.Append("<rect class=\"band\" x=\"").Append(N(x)).Append("\" y=\"").Append(top - 14).Append("\" width=\"").Append(N(slot)).Append("\" height=\"").Append(plot + 14).Append("\"/>");
        }
        var first = weeks.TakeWhile(w => w.End <= _s.PeriodStart).Count();
        svg.Append("<text class=\"band-label\" x=\"").Append(N(left + first * slot + 6)).Append("\" y=\"").Append(top - 4).Append("\">").Append(E(_culture.TextInfo.ToTitleCase(MonthName))).Append("</text>");
        for (var v = 0; v <= scale; v += scale > 8 ? 4 : 2)
            svg.Append("<line class=\"gridline\" x1=\"").Append(left).Append("\" x2=\"").Append(width - right).Append("\" y1=\"").Append(N(Y(v))).Append("\" y2=\"").Append(N(Y(v))).Append("\"/><text class=\"tick-label\" x=\"")
                .Append(left - 6).Append("\" y=\"").Append(N(Y(v) + 3.5)).Append("\" text-anchor=\"end\">").Append(v).Append("</text>");
        for (var i = 0; i < weeks.Count; i++)
        {
            var week = weeks[i];
            var center = left + i * slot + slot / 2;
            var x = center - bar / 2;
            var label = week.Key[6..].TrimStart('0');
            svg.Append("<g><title>").Append(E(T("paper.m.trend.bar", ("week", label), ("open", week.Critical + week.Warning), ("critical", week.Critical), ("warning", week.Warning), ("found", week.Opened), ("improved", week.Verified)))).Append("</title>");
            if (week.Observed)
            {
                var y0 = top + plot;
                if (week.Critical > 0)
                    svg.Append("<rect class=\"bar-crit\" x=\"").Append(N(x)).Append("\" y=\"").Append(N(y0 - week.Critical / (double)scale * plot)).Append("\" width=\"").Append(N(bar)).Append("\" height=\"").Append(N(week.Critical / (double)scale * plot)).Append("\"/>");
                if (week.Warning > 0)
                {
                    var h = week.Warning / (double)scale * plot;
                    svg.Append("<rect class=\"bar-warn\" x=\"").Append(N(x)).Append("\" y=\"").Append(N(y0 - week.Critical / (double)scale * plot - h)).Append("\" width=\"").Append(N(bar)).Append("\" height=\"").Append(N(h)).Append("\"/>");
                }
            }
            svg.Append("<text class=\"axis-label\" x=\"").Append(N(center)).Append("\" y=\"").Append(height - 6).Append("\" text-anchor=\"middle\">").Append(E(label)).Append("</text></g>");
        }
        return svg.Append("</svg>").ToString();
    }
}
