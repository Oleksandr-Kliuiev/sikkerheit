namespace Sikkerheit.Host.Reports;

/// <summary>
/// Page 3 «Dette fulgte vi med på» from snapshot v7: one tile per source the client has, a caption for every n / N, PCs without
/// fresh data by name, and the sources the client does not have under «Utenfor avtalen».
/// </summary>
public sealed partial class MonthlyReportHtml
{
    private void Sources()
    {
        var last = _m.Days.LastOrDefault();
        var pcs = _s.Monitoring?.Devices;
        var showPcs = pcs is null || pcs.Count > 0;
        var connected = _s.Connection.Status != "not_connected";
        var outside = ReportMonitoringData.NotMonitored(_s);
        var backups = _s.SnapshotVersion >= 8 && _s.Backups is { Jobs.Count: > 0 } watched ? watched : null;
        _html.Append("<div class=\"cover-grid covers-").Append((showPcs ? 1 : 0) + (connected ? 1 : 0) + (backups is null ? 0 : 1) + 1)
            .Append("\">");
        if (showPcs) PcTile(pcs, last);
        if (connected) CloudTile(last);
        if (backups is not null) BackupTile(backups);
        _html.Append("<div class=\"cover\"><h3>").Append(E(T("cov.out"))).Append("</h3>");
        if (outside.Count > 0)
        {
            _html.Append("<p class=\"small\">").Append(E(T("cov.outDesc"))).Append("</p><ul>");
            foreach (var key in outside)
            {
                _html.Append("<li>").Append(Icon("neutral")).Append("<span>").Append(E(ReportTexts.Get(key, _s.Language))).Append("</span></li>");
            }
            _html.Append("</ul>");
        }
        _html.Append("<p class=\"small\">").Append(E(T("monthly.outside"))).Append("</p></div></div>");
    }

    private void PcTile(IReadOnlyList<ReportDevice>? pcs, MonthlyDay? last)
    {
        var fresh = pcs?.Count(d => d.Fresh) ?? last?.FreshDevices ?? 0;
        var total = pcs?.Count ?? last?.Devices ?? 0;
        var hours = _s.Monitoring?.DeviceFreshnessHours ?? ReportMonitoringData.DefaultDeviceHours;
        _html.Append("<div class=\"cover\"><h3>").Append(E(T("cov.pcs"))).Append("</h3><p class=\"cover-value\">").Append(fresh)
            .Append(" / ").Append(total).Append("</p><p class=\"small\">")
            .Append(E(hours == 72 ? T("cov.pcsDesc") : T("monthly.pcsFreshHours", ("hours", hours)))).Append("</p>");
        if (pcs is { Count: > 0 })
        {
            _html.Append("<p class=\"small muted\">").Append(E(string.Join(" · ", ReportMonitoringData.Platforms(pcs)
                .Select(p => Platform(p.Platform) + " " + p.Count)))).Append("</p>");
            var silent = pcs.Where(d => !d.Fresh).ToArray();
            if (silent.Length > 0)
            {
                _html.Append("<ul>");
                foreach (var d in silent.Take(MaxNames))
                {
                    _html.Append("<li>").Append(Icon("unknown")).Append("<span>").Append(E(d.LastDataAt is { } at
                        ? T("monthly.lastData", ("host", d.Name), ("date", Date(at))) : T("monthly.noData", ("host", d.Name))))
                        .Append("</span></li>");
                }
                _html.Append("</ul>");
                if (silent.Length > MaxNames) Note(T("monthly.moreSilent", ("n", silent.Length - MaxNames)));
            }
        }
        _html.Append("</div>");
    }

    private void CloudTile(MonthlyDay? last)
    {
        var users = last?.Users ?? _s.Coverage.Rows.Count(p => p.ActiveAtEnd && p.CheckId == "M365-001");
        var collected = _m.Days.Count(d => d.Runs?.Any(r => r.State is "completed" or "partial" && r.Count > 0) == true);
        _html.Append("<div class=\"cover\"><h3>").Append(E(T("cov.m365"))).Append("</h3><p class=\"cover-value\">").Append(collected)
            .Append(" / ").Append(_m.Days.Count).Append("</p><p class=\"small\">").Append(E(T("cov.m365Desc"))).Append("</p>");
        if (users > 0) _html.Append("<p>").Append(E(T("monthly.accounts", ("n", users)))).Append("</p>");
        if (_s.Connection.Status != "active")
        {
            // A pending consent or a lost connection is a gap in the month, not a quiet source.
            _html.Append("<ul><li>").Append(Icon("unknown")).Append("<span>").Append(E(T("monthly.m365Status",
                ("status", ReportTexts.Get("connection." + _s.Connection.Status, _s.Language))))).Append("</span></li></ul>");
        }
        _html.Append("</div>");
    }

    /// <summary>v8: the jobs the client asked us to watch; a job with old or missing facts is named, never counted as in order.</summary>
    private void BackupTile(ReportBackups backups)
    {
        _html.Append("<div class=\"cover\"><h3>").Append(E(T("cov.backup"))).Append("</h3><p class=\"cover-value\">").Append(backups.Ok)
            .Append(" / ").Append(backups.Jobs.Count).Append("</p><p class=\"small\">").Append(E(T("cov.backupDesc"))).Append("</p>");
        var attention = backups.Jobs.Where(j => j.State != "ok").ToArray();
        if (attention.Length > 0)
        {
            _html.Append("<ul>");
            foreach (var job in attention.Take(MaxNames))
            {
                var name = job.Server.Length > 0 ? job.Job + " (" + job.ServerText + ")" : job.Job;
                _html.Append("<li>").Append(Icon(job.State == "fail" ? "critical" : "unknown")).Append("<span>").Append(E(job.LastSuccessAt is { } at
                        ? T(job.State == "fail" ? "monthly.backupFailed" : "monthly.backupUnknown", ("job", name), ("date", Date(at)))
                        : T("monthly.backupNever", ("job", name))))
                    .Append("</span></li>");
            }
            _html.Append("</ul>");
            if (attention.Length > MaxNames) Note(T("monthly.moreJobs", ("n", attention.Length - MaxNames)));
        }
        if (backups.Jobs.Any(j => j.RestoreState is not null))
        {
            var tested = backups.Jobs.Where(j => j.RestoreTestedAt is not null).Select(j => j.RestoreTestedAt!.Value).ToArray();
            Note(tested.Length > 0 ? T("monthly.restoreTested", ("date", Date(tested.Max()))) : T("monthly.restoreNone"));
        }
        _html.Append("</div>");
    }

    private const string BackupCss = """
        .cover-grid.covers-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        @media (max-width: 760px) { .cover-grid.covers-4 { grid-template-columns: minmax(0, 1fr); } }
        @media print { .cover-grid.covers-4 { grid-template-columns: repeat(4, minmax(0, 1fr)); } }
        """;

    private string Platform(string platform) =>
        ReportTexts.Has("platform." + platform) ? ReportTexts.Get("platform." + platform, _s.Language) : platform;

    private const string SourcesCss = """
        .kpis.kpis-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
        .cover-grid.covers-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        .cover-grid.covers-1 { grid-template-columns: minmax(0, 1fr); }
        .technical-appendix .appendix-head { margin-bottom: 20px; }
        @media (max-width: 760px) {
          .kpis.kpis-3 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
          .cover-grid.covers-2 { grid-template-columns: minmax(0, 1fr); }
        }
        @media print {
          .kpis.kpis-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
          .cover-grid.covers-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        }
        """;
}
