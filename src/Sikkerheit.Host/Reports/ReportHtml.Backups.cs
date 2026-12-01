namespace Sikkerheit.Host.Reports;

public sealed partial class ReportHtml
{
    /// <summary>
    /// v8: the backup jobs the client asked us to watch, one row each with the same judgment as SYS-005/SYS-006. Missing or old
    /// facts are «not measured», never «in order».
    /// </summary>
    private void Backups()
    {
        if (_s.SnapshotVersion < 8 || _s.Backups is not { Jobs.Count: > 0 } backups) return;
        var restore = backups.Jobs.Any(j => j.RestoreState is not null);
        _html.Append("<h2>").Append(E(T("backups.title"))).Append("</h2>\n<section class=\"backups\"><p class=\"note\">")
            .Append(E(T("backups.summary", ("ok", backups.Ok), ("all", backups.Jobs.Count), ("failed", backups.Failed),
                ("unknown", backups.Unknown)))).Append(' ').Append(E(T("measuredAt"))).Append(": ").Append(E(Time(backups.ObservedAt)))
            .Append("</p>");
        if (!backups.Fresh) _html.Append("<p class=\"note\">").Append(E(T("backups.stale"))).Append("</p>");
        _html.Append("<table>\n<thead><tr><th>").Append(E(T("backups.job"))).Append("</th><th>").Append(E(T("backups.state")))
            .Append("</th><th>").Append(E(T("backups.lastSuccess"))).Append("</th><th>").Append(E(T("backups.lastRun")))
            .Append("</th><th>").Append(E(T("backups.retention"))).Append("</th>");
        if (restore) _html.Append("<th>").Append(E(T("fact.restoreTest"))).Append("</th>");
        _html.Append("</tr></thead>\n<tbody>\n");
        foreach (var job in backups.Jobs)
        {
            _html.Append("<tr><td>").Append(E(job.Job)).Append("<br><span class=\"note\">").Append(E(job.Product))
                .Append(job.Server.Length > 0 ? " · " + E(job.ServerText) : "").Append("</span></td><td>")
                .Append(E(T("backups.state." + job.State))).Append("</td><td>").Append(E(Time(job.LastSuccessAt))).Append("</td><td>")
                .Append(E(T("backup.value." + job.LastAttemptStatus))).Append("</td><td>")
                .Append(job.RetentionDays is { } days ? Number(days) : "—")
                .Append(job.Immutable is true ? " · " + E(T("backups.immutable")) : "").Append("</td>");
            if (restore)
                _html.Append("<td>").Append(job.RestoreState is { } state ? E(T("backups.state." + state)) : "—")
                    .Append(job.RestoreTestedAt is { } at ? "<br><span class=\"note\">" + E(Time(at)) + "</span>" : "").Append("</td>");
            _html.Append("</tr>\n");
        }
        _html.Append("</tbody>\n</table>\n</section>\n");
    }
}
