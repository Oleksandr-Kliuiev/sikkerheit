namespace Sikkerheit.Host.Reports;

/// <summary>
/// «Dette følger vi med på» (snapshot v7): only the sources the client has at period end, with plain numbers. A PC without fresh
/// data is named with the time of its last data and never shown as fine; sources the client does not have share one line.
/// </summary>
public sealed partial class ReportHtml
{
    private int DeviceHours => _s.Monitoring?.DeviceFreshnessHours ?? ReportMonitoringData.DefaultDeviceHours;
    private int CloudHours => _s.Monitoring?.CloudFreshnessHours ?? ReportMonitoringData.DefaultCloudHours;

    private void Sources()
    {
        var connected = _s.Connection.Status != "not_connected";
        var devices = _s.Monitoring?.Devices ?? [];
        var external = _s.Coverage.Rows.Where(r => r is { ActiveAtEnd: true, SubjectType: "domain" or "service" }).ToArray();
        _html.Append("<section class=\"sources\" aria-label=\"").Append(E(T("sources.title"))).Append("\"><h2>")
            .Append(E(T("sources.title"))).Append("</h2>\n");
        if (!connected && devices.Count == 0 && external.Length == 0)
        {
            _html.Append("<p class=\"note\">").Append(E(T("sources.none"))).Append("</p>\n");
        }
        else
        {
            _html.Append("<ul class=\"source-list\">\n");
            if (connected) CloudSource();
            if (devices.Count > 0) DeviceSource(devices);
            if (external.Length > 0) ExternalSource(external);
            _html.Append("</ul>\n");
        }
        var outside = ReportMonitoringData.NotMonitored(_s).Select(key => T(key)).ToArray();
        if (outside.Length > 0)
        {
            _html.Append("<p class=\"not-monitored\"><strong>").Append(E(T("sources.notMonitored"))).Append(":</strong> ")
                .Append(E(string.Join(", ", outside) + ".")).Append("</p>\n");
        }
        _html.Append("</section>\n");
    }

    private void SourceStart(string title, string? state, bool warn)
    {
        _html.Append("<li class=\"source").Append(warn ? " warn" : "").Append("\"><div class=\"source-head\"><h3>").Append(E(title))
            .Append("</h3>");
        if (state is not null) _html.Append("<span class=\"source-state\">").Append(E(state)).Append("</span>");
        _html.Append("</div>\n");
    }

    /// <summary>A pending consent, a lost connection, no collection or an old one are problems, not «fresh data».</summary>
    private void CloudSource()
    {
        var c = _s.Connection;
        var fresh = ReportMonitoringData.CloudFresh(_s);
        var state = c.Status != "active" ? T("connection." + c.Status)
            : c.LastCollectedAt is null ? T("sources.noCollection") : T(fresh ? "sources.state.fresh" : "sources.state.stale");
        SourceStart(T("sources.m365"), state, !fresh);
        int Accounts(string check) => _s.Coverage.Rows.Where(r => r.ActiveAtEnd && r.CheckId == check)
            .Select(r => r.SubjectKey).Distinct(StringComparer.Ordinal).Count();
        _html.Append("<dl class=\"facts\">");
        Pair(T("lastCollection"), c.LastCollectedAt is null ? T("sources.noCollection") : Time(c.LastCollectedAt));
        if (Accounts("M365-001") is var users and > 0) Pair(T("sources.accounts"), Number(users));
        if (Accounts("M365-002") is var admins and > 0) Pair(T("sources.admins"), Number(admins));
        _html.Append("</dl>\n");
        if (c is { Status: "active", LastCollectedAt: not null } && !fresh)
        {
            _html.Append("<p class=\"note\">").Append(E(T("sources.m365.staleNote", ("hours", CloudHours)))).Append("</p>\n");
        }
        _html.Append("</li>\n");
    }

    private void DeviceSource(IReadOnlyList<ReportDevice> devices)
    {
        var silent = devices.Where(d => !d.Fresh).ToArray();
        var platforms = ReportMonitoringData.Platforms(devices);
        SourceStart(T("sources.pcs"), silent.Length == 0 ? T("sources.state.allFresh") : T("sources.state.silent", ("n", silent.Length)),
            silent.Length > 0);
        _html.Append("<dl class=\"facts\">");
        Pair(T("sources.registered"), Number(devices.Count) + " (" + (platforms.Count == 1 ? PlatformName(platforms[0].Platform)
            : string.Join(", ", platforms.Select(p => PlatformName(p.Platform) + " " + Number(p.Count)))) + ")");
        Pair(T("sources.freshCount"), Number(devices.Count - silent.Length) + " " + T("sources.of") + " " + Number(devices.Count));
        _html.Append("</dl>\n");
        if (silent.Length > 0)
        {
            _html.Append("<p><strong>").Append(E(T("sources.withoutFresh"))).Append(":</strong></p>\n<ul class=\"silent-pcs\">\n");
            foreach (var device in silent)
            {
                _html.Append("<li>").Append(E(DeviceLine(device, platforms.Count > 1))).Append("</li>\n");
            }
            _html.Append("</ul>\n");
        }
        _html.Append("<p class=\"note\">").Append(E(T("sources.freshRule", ("hours", DeviceHours)))).Append("</p>\n</li>\n");
    }

    private string DeviceLine(ReportDevice device, bool withPlatform)
    {
        var name = withPlatform ? $"{device.Name} ({PlatformName(device.Platform)})" : device.Name;
        if (device.LastDataAt is not { } last)
        {
            return $"{name}: {T("sources.noDataYet")} ({T("sources.registeredOn")} {Date(device.EnrolledAt)})";
        }
        return $"{name}: {T("sources.lastData")} {Time(last)}" + (device.State == "dormant" ? "; " + T("sources.dormant") : "");
    }

    private void ExternalSource(IReadOnlyList<CoveragePair> rows)
    {
        SourceStart(T("sources.external"), null, false);
        _html.Append("<dl class=\"facts\">");
        if (rows.Where(r => r.SubjectType == "domain").Select(r => r.SubjectKey).Distinct(StringComparer.Ordinal).Count() is var domains and > 0)
            Pair(T("sources.domains"), Number(domains));
        if (rows.Where(r => r.SubjectType == "service").Select(r => r.SubjectKey).Distinct(StringComparer.Ordinal).Count() is var services and > 0)
            Pair(T("sources.services"), Number(services));
        Pair(T("measuredAt"), Time(rows.Max(r => r.ObservedAt)));
        _html.Append("</dl>\n</li>\n");
    }

    /// <summary>Every registered PC at period end with its last data, for the technician (the client part names only the silent ones).</summary>
    private void DeviceTable()
    {
        if (_s.Monitoring is not { Devices.Count: > 0 } monitoring) return;
        Heading(T("devices.title"), monitoring.Devices.Count);
        _html.Append("<table>\n<thead><tr><th>").Append(E(T("device"))).Append("</th><th>").Append(E(T("col.platform")))
            .Append("</th><th>").Append(E(T("col.lastData"))).Append("</th><th>").Append(E(T("col.status")))
            .Append("</th></tr></thead>\n<tbody>\n");
        foreach (var device in monitoring.Devices)
        {
            _html.Append("<tr").Append(device.Fresh ? "" : " class=\"warn\"").Append("><td>").Append(E(device.Name)).Append("</td><td>")
                .Append(E(PlatformName(device.Platform))).Append("</td><td>").Append(E(Time(device.LastDataAt))).Append("</td><td>")
                .Append(E(T("deviceState." + device.State))).Append("</td></tr>\n");
        }
        _html.Append("</tbody>\n</table>\n<p class=\"note\">").Append(E(T("sources.freshRule", ("hours", monitoring.DeviceFreshnessHours))))
            .Append("</p>\n</section>\n");
    }

    private string PlatformName(string platform) => ReportTexts.Has("platform." + platform) ? T("platform." + platform) : platform;

    /// <summary>"Europe/Oslo" → "Oslo": the place the times are given in, without the IANA id.</summary>
    internal static string City(string zone) =>
        zone.Contains('/', StringComparison.Ordinal) ? zone[(zone.LastIndexOf('/') + 1)..].Replace('_', ' ') : zone;

    private static readonly string IntegratedStyle = IntegratedCss.ReplaceLineEndings("\n");
    private const string IntegratedCss = """

        .summary-note { margin: 6px 0 0; font-size: 12px; }
        .sources { margin-top: 24px; }
        .sources h2 { margin-top: 0; }
        .source-list { list-style: none; padding: 0; margin: 8px 0 0; display: grid; gap: 10px; }
        .source { border: 1px solid var(--line); border-left: 4px solid var(--line); border-radius: 8px; padding: 10px 12px;
                  break-inside: avoid; min-width: 0; }
        .source.warn { border-left-color: var(--warn); }
        .source-head { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 4px 12px; }
        .source h3 { margin: 0; font-size: 15px; }
        .source-state { font-size: 12px; font-weight: 600; color: var(--muted); }
        .source.warn .source-state { color: var(--warn); }
        .source dl.facts { margin-top: 6px; }
        .source p { margin: 6px 0 0; }
        .silent-pcs { margin: 4px 0 0; padding-left: 20px; }
        .silent-pcs li { margin-bottom: 2px; overflow-wrap: anywhere; }
        .not-monitored { margin: 10px 0 0; }
        .empty-categories { margin: 4px 0 12px; }
        .sources p, .summary-note, .empty-categories { max-width: 80ch; }
        .appendix-head .brand { margin-top: 0; }
        .appendix-head h2 { margin: 4px 0 0; font-size: 24px; border: 0; padding: 0; }

        """;
}
