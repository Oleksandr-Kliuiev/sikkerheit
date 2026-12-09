using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.Host.Reports;

/// <summary>Claude's approved three-sheet layout, rendered on the server from the immutable monthly snapshot.</summary>
public sealed partial class MonthlyReportHtml
{
    private readonly ReportSnapshot _s;
    private readonly MonthlyReportData _m;
    private readonly CultureInfo _culture;
    private readonly TimeZoneInfo _zone;
    private readonly StringBuilder _html = new();
    private static readonly IReadOnlyDictionary<string, Dictionary<string, string>> Copy =
        JsonSerializer.Deserialize<Dictionary<string, Dictionary<string, string>>>(Resource("MonthlyReportTexts.json"))!;
    private static readonly string Css = Resource("MonthlyReport.css");

    private MonthlyReportHtml(ReportSnapshot snapshot)
    {
        _s = snapshot;
        _m = snapshot.Monthly ?? throw new InvalidOperationException("Monthly snapshot has no monthly projection");
        _culture = ReportCulture.For(snapshot.Language);
        _zone = TimeZoneInfo.FindSystemTimeZoneById(snapshot.Timezone);
    }

    /// <summary>A text of the monthly table for the v9 renderer; missing means the report fails with translation_missing.</summary>
    internal static string Text(string language, string key) => Copy.TryGetValue(language, out var texts) && texts.TryGetValue(key, out var text)
        ? text : throw new MonthlyReportTranslationException(language, key);

    /// <summary>«BitLocker slått på»: a verified fix in the customer's words, or the name of the check when it has no wording of its own.</summary>
    internal static string FixedTitle(string checkId, string language) => Copy[language].TryGetValue("fix." + checkId, out var title)
        ? title : CheckNames.Name(checkId, language);

    internal static bool HasFixedTitle(string checkId, string language) => Copy[language].ContainsKey("fix." + checkId);

    public static bool HasLanguage(string language) => Copy.TryGetValue(language, out var texts)
        && Copy.Values.SelectMany(v => v.Keys).All(texts.ContainsKey);
    public static string Render(ReportSnapshot snapshot) => new MonthlyReportHtml(snapshot).Build();

    /// <summary>v7: the sheets follow the sources the client has (see ReportHtml); older snapshots keep their bytes.</summary>
    private bool Integrated => _s.SnapshotVersion >= 7;
    private string Title(string checkId) => ReportNames.Finding(checkId, _s.Language, _s.SnapshotVersion);
    private string Recommendation(string checkId) => ReportNames.Recommendation(checkId, _s.Language, _s.SnapshotVersion);

    /// <summary>The PCs at month end, or null when the snapshot does not know them (before v7).</summary>
    private IReadOnlyList<ReportDevice>? Pcs => Integrated ? _s.Monitoring?.Devices : null;

    private static string Resource(string name)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("Sikkerheit.Host.Reports.Monthly." + name)
            ?? throw new InvalidOperationException("Missing report resource: " + name);
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().ReplaceLineEndings("\n");
    }

    private string T(string key, params (string Key, object? Value)[] arguments)
    {
        // No fallback to a different language or synthetic scenario strings.
        if (!Copy.TryGetValue(_s.Language, out var texts) || !texts.TryGetValue(key, out var text))
            throw new MonthlyReportTranslationException(_s.Language, key);
        foreach (var (name, value) in arguments) text = text.Replace("{" + name + "}",
            Convert.ToString(value, CultureInfo.InvariantCulture), StringComparison.Ordinal);
        return text.Replace("{month}", MonthName, StringComparison.Ordinal)
            .Replace("{monthLabel}", _culture.TextInfo.ToTitleCase(MonthName), StringComparison.Ordinal);
    }

    private static string E(string? value) => HtmlEncoder.Default.Encode(string.Concat((value ?? "").Select(c =>
        char.IsControl(c) && c is not ('\n' or '\t') || c is >= '\u202A' and <= '\u202E' or >= '\u2066' and <= '\u2069'
            or '\u200E' or '\u200F' or '\u061C' ? '\uFFFD' : c)));
    private string MonthName => TimeZoneInfo.ConvertTime(_s.PeriodStart, _zone).ToString("MMMM", _culture);
    private string MonthTitle => TimeZoneInfo.ConvertTime(_s.PeriodStart, _zone).ToString("MMMM yyyy", _culture);
    private string Date(DateTimeOffset value) => TimeZoneInfo.ConvertTime(value, _zone).ToString("d MMM yyyy", _culture);
    private string Date(DateOnly value) => value.ToString("d MMM yyyy", _culture);
    private string Subject(ReportSubject subject) => subject.Type is "user" or "tenant"
        ? T("monthly.accounts", ("n", subject.Type == "user" ? 1 : 0))
        : subject.Name ?? T("monthly.pcs", ("n", 1));

    private string Build()
    {
        _html.Append("<!doctype html>\n<html lang=\"").Append(E(_s.Language))
            .Append("\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
            .Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">")
            .Append("<meta name=\"referrer\" content=\"no-referrer\"><title>").Append(E(T("title") + " — " + _s.OrganizationName + " — " + MonthTitle))
            .Append("</title><style>").Append(ReportHtml.TechnicalStyleFor(_s)).Append(Css).Append(IntegrationCss)
            .Append(Integrated ? SourcesCss : "").Append(_s.SnapshotVersion >= 8 ? BackupCss : "")
            .Append("</style></head><body><main class=\"report\">");
        Sheet(1, Overview);
        Sheet(2, Work);
        Sheet(3, Coverage);
        _html.Append("</main>");
        // Reuse the weekly technical renderer over the month window. It keeps user-level detail in the appendix only.
        var technical = ReportHtml.TechnicalDocument(_s);
        var start = technical.IndexOf("<body>", StringComparison.Ordinal) + "<body>".Length;
        var end = technical.LastIndexOf("</body>", StringComparison.Ordinal);
        _html.Append("<div class=\"technical-appendix\">").Append(technical.AsSpan(start, end - start))
            .Append("</div></body></html>");
        return _html.ToString();
    }

    private void Sheet(int number, Action content)
    {
        _html.Append("<article class=\"sheet\" aria-label=\"").Append(E(T("page", ("n", number)))).Append("\">");
        _html.Append("<header class=\"sheet-head").Append(number > 1 ? " head-compact" : "").Append("\">")
            .Append("<img class=\"logo\" src=\"").Append(ReportLogo.DataUri).Append("\" alt=\"Vardahei IT\" width=\"140\" height=\"32\">");
        if (number == 1)
        {
            _html.Append("<div class=\"title-block\"><h1><span class=\"eyebrow\">").Append(E(T("title")))
                .Append("</span> ").Append(E(MonthTitle)).Append("</h1><p class=\"org\">").Append(E(_s.OrganizationName)).Append("</p></div>")
                .Append("<dl class=\"meta\">");
            Meta(T("meta.period"), Date(_s.PeriodStart) + " – " + Date(_s.PeriodEnd.AddTicks(-1)));
            Meta(T("meta.generated"), Date(_s.GeneratedAt));
            Meta(T("meta.by"), "Vardahei IT");
            var contact = _m.Contact;
            var contactText = string.Join(" · ", new[] { contact?.Name, contact?.Phone, contact?.Email }.Where(v => !string.IsNullOrWhiteSpace(v)));
            if (contactText.Length > 0) Meta(T("monthly.contact"), contactText);
            _html.Append("</dl>");
        }
        else _html.Append("<p class=\"runner\">").Append(E(T("title") + " · " + MonthTitle + " · " + _s.OrganizationName)).Append("</p>");
        _html.Append("</header>");
        content();
        _html.Append("<footer class=\"sheet-foot\"><span>").Append(E(_s.OrganizationName + " · " + MonthTitle))
            .Append("</span><span>").Append(E(T("page", ("n", number)))).Append("</span></footer></article>");
    }

    private void Meta(string label, string value) => _html.Append("<div><dt>").Append(E(label)).Append("</dt><dd>")
        .Append(E(value)).Append("</dd></div>");

    private void Section(string title, Action content)
    {
        _html.Append("<section class=\"section\"><h2>").Append(E(title)).Append("</h2>");
        content();
        _html.Append("</section>");
    }

    private void Note(string text) => _html.Append("<p class=\"small muted\">").Append(E(text)).Append("</p>");

    private void Overview()
    {
        var summary = ReportSummary.From(_s);
        Section(T("glance"), () =>
        {
            _html.Append("<p class=\"lead\">").Append(E(T("monthly.summary", ("critical", summary.OpenCritical),
                ("warning", summary.OpenWarning), ("fixed", summary.Verified)))).Append("</p>");
            Note(T("monthly.unknown"));
        });
        var pc = (_m.Days.LastOrDefault()?.Coverage ?? _s.Coverage).Rows.Where(p => p.ActiveAtEnd && p.SubjectType == "device")
            .GroupBy(p => p.SubjectKey).ToArray();
        var fresh = _m.Days.LastOrDefault()?.FreshDevices ?? pc.Count(g => g.Any(p => p.Fresh && p.ObservedAt is not null));
        var deviceCount = _m.Days.LastOrDefault()?.Devices ?? pc.Length;
        if (Pcs is { } pcs)
        {
            // The same month-end list as page 3 and the answers below; no PC tile for a client without PCs.
            (fresh, deviceCount) = (pcs.Count(d => d.Fresh), pcs.Count);
        }
        var showPcs = Pcs is null || deviceCount > 0;
        _html.Append(showPcs ? "<div class=\"kpis\">" : "<div class=\"kpis kpis-3\">");
        Kpi(T("k.crit"), summary.OpenCritical.ToString(CultureInfo.InvariantCulture));
        Kpi(T("k.fixed"), _m.Fixes.Count(f => f.Attribution == "technician").ToString(CultureInfo.InvariantCulture));
        Kpi(T("k.new"), summary.Opened.ToString(CultureInfo.InvariantCulture));
        if (showPcs) Kpi(T("k.pcs"), fresh + " / " + deviceCount);
        _html.Append("</div>");
        Section(T("decisions.title"), () =>
        {
            var decisions = _s.OpenAtEnd.Where(o => (o.CheckId is "SYS-002" or "SYS-001")
                && o.WorkflowState is "new" or "in_progress").ToArray();
            // A PC silent for more than a week needs the client: switch it on or tell us it is gone.
            var silent = Integrated ? ReportMonitoringData.NeedAnswer(_s) : [];
            if (decisions.Length == 0 && silent.Count == 0) { Note(T("decisions.none")); return; }
            _html.Append("<ul class=\"decisions\">");
            foreach (var group in decisions.GroupBy(o => o.CheckId))
            {
                _html.Append("<li class=\"decision\">").Append(Icon(group.Key == "SYS-002" ? "critical" : "warning"))
                    .Append("<div class=\"decision-body\"><h3>")
                    .Append(E(Title(group.Key))).Append(" (").Append(group.Count()).Append(")</h3><p>")
                    .Append(E(string.Join(", ", group.Take(3).Select(o => Subject(o.Subject))))).Append("</p><p class=\"rec\">")
                    .Append(E(Recommendation(group.Key))).Append("</p>");
                if (group.Key == "SYS-002") Note(T("d.win10.note"));
                _html.Append("</div></li>");
            }
            if (silent.Count > 0) MissingPcs(silent);
            _html.Append("</ul>");
            Note(T("monthly.appendix"));
        });
        Trend();
    }

    private void MissingPcs(IReadOnlyList<ReportDevice> silent)
    {
        string Item(ReportDevice d) => d.LastDataAt is { } at
            ? T("d.missingMany.item", ("host", d.Name), ("date", Date(at)))
            : T("d.missingMany.itemNever", ("host", d.Name), ("date", Date(d.EnrolledAt)));
        _html.Append("<li class=\"decision\">").Append(Icon("unknown")).Append("<div class=\"decision-body\"><h3>");
        if (silent.Count == 1)
        {
            var d = silent[0];
            _html.Append(E(d.LastDataAt is { } at ? T("d.missing.title", ("host", d.Name), ("date", Date(at)))
                : T("d.missing.never", ("host", d.Name), ("date", Date(d.EnrolledAt))))).Append("</h3><p>").Append(E(T("d.missing.body")));
        }
        else
        {
            var list = string.Join(", ", silent.Take(MaxNames).Select(Item));
            if (silent.Count > MaxNames) list += ", " + T("monthly.moreSilent", ("n", silent.Count - MaxNames));
            _html.Append(E(T("d.missingMany.title", ("n", silent.Count)))).Append("</h3><p>").Append(E(list)).Append("</p><p>")
                .Append(E(T("d.missingMany.body")));
        }
        _html.Append("</p><p class=\"rec\"><strong>").Append(E(T("d.missing.rec"))).Append("</strong> ").Append(E(T("d.missing.recText")))
            .Append("</p></div></li>");
    }

    /// <summary>Names on a client sheet; the appendix lists every PC, so a sheet keeps its A4 page.</summary>
    private const int MaxNames = 6;

    private void Kpi(string label, string value) => _html.Append("<div class=\"kpi\"><p class=\"kpi-label\">")
        .Append(E(label)).Append("</p><p class=\"kpi-value\">").Append(E(value)).Append("</p></div>");

    private void Work()
    {
        Section(T("done.title"), () =>
        {
            foreach (var attribution in new[] { "technician", "automatic", "unattributed" })
            {
                var fixes = _m.Fixes.Where(f => f.Attribution == attribution).ToArray();
                var label = attribution switch { "technician" => T("done.tech"), "automatic" => T("done.auto"), _ => T("monthly.unattributed") };
                _html.Append("<section class=\"section\"><h3>").Append(E(label)).Append(" (").Append(fixes.Length).Append(")</h3>");
                Groups(fixes.Select(f => f.Event));
                _html.Append("</section>");
            }
            if (_m.ClosedOther > 0) Note(T("done.other") + ": " + _m.ClosedOther);
        });
        Section(T("open.title"), () =>
        {
            var groups = _s.OpenAtEnd.OrderBy(o => o.WorkflowState == "in_progress" ? 0 : o.WorkflowState == "new" ? 1 : 2)
                .ThenBy(o => o.Severity == "critical" ? 0 : 1)
                .GroupBy(o => (o.CheckId, o.WorkflowState, o.Severity)).ToArray();
            if (Integrated && groups.Length == 0)
            {
                // An empty list said in words; page 1 keeps «unknown is not OK» next to it.
                Note(T("open.none"));
                return;
            }
            _html.Append("<ul class=\"fixes one\">");
            foreach (var group in groups.Take(5))
            {
                _html.Append("<li>").Append(Icon(group.Key.Severity)).Append("<span class=\"fix-title\">").Append(E(Title(group.Key.CheckId)))
                    .Append(" (").Append(group.Count()).Append(")</span><span class=\"fix-meta fix-detail\">")
                    .Append(E(ReportTexts.Get("workflow." + group.Key.WorkflowState, _s.Language))).Append("</span>");
                var work = _m.Work.Where(w => group.Any(o => o.FindingId == w.FindingId)).ToArray();
                var recorded = work.Select(w => string.Join(" · ", new[]
                {
                    w.Assignee is null ? null : T("col.owner") + ": " + w.Assignee,
                    w.DueAt is null ? null : T("col.due") + ": " + Date(w.DueAt.Value),
                }.Where(v => v is not null))).Where(v => v.Length > 0).Distinct();
                foreach (var line in recorded.Take(2)) _html.Append("<span class=\"fix-detail\">").Append(E(line)).Append("</span>");
                _html.Append("</li>");
            }
            _html.Append("</ul>");
            Note(T("monthly.appendix"));
        });
    }

    private void Groups(IEnumerable<ReportEvent> events)
    {
        var groups = events.GroupBy(e => e.CheckId).ToArray();
        if (groups.Length == 0) { Note(T("monthly.none")); return; }
        _html.Append("<ul class=\"fixes one\">");
        foreach (var group in groups.Take(5))
        {
            _html.Append("<li>").Append(Icon("check")).Append("<span class=\"fix-title\">").Append(E(Fixed(group.Key)))
                .Append(" (").Append(group.Count()).Append(")</span><span class=\"fix-meta fix-detail\">")
                .Append(E(string.Join(", ", group.Select(e => Date(e.OccurredAt)).Distinct()))).Append("</span></li>");
        }
        _html.Append("</ul>");
        if (groups.Length > 5) Note(T("monthly.appendix"));
    }

    private string Fixed(string check) => Copy[_s.Language].TryGetValue("fix." + check, out var title)
        ? title : Title(check) + ": " + T("fixed.suffix");

    private void Coverage()
    {
        Section(T("cov.title"), () =>
        {
            if (Integrated)
            {
                Sources();
                return;
            }
            var pc = (_m.Days.LastOrDefault()?.Coverage ?? _s.Coverage).Rows.Where(p => p.ActiveAtEnd && p.SubjectType == "device").GroupBy(p => p.SubjectKey).ToArray();
            var users = _m.Days.LastOrDefault()?.Users ?? _s.Coverage.Rows.Count(p => p.ActiveAtEnd && p.CheckId == "M365-001");
            var fresh = _m.Days.LastOrDefault()?.FreshDevices ?? pc.Count(g => g.Any(p => p.Fresh && p.ObservedAt.HasValue));
            var deviceCount = _m.Days.LastOrDefault()?.Devices ?? pc.Length;
            var collected = _m.Days.Count(d => d.Runs?.Any(r => r.State is "completed" or "partial" && r.Count > 0) == true);
            _html.Append("<div class=\"cover-grid\"><div class=\"cover\"><h3>").Append(E(T("cov.pcs")))
                .Append("</h3><p class=\"cover-value\">").Append(fresh)
                .Append(" / ").Append(deviceCount).Append("</p></div><div class=\"cover\"><h3>").Append(E(T("cov.m365")))
                .Append("</h3><p class=\"cover-value\">").Append(collected).Append(" / ").Append(_m.Days.Count)
                .Append("</p><p>").Append(E(T("monthly.accounts", ("n", users)))).Append("</p></div><div class=\"cover\"><h3>")
                .Append(E(T("cov.out"))).Append("</h3><p class=\"small\">").Append(E(T("monthly.outside"))).Append("</p></div></div>");
        });
        Section(T("daily.title"), () =>
        {
            Note(T("daily.sub"));
            _html.Append("<ul class=\"strip-legend\">");
            foreach (var (state, label) in new[] { ("ok", "leg.ok"), ("warn", "leg.warn"), ("crit", "leg.crit"), ("partial", "monthly.unknownLegend") })
                _html.Append("<li><span class=\"c ").Append(state).Append("\"></span>").Append(E(T(label))).Append("</li>");
            _html.Append("</ul><div class=\"strips days-").Append(_m.Days.Count).Append("\">");
            foreach (var row in _m.Grid)
            {
                _html.Append("<div class=\"srow\"><div class=\"slabel\">").Append(E(T("family." + row.Family)))
                    .Append("</div><div class=\"cells\" aria-hidden=\"true\">");
                for (var i = 0; i < row.States.Count; i++) _html.Append("<span class=\"c ")
                    .Append(row.States[i] == "unknown" ? "partial" : row.States[i]).Append("\" title=\"")
                    .Append(E(Date(_m.Days[i].Date) + ": " + StateLabel(row.States[i]))).Append("\"></span>");
                _html.Append("</div><div class=\"ssum\"><span>").Append(E(StateLabel(row.States.LastOrDefault() ?? "unknown") + " " +
                        T(!row.SinceTruncated ? "held.since" : Integrated ? "monthly.sinceAtLeastInline" : "monthly.sinceAtLeast", ("date", row.Since.ToString(
                            row.Since.Year == TimeZoneInfo.ConvertTime(_s.PeriodStart, _zone).Year ? "d MMM" : "d MMM yyyy", _culture)))))
                    .Append("</span><span class=\"small muted\">").Append(E(Ranges(row))).Append("</span></div></div>");
            }
            _html.Append("</div>");
            if (_m.Grid.Count == 0) Note(T("monthly.unknown"));
        });
        _html.Append("<div class=\"closing\">");
        Section(T("evidence.title"), () => Note(T("evidence.body")));
        Section(T("limits.title"), () => Note(T("limits.body")));
        _html.Append("</div>");
    }

    private string StateLabel(string state) => T(state switch { "ok" => "leg.ok", "crit" => "sev.crit", "warn" => "sev.warn", _ => "monthly.stateUnknown" });

    private string Ranges(MonthlyGridRow row)
    {
        var ranges = new List<string>();
        for (var i = 0; i < row.States.Count; i++)
        {
            var from = i;
            while (i + 1 < row.States.Count && row.States[i + 1] == row.States[from]) i++;
            if (row.States[from] is "ok" or "unknown") continue;
            ranges.Add(StateLabel(row.States[from]) + " " + _m.Days[from].Date.Day + "–" + _m.Days[i].Date.Day);
        }
        return string.Join("; ", ranges);
    }

    private static string Icon(string kind) => kind switch
    {
        "check" => "<svg class=\"ico\" viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"M3.2 8.6l3 3 6.6-7.4\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>",
        "critical" => "<svg class=\"ico crit\" viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"M8 1.6l6.9 12.2H1.1z\" fill=\"currentColor\"/><path d=\"M8 6.1v3.4\" stroke=\"var(--on-mark)\" stroke-width=\"1.7\"/><circle cx=\"8\" cy=\"11.6\" r=\"0.95\" fill=\"var(--on-mark)\"/></svg>",
        // Unknown: a dashed ring, the same idea as the hatched «ukjent» cells; never a check mark.
        "unknown" => "<svg class=\"ico unknown\" viewBox=\"0 0 16 16\" aria-hidden=\"true\"><circle cx=\"8\" cy=\"8\" r=\"6.2\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-dasharray=\"2.4 1.8\"/><circle cx=\"8\" cy=\"8\" r=\"1.7\" fill=\"currentColor\"/></svg>",
        "neutral" => "<svg class=\"ico neutral\" viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"M4 8h8\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\"/></svg>",
        _ => "<svg class=\"ico warn\" viewBox=\"0 0 16 16\" aria-hidden=\"true\"><circle cx=\"8\" cy=\"8\" r=\"6.8\" fill=\"currentColor\"/><path d=\"M8 4.5v4.2\" stroke=\"var(--on-mark)\" stroke-width=\"1.7\"/></svg>",
    };

    private const string IntegrationCss = """
        body { max-width: none; padding: 0; background: var(--desk); }
        .sheet header { margin: 0; }
        .sheet h2 { border: 0; padding: 0; }
        .sheet .logo { margin: 0; }
        .sheet dl.meta { display: flex; flex-wrap: wrap; gap: 4px 20px; font-size: 13px; }
        .sheet footer { margin-top: auto; }
        .sheet .fixes { margin: 0; padding: 0; }
        .days-28 .cells { grid-template-columns: repeat(28, minmax(0, 1fr)); }
        .days-29 .cells { grid-template-columns: repeat(29, minmax(0, 1fr)); }
        .days-30 .cells { grid-template-columns: repeat(30, minmax(0, 1fr)); }
        .technical-appendix { background: white; color: #1f2124; max-width: 980px; padding: 24px; margin: 32px auto; }
        .chart svg { display: block; width: 100%; height: auto; }
        .chart-narrow { display: none; }
        .chart-print { display: none; }
        @media screen and (max-width: 520px) { .chart-wide { display: none; } .chart-narrow { display: block; } }
        @media print {
          body { background: white; }
          .technical-appendix { margin: 0; padding: 0; max-width: none; break-before: page; }
          .sheet { min-height: 267mm; }
          .chart-wide, .chart-narrow { display: none; }
          .chart-print { display: block; }
          .sheet dl.meta { font-size: 8.5pt; gap: 2px 16px; }
          .sheet p, .sheet li { overflow-wrap: anywhere; }
          .sheet .technical-details { break-before: auto; }
        }
        """;
}

public sealed class MonthlyReportTranslationException(string language, string key)
    : Exception("Missing monthly report translation: " + language + "/" + key)
{
    public string Key { get; } = key;
}
