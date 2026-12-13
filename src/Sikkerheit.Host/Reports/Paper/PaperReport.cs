using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Unicode;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// Snapshot v9 (05 «Состав отчёта»): the weekly report says only what changed and the monthly report gives the answer first, both built
/// from the blocks of the composition in the snapshot and printed on A4 from one self-contained HTML document. Empty sections do not
/// exist, what was left out is named, an unknown is never shown as fine and facts per PC stay on the customer page.
/// </summary>
internal sealed partial class PaperReport
{
    /// <summary>The first snapshot version rendered as blocks (05 «Состав отчёта»); older snapshots keep their bytes.</summary>
    public const int FirstVersion = ReportNames.OneNameVersion;

    /// <summary>From this snapshot on a weekly report names every open issue, also one opened by a change of policy or rules, and every
    /// backup job that is not in order. Reports delivered as v9 keep their bytes.</summary>
    public const int EveryOpenIssueVersion = 10;

    /// <summary>From this snapshot on the reports are made without a person: no technician, no Atera ticket, a fix is a fix confirmed by a
    /// new collection, a month that started being watched in its middle says so, and an agent's reinstall is not new issues (INV-348).
    /// Reports delivered as v9 and v10 keep their bytes.</summary>
    public const int AutomaticVersion = 11;

    private bool Automatic => _s.SnapshotVersion >= AutomaticVersion;

    private static readonly HtmlEncoder Encoder = HtmlEncoder.Create(UnicodeRanges.All);
    private static readonly string Css = Resource("PaperReport.css");
    private static readonly string PlainCss = Resource("PaperReport.v15.css");

    private readonly ReportSnapshot _s;
    private readonly string _lang;
    private readonly CultureInfo _culture;
    private readonly TimeZoneInfo _zone;
    private readonly bool _draft;
    private readonly ReportFacts _f;
    private readonly ReportComposition _composition;
    private readonly HashSet<string> _on;
    private readonly StringBuilder _html = new();

    private PaperReport(ReportSnapshot snapshot, bool draft)
    {
        _s = snapshot;
        _draft = draft;
        _lang = snapshot.Language;
        _culture = ReportCulture.For(snapshot.Language);
        _zone = TimeZoneInfo.FindSystemTimeZoneById(snapshot.Timezone);
        _f = new ReportFacts(snapshot);
        _composition = ReportBlocks.Effective(snapshot.Kind, snapshot.Composition, _f.AskItems);
        _on = _composition.Blocks.Select(b => b.Id).ToHashSet(StringComparer.Ordinal);
    }

    public static string Render(ReportSnapshot snapshot, bool draft = false)
    {
        // No fallback language (05): a report in a language without texts fails and raises an alert.
        if (!Catalog.Languages.Contains(snapshot.Language)) throw new MonthlyReportTranslationException(snapshot.Language, "language");
        return new PaperReport(snapshot, draft).Build();
    }

    private bool Weekly => _s.Kind != "monthly";
    private bool On(string block) => _on.Contains(block);
    private MonthlyReportData M => _s.Monthly ?? throw new InvalidOperationException("Monthly snapshot has no monthly projection");
    private ReportContact? Contact => _s.Monthly?.Contact ?? _s.Weekly?.Contact;

    private static string Resource(string name)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("Sikkerheit.Host.Reports.Paper." + name)
            ?? throw new InvalidOperationException("Missing report resource: " + name);
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().ReplaceLineEndings("\n");
    }

    /// <summary>A label in the report's language; from v11 a «key@11» wording replaces the old one where it named the technician or Atera,
    /// from v15 a «key@15» where it said «problem» instead of «avvik», from v16 a «key@16» where a decision was told in everyday words.</summary>
    private string T(string key) => ReportTexts.Get(_s.SnapshotVersion >= 20 && ReportTexts.Has(key + "@20") ? key + "@20"
        : Clarity && ReportTexts.Has(key + "@18") ? key + "@18"
        : OneNumber && ReportTexts.Has(key + "@16") ? key + "@16"
        : Plain && ReportTexts.Has(key + "@15") ? key + "@15"
        : Automatic && ReportTexts.Has(key + "@11") ? key + "@11" : key, _lang);

    private string T(string key, params (string Name, object Value)[] values) => values.Aggregate(T(key), (text, value) =>
        text.Replace("{" + value.Name + "}", Convert.ToString(value.Value, CultureInfo.InvariantCulture), StringComparison.Ordinal));

    /// <summary>A count with its noun in the right number; the key has .one and .other forms.</summary>
    private string Count(string noun, int n) => T(noun + (n == 1 ? ".one" : ".other"), ("n", n));

    private static string E(string? value) => Encoder.Encode(Clean(value ?? ""));

    /// <summary>Control and bidirectional formatting characters of untrusted text become U+FFFD.</summary>
    private static string Clean(string value)
    {
        var builder = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            var unsafeChar = (char.IsControl(c) && c is not ('\n' or '\t'))
                             || c is >= '\u202A' and <= '\u202E' or >= '\u2066' and <= '\u2069' or '\u200E' or '\u200F' or '\u061C';
            builder.Append(unsafeChar ? '�' : c);
        }
        return builder.ToString();
    }

    /// <summary>Text for a CSS string of the print footer: everything but letters, digits and spaces becomes a hex escape.</summary>
    private static string CssText(string value)
    {
        var builder = new StringBuilder("\"");
        foreach (var rune in Clean(value).EnumerateRunes())
        {
            if (Rune.IsLetterOrDigit(rune) || rune.Value == ' ' || rune.Value == '·') builder.Append(rune.ToString());
            else builder.Append('\\').Append(rune.Value.ToString("x", CultureInfo.InvariantCulture)).Append(' ');
        }
        return builder.Append('"').ToString();
    }

    private DateTimeOffset Local(DateTimeOffset at) => TimeZoneInfo.ConvertTime(at, _zone);

    /// <summary>«9. okt.» / «9 Oct»: the short date of the report's rows.</summary>
    private string DayMonth(DateTimeOffset at) => Local(at).ToString(_lang == "en" ? "d MMM" : "d. MMM", _culture);

    private string DayMonth(DateOnly day) => day.ToString(_lang == "en" ? "d MMM" : "d. MMM", _culture);

    private string DateLong(DateTimeOffset at) => Local(at).ToString(_lang == "en" ? "d MMMM yyyy" : "d. MMMM yyyy", _culture);

    private string DateTimeLong(DateTimeOffset at) => Local(at).ToString(_lang == "en" ? "d MMM yyyy 'at' HH:mm" : "d. MMM yyyy 'kl.' HH.mm", _culture);

    private string MonthName => Local(_s.PeriodStart).ToString("MMMM", _culture);

    private string MonthTitle => _culture.TextInfo.ToTitleCase(Local(_s.PeriodStart).ToString("MMMM yyyy", _culture));

    private string WeekNumber => _s.IsoWeek[6..].TrimStart('0');

    /// <summary>«Uke 44» or «Oktober 2026».</summary>
    private string PeriodLabel => Weekly ? T("week") + " " + WeekNumber : MonthTitle;

    /// <summary>«26. oktober – 1. november 2026» or «1.–31. oktober 2026».</summary>
    private string Range()
    {
        var (from, to) = (Local(_s.PeriodStart), Local(_s.PeriodEnd.AddTicks(-1)));
        var english = _lang == "en";
        if (from.Month == to.Month && from.Year == to.Year)
            return english ? $"{from.Day}–{to.Day} {to.ToString("MMMM yyyy", _culture)}" : $"{from.Day}.–{to.Day}. {to.ToString("MMMM yyyy", _culture)}";
        return (english ? from.ToString("d MMMM", _culture) : from.ToString("d. MMMM", _culture)) + " – "
            + (english ? to.ToString("d MMMM yyyy", _culture) : to.ToString("d. MMMM yyyy", _culture));
    }

    private string KindTitle => T(Weekly ? "paper.kind.weekly" : "paper.kind.monthly");

    private string DataStamp => DateTimeLong(_s.GeneratedAt);

    /// <summary>The footer: a month is told as its state at the month's end, made later; a week as the data it was made from.</summary>
    private string DataLine() => Clarity || Automatic && !Weekly
        ? T("paper.dataAt.month", ("date", DateLong(_s.PeriodEnd.AddTicks(-1))), ("at", DataStamp)) : T("paper.dataAt", ("at", DataStamp));

    private string Build()
    {
        // The name a browser proposes for the PDF: a correction must not look like the report it replaces.
        var title = $"{KindTitle} — {_s.OrganizationName} — {PeriodLabel}" + (_s.Replaces is { } replaces ? $" — {T("paper.meta.version")} {replaces.Version}" : "");
        _html.Append("<!doctype html>\n<html lang=\"").Append(_lang).Append("\">\n<head>\n<meta charset=\"utf-8\">\n")
            .Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
            .Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">\n")
            .Append("<meta name=\"referrer\" content=\"no-referrer\">\n<title>").Append(E(title)).Append("</title>\n<style>")
            .Append(Css).Append(ReportHtml.TableStyle).Append(Plain ? PlainCss : "")
            .Append(_s.SnapshotVersion >= 17 ? ReportHtml.CardStyle.ReplaceLineEndings("\n") : "")
            .Append(Clarity ? ClarityStyle.ReplaceLineEndings("\n") : "").Append(PageStyle()).Append(_s.SnapshotVersion >= 19 && _s.Insights is not null ? InsightsStyle.ReplaceLineEndings("\n") : "").Append("</style>\n</head>\n<body>\n<main>\n<article class=\"paper ")
            .Append(Weekly ? "weekly" : "monthly").Append("\">\n");
        Cover();
        foreach (var block in Plain && Weekly ? _composition.Blocks.OrderBy(b => PlainWeeklyOrder.IndexOf(b.Id)).ToList() : _composition.Blocks) Block(block);
        _html.Append("<footer class=\"paper-foot\"><span>").Append(E(_s.OrganizationName + " · " + PeriodLabel)).Append("</span><span>")
            .Append(E(DataLine())).Append("</span></footer>\n</article>\n</main>\n</body>\n</html>\n");
        return _html.ToString();
    }

    /// <summary>The running footer of the printed pages: customer, period, the time of the data and «Side n av N».</summary>
    private string PageStyle() => "\n@page { size: A4; margin: 14mm 15mm 16mm;"
        + " @bottom-left { content: " + CssText(_s.OrganizationName + " · " + PeriodLabel) + "; font: 9pt -apple-system, 'Segoe UI', Roboto, Arial, sans-serif; color: #5d6064; }"
        + " @bottom-right { content: " + CssText(T("paper.page.before")) + " counter(page) " + CssText(T("paper.page.of")) + " counter(pages); font: 9pt -apple-system, 'Segoe UI', Roboto, Arial, sans-serif; color: #5d6064; } }\n";

    private void Block(ReportBlockChoice block)
    {
        switch (block.Id)
        {
            case ReportBlocks.Guide: Guide(); break;
            case "wsummary": WeeklySummary(); break;
            case "wnew": WeeklyNew(); break;
            case "wfixed": WeeklyFixed(); break;
            case "wopen": WeeklyOpen(); break;
            case "wunknown": WeeklyUnknown(); break;
            case "wdecisions": WeeklyDecisions(); break;
            case "glance": Glance(); break;
            case ReportBlocks.Asks: AsksBlock(); break;
            case "comment": CommentBlock(); break;
            case "trend": TrendBlock(); break;
            case "done": DoneBlock(); break;
            case "open": OpenBlock(); break;
            case "held": HeldBlock(); break;
            case "coverage": CoverageBlock(); break;
            case "daily": DailyBlock(); break;
            case "evidence": EvidenceBlock(); break;
            case "checks": ChecksBlock(); break;
            case ReportBlocks.Appendix: AppendixBlock(); break;
            case ReportBlocks.Limits: LimitsBlock(); break;
        }
    }

    private void Cover()
    {
        _html.Append("<header class=\"cover\">\n<div class=\"cover-top\"><img class=\"logo\" src=\"").Append(ReportLogo.DataUri)
            .Append("\" alt=\"Vardahei IT\" width=\"140\" height=\"32\"><span class=\"brand\">Sikkerheit</span>");
        if (_draft) _html.Append("<span class=\"draft-mark\">").Append(E(T("paper.draft"))).Append("</span>");
        _html.Append("</div>\n<p class=\"cover-kind\">").Append(E(KindTitle + " · " + PeriodLabel)).Append("</p>\n<h1>")
            .Append(E(_s.OrganizationName)).Append("</h1>\n<dl class=\"cover-meta\">");
        Meta(T("paper.meta.period"), Range());
        Meta(T(_draft ? "paper.meta.draftAt" : "paper.meta.generated"), DataStamp);
        if (_s.Replaces is { } replaces)
            Meta(T("paper.meta.version"), T("paper.meta.versionValue", ("version", replaces.Version), ("old", replaces.OldVersion), ("date", DateLong(replaces.OldMadeAt))));
        Meta(T("paper.meta.by"), "Vardahei IT");
        var contact = Contact is { } c ? string.Join(", ", new[] { c.Name, c.Phone, c.Email }.Where(v => !string.IsNullOrWhiteSpace(v))) : "";
        if (contact.Length > 0) Meta(T("paper.meta.contact"), contact);
        if (ScopeLine() is { } scope) Meta(T("paper.meta.scope"), scope);
        _html.Append("</dl>\n</header>\n");
    }

    private void Meta(string label, string value) =>
        _html.Append("<div><dt>").Append(E(label)).Append("</dt><dd>").Append(E(value)).Append("</dd></div>");

    /// <summary>«14 PC-er · 24 kontoer i Microsoft 365»: what the report covers, on the cover.</summary>
    private string? ScopeLine()
    {
        var parts = new List<string>();
        if (_s.Monitoring is { Devices.Count: > 0 } monitoring)
        {
            var pcs = Count("paper.n.pc", monitoring.Devices.Count);
            parts.Add(Clarity ? T("read.scope", ("pcs", pcs)) : pcs);
        }
        var accounts = Clarity ? Applies("M365-001").Accounts
            : _s.Coverage.Rows.Where(r => r.ActiveAtEnd && r.CheckId == "M365-001").Select(r => r.SubjectKey).Distinct(StringComparer.Ordinal).Count();
        if (accounts > 0) parts.Add(Clarity && accounts == 1 ? T("read.account") : T("paper.scope.accounts", ("n", accounts)));
        return parts.Count == 0 ? null : string.Join(" · ", parts);
    }

    private void Section(string block, string title, string? sub, Action body, string? extraClass = null)
    {
        _html.Append("<section class=\"block").Append(extraClass is null ? "" : " " + extraClass).Append("\" data-block=\"").Append(block).Append("\"><div class=\"sec-head\"><h2>")
            .Append(E(title)).Append("</h2>");
        if (sub is not null) _html.Append("<p>").Append(E(sub)).Append("</p>");
        _html.Append("</div>");
        body();
        _html.Append("</section>\n");
    }

    private void Note(string text) => _html.Append("<p class=\"note\">").Append(E(text)).Append("</p>");

    private void Headline(string tone, string text, string? detail)
    {
        _html.Append("<div class=\"headline\"><span class=\"hl-icon hl-").Append(tone).Append("\">").Append(Icon(tone == "good" ? "check" : tone == "warn" ? "warning" : "critical"))
            .Append("</span><p>").Append(E(text));
        if (detail is not null) _html.Append("<span>").Append(E(detail)).Append("</span>");
        _html.Append("</p></div>");
    }

    private void Figure(string value, string label, string? sub, string cssClass) =>
        _html.Append("<div class=\"fig ").Append(cssClass).Append("\"><b>").Append(E(value)).Append("</b><span><strong>").Append(E(label)).Append("</strong>")
            .Append(sub is null ? "" : "<br>" + E(sub)).Append("</span></div>");

    /// <summary>A row of a list: icon, sentence, severity or state tag, details and the date at the right.</summary>
    private void Tick(string icon, string iconClass, string title, string? tag, string? small, string? when, string? hidden = null)
    {
        _html.Append("<li class=\"tick\"><span class=\"t-icon ").Append(iconClass).Append("\" aria-hidden=\"true\">").Append(Icon(icon)).Append("</span><div><b>");
        // The icon is hidden from assistive technology: where it carries the meaning, this says it in words.
        if (hidden is not null) _html.Append("<span class=\"sr-only\">").Append(E(hidden)).Append(" </span>");
        _html.Append(E(title)).Append("</b>");
        if (tag is not null) _html.Append(' ').Append(tag);
        if (small is not null) _html.Append("<small>").Append(E(small)).Append("</small>");
        _html.Append("</div><span class=\"t-when\">").Append(E(when ?? "")).Append("</span></li>");
    }

    private void Ticks(Action rows)
    {
        _html.Append("<ul class=\"ticks\">");
        rows();
        _html.Append("</ul>");
    }

    private string SeverityTag(string severity) => $"<span class=\"state {(severity == "critical" ? "st-bad" : "st-warn")}\">{E(T("severity." + severity))}</span>";

    private string SeverityIcon(string severity) => severity == "critical" ? "critical" : "warning";

    private string SeverityIconClass(string severity) => severity == "critical" ? "t-open-bad" : "t-open-warn";

    private string Title(string checkId) => ReportNames.Finding(checkId, _lang, _s.SnapshotVersion);

    private string Recommendation(string checkId) => ReportNames.Recommendation(checkId, _lang, _s.SnapshotVersion);

    private string CheckName(string checkId) => CheckNames.Name(checkId, _lang);

    /// <summary>The name of a subject for the weekly report, which is read by the technician and the customer's IT contact.</summary>
    private string SubjectName(ReportSubject subject) => subject.Type == "tenant" ? T("sources.m365")
        : !string.IsNullOrWhiteSpace(subject.Name) ? subject.Name : subject.Type == "device" ? T("device") : subject.Type == "volume" ? T("systemVolume") : subject.Key;

    /// <summary>The name of a subject at the start of a sentence: a volume by its PC («FJR-PC04», not «FJR-PC04 — C:»).</summary>
    private string SubjectShort(ReportSubject subject) => subject.Type == "volume" ? ReportFacts.HostName(SubjectName(subject)) : SubjectName(subject);

    /// <summary>A sentence that ends with a short date: never two full stops.</summary>
    private static string Period(string text) => text.EndsWith('.') ? text : text + ".";

    /// <summary>PC names and a count of accounts for the customer's pages: never an account name (05 «Месячный отчёт»).</summary>
    private string ClientSubjects(IEnumerable<ReportSubject> subjects)
    {
        var list = subjects.ToList();
        var hosts = list.Where(s => s.Type is "device" or "volume").Select(s => ReportFacts.HostName(s.Name)).Where(n => n.Length > 0)
            .Distinct(StringComparer.Ordinal).ToList();
        var parts = new List<string>();
        if (hosts.Count > 0) parts.Add(Names(hosts));
        var accounts = list.Count(s => s.Type == "user");
        if (accounts > 0) parts.Add(Count("paper.n.account", accounts));
        return string.Join(" · ", parts);
    }

    /// <summary>«A og B» or «A, B og 3 til»: at most three names on a client page.</summary>
    private string Names(IReadOnlyList<string> names)
    {
        if (names.Count <= 3) return And(names);
        return And([.. names.Take(3), T("paper.more", ("n", names.Count - 3))]);
    }

    private string And(IReadOnlyList<string> items) => items.Count <= 1 ? string.Concat(items)
        : string.Join(", ", items.Take(items.Count - 1)) + " " + T("paper.and") + " " + items[^1];

    private void Guide()
    {
        // From v15 the weekly report explains itself: no reading guide.
        if (Weekly && (WeekQuiet || Plain)) return;
        if (Clarity)
        {
            _html.Append("<aside class=\"guide\" data-block=\"guide\"><h2>").Append(E(T("block.guide.name")))
                .Append("</h2><p>").Append(E(T("read.guide")));
            if (_s.CheckIds.Any(id => id is "M365-001" or "M365-002" or "M365-003")) _html.Append(' ').Append(E(T("read.mfa")));
            _html.Append("</p></aside>\n");
            return;
        }
        var rows = Weekly
            ? new List<(string Class, string Term, string Text, bool Show)>
            {
                ("st-plain", T("block.wnew.name"), T("paper.guide.w.new"), On("wnew")),
                ("st-ok", T("block.wfixed.name"), T("paper.guide.w.fixed"), On("wfixed")),
                ("st-plain", T("block.wopen.name"), T("paper.guide.w.open"), On("wopen")),
                ("st-unknown", T("paper.term.unknown"), T("paper.guide.w.unknown"), true),
                ("st-plain", T("paper.term.severity"), T("paper.guide.w.severity"), true),
            }
            : new List<(string Class, string Term, string Text, bool Show)>
            {
                ("st-bad", T("severity.critical"), T("paper.guide.m.critical"), true),
                ("st-ok", T("paper.term.ok"), T("paper.guide.m.ok"), true),
                ("st-unknown", T("paper.term.unknown"), T("paper.guide.m.unknown"), true),
                ("st-ask", T("paper.term.asks"), T("paper.guide.m.asks"), On(ReportBlocks.Asks)),
                ("st-plain", "MFA", T("paper.guide.m.mfa"), _s.Connection.Status != "not_connected"),
            };
        _html.Append("<aside class=\"guide\" data-block=\"guide\"><h2>").Append(E(T("block.guide.name"))).Append("</h2><p>")
            .Append(E(Weekly ? T("paper.guide.w.lead", ("org", _s.OrganizationName), ("week", PeriodLabel.ToLower(_culture))) : T("paper.guide.m.lead"))).Append("</p><dl>");
        foreach (var row in rows.Where(r => r.Show))
            _html.Append("<div><dt><span class=\"state ").Append(row.Class).Append("\">").Append(E(row.Term)).Append("</span></dt><dd>").Append(E(row.Text)).Append("</dd></div>");
        _html.Append("</dl></aside>\n");
    }

    /// <summary>The blocks of the kind left out of the composition; the weekly appendix exists from v15 only.</summary>
    private IReadOnlyList<string> Omitted() => Catalog.ReportBlocks[_s.Kind]
        .Where(id => !On(id) && (HasChecklist || id != "checks") && (Plain || !Weekly || id != ReportBlocks.Appendix)).Select(id => T($"block.{id}.name")).ToList();

    private void LimitsBlock() => Section(ReportBlocks.Limits, T("block.limits.name"), null, () =>
    {
        _html.Append("<p>").Append(E(T("paper.limits.lead"))).Append("</p>");
        _html.Append("<div class=\"scope\"><div><h3>").Append(E(T("paper.limits.watched"))).Append("</h3><ul>");
        foreach (var line in Watched()) _html.Append("<li>").Append(E(line)).Append("</li>");
        _html.Append("</ul></div><div class=\"not\"><h3>").Append(E(T("paper.limits.outside"))).Append("</h3><ul>");
        foreach (var key in ReportMonitoringData.NotMonitored(_s)) _html.Append("<li>").Append(E(T(key))).Append("</li>");
        _html.Append("<li>").Append(E(T("paper.limits.other"))).Append("</li></ul></div>");
        var omitted = Omitted();
        if (omitted.Count > 0 && (!Clarity || _s.Composition is not null))
            _html.Append("<div class=\"excluded\">").Append(E(T("paper.limits.excluded", ("names", And(omitted))))).Append("</div>");
        _html.Append("</div>");
        if (_s.Coverage.Rows.Any(r => r is { ActiveAtEnd: true, SubjectType: "domain" })) Note(T("paper.limits.domain"));
        if (_s.Coverage.Rows.Any(r => r is { ActiveAtEnd: true, SubjectType: "service" })) Note(T("paper.limits.service"));
        Note(T("paper.unknownNote") + " " + (Clarity ? DataLine() : Automatic && !Weekly
            ? T("paper.dataAt.monthSentence", ("month", MonthName), ("at", DataStamp)) : T("paper.dataAt.sentence", ("at", DataStamp))));
        if (_s.DetailsExpired) Note(T("retentionNote"));
        if (Plain && Weekly && On(ReportBlocks.Appendix)) Note(T("paper.v15.limits.appendix"));
    });

    private IEnumerable<string> Watched()
    {
        if (_s.Connection.Status != "not_connected") yield return T("paper.limits.m365");
        if (_s.Monitoring is { Devices.Count: > 0 } monitoring) yield return T("paper.limits.pcs", ("n", monitoring.Devices.Count));
        if (_s.Backups is { Jobs.Count: > 0 }) yield return T("paper.limits.backup");
        if (_s.Coverage.Rows.Any(r => r is { ActiveAtEnd: true, SubjectType: "domain" or "service" })) yield return T("paper.limits.external");
    }

    private static string Icon(string kind) => kind switch
    {
        "check" => "<svg class=\"ico\" viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"M3.2 8.6l3 3 6.6-7.4\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>",
        "critical" => "<svg class=\"ico\" viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"M8 1.8l6.2 6.2L8 14.2 1.8 8z\" fill=\"currentColor\"/></svg>",
        "warning" => "<svg class=\"ico\" viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"M8 2.2l6.4 11.3H1.6z\" fill=\"currentColor\"/></svg>",
        "question" => "<svg class=\"ico\" viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"M5.9 6.1c.2-1.3 1.1-2.1 2.3-2.1 1.3 0 2.3.9 2.3 2.1 0 1-.6 1.6-1.4 2.1-.8.5-1.1.9-1.1 1.6v.3\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.7\" stroke-linecap=\"round\"/><circle cx=\"8\" cy=\"12.4\" r=\"1\" fill=\"currentColor\"/></svg>",
        _ => "<svg class=\"ico\" viewBox=\"0 0 16 16\" aria-hidden=\"true\"><circle cx=\"8\" cy=\"8\" r=\"6.2\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-dasharray=\"2.4 1.8\"/><circle cx=\"8\" cy=\"8\" r=\"1.7\" fill=\"currentColor\"/></svg>",
    };
}
