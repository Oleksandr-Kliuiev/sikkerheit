using System.Globalization;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// Snapshot v16 (05 «Снимок v16», INV-357): one number and one name per check in a report. The scope of a check is its open issues at
/// the end of the period out of the PCs or accounts the check applies to, the same in the priority actions, «Åpne avvik» and «Hva vi
/// sjekker»; issues with a decision are part of that number and said beside it. What was found or closed during the period is a count
/// of issues, not a second scope. An issue has one name in the whole report, and «Hva vi sjekker» names it beside the control.
/// Reports delivered as v15 keep their bytes.
/// </summary>
internal sealed partial class PaperReport
{
    public const int OneNumberVersion = ReportChecklist.OneNumberVersion;

    private bool OneNumber => _s.SnapshotVersion >= OneNumberVersion;

    private Dictionary<string, int>? _concerned;
    private Dictionary<string, (int Pcs, int Accounts)>? _applies;

    /// <summary>A PC by its name (a volume is its PC), anything else by its key.</summary>
    private static string Identity(ReportSubject subject) => subject.Type is "device" or "volume" && ReportFacts.HostName(subject.Name) is { Length: > 0 } host
        ? "pc:" + host : subject.Type + ":" + subject.Key;

    /// <summary>Whether the check concerns more than one PC or account anywhere in this report: open at the end, found or closed in the period.</summary>
    private bool Several(string checkId)
    {
        _concerned ??= _s.OpenAtEnd.Select(o => (o.CheckId, o.Subject)).Concat(_f.New.Select(e => (e.CheckId, e.Subject)))
            .Concat(_f.Improved.Select(f => (f.Event.CheckId, f.Event.Subject))).Concat(_f.Closed.Select(e => (e.CheckId, e.Subject)))
            .GroupBy(x => x.CheckId, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Select(x => Identity(x.Subject)).Distinct(StringComparer.Ordinal).Count(), StringComparer.Ordinal);
        return _concerned.GetValueOrDefault(checkId) > 1;
    }

    private bool PluralName(string checkId) => Several(checkId) && ReportTexts.Has("paper.g.title." + checkId);

    /// <summary>The one name of an issue in this report: the plural title when the check concerns several PCs or accounts, else its title.</summary>
    private string Issue(string checkId) => PluralName(checkId) ? T("paper.g.title." + checkId) : FindingTitle(checkId);

    /// <summary>«KV-PC02: Maskinen venter på omstart», or «Utdatert programvare: KV-PC06» under a plural name.</summary>
    private string IssueOn(string checkId, string subject) => PluralName(checkId) ? Issue(checkId) + ": " + subject : subject + ": " + Issue(checkId);

    /// <summary>The PCs and accounts a check applies to at the end of the period: the subjects of its required coverage pairs, and those
    /// with an open issue of the check that no pair covers any more (a PC taken out of use), as the list of checks counts them.</summary>
    private (int Pcs, int Accounts) Applies(string checkId)
    {
        _applies ??= _s.Coverage.Rows.Where(r => r is { ActiveAtEnd: true, Category: "required" })
            .Select(r => (r.CheckId, r.SubjectType, r.SubjectKey, Name: r.SubjectName))
            .Concat(_s.OpenAtEnd.Select(o => (o.CheckId, SubjectType: o.Subject.Type, SubjectKey: o.Subject.Key, Name: (string?)o.Subject.Name)))
            .GroupBy(r => r.CheckId, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => (
                g.Where(r => r.SubjectType is "device" or "volume").Select(r => ReportFacts.HostName(r.Name) is { Length: > 0 } host ? host : r.SubjectKey)
                    .Distinct(StringComparer.Ordinal).Count(),
                g.Where(r => r.SubjectType == "user").Select(r => r.SubjectKey).Distinct(StringComparer.Ordinal).Count()), StringComparer.Ordinal);
        return _applies.GetValueOrDefault(checkId);
    }

    /// <summary>The PCs a check applies to; all PCs of the customer when the coverage does not say.</summary>
    private int PcTotal(string checkId) => Applies(checkId).Pcs is > 0 and var pcs ? pcs : _s.Monitoring?.Devices.Count ?? 0;

    /// <summary>«6 av 7 PC-er», «1 PC», «2 av 13 kontoer», «Microsoft 365»: the same wording for a check wherever the report gives its scope.</summary>
    private string ScopeOf(string checkId, IReadOnlyList<ReportSubject> subjects)
    {
        var parts = new List<string>();
        var hosts = Hosts(subjects).Count;
        var pcs = PcTotal(checkId);
        if (hosts > 0) parts.Add(pcs > 1 && pcs >= hosts ? T("paper.v15.pcsOf", ("n", hosts), ("total", pcs)) : Count("paper.n.pc", hosts));
        var accounts = Accounts(subjects).Count;
        var all = Applies(checkId).Accounts;
        if (accounts > 0) parts.Add(all > 1 && all >= accounts ? T("paper.v16.accountsOf", ("n", accounts), ("total", all)) : Count("paper.n.account", accounts));
        if (subjects.Any(s => s.Type == "tenant")) parts.Add(T("sources.m365"));
        if (subjects.Any(s => s.Type == "organization")) parts.Add(T("paper.v15.org"));
        var other = subjects.Where(s => s.Type is not ("device" or "volume" or "user" or "tenant" or "organization")).Select(SubjectName)
            .Distinct(StringComparer.Ordinal).Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (other.Count > 0) parts.Add(Names(other));
        return string.Join(" · ", parts);
    }

    /// <summary>Every open issue of a check at the end of the period, those with a decision included.</summary>
    private List<ReportOpenFinding> OpenOf(string checkId) => _s.OpenAtEnd.Where(o => o.CheckId == checkId).ToList();

    /// <summary>«2 med akseptert risiko»: the open issues of a check that carry a decision, when the others do not.</summary>
    private string? DecidedNote(string checkId)
    {
        var open = OpenOf(checkId);
        var decided = open.Where(o => o.WorkflowState is "risk_accepted" or "suppressed").ToList();
        if (decided.Count == 0 || decided.Count == open.Count) return null;
        return Count(decided.All(o => o.WorkflowState == "risk_accepted") ? "paper.v16.accepted" : "paper.v16.decided", decided.Count);
    }

    /// <summary>The scope of a check as every block prints it: its open issues, then how many of them carry a decision.</summary>
    private string OpenScope(string checkId) => Small(ScopeOf(checkId, OpenOf(checkId).Select(o => o.Subject).ToList()), DecidedNote(checkId));

    /// <summary>The title of a row of «Åpne avvik»: one PC (or, in the weekly report, one account) by name, else the name of the issue.</summary>
    private string OpenTitle(string checkId, bool accountNames) =>
        OnlyName(OpenOf(checkId).Select(o => o.Subject).ToList(), accountNames) is { } name ? IssueOn(checkId, name) : Issue(checkId);

    /// <summary>What a closing is called: what was fixed where the report has words for it, else the name of the issue.</summary>
    private string ClosedName(string checkId, bool confirmed) =>
        confirmed && MonthlyReportHtml.HasFixedTitle(checkId, _lang) ? FixedTitle(checkId)
        : confirmed && Clarity ? T("read.resolved", ("name", Issue(checkId))) : Issue(checkId);

    /// <summary>A closed row: «KV-PC01: Defender-signaturer oppdatert», «Utdatert programvare: KV-PC06», or the name alone for several.</summary>
    private string ClosedTitle(string checkId, IReadOnlyList<ReportSubject> subjects, bool confirmed)
    {
        if (OnlyName(subjects, accountNames: true) is not { } name) return ClosedName(checkId, confirmed);
        if (Clarity && confirmed && !MonthlyReportHtml.HasFixedTitle(checkId, _lang))
            return T("read.resolved", ("name", IssueOn(checkId, name)));
        return confirmed && MonthlyReportHtml.HasFixedTitle(checkId, _lang) ? name + ": " + FixedTitle(checkId) : IssueOn(checkId, name);
    }

    /// <summary>«Utdatert programvare (7) og Porter for fjernadministrasjon åpne for alle adresser (2)»: the two checks with the most
    /// issues among what was found or closed, each with its number of issues, never a second scope.</summary>
    private string Mainly<T>(IEnumerable<T> items, Func<T, string> checkId, Func<string, string> name) => And(items.GroupBy(checkId, StringComparer.Ordinal)
        .OrderByDescending(g => g.Count()).ThenBy(g => PriorityRank(g.Key)).ThenBy(g => g.Key, StringComparer.Ordinal).Take(2)
        .Select(g => name(g.Key) + " (" + g.Count().ToString(CultureInfo.InvariantCulture) + ")").ToList());

    /// <summary>«Utdatert programvare: 6 av 7 PC-er (KV-PC01, KV-PC02, KV-PC03 og 3 til) · 2 med akseptert risiko»: a line of «Hva vi
    /// sjekker» with a deviation gives the name of the issue and the number «Åpne avvik» gives. The line counts the subjects with an
    /// open issue or a fresh deviation among those the check applies to (<see cref="ReportChecklist"/>), which is what is open.</summary>
    private string ChecklistIssue(ReportChecklistLine line)
    {
        // A check of the tenant or the organization has no scope to give; a title that only repeats the control says nothing new.
        if (Clarity && line.CheckId == "SYS-004" && _s.AgentCoverage is { WithoutAgent: > 0 } agents)
            return AgentGapText(agents);
        if (line.Unit == "whole")
            return Small(Issue(line.CheckId) == CheckName(line.CheckId) ? T("paper.checks.fail.whole") : Issue(line.CheckId), DecidedNote(line.CheckId));
        var what = Count("paper.n." + line.Unit, line.Total);
        var scope = line.Total > 1 ? T("paper.v16.of", ("n", line.Fail), ("what", what)) : what;
        // The PCs, domains or services by name, unless it is every one the check applies to; accounts are never named.
        if (line.Failing.Count > 0 && !(line.Total > 1 && line.Fail == line.Total)) scope += " (" + Names(line.Failing) + ")";
        return Small(T("paper.v16.checks.issue", ("title", Issue(line.CheckId)), ("scope", scope)), DecidedNote(line.CheckId));
    }
}
