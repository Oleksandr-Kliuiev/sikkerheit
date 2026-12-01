namespace Sikkerheit.Contracts;

/// <summary>Check of the catalog (03): id, name, phase, default mode, data source and subject type.</summary>
public sealed record CheckDefinition(string CheckId, string Name, string Phase, string DefaultMode, string Source, string SubjectType);

/// <summary>A built-in report template from code: stable id, report kind, blocks and their chosen options (05 «Состав отчёта»).</summary>
public sealed record ReportBuiltInTemplate(string Slug, string Id, string Kind, IReadOnlyList<string> Blocks, IReadOnlyList<ReportBlockOptionChoice> Options);

/// <summary>One option of one block chosen by a built-in template.</summary>
public sealed record ReportBlockOptionChoice(string Block, string Option, string Value);

/// <summary>A control of the core: one question to a client, answered by one check per platform (03 «Ядро»).</summary>
public sealed record CoreControl(string Slug, string Area, IReadOnlyList<string> CheckIds);

/// <summary>Allowed causes of a finding event and whether assessmentId is required, nullable or null.</summary>
public sealed record EventRule(IReadOnlyList<string> Causes, string Assessment);

/// <summary>Problem.code with its HTTP status and the agent action from the 05 table.</summary>
public sealed record ProblemDefinition(string Code, int Status, string AgentAction);

public static partial class Catalog
{
    private static readonly Dictionary<string, CheckDefinition> ChecksById = Checks.ToDictionary(c => c.CheckId, StringComparer.Ordinal);

    public static CheckDefinition Check(string checkId) =>
        ChecksById.TryGetValue(checkId, out var check) ? check : throw new KeyNotFoundException($"Unknown check {checkId}");

    public static IEnumerable<CheckDefinition> ChecksOfPhase(string phase) => Checks.Where(c => c.Phase == phase);

    public static int StatusOf(string problemCode) =>
        Problems.TryGetValue(problemCode, out var problem) ? problem.Status : throw new KeyNotFoundException(problemCode);
}
