using Sikkerheit.Contracts;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Reports;

/// <summary>One block of a report in its place in the composition, with its chosen options.</summary>
public sealed record ReportBlockChoice(string Id, [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] IReadOnlyDictionary<string, string>? Options = null);

/// <summary>
/// What a report is made of: the blocks in order and the technician's optional comment. Requested when the report is created and,
/// once ready, stored in the snapshot as what was actually applied, so it can never change afterwards (05 «Состав отчёта»).
/// </summary>
public sealed record ReportComposition(IReadOnlyList<ReportBlockChoice> Blocks, string? Comment = null);

/// <summary>The composition of a template: blocks, order and options only; a comment and customer data never enter a template.</summary>
public sealed record ReportTemplateComposition(IReadOnlyList<ReportBlockChoice> Blocks);

/// <summary>
/// The server-side rules of the block catalog (contract REPORT_BLOCKS). The portal draws the same locks, but the service enforces
/// them: a locked block cannot be left out, the block for answers cannot be removed while it has items, and the order keeps the
/// answer first and the limits and the appendix last.
/// </summary>
public static class ReportBlocks
{
    public const string Guide = "guide";
    public const string Asks = "asks";
    public const string Limits = "limits";
    public const string Appendix = "appendix";

    public static string Summary(string kind) => kind == "weekly" ? "wsummary" : "glance";

    public static ReportComposition Default(string kind) =>
        new(Catalog.ReportDefaultBlocks[kind].Select(id => new ReportBlockChoice(id)).ToList());

    public static bool IsAlways(string kind, string block) => Catalog.ReportAlwaysBlocks[kind].Contains(block);

    public static bool HasOption(string block, string option) =>
        Catalog.ReportBlockOptions.TryGetValue(block, out var options) && options.ContainsKey(option);

    /// <summary>
    /// The value of a block option, the first value of the catalog unless the composition chose another. Blocks are matched
    /// by id; a block that is not in the composition has its default.
    /// </summary>
    public static string Option(ReportComposition composition, string block, string option) =>
        composition.Blocks.FirstOrDefault(b => b.Id == block)?.Options is { } chosen && chosen.TryGetValue(option, out var value)
            ? value : Catalog.ReportBlockOptions[block][option][0];

    /// <summary>Validates a requested composition of a report (422 validation_failed).</summary>
    public static void Validate(string kind, ReportComposition composition)
    {
        ValidateBlocks(kind, composition.Blocks);
        if (kind == "weekly" && !string.IsNullOrWhiteSpace(composition.Comment))
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "a comment belongs to the monthly report only");
    }

    /// <summary>Validates the blocks of a report or a template against the catalog of the kind (422 validation_failed).</summary>
    public static void ValidateBlocks(string kind, IReadOnlyList<ReportBlockChoice> blocks)
    {
        var allowed = Catalog.ReportBlocks[kind];
        var ids = blocks.Select(b => b.Id).ToList();
        var duplicate = ids.GroupBy(id => id).FirstOrDefault(g => g.Count() > 1);
        if (duplicate is not null) Fail($"block {duplicate.Key} appears twice");
        foreach (var id in ids.Where(id => !allowed.Contains(id))) Fail($"block {id} does not belong to a {kind} report");
        foreach (var block in Catalog.ReportAlwaysBlocks[kind].Where(block => !ids.Contains(block))) Fail($"block {block} cannot be left out");
        foreach (var block in blocks)
        {
            foreach (var (option, value) in block.Options ?? new Dictionary<string, string>())
            {
                if (!Catalog.ReportBlockOptions.TryGetValue(block.Id, out var options) || !options.TryGetValue(option, out var values)
                    || !values.Contains(value)) Fail($"block {block.Id} has no option {option}={value}");
            }
        }
        // Blocks before the summary would push the answer off the first page; only the reading guide may stand there.
        var summary = ids.IndexOf(Summary(kind));
        if (ids.Take(summary).Any(id => id != Guide)) Fail("only the reading guide can stand before the summary");
        // The limits belong to the customer's pages; the technical appendix always comes last.
        var limits = ids.IndexOf(Limits);
        var appendix = ids.IndexOf(Appendix);
        if (appendix >= 0 && appendix != ids.Count - 1) Fail("the appendix must be last");
        if (limits != ids.Count - (appendix >= 0 ? 2 : 1)) Fail("the limits must be the last block before the appendix");
    }

    /// <summary>
    /// What is actually printed: the answers block returns right after the summary while it has items, even when the composition
    /// left it out. Always-locked blocks are already guaranteed by <see cref="Validate"/>.
    /// </summary>
    public static ReportComposition Effective(string kind, ReportComposition? requested, int askItems)
    {
        var composition = requested ?? Default(kind);
        var blocks = composition.Blocks.ToList();
        if (kind == "monthly" && askItems > 0)
        {
            var asks = blocks.Find(b => b.Id == Asks) ?? new ReportBlockChoice(Asks);
            blocks.RemoveAll(b => b.Id == Asks);
            blocks.Insert(blocks.FindIndex(b => b.Id == Summary(kind)) + 1, asks);
        }
        return new(blocks, string.IsNullOrWhiteSpace(composition.Comment) ? null : composition.Comment.TrimEnd());
    }

    private static void Fail(string detail) => throw new ApiProblemException(ProblemCodes.ValidationFailed, detail);
}
