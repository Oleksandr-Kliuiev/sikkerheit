using System.Text.RegularExpressions;

namespace Sikkerheit.IntegrationTests;

/// <summary>
/// From snapshot v12 «Hva vi sjekker» names every check switched on, informational ones too, with its state only (INV-349). Facts and
/// explanations of informational checks stay out of the reports: tests of that look at the report without this block.
/// </summary>
internal static class ReportChecklistHtml
{
    private static readonly Regex Block = new("<section class=\"block\" data-block=\"checks\">.*?</section>", RegexOptions.Singleline | RegexOptions.CultureInvariant);

    public static string Without(string html) => Block.Replace(html, "");

    public static string Only(string html) => Block.Match(html).Value;
}
