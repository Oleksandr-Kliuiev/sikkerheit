using System.Text;

namespace Sikkerheit.Host.Reports;

public sealed partial class ReportHtml
{
    // Legacy snapshots retain their original markup and stylesheet byte for byte.
    private static string ResponsiveTables(string html, ReportSnapshot snapshot)
    {
        if (snapshot.SnapshotVersion < 6) return html;
        var hint = E(ReportTexts.Get("tableScrollHint", snapshot.Language));
        var output = new StringBuilder(html.Length); var cursor = 0;
        while (html.IndexOf("<table", cursor, StringComparison.Ordinal) is var start && start >= 0)
        {
            var end = html.IndexOf("</table>", start, StringComparison.Ordinal);
            if (end < 0) throw new InvalidOperationException("Generated report table is unclosed");
            end += "</table>".Length;
            var table = html[start..end]; var headerEnd = table.IndexOf("</thead>", StringComparison.Ordinal);
            var columns = 0; var position = 0;
            while (headerEnd > 0 && table.IndexOf("<th", position, StringComparison.Ordinal) is var cell && cell >= 0 && cell < headerEnd)
            {
                position = cell + 3;
                if (position < table.Length && (table[position] == '>' || char.IsWhiteSpace(table[position]))) columns++;
            }
            var cards = snapshot.SnapshotVersion >= 17 && columns >= 3 &&
                (table.StartsWith("<table class=\"pt\">", StringComparison.Ordinal) ||
                 table.StartsWith("<table class=\"pt checks\">", StringComparison.Ordinal) ||
                 table.StartsWith("<table class=\"pt nums\">", StringComparison.Ordinal)) && !table.Contains("colspan=", StringComparison.Ordinal);
            if (cards) table = WithColumnLabels(table, headerEnd);
            const string existingWrapper = "<div class=\"table-wrap\">";
            var reuseWrapper = columns >= 3 && start - existingWrapper.Length >= cursor &&
                html.AsSpan(start - existingWrapper.Length, existingWrapper.Length).SequenceEqual(existingWrapper) &&
                html.AsSpan(end).StartsWith("</div>", StringComparison.Ordinal);
            output.Append(html, cursor, (reuseWrapper ? start - existingWrapper.Length : start) - cursor);
            if (cards)
                output.Append("<div class=\"table-frame table-cards\"><div class=\"table-scroll\">").Append(table).Append("</div></div>");
            else if (columns >= 3)
                output.Append("<div class=\"table-frame\"><p class=\"table-scroll-hint\" aria-hidden=\"true\">").Append(hint)
                    .Append("</p><div class=\"table-scroll\" tabindex=\"0\" role=\"region\" aria-label=\"").Append(hint)
                    .Append("\">").Append(table).Append("</div></div>");
            else output.Append(table);
            cursor = reuseWrapper ? end + "</div>".Length : end;
        }
        return output.Append(html, cursor, html.Length - cursor).ToString();
    }

    // Only our rectangular tables with plain, already HTML-encoded column names enter here.
    // Keep the native table for paper and assistive technology. No script or duplicate data rows.
    private static string WithColumnLabels(string table, int headerEnd)
    {
        var labels = new List<string>();
        const string header = "<th scope=\"col\"";
        for (var pos = 0; table.IndexOf(header, pos, StringComparison.Ordinal) is var start && start >= 0 && start < headerEnd;)
        {
            var content = table.IndexOf('>', start) + 1;
            pos = table.IndexOf("</th>", content, StringComparison.Ordinal);
            labels.Add(E(System.Net.WebUtility.HtmlDecode(table[content..pos])));
        }
        var output = new StringBuilder(table.Length);
        var cursor = headerEnd;
        output.Append(table, 0, cursor);
        var column = 0;
        while (table.IndexOf("<t", cursor, StringComparison.Ordinal) is var cell && cell >= 0)
        {
            output.Append(table, cursor, cell + 3 - cursor);
            cursor = cell + 3;
            if (table[cell + 2] == 'r') column = 0;
            if (table[cell + 2] is 'd' or 'h' && column < labels.Count)
                output.Append(" data-label=\"").Append(labels[column++]).Append('"');
        }
        return output.Append(table, cursor, table.Length - cursor).ToString();
    }

    internal const string CardStyle = @"
        @media screen and (max-width: 720px) {
          .table-cards .table-scroll { overflow: visible; border: 0; box-shadow: none; background: none; }
          .table-cards .table-scroll :is(table, tbody, tr, th, td) {
            display: block; min-width: 0; width: auto; max-width: 100%; text-align: left;
            white-space: normal; overflow-wrap: anywhere; margin: 0;
          }
          .table-cards .pt colgroup { display: none; }
          .table-cards .pt thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
          .table-cards .pt tbody tr { padding: 8px 0; border-bottom: 1px solid var(--line); }
          .table-cards .pt tbody :is(th, td) { padding: 4px 0; border: 0; font-size: 14px; }
          .table-cards [data-label]::before { content: attr(data-label); display: block; font-size: 12px; color: var(--muted); font-weight: 700; }
          .table-cards :is(.state, .id, .sev, small) { white-space: normal; overflow-wrap: anywhere; }
        }
    ";

    private static readonly string ResponsiveTableStyle = ResponsiveTableCss.ReplaceLineEndings("\n");

    /// <summary>The responsive table rules for the reports that bring their own stylesheet (v9).</summary>
    internal static string TableStyle => ResponsiveTableStyle;
    private const string ResponsiveTableCss = """

        .table-frame { max-width: 100%; min-width: 0; }
        .table-scroll-hint { display: none; }
        .table-scroll th { overflow-wrap: normal; }
        .table-scroll:focus-visible { outline: 2px solid var(--ink); outline-offset: 2px; }
        @media (max-width: 600px) {
          .report { grid-template-columns: minmax(0, 1fr); }
          .sheet { min-width: 0; max-width: 100%; }
          .table-scroll-hint { display: block; margin: 0 0 4px; font-size: 12px; color: var(--muted); }
          .table-scroll { overflow-x: auto; overscroll-behavior-inline: contain; border: 1px solid var(--line);
            border-radius: 4px; box-shadow: inset -8px 0 8px -8px rgba(24, 43, 72, .4);
            background-image: linear-gradient(to left, rgba(24, 43, 72, .12), transparent);
            background-size: 16px 100%; background-position: right; background-repeat: no-repeat; }
          .table-scroll table { min-width: 600px; table-layout: auto; margin: 0; }
          .table-scroll th, .table-scroll td { padding: 8px; overflow-wrap: normal; word-break: normal; }
          .table-scroll .id, .table-scroll .sev { white-space: nowrap; }
        }
        @media print {
          .table-scroll-hint { display: none; }
          .table-scroll { overflow: visible; border: 0; box-shadow: none; background: none; }
          .table-scroll table { min-width: 0; width: 100%; table-layout: fixed; }
          .table-scroll th, .table-scroll td { overflow-wrap: anywhere; word-break: normal; }
          .table-scroll .id, .table-scroll .sev { white-space: normal; }
        }
        @media print and (max-width: 600px) {
          .sheet .srow { grid-template-columns: minmax(0, 1fr); }
        }

        """;
}
