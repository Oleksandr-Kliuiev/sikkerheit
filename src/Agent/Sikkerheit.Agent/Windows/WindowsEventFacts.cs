using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.Mapping;

namespace Sikkerheit.Agent.Windows;

/// <summary>Fixed local channels and event types only. No event text, arguments or full paths are transmitted.</summary>
internal static class WindowsEventFacts
{
    internal sealed record Entry(int Id, DateTimeOffset At, string? Program = null, string? Update = null);
    private const int Limit = 4096;

    [SupportedOSPlatform("windows")]
    public static JsonObject Read(string checkId, CollectionContext context)
    {
        var (log, provider, ids, days) = checkId switch
        {
            "WIN-029" => ("System", "Microsoft-Windows-WindowsUpdateClient", "EventID=19 or EventID=20", 30),
            "WIN-030" => ("System", "Microsoft-Windows-Kernel-Power", "EventID=41", 7),
            "WIN-033" => ("Microsoft-Windows-Backup", "Microsoft-Windows-Backup", "EventID=4 or EventID=5 or EventID=517", 90),
            "WIN-035" => ("Application", "Application Error", "EventID=1000", 7),
            _ => throw new ArgumentOutOfRangeException(nameof(checkId)),
        };
        var window = days * 86400000L;
        var query = $"*[System[Provider[@Name='{provider}'] and ({ids}) and TimeCreated[timediff(@SystemTime) <= {window}]]]";
        var events = new List<Entry>();
        try
        {
            using var reader = new EventLogReader(new EventLogQuery(log, PathType.LogName, query) { ReverseDirection = true });
            using var selector = checkId == "WIN-029"
                ? new EventLogPropertySelector(["Event/EventData/Data[@Name='updateTitle']"]) : null;
            while (true)
            {
                context.Cancellation.ThrowIfCancellationRequested();
                using var record = reader.ReadEvent();
                if (record is null) break;
                if (events.Count == Limit || record.TimeCreated is not { } time || time.ToUniversalTime() > context.Now.AddMinutes(1))
                    throw new CollectorException(ReasonCodes.TemporaryError, "Incomplete event window");
                var name = checkId == "WIN-035" ? ProgramName(record.Properties.FirstOrDefault()?.Value as string) : null;
                string? update = null;
                if (selector is not null && record.Id == 20 && record is EventLogRecord failed)
                {
                    try { update = UpdateNumber(failed.GetPropertyValues(selector).FirstOrDefault() as string); }
                    catch (EventLogException) { /* Optional label, the event still counts. */ }
                }
                events.Add(new(record.Id, time, name, update));
                if (checkId == "WIN-029" && record.Id == 19) break;
                if (checkId == "WIN-033" && record.Id == 4) break;
            }
            return Aggregate(checkId, events);
        }
        catch (EventLogNotFoundException e)
        {
            throw new CollectorException(ReasonCodes.Unsupported, "No such channel", e);
        }
    }

    internal static string? UpdateNumber(string? title)
    {
        if (title is not { Length: > 0 and <= 2048 }) return null;
        var ids = Regex.Matches(title, @"\b[Kk][Bb][0-9]{5,10}\b", RegexOptions.CultureInvariant);
        return ids.Count == 1 ? ids[0].Value.ToUpperInvariant() : null;
    }

    internal static string? ProgramName(string? name) => name is { Length: > 4 and <= 80 } &&
        name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' or ' ')
            ? name : null;

    internal static JsonObject Aggregate(string checkId, IReadOnlyList<Entry> newestFirst)
    {
        var last = newestFirst.FirstOrDefault();
        if (checkId == "WIN-029")
        {
            var failures = newestFirst.TakeWhile(e => e.Id == 20).ToArray();
            var kb = failures.FirstOrDefault()?.Update;
            return new()
            {
                ["consecutiveFailures"] = failures.Length, ["lastAttemptAt"] = Iso.FormatOrNull(last?.At),
                ["lastFailedUpdate"] = kb, ["sameUpdateFailures"] = kb is null ? 0 : failures.Count(e => e.Update == kb),
            };
        }
        if (checkId == "WIN-030") return new() { ["count"] = newestFirst.Count };
        if (checkId == "WIN-033")
            return new()
            {
                ["configured"] = last is null ? null : true,
                ["lastSuccessAt"] = Iso.FormatOrNull(newestFirst.FirstOrDefault(e => e.Id == 4)?.At),
                ["lastFailureAt"] = Iso.FormatOrNull(newestFirst.FirstOrDefault(e => e.Id is 5 or 517)?.At),
            };
        var top = newestFirst.Where(e => e.Program != null).GroupBy(e => e.Program!, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
        return new() { ["count"] = newestFirst.Count, ["topApplication"] = top?.Key, ["topCount"] = top?.Count() ?? 0 };
    }
}
