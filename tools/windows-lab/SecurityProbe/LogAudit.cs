using System.Diagnostics.Eventing.Reader;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class LogAudit
{
    internal static int Run(string root)
    {
        var profile = Program.Profile(root);
        var id = profile["identifier"]!.GetValue<string>();
        var marker = "SK_NATIVE_LOG_MARKER_" + id;
        var started = DateTimeOffset.Parse(profile["startedAt"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", System.Globalization.CultureInfo.InvariantCulture);
        var privateValues = JsonNode.Parse(File.ReadAllText(Path.Combine(root, "audit-canaries.private.json")))!;
        var secrets = privateValues["secrets"]!.AsArray().Select(x => x!.GetValue<string>()).Distinct(StringComparer.Ordinal).ToArray();
        var sids = privateValues["memberSids"]!.AsArray().Select(x => x!.GetValue<string>()).Distinct(StringComparer.Ordinal).ToArray();
        if (secrets.Length < 2) throw new InvalidDataException("An enrollment key and an actually issued session token are required");
        var counts = new Dictionary<string, int>();
        var findings = new List<object>();
        var controls = new HashSet<string>();
        var controlRecords = new List<object>();
        var agentRecords = 0;
        foreach (var log in new[] { "Application", "Security", "Microsoft-Windows-PowerShell/Operational" })
        {
            var selector = log == "Security" ? "(EventID=4688) and " : log.Contains("PowerShell", StringComparison.Ordinal) ? "(EventID=4104 or EventID=4103) and " : "";
            var query = new EventLogQuery(log, PathType.LogName, "*[System[" + selector + "TimeCreated[@SystemTime >= '" + started + "']]]");
            using var reader = new EventLogReader(query);
            var seen = 0; var considered = 0;
            for (EventRecord? record = reader.ReadEvent(); record is not null; record = reader.ReadEvent())
            {
                using (record)
                {
                    if (++seen > 100000) throw new InvalidDataException("Bounded log review limit exceeded");
                    var xml = record.ToXml();
                    var own = xml.Contains(root, StringComparison.OrdinalIgnoreCase) || xml.Contains(marker, StringComparison.Ordinal)
                        || (log == "Application" && (record.ProviderName == "Sikkerheit.Agent" || record.ProviderName == "Sikkerheit.NativeComLab." + id))
                        || (log == "Security" && xml.Contains(@"C:\Program Files\Sikkerheit\Agent\Sikkerheit.Agent.exe", StringComparison.OrdinalIgnoreCase));
                    if (!own) continue;
                    considered++;
                    if (xml.Contains(marker, StringComparison.Ordinal))
                    {
                        controls.Add(log);
                        controlRecords.Add(new { log, recordId = record.RecordId, eventId = record.Id });
                    }
                    if (log == "Application" && record.ProviderName == "Sikkerheit.Agent") agentRecords++;
                    foreach (var secret in secrets)
                        if (xml.Contains(secret, StringComparison.Ordinal)) findings.Add(new { log, recordId = record.RecordId, eventId = record.Id, kind = "credential", valueSha256 = Hash(secret) });
                    // Security audit legitimately records the process user's SID; only application logs are a SID leak test.
                    if (log == "Application")
                        foreach (var sid in sids)
                            if (xml.Contains(sid, StringComparison.Ordinal)) findings.Add(new { log, recordId = record.RecordId, eventId = record.Id, kind = "member_sid", valueSha256 = Hash(sid) });
                }
            }
            counts[log] = considered;
        }
        var passed = controls.Count == 3 && counts.Values.All(n => n > 0) && agentRecords > 0 && findings.Count == 0;
        Program.Save(root, "log-audit", new { passed, recordsReviewed = counts, positiveControlChannels = controls.Order(), positiveControlRecords = controlRecords,
            agentApplicationRecords = agentRecords, credentialCanaries = secrets.Length, sidCanaries = sids.Length, findings,
            canaryHashes = secrets.Select(Hash), scope = "Own processes and application providers only; RMM vendor logs are outside this lab" });
        return passed ? 0 : 1;
    }
    private static string Hash(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
