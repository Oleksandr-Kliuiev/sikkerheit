using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Reports;

/// <summary>Counts only observed device facts, without device identifiers or policy conclusions.</summary>
internal static class CloudDeviceFacts
{
    public static IReadOnlyList<ReportFact> Read(string checkId, JsonElement root, string language)
    {
        string T(string key) => ReportTexts.Get(key, language);
        var unknown = T("unknownValue");
        string Count(int? n) => n?.ToString(CultureInfo.InvariantCulture) ?? unknown;
        int? first = 0, second = 0, third = 0, fourth = 0, fifth = 0, sixth = 0, seventh = 0, eighth = 0;
        if (!root.TryGetProperty("devices", out var devices) || devices.ValueKind != JsonValueKind.Array)
            first = second = third = fourth = fifth = sixth = seventh = eighth = null;
        else foreach (var device in devices.EnumerateArray())
        {
            if (device.ValueKind != JsonValueKind.Object) { first = second = third = fourth = fifth = sixth = seventh = eighth = null; break; }
            string? State(string name) => device.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
            if (checkId == "M365-008")
            {
                var state = State("complianceState");
                if (state == "compliant") first++;
                else if (state is "noncompliant" or "error" or "conflict") second++;
                else third++;
                if (!device.TryGetProperty("encrypted", out var encrypted) || encrypted.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) fifth++;
                else if (encrypted.ValueKind == JsonValueKind.False) fourth++;
            }
            else
            {
                var risk = State("risk"); var health = State("health");
                if (risk == "high") first++;
                if (risk is not ("none" or "low" or "medium" or "high")) second++;
                if (health is "inactive" or "impaired") third++;
                if (health is not ("active" or "inactive" or "impaired")) fourth++;
                if (risk == "medium") sixth++;
                if (!device.TryGetProperty("onboarded", out var onboarded) || onboarded.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) eighth++;
                else if (onboarded.ValueKind == JsonValueKind.False) seventh++;
            }
        }
        var keys = checkId == "M365-008"
            ? new[] { "fact.intuneCompliant", "fact.intuneNoncompliant", "fact.intuneOtherUnknown", "fact.intuneUnencrypted" }
            : new[] { "fact.defenderHighRisk", "fact.defenderUnknownRisk", "fact.defenderInactiveImpaired", "fact.defenderUnknownHealth" };
        var facts = new List<ReportFact> { new(T(keys[0]), Count(first)), new(T(keys[1]), Count(second)),
            new(T(keys[2]), Count(third)), new(T(keys[3]), Count(fourth)) };
        if (checkId == "M365-008") facts.Add(new(T("fact.intuneUnknownEncryption"), Count(fifth)));
        else
        {
            facts.Add(new(T("fact.defenderMediumRisk"), Count(sixth)));
            facts.Add(new(T("fact.defenderNotOnboarded"), Count(seventh)));
            facts.Add(new(T("fact.defenderUnknownOnboarding"), Count(eighth)));
        }
        return facts;
    }
}
