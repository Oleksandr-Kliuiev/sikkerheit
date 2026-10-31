using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Reports;

/// <summary>Counts for local registrations only; no app, owner or credential identifiers are emitted.</summary>
internal static class CloudApplicationFacts
{
    public static IReadOnlyList<ReportFact> Read(JsonElement root, string language)
    {
        string T(string key) => ReportTexts.Get(key, language);
        var unknown = T("unknownValue");
        string Count(int? count) => count?.ToString(CultureInfo.InvariantCulture) ?? unknown;
        int? local = 0, noOwner = 0, unknownOwner = 0, incompleteCredentials = 0, missingExpiry = 0;
        if (!root.TryGetProperty("applications", out var apps) || apps.ValueKind != JsonValueKind.Array)
            local = noOwner = unknownOwner = incompleteCredentials = missingExpiry = null;
        else foreach (var app in apps.EnumerateArray())
        {
            if (app.ValueKind != JsonValueKind.Object || !app.TryGetProperty("managedLocally", out var managed)
                || managed.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            { local = noOwner = unknownOwner = incompleteCredentials = missingExpiry = null; break; }
            if (!managed.GetBoolean()) continue;
            local++;
            if (!app.TryGetProperty("ownerCount", out var owner) || owner.ValueKind == JsonValueKind.Null) unknownOwner++;
            else if (owner.ValueKind == JsonValueKind.Number && owner.TryGetInt32(out var owners) && owners >= 0)
            { if (owners == 0) noOwner++; }
            else { noOwner = null; unknownOwner = null; }
            if (!app.TryGetProperty("credentialsComplete", out var complete) || complete.ValueKind != JsonValueKind.True)
                incompleteCredentials++;
            if (!app.TryGetProperty("credentials", out var credentials) || credentials.ValueKind != JsonValueKind.Array)
            { missingExpiry = null; continue; }
            foreach (var credential in credentials.EnumerateArray())
            {
                if (credential.ValueKind != JsonValueKind.Object || !credential.TryGetProperty("expiresAt", out var expiry)
                    || expiry.ValueKind is JsonValueKind.Null) missingExpiry++;
                else if (expiry.ValueKind != JsonValueKind.String || !DateTimeOffset.TryParse(expiry.GetString(), out _)) missingExpiry = null;
            }
        }
        return [new(T("fact.localApps"), Count(local)), new(T("fact.localAppsNoOwner"), Count(noOwner)),
            new(T("fact.localAppsUnknownOwner"), Count(unknownOwner)), new(T("fact.localAppsIncompleteCredentials"), Count(incompleteCredentials)),
            new(T("fact.credentialsUnknownExpiry"), Count(missingExpiry))];
    }
}
